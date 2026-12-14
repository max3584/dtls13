//! Client certificates (RFC 8446 §4.3.2, §4.4.2, §4.4.2.4, §4.4.3): the
//! CertificateRequest the server sends, mandatory and optional
//! authentication with the rustls-webpki verifier of `dtls13::cert`, and the
//! rules of the TODO list of docs/DESIGN.md §3.11 ("Left to the handshake
//! layer"). Each test quotes the rule it checks.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use dtls13::cert::pki_types::CertificateDer;
use dtls13::cert::{CertError, CertifiedKey, ClientCertVerifier, WebPkiClientVerifier};
use dtls13::codec::{AlertDescription, SignatureScheme};
use dtls13::crypto::PrivateKeyDer;
use dtls13::server::{Error, ServerConfig};

/// A client fixture with its intermediates.
fn client_key(name: &str, intermediates: &[&str]) -> Arc<CertifiedKey> {
    let mut chain = vec![cert(name)];
    chain.extend(intermediates.iter().map(|i| cert(i)));
    let key = fixture(&format!("{name}.key.der"));
    Arc::new(CertifiedKey::from_der(chain, PrivateKeyDer::Pkcs8(&key), &*provider()).unwrap())
}

fn verifier(mandatory: bool) -> Arc<dyn ClientCertVerifier> {
    let roots = vec![cert("root-p256"), cert("root-p384"), cert("root-ed25519")];
    let b = WebPkiClientVerifier::builder(roots, provider());
    let b = if mandatory {
        b
    } else {
        b.allow_unauthenticated()
    };
    Arc::new(b.build().unwrap())
}

fn config_with(v: Arc<dyn ClientCertVerifier>) -> Arc<ServerConfig> {
    Arc::new(
        server_builder("server-p256")
            .with_client_cert_verifier(v)
            .build()
            .unwrap(),
    )
}

fn client_with(key: Option<Arc<CertifiedKey>>) -> ClientConfig {
    let mut c = ClientConfig::new();
    c.client_cert = key;
    c
}

/// Runs the handshake; returns the pair.
fn handshake(config: Arc<ServerConfig>, client: ClientConfig) -> Pair {
    let mut p = Pair::new(config, client);
    p.run();
    p
}

/// The alert the server ended with, as sent and as the client got it.
fn server_alert(p: &mut Pair) -> AlertDescription {
    let err = p.failed().cloned().expect("the server failed");
    let alert = err.alert().expect("an alert");
    let (_, got, received) = p.client.failure().expect("the client got the alert");
    assert!(received);
    assert_eq!(got, Some(alert));
    alert
}

#[test]
fn the_certificate_request_carries_the_verifiers_schemes_and_cas() {
    // RFC 8446 §4.3.2: "certificate_request_context ... SHALL be zero
    // length unless used for the post-handshake authentication"; "The
    // "signature_algorithms" extension MUST be specified"; certificate
    // authorities from the verifier's root hints
    let v = verifier(true);
    let p = handshake(
        config_with(v.clone()),
        client_with(Some(client_key("client-p256", &[]))),
    );
    let (context, schemes, cas) = p.client.certificate_request.clone().unwrap();
    assert!(context.is_empty());
    assert_eq!(schemes, v.supported_schemes().to_vec());
    let hints: Vec<Vec<u8>> = v
        .root_hint_subjects()
        .iter()
        .map(|d| d.as_bytes().to_vec())
        .collect();
    assert_eq!(cas, hints);
    assert!(!cas.is_empty());
}

#[test]
fn no_verifier_no_certificate_request() {
    let p = connected(
        server_config(),
        client_with(Some(client_key("client-p256", &[]))),
    );
    assert!(p.client.certificate_request.is_none());
    // a verifier that does not offer client authentication
    let v: Arc<dyn ClientCertVerifier> = Arc::new(
        WebPkiClientVerifier::builder(vec![cert("root-p256")], provider())
            .never_request()
            .build()
            .unwrap(),
    );
    let mut p = connected(config_with(v), ClientConfig::new());
    assert!(p.client.certificate_request.is_none());
    assert!(p.conn().peer_certificates().is_none());
}

#[test]
fn every_client_key_type_authenticates() {
    for (name, inter) in [
        ("client-p256", vec![]),
        ("client-p384", vec!["inter-p384"]),
        ("client-ed25519", vec![]),
    ] {
        let key = client_key(name, &inter);
        let mut p = handshake(config_with(verifier(true)), client_with(Some(key.clone())));
        assert!(p.complete(), "{name}: {:?} {:?}", p.events, p.client.state);
        let chain = p
            .conn()
            .peer_certificates()
            .expect("authenticated")
            .to_vec();
        assert_eq!(chain, key.chain().to_vec(), "{name}");
    }
}

#[test]
fn mandatory_authentication_needs_a_certificate() {
    // RFC 8446 §4.4.2.4: "the server MAY at its discretion either continue
    // the handshake without client authentication or abort the handshake
    // with a "certificate_required" alert"
    let mut p = handshake(config_with(verifier(true)), client_with(None));
    assert_eq!(server_alert(&mut p), AlertDescription::CERTIFICATE_REQUIRED);
    assert_eq!(
        p.failed(),
        Some(&Error::Certificate(CertError::CertificateRequired))
    );
}

#[test]
fn optional_authentication_goes_on_without_one() {
    let mut p = handshake(config_with(verifier(false)), client_with(None));
    assert!(p.complete());
    assert!(p.conn().peer_certificates().is_none());
    // an explicitly empty Certificate from a client that has one
    let mut c = client_with(Some(client_key("client-p256", &[])));
    c.misbehave.empty_certificate = true;
    let mut p = handshake(config_with(verifier(false)), c);
    assert!(p.complete());
    assert!(p.conn().peer_certificates().is_none());
}

#[test]
fn a_refused_chain_ends_or_leaves_the_client_unauthenticated() {
    // mandatory: the verifier's alert (unknown_ca for an untrusted root)
    let mut p = handshake(
        config_with(verifier(true)),
        client_with(Some(client_key("client-untrusted", &[]))),
    );
    assert_eq!(server_alert(&mut p), AlertDescription::UNKNOWN_CA);
    // RFC 8446 §4.4.2.4: "If some aspect of the certificate chain was
    // unacceptable ... the server MAY at its discretion either continue the
    // handshake (considering the client unauthenticated) or abort"
    let mut p = handshake(
        config_with(verifier(false)),
        client_with(Some(client_key("client-untrusted", &[]))),
    );
    assert!(p.complete(), "{:?}", p.events);
    assert!(p.conn().peer_certificates().is_none());
    // a chain missing its intermediate
    let mut p = handshake(
        config_with(verifier(true)),
        client_with(Some(client_key("client-p384", &[]))),
    );
    assert_eq!(server_alert(&mut p), AlertDescription::UNKNOWN_CA);
}

#[test]
fn the_wall_clock_decides_validity() {
    // `dtls13::cert`'s TODO: "pass the current time to verify_client_cert";
    // the fixtures are valid from 2026 to 2126
    let config = Arc::new(
        server_builder("server-p256")
            .with_client_cert_verifier(verifier(true))
            .with_time_provider(Arc::new(FixedTime(Duration::from_secs(4_922_899_200 + 1))))
            .build()
            .unwrap(),
    );
    let mut p = handshake(config, client_with(Some(client_key("client-p256", &[]))));
    assert_eq!(server_alert(&mut p), AlertDescription::CERTIFICATE_EXPIRED);
}

#[test]
fn a_bad_certificate_verify_always_ends_the_handshake() {
    // RFC 8446 §4.4.3: "If the verification fails, the receiver MUST
    // terminate the handshake with a "decrypt_error" alert." Even when
    // authentication is optional (docs/DESIGN.md §3.11: never go on after
    // an error of verify_signature)
    for mandatory in [true, false] {
        let mut c = client_with(Some(client_key("client-p256", &[])));
        c.misbehave.bad_certificate_verify = true;
        let mut p = handshake(config_with(verifier(mandatory)), c);
        assert_eq!(
            server_alert(&mut p),
            AlertDescription::DECRYPT_ERROR,
            "mandatory {mandatory}"
        );
    }
    // also after a refused chain that would have left the client
    // unauthenticated
    let mut c = client_with(Some(client_key("client-untrusted", &[])));
    c.misbehave.bad_certificate_verify = true;
    let mut p = handshake(config_with(verifier(false)), c);
    assert_eq!(server_alert(&mut p), AlertDescription::DECRYPT_ERROR);
}

#[test]
fn a_certificate_verify_scheme_that_was_not_offered_or_does_not_fit() {
    // RFC 8446 §4.4.3: "the signature algorithm used in the signature MUST
    // be one of those present in the supported_signature_algorithms field
    // of the "signature_algorithms" extension in the CertificateRequest";
    // `dtls13::cert` maps it to illegal_parameter
    for scheme in [
        SignatureScheme::RSA_PSS_RSAE_SHA256,
        SignatureScheme::ECDSA_SECP384R1_SHA384,
    ] {
        let mut c = client_with(Some(client_key("client-p256", &[])));
        c.misbehave.certificate_verify_scheme = Some(scheme);
        let mut p = handshake(config_with(verifier(true)), c);
        assert_eq!(
            server_alert(&mut p),
            AlertDescription::ILLEGAL_PARAMETER,
            "{scheme:?}"
        );
    }
}

#[test]
fn a_certificate_context_must_be_empty() {
    // RFC 8446 §4.4.2: the context of a Certificate in response to a
    // CertificateRequest is that request's (empty in the main handshake)
    let mut c = client_with(Some(client_key("client-p256", &[])));
    c.misbehave.certificate_context = Some(vec![1, 2, 3]);
    let mut p = handshake(config_with(verifier(true)), c);
    assert_eq!(server_alert(&mut p), AlertDescription::ILLEGAL_PARAMETER);
}

#[test]
fn messages_missing_from_the_clients_flight() {
    // RFC 8446 §4.4.2: "The client MUST send a Certificate message if and
    // only if the server has requested client authentication"; §4.4.3: a
    // CertificateVerify follows a non-empty Certificate. Out of order is
    // unexpected_message (RFC 8446 §4).
    let mut c = client_with(Some(client_key("client-p256", &[])));
    c.misbehave.skip_certificate = true;
    let mut p = handshake(config_with(verifier(false)), c);
    assert_eq!(server_alert(&mut p), AlertDescription::UNEXPECTED_MESSAGE);
    let mut c = client_with(Some(client_key("client-p256", &[])));
    c.misbehave.skip_certificate_verify = true;
    let mut p = handshake(config_with(verifier(false)), c);
    assert_eq!(server_alert(&mut p), AlertDescription::UNEXPECTED_MESSAGE);
}

#[test]
fn the_client_flight_with_a_certificate_survives_loss() {
    // the three messages are one flight: a lost record is resent by the
    // client and the server acknowledges the whole flight
    let mut p = Pair::new(
        config_with(verifier(true)),
        client_with(Some(client_key("client-p384", &["inter-p384"]))),
    );
    let fin = p.until_final_flight();
    assert!(!fin.is_empty());
    // lose it once; the client's timer resends
    p.now += Duration::from_secs(1);
    p.advance(Duration::ZERO);
    p.run();
    assert!(p.complete());
    assert!(p.client.is_done());
    assert!(p.conn().peer_certificates().is_some());
}

#[test]
fn a_client_certificate_counts_against_memory_and_message_limits() {
    // docs/DESIGN.md §5.4: the client's Certificate is the one large
    // message (16 KiB by default); the chain is kept for
    // peer_certificates
    let mut p = handshake(
        config_with(verifier(true)),
        client_with(Some(client_key("client-p384", &["inter-p384"]))),
    );
    assert!(p.complete());
    let chain_len: usize = p
        .conn()
        .peer_certificates()
        .unwrap()
        .iter()
        .map(|c| c.as_ref().len())
        .sum();
    assert!(p.conn().memory_usage() >= chain_len);
    let _: Vec<CertificateDer<'static>> = p.conn().peer_certificates().unwrap().to_vec();
}

/// A verifier that does not "offer" client authentication but makes it
/// mandatory.
#[derive(Debug)]
struct MandatoryNoOffer(Arc<dyn ClientCertVerifier>);

impl ClientCertVerifier for MandatoryNoOffer {
    fn offer_client_auth(&self) -> bool {
        false
    }
    fn client_auth_mandatory(&self) -> bool {
        true
    }
    fn root_hint_subjects(&self) -> &[dtls13::cert::DistinguishedNameBuf] {
        self.0.root_hint_subjects()
    }
    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: dtls13::cert::pki_types::UnixTime,
    ) -> Result<dtls13::cert::ClientCertVerified, CertError> {
        self.0.verify_client_cert(end_entity, intermediates, now)
    }
    fn verify_signature(
        &self,
        version: dtls13::codec::DtlsVersion,
        message: &[u8],
        end_entity: &CertificateDer<'_>,
        scheme: SignatureScheme,
        signature: &[u8],
    ) -> Result<(), CertError> {
        self.0
            .verify_signature(version, message, end_entity, scheme, signature)
    }
    fn supported_schemes(&self) -> &[SignatureScheme] {
        self.0.supported_schemes()
    }
}

#[test]
fn a_mandatory_verifier_is_always_asked() {
    // offer_client_auth() false with client_auth_mandatory() true must not
    // let a client complete unauthenticated: the certificate is asked for
    let v: Arc<dyn ClientCertVerifier> = Arc::new(MandatoryNoOffer(verifier(true)));
    let mut p = handshake(config_with(v.clone()), client_with(None));
    assert!(p.client.certificate_request.is_some());
    assert_eq!(server_alert(&mut p), AlertDescription::CERTIFICATE_REQUIRED);
    let mut p = handshake(
        config_with(v),
        client_with(Some(client_key("client-p256", &[]))),
    );
    assert!(p.complete());
    assert!(p.conn().peer_certificates().is_some());
}
