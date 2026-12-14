//! Decode a handshake message (or an ACK), rebuild it from caller-supplied
//! items instead of the validated wire bytes, encode that, and compare with
//! the input. This drives the typed encoders (lists, extension blocks with
//! their context checks) with real inputs, not only the byte-copy path.
#![no_main]

use bumpalo::Bump;
use dtls13::codec::*;
use libfuzzer_sys::fuzz_target;

fn list<'b, T: Copy + Decode<'b>>(bump: &'b Bump, l: List<'b, T>) -> List<'b, T> {
    let v: Vec<T> = l.iter().collect();
    List::from_items(bump.alloc_slice_copy(&v))
}

fn ext<'b>(bump: &'b Bump, e: Extension<'b>) -> Extension<'b> {
    match e {
        Extension::ServerName(l) => Extension::ServerName(list(bump, l)),
        Extension::SupportedGroups(l) => Extension::SupportedGroups(list(bump, l)),
        Extension::SignatureAlgorithms(l) => Extension::SignatureAlgorithms(list(bump, l)),
        Extension::SignatureAlgorithmsCert(l) => Extension::SignatureAlgorithmsCert(list(bump, l)),
        Extension::Alpn(l) => Extension::Alpn(list(bump, l)),
        Extension::SupportedVersions(l) => Extension::SupportedVersions(list(bump, l)),
        Extension::CertificateAuthorities(l) => Extension::CertificateAuthorities(list(bump, l)),
        Extension::KeyShareClient(l) => Extension::KeyShareClient(list(bump, l)),
        other => other,
    }
}

fn exts<'b>(bump: &'b Bump, x: Extensions<'b>) -> Extensions<'b> {
    let v: Vec<_> = x.iter().map(|e| ext(bump, e)).collect();
    Extensions::new(bump.alloc_slice_copy(&v))
}

fn rebuild<'b>(bump: &'b Bump, m: HandshakeMessage<'b>) -> HandshakeMessage<'b> {
    use HandshakeMessage as M;
    match m {
        M::ClientHello(mut ch) => {
            ch.cipher_suites = list(bump, ch.cipher_suites);
            ch.extensions = ch.extensions.map(|e| exts(bump, e));
            M::ClientHello(ch)
        }
        M::ServerHello(mut sh) => {
            sh.extensions = sh.extensions.map(|e| exts(bump, e));
            M::ServerHello(sh)
        }
        M::EncryptedExtensions(ee) => M::EncryptedExtensions(EncryptedExtensions {
            extensions: exts(bump, ee.extensions),
        }),
        M::Certificate(mut c) => {
            let entries: Vec<_> = c
                .certificate_list
                .iter()
                .map(|e| CertificateEntry {
                    cert_data: e.cert_data,
                    extensions: exts(bump, e.extensions),
                })
                .collect();
            c.certificate_list = List::from_items(bump.alloc_slice_copy(&entries));
            M::Certificate(c)
        }
        M::Certificate12(c) => M::Certificate12(Certificate12 {
            certificate_list: list(bump, c.certificate_list),
        }),
        M::CertificateRequest(mut cr) => {
            cr.extensions = exts(bump, cr.extensions);
            M::CertificateRequest(cr)
        }
        M::CertificateRequest12(mut cr) => {
            cr.supported_signature_algorithms = list(bump, cr.supported_signature_algorithms);
            cr.certificate_authorities = list(bump, cr.certificate_authorities);
            M::CertificateRequest12(cr)
        }
        M::NewSessionTicket(mut t) => {
            t.extensions = exts(bump, t.extensions);
            M::NewSessionTicket(t)
        }
        other => other,
    }
}

fuzz_target!(|data: &[u8]| {
    let [t, v, body @ ..] = data else { return };
    let bump = Bump::new();
    let version = if v & 1 == 0 {
        DtlsVersion::Dtls12
    } else {
        DtlsVersion::Dtls13
    };
    if let Ok(m) = HandshakeMessage::decode(version, HandshakeType(*t), body, Limits::default()) {
        let r = rebuild(&bump, m);
        assert_eq!(r, m);
        assert_eq!(r.encode_to_vec().unwrap(), body);
        assert_eq!(r.encoded_len().unwrap(), body.len());
    }
    if let Ok(a) = Ack::decode_exact(body) {
        let r = Ack {
            record_numbers: list(&bump, a.record_numbers),
        };
        assert_eq!(r.encode_to_vec().unwrap(), body);
    }
});
