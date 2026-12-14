//! Property tests: encode/decode round trips for every type, canonical
//! encoding, and decoding never panics on arbitrary or mutated input.
//!
//! Strategies build values with `'static` borrows by leaking small buffers,
//! which is fine in a test process.

use dtls13::codec::*;
use proptest::collection::vec;
use proptest::prelude::*;
use proptest::sample::subsequence;

fn leak<T>(v: Vec<T>) -> &'static [T] {
    Box::leak(v.into_boxed_slice())
}

/// Bytes of a length in `lo..=hi`, with the two ends chosen often: the
/// boundaries of each vector are covered on every run (design §9.1).
fn bytes(lo: usize, hi: usize) -> impl Strategy<Value = &'static [u8]> {
    let len = prop_oneof![1 => Just(lo), 1 => Just(hi), 4 => lo..=hi];
    (len, any::<u8>())
        .prop_map(|(n, b)| leak(vec![b; n]))
        .boxed()
        .prop_union(vec(any::<u8>(), lo..=hi).prop_map(leak).boxed())
}

fn list<T: Copy + core::fmt::Debug + Decode<'static> + 'static>(
    s: impl Strategy<Value = T>,
    lo: usize,
    hi: usize,
) -> impl Strategy<Value = List<'static, T>> {
    vec(s, lo..=hi).prop_map(|v| List::from_items(leak(v)))
}

/// Round trip: encode, decode the bytes exactly, compare, re-encode.
fn check<'a, T>(
    v: &T,
    decode: impl Fn(&'a [u8]) -> Result<T, DecodeError>,
) -> Result<(), TestCaseError>
where
    T: Encode + PartialEq + core::fmt::Debug,
{
    let b: &'a [u8] = leak(
        v.encode_to_vec()
            .map_err(|e| TestCaseError::fail(format!("encode {v:?}: {e}")))?,
    );
    prop_assert_eq!(v.encoded_len().unwrap(), b.len());
    let d = decode(b).map_err(|e| TestCaseError::fail(format!("decode {v:?}: {e}")))?;
    prop_assert_eq!(&d, v);
    prop_assert_eq!(d.encode_to_vec().unwrap(), b);
    Ok(())
}

// ---------------------------------------------------------------------------
// Code points and items.

fn group() -> impl Strategy<Value = NamedGroup> {
    prop_oneof![
        Just(NamedGroup::X25519),
        Just(NamedGroup::SECP256R1),
        Just(NamedGroup::X25519_MLKEM768),
        any::<u16>().prop_map(NamedGroup)
    ]
}

fn key_share_entry() -> impl Strategy<Value = KeyShareEntry<'static>> {
    (group(), bytes(1, 40)).prop_map(|(group, key_exchange)| KeyShareEntry {
        group,
        key_exchange,
    })
}

fn protocol_name() -> impl Strategy<Value = ProtocolName<'static>> {
    bytes(1, 255).prop_map(ProtocolName)
}

fn dn() -> impl Strategy<Value = DistinguishedName<'static>> {
    bytes(1, 20).prop_map(DistinguishedName)
}

/// Extension types this crate never decodes into a typed form.
fn unknown_type() -> impl Strategy<Value = ExtensionType> {
    prop_oneof![
        (0u16..16).prop_map(|i| ExtensionType((i << 12) | 0x0a00 | (i << 4) | 0x0a)),
        Just(ExtensionType::PADDING),
        Just(ExtensionType::PRE_SHARED_KEY),
        Just(ExtensionType::PSK_KEY_EXCHANGE_MODES),
        (0x1000u16..0x2000).prop_map(ExtensionType),
    ]
}

fn unknown_ext() -> impl Strategy<Value = Extension<'static>> {
    (unknown_type(), bytes(0, 2000))
        .prop_map(|(ext_type, data)| Extension::Unknown { ext_type, data })
}

fn server_names() -> impl Strategy<Value = Extension<'static>> {
    (
        subsequence((0u8..=255).collect::<Vec<_>>(), 1..4),
        vec(bytes(1, 20), 4),
    )
        .prop_map(|(types, names)| {
            let v: Vec<_> = types
                .into_iter()
                .zip(names)
                .map(|(name_type, name)| ServerName { name_type, name })
                .collect();
            Extension::ServerName(List::from_items(leak(v)))
        })
}

fn key_shares() -> impl Strategy<Value = Extension<'static>> {
    vec(key_share_entry(), 0..6).prop_map(|v| {
        let mut seen = Vec::new();
        let v: Vec<_> = v
            .into_iter()
            .filter(|e| {
                !seen.contains(&e.group) && {
                    seen.push(e.group);
                    true
                }
            })
            .collect();
        Extension::KeyShareClient(List::from_items(leak(v)))
    })
}

fn sig_list() -> impl Strategy<Value = List<'static, SignatureScheme>> {
    list(any::<u16>().prop_map(SignatureScheme), 1, 10)
}

fn ext_for(ctx: ExtensionContext) -> BoxedStrategy<Extension<'static>> {
    use ExtensionContext as C;
    let rsl = (64u16..).prop_map(Extension::RecordSizeLimit);
    let alpn = list(protocol_name(), 1, 4).prop_map(Extension::Alpn);
    let groups = list(group(), 1, 8).prop_map(Extension::SupportedGroups);
    let ems = Just(Extension::ExtendedMasterSecret);
    let reneg = bytes(0, 255).prop_map(Extension::RenegotiationInfo);
    let pf = bytes(1, 255).prop_map(Extension::EcPointFormats);
    let cookie = bytes(1, 2000).prop_map(Extension::Cookie);
    let cas = list(dn(), 1, 3).prop_map(Extension::CertificateAuthorities);
    let selected = any::<u16>().prop_map(|v| Extension::SelectedVersion(ProtocolVersion(v)));
    match ctx {
        C::ClientHello => prop_oneof![
            server_names(),
            groups,
            pf,
            sig_list().prop_map(Extension::SignatureAlgorithms),
            sig_list().prop_map(Extension::SignatureAlgorithmsCert),
            alpn,
            ems,
            rsl,
            reneg,
            list(any::<u16>().prop_map(ProtocolVersion), 1, 6)
                .prop_map(Extension::SupportedVersions),
            cookie,
            cas,
            key_shares(),
            unknown_ext(),
        ]
        .boxed(),
        C::ServerHello => prop_oneof![
            Just(Extension::ServerNameAck),
            pf,
            alpn,
            ems,
            rsl,
            reneg,
            selected,
            key_share_entry().prop_map(Extension::KeyShareServer),
            unknown_ext(),
        ]
        .boxed(),
        C::HelloRetryRequest => prop_oneof![
            selected,
            cookie,
            group().prop_map(Extension::KeyShareHelloRetryRequest),
            unknown_ext()
        ]
        .boxed(),
        C::EncryptedExtensions => prop_oneof![
            Just(Extension::ServerNameAck),
            groups,
            alpn,
            rsl,
            unknown_ext()
        ]
        .boxed(),
        C::CertificateRequest => prop_oneof![
            sig_list().prop_map(Extension::SignatureAlgorithms),
            sig_list().prop_map(Extension::SignatureAlgorithmsCert),
            cas,
            unknown_ext(),
        ]
        .boxed(),
        _ => unknown_ext().boxed(),
    }
}

/// A list of extensions for `ctx` with distinct types.
fn ext_vec(
    ctx: ExtensionContext,
    lo: usize,
    hi: usize,
) -> impl Strategy<Value = Vec<Extension<'static>>> {
    vec(ext_for(ctx), lo..=hi).prop_map(|v| {
        let mut seen = Vec::new();
        v.into_iter()
            .filter(|e| {
                !seen.contains(&e.ext_type()) && {
                    seen.push(e.ext_type());
                    true
                }
            })
            .collect()
    })
}

fn exts(ctx: ExtensionContext) -> impl Strategy<Value = Extensions<'static>> {
    ext_vec(ctx, 0, 12).prop_map(|v| Extensions::new(leak(v)))
}

fn opt_exts(ctx: ExtensionContext) -> impl Strategy<Value = Option<Extensions<'static>>> {
    prop_oneof![1 => Just(None), 4 => exts(ctx).prop_map(Some)]
}

const CONTEXTS: [ExtensionContext; 7] = [
    ExtensionContext::ClientHello,
    ExtensionContext::ServerHello,
    ExtensionContext::HelloRetryRequest,
    ExtensionContext::EncryptedExtensions,
    ExtensionContext::Certificate,
    ExtensionContext::CertificateRequest,
    ExtensionContext::NewSessionTicket,
];

// ---------------------------------------------------------------------------
// Messages.

fn client_hello() -> impl Strategy<Value = ClientHello<'static>> {
    (
        any::<u16>(),
        any::<[u8; 32]>(),
        bytes(0, 32),
        bytes(0, 255),
        list(any::<u16>().prop_map(CipherSuite), 1, 20),
        bytes(1, 3),
        opt_exts(ExtensionContext::ClientHello),
    )
        .prop_map(
            |(v, random, sid, cookie, cipher_suites, comp, extensions)| ClientHello {
                legacy_version: ProtocolVersion(v),
                random,
                legacy_session_id: sid,
                cookie,
                cipher_suites,
                compression_methods: comp,
                extensions,
            },
        )
}

fn server_hello() -> impl Strategy<Value = ServerHello<'static>> {
    let random = prop_oneof![any::<[u8; 32]>(), Just(HELLO_RETRY_REQUEST_RANDOM)];
    (
        any::<u16>(),
        random,
        bytes(0, 32),
        any::<u16>(),
        any::<u8>(),
    )
        .prop_flat_map(|(v, random, sid, suite, comp)| {
            let ctx = if random == HELLO_RETRY_REQUEST_RANDOM {
                ExtensionContext::HelloRetryRequest
            } else {
                ExtensionContext::ServerHello
            };
            opt_exts(ctx).prop_map(move |extensions| ServerHello {
                legacy_version: ProtocolVersion(v),
                random,
                legacy_session_id_echo: sid,
                cipher_suite: CipherSuite(suite),
                legacy_compression_method: comp,
                extensions,
            })
        })
}

fn certificate() -> impl Strategy<Value = Certificate<'static>> {
    let entry =
        (bytes(1, 60), exts(ExtensionContext::Certificate)).prop_map(|(cert_data, extensions)| {
            CertificateEntry {
                cert_data,
                extensions,
            }
        });
    (bytes(0, 8), list(entry, 0, 4)).prop_map(|(ctx, certificate_list)| Certificate {
        certificate_request_context: ctx,
        certificate_list,
    })
}

fn certificate_request() -> impl Strategy<Value = CertificateRequest<'static>> {
    (
        bytes(0, 8),
        ext_vec(ExtensionContext::CertificateRequest, 1, 6),
    )
        .prop_map(|(c, e)| CertificateRequest {
            certificate_request_context: c,
            extensions: Extensions::new(leak(e)),
        })
}

fn new_session_ticket() -> impl Strategy<Value = NewSessionTicket<'static>> {
    (
        any::<u32>(),
        any::<u32>(),
        bytes(0, 255),
        bytes(1, 60),
        exts(ExtensionContext::NewSessionTicket),
    )
        .prop_map(
            |(ticket_lifetime, ticket_age_add, ticket_nonce, ticket, extensions)| {
                NewSessionTicket {
                    ticket_lifetime,
                    ticket_age_add,
                    ticket_nonce,
                    ticket,
                    extensions,
                }
            },
        )
}

fn certificate_verify() -> impl Strategy<Value = CertificateVerify<'static>> {
    (any::<u16>(), bytes(0, 80)).prop_map(|(a, signature)| CertificateVerify {
        algorithm: SignatureScheme(a),
        signature,
    })
}

fn record_number() -> impl Strategy<Value = RecordNumber> {
    (any::<u64>(), any::<u64>()).prop_map(|(epoch, sequence_number)| RecordNumber {
        epoch,
        sequence_number,
    })
}

/// Any handshake message with the version it belongs to.
fn handshake_message() -> impl Strategy<Value = (DtlsVersion, HandshakeMessage<'static>)> {
    use DtlsVersion::{Dtls12, Dtls13};
    use HandshakeMessage as M;
    prop_oneof![
        client_hello().prop_map(|m| (Dtls13, M::ClientHello(m))),
        server_hello().prop_map(|m| (Dtls12, M::ServerHello(m))),
        (any::<u16>(), bytes(0, 255)).prop_map(|(v, cookie)| (
            Dtls12,
            M::HelloVerifyRequest(HelloVerifyRequest {
                server_version: ProtocolVersion(v),
                cookie
            })
        )),
        new_session_ticket().prop_map(|m| (Dtls13, M::NewSessionTicket(m))),
        exts(ExtensionContext::EncryptedExtensions).prop_map(|e| (
            Dtls13,
            M::EncryptedExtensions(EncryptedExtensions { extensions: e })
        )),
        certificate().prop_map(|m| (Dtls13, M::Certificate(m))),
        list(bytes(1, 50).prop_map(Asn1Cert), 0, 4).prop_map(|l| (
            Dtls12,
            M::Certificate12(Certificate12 {
                certificate_list: l
            })
        )),
        (group(), bytes(1, 255), certificate_verify()).prop_map(
            |(named_curve, public, signed_params)| (
                Dtls12,
                M::ServerKeyExchange(ServerKeyExchange {
                    params: ServerEcdhParams {
                        named_curve,
                        public
                    },
                    signed_params
                })
            )
        ),
        certificate_request().prop_map(|m| (Dtls13, M::CertificateRequest(m))),
        (bytes(1, 255), sig_list(), list(dn(), 0, 3)).prop_map(|(t, s, c)| (
            Dtls12,
            M::CertificateRequest12(CertificateRequest12 {
                certificate_types: t,
                supported_signature_algorithms: s,
                certificate_authorities: c
            })
        )),
        Just((Dtls12, M::ServerHelloDone)),
        Just((Dtls12, M::HelloRequest)),
        certificate_verify().prop_map(|m| (Dtls13, M::CertificateVerify(m))),
        bytes(1, 255).prop_map(|p| (
            Dtls12,
            M::ClientKeyExchange(ClientKeyExchange { public: p })
        )),
        bytes(0, 48).prop_map(|v| (Dtls13, M::Finished(Finished { verify_data: v }))),
        prop_oneof![
            Just(KeyUpdateRequest::NotRequested),
            Just(KeyUpdateRequest::Requested)
        ]
        .prop_map(|r| (Dtls13, M::KeyUpdate(KeyUpdate { request_update: r }))),
        (
            prop_oneof![Just(5u8), Just(9), Just(10), Just(254), 100u8..=200],
            bytes(0, 20)
        )
            .prop_map(|(t, body)| (
                Dtls13,
                M::Unknown {
                    msg_type: HandshakeType(t),
                    body
                }
            )),
    ]
}

// ---------------------------------------------------------------------------
// Records.

fn raw_record() -> impl Strategy<Value = RawRecord<'static>> {
    let ct = prop_oneof![20u8..=24, Just(26u8)].prop_map(ContentType);
    let plaintext = (
        ct,
        any::<u16>(),
        any::<u16>(),
        0u64..(1 << 48),
        bytes(0, 64),
    )
        .prop_map(|(content_type, v, epoch, seq, fragment)| {
            RawRecord::Plaintext(PlaintextRecord {
                content_type,
                version: ProtocolVersion(v),
                epoch,
                sequence_number: seq,
                fragment,
            })
        });
    let cid12 = (
        any::<u16>(),
        any::<u16>(),
        0u64..(1 << 48),
        bytes(3, 3),
        bytes(0, 64),
    )
        .prop_map(|(v, epoch, seq, cid, body)| {
            RawRecord::Tls12Cid(Tls12CidRecord {
                version: ProtocolVersion(v),
                epoch,
                sequence_number: seq,
                cid,
                body,
            })
        });
    let unified = (
        any::<bool>(),
        any::<bool>(),
        any::<u16>(),
        0u8..4,
        bytes(3, 3),
        bytes(0, 64),
    )
        .prop_map(|(c, s, seq, epoch_low, cid, body)| {
            RawRecord::Unified(UnifiedRecord {
                header: UnifiedHeader {
                    cid: c.then_some(cid),
                    sequence: if s { seq } else { seq & 0xff },
                    sequence_16bit: s,
                    length_present: true,
                    epoch_low,
                },
                body,
            })
        });
    prop_oneof![plaintext, cid12, unified]
}

/// Every decoder, on any input: must return, never panic.
fn decode_everything(data: &[u8]) {
    for cid_len in [0, 3] {
        for r in Records::with_cid_len(data, cid_len) {
            if let Ok(RawRecord::Plaintext(p)) = r {
                for f in handshake_fragments(p.fragment) {
                    let _ = f;
                }
            }
        }
    }
    let _ = InnerPlaintext::decode(data);
    for f in handshake_fragments(data) {
        let _ = f;
    }
    if let Some((&t, body)) = data.split_first() {
        for v in [DtlsVersion::Dtls12, DtlsVersion::Dtls13] {
            if let Ok(m) = HandshakeMessage::decode(v, HandshakeType(t), body, Limits::default()) {
                // Whatever decodes must re-encode to the same bytes.
                assert_eq!(m.encode_to_vec().unwrap(), body);
                // Walking every list must terminate.
                let _ = format!("{m:?}");
            }
        }
    }
    for ctx in CONTEXTS {
        let mut r = Reader::new(data);
        if let Ok(e) = Extensions::decode(&mut r, ctx, 0, 0xffff) {
            let _ = e.iter().count();
        }
    }
    let _ = Alert::decode_exact(data);
    let _ = Ack::decode_exact(data);
}

proptest! {
    #[test]
    fn extension_roundtrip_other_contexts(e in unknown_ext(), ctx in proptest::sample::select(CONTEXTS.to_vec())) {
        check(&e, |b| { let mut r = Reader::new(b); let v = Extension::decode(&mut r, ctx)?; r.finish()?; Ok(v) })?;
    }

    #[test]
    fn extension_roundtrip_client_hello(e in ext_for(ExtensionContext::ClientHello)) {
        check(&e, |b| { let mut r = Reader::new(b); let v = Extension::decode(&mut r, ExtensionContext::ClientHello)?; r.finish()?; Ok(v) })?;
    }

    #[test]
    fn extension_roundtrip_server_hello(e in ext_for(ExtensionContext::ServerHello)) {
        check(&e, |b| { let mut r = Reader::new(b); let v = Extension::decode(&mut r, ExtensionContext::ServerHello)?; r.finish()?; Ok(v) })?;
    }

    #[test]
    fn extension_roundtrip_hello_retry_request(e in ext_for(ExtensionContext::HelloRetryRequest)) {
        check(&e, |b| { let mut r = Reader::new(b); let v = Extension::decode(&mut r, ExtensionContext::HelloRetryRequest)?; r.finish()?; Ok(v) })?;
    }

    #[test]
    fn extension_roundtrip_encrypted_extensions(e in ext_for(ExtensionContext::EncryptedExtensions)) {
        check(&e, |b| { let mut r = Reader::new(b); let v = Extension::decode(&mut r, ExtensionContext::EncryptedExtensions)?; r.finish()?; Ok(v) })?;
    }

    #[test]
    fn extension_roundtrip_certificate_request(e in ext_for(ExtensionContext::CertificateRequest)) {
        check(&e, |b| { let mut r = Reader::new(b); let v = Extension::decode(&mut r, ExtensionContext::CertificateRequest)?; r.finish()?; Ok(v) })?;
    }

    #[test]
    fn client_hello_roundtrip(m in client_hello()) {
        check(&m, ClientHello::decode_exact)?;
    }

    #[test]
    fn server_hello_roundtrip(m in server_hello()) {
        check(&m, ServerHello::decode_exact)?;
        let b = m.encode_to_vec().unwrap();
        prop_assert_eq!(ServerHello::decode_exact(&b).unwrap().is_hello_retry_request(), m.random == HELLO_RETRY_REQUEST_RANDOM);
    }

    #[test]
    fn handshake_message_roundtrip((version, m) in handshake_message()) {
        check(&m, |b| HandshakeMessage::decode(version, m.msg_type(), b, Limits::default()))?;
    }

    #[test]
    fn handshake_fragment_roundtrip(t in any::<u8>(), seq in any::<u16>(), body in bytes(0, 200), cut in any::<(usize, usize)>()) {
        let off = cut.0 % (body.len() + 1);
        let end = off + cut.1 % (body.len() - off + 1);
        let f = HandshakeFragment {
            msg_type: HandshakeType(t),
            length: body.len() as u32,
            message_seq: seq,
            fragment_offset: off as u32,
            fragment: &body[off..end],
        };
        check(&f, HandshakeFragment::decode_exact)?;
        prop_assert_eq!(f.is_complete(), off == 0 && end == body.len());
    }

    #[test]
    fn record_roundtrip(recs in vec(raw_record(), 1..5)) {
        let mut d = Vec::new();
        for r in &recs {
            d.extend(r.encode_to_vec().unwrap());
        }
        let got: Vec<_> = Records::with_cid_len(&d, 3).collect::<Result<_, _>>().unwrap();
        prop_assert_eq!(got, recs);
    }

    #[test]
    fn unified_record_without_length_is_last(body in bytes(0, 64), epoch_low in 0u8..4, seq in any::<u8>()) {
        let rec = UnifiedRecord {
            header: UnifiedHeader { cid: None, sequence: u16::from(seq), sequence_16bit: false, length_present: false, epoch_low },
            body,
        };
        let d = rec.encode_to_vec().unwrap();
        let got: Vec<_> = records(&d).collect::<Result<_, _>>().unwrap();
        prop_assert_eq!(got, vec![RawRecord::Unified(rec)]);
    }

    #[test]
    fn inner_plaintext_roundtrip(content in bytes(0, 64), t in 1u8..=255, padding in 0usize..40) {
        let ip = InnerPlaintext { content, content_type: ContentType(t), padding };
        let b = ip.encode_to_vec().unwrap();
        prop_assert_eq!(InnerPlaintext::decode(&b).unwrap(), ip);
    }

    #[test]
    fn alert_and_ack_roundtrip(level in any::<u8>(), desc in any::<u8>(), nums in vec(record_number(), 0..20)) {
        let a = Alert { level: AlertLevel(level), description: AlertDescription(desc) };
        check(&a, Alert::decode_exact)?;
        let ack = Ack { record_numbers: List::from_items(leak(nums)) };
        check(&ack, Ack::decode_exact)?;
    }

    #[test]
    fn decoding_arbitrary_bytes_never_panics(data in vec(any::<u8>(), 0..600)) {
        decode_everything(&data);
    }

    #[test]
    fn decoding_mutated_messages_never_panics((version, m) in handshake_message(), muts in vec((any::<usize>(), any::<u8>()), 1..4)) {
        let mut b = m.encode_to_vec().unwrap();
        if b.is_empty() {
            return Ok(());
        }
        for (i, v) in muts {
            let n = b.len();
            b[i % n] = v;
        }
        // Canonical encoding: whatever still decodes re-encodes to the same bytes.
        if let Ok(d) = HandshakeMessage::decode(version, m.msg_type(), &b, Limits::default()) {
            prop_assert_eq!(d.encode_to_vec().unwrap(), b.clone());
        }
        let mut with_header = vec![m.msg_type().0];
        with_header.extend(&b);
        decode_everything(&with_header);
    }

    #[test]
    fn truncated_client_hello_always_fails(m in client_hello()) {
        let b = m.encode_to_vec().unwrap();
        let no_ext = match m.extensions {
            Some(e) => {
                let mut w = Writer::counting();
                e.encode(&mut w, ExtensionContext::ClientHello, 0, 0xffff).unwrap();
                b.len() - w.written()
            }
            None => b.len(),
        };
        for n in 0..b.len() {
            let r = ClientHello::decode_exact(&b[..n]);
            if n == no_ext {
                prop_assert!(r.is_ok());
            } else {
                prop_assert_eq!(r.unwrap_err().kind, DecodeErrorKind::Truncated);
            }
        }
    }

    #[test]
    fn extension_order_does_not_matter(v in ext_vec(ExtensionContext::ClientHello, 2, 10), seed in any::<u64>()) {
        let mut shuffled = v.clone();
        let n = shuffled.len();
        for i in 0..n {
            shuffled.swap(i, (seed as usize).wrapping_mul(31).wrapping_add(i * 7) % n);
        }
        let enc = |items: &[Extension<'static>]| {
            let e = Extensions::new(leak(items.to_vec()));
            let mut w = Writer::counting();
            e.encode(&mut w, ExtensionContext::ClientHello, 0, 0xffff).unwrap();
            let mut out = vec![0; w.written()];
            e.encode(&mut Writer::new(&mut out), ExtensionContext::ClientHello, 0, 0xffff).unwrap();
            leak(out)
        };
        let a = Extensions::decode(&mut Reader::new(enc(&v)), ExtensionContext::ClientHello, 0, 0xffff).unwrap();
        let b = Extensions::decode(&mut Reader::new(enc(&shuffled)), ExtensionContext::ClientHello, 0, 0xffff).unwrap();
        for e in &v {
            prop_assert_eq!(a.get(e.ext_type()), Some(*e));
            prop_assert_eq!(b.get(e.ext_type()), Some(*e));
        }
    }

    #[test]
    fn duplicate_extensions_always_fail(v in ext_vec(ExtensionContext::ClientHello, 1, 10), pick in any::<usize>(), at in any::<usize>()) {
        let mut items = v.clone();
        let dup = items[pick % items.len()];
        items.insert(at % (items.len() + 1), dup);
        let mut raw = Vec::new();
        for e in &items {
            raw.extend(e.encode_to_vec().unwrap());
        }
        let mut b = (raw.len() as u16).to_be_bytes().to_vec();
        b.extend(raw);
        let e = Extensions::decode(&mut Reader::new(&b), ExtensionContext::ClientHello, 0, 0xffff).unwrap_err();
        prop_assert_eq!(e.kind, DecodeErrorKind::DuplicateExtension(dup.ext_type().0));
    }

    #[test]
    fn caps_at_the_boundary(n in prop_oneof![Just(0usize), Just(1), Just(15), Just(16), Just(17)],
                            m in prop_oneof![Just(1usize), Just(2), Just(63), Just(64), Just(65)]) {
        // n key shares and m extensions (the key_share one included).
        let ks: Vec<_> = (0..n).map(|g| KeyShareEntry { group: NamedGroup(g as u16 + 1), key_exchange: &[1] }).collect();
        let ks = leak(ks);
        let mut e: Vec<_> = (1..m).map(|t| Extension::Unknown { ext_type: ExtensionType(0x1000 + t as u16), data: &[] }).collect();
        e.push(Extension::KeyShareClient(List::from_items(ks)));
        let c = ClientHello {
            legacy_version: ProtocolVersion::DTLS1_2,
            random: [0; 32],
            legacy_session_id: &[],
            cookie: &[],
            cipher_suites: List::from_items(&[CipherSuite::TLS_AES_128_GCM_SHA256]),
            compression_methods: &[0],
            extensions: Some(Extensions::new(leak(e))),
        };
        let b = c.encode_to_vec().unwrap();
        let r = ClientHello::decode_exact(&b);
        match (n > 16, m > 64) {
            (_, true) => prop_assert_eq!(r.unwrap_err().kind, DecodeErrorKind::LimitExceeded { limit: "max_extensions", max: 64 }),
            (true, false) => prop_assert_eq!(r.unwrap_err().kind, DecodeErrorKind::LimitExceeded { limit: "max_key_shares", max: 16 }),
            (false, false) => prop_assert_eq!(r.unwrap(), c),
        }
        prop_assert_eq!(ClientHello::decode_exact_with(&b, Limits::NONE).unwrap(), c);
    }
}
