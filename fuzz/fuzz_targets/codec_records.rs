//! A datagram into `records()`, and each record body into the decoder that
//! matches its content type (docs/DESIGN.md §9.3).
#![no_main]

use dtls13::codec::*;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    for cid_len in [0, 4] {
        for rec in Records::with_cid_len(data, cid_len) {
            let Ok(rec) = rec else { break };
            assert_eq!(rec.encode_to_vec().unwrap().len(), rec.wire_len());
            let RawRecord::Plaintext(p) = rec else {
                continue;
            };
            match p.content_type {
                ContentType::HANDSHAKE => {
                    for f in handshake_fragments(p.fragment) {
                        let Ok(f) = f else { break };
                        assert!(f.fragment_end() <= u64::from(f.length));
                        if f.is_complete() {
                            for v in [DtlsVersion::Dtls12, DtlsVersion::Dtls13] {
                                let _ = HandshakeMessage::decode(
                                    v,
                                    f.msg_type,
                                    f.fragment,
                                    Limits::default(),
                                );
                            }
                        }
                    }
                }
                ContentType::ALERT => {
                    let _ = Alert::decode_exact(p.fragment);
                }
                ContentType::ACK => {
                    if let Ok(a) = Ack::decode_exact(p.fragment) {
                        let _ = a.record_numbers.iter().count();
                    }
                }
                _ => {}
            }
        }
    }
    let _ = InnerPlaintext::decode(data);
});
