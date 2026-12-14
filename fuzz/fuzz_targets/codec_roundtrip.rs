//! Decode, re-encode, compare: every input that decodes must be in canonical
//! form (docs/DESIGN.md §9.3).
#![no_main]

use dtls13::codec::*;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let [t, v, body @ ..] = data else { return };
    let version = if v & 1 == 0 {
        DtlsVersion::Dtls12
    } else {
        DtlsVersion::Dtls13
    };
    if let Ok(m) = HandshakeMessage::decode(version, HandshakeType(*t), body, Limits::default()) {
        assert_eq!(m.encode_to_vec().unwrap(), body);
    }
    let mut out = Vec::new();
    let mut ok = true;
    for rec in records(data) {
        match rec {
            Ok(r) => out.extend(r.encode_to_vec().unwrap()),
            Err(_) => {
                ok = false;
                break;
            }
        }
    }
    if ok {
        assert_eq!(out, data);
    }
});
