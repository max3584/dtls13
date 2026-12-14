//! Any handshake message body, selected by the first byte (type) and the
//! second (version); also the fragment header walk (docs/DESIGN.md §9.3).
#![no_main]

use dtls13::codec::*;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    for f in handshake_fragments(data) {
        if f.is_err() {
            break;
        }
    }
    let [t, v, body @ ..] = data else { return };
    let version = if v & 1 == 0 {
        DtlsVersion::Dtls12
    } else {
        DtlsVersion::Dtls13
    };
    if let Ok(m) = HandshakeMessage::decode(version, HandshakeType(*t), body, Limits::default()) {
        let _ = format!("{m:?}");
    }
});
