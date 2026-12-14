//! A ClientHello body, with every extension walked and the helpers the
//! acceptor uses for routing (docs/DESIGN.md §9.3).
#![no_main]

use dtls13::codec::*;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(ch) = ClientHello::decode_exact(data) else {
        return;
    };
    for e in ch.extensions().iter() {
        let _ = e.ext_type();
        if let Extension::KeyShareClient(l) = e {
            for s in l.iter() {
                let _ = s.client_len_ok();
            }
        }
    }
    let _ = (
        ch.server_name(),
        ch.offers_dtls13(),
        ch.key_shares().map(|l| l.len()),
    );
    let _ = ch.cipher_suites.iter().count();
});
