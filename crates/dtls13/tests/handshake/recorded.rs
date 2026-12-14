//! The recorded OpenSSL 4.1.1 handshakes (`tests/vectors/openssl/`, made
//! by `openssl.rs` in the interop workflow) replayed against the server:
//! the same calls with the same times, OpenSSL's datagrams fed back as
//! they were, and every datagram the server sends compared byte for byte
//! with the recording, as are the application data it receives and its
//! events. The server is made deterministic by the harness of
//! `common/interop.rs` (fixed ECDHE keys, a counter for randomness, the
//! recorded ECDSA signatures, a fixed clock and cookie secret).
//!
//! So every `cargo test` checks that the server still completes, byte
//! for byte, the handshakes OpenSSL completed with it: each group, each
//! server key type and suite, both HelloRetryRequest paths, no cookie,
//! client certificates, KeyUpdates both ways, small MTUs and lost
//! datagrams. A deliberate change of what the server sends makes these
//! fail; record them again then (tests/vectors/openssl/README.md).

mod common;

use common::interop::{CASES, Op, Recording, case, replay, replay_with};

fn recordings() -> Vec<(String, Recording)> {
    let dir = format!(
        "{}/tests/handshake/vectors/openssl",
        env!("CARGO_MANIFEST_DIR")
    );
    let mut v: Vec<(String, Recording)> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "txt"))
        .map(|p| {
            let text = std::fs::read_to_string(&p).unwrap();
            (
                p.file_name().unwrap().to_string_lossy().into_owned(),
                Recording::parse(&text),
            )
        })
        .collect();
    v.sort_by(|a, b| a.0.cmp(&b.0));
    v
}

#[test]
fn every_case_is_recorded() {
    let recs = recordings();
    for c in CASES {
        assert!(
            recs.iter().any(|(_, r)| r.case == c.name),
            "no recording of {}",
            c.name
        );
    }
    for (file, r) in &recs {
        assert_eq!(*file, format!("{}.txt", r.case));
        let openssl = r
            .header
            .iter()
            .find(|(k, _)| k == "openssl")
            .map(|(_, v)| v.as_str());
        assert!(
            openssl.is_some_and(|v| v.starts_with("OpenSSL 4.1")),
            "{file}: {openssl:?}"
        );
    }
}

#[test]
fn recorded_openssl_handshakes_replay_byte_for_byte() {
    for (file, rec) in recordings() {
        // the DTLS 1.2 recordings need the `dtls12` feature
        if !cfg!(feature = "dtls12") && rec.case.starts_with("dtls12_") {
            continue;
        }
        let c = case(&rec.case);
        let s = replay(&rec);
        // and what the case is about
        s.check(c);
        let lost = rec
            .ops
            .iter()
            .filter(|o| matches!(o, Op::LostIn(..) | Op::LostOut(_)))
            .count();
        assert_eq!(
            lost > 0,
            c.loss_seed.is_some() || !c.drops.is_empty(),
            "{file}: {lost} lost"
        );
    }
}

#[test]
fn recorded_handshakes_replay_through_validate_and_build() {
    // Acceptor::validate followed by ValidatedHello::build gives the same
    // datagrams, byte for byte, as Acceptor::accept: every recording (each
    // group, the HelloRetryRequest and HelloVerifyRequest paths, no cookie,
    // fragmented hellos through the pool, client certificates, loss)
    // replays through them
    for (_, rec) in recordings() {
        if !cfg!(feature = "dtls12") && rec.case.starts_with("dtls12_") {
            continue;
        }
        let s = replay_with(&rec, true);
        s.check(case(&rec.case));
        assert!(s.built >= 1, "{}: nothing validated", rec.case);
    }
}

#[test]
fn a_changed_client_datagram_breaks_the_replay() {
    // the replay really depends on the recorded bytes: flip one bit of
    // the client's final flight and the handshake does not complete
    let rec = recordings()
        .into_iter()
        .find(|(_, r)| r.case == "x25519_p256")
        .unwrap()
        .1;
    let mut changed = rec.clone();
    let finished = changed
        .ops
        .iter_mut()
        .filter_map(|o| match o {
            Op::In(_, d) => Some(d),
            _ => None,
        })
        .nth(2)
        .unwrap();
    let last = finished.len() - 1;
    finished[last] ^= 1;
    let r = std::panic::catch_unwind(|| replay(&changed));
    assert!(r.is_err(), "a changed datagram replayed");
}

#[test]
fn openssl_offers_x25519mlkem768_by_default() {
    // docs/DESIGN.md §12 asked whether OpenSSL 4.1 offers X25519MLKEM768
    // in DTLS 1.3 by default: its default ClientHello lists it first and
    // carries a share for it and one for X25519 (the server, without the
    // hybrid group configured, takes X25519 without a HelloRetryRequest
    // for the group)
    use dtls13::codec::{ClientHello, Decode, Extension, ExtensionType, NamedGroup};
    let rec = recordings()
        .into_iter()
        .find(|(_, r)| r.case == "defaults")
        .unwrap()
        .1;
    let Some(Op::In(_, ch1)) = rec.ops.first() else {
        panic!()
    };
    let (_, _, t, body) = common::plain_handshake(ch1).unwrap();
    assert_eq!(t, dtls13::codec::HandshakeType::CLIENT_HELLO);
    let ch = ClientHello::decode_exact(&body).unwrap();
    let groups = match ch.extensions().get(ExtensionType::SUPPORTED_GROUPS) {
        Some(Extension::SupportedGroups(g)) => g.iter().collect::<Vec<_>>(),
        other => panic!("{other:?}"),
    };
    assert_eq!(groups.first(), Some(&NamedGroup::X25519_MLKEM768));
    let shares = match ch.extensions().get(ExtensionType::KEY_SHARE) {
        Some(Extension::KeyShareClient(s)) => s.iter().map(|e| e.group).collect::<Vec<_>>(),
        other => panic!("{other:?}"),
    };
    assert_eq!(shares, [NamedGroup::X25519_MLKEM768, NamedGroup::X25519]);
}
