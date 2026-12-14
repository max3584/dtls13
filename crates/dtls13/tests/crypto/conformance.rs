//! The provider conformance suite against the aws-lc-rs provider, one test
//! per check so that a failure names the check.

use dtls13::crypto::aws_lc_rs::PROVIDER;
use dtls13::crypto::conformance::{self, CHECKS};

fn run(name: &str) -> usize {
    let (_, check) = CHECKS
        .iter()
        .find(|(n, _)| *n == name)
        .expect("no such check");
    match check(&PROVIDER) {
        Ok(cases) => cases,
        Err(f) => panic!("{f}"),
    }
}

macro_rules! checks {
    ($($name:ident),* $(,)?) => {
        $(
            #[test]
            fn $name() {
                let cases = run(stringify!($name));
                assert!(cases > 0, "{} ran no cases", stringify!($name));
            }
        )*

        #[test]
        fn every_check_has_a_test() {
            let tested = [$(stringify!($name)),*];
            for (name, _) in CHECKS {
                assert!(tested.contains(name), "check {name} has no test");
            }
            assert_eq!(tested.len(), CHECKS.len());
        }
    };
}

checks!(
    suites,
    hash_kat,
    hash_incremental,
    hmac_kat,
    hkdf_kat,
    hkdf_limits,
    aead_kat,
    aead_tamper,
    aead_bounds,
    sn_mask_kat,
    sn_mask_bounds,
    random,
    ct_eq,
    kx_agreement,
    kx_bad_lengths,
    ecdhe_invalid_points,
    x25519_low_order,
    mlkem,
    mlkem_key_check,
    hybrid_layout,
    hybrid_invalid,
    signature_verify_kat,
    signature_verify_rules,
    ed25519_sign_kat,
    ecdsa_sign,
    signing_key_load,
    debug_redaction,
);

#[test]
fn run_all_reports_every_check() {
    let outcomes = conformance::run_all(&PROVIDER).unwrap_or_else(|f| panic!("{f}"));
    assert_eq!(outcomes.len(), CHECKS.len());
    let total: usize = outcomes.iter().map(|o| o.cases).sum();
    eprintln!("conformance: {} checks, {total} cases", outcomes.len());
    for o in &outcomes {
        eprintln!("  {:24} {}", o.name, o.cases);
    }
}
