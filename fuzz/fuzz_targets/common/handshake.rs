//! What the handshake targets share: the test clients of dtls13-handshake
//! (its `tests/common/client.rs` and `client12.rs`), a server configuration
//! with a fixture key, and the acceptor.
#![allow(dead_code)]

use std::sync::Arc;
use std::time::Duration;

use dtls13_cert::CertifiedKey;
use dtls13_cert::pki_types::CertificateDer;
use dtls13_cookie::{ClientAddress, CookieConfig, CookieKeys, CookieSecret};
use dtls13_crypto::PrivateKeyDer;
use dtls13_handshake::{Acceptor, CookiePolicy, ServerConfig, TimeProvider};

#[path = "../../../crates/dtls13-handshake/tests/common/client.rs"]
pub mod client;

#[path = "../../../crates/dtls13-handshake/tests/common/client12.rs"]
pub mod client12;

const SERVER_CERT: &[u8] = include_bytes!("../../../crates/dtls13-cert/tests/fixtures/server-p256.der");
const SERVER_KEY: &[u8] = include_bytes!("../../../crates/dtls13-cert/tests/fixtures/server-p256.key.der");

/// 2027-01-01T00:00:00Z.
pub const NOW: Duration = Duration::from_secs(1_798_761_600);

#[derive(Debug)]
pub struct Fixed;

impl TimeProvider for Fixed {
    fn now(&self) -> Duration {
        NOW
    }
}

pub fn config(mtu: usize) -> Arc<ServerConfig> {
    let provider = dtls13_crypto::aws_lc_rs::provider();
    let key = CertifiedKey::from_der(
        vec![CertificateDer::from(SERVER_CERT.to_vec())],
        PrivateKeyDer::Pkcs8(SERVER_KEY),
        &*provider,
    )
    .unwrap();
    Arc::new(
        ServerConfig::builder()
            .with_single_cert(Arc::new(key))
            .with_time_provider(Arc::new(Fixed))
            .with_mtu(mtu)
            .build()
            .unwrap(),
    )
}

pub fn acceptor(config: Arc<ServerConfig>) -> Acceptor {
    let keys = CookieKeys::with_secret(
        dtls13_crypto::aws_lc_rs::provider(),
        CookieConfig::default(),
        &CookieSecret::from_bytes([7; 32]),
        1,
    )
    .unwrap();
    Acceptor::with_config(config, CookiePolicy::Always(keys)).with_time_provider(Arc::new(Fixed))
}

pub fn peer() -> ClientAddress {
    ClientAddress::from(std::net::SocketAddr::from(([192, 0, 2, 1], 40000)))
}
