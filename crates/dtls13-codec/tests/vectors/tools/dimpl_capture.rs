// Drives a dimpl client against a dimpl server in memory and saves every
// datagram, so the codec can be tested against an independent implementation.
use std::sync::Arc;
use std::time::Instant;
use dimpl::{Config, Dtls, DtlsCertificate, Output};

fn cert() -> DtlsCertificate {
    DtlsCertificate {
        certificate: std::fs::read("cert.der").unwrap(),
        private_key: std::fs::read("key.der").unwrap(),
    }
}

fn drain(d: &mut Dtls, out: &mut Vec<Vec<u8>>) {
    let mut buf = vec![0u8; 4096];
    loop {
        match d.poll_output(&mut buf) {
            Output::Packet(p) => out.push(p.to_vec()),
            Output::Timeout(_) => break,
            _ => {}
        }
    }
}

fn run(name: &str, mut client: Dtls, mut server: Dtls) {
    client.set_active(true);
    let _ = client.handle_timeout(Instant::now());
    let _ = server.handle_timeout(Instant::now());
    let mut n = 0;
    let mut to_server = Vec::new();
    let mut to_client = Vec::new();
    for _round in 0..6 {
        drain(&mut client, &mut to_server);
        for p in to_server.drain(..) {
            std::fs::write(format!("out/{name}-{n:02}-c2s.bin"), &p).unwrap();
            n += 1;
            let _ = server.handle_packet(&p);
        }
        drain(&mut server, &mut to_client);
        for p in to_client.drain(..) {
            std::fs::write(format!("out/{name}-{n:02}-s2c.bin"), &p).unwrap();
            n += 1;
            let _ = client.handle_packet(&p);
        }
    }
}

fn main() {
    std::fs::create_dir_all("out").unwrap();
    let cfg = Arc::new(Config::default());
    let now = Instant::now();
    run("dimpl-dtls13", Dtls::new_13(cfg.clone(), cert(), now), Dtls::new_13(cfg.clone(), cert(), now));
    let _ = std::panic::catch_unwind(|| ());
    run("dimpl-auto", Dtls::new_auto(cfg.clone(), cert(), now), Dtls::new_12(cfg.clone(), cert(), now));
    let c = cfg.clone();
    let _ = std::panic::catch_unwind(move || run("dimpl-dtls12", Dtls::new_12(c.clone(), cert(), now), Dtls::new_12(c.clone(), cert(), now)));
}
