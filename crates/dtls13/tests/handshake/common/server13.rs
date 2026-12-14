//! A scripted DTLS 1.3 server for the client's negative tests, built from
//! the same crates as the library: it answers one ClientHello with a
//! HelloRetryRequest or a ServerHello and the rest of the flight, each
//! message in its own record and datagram, and lets the test change any
//! message before it enters the transcript (so the CertificateVerify and
//! Finished stay consistent with what was sent unless the test breaks
//! them). Afterwards it seals and opens records with the connection's
//! keys. No retransmissions, no reassembly: the tests drive it by hand.
#![allow(dead_code)]

use std::sync::Arc;

use dtls13::cert::{CertifiedKey, Side as CertSide};
use dtls13::codec::{
    CipherSuite, ClientHello, ContentType, Decode, DtlsVersion, Encode, EncryptedExtensions,
    Extension, ExtensionType, Extensions, Finished, HELLO_RETRY_REQUEST_RANDOM, HandshakeFragment,
    HandshakeType, KeyShareEntry, NamedGroup, ProtocolVersion, RecordNumber, ServerHello,
};
use dtls13::crypto::CryptoProvider;
use dtls13::keys::{
    EPOCH_HANDSHAKE, HandshakeSchedule, KeySchedule, LabelPrefix, Side, TrafficSecret, Transcript,
};
use dtls13::record::{DatagramCursor, RecordConfig, RecordLayer13, SealOptions};

use super::client::plaintext;

/// A message the scripted server is about to send: the test may change
/// its type, body or drop it (`skip`).
pub struct Out {
    pub msg_type: HandshakeType,
    pub body: Vec<u8>,
    pub skip: bool,
}

pub type Edit<'a> = &'a mut dyn FnMut(&mut Out);

/// What the scripted server does.
pub struct Script {
    pub suite: CipherSuite,
    pub key: Arc<CertifiedKey>,
    /// A HelloRetryRequest first: its cookie and requested group.
    pub hrr: Option<(Option<Vec<u8>>, Option<NamedGroup>)>,
    /// The EncryptedExtensions' extensions.
    pub ee: Vec<(u16, Vec<u8>)>,
    /// A CertificateRequest body (sent after EncryptedExtensions).
    pub certificate_request: Option<Vec<u8>>,
}

impl Script {
    pub fn new(key: Arc<CertifiedKey>) -> Self {
        Self {
            suite: CipherSuite::TLS_AES_128_GCM_SHA256,
            key,
            hrr: None,
            ee: Vec::new(),
            certificate_request: None,
        }
    }
}

/// The scripted server's connection state.
pub struct ScriptServer {
    provider: Arc<dyn CryptoProvider>,
    pub script: Script,
    pub record: RecordLayer13,
    transcript: Option<Transcript>,
    schedule: Option<HandshakeSchedule>,
    pub server_hs: Option<TrafficSecret>,
    pub client_hs: Option<TrafficSecret>,
    pub server_app: Option<TrafficSecret>,
    pub client_app: Option<TrafficSecret>,
    /// The server's next message_seq.
    pub message_seq: u16,
    /// The server's next epoch-0 record number.
    pub plain_seq: u64,
    pub sent_hrr: bool,
    hrr_body: Option<Vec<u8>>,
    ch1: Option<Vec<u8>>,
}

/// The ClientHello body in a datagram (the first handshake fragment of
/// its first record; the tests use an MTU that keeps it whole).
pub fn client_hello_of(datagram: &[u8]) -> Vec<u8> {
    let (_, _, _, frag) = super::plain_records(datagram)
        .into_iter()
        .find(|(ct, ..)| *ct == ContentType::HANDSHAKE)
        .expect("no handshake record");
    let f = dtls13::codec::handshake_fragments(&frag)
        .next()
        .unwrap()
        .unwrap();
    assert_eq!(f.msg_type, HandshakeType::CLIENT_HELLO);
    assert_eq!(f.fragment.len() as u32, f.length, "fragmented ClientHello");
    f.fragment.to_vec()
}

impl ScriptServer {
    pub fn new(provider: Arc<dyn CryptoProvider>, script: Script) -> Self {
        let suite = provider.tls13_suite(script.suite).unwrap();
        Self {
            record: RecordLayer13::new(suite, RecordConfig::default()).unwrap(),
            provider,
            script,
            transcript: None,
            schedule: None,
            server_hs: None,
            client_hs: None,
            server_app: None,
            client_app: None,
            message_seq: 0,
            plain_seq: 0,
            sent_hrr: false,
            hrr_body: None,
            ch1: None,
        }
    }

    /// One unprotected handshake record (datagram) with a whole message.
    pub fn plain_message(&mut self, t: HandshakeType, seq: u16, body: &[u8]) -> Vec<u8> {
        let frag = HandshakeFragment::unfragmented(t, seq, body)
            .encode_to_vec()
            .unwrap();
        let mut out = vec![0u8; frag.len() + 32];
        let n = plaintext(ContentType::HANDSHAKE, self.plain_seq, &frag, &mut out);
        self.plain_seq += 1;
        out.truncate(n);
        out
    }

    /// One protected record (datagram) in `epoch`.
    pub fn seal(&mut self, epoch: u64, ct: ContentType, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; payload.len() + 64];
        let s = self
            .record
            .seal(epoch, ct, payload, &SealOptions::default(), &mut out)
            .unwrap();
        out.truncate(s.len);
        out
    }

    /// A whole handshake message in one protected record of `epoch`, with
    /// the next message_seq.
    pub fn seal_message(&mut self, epoch: u64, t: HandshakeType, body: &[u8]) -> Vec<u8> {
        let seq = self.message_seq;
        self.message_seq += 1;
        let frag = HandshakeFragment::unfragmented(t, seq, body)
            .encode_to_vec()
            .unwrap();
        self.seal(epoch, ContentType::HANDSHAKE, &frag)
    }

    /// Opens the client's records: content type, record number, payload.
    pub fn open(&mut self, datagram: &[u8]) -> Vec<(ContentType, RecordNumber, Vec<u8>)> {
        let mut d = datagram.to_vec();
        let mut cursor = DatagramCursor::new();
        let mut v = Vec::new();
        while let Some(r) = self.record.open_next(&mut d, &mut cursor) {
            if let Ok(o) = r {
                v.push((
                    o.content_type,
                    RecordNumber {
                        epoch: o.epoch,
                        sequence_number: o.seq,
                    },
                    d[o.plaintext.clone()].to_vec(),
                ));
            }
        }
        v
    }

    /// The answer to a ClientHello: a HelloRetryRequest (first time, if
    /// scripted) or the whole flight, as datagrams. `edit` sees every
    /// message before it is sent and hashed.
    pub fn answer(&mut self, ch: &[u8], edit: Edit<'_>) -> Vec<Vec<u8>> {
        let hello = ClientHello::decode_exact(ch).unwrap();
        if let Some((cookie, group)) = self.script.hrr.clone()
            && !self.sent_hrr
        {
            self.sent_hrr = true;
            self.ch1 = Some(ch.to_vec());
            let mut items = vec![Extension::SelectedVersion(ProtocolVersion::DTLS1_3)];
            if let Some(g) = group {
                items.push(Extension::KeyShareHelloRetryRequest(g));
            }
            if let Some(c) = &cookie {
                items.push(Extension::Cookie(c));
            }
            let body = ServerHello {
                legacy_version: ProtocolVersion::DTLS1_2,
                random: HELLO_RETRY_REQUEST_RANDOM,
                legacy_session_id_echo: &[],
                cipher_suite: self.script.suite,
                legacy_compression_method: 0,
                extensions: Some(Extensions::new(&items)),
            }
            .encode_to_vec()
            .unwrap();
            let mut out = Out {
                msg_type: HandshakeType::SERVER_HELLO,
                body,
                skip: false,
            };
            edit(&mut out);
            self.hrr_body = Some(out.body.clone());
            let seq = self.message_seq;
            self.message_seq += 1;
            return vec![self.plain_message(out.msg_type, seq, &out.body)];
        }
        let suite = self.provider.tls13_suite(self.script.suite).unwrap();
        let Some(Extension::KeyShareClient(shares)) =
            hello.extensions().get(ExtensionType::KEY_SHARE)
        else {
            panic!("no key share");
        };
        let share = shares.iter().next().expect("an empty key_share");
        let group = self.provider.kx_group(share.group).unwrap();
        let (server_share, shared) = group.accept(share.key_exchange).unwrap().into_parts();
        let mut t = Transcript::new(suite);
        if let (Some(ch1), Some(hrr)) = (&self.ch1, &self.hrr_body) {
            t.add(HandshakeType::CLIENT_HELLO, ch1).unwrap();
            t.add_hello_retry_request(hrr).unwrap();
        }
        t.add(HandshakeType::CLIENT_HELLO, ch).unwrap();
        let mut random = [0u8; 32];
        self.provider.fill_random(&mut random).unwrap();
        let sh = ServerHello {
            legacy_version: ProtocolVersion::DTLS1_2,
            random,
            legacy_session_id_echo: &[],
            cipher_suite: self.script.suite,
            legacy_compression_method: 0,
            extensions: Some(Extensions::new(&[
                Extension::SelectedVersion(ProtocolVersion::DTLS1_3),
                Extension::KeyShareServer(KeyShareEntry {
                    group: share.group,
                    key_exchange: &server_share,
                }),
            ])),
        }
        .encode_to_vec()
        .unwrap();
        let mut out = Out {
            msg_type: HandshakeType::SERVER_HELLO,
            body: sh,
            skip: false,
        };
        edit(&mut out);
        let mut datagrams = Vec::new();
        let seq = self.message_seq;
        self.message_seq += 1;
        if !out.skip {
            t.add(out.msg_type, &out.body).unwrap();
            datagrams.push(self.plain_message(out.msg_type, seq, &out.body));
        }
        let (schedule, secrets) = KeySchedule::new(suite, LabelPrefix::DTLS13)
            .unwrap()
            .into_handshake(&shared, &t.current())
            .unwrap();
        let (mut server_hs, client_hs) = secrets.into_write_read(Side::Server);
        let mut record = RecordLayer13::new(suite, RecordConfig::default()).unwrap();
        record.advance_write_seq(0, self.plain_seq).unwrap();
        record
            .install_write(server_hs.write_keys().unwrap())
            .unwrap();
        record.install_read(client_hs.read_keys().unwrap()).unwrap();
        self.record = record;

        // EncryptedExtensions, CertificateRequest, Certificate
        let ee_items: Vec<Extension<'_>> = self
            .script
            .ee
            .iter()
            .map(|(t, d)| Extension::Unknown {
                ext_type: ExtensionType(*t),
                data: d,
            })
            .collect();
        let ee = EncryptedExtensions {
            extensions: Extensions::new(&ee_items),
        }
        .encode_to_vec()
        .unwrap_or_else(|_| raw_extensions(&self.script.ee));
        let mut msgs = vec![(HandshakeType::ENCRYPTED_EXTENSIONS, ee)];
        if let Some(cr) = &self.script.certificate_request {
            msgs.push((HandshakeType::CERTIFICATE_REQUEST, cr.clone()));
        }
        msgs.push((
            HandshakeType::CERTIFICATE,
            self.script
                .key
                .certificate_body(DtlsVersion::Dtls13)
                .to_vec(),
        ));
        for (mt, body) in msgs {
            let mut out = Out {
                msg_type: mt,
                body,
                skip: false,
            };
            edit(&mut out);
            if out.skip {
                continue;
            }
            t.add(out.msg_type, &out.body).unwrap();
            datagrams.push(self.seal_message(EPOCH_HANDSHAKE, out.msg_type, &out.body));
        }
        // CertificateVerify and Finished over what was sent
        let (scheme, sig) = self
            .script
            .key
            .sign_certificate_verify(CertSide::Server, t.current().as_bytes())
            .unwrap();
        let cv = dtls13::codec::CertificateVerify {
            algorithm: scheme,
            signature: &sig,
        }
        .encode_to_vec()
        .unwrap();
        let mut out = Out {
            msg_type: HandshakeType::CERTIFICATE_VERIFY,
            body: cv,
            skip: false,
        };
        edit(&mut out);
        if !out.skip {
            t.add(out.msg_type, &out.body).unwrap();
            datagrams.push(self.seal_message(EPOCH_HANDSHAKE, out.msg_type, &out.body));
        }
        let fin = Finished {
            verify_data: server_hs
                .finished_verify_data(&t.current())
                .unwrap()
                .as_bytes(),
        }
        .encode_to_vec()
        .unwrap();
        let mut out = Out {
            msg_type: HandshakeType::FINISHED,
            body: fin,
            skip: false,
        };
        edit(&mut out);
        if !out.skip {
            t.add(out.msg_type, &out.body).unwrap();
            datagrams.push(self.seal_message(EPOCH_HANDSHAKE, out.msg_type, &out.body));
        }
        self.transcript = Some(t);
        self.schedule = Some(schedule);
        self.server_hs = Some(server_hs);
        self.client_hs = Some(client_hs);
        datagrams
    }

    /// The application keys (after the flight): installs the server's
    /// epoch-3 write keys and the client's epoch-3 read keys, as a server
    /// does once the client's Finished verified.
    pub fn go_application(&mut self) {
        let t = self.transcript.as_ref().unwrap();
        let (app, _) = self
            .schedule
            .take()
            .unwrap()
            .into_application(&t.current())
            .unwrap();
        let (mut server_app, client_app) = app.into_write_read(Side::Server);
        self.record
            .install_read(client_app.read_keys().unwrap())
            .unwrap();
        self.record
            .install_write(server_app.write_keys().unwrap())
            .unwrap();
        self.server_app = Some(server_app);
        self.client_app = Some(client_app);
    }

    /// An ACK of `records` in `epoch`.
    pub fn ack(&mut self, epoch: u64, records: &[RecordNumber]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend(((records.len() * 16) as u16).to_be_bytes());
        for r in records {
            body.extend(r.epoch.to_be_bytes());
            body.extend(r.sequence_number.to_be_bytes());
        }
        self.seal(epoch, ContentType::ACK, &body)
    }
}

/// An EncryptedExtensions body with raw extensions (for ones the codec
/// would not encode in it).
pub fn raw_extensions(ext: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let mut inner = Vec::new();
    for (t, d) in ext {
        inner.extend(t.to_be_bytes());
        inner.extend((d.len() as u16).to_be_bytes());
        inner.extend(d);
    }
    let mut v = (inner.len() as u16).to_be_bytes().to_vec();
    v.extend(inner);
    v
}
