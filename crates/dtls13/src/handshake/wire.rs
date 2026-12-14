//! Building the server's messages and the acceptor's records.

use crate::codec::{
    Alert, AlertDescription, AlertLevel, CipherSuite, ContentType, Encode, EncodeError, Extension,
    Extensions, HELLO_RETRY_REQUEST_RANDOM, HandshakeFragment, HandshakeType, HelloVerifyRequest,
    NamedGroup, PlaintextRecord, ProtocolVersion, RawRecord, ServerHello, Writer,
    handshake_fragments, records,
};

/// The DTLSPlaintext header: type, version, epoch, sequence number, length.
pub(crate) const PLAINTEXT_HEADER_LEN: usize = 13;

/// Writes the body of a HelloRetryRequest (a ServerHello with the special
/// random, RFC 8446 §4.1.4; DTLS: RFC 9147 §5.4) into `out`.
///
/// It is a function of its arguments only, so that a stateless server
/// rebuilds the same bytes from the cookie for the transcript (RFC 9147
/// §5.1: "the complete HelloRetryRequest contents are needed"):
/// `legacy_version` DTLS 1.2, an empty `legacy_session_id_echo` (RFC
/// 9147 §5: "DTLS servers MUST NOT echo the "legacy_session_id" value
/// from the client"), then supported_versions, key_share (when a group is
/// requested) and cookie, in that order.
pub(crate) fn hello_retry_request(
    suite: CipherSuite,
    selected_group: Option<NamedGroup>,
    cookie: &[u8],
    out: &mut [u8],
) -> Result<usize, EncodeError> {
    let version = Extension::SelectedVersion(ProtocolVersion::DTLS1_3);
    let cookie = Extension::Cookie(cookie);
    let with_group;
    let without_group;
    let items: &[Extension<'_>] = match selected_group {
        Some(g) => {
            with_group = [version, Extension::KeyShareHelloRetryRequest(g), cookie];
            &with_group
        }
        None => {
            without_group = [version, cookie];
            &without_group
        }
    };
    ServerHello {
        legacy_version: ProtocolVersion::DTLS1_2,
        random: HELLO_RETRY_REQUEST_RANDOM,
        legacy_session_id_echo: &[],
        cipher_suite: suite,
        legacy_compression_method: 0,
        extensions: Some(Extensions::new(items)),
    }
    .encode_into(out)
}

/// Writes the body of a HelloVerifyRequest (RFC 6347 §4.2.1) into `out`.
/// `server_version` is DTLS 1.0: "DTLS 1.2 server implementations SHOULD
/// use DTLS version 1.0 regardless of the version of TLS that is expected
/// to be negotiated."
#[cfg_attr(not(feature = "dtls12"), allow(dead_code))]
pub(crate) fn hello_verify_request(cookie: &[u8], out: &mut [u8]) -> Result<usize, EncodeError> {
    HelloVerifyRequest {
        server_version: ProtocolVersion::DTLS1_0,
        cookie,
    }
    .encode_into(out)
}

/// Writes a DTLS 1.2 alert ([`alert12`]) as an unprotected record.
#[cfg_attr(not(feature = "dtls12"), allow(dead_code))]
pub(crate) fn plaintext_alert12(
    alert: AlertDescription,
    record_seq: u64,
    out: &mut [u8],
) -> Result<usize, EncodeError> {
    let mut body = [0u8; 2];
    alert12(alert).encode_into(&mut body)?;
    plaintext_record(ContentType::ALERT, record_seq, &body, out)
}

/// Writes one unprotected record (DTLSPlaintext, epoch 0) carrying one
/// unfragmented handshake message into `out`. `scratch` holds the
/// handshake fragment while the record is written.
pub(crate) fn plaintext_handshake(
    msg_type: HandshakeType,
    message_seq: u16,
    body: &[u8],
    record_seq: u64,
    scratch: &mut [u8],
    out: &mut [u8],
) -> Result<usize, EncodeError> {
    let n = HandshakeFragment::unfragmented(msg_type, message_seq, body).encode_into(scratch)?;
    let fragment = scratch
        .get(..n)
        .ok_or(EncodeError::BufferTooSmall { needed: n })?;
    plaintext_record(ContentType::HANDSHAKE, record_seq, fragment, out)
}

/// Writes a fatal alert as an unprotected record (epoch 0).
pub(crate) fn plaintext_alert(
    alert: AlertDescription,
    record_seq: u64,
    out: &mut [u8],
) -> Result<usize, EncodeError> {
    let mut body = [0u8; 2];
    fatal_alert(alert).encode_into(&mut body)?;
    plaintext_record(ContentType::ALERT, record_seq, &body, out)
}

/// Writes an ACK (RFC 9147 §7) of the epoch-0 records `records` as an
/// unprotected record numbered `record_seq`.
pub(crate) fn plaintext_ack(
    records: &[u64],
    record_seq: u64,
    out: &mut [u8],
) -> Result<usize, EncodeError> {
    // record_numbers<0..2^16-1>: RecordNumber { uint64 epoch; uint64
    // sequence_number }
    let mut body = [0u8; 2 + 16 * crate::handshake::pool::MAX_ACKED];
    let records = records
        .get(..records.len().min(crate::handshake::pool::MAX_ACKED))
        .unwrap_or(&[]);
    let n = 2 + 16 * records.len();
    let mut w = Writer::new(&mut body);
    w.u16((16 * records.len()) as u16)?;
    for &seq in records {
        w.u64(0)?;
        w.u64(seq)?;
    }
    plaintext_record(
        ContentType::ACK,
        record_seq,
        body.get(..n).unwrap_or(&[]),
        out,
    )
}

/// A DTLS 1.3 alert: every alert but close_notify and user_canceled is
/// fatal (RFC 8446 §6), and the level is ignored by the receiver.
pub(crate) fn fatal_alert(description: AlertDescription) -> Alert {
    let level = if description == AlertDescription::CLOSE_NOTIFY
        || description == AlertDescription::USER_CANCELED
    {
        AlertLevel::WARNING
    } else {
        AlertLevel::FATAL
    };
    Alert { level, description }
}

/// A DTLS 1.2 alert (RFC 5246 §7.2): close_notify, user_canceled and
/// no_renegotiation are warnings, every other alert this server sends is
/// fatal.
#[cfg_attr(not(feature = "dtls12"), allow(dead_code))]
pub(crate) fn alert12(description: AlertDescription) -> Alert {
    let level = if matches!(
        description,
        AlertDescription::CLOSE_NOTIFY
            | AlertDescription::USER_CANCELED
            | AlertDescription::NO_RENEGOTIATION
    ) {
        AlertLevel::WARNING
    } else {
        AlertLevel::FATAL
    };
    Alert { level, description }
}

fn plaintext_record(
    content_type: ContentType,
    record_seq: u64,
    fragment: &[u8],
    out: &mut [u8],
) -> Result<usize, EncodeError> {
    let mut w = Writer::new(out);
    PlaintextRecord {
        content_type,
        // RFC 9147 §5.4 (and §4: the record version is DTLS 1.2's)
        version: ProtocolVersion::DTLS1_2,
        epoch: 0,
        sequence_number: record_seq,
        fragment,
    }
    .encode(&mut w)?;
    Ok(w.written())
}

/// The first record of a datagram if it is an unprotected handshake
/// record whose first fragment is a ClientHello: the record's sequence
/// number and that fragment.
pub(crate) fn first_client_hello(datagram: &[u8]) -> Option<(u64, HandshakeFragment<'_>)> {
    let Some(Ok(RawRecord::Plaintext(rec))) = records(datagram).next() else {
        return None;
    };
    if rec.content_type != ContentType::HANDSHAKE || rec.epoch != 0 {
        return None;
    }
    let frag = handshake_fragments(rec.fragment).next()?.ok()?;
    (frag.msg_type == HandshakeType::CLIENT_HELLO).then_some((rec.sequence_number, frag))
}

/// The `random` of a ClientHello whose first fragment starts the message
/// and holds the first 34 bytes (version and random).
pub(crate) fn client_hello_random(frag: &HandshakeFragment<'_>) -> Option<[u8; 32]> {
    if frag.fragment_offset != 0 {
        return None;
    }
    let bytes = frag.fragment.get(2..34)?;
    let mut random = [0u8; 32];
    random.copy_from_slice(bytes);
    Some(random)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::{Decode, ExtensionType};

    #[test]
    fn the_hello_retry_request_is_a_function_of_its_inputs() {
        let mut a = [0u8; 256];
        let mut b = [0u8; 256];
        let suite = CipherSuite::TLS_AES_128_GCM_SHA256;
        let n = hello_retry_request(suite, Some(NamedGroup::X25519), &[1, 2, 3], &mut a).unwrap();
        let m = hello_retry_request(suite, Some(NamedGroup::X25519), &[1, 2, 3], &mut b).unwrap();
        assert_eq!(a[..n], b[..m]);
        let hrr = ServerHello::decode_exact(&a[..n]).unwrap();
        assert!(hrr.is_hello_retry_request());
        let types: Vec<_> = hrr.extensions().iter().map(|e| e.ext_type()).collect();
        assert_eq!(
            types,
            [
                ExtensionType::SUPPORTED_VERSIONS,
                ExtensionType::KEY_SHARE,
                ExtensionType::COOKIE
            ]
        );
        let n = hello_retry_request(suite, None, &[9], &mut a).unwrap();
        let hrr = ServerHello::decode_exact(&a[..n]).unwrap();
        assert_eq!(hrr.extensions().len(), 2);
    }

    #[test]
    fn alert_levels() {
        assert_eq!(
            fatal_alert(AlertDescription::CLOSE_NOTIFY).level,
            AlertLevel::WARNING
        );
        assert_eq!(
            fatal_alert(AlertDescription::USER_CANCELED).level,
            AlertLevel::WARNING
        );
        assert_eq!(
            fatal_alert(AlertDescription::DECRYPT_ERROR).level,
            AlertLevel::FATAL
        );
    }

    #[test]
    fn client_hello_detection() {
        assert!(first_client_hello(&[]).is_none());
        assert!(first_client_hello(&[0x16, 0xfe, 0xfd]).is_none());
        let mut scratch = [0u8; 128];
        let mut out = [0u8; 128];
        let n = plaintext_handshake(
            HandshakeType::CLIENT_HELLO,
            0,
            &[0xfe, 0xfd, 7, 7],
            5,
            &mut scratch,
            &mut out,
        )
        .unwrap();
        let (seq, frag) = first_client_hello(&out[..n]).unwrap();
        assert_eq!(seq, 5);
        // too short for a random
        assert_eq!(client_hello_random(&frag), None);
        let n = plaintext_handshake(
            HandshakeType::FINISHED,
            0,
            &[0; 40],
            5,
            &mut scratch,
            &mut out,
        )
        .unwrap();
        assert!(first_client_hello(&out[..n]).is_none());
    }
}
