#!/usr/bin/env python3
"""Independent derivation of the DTLS 1.3 key schedule and the DTLS 1.2 PRF.

Usage: python3 -I derive.py <output dir> [--openssl]

There are no published DTLS 1.3 key schedule vectors (no RFC, no draft as of
2026-12-09), so this script computes them from the RFC text alone, with
Python's hmac and hashlib and nothing from dtls13. It writes:

- dtls13_schedule.txt: the DTLS 1.3 schedule with the "dtls13" label prefix
  (RFC 9147 §5.9) for each supported cipher suite: every secret, key, IV and
  sn_key (RFC 9147 §4.2.3), both Finished values, three KeyUpdates and
  exporter outputs. One vector goes through a HelloRetryRequest
  (message_hash, RFC 8446 §4.4.1).
- tls12_prf.txt: the DTLS 1.2 extended master secret (RFC 7627), the key
  block (RFC 5246 §6.3), both Finished values (RFC 5246 §7.4.9) and
  exporters (RFC 5705) for each supported cipher suite, over a DTLS 1.2
  transcript with the 12-byte DTLS headers (RFC 6347 §4.2.6).

Before writing anything the script checks its own code against published
values: the RFC 8448 §3 key schedule (with the "tls13 " prefix) and the TLS
1.2 PRF vectors posted to the IETF TLS list by Joseph Birr-Pixton
(2009-04-22). With --openssl it also checks every DTLS 1.2 PRF output
against `openssl kdf TLS1-PRF`, a third implementation.
"""
import hashlib
import hmac
import subprocess
import sys

HASHES = {"sha256": hashlib.sha256, "sha384": hashlib.sha384}

# RFC 8446 §4.1.3: SHA-256("HelloRetryRequest")
HRR_RANDOM = hashlib.sha256(b"HelloRetryRequest").digest()
assert HRR_RANDOM.hex() == "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c"


def hx(b):
    return b.hex()


# --- RFC 5869 HKDF and RFC 8446 §7.1 --------------------------------------


def hkdf_extract(h, salt, ikm):
    if not salt:
        salt = bytes(h().digest_size)
    return hmac.new(salt, ikm, h).digest()


def hkdf_expand(h, prk, info, length):
    assert length <= 255 * h().digest_size
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([i]), h).digest()
        out += t
        i += 1
    return out[:length]


def expand_label(h, prefix, secret, label, context, length):
    full = prefix + label
    assert 7 <= len(full) <= 255 and len(context) <= 255
    info = length.to_bytes(2, "big") + bytes([len(full)]) + full + bytes([len(context)]) + context
    return hkdf_expand(h, secret, info, length)


def derive_secret(h, prefix, secret, label, transcript_hash):
    return expand_label(h, prefix, secret, label, transcript_hash, h().digest_size)


def message(msg_type, body):
    """A TLS 1.3-style handshake message: type, uint24 length, body."""
    return bytes([msg_type]) + len(body).to_bytes(3, "big") + body


class Transcript13:
    def __init__(self, h):
        self.h, self.data = h, b""

    def add(self, msg_type, body):
        self.data += message(msg_type, body)

    def replace_with_message_hash(self):
        # RFC 8446 §4.4.1: message_hash || 00 00 Hash.length || Hash(ClientHello1)
        ch1 = self.h(self.data).digest()
        self.data = message(254, ch1)

    def hash(self):
        return self.h(self.data).digest()


def schedule13(h, prefix, shared, hello_hash, handshake_hash):
    zeros = bytes(h().digest_size)
    empty = h(b"").digest()
    s = {}
    s["early_secret"] = early = hkdf_extract(h, b"", zeros)
    salt = derive_secret(h, prefix, early, b"derived", empty)
    s["handshake_secret"] = hs = hkdf_extract(h, salt, shared)
    s["c_hs_traffic"] = derive_secret(h, prefix, hs, b"c hs traffic", hello_hash)
    s["s_hs_traffic"] = derive_secret(h, prefix, hs, b"s hs traffic", hello_hash)
    salt = derive_secret(h, prefix, hs, b"derived", empty)
    s["master_secret"] = ms = hkdf_extract(h, salt, zeros)
    s["c_ap_traffic"] = derive_secret(h, prefix, ms, b"c ap traffic", handshake_hash)
    s["s_ap_traffic"] = derive_secret(h, prefix, ms, b"s ap traffic", handshake_hash)
    s["exp_master"] = derive_secret(h, prefix, ms, b"exp master", handshake_hash)
    return s


def traffic_keys(h, prefix, secret, key_len):
    return {
        "key": expand_label(h, prefix, secret, b"key", b"", key_len),
        "iv": expand_label(h, prefix, secret, b"iv", b"", 12),
        # RFC 9147 §4.2.3
        "sn_key": expand_label(h, prefix, secret, b"sn", b"", key_len),
    }


def finished(h, prefix, base_key, transcript_hash):
    fk = expand_label(h, prefix, base_key, b"finished", b"", h().digest_size)
    return hmac.new(fk, transcript_hash, h).digest()


def traffic_update(h, prefix, secret):
    return expand_label(h, prefix, secret, b"traffic upd", b"", h().digest_size)


def exporter(h, prefix, exp_master, label, context, length):
    tmp = derive_secret(h, prefix, exp_master, label, h(b"").digest())
    return expand_label(h, prefix, tmp, b"exporter", h(context).digest(), length)


# --- Self-check against RFC 8448 §3 ("tls13 ") -----------------------------


def check_rfc8448():
    h, p = hashlib.sha256, b"tls13 "
    v = bytes.fromhex
    shared = v("8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d")
    hello_hash = v("860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8")
    handshake_hash = v("9608102a0f1ccc6db6250b7b7e417b1a000eaada3daae4777a7686c9ff83df13")
    s = schedule13(h, p, shared, hello_hash, handshake_hash)
    want = {
        "early_secret": "33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a",
        "handshake_secret": "1dc826e93606aa6fdc0aadc12f741b01046aa6b99f691ed221a9f0ca043fbeac",
        "c_hs_traffic": "b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21",
        "s_hs_traffic": "b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38",
        "master_secret": "18df06843d13a08bf2a449844c5f8a478001bc4d4c627984d5a41da8d0402919",
        "c_ap_traffic": "9e40646ce79a7f9dc05af8889bce6552875afa0b06df0087f792ebb7c17504a5",
        "s_ap_traffic": "a11af9f05531f856ad47116b45a950328204b4f44bfb6b3a4b4f1f3fcb631643",
        "exp_master": "fe22f881176eda18eb8f44529e6792c50c9a3f89452f68d8ae311b4309d3cf50",
    }
    for k, w in want.items():
        assert hx(s[k]) == w, (k, hx(s[k]))
    k = traffic_keys(h, p, s["s_hs_traffic"], 16)
    assert hx(k["key"]) == "3fce516009c21727d0f2e4e86ee403bc"
    assert hx(k["iv"]) == "5d313eb2671276ee13000b30"
    fk = expand_label(h, p, s["s_hs_traffic"], b"finished", b"", 32)
    assert hx(fk) == "008d3b66f816ea559f96b537e885c31fc068bf492c652f01f288a1d8cdc19fc8"


# --- TLS 1.2 PRF (RFC 5246 §5) ---------------------------------------------


def p_hash(h, secret, seed, length):
    out, a = b"", seed
    while len(out) < length:
        a = hmac.new(secret, a, h).digest()
        out += hmac.new(secret, a + seed, h).digest()
    return out[:length]


def prf(h, secret, label, seed, length):
    return p_hash(h, secret, label + seed, length)


def check_birr_pixton():
    # https://mailarchive.ietf.org/arch/msg/tls/fzVCzk-z3FShgGJ6DOXqM1ydxms/
    v = bytes.fromhex
    out = prf(
        hashlib.sha256,
        v("9bbe436ba940f017b17652849a71db35"),
        b"test label",
        v("a0ba9f936cda311827a6f796ffd5198c"),
        100,
    )
    assert hx(out).startswith("e3f229ba727be17b8d122620557cd453c2aab21d07c3d495329b52d4e61edb5a")
    assert hx(out).endswith("a48082d122ee42c5a72e5a5110fff70187347b66")
    out = prf(
        hashlib.sha384,
        v("b80b733d6ceefcdc71566ea48e5567df"),
        b"test label",
        v("cd665cf6a8447dd6ff8b27555edb7465"),
        148,
    )
    assert hx(out).startswith("7b0c18e9ced410ed1804f2cfa34a336a1c14dffb4900bb5fd7942107e81c83cd")
    assert hx(out).endswith("5eaa3be85e0990703d73e56f")


def openssl_prf(digest, secret, label, seed, length):
    out = subprocess.run(
        [
            "openssl", "kdf", "-keylen", str(length), "-binary",
            "-kdfopt", f"digest:{digest}",
            "-kdfopt", f"hexsecret:{hx(secret)}",
            "-kdfopt", f"hexseed:{hx(label + seed)}",
            "TLS1-PRF",
        ],
        check=True,
        capture_output=True,
    ).stdout
    assert len(out) == length
    return out


# --- Vectors ---------------------------------------------------------------

SUITES13 = [
    # name, code point, hash, AEAD key length
    ("TLS_AES_128_GCM_SHA256", "1301", "sha256", 16),
    ("TLS_AES_256_GCM_SHA384", "1302", "sha384", 32),
    ("TLS_CHACHA20_POLY1305_SHA256", "1303", "sha256", 32),
]

SUITES12 = [
    ("TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "c02b", "sha256", 16, 4),
    ("TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "c02c", "sha384", 32, 4),
    ("TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", "cca9", "sha256", 32, 12),
]

EXPORTS13 = [
    # label, context, length
    (b"EXTRACTOR-dtls_srtp", b"", 60),
    (b"EXPORTER-dtls13-test", b"some context", 32),
]

EXPORTS12 = [
    # label, context (None: no context), length
    (b"EXTRACTOR-dtls_srtp", None, 60),
    (b"EXPORTER-dtls13-test", b"", 32),
    (b"EXPORTER-dtls13-test", b"some context", 32),
]


def body(name, n):
    """Deterministic filler bytes for a message body."""
    out = b""
    i = 0
    while len(out) < n:
        out += hashlib.sha256(name.encode() + bytes([i])).digest()
        i += 1
    return out[:n]


def vectors13():
    records = []
    for idx, (name, code, hname, key_len) in enumerate(SUITES13):
        h = HASHES[hname]
        prefix = b"dtls13"
        retry = idx == 0
        # a 64-byte shared secret is the X25519MLKEM768 size (RFC 10024)
        shared = body(f"shared {name}", 64 if idx == 1 else 32)
        msgs = []
        if retry:
            msgs.append(("client_hello1", 1, body("ClientHello1", 180)))
            # legacy_version and the HelloRetryRequest random (RFC 8446
            # §4.1.3), then filler
            msgs.append(("hello_retry_request", 2,
                         bytes.fromhex("fefd") + HRR_RANDOM + body("HelloRetryRequest", 56)))
        msgs += [
            ("client_hello", 1, body(f"ClientHello {name}", 230)),
            ("server_hello", 2, body(f"ServerHello {name}", 90)),
        ]
        t = Transcript13(h)
        for i, (_, typ, b) in enumerate(msgs):
            t.add(typ, b)
            if retry and i == 0:
                ch1_hash = t.hash()
                t.replace_with_message_hash()
        hello_hash = t.hash()
        rest = [
            ("encrypted_extensions", 8, body(f"EncryptedExtensions {name}", 40)),
            ("certificate", 11, body(f"Certificate {name}", 600)),
            ("certificate_verify", 15, body(f"CertificateVerify {name}", 76)),
        ]
        for _, typ, b in rest:
            t.add(typ, b)
        server_finished_hash = t.hash()
        # Finished needs the handshake traffic secrets: those depend only on
        # hello_hash, so compute the schedule in two steps.
        s0 = schedule13(h, prefix, shared, hello_hash, bytes(h().digest_size))
        server_fin = finished(h, prefix, s0["s_hs_traffic"], server_finished_hash)
        t.add(20, server_fin)
        handshake_hash = t.hash()
        client_fin = finished(h, prefix, s0["c_hs_traffic"], handshake_hash)
        s = schedule13(h, prefix, shared, hello_hash, handshake_hash)
        r = [("name", f"dtls13 {name}" + (" with HelloRetryRequest" if retry else "")),
             ("suite", code), ("shared_secret", hx(shared))]
        r += [(k, hx(b)) for k, _, b in msgs + rest]
        if retry:
            r.append(("client_hello1_hash", hx(ch1_hash)))
        r += [("hello_hash", hx(hello_hash)),
              ("server_finished_hash", hx(server_finished_hash)),
              ("handshake_hash", hx(handshake_hash))]
        r += [(k, hx(v)) for k, v in s.items()]
        for which in ["c_hs", "s_hs", "c_ap", "s_ap"]:
            for k, v in traffic_keys(h, prefix, s[f"{which}_traffic"], key_len).items():
                r.append((f"{which}_{k}", hx(v)))
        r += [("server_finished", hx(server_fin)), ("client_finished", hx(client_fin))]
        for side in ["c", "s"]:
            sec = s[f"{side}_ap_traffic"]
            for n in range(1, 4):
                sec = traffic_update(h, prefix, sec)
                r.append((f"{side}_ap_traffic_{n}", hx(sec)))
            for k, v in traffic_keys(h, prefix, sec, key_len).items():
                r.append((f"{side}_ap_3_{k}", hx(v)))
        for label, context, length in EXPORTS13:
            r.append(("export_label", hx(label)))
            r.append(("export_context", hx(context)))
            r.append(("export", hx(exporter(h, prefix, s["exp_master"], label, context, length))))
        records.append(r)
    return records


def message12(msg_type, seq, b):
    """A DTLS 1.2 handshake message as one fragment (RFC 6347 §4.2.6)."""
    n = len(b).to_bytes(3, "big")
    return bytes([msg_type]) + n + seq.to_bytes(2, "big") + b"\0\0\0" + n + b


def vectors12(use_openssl):
    records = []
    for name, code, hname, key_len, iv_len in SUITES12:
        h = HASHES[hname]
        # ClientHello2 has message_seq 1 after a HelloVerifyRequest; the
        # server answers from message_seq 1 (RFC 6347 §4.2.2).
        msgs = [
            ("client_hello", 1, 1, body(f"ClientHello2 {name}", 160)),
            ("server_hello", 2, 1, body(f"ServerHello {name}", 70)),
            ("certificate", 11, 2, body(f"Certificate {name}", 500)),
            ("server_key_exchange", 12, 3, body(f"ServerKeyExchange {name}", 110)),
            ("server_hello_done", 14, 4, b""),
            ("client_key_exchange", 16, 2, body(f"ClientKeyExchange {name}", 33)),
        ]
        data = b"".join(message12(t, q, b) for _, t, q, b in msgs)
        session_hash = h(data).digest()
        pre_master = body(f"pre_master {name}", 32)
        client_random = body(f"client_random {name}", 32)
        server_random = body(f"server_random {name}", 32)
        ms = prf(h, pre_master, b"extended master secret", session_hash, 48)
        kb_len = 2 * key_len + 2 * iv_len
        kb = prf(h, ms, b"key expansion", server_random + client_random, kb_len)
        client_fin = prf(h, ms, b"client finished", session_hash, 12)
        # the client's Finished (message_seq 3) enters before the server's
        fin_msg = message12(20, 3, client_fin)
        server_hash = h(data + fin_msg).digest()
        server_fin = prf(h, ms, b"server finished", server_hash, 12)
        exports = []
        for label, context, length in EXPORTS12:
            seed = client_random + server_random
            if context is not None:
                seed += len(context).to_bytes(2, "big") + context
            exports.append((label, context, prf(h, ms, label, seed, length)))
        if use_openssl:
            d = hname.upper()
            assert openssl_prf(d, pre_master, b"extended master secret", session_hash, 48) == ms
            assert openssl_prf(d, ms, b"key expansion", server_random + client_random, kb_len) == kb
            assert openssl_prf(d, ms, b"client finished", session_hash, 12) == client_fin
            assert openssl_prf(d, ms, b"server finished", server_hash, 12) == server_fin
            for label, context, out in exports:
                seed = client_random + server_random
                if context is not None:
                    seed += len(context).to_bytes(2, "big") + context
                assert openssl_prf(d, ms, label, seed, len(out)) == out
        r = [("name", f"dtls12 {name}"), ("suite", code)]
        r += [(k, f"{q:04x}{hx(b)}") for k, _, q, b in msgs]
        r += [("session_hash", hx(session_hash)), ("pre_master", hx(pre_master)),
              ("client_random", hx(client_random)), ("server_random", hx(server_random)),
              ("master_secret", hx(ms)), ("key_block", hx(kb)),
              ("client_finished", hx(client_fin)), ("server_finished_hash", hx(server_hash)),
              ("server_finished", hx(server_fin))]
        for label, context, out in exports:
            r.append(("export_label", hx(label)))
            r.append(("export_context", "none" if context is None else hx(context)))
            r.append(("export", hx(out)))
        records.append(r)
    return records


HEADER13 = """# DTLS 1.3 key schedule with the "dtls13" label prefix (RFC 9147 §5.9).
# Computed by tools/derive.py from the RFC text with Python's hmac and
# hashlib only (no dtls13 code); the script first checks itself against
# RFC 8448 §3 with the "tls13 " prefix.
#
# Messages are bodies (without the 4-byte header); the transcript adds
# msg_type and the uint24 length. In the HelloRetryRequest vector,
# client_hello1 is replaced by message_hash before hello_retry_request
# (RFC 8446 §4.4.1). hello_hash covers ..server_hello, server_finished_hash
# ..certificate_verify, handshake_hash ..the server Finished.
# [c|s]_ap_traffic_N are the secrets after N KeyUpdates; [c|s]_ap_3_* the
# keys of the third. Each export_label/export_context/export triple is one
# exporter call (RFC 8446 §7.5).
"""

HEADER12 = """# DTLS 1.2 extended master secret (RFC 7627), key block (RFC 5246 §6.3),
# Finished (RFC 5246 §7.4.9) and exporters (RFC 5705).
# Computed by tools/derive.py with Python's hmac and hashlib only (no
# dtls13 code); the script first checks its PRF against the TLS 1.2 PRF
# vectors of Joseph Birr-Pixton (IETF TLS list, 2009-04-22), and with
# --openssl checks every value below against `openssl kdf TLS1-PRF`.
#
# Messages are message_seq (2 bytes) followed by the body; the transcript
# adds the 12-byte DTLS header as if unfragmented (RFC 6347 §4.2.6).
# session_hash covers ..client_key_exchange; server_finished_hash adds the
# client's Finished (message_seq 3). key_block is client_write_key,
# server_write_key, client_write_IV, server_write_IV. export_context
# "none" means no context (RFC 5705 §4).
"""


def write(path, header, records):
    with open(path, "w") as f:
        f.write(header)
        for r in records:
            f.write("\n")
            for k, v in r:
                f.write(f"{k} = {v}\n")


def main():
    check_rfc8448()
    check_birr_pixton()
    out = sys.argv[1]
    write(f"{out}/dtls13_schedule.txt", HEADER13, vectors13())
    write(f"{out}/tls12_prf.txt", HEADER12, vectors12("--openssl" in sys.argv))
    print("ok" + (", checked against openssl" if "--openssl" in sys.argv else ""))


if __name__ == "__main__":
    main()
