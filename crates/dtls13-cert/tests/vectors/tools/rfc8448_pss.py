"""Derives the RSA "encoded message" of the RFC 8448 §3 server CertificateVerify.

RFC 8448 §3 signs its CertificateVerify with rsa_pss_rsae_sha256 and a
1024-bit RSA key. The crypto providers of dtls13 do not do RSA (and
aws-lc-rs refuses keys under 2048 bits), so the test cannot verify the
signature directly. This script does the public-key half of RSASSA-PSS
verification (RFC 8017 §8.1.2 step 2, RSAVP1: m = s^e mod n, then I2OSP) with
Python integers and writes m as EM; tests/signatures.rs runs the rest,
EMSA-PSS-VERIFY (RFC 8017 §9.1.2), against SHA-256 of the content its own
`tls13_signed_content` builds.

Input: crates/dtls13-keys/tests/vectors/rfc8448_s3.txt (extracted from the
RFC by dtls13-keys/tests/vectors/tools/rfc8448.py).
Usage, from crates/dtls13-cert/tests/vectors:
    python3 -I tools/rfc8448_pss.py ../../../dtls13-keys/tests/vectors/rfc8448_s3.txt > rfc8448_s3_pss.txt
"""

import sys


def field(text, name):
    for line in text.splitlines():
        if line.startswith(name + " = "):
            return bytes.fromhex(line.split(" = ", 1)[1])
    raise SystemExit("missing " + name)


def main():
    text = open(sys.argv[1]).read()
    cert_msg = field(text, "Certificate")
    cv_msg = field(text, "CertificateVerify")
    # RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }:
    # the 1024-bit modulus is the only INTEGER of 129 bytes (02 81 81 00 ...)
    i = cert_msg.index(bytes.fromhex("02818100"))
    n = int.from_bytes(cert_msg[i + 4 : i + 4 + 128], "big")
    j = i + 4 + 128
    assert cert_msg[j : j + 2] == bytes.fromhex("0203"), "exponent"
    e = int.from_bytes(cert_msg[j + 2 : j + 5], "big")
    # CertificateVerify: 0f, uint24 length, scheme 0804, uint16 sig length
    assert cv_msg[0] == 0x0F and cv_msg[4:6] == bytes.fromhex("0804")
    slen = int.from_bytes(cv_msg[6:8], "big")
    s = int.from_bytes(cv_msg[8 : 8 + slen], "big")
    em = pow(s, e, n).to_bytes(128, "big")
    print("# RFC 8448 §3 server CertificateVerify, rsa_pss_rsae_sha256.")
    print("# Derived by tools/rfc8448_pss.py: em = signature^e mod n (RFC 8017")
    print("# RSAVP1), 128 bytes; modBits = 1024, so emLen = 128.")
    print("n = " + n.to_bytes(128, "big").hex())
    print("e = %d" % e)
    print("em = " + em.hex())


main()
