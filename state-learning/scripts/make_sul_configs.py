#!/usr/bin/env python3
"""Writes the TLS-Attacker configurations of the learner (state-learning/configs/).

The learner speaks with the certificates of state-learning/keys/: as a
client (learning the dtls13 server) it holds client_cert.pem, as a server
(learning the dtls13 client) server_cert.pem. TLS-Attacker takes the
certificate as DER bytes and the ECDSA key as numbers, which this script
reads with the openssl command line tool. Run it again after the keys
change:

    python3 state-learning/scripts/make_sul_configs.py
"""

import pathlib
import re
import subprocess

ROOT = pathlib.Path(__file__).resolve().parent.parent
KEYS = ROOT / "keys"
CONFIGS = ROOT / "configs"

# the prime of P-256 (secp256r1), the field of the point coordinates
P256 = 2**256 - 2**224 + 2**192 + 2**96 - 1


def openssl(*args: str) -> bytes:
    return subprocess.run(["openssl", *args], check=True, capture_output=True).stdout


def cert_hex(name: str) -> str:
    der = openssl("x509", "-in", str(KEYS / f"{name}_cert.pem"), "-outform", "DER")
    lines = []
    for i in range(0, len(der), 32):
        lines.append(" ".join(f"{b:02X}" for b in der[i : i + 32]))
    return "\n                ".join(lines)


def ec_key(name: str) -> tuple[int, int, int]:
    text = openssl("pkey", "-in", str(KEYS / f"{name}_key.pem"), "-noout", "-text").decode()
    m = re.search(r"priv:\s*\n((?:\s+[0-9a-f:]+\n)+)pub:\s*\n((?:\s+[0-9a-f:]+\n)+)", text)
    if not m or "NIST CURVE: P-256" not in text:
        raise SystemExit(f"{name}_key.pem: not a P-256 key")
    priv = int(re.sub(r"[\s:]", "", m.group(1)), 16)
    pub = bytes.fromhex(re.sub(r"[\s:]", "", m.group(2)))
    assert pub[0] == 4 and len(pub) == 65, "uncompressed point expected"
    return priv, int.from_bytes(pub[1:33], "big"), int.from_bytes(pub[33:], "big")


COMMON = """\
    <enforceSettings>false</enforceSettings>
    <stopActionsAfterFatal>false</stopActionsAfterFatal>
    <stopReceivingAfterFatal>false</stopReceivingAfterFatal>
    <addServerNameIndicationExtension>false</addServerNameIndicationExtension>
    <addRenegotiationInfoExtension>false</addRenegotiationInfoExtension>
    <addHeartbeatExtension>false</addHeartbeatExtension>
    <addSignatureAndHashAlgorithmsExtension>true</addSignatureAndHashAlgorithmsExtension>

    <!-- the same random values in every run: input-determinism -->
    <useFreshRandom>false</useFreshRandom>

    <!-- the null suite until the hello inputs pick one -->
    <defaultSelectedCipherSuite>TLS_NULL_WITH_NULL_NULL</defaultSelectedCipherSuite>
    <defaultClientSupportedCipherSuites>
        <defaultClientSupportedCipherSuite>TLS_NULL_WITH_NULL_NULL</defaultClientSupportedCipherSuite>
    </defaultClientSupportedCipherSuites>
    <defaultServerSupportedCipherSuites>
        <defaultServerSupportedCipherSuite>TLS_NULL_WITH_NULL_NULL</defaultServerSupportedCipherSuite>
    </defaultServerSupportedCipherSuites>

    <!-- classical groups only: TLS-Attacker has no X25519MLKEM768 -->
    <addEllipticCurveExtension>true</addEllipticCurveExtension>
    <addECPointFormatExtension>true</addECPointFormatExtension>
    <defaultClientNamedGroups>
        <defaultClientNamedGroup>SECP256R1</defaultClientNamedGroup>
    </defaultClientNamedGroups>
    <defaultServerNamedGroups>
        <defaultServerNamedGroup>SECP256R1</defaultServerNamedGroup>
    </defaultServerNamedGroups>
    <defaultSelectedNamedGroup>SECP256R1</defaultSelectedNamedGroup>

    <!-- ECDSA with P-256 and SHA-256 (ecdsa_secp256r1_sha256): dtls13 does no RSA -->
    <defaultClientSupportedSignatureAndHashAlgorithms>
        <defaultClientSupportedSignatureAndHashAlgorithm>ECDSA_SHA256</defaultClientSupportedSignatureAndHashAlgorithm>
    </defaultClientSupportedSignatureAndHashAlgorithms>
    <defaultServerSupportedSignatureAndHashAlgorithms>
        <defaultServerSupportedSignatureAndHashAlgorithm>ECDSA_SHA256</defaultServerSupportedSignatureAndHashAlgorithm>
    </defaultServerSupportedSignatureAndHashAlgorithms>
    <defaultSelectedSignatureAndHashAlgorithm>ECDSA_SHA256</defaultSelectedSignatureAndHashAlgorithm>
    <autoAdjustSignatureAndHashAlgorithm>false</autoAdjustSignatureAndHashAlgorithm>
"""

DTLS13 = """\
    <!-- DTLS 1.3 -->
    <addSupportedVersionsExtension>true</addSupportedVersionsExtension>
    <addKeyShareExtension>true</addKeyShareExtension>
    <addPSKKeyExchangeModesExtension>false</addPSKKeyExchangeModesExtension>
    <addPreSharedKeyExtension>false</addPreSharedKeyExtension>
    <addExtendedMasterSecretExtension>false</addExtendedMasterSecretExtension>
"""

DTLS12 = """\
    <!-- DTLS 1.2: dtls13 requires the extended master secret (RFC 7627) -->
    <addSupportedVersionsExtension>false</addSupportedVersionsExtension>
    <addKeyShareExtension>false</addKeyShareExtension>
    <addPSKKeyExchangeModesExtension>false</addPSKKeyExchangeModesExtension>
    <addPreSharedKeyExtension>false</addPreSharedKeyExtension>
    <addExtendedMasterSecretExtension>true</addExtendedMasterSecretExtension>
"""


def certificate(name: str) -> str:
    priv, x, y = ec_key(name)
    return f"""\
    <!-- the learner's certificate: state-learning/keys/{name}_cert.pem, signed by ca_cert.pem -->
    <autoAdjustCertificate>false</autoAdjustCertificate>
    <defaultExplicitCertificateChain>
        <certificateBytes>
            <bytes>{cert_hex(name)}</bytes>
        </certificateBytes>
    </defaultExplicitCertificateChain>
    <certificateChainConfig>
        <certificateConfig>
            <signatureAlgorithm>ECDSA_WITH_SHA256</signatureAlgorithm>
            <publicKeyType>ECDH_ECDSA</publicKeyType>
            <ecPublicKey>
                <xFieldElementFp>
                    <data>{x}</data>
                    <modulus>{P256}</modulus>
                </xFieldElementFp>
                <yFieldElementFp>
                    <data>{y}</data>
                    <modulus>{P256}</modulus>
                </yFieldElementFp>
                <infinity>false</infinity>
            </ecPublicKey>
            <!-- state-learning/keys/{name}_key.pem: a test key, published on purpose -->
            <ecPrivateKey>{priv}</ecPrivateKey>
            <defaultSubjectNamedCurve>SECP256R1</defaultSubjectNamedCurve>
        </certificateConfig>
    </certificateChainConfig>
"""


def main() -> None:
    CONFIGS.mkdir(exist_ok=True)
    for version, block in (("dtls13", DTLS13), ("dtls12", DTLS12)):
        # learning the server: the learner is a client; and the reverse
        for sut, learner_cert in (("server", "client"), ("client", "server")):
            path = CONFIGS / f"{version}_{sut}.config"
            path.write_text(
                "<!-- Generated by state-learning/scripts/make_sul_configs.py; do not edit. -->\n"
                f"<!-- TLS-Attacker configuration of the learner when it learns the dtls13 {sut} -->\n"
                "<config>\n" + COMMON + "\n" + block + "\n" + certificate(learner_cert) + "</config>\n"
            )
            print(path.relative_to(ROOT.parent))


if __name__ == "__main__":
    main()
