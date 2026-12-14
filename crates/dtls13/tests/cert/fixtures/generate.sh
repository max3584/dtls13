#!/bin/sh
# Generates the test PKI of `dtls13::cert` with the OpenSSL command-line tool
# (Apache-2.0). Every algorithm is named explicitly; nothing relies on a
# tool's default key type. Validity is 2026-01-01 to 2126-01-01, so the
# fixtures do not expire: the tests pass their own "now" to the verifier.
#
# Needs OpenSSL 3.4 or later (`req` and `x509` with -not_before/-not_after;
# made with 3.5.7). Run from this directory: sh generate.sh
# Keys are random, so a new run changes every file; the tests read the files
# and depend on no particular bytes, except the signature cross-checks,
# which are regenerated with them.
set -eu

cd "$(dirname "$0")"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

rm -f ./*.der ./*.sig ./*.content ./*.bin

NB=20260101000000Z
NA=21260101000000Z

cat >"$work/ext.cnf" <<'EOF'
[root]
basicConstraints = critical, CA:true
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash

[inter]
basicConstraints = critical, CA:true, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid

[inter_nc]
basicConstraints = critical, CA:true, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
nameConstraints = critical, permitted;DNS:allowed.test
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid

[server]
basicConstraints = critical, CA:false
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost, DNS:server.test, DNS:*.wild.test
authorityKeyIdentifier = keyid

[server_nods]
basicConstraints = critical, CA:false
keyUsage = critical, keyAgreement
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost

[client]
basicConstraints = critical, CA:false
keyUsage = critical, digitalSignature
extendedKeyUsage = clientAuth
subjectAltName = DNS:client.test
authorityKeyIdentifier = keyid

[client_serverauth]
basicConstraints = critical, CA:false
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:client.test

[client_noeku]
basicConstraints = critical, CA:false
keyUsage = critical, digitalSignature
subjectAltName = DNS:client.test

[client_keyagreement]
basicConstraints = critical, CA:false
keyUsage = critical, keyAgreement
extendedKeyUsage = clientAuth
subjectAltName = DNS:client.test

[client_certsign]
basicConstraints = critical, CA:false
keyUsage = critical, keyCertSign
extendedKeyUsage = clientAuth
subjectAltName = DNS:client.test

[client_nc_ok]
basicConstraints = critical, CA:false
keyUsage = critical, digitalSignature
extendedKeyUsage = clientAuth
subjectAltName = DNS:a.allowed.test

[client_nc_bad]
basicConstraints = critical, CA:false
keyUsage = critical, digitalSignature
extendedKeyUsage = clientAuth
subjectAltName = DNS:other.test
EOF

# key NAME ALG: a PKCS #8 key, PEM in $work and DER here
key() {
    case "$2" in
    p256) openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -pkeyopt ec_param_enc:named_curve -out "$work/$1.pem" ;;
    p384) openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -pkeyopt ec_param_enc:named_curve -out "$work/$1.pem" ;;
    ed25519) openssl genpkey -algorithm ED25519 -out "$work/$1.pem" ;;
    rsa2048) openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$work/$1.pem" ;;
    esac
    openssl pkcs8 -topk8 -nocrypt -in "$work/$1.pem" -outform DER -out "$1.key.der"
}

# root NAME ALG DIGEST CN
root() {
    key "$1" "$2"
    if [ "$3" = none ]; then dig=; else dig="-$3"; fi
    openssl req -new -x509 -key "$work/$1.pem" $dig -subj "/O=dtls13 test/CN=$4" \
        -set_serial "0x$(printf %s "$1" | od -An -tx1 | tr -d ' \n' | cut -c1-16)" \
        -not_before $NB -not_after $NA -config "$work/ext.cnf" -extensions root \
        -out "$work/$1.crt.pem"
    openssl x509 -in "$work/$1.crt.pem" -outform DER -out "$1.der"
}

# leaf NAME ALG ISSUER DIGEST EXT CN SERIAL
leaf() {
    key "$1" "$2"
    if [ "$4" = none ]; then dig=; else dig="-$4"; fi
    openssl req -new -key "$work/$1.pem" -subj "/O=dtls13 test/CN=$6" -out "$work/$1.csr"
    openssl x509 -req -in "$work/$1.csr" -CA "$work/$3.crt.pem" -CAkey "$work/$3.pem" $dig \
        -set_serial "$7" -not_before $NB -not_after $NA \
        -extfile "$work/ext.cnf" -extensions "$5" -out "$work/$1.crt.pem"
    openssl x509 -in "$work/$1.crt.pem" -outform DER -out "$1.der"
}

root root-p256 p256 sha256 "Root P-256"
root root-p384 p384 sha384 "Root P-384"
root root-ed25519 ed25519 none "Root Ed25519"
root root-rsa rsa2048 sha256 "Root RSA"
root root-untrusted p256 sha256 "Untrusted Root"

leaf inter-p384 p384 root-p384 sha384 inter "Intermediate P-384" 0x1001
leaf inter-nc p256 root-p256 sha256 inter_nc "Intermediate allowed.test" 0x1002

leaf server-p256 p256 root-p256 sha256 server "server P-256" 0x2001
leaf server-p384 p384 inter-p384 sha384 server "server P-384" 0x2002
leaf server-ed25519 ed25519 root-ed25519 none server "server Ed25519" 0x2003
leaf server-p256-sha1 p256 root-p256 sha1 server "server P-256 SHA-1" 0x2004
leaf server-p256-rsaca p256 root-rsa sha256 server "server P-256 by RSA" 0x2005
leaf server-nods p256 root-p256 sha256 server_nods "server keyAgreement" 0x2006
leaf server-p256-p384sha256 p256 inter-p384 sha256 server "server P-256 by P-384 with SHA-256" 0x2007
openssl ec -in "$work/server-p256.pem" -outform DER -out server-p256.sec1.der

leaf client-p256 p256 root-p256 sha256 client "client P-256" 0x3001
leaf client-p384 p384 inter-p384 sha384 client "client P-384" 0x3002
leaf client-ed25519 ed25519 root-ed25519 none client "client Ed25519" 0x3003
leaf client-serverauth p256 root-p256 sha256 client_serverauth "client serverAuth" 0x3004
leaf client-noeku p256 root-p256 sha256 client_noeku "client no EKU" 0x3005
leaf client-revoked p256 root-p256 sha256 client "client revoked" 0x3006
leaf client-nc-ok p256 inter-nc sha256 client_nc_ok "client allowed" 0x3007
leaf client-nc-bad p256 inter-nc sha256 client_nc_bad "client outside" 0x3008
leaf client-untrusted p256 root-untrusted sha256 client "client untrusted" 0x3009
leaf client-rsa rsa2048 root-p256 sha256 client "client RSA" 0x300a
leaf client-by-rsa p256 root-rsa sha256 client "client by RSA root" 0x300b
leaf client-keyagreement p256 root-p256 sha256 client_keyagreement "client keyAgreement" 0x300c
leaf client-certsign p256 root-p256 sha256 client_certsign "client keyCertSign" 0x300d

# CRLs of root-p256: one revoking client-revoked, valid until 2126; one
# revoking nothing whose nextUpdate is 2026-06-01.
mkdir "$work/ca"
cat >"$work/ca.cnf" <<EOF
[ca]
default_ca = root
[root]
database = $work/ca/index.txt
certificate = $work/root-p256.crt.pem
private_key = $work/root-p256.pem
crlnumber = $work/ca/crlnumber
default_md = sha256
crl_extensions = crl_ext
[crl_ext]
authorityKeyIdentifier = keyid
EOF
: >"$work/ca/index.txt"
echo 01 >"$work/ca/crlnumber"
openssl ca -config "$work/ca.cnf" -gencrl -crl_lastupdate $NB -crl_nextupdate 20260601000000Z \
    -out "$work/expired.crl.pem"
openssl crl -in "$work/expired.crl.pem" -outform DER -out crl-root-p256-expired.der
openssl ca -config "$work/ca.cnf" -revoke "$work/client-revoked.crt.pem" -crl_reason keyCompromise
openssl ca -config "$work/ca.cnf" -gencrl -crl_lastupdate $NB -crl_nextupdate $NA \
    -out "$work/root.crl.pem"
openssl crl -in "$work/root.crl.pem" -outform DER -out crl-root-p256.der

# Signatures made by OpenSSL over the DTLS 1.3 CertificateVerify content of
# RFC 8446 §4.4.3 (64 x 0x20, the context string, 0x00, the transcript
# hash), for the cross-checks in tests/signatures.rs. Hashes: 32 bytes of
# 0x01 (the RFC's example) and 48 bytes of 0x02.
content() { # SIDE HASHBYTE HASHLEN
    awk 'BEGIN { for (i = 0; i < 64; i++) printf " " }'
    printf 'TLS 1.3, %s CertificateVerify\000' "$1"
    awk -v b="$2" -v n="$3" 'BEGIN { for (i = 0; i < n; i++) printf "%c", b }'
}
content server 1 32 >"$work/server32.bin"
content client 1 32 >"$work/client32.bin"
content client 2 48 >"$work/client48.bin"
cp "$work/server32.bin" cv-server-hash01.content
openssl pkeyutl -sign -rawin -inkey "$work/server-ed25519.pem" -in "$work/server32.bin" -out cv-ed25519-server.sig
openssl dgst -sha256 -sign "$work/client-p256.pem" -out cv-p256-client.sig "$work/client32.bin"
openssl dgst -sha384 -sign "$work/client-p384.pem" -out cv-p384-client.sig "$work/client48.bin"
openssl pkeyutl -sign -rawin -inkey "$work/client-ed25519.pem" -in "$work/client32.bin" -out cv-ed25519-client.sig

# DTLS 1.2 signatures whose hash is not the TLS 1.3 one of the key's curve
# (RFC 8446 §4.2.3: in TLS 1.2 the ECDSA code points do not bind the
# curve): a P-384 key with SHA-256 and a P-256 key with SHA-384, over
# stand-in handshake messages.
printf 'DTLS 1.2 handshake_messages for a CertificateVerify' >dtls12-messages.bin
openssl dgst -sha256 -sign "$work/client-p384.pem" -out dtls12-p384-sha256.sig dtls12-messages.bin
openssl dgst -sha384 -sign "$work/client-p256.pem" -out dtls12-p256-sha384.sig dtls12-messages.bin

# private keys of the roots and intermediates are not kept
rm -f root-*.key.der inter-*.key.der
echo done
