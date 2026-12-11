#!/bin/sh
# Generates the fixtures for server name checks (the client side, M13):
# a root of its own and server certificates whose names differ, with the
# OpenSSL command-line tool (Apache-2.0), as generate.sh does. Separate
# from generate.sh so that the fixtures made before M13 stay as they are.
# Validity 2026-01-01 to 2126-01-01. Run from this directory:
# sh generate-names.sh
set -eu

cd "$(dirname "$0")"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

rm -f names-*.der

NB=20260101000000Z
NA=21260101000000Z

cat >"$work/ext.cnf" <<'EOC'
[root]
basicConstraints = critical, CA:true
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash

[ip]
basicConstraints = critical, CA:false
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = IP:127.0.0.1, IP:::1, DNS:ip.test
authorityKeyIdentifier = keyid

[cn_only]
basicConstraints = critical, CA:false
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
authorityKeyIdentifier = keyid

[client_only]
basicConstraints = critical, CA:false
keyUsage = critical, digitalSignature
extendedKeyUsage = clientAuth
subjectAltName = DNS:localhost
authorityKeyIdentifier = keyid

[no_eku]
basicConstraints = critical, CA:false
keyUsage = critical, digitalSignature
subjectAltName = DNS:localhost
authorityKeyIdentifier = keyid
EOC

key() {
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -pkeyopt ec_param_enc:named_curve -out "$work/$1.pem"
    openssl pkcs8 -topk8 -nocrypt -in "$work/$1.pem" -outform DER -out "$1.key.der"
}

key names-root
openssl req -new -x509 -key "$work/names-root.pem" -sha256 -subj "/O=dtls13 test/CN=Root names" \
    -set_serial 0x4001 -not_before $NB -not_after $NA -config "$work/ext.cnf" -extensions root \
    -out "$work/names-root.crt.pem"
openssl x509 -in "$work/names-root.crt.pem" -outform DER -out names-root.der

# leaf NAME EXT CN SERIAL
leaf() {
    key "$1"
    openssl req -new -key "$work/$1.pem" -subj "/O=dtls13 test/CN=$3" -out "$work/$1.csr"
    openssl x509 -req -in "$work/$1.csr" -CA "$work/names-root.crt.pem" -CAkey "$work/names-root.pem" -sha256 \
        -set_serial "$4" -not_before $NB -not_after $NA \
        -extfile "$work/ext.cnf" -extensions "$2" -out "$work/$1.crt.pem"
    openssl x509 -in "$work/$1.crt.pem" -outform DER -out "$1.der"
}

leaf names-ip ip "server by address" 0x4101
leaf names-cn-only cn_only localhost 0x4102
leaf names-client-only client_only "client only" 0x4103
leaf names-no-eku no_eku "no EKU" 0x4104

rm -f names-root.key.der
echo done
