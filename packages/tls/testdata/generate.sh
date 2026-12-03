#!/bin/sh
# Regenerates the certificate fixtures for certificate_policy.zig with the
# openssl command. Only public certificates are written here, PEM-encoded with
# the .crt extension; private keys stay in a temporary directory and are deleted.
# Every chain is legitimately signed and valid for 100 years from generation.
# examples/core-https/fixture_test.py compares them with
# `openssl verify -purpose sslserver`: leaf, leaf_rsa, leaf_ed25519,
# leaf_empty_subject and leaf_cn_only pass it below intermediate; leaf_client_auth (wrong purpose)
# and leaf_below_sub (CA below a pathlen:0 intermediate) fail it.
set -eu
out=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"

days=36500
ec() { openssl genpkey -algorithm EC -pkeyopt "ec_paramgen_curve:$1" -out "$2" 2>/dev/null; }

ec prime256v1 root.key
openssl req -x509 -new -key root.key -sha256 -days $days -subj "/O=Sluice tests/CN=Policy Test Root" \
  -set_serial 1 -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" -out root.pem

ec secp384r1 unrelated.key
openssl req -x509 -new -key unrelated.key -sha384 -days $days -subj "/O=Sluice tests/CN=Unrelated Test Root" \
  -set_serial 2 -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" -out unrelated_root.pem

sign() { # csr-subject key issuer-cert issuer-key extfile serial digest out
  openssl req -new -key "$2" -subj "$1" -out req.csr
  openssl x509 -req -in req.csr -CA "$3" -CAkey "$4" -set_serial "$6" -days $days "-$7" \
    -extfile "$5" -out "$8"
}

openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out intermediate.key 2>/dev/null
printf '%s\n' 'basicConstraints=critical,CA:TRUE,pathlen:0' 'keyUsage=critical,keyCertSign,cRLSign' \
  'extendedKeyUsage=serverAuth' 'authorityKeyIdentifier=keyid' 'subjectKeyIdentifier=hash' > intermediate.ext
sign "/O=Sluice tests/CN=Policy Test Intermediate" intermediate.key root.pem root.key intermediate.ext 3 sha256 intermediate.pem

ec prime256v1 sub.key
printf '%s\n' 'basicConstraints=critical,CA:TRUE' 'keyUsage=critical,keyCertSign,cRLSign' > sub.ext
sign "/O=Sluice tests/CN=Policy Test Sub-Intermediate" sub.key intermediate.pem intermediate.key sub.ext 4 sha256 sub_intermediate.pem

leaf_ext() { # extended-key-usage
  printf '%s\n' 'basicConstraints=critical,CA:FALSE' 'keyUsage=critical,digitalSignature' \
    "extendedKeyUsage=$1" 'subjectAltName=DNS:service.core-https.test,DNS:*.wild.core-https.test,IP:127.0.0.1'
}
ec prime256v1 leaf.key
leaf_ext serverAuth > leaf.ext
sign "/CN=service.core-https.test" leaf.key intermediate.pem intermediate.key leaf.ext 10 sha256 leaf.pem
leaf_ext clientAuth > client.ext
sign "/CN=service.core-https.test" leaf.key intermediate.pem intermediate.key client.ext 11 sha256 leaf_client_auth.pem
sign "/CN=service.core-https.test" leaf.key sub_intermediate.pem sub.key leaf.ext 12 sha256 leaf_below_sub.pem

openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out rsa.key 2>/dev/null
sign "/CN=service.core-https.test" rsa.key intermediate.pem intermediate.key leaf.ext 13 sha384 leaf_rsa.pem

openssl genpkey -algorithm ED25519 -out ed.key
sign "/CN=service.core-https.test" ed.key intermediate.pem intermediate.key leaf.ext 14 sha256 leaf_ed25519.pem

printf '%s\n' 'basicConstraints=critical,CA:FALSE' 'keyUsage=critical,digitalSignature' 'extendedKeyUsage=serverAuth' > cn.ext
sign "/CN=service.core-https.test" leaf.key intermediate.pem intermediate.key cn.ext 15 sha256 leaf_cn_only.pem

# An empty subject is allowed only with a critical subjectAltName (RFC 5280 4.1.2.6).
printf '%s\n' 'basicConstraints=critical,CA:FALSE' 'keyUsage=critical,digitalSignature' 'extendedKeyUsage=serverAuth' \
  'subjectAltName=critical,DNS:service.core-https.test,IP:127.0.0.1' > empty.ext
sign "/" leaf.key intermediate.pem intermediate.key empty.ext 16 sha256 leaf_empty_subject.pem

for f in root unrelated_root intermediate sub_intermediate leaf leaf_client_auth leaf_below_sub leaf_rsa leaf_ed25519 leaf_cn_only leaf_empty_subject; do
  cp "$f.pem" "$out/$f.crt"
done
