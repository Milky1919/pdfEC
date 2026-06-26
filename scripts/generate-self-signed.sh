#!/usr/bin/env bash
set -euo pipefail
OUT="${1:?usage: generate-self-signed.sh OUTPUT_DIR}"
mkdir -p "$OUT"
PASS="$OUT/signing_passphrase"
KEY="$OUT/signing-key.pem"
CERT="$OUT/signing-cert.pem"
P12="$OUT/signing.p12"
umask 077
openssl rand -base64 36 | tr -d '\n' > "$PASS"
printf '\n' >> "$PASS"
openssl req -new -newkey rsa:3072 -x509 -sha256 -days 825 -nodes \
  -subj '/CN=PDFAPP Self-Signed Signing/O=Local Deployment/C=JP' \
  -addext 'basicConstraints=critical,CA:FALSE' \
  -addext 'keyUsage=critical,digitalSignature,nonRepudiation' \
  -addext 'extendedKeyUsage=emailProtection' \
  -keyout "$KEY" -out "$CERT"
# OpenSSL 3.5-compatible: read first line through fd 3; passphrase is not argv/env.
exec 3<"$PASS"
openssl pkcs12 -export -inkey "$KEY" -in "$CERT" -name 'PDFAPP Signing' -out "$P12" -passout fd:3
exec 3<&-
chmod 0440 "$PASS" "$P12"
openssl x509 -in "$CERT" -noout -text > "$OUT/certificate.txt"
openssl pkcs12 -in "$P12" -passin "file:$PASS" -noout
rm -f "$KEY"
test ! -e "$KEY"
echo "generated:signing.p12"
