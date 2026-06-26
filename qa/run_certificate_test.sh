#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/pdfapp-cert-test.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT
set +e
bash "$ROOT/scripts/generate-self-signed.sh" "$TMP" >"$TMP/raw.log" 2>&1
EC=$?
set -e
OPENSSL_VERSION="$(openssl version)"
TEXT="$TMP/certificate.txt"
BITS="$(grep -oE 'Public-Key: \([0-9]+ bit\)' "$TEXT" 2>/dev/null | grep -oE '[0-9]+' | head -1 || true)"
CA_FALSE=false; grep -q 'CA:FALSE' "$TEXT" && CA_FALSE=true
DIGITAL=false; grep -q 'Digital Signature' "$TEXT" && DIGITAL=true
P12=false
if [ -f "$TMP/signing.p12" ] && [ -f "$TMP/signing_passphrase" ]; then
  if openssl pkcs12 -in "$TMP/signing.p12" -passin "file:$TMP/signing_passphrase" -noout >/dev/null 2>&1; then P12=true; fi
fi
PRIVATE=false; [ -e "$TMP/signing-key.pem" ] && PRIVATE=true
python - "$ROOT" "$EC" "$OPENSSL_VERSION" "${BITS:-0}" "$CA_FALSE" "$DIGITAL" "$P12" "$PRIVATE" <<'PY'
import json,sys,pathlib
root=pathlib.Path(sys.argv[1])
r={'exit_code':int(sys.argv[2]),'openssl_version':sys.argv[3],'rsa_bits':int(sys.argv[4]),'ca':False if sys.argv[5]=='true' else True,'digital_signature':sys.argv[6]=='true','pkcs12_verified':sys.argv[7]=='true','private_pem_exists':sys.argv[8]=='true'}
(root/'qa/certificate_test_report.json').write_text(json.dumps(r,ensure_ascii=False,indent=2)+'\n')
print(json.dumps(r,ensure_ascii=False,sort_keys=True))
assert r['exit_code']==0 and r['rsa_bits']==3072 and r['ca'] is False and r['digital_signature'] and r['pkcs12_verified'] and not r['private_pem_exists']
PY
