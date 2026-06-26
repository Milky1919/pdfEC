#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/pdfapp-nginx-test.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT
openssl req -new -newkey rsa:2048 -x509 -sha256 -days 1 -nodes -subj '/CN=localhost' -keyout "$TMP/tls.key" -out "$TMP/tls.crt" >/dev/null 2>&1
sed -e "s#/run/tls/tls.crt#$TMP/tls.crt#g" -e "s#/run/tls/tls.key#$TMP/tls.key#g" -e 's#http://web:8000#http://127.0.0.1:8000#g' "$ROOT/docker/nginx/nginx.prod.conf" > "$TMP/prod.conf"
sed -e 's#http://web:8000#http://127.0.0.1:8000#g' "$ROOT/docker/nginx/nginx.dev.conf" > "$TMP/dev.conf"
set +e
PROD_OUT="$(nginx -t -c "$TMP/prod.conf" -g "pid $TMP/prod.pid; error_log stderr;" 2>&1)"; PROD_EC=$?
DEV_OUT="$(nginx -t -c "$TMP/dev.conf" -g "pid $TMP/dev.pid; error_log stderr;" 2>&1)"; DEV_EC=$?
set -e
python - "$ROOT" "$PROD_EC" "$DEV_EC" "$(nginx -v 2>&1)" <<'PY'
import json,pathlib,sys
root=pathlib.Path(sys.argv[1]); r={'nginx_version':sys.argv[4],'production_exit':int(sys.argv[2]),'development_exit':int(sys.argv[3]),'production_syntax_ok':int(sys.argv[2])==0,'development_syntax_ok':int(sys.argv[3])==0}
(root/'qa/nginx_test_report.json').write_text(json.dumps(r,ensure_ascii=False,indent=2)+'\n')
print(json.dumps(r,ensure_ascii=False,sort_keys=True))
assert r['production_exit']==0 and r['development_exit']==0
PY
