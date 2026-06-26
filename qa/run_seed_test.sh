#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PORT=18080
PYTHONPATH="$ROOT/seed_app" python -m app.main >"${TMPDIR:-/tmp}/pdfapp-seed-test.log" 2>&1 &
PID=$!
trap 'kill $PID 2>/dev/null || true; wait $PID 2>/dev/null || true' EXIT
for i in $(seq 1 30); do
  if python - "$PORT" <<'PY' >/dev/null 2>&1
import json,sys,urllib.request
x=json.load(urllib.request.urlopen('http://127.0.0.1:8000/health/live',timeout=1)); assert x['status']=='live'
PY
  then break; fi
  sleep 0.1
done
python - "$ROOT" <<'PY'
import json,pathlib,urllib.request,sys
root=pathlib.Path(sys.argv[1])
live=json.load(urllib.request.urlopen('http://127.0.0.1:8000/health/live',timeout=2)); ready=json.load(urllib.request.urlopen('http://127.0.0.1:8000/health/ready',timeout=2))
r={'exit_code':0,'live':live,'ready':ready,'product_complete_claimed':ready.get('product_complete')}
(root/'qa/seed_runtime_report.json').write_text(json.dumps(r,ensure_ascii=False,indent=2)+'\n')
print(json.dumps(r,ensure_ascii=False,sort_keys=True))
assert live=={'status':'live'} and ready['contract_version']=='3.2.0' and ready['product_complete'] is False
PY
