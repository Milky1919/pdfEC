#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/pdfapp-backup-fixture.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/backup/data/db"
python - "$WORK/backup/data/db/pdfapp.sqlite3" <<'PY'
import sqlite3,sys
c=sqlite3.connect(sys.argv[1]); c.execute('create table proof(id integer primary key, value text not null)'); c.execute("insert into proof(value) values('restore-fixture')"); c.commit(); c.close()
PY
( cd "$WORK/backup" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS )
set +e
OUTPUT="$(bash "$ROOT/scripts/restore-verify.sh" "$WORK/backup" 2>&1)"
EC=$?
set -e
ISOLATED=false; grep -q 'restore-isolated:yes' <<<"$OUTPUT" && ISOLATED=true
INTEGRITY=failed; grep -q 'restore-integrity:ok' <<<"$OUTPUT" && INTEGRITY=ok
HASH_OK=false; grep -q 'pdfapp.sqlite3: OK' <<<"$OUTPUT" && HASH_OK=true
python - "$ROOT" "$EC" "$ISOLATED" "$INTEGRITY" "$HASH_OK" <<'PY'
import json,sys,pathlib
root=pathlib.Path(sys.argv[1]); r={'exit_code':int(sys.argv[2]),'restore_isolated':sys.argv[3]=='true','integrity':sys.argv[4],'sha256_verified':sys.argv[5]=='true','restore_root_class':'TMPDIR'}
(root/'qa/restore_test_report.json').write_text(json.dumps(r,ensure_ascii=False,indent=2)+'\n')
print(json.dumps(r,ensure_ascii=False,sort_keys=True))
assert r['exit_code']==0 and r['restore_isolated'] and r['integrity']=='ok' and r['sha256_verified']
PY
