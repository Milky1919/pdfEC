#!/usr/bin/env bash
set -euo pipefail
BACKUP="${1:?backup directory required}"
TEST_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/pdfapp-restore-test.XXXXXX")"
trap 'rm -rf "$TEST_ROOT"' EXIT
case "$TEST_ROOT" in /data*|./runtime*|/var/lib/pdfapp*) echo "unsafe restore target" >&2; exit 90;; esac
cp -a "$BACKUP/." "$TEST_ROOT/"
( cd "$TEST_ROOT" && sha256sum -c SHA256SUMS )
python - "$TEST_ROOT" <<'PYRESTORE'
import sqlite3,sys,pathlib
root=pathlib.Path(sys.argv[1])
dbs=list(root.rglob('*.sqlite3'))
assert len(dbs)==1, f'expected exactly one sqlite database, got {len(dbs)}'
c=sqlite3.connect(dbs[0])
assert c.execute('PRAGMA integrity_check').fetchone()[0]=='ok'
c.close()
print('restore-integrity:ok')
PYRESTORE
printf 'restore-test-root-class:TMPDIR\n'
printf 'restore-isolated:yes\n'
