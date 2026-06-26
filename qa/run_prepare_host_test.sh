#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/pdfapp-host-test.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT
set +e
setpriv --reuid=65534 --regid=65534 --clear-groups bash "$ROOT/scripts/prepare-host.sh" "$TMP/nonroot" >"$TMP/nonroot.log" 2>&1
NONROOT_EC=$?
set -e
bash "$ROOT/scripts/prepare-host.sh" "$TMP/root" >"$TMP/root.log" 2>&1
ROOT_EC=$?
ACTIVE="$(tr -d '\r\n' < "$TMP/root/secrets/audit_active_key_id")"
KEY="$TMP/root/secrets/audit_hmac_keyring/$ACTIVE.key"
KEY_MODE="$(stat -c '%a' "$KEY")"
KEY_OWNER="$(stat -c '%u:%g' "$KEY")"
DIR_MODE="$(stat -c '%a' "$TMP/root/secrets/audit_hmac_keyring")"
DIR_OWNER="$(stat -c '%u:%g' "$TMP/root/secrets/audit_hmac_keyring")"
ACTIVE_MODE="$(stat -c '%a' "$TMP/root/secrets/audit_active_key_id")"
SESSION_BYTES="$(stat -c '%s' "$TMP/root/secrets/session_hmac_key")"
PEPPER_BYTES="$(stat -c '%s' "$TMP/root/secrets/token_pepper")"
KEY_BYTES="$(stat -c '%s' "$KEY")"
python - "$ROOT" "$NONROOT_EC" "$ROOT_EC" "$ACTIVE" "$KEY_MODE" "$KEY_OWNER" "$DIR_MODE" "$DIR_OWNER" "$ACTIVE_MODE" "$KEY_BYTES" "$SESSION_BYTES" "$PEPPER_BYTES" <<'INNERPY'
import json,sys,pathlib,re
root=pathlib.Path(sys.argv[1])
r={'nonroot_exit':int(sys.argv[2]),'root_exit':int(sys.argv[3]),'active_key_id':sys.argv[4],'key_mode':sys.argv[5],'key_owner':sys.argv[6],'keyring_mode':sys.argv[7],'keyring_owner':sys.argv[8],'active_id_mode':sys.argv[9],'key_bytes':int(sys.argv[10]),'session_key_bytes':int(sys.argv[11]),'token_pepper_bytes':int(sys.argv[12])}
r['active_key_id_valid']=re.fullmatch(r'audit-[0-9]{8}-[0-9]{3}',r['active_key_id']) is not None
(root/'qa/prepare_host_report.json').write_text(json.dumps(r,ensure_ascii=False,indent=2)+'\n')
print(json.dumps(r,ensure_ascii=False,sort_keys=True))
assert r['nonroot_exit']==77 and r['root_exit']==0 and r['active_key_id_valid']
assert r['key_mode']=='440' and r['key_owner']=='0:10001' and r['keyring_mode']=='550' and r['keyring_owner']=='0:10001' and r['active_id_mode']=='440'
assert r['key_bytes']==r['session_key_bytes']==r['token_pepper_bytes']==32
INNERPY
