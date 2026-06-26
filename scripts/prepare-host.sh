#!/usr/bin/env bash
set -euo pipefail
if [ "${EUID}" -ne 0 ]; then echo "ERROR: run as root (sudo)" >&2; exit 77; fi
ROOT_DIR="${1:-./runtime}"
install -d -m 0750 -o 10001 -g 10001 "$ROOT_DIR/data" "$ROOT_DIR/data/db" "$ROOT_DIR/data/blobs/original" "$ROOT_DIR/data/blobs/signed" "$ROOT_DIR/data/blobs/staging" "$ROOT_DIR/data/policies" "$ROOT_DIR/data/exports" "$ROOT_DIR/data/tmp" "$ROOT_DIR/data/quarantine" "$ROOT_DIR/data/reports" "$ROOT_DIR/data/backups"
install -d -m 0750 -o root -g 10001 "$ROOT_DIR/secrets"
install -d -m 0550 -o root -g 10001 "$ROOT_DIR/secrets/audit_hmac_keyring"
KEY_ID="audit-$(date -u +%Y%m%d)-001"
if [ ! -f "$ROOT_DIR/secrets/audit_active_key_id" ]; then printf '%s\n' "$KEY_ID" > "$ROOT_DIR/secrets/audit_active_key_id"; fi
ACTIVE_KEY_ID="$(tr -d '\r\n' < "$ROOT_DIR/secrets/audit_active_key_id")"
case "$ACTIVE_KEY_ID" in audit-[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]-[0-9][0-9][0-9]) ;; *) echo 'invalid audit key id' >&2; exit 78;; esac
[ -f "$ROOT_DIR/secrets/audit_hmac_keyring/$ACTIVE_KEY_ID.key" ] || openssl rand 32 > "$ROOT_DIR/secrets/audit_hmac_keyring/$ACTIVE_KEY_ID.key"
for name in session_hmac_key token_pepper; do
  [ -f "$ROOT_DIR/secrets/$name" ] || openssl rand 32 > "$ROOT_DIR/secrets/$name"
done
chown root:10001 "$ROOT_DIR/secrets/audit_active_key_id" "$ROOT_DIR/secrets/audit_hmac_keyring/$ACTIVE_KEY_ID.key" "$ROOT_DIR/secrets/session_hmac_key" "$ROOT_DIR/secrets/token_pepper"
chmod 0440 "$ROOT_DIR/secrets/audit_active_key_id" "$ROOT_DIR/secrets/audit_hmac_keyring/$ACTIVE_KEY_ID.key" "$ROOT_DIR/secrets/session_hmac_key" "$ROOT_DIR/secrets/token_pepper"
echo "prepared:$ROOT_DIR active_audit_key:$ACTIVE_KEY_ID"
