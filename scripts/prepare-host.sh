#!/usr/bin/env bash
set -euo pipefail

if [ "${EUID}" -ne 0 ]; then
  echo "ERROR: run as root (sudo)" >&2
  exit 77
fi

ROOT_DIR="${1:-./runtime}"
APP_UID="${PDFAPP_UID:-10001}"
APP_GID="${PDFAPP_GID:-10001}"
umask 077

install -d -m 0750 -o "$APP_UID" -g "$APP_GID" \
  "$ROOT_DIR/data" "$ROOT_DIR/data/db" "$ROOT_DIR/data/blobs/original" \
  "$ROOT_DIR/data/blobs/signed" "$ROOT_DIR/data/blobs/staging" \
  "$ROOT_DIR/data/policies" "$ROOT_DIR/data/exports" "$ROOT_DIR/data/tmp" \
  "$ROOT_DIR/data/quarantine" "$ROOT_DIR/data/reports" "$ROOT_DIR/data/backups"
install -d -m 0750 -o root -g "$APP_GID" "$ROOT_DIR/secrets"
install -d -m 0550 -o root -g "$APP_GID" "$ROOT_DIR/secrets/audit_hmac_keyring"
install -d -m 0550 -o root -g "$APP_GID" "$ROOT_DIR/tls"

KEY_ID="audit-$(date -u +%Y%m%d)-001"
if [ ! -f "$ROOT_DIR/secrets/audit_active_key_id" ]; then
  printf '%s\n' "$KEY_ID" > "$ROOT_DIR/secrets/audit_active_key_id"
fi
ACTIVE_KEY_ID="$(tr -d '\r\n' < "$ROOT_DIR/secrets/audit_active_key_id")"
case "$ACTIVE_KEY_ID" in
  audit-[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]-[0-9][0-9][0-9]) ;;
  *) echo 'invalid audit key id' >&2; exit 78 ;;
esac

[ -f "$ROOT_DIR/secrets/audit_hmac_keyring/$ACTIVE_KEY_ID.key" ] || openssl rand 32 > "$ROOT_DIR/secrets/audit_hmac_keyring/$ACTIVE_KEY_ID.key"
for name in session_hmac_key token_pepper; do
  [ -f "$ROOT_DIR/secrets/$name" ] || openssl rand 32 > "$ROOT_DIR/secrets/$name"
done
[ -f "$ROOT_DIR/secrets/bootstrap_admin_password" ] || openssl rand -base64 36 > "$ROOT_DIR/secrets/bootstrap_admin_password"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ ! -f "$ROOT_DIR/secrets/signing.p12" ]; then
  bash "$SCRIPT_DIR/generate-self-signed.sh" "$ROOT_DIR/secrets"
fi

chown root:"$APP_GID" \
  "$ROOT_DIR/secrets/audit_active_key_id" \
  "$ROOT_DIR/secrets/audit_hmac_keyring/$ACTIVE_KEY_ID.key" \
  "$ROOT_DIR/secrets/session_hmac_key" "$ROOT_DIR/secrets/token_pepper" \
  "$ROOT_DIR/secrets/bootstrap_admin_password" \
  "$ROOT_DIR/secrets/signing.p12" "$ROOT_DIR/secrets/signing_passphrase"
chmod 0440 \
  "$ROOT_DIR/secrets/audit_active_key_id" \
  "$ROOT_DIR/secrets/audit_hmac_keyring/$ACTIVE_KEY_ID.key" \
  "$ROOT_DIR/secrets/session_hmac_key" "$ROOT_DIR/secrets/token_pepper" \
  "$ROOT_DIR/secrets/bootstrap_admin_password" \
  "$ROOT_DIR/secrets/signing.p12" "$ROOT_DIR/secrets/signing_passphrase"

if [ -e "$ROOT_DIR/tls/tls.key" ] || [ -e "$ROOT_DIR/tls/tls.crt" ]; then
  if [ ! -f "$ROOT_DIR/tls/tls.key" ] || [ ! -f "$ROOT_DIR/tls/tls.crt" ]; then
    echo 'incomplete TLS material; both tls.key and tls.crt are required' >&2
    exit 78
  fi
  chown root:"$APP_GID" "$ROOT_DIR/tls/tls.key" "$ROOT_DIR/tls/tls.crt"
  chmod 0440 "$ROOT_DIR/tls/tls.key" "$ROOT_DIR/tls/tls.crt"
fi

if [ -f "$ROOT_DIR/secrets/cloudflared_token" ]; then
  chown root:"$APP_GID" "$ROOT_DIR/secrets/cloudflared_token"
  chmod 0440 "$ROOT_DIR/secrets/cloudflared_token"
fi

echo "prepared:$ROOT_DIR active_audit_key:$ACTIVE_KEY_ID"
echo "bootstrap password file:$ROOT_DIR/secrets/bootstrap_admin_password"
