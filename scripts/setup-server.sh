#!/usr/bin/env bash
set -euo pipefail

PUBLIC_BASE_URL="${1:?usage: setup-server.sh https://pdf.example.com [bind-address] [port]}"
BIND_ADDRESS="${2:-127.0.0.1}"
PORT="${3:-8080}"
case "$PUBLIC_BASE_URL" in http://*|https://*) ;; *) echo "PUBLIC_BASE_URL must be absolute http(s) URL" >&2; exit 64;; esac

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="$ROOT/docker/.env"
cd "$ROOT"

if [ "${EUID}" -eq 0 ]; then
  bash scripts/prepare-host.sh docker/runtime
else
  sudo bash scripts/prepare-host.sh docker/runtime
fi

cp docker/.env.server.example "$ENV_FILE"
sed -i \
  -e "s|^HOST_BIND_ADDRESS=.*$|HOST_BIND_ADDRESS=$BIND_ADDRESS|" \
  -e "s|^HOST_HTTP_PORT=.*$|HOST_HTTP_PORT=$PORT|" \
  -e "s|^PDFAPP_PUBLIC_BASE_URL=.*$|PDFAPP_PUBLIC_BASE_URL=${PUBLIC_BASE_URL%/}|" \
  "$ENV_FILE"

docker compose --env-file "$ENV_FILE" -f docker/compose.yaml build --pull=false
docker compose --env-file "$ENV_FILE" -f docker/compose.yaml -f docker/compose.bootstrap.yaml --profile bootstrap run --rm bootstrap
docker compose --env-file "$ENV_FILE" -f docker/compose.yaml up -d --remove-orphans

for _ in $(seq 1 60); do
  if curl -fsS "http://127.0.0.1:$PORT/health/ready" | grep -q '"status":"ready"'; then
    echo "PDFAPP is ready: ${PUBLIC_BASE_URL%/}/"
    echo "Initial administrator password file: docker/runtime/secrets/bootstrap_admin_password"
    exit 0
  fi
  sleep 2
done
echo "application did not become ready" >&2
docker compose --env-file "$ENV_FILE" -f docker/compose.yaml ps
exit 1
