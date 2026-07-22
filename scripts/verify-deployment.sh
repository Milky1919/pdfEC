#!/usr/bin/env bash
set -euo pipefail
BASE="${1:-http://127.0.0.1:8080}"
BASE="${BASE%/}"
for path in /health/live / /reviewer; do
  curl -fsS -o /dev/null "$BASE$path"
  echo "PASS $path"
done
READY="$(curl -fsS "$BASE/health/ready")"
printf '%s' "$READY" | grep -q '"status":"ready"'
printf '%s' "$READY" | grep -q '"product_complete":true'
echo "PASS /health/ready"
