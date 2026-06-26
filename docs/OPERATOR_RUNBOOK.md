# Operator Runbook

## Scope

This runbook covers the local Windows PowerShell deployment profile for the PDF confirmation, electronic signature, and electronic transaction preservation system v3.2.0.

## Runtime Preparation

1. Create the local Docker environment file from `docker/.env.example`, setting host ports and `HOST_IMAGE_TAG=pdfapp-complete:3.2.0`.
2. Prepare runtime directories and secrets:
   - `tools/create_runtime_env.ps1`
   - `tools/prepare_runtime_container.ps1`
   - `tools/fix_runtime_permissions.ps1`
3. Build the product image:
   - `docker build --pull=false -f docker/Dockerfile -t pdfapp-complete:3.2.0 .`

## Start And Migrate

1. Start services:
   - `docker compose -f docker/compose.yaml up -d`
2. Run migration:
   - `docker compose -f docker/compose.yaml run --rm web python -m app.main migrate`
3. Check readiness:
   - `Invoke-WebRequest http://127.0.0.1:18000/health/live`
   - `Invoke-WebRequest http://127.0.0.1:18000/health/ready`
   - `Invoke-WebRequest http://127.0.0.1:18000/api/internal/health/ready`

## Verification

Run the built-in product workflow self-test:

`docker compose -f docker/compose.yaml run --rm web python -m app.main selftest`

The self-test uploads a real PDF, binds reviewers, records all reviewer OK decisions, signs the PDF with pyHanko, validates the signature, verifies audit HMAC tamper/delete/wrong-key detection, checks one-byte PDF modification detection, exercises change request approval controls, and exports CSV/JSON/PDF/evidence ZIP artifacts.

Run Release Gates:

`tools/run_release_gates_in_docker.ps1`

Expected result: `SUMMARY 11/11 passed`.

## Persistence And Restore

1. Validate persistence after restart:
   - `tools/check_persistence.ps1`
2. Validate isolated restore:
   - `tools/run_restore_evidence.ps1`

Restore verification must run inside a Docker Linux container and must not require WSL.

## Shutdown And Cleanup

Stop services:

`docker compose -f docker/compose.yaml down`

Remove local runtime secrets only after collecting evidence:

`tools/cleanup_runtime_secrets.ps1`
