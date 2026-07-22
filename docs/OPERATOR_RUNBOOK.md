# PDFAPP Operator Runbook

## Supported deployment model

The same Linux container image and application code are used on:

- Windows Docker Desktop with Linux containers, accessed through localhost or a private-LAN IPv4 address.
- A single Linux Docker Engine / Compose v2 host behind an HTTPS reverse proxy.
- A Dockge stack, optionally exposed by a Cloudflare Tunnel profile.

The public origin is configured with `PDFAPP_PUBLIC_BASE_URL`; no generated reviewer URL is tied to `localhost`. Horizontal multi-host deployment is outside this SQLite profile.

## Windows Docker Desktop

From PowerShell in the repository root:

```powershell
.\tools\setup_local.ps1
```

The script selects a private-LAN IPv4 address when possible, writes the ignored `docker/.env`, builds the image, creates runtime secrets, bootstraps the administrator, starts Compose, and waits for readiness. To select the advertised address explicitly:

```powershell
.\tools\setup_local.ps1 -PublicBaseUrl http://192.168.1.50:8080 -BindAddress 0.0.0.0 -Port 8080
```

Open the canonical URL printed by the script. Because the application validates mutation origins, do not substitute `127.0.0.1` or `localhost` for the configured LAN hostname/IP when using the browser.

Allow the selected TCP port through Windows Firewall only on trusted/private networks when another LAN device must connect. The initial administrator password remains in `docker/runtime/secrets/bootstrap_admin_password`; change it after first login.

Verify an existing deployment:

```powershell
.\tools\verify_deployment.ps1 http://127.0.0.1:8080
docker compose --env-file docker/.env -f docker/compose.yaml ps
```

## Linux server behind HTTPS

Point the external reverse proxy to `127.0.0.1:8080` and preserve `Host`, `X-Forwarded-For`, and `X-Forwarded-Proto`. Then run:

```bash
bash scripts/setup-server.sh https://pdf.example.com
bash scripts/verify-deployment.sh http://127.0.0.1:8080
```

The default server template binds the origin port to loopback. TLS is expected to terminate at Caddy, Nginx, Traefik, a load balancer, or a tunnel. `PDFAPP_PUBLIC_BASE_URL` must be the URL that users actually open.

For direct TLS termination in the bundled Nginx, install a certificate as `docker/runtime/tls/tls.crt` and its key as `docker/runtime/tls/tls.key`, set host ports 80/443, and start with both files:

```bash
bash scripts/prepare-host.sh docker/runtime
docker compose --env-file docker/.env -f docker/compose.yaml -f docker/compose.tls.yaml up -d
```

`prepare-host.sh` sets both TLS files to `root:10001` mode `0440`; the TLS Compose overlay grants only the proxy that supplemental group. The bundled redirect assumes the public HTTPS port is the standard port 443. Use the upstream reverse-proxy profile for non-standard external ports.

## Dockge and optional Cloudflare Tunnel

Use `compose.dockge.yaml` when the stack directory is the repository root. Prepare `runtime/` with `scripts/prepare-host.sh runtime`, supply the environment values from `docker/.env.server.example`, and set `PDFAPP_PUBLIC_BASE_URL` to the external HTTPS origin.

Before the first normal start, run the isolated one-shot administrator bootstrap from Dockge's console (or the host):

```bash
docker compose --env-file .env -f compose.dockge.yaml --profile bootstrap run --rm bootstrap
docker compose --env-file .env -f compose.dockge.yaml up -d
```

Cloudflare is optional. For a tunnel, create `runtime/secrets/cloudflared_token`, configure its public hostname to the internal origin `http://proxy:8080`, and enable the `tunnel` profile:

```bash
bash scripts/prepare-host.sh runtime
docker compose --env-file .env -f compose.dockge.yaml --profile tunnel up -d
```

The tunnel container runs as `10001:10001`, matching the token's `root:10001`/`0440` access policy.

Do not expose the web service directly; all browser traffic goes through `proxy` so request limits and security headers are applied.

## Lifecycle operations

Readiness:

```bash
curl -fsS http://127.0.0.1:8080/health/live
curl -fsS http://127.0.0.1:8080/health/ready
```

Stop without deleting persistent data:

```bash
docker compose --env-file docker/.env -f docker/compose.yaml down
```

Back up the entire runtime data directory while the stack is stopped, or use the supplied isolated restore verification. Secrets and signing material require a separate protected backup; losing audit keys prevents historical HMAC verification.

```powershell
.\tools\check_persistence.ps1
.\tools\run_restore_evidence.ps1
```

## Multi-architecture image

The Dockerfile uses distribution packages without an x86-only download. Build and publish both supported platforms with Buildx when required:

```bash
docker buildx build --platform linux/amd64,linux/arm64 -f docker/Dockerfile -t registry.example/pdfapp:3.2.0 --push .
```

An image archive created with `docker save` is normally architecture-specific; use an appropriate archive or a multi-platform registry tag for each server.

## Security rules

- Never commit `.env`, `runtime/`, passwords, PKCS#12 files, or HMAC keys.
- Production uses HTTPS, Secure cookies, and an external public base URL.
- No test user is created unless `PDFAPP_DEV_SEED_USERS=true` is explicitly selected in an isolated development environment.
- Replace the bootstrap password immediately and restrict access to runtime secret files.
- A self-signed signing certificate proves cryptographic integrity but is not automatically AATL-trusted in Acrobat.
