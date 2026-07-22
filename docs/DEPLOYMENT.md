# Portable deployment profiles

| Profile | Public entry point | Cookie mode | Compose files |
|---|---|---|---|
| Windows / LAN | `http://<LAN-IP>:8080` | non-`__Host-`, non-Secure | `docker/compose.yaml` |
| Server proxy | `https://<domain>` | `__Host-`, Secure | `docker/compose.yaml` |
| Direct TLS | `https://<domain>` | `__Host-`, Secure | base plus `docker/compose.tls.yaml` |
| Dockge / tunnel | `https://<domain>` | `__Host-`, Secure | `compose.dockge.yaml`, profile `tunnel` |

All profiles run the same `pdfapp-complete:3.2.0` image. Only host bindings, public origin, cookie security, volumes, and optional ingress differ.

Required persistent paths are `/data` for records and `/run/secrets/*` for key material. The application never derives public links from the container hostname or request-local `localhost`; it uses the configured public base URL.

The default topology is a single host with Nginx, web, signer, and worker services. The signer and worker have no external network. For multi-host scaling, migrate the database and job leasing to a shared transactional database before adding replicas.
