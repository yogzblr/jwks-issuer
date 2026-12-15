# piko-issuer configuration

Settings come from the environment. Any setting `NAME` may instead be given as `NAME_FILE` (the file's trimmed content), which is how secrets are supplied. Settings that are themselves file paths (`*_FILE` below) are plain paths. A configuration error prints one line and exits with status 78. Non-secret settings belong in a ConfigMap, secrets in a Secret mounted as files; a change needs a rollout, except for the files marked "re-read".

| Setting | Default | Meaning |
|---|---|---|
| `ISSUER_URL` | required | The `iss` of every token; must equal Piko's `upstream.auth.issuer` |
| `CLUSTERS` | required | `name=audience,...`, for example `k8=piko-k8,agent=piko-agent`. One audience per cluster, all different; a `piko-proxy:` audience is refused (D-14) |
| `EDGE_ADDR` / `SERVICE_ADDR` / `JWKS_ADDR` / `OPS_ADDR` | `:8080` / `:8443` / `:8081` / `:9090` | The four listeners. Each route answers on exactly one of them |
| `BREAKGLASS_ADDR` | off | Admin routes without authentication; must be a loopback address with a port (`127.0.0.1:8082`); reach it with `kubectl port-forward` |
| `SERVICE_AUTH` | `mesh` | `mesh`: trust what the Istio sidecar lets through (grants every scope; the AuthorizationPolicy decides who). `mtls`: require a client certificate from `SERVICE_CLIENT_CA_FILE` and map it through `SERVICE_CLIENTS_FILE` |
| `MESH_TRUST_ACK` | `false` | Set `true` to acknowledge the mesh trust model; otherwise a warning is logged at start |
| `SERVICE_TLS_CERT_FILE`, `SERVICE_TLS_KEY_FILE`, `SERVICE_CLIENT_CA_FILE`, `SERVICE_CLIENTS_FILE` | | `mtls` mode only. **Re-read** when they change (checked once a second); a broken new file keeps the previous content and is logged |
| `TOKEN_TTL` | `600s` | Access token lifetime. Hard maximum `900s`, enforced in configuration, in the token builder and again at signing |
| `TOKEN_TTL_MIN` | `60s` | **Test setting.** Floor for `TOKEN_TTL`; the compose stack lowers it. Leave it alone in production |
| `JWKS_CACHE_TTL` | `10m` | Must equal Piko's `jwks.cache_ttl`. A next key is promoted only after `JWKS_CACHE_TTL + 120s` in the JWKS; a retired key stays `900s + JWKS_CACHE_TTL + 120s` |
| `ROTATION_PERIOD` | `2160h` (90 days) | Age of the active key after which the next key is promoted (when it has been published long enough) |
| `DATABASE_URL` | required | PostgreSQL URL for the runtime role (no DDL). Put no password in it |
| `DATABASE_PASSWORD_FILE` | | **Re-read** for every new connection, so a rotated password applies without a restart |
| `EVENTS_DATABASE_URL` | | Parsed, not used yet: events are written to the main database |
| `SCHEMA_WAIT` | `2m` | How long to wait for the Flyway schema window `[MinSchema, MaxSchema]` (compiled in) before exiting non-zero. The service never migrates |
| `CERT_BINDING` | `require` | `require`, `audit`, `off` (`off` needs `DEV_MODE`) |
| `CERT_TENANT_SOURCE` | `registry` | `subject_ou` and `san_uri_prefix:<prefix>` exist only with `DEV_MODE=true` |
| `ENROLLMENT_MODES` | `single` | `single` or `single,tenant` (reusable tenant keys) |
| `ENROLLMENT_KEY_MAX_USES` | `500` | Ceiling for `max_uses` of a tenant key |
| `ENROLLMENT_TOKEN_TTL` / `ENROLLMENT_TOKEN_MAX_TTL` | `15m` / `48h` | Default and ceiling of an enrollment key's lifetime; startup fails if the default exceeds the ceiling or either is below `1m` |
| `OPENBAO_ADDR` | required | OpenBao address (`http` or `https`) |
| `OPENBAO_CACERT_FILE` | | CA bundle for `https` |
| `OPENBAO_AUTH` | `token-file` | `token-file` (periodic token from `OPENBAO_TOKEN_FILE`, **re-read** when it changes and after a 403) or `kubernetes` (role `OPENBAO_K8S_ROLE`, service-account token `OPENBAO_K8S_JWT_FILE`) |
| `OPENBAO_ROTATE_TOKEN_FILE` | | Token for key creation and rotation (separate policy). **Without it the issuer never creates a next key** and `issuer_keys{state="next"}` stays 0 |
| `TRANSIT_MOUNT`, `TRANSIT_KEY` | `transit`, `piko-jwt` | The Transit key (type `ecdsa-p256`, not exportable, `allow_plaintext_backup=false`; the issuer refuses anything else) |
| `AUTO_CREATE_KEY` | `false` | Create the key when missing (needs the rotation token) |
| `CREDENTIAL_GRACE` | `10m` | How long the previous credential works after `rotate-credential` |
| `AUDIT_FAIL_MODE` | `closed` | `closed`: no token or enrollment without a written audit row (503). `open` is logged at start |
| `RATE_LIMIT_MAX_FAILURES`, `RATE_LIMIT_WINDOW` | `10`, `1m` | Failure throttling per (source, credential prefix) and per agent, in memory per replica. Only failing requests are answered 429 |
| `PRESTOP_DELAY` | `5s` | On SIGTERM readiness fails, the process waits this long, then drains in-flight requests for up to 20 s |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error`. JSON on stdout only; never a token, credential, key or secret |
| `DEV_MODE` | `false` | Allows the development-only settings above; logged as a warning |

## Probes and metrics

`/healthz` (liveness: the process only, no dependency), `/readyz` (readiness: schema inside the window, database reachable, OpenBao reachable or a successful call in the last 30 s, JWKS non-empty, an active key), `/metrics` (Prometheus). No label carries an agent, token, tenant or endpoint id.

## Image

`issuer/Dockerfile`: static binary on `gcr.io/distroless/static-debian12:nonroot` pinned by digest, user 65532, no shell. Run it with a read-only root filesystem. `piko-issuer healthcheck` asks the local `/readyz` (the image has no curl).
