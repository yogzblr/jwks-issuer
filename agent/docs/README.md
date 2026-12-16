# piko-tunnel

`piko-tunnel` connects one local HTTP service to a Piko server through a reverse tunnel. It
authenticates with a short-lived JWT that it renews by itself, and presents a client certificate
(mTLS) read from a folder that another service manages. It is a cloud-native process: configuration
from environment and mounted files, JSON logs on stdout, Prometheus metrics, fast start, graceful stop.

```
agent --(optional HTTP proxy)--> load balancer (mTLS) --> NGINX (revocation check) --> Piko / token endpoints
```

The agent talks to **one base URL** that includes the cluster path, for example
`https://piko.example.com/proxy/k8`: the tunnel goes to `<base>/piko/v1/upstream/<endpoint>`, the token calls
to `<base>/v1/token` and `<base>/v1/enroll`. It never talks to the issuer itself.

## Flags and environment variables

Every flag has the variable `PIKO_<FLAG_IN_UPPER_SNAKE_CASE>`; a flag overrides its variable. **Secrets are never
flag values.** `--piko-url` also reads `PIKO_URL`. Unknown `PIKO_*` variables are logged as warnings (typos).

| Flag | Default | Meaning |
|---|---|---|
| `--endpoint-id` | required | Piko endpoint ID to register (not needed with `--enroll-only`) |
| `--endpoint-url` | required | local service, `http(s)://host:port` (not needed with `--enroll-only`) |
| `--piko-url` | required | base URL through the edge **with the cluster path**; `http` only with `--allow-insecure-piko` |
| `--token-url` | `--piko-url` | base URL for `/v1/token` and `/v1/enroll` |
| `--tenant-id` | required | the **Piko tenant selector** sent as `x-piko-tenant-id` (not the customer tenant). Piko accepts a non-empty selector only for a tenant listed under `upstream.tenants` |
| `--proxy` | | forward proxy for all outbound traffic, `http://` or `socks5://`, **no credentials**; otherwise `HTTPS_PROXY`/`HTTP_PROXY`/`NO_PROXY` are used, and credentials in those two are refused too (exit 78, the value is not printed); use `--proxy-auth-file` |
| `--proxy-auth-file` | | file with `user:password` for `--proxy` |
| `--mtls`, `--mtls-dir` | `false` | present a client certificate from `tls.crt`, `tls.key` (optional `ca.crt`) in the folder |
| `--ca-file`, `--tls-server-name` | | CA bundle and server name used to verify the edge (work with mTLS off) |
| `--credential-store` | `file` | `file` or `k8s-secret` |
| `--credential-file` | `/var/lib/piko-tunnel/credential` | file store path (the UUID is kept next to it as `<path>.uuid`) |
| `--credential-secret-name`, `-namespace`, `-key` | , , `credential` | Kubernetes store (the Secret must already exist) |
| `--enrollment-token-file` | | one-time `pke_` token, used only if no credential exists. The token may also be in `PIKO_ENROLLMENT_TOKEN`; there is **no flag** for it |
| `--agent-uuid` | | fixed agent UUID (lowercase v4); otherwise generated once and stored |
| `--enroll-only` | `false` | enroll, save, exit 0 without a tunnel (Kubernetes Job or init step) |
| `--enroll-timeout` | `5m` | how long to retry enrollment, and to wait for a sibling's credential after a `409`; also the window for the first token |
| `--auth-mode`, `--token-file` | `jwt` | `static` reads a static token file (migration only, no renewal) |
| `--refresh-fraction` | `0.6` | renew at this fraction of the token lifetime (±10 % jitter) |
| `--drain-timeout` | `30s` | time a retired listener has to finish its requests |
| `--backend-ca-file` | | CA bundle for an `https` endpoint URL (verification cannot be disabled) |
| `--metrics-addr` | `:9100` | `/healthz`, `/readyz`, `/metrics` (use `127.0.0.1:9100` for plain Docker) |
| `--log-level` | `info` | `debug`, `info`, `warn`, `error` |
| `--preserve-host`, `--max-connections`, `--request-timeout` | `false`, `1024`, `60s` | forwarding |
| `--allow-insecure-piko` | `false` | accept an `http` URL (tests only; warns on every start) |

`--help` prints the same table. `--version` prints the version.

## Exit codes

`0` clean shutdown (or `--enroll-only` done) · `78` configuration error: bad flag or file, enrollment refused
(`400`, `401`, `403`), `409` for a single agent, unwritable credential store, Piko refusing the first token, or a
token `401` three times in a row · `1` other fatal errors (network, enrollment window exceeded).

## Folder layout and files

| Path | Who writes it | Content |
|---|---|---|
| `--mtls-dir`: `tls.crt`, `tls.key`, `ca.crt` | the certificate service (never the agent) | mounted as a directory, reloaded when it changes |
| `--credential-file` and `<path>.uuid` | the agent | mode 0600, written atomically; the only writable path |
| `--enrollment-token-file` | the operator | removed after a successful enrollment |

## Docker

```
docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges \
  -v /etc/piko/mtls:/etc/piko/mtls:ro -v piko-tunnel-state:/var/lib/piko-tunnel \
  -e PIKO_ENROLLMENT_TOKEN=pke_... \
  piko-tunnel:0.1.0 \
  --piko-url https://piko.example.com/proxy/k8 --tenant-id piko-jwt \
  --endpoint-id acme-gw --endpoint-url http://host.docker.internal:3000 \
  --mtls=true --mtls-dir /etc/piko/mtls --metrics-addr 127.0.0.1:9100
```

A systemd unit is in `deploy/docker/piko-tunnel.service`.

## Kubernetes

`deploy/k8s/` has the ServiceAccount, the Role (get, update, patch on **one** Secret by name; no `create`), the
RoleBinding, the empty credential Secret, a Job that runs `--enroll-only`, and a Deployment with a read-only root
filesystem, resource limits and a NetworkPolicy for the metrics port. Replicas of one agent share the Secret, one UUID
and one credential. Mount the certificate Secret as a directory (never `subPath`) so replaced files are seen.

## Behavior in short

* **Renewal:** at 60 % of the lifetime (±10 %) a new token is minted, a **new** listener is connected, and only then
  is the old one retired. The old session is closed when it has no request in progress (or after `--drain-timeout`).
  There is deliberately no GoAway at handoff (NOTES.md, session 6: Piko turns the next request routed to a GoAway'd
  session into a 502).
* **Failures:** a transient error keeps the current listener and retries with exponential backoff and jitter (1 s to
  60 s); `429` honors `Retry-After`; a JSON `403` means revoked (state `Revoked`, poll every 60 s, tunnel ends at `exp`);
  a `403`, `400`, `495` or `496` that is not JSON, or a TLS rejection, is a certificate problem (reload the files, back
  off), never a revoked agent; `401` is re-tried once if the credential changed on disk, and three in a row exit 78.
* **Probes:** `/healthz` is liveness only; `/readyz` needs state `Ready`, more than 20 % of the token life left, and
  (mTLS on) a valid certificate.
* **Metrics:** `tunnel_state{state}`, `tunnel_token_expiry_seconds`, `tunnel_renewals_total{result}`,
  `tunnel_renew_failures_total{reason}`, `tunnel_listeners`, `tunnel_cert_not_after_seconds` (`-1` without mTLS),
  `tunnel_requests_total{code}`, `tunnel_inflight_requests`, `tunnel_enrollments_total{result}`, `tunnel_build_info`.
* **Logs:** JSON on stdout. Tokens, credentials, enrollment tokens and keys never appear (a type that prints a
  placeholder, tests that scan the output).

## What this program does not do

* It does not issue, deploy or rotate certificates (another service does; the agent only reads and reloads them).
* It cannot revoke a tunnel before the token expires (revocation takes effect at the next renewal, at most one token
  lifetime).
* It does not talk to the issuer: every call goes through the edge.
* It does not use the Piko proxy port (no token authentication in phase 1, decision D-14).
