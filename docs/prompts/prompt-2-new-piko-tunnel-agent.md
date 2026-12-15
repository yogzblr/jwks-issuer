# Prompt 2 (v3.2): build the `piko-tunnel` agent (Go, new repository)

You are an AI coding agent. Build a standalone Go program, `piko-tunnel`, that connects one local HTTP service to a Piko server through a reverse tunnel. It authenticates with a short-lived JWT that it renews by itself, and optionally presents a client certificate (mTLS) read from a folder. It runs in a container (Kubernetes or Docker) and is operated like any cloud-native service: configuration from environment and mounted files, JSON logs on stdout, Prometheus metrics, fast start and graceful stop.

**What changed in v3.2 (decision D-15).** The agent **generates its own UUID**, saves it in the credential store **before** it enrolls, and sends it in the enroll body; the issuer binds it to the certificate and uses it as the agent id. One certificate is one agent: a second enrollment gets `409`. For a **replicated** agent (Kubernetes replicas share one certificate, one Secret and one agent id) a `409` with `agent_kind: replicated` means "a sibling is enrolling or has enrolled": wait for the credential in the shared store and use it. A new flag `--enroll-only` enrolls, saves and exits, for a Kubernetes Job or init step.

This version replaces v1. Changes from v1: the token calls no longer go to the issuer. They go through the **edge** (NGINX, then the Istio ingress gateway), which forwards them to the issuer, so the agent never talks to the issuer itself; the base URL now carries a **cluster path** (`/proxy/<cluster>`); an edge `403` is told apart from an issuer `403`; there is an optional one-time-token enrollment flow; the credential can be persisted safely; and the production items in section 7 are new.

---

## 1. Context: the path and who talks to whom (do not re-decide)

```
agent --(optional HTTP proxy)--> LB (terminates mTLS, validates the client certificate)
   --> NGINX (revocation check through an OCSP service; routes by path)
        |-- /proxy/<cluster>/ (tunnel)                          --> Piko server (verifies the JWT against the issuer JWKS)
        '-- /proxy/<cluster>/v1/enroll, /v1/token               --> Istio gateway --> issuer (internal)
```

- **Decision D-14 (no change to this agent):** the Piko proxy port (8000) has no token authentication in phase 1 and is reachable only by internal callers. The agent never uses it. The agent only opens the upstream tunnel and calls the token and enroll paths; its tokens carry an upstream cluster audience only.
- **Piko is used unmodified.** It validates the JWT (signature against the issuer's JWKS, `iss`, `aud`, `exp`, and the claim `piko.endpoints`). The agent never talks to the issuer. Only the Piko server (JWKS), the Istio gateway (enroll and token) and internal services reach the issuer.
- The agent has **one external base URL for both the tunnel and the token calls**, and it **includes the cluster path**: `--piko-url https://piko.example.com/proxy/k8`. The tunnel is opened under that base (`<base>/piko/v1/upstream/<endpoint>` is what NGINX strips to the Piko path) and the token calls go to `<base>/v1/token` and `<base>/v1/enroll`. A separate `--token-url` is allowed and defaults to `--piko-url`. **The URL path prefix must be preserved** when the agent builds every request (see the Phase 0 check below).
- **mTLS authenticates the client** at the load balancer; NGINX checks revocation (an OCSP service) on every request. The JWT **authorizes** which endpoints the agent may serve, for the cluster in the URL. The agent does not know about OCSP; it only sees an accepted or rejected request.
- **Phase 0 check (do this first and record it in `docs/NOTES.md`):** at the pinned Piko commit, find how `client.Upstream{URL: ...}` builds the websocket URL. If a path prefix in `URL` is **kept** (for example `https://h/proxy/k8` becomes `wss://h/proxy/k8/piko/v1/upstream/<id>`), use the SDK as planned. If the prefix is **dropped**, the agent must dial the upstream path itself or wrap the SDK dialer so the prefix is added; do not change Piko. Test P-33 covers it.
- **mTLS certificates are managed outside this program.** Another service issues, deploys and rotates them (Kubernetes Secret or a volume on a VM). The agent only **reads** the files and reloads them when they change. It never writes into the certificate folder.
- **Piko SDK facts** (commit `5582231`): `client.Upstream{URL, Token, TenantID, TLSConfig, ProxyURL, ...}`; `Listen(ctx, endpointID)` connects synchronously and returns a `net.Listener` with `Shutdown()`; `Token` is a plain string read on each reconnect, so **never mutate an `Upstream`, build a new one**; HTTP 401 is non-retryable; `Close()` sends GoAway and `Shutdown()` closes; several listeners for one endpoint are served round-robin, which makes an overlapped handoff possible; the module needs Go 1.25.5 or later; Piko closes a tunnel at the token's `exp`.
- **Licence rule:** Apache-2.0, MIT, BSD-2/3, ISC. The SDK pulls in `github.com/andydunstall/yamux`, a fork of HashiCorp yamux under **MPL-2.0** (confirmed). Unmodified use was accepted for tests; **a decision for the shipped binary is still open** (D-10). Configure the licence gate with an explicit, named exception for that one module and fail on anything else; write the exception and its status in `docs/NOTES.md`.

## 2. Agent-facing API at the edge (the contract this agent consumes)

Base URL `--token-url` (default `--piko-url`, which already ends in `/proxy/<cluster>`). Both calls go through the same proxy, client certificate and TLS configuration as the tunnel.

`POST /v1/token`
- `Authorization: Bearer pkc_...` (the agent's long-lived credential).
- Response `200`: `{"access_token":"<jwt>","token_type":"Bearer","expires_at":"<RFC3339>","expires_in":600}`.
- `401` bad credential; `403` agent, endpoint, tenant or cluster revoked or not allowed (the body never says which); `429` with `Retry-After`; `5xx` and network errors are transient.
- **Two kinds of `403`.** An answer from the **issuer** has `Content-Type: application/json` (`{"error":"forbidden"}`). A `403` from the **edge** (NGINX: certificate revoked, unknown issuer, LB verdict not `SUCCESS`) is not JSON (usually `text/html`). The agent treats a JSON `403` as "revoked" (stop renewing, poll every 60 s) and a non-JSON `403` as a certificate problem (reload certificates, back off), never as a revoked agent.

`POST /v1/enroll` (only used when an enrollment token is supplied)
- `Authorization: Bearer pke_...` (a **one-time** enrollment token created by an internal enrollment service).
- Body: `{"agent_uuid":"<canonical lowercase UUID v4>"}` (generated by the agent, section 4.3).
- Response `200`: `{"agent_id":"..","tenant_id":"..","agent_kind":"single|replicated","credential":"pkc_...","access_token":"<jwt>","expires_at":"..","expires_in":600}`. The credential is shown **only once**. `agent_id` equals the UUID sent (or the id pre-assigned to a one-time token).
- `401` unknown, expired, exhausted or already used key (indistinguishable); `400` malformed UUID; `403` not allowed (certificate not registered, wrong tenant, UUID owned by another certificate; the body never says which); `409` this certificate is already enrolled (body `{"error":"already_enrolled","agent_kind":"single|replicated"}`); `429`.
- The key may be a one-time token or a reusable per-tenant key; the agent handles both the same way.

The agent never sends edge headers or secrets (`X-Client-*`, `X-Piko-Cluster`, and so on are added by NGINX from the path and the LB). It **never** sends `X-Piko-Tenant-Id`: `--tenant-id` is the Piko selector (`piko-jwt`), not the customer tenant, and the issuer refuses a header that differs from the agent's registry tenant (K-4). It **may** send `X-Piko-Endpoint-Id` (the endpoint it registers, which must be among its assigned endpoints) as an informational value; the issuer cross-checks it and refuses a mismatch, and it is never authority.

## 3. Command line and environment

Every flag has an environment variable (the name is the flag in upper case with `PIKO_` and underscores). A flag overrides its variable. **Secrets are never flag values** (a command line is visible to every process on the host). The credential and the static token are files. The one-time enrollment token may also come from the environment variable `PIKO_ENROLLMENT_TOKEN` (section 4.3), because it is single use and short lived; there is deliberately no `--enrollment-token` flag.

| Flag | Required | Meaning |
|---|---|---|
| `--endpoint-id` | yes | Piko endpoint ID to register |
| `--endpoint-url` | yes | Local service to forward to, `http(s)://host:port` |
| `--piko-url` | yes | Base URL through the edge **including the cluster path**, for example `https://piko.example.com/proxy/k8` (`http` only with `--allow-insecure-piko`, tests only) |
| `--token-url` | no | Base URL for `/v1/token` and `/v1/enroll` (same cluster path); default `--piko-url` |
| `--tenant-id` | yes | Piko tenant selector, sent to Piko only as `x-piko-tenant-id`; never sent to the issuer |
| `--proxy` | no | Forward proxy for **all outbound traffic** (Piko and token calls) |
| `--mtls` | no, `false` | `true` presents a client certificate |
| `--mtls-dir` | if `--mtls=true` | Folder with `tls.crt`, `tls.key`, optional `ca.crt` |
| `--credential-store` | no, `file` | `file` or `k8s-secret` (section 4.3a) |
| `--credential-file` | `file` store, `jwt` mode | Path of the `pkc_` credential file; default `/var/lib/piko-tunnel/credential`. **Re-read on every renewal.** Docker and VMs set this (usually through `PIKO_CREDENTIAL_FILE`) |
| `--credential-secret-name` | `k8s-secret` store | Name of the Kubernetes Secret that holds the credential |
| `--credential-secret-namespace` | no | Default: the pod's own namespace, read from the service-account namespace file |
| `--credential-secret-key` | no, `credential` | Key inside the Secret |
| `--enrollment-token-file` | no | File with a one-time `pke_` token; used only if the credential file does not exist yet |
| env `PIKO_ENROLLMENT_TOKEN` | no | The same one-time token given directly in the environment (for example from a Kubernetes Secret through `secretKeyRef`). No flag exists for it |
| `--auth-mode` / `--token-file` | no | `jwt` (default) or `static` (migration only; reads a static token file) |
| `--refresh-fraction` | no, `0.6` | Renew at this fraction of the token lifetime |
| `--drain-timeout` | no, `30s` | Time the old listener has to finish in-flight requests |
| `--backend-ca-file` | no | CA bundle for an `https` endpoint URL |
| `--metrics-addr` | no, `:9100` | Serves `/healthz`, `/readyz`, `/metrics` |
| `--log-level` | no, `info` | `debug`, `info`, `warn`, `error` |
| `--ca-file` | no | CA bundle used to verify the Piko and token servers (overrides `ca.crt` in the mTLS folder; works with mTLS off) |
| `--tls-server-name` | no | Override the TLS server name used to verify the edge (when the URL is an IP or an internal name) |
| `--enroll-timeout` | no, `5m` | How long to retry enrollment on network errors, and how long a replica waits for a sibling's credential after a `409` |
| `--enroll-only` | no, `false` | Enroll if needed, save the UUID and credential, then exit 0 without opening a tunnel (Kubernetes Job or init step; the recommended pattern for replicated agents) |
| `--allow-insecure-piko` | no, `false` | Allow an `http` Piko or token URL (tests only; logs a warning on every start) |
| `--preserve-host` | no, `false` | Forward the original `Host` header to the backend |
| `--max-connections` | no, `1024` | Cap on concurrent forwarded connections |
| `--request-timeout` | no, `60s` | Backend response header timeout |

Validation at start; exit code **78** with a one-line error naming the flag, never a stack trace:
- `--mtls=true` with a missing folder, missing `tls.crt` or `tls.key`, an unparsable pair, a key that does not match, or an already expired certificate. A key file readable by group or others is only a warning.
- `--mtls=false` with `--mtls-dir` set: warn and ignore.
- URLs that do not parse, a non-`https` Piko or token URL without the test flag, an unsupported proxy scheme.
- `jwt` mode without a credential file **and** without an enrollment token (file or environment); `static` mode without a token file.
- An enrollment token given **both** as a file and in the environment: exit 78 (ambiguous, say which two sources). An enrollment token that is empty after trimming whitespace, or does not start with `pke_`, or contains anything outside the base64url alphabet after the prefix: exit 78 with a one-line message that does **not** echo the value.
Exit codes: `0` clean shutdown, `78` configuration error (including a token 401 three times in a row), `1` other fatal errors.

### 3.1 Environment variable reference and audit

Rule: every flag has the variable `PIKO_<FLAG_IN_UPPER_SNAKE_CASE>` (for example `--endpoint-url` is `PIKO_ENDPOINT_URL`); a flag overrides its variable; booleans accept `true` or `false`; an unset variable means the default. Standard proxy variables are also honored **only when `--proxy` is unset**: `HTTPS_PROXY` and `NO_PROXY`, and log which one was used. Two extra variables are read directly: `PIKO_ENROLLMENT_TOKEN` (secret, no flag exists) and `POD_NAMESPACE` (optional fallback for the namespace of the `k8s-secret` store).

| Variable | Docker and VM | Kubernetes | Secret? | Note |
|---|---|---|---|---|
| `PIKO_PIKO_URL` | required | required (ConfigMap) | no | Read as the flag `--piko-url`; keep the odd doubled name out of the docs by also accepting `PIKO_URL` as an alias |
| `PIKO_TOKEN_URL` | optional | optional | no | Default is the Piko URL |
| `PIKO_TENANT_ID` | required | required | no | The Piko tenant selector sent as `x-piko-tenant-id`, not the customer tenant; document the difference in the README |
| `PIKO_ENDPOINT_ID`, `PIKO_ENDPOINT_URL` | required | required | no | One endpoint per process |
| `PIKO_PROXY` | optional | optional | **maybe** | A proxy URL may contain a user and password. Reject credentials in `--proxy` (exit 78) and read them from `PIKO_PROXY_AUTH_FILE` (`user:password` in a file) instead |
| `PIKO_MTLS`, `PIKO_MTLS_DIR` | optional | optional | no | The folder content is secret, the path is not |
| `PIKO_CA_FILE`, `PIKO_TLS_SERVER_NAME` | optional | optional | no | New in this audit |
| `PIKO_CREDENTIAL_STORE` | `file` | `k8s-secret` or `file` | no | |
| `PIKO_CREDENTIAL_FILE` | **the Docker answer**: any writable path, mounted volume | only with the `file` store (read-only mounted Secret, or a PVC) | no (path) | Default `/var/lib/piko-tunnel/credential` |
| `PIKO_CREDENTIAL_SECRET_NAME`, `_NAMESPACE`, `_KEY` | n/a | **the Kubernetes answer** | no | Namespace defaults to the pod's own |
| `PIKO_ENROLLMENT_TOKEN_FILE` | optional | optional | no (path) | |
| `PIKO_ENROLLMENT_TOKEN` | optional | optional (`secretKeyRef`) | **yes** | Environment only, never a flag; unset after reading |
| `PIKO_AUTH_MODE`, `PIKO_TOKEN_FILE` | `jwt` | `jwt` | no (path) | `static` is for migration only |
| `PIKO_REFRESH_FRACTION`, `PIKO_DRAIN_TIMEOUT` | optional | optional | no | |
| `PIKO_BACKEND_CA_FILE`, `PIKO_PRESERVE_HOST`, `PIKO_MAX_CONNECTIONS`, `PIKO_REQUEST_TIMEOUT` | optional | optional | no | |
| `PIKO_METRICS_ADDR` | `127.0.0.1:9100` | `:9100` | no | |
| `PIKO_LOG_LEVEL` | optional | optional | no | Logs are JSON on stdout only |
| `PIKO_ENROLL_TIMEOUT`, `PIKO_ENROLL_ONLY`, `PIKO_ALLOW_INSECURE_PIKO` | optional | optional | no | |
| `PIKO_AGENT_UUID` | optional | optional | no | Fixed agent UUID; otherwise generated once and stored |

Audit findings and what this prompt now requires:
1. **The credential location had no Kubernetes option** other than a PVC or a pre-made Secret mount. Fixed by the `k8s-secret` store.
2. **A proxy URL can carry a password.** Fixed: credentials in `--proxy` are rejected; use `PIKO_PROXY_AUTH_FILE`.
3. **No CA setting when mTLS is off.** Fixed: `--ca-file` and `--tls-server-name`.
4. **`PIKO_PIKO_URL` is ugly.** Fixed with the alias `PIKO_URL`.
5. **`--tenant-id` is easily confused with the customer tenant.** Kept for compatibility; the README and log lines call it the "Piko tenant selector".
6. **No secret may be logged or printed:** `--help`, `--version`, the startup configuration dump (log the effective settings at `info` with secrets and `PIKO_PROXY_AUTH_FILE` content omitted) and the metrics labels are covered by test P-26.
7. **Unknown `PIKO_*` variables:** log a warning naming each one (catches typos such as `PIKO_CREDENTIAL_FIL`), never fail.
8. **Validation errors** name the variable or flag that was wrong, in the form the user set it.

## 4. Behavior

### 4.1 Certificate source (`internal/tlsreload`)
- One `CertSource` reads `tls.crt` and `tls.key` and caches the parsed pair. `GetClientCertificate`, used in every handshake to the token backend **and** to Piko, checks the files' modification time and size at most once every 5 s, resolving symlinks (a replaced Kubernetes Secret is a symlink swap). A new invalid or half-written pair keeps the previous one and logs a warning once per change.
- **Open tunnels are untouched by a reload.** Only new handshakes use the new pair. mTLS off: no client certificate is offered.
- One shared `*tls.Config`: TLS 1.2 minimum, `RootCAs` from `ca.crt` if present, otherwise system roots.
- Export the seconds until the certificate expires; warn at 14 days, error at 3 days, once per hour.

### 4.2 Token client (`internal/tokenclient`)
- `Mint(ctx)` posts to `/v1/token`: connect timeout 5 s, total 15 s, response limit 64 KB, shared TLS config and proxy. Read the credential file **on every call**. If the answer is 401 and the file changed since the last attempt, retry once with the new content before counting a failure (credential rotation without a restart).
- Trust `expires_at` minus a small skew guard; if `expires_in` disagrees by more than 60 s, use `expires_in` from the moment of receipt and log it.
- `Enroll(ctx)` posts to `/v1/enroll` with the one-time token (see 4.3).

### 4.3 First start and enrollment
1. If the credential file exists, use it. Skip enrollment even if an enrollment token is also present.
2. Otherwise **load or create the agent UUID**: read `agent_uuid` from the credential store; if absent, generate a version 4 UUID with `crypto/rand` (no third-party library) and **save it through the store before calling the backend** (so a retry, a restart or a lost response reuses the same UUID). `PIKO_AGENT_UUID` (optional) supplies a fixed UUID instead, for operators who pre-assign it; it must be a valid canonical UUID or the agent exits 78.
   Then, with an enrollment token from the file or from `PIKO_ENROLLMENT_TOKEN` (read once at start, trimmed): **first call the credential store's `Probe`** (for the file store: create and remove a temporary file in the directory; for the Kubernetes store: the dry-run patch). If not, exit 78 **without calling the backend**, so that the single-use token is not burned.
3. Call `/v1/enroll` with the key in `Authorization` and the UUID in the body. Save the returned credential through the credential store (4.3a). For the `file` store, write it atomically (temp file in the same directory, mode 0600, fsync, rename) **before** using the first access token. Never log the credential, the enrollment token or the token.
4. On `400`, `401`, `403` log a clear one-line reason and exit 78 (these are not retried). On `409`: if the body says `agent_kind: replicated` and the store is shared (the `k8s-secret` store, or a `file` store on a shared volume), **poll the store's `Load` every 2 s up to `--enroll-timeout`** for the credential that a sibling replica saves; when it appears, adopt the stored UUID and credential (log that a sibling enrolled) and continue; if it does not appear in time, exit 78 saying the agent must be reset. For `agent_kind: single`, or a store that is not shared, `409` exits 78 needing an operator (`reset-enrollment`, then a new key). On network errors and 5xx retry with backoff for up to `--enroll-timeout` (default 5 m), then exit 1. A retry after a lost response is safe only if the backend returns `409`; handle that as an error that needs an operator (a new enrollment token).
5. After the credential exists in the store the enrollment token is not read or used again, whichever source it came from. Right after reading `PIKO_ENROLLMENT_TOKEN` call `os.Unsetenv` so the value is not inherited by anything the process starts and does not appear in any dump the program makes; document that the original process environment (`/proc/<pid>/environ`, `docker inspect`, the pod spec) still shows it, so the environment source is only as private as those places. After a successful enrollment, when the token came from a file and the directory is writable, truncate then remove the file; a failure to do so is a warning only. A token left in a Secret or environment is useless once spent, but the runbook says to remove it from the Secret. Document that on Kubernetes the recommended pattern is for the enrollment service to provision the credential Secret, so the pod needs no writable state; enrollment by the agent is for VMs and Docker with a small persistent volume.

### 4.3a Credential store (`internal/credstore`)
One interface, `Load() (credential, found, err)`, `Save(credential) error`, `Probe() error` (can we save?), two implementations. Everything in 4.2 and 4.3 uses the interface; no other code touches files or the Kubernetes API.
- **`file` store.** As described in 4.3: atomic write, mode 0600, directory writability probe. This is the Docker and VM store; the path comes from `PIKO_CREDENTIAL_FILE`.
- **`k8s-secret` store (in-cluster only).** Talk to the Kubernetes API with `net/http` (no `client-go`): host and port from `KUBERNETES_SERVICE_HOST` and `KUBERNETES_SERVICE_PORT`, bearer token from `/var/run/secrets/kubernetes.io/serviceaccount/token` (**re-read on every request**; it is a projected token that rotates), CA from `.../ca.crt`, namespace from `.../namespace` (or `PIKO_CREDENTIAL_SECRET_NAMESPACE`, or `POD_NAMESPACE`). Outside a cluster, exit 78 with a one-line message.
  - `Load`: `GET /api/v1/namespaces/{ns}/secrets/{name}`; base64-decode `data[key]`; empty or missing key means "not found"; `404` for the Secret itself is an error (exit 78: the Secret must exist; the agent never creates it).
  - `Probe` (run **before** the enrollment token is spent): a `PATCH` with `?dryRun=All` on the same Secret (a merge patch setting the key). `403` or `404` exit 78 naming the missing permission; success means a real write will be allowed.
  - `Save`: `GET` for the `resourceVersion`, then `PUT` the whole Secret object with only `data[key]` changed and `metadata.resourceVersion` set (optimistic locking). On `409` re-`GET`: if the key is now filled by someone else, **use theirs** and log that a concurrent enrollment happened (and report the unused one, which cannot be recovered, as a warning that an agent record was created in vain); otherwise retry up to 3 times.
  - Never log the Secret body. Use `Cache-Control: no-store` semantics and no response caching. Request timeout 5 s, one retry on `5xx` and network errors.
  - **Required RBAC** (shipped as an example in `deploy/k8s/`): a ServiceAccount for the agent pod, a Role in the pod's namespace with `get`, `update`, `patch` on `secrets` restricted by `resourceNames: [<the one Secret>]`, a RoleBinding. `create` is deliberately not granted (and cannot be limited by name); the Secret is created empty by the chart or by the enrollment service. The pod sets `automountServiceAccountToken: true`; no other pod in the workload does.
  - **One Secret per agent identity; replicas of that agent share it.** The Secret holds two keys: the credential and `agent_uuid`. `Save` of the UUID uses the same optimistic-locking rule as the credential; if the key is already filled by a sibling, **use theirs**. The recommended pattern is a Helm pre-install Job (or init container) that runs the agent with `--enroll-only`, so the replicas only ever renew. If replicas do start together without it, the `409` wait path in 4.3 step 4 makes exactly one of them enroll and the others adopt its credential. Replicas of one agent send the same UUID only after adopting the stored one; a replica that generated a different UUID gets `409` and adopts the stored identity.
- Credential rotation: the operator updates the Secret (or the file); the agent re-reads on the next renewal or on a `401` (4.2), with no restart. In the `k8s-secret` store that is a `GET`.
- The Kubernetes API is only used for this one Secret, and only when the credential is missing or being rotated (`Load` at start, again on `401`); a running agent makes no regular calls to it.

### 4.4 Tunnel manager (`internal/tunnel`)
States: `Connecting`, `Ready`, `Degraded`, `Revoked`, `Stopped`.
1. **Boot:** get a token; build `client.Upstream{URL, Token, TenantID, TLSConfig, ProxyURL}`; `Listen(ctx, endpointID)`. A synchronous failure is fatal (exit 1, or 78 for a token 401).
2. **Wrapper listener:** the HTTP server accepts from a listener this program owns. Each SDK listener has an accept goroutine that feeds one channel. A retired listener keeps delivering its in-flight connections until shut down.
3. **Renewal** at `issued + refresh_fraction × lifetime` with ±10 % jitter: get a new token, `Listen` with a **new** `Upstream`, switch the active pointer atomically, then `Close()` the old listener and `Shutdown()` it after `--drain-timeout`. Never retire the old listener before the new one is connected; a failed `Listen` leaves it untouched.
4. **Renewal failure:** keep the current listener, retry with exponential backoff and jitter (1 s up to 60 s). The tunnel ends at `exp` if renewal never succeeds.
5. **Unexpected disconnect with an expired token:** mint a fresh token and a new listener at once; never reuse an old token.
6. **Token 403:** stop renewing, let the tunnel end at `exp`, set `Revoked`, poll every 60 s so re-enabling recovers without a restart. `/readyz` is false. A rejected TLS handshake, an edge `400`/`495`/`496` response or a **non-JSON `403`** is a certificate problem: log it clearly, reload the certificate files, and back off. Only a JSON `403` means the agent was revoked.
7. **Token 401 three times in a row** (after the credential re-read rule): exit 78.
8. **Static mode:** re-read the token file when building each listener; no renewal; log a migration warning.
9. **Shutdown (`SIGTERM`, `SIGINT`):** stop accepting, `Close()` listeners, wait up to `--drain-timeout` plus 5 s for in-flight requests, then `Shutdown()` and exit 0.

### 4.5 Forwarding (`internal/forward`)
`http.Server` over the wrapper listener with a `httputil.ReverseProxy` to `--endpoint-url`: keep path and query, `FlushInterval: -1` (streaming, server-sent events), WebSocket upgrade, `Host` set to the backend host (`--preserve-host` keeps the original). Transport: dial 5 s, response header timeout 60 s, TLS verification on (no flag to disable), `--backend-ca-file`. Do not pass `x-piko-*` headers the platform added. Backend failure returns `502` with a generic body. Limits: header size 64 KB, concurrent connection cap (default 1024).

## 5. Observability and logging (cloud-native)
- **Logs:** `log/slog`, JSON, **stdout only** (no files, no rotation). Fixed fields: `time`, `level`, `msg`, `component`, `endpoint_id`, `state`, `request_id` where relevant. Tokens, credentials, enrollment tokens and key material never appear in logs, errors, metrics, argv or panics. A canary test greps the output of a whole run.
- **Metrics** (`/metrics`, official `prometheus/client_golang`, Apache-2.0): `tunnel_state{state}`, `tunnel_token_expiry_seconds`, `tunnel_renewals_total{result}`, `tunnel_renew_failures_total{reason}`, `tunnel_listeners`, `tunnel_cert_not_after_seconds` (`-1` when mTLS is off), `tunnel_requests_total{code}`, `tunnel_inflight_requests`, `tunnel_enrollments_total{result}`, `tunnel_build_info`. Low-cardinality labels only.
- **Probes:** `/healthz` is liveness: process alive, no external dependency. `/readyz` is readiness: state `Ready`, the active token has more than 20 % of its life left, and (mTLS on) the certificate is valid now.
- Bind the status server to `--metrics-addr`; in a pod use `:9100` and restrict access with a NetworkPolicy; for plain Docker use `127.0.0.1:9100`.
- Optional OpenTelemetry tracing is out of scope; keep a request ID header passthrough.

## 6. Configuration in containers
- Non-secret settings come from environment variables (a Kubernetes ConfigMap through `envFrom`). Secrets (credential in the `file` store, certificate folder, static token) are **files** from a Secret or a volume, never environment variables. The one-time enrollment token is the single exception: it may be a file or `PIKO_ENROLLMENT_TOKEN` (section 4.3), never a flag.
- The agent reads rotating files (certificate, credential) on its own; a changed ConfigMap needs a rollout (the chart adds a checksum annotation).
- Image: distroless `static` non-root, pinned by digest, read-only root filesystem (only the credential directory is writable when enrollment is used), no shell, signed with cosign, SBOM, `govulncheck`, `staticcheck`, `go-licenses` gate, `-race`.
- Docker example:
```
docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges \
  -v /etc/piko/mtls:/etc/piko/mtls:ro -v /var/lib/piko-tunnel:/var/lib/piko-tunnel \
  registry.example.com/piko-tunnel@sha256:... \
  --piko-url https://piko-up.example.com --tenant-id piko-jwt \
  --endpoint-id acme-gw --endpoint-url http://host.docker.internal:3000 \
  --mtls=true --mtls-dir /etc/piko/mtls --proxy http://proxy.corp:3128
# the same, with settings as environment variables only:
#   -e PIKO_CREDENTIAL_FILE=/var/lib/piko-tunnel/credential -e PIKO_ENROLLMENT_TOKEN=pke_...
```
Kubernetes, credential kept as a Secret (the pod needs no volume):
```
env:
  - { name: PIKO_CREDENTIAL_STORE,       value: k8s-secret }
  - { name: PIKO_CREDENTIAL_SECRET_NAME, value: acme-gw-credential }
  - { name: POD_NAMESPACE, valueFrom: { fieldRef: { fieldPath: metadata.namespace } } }
  - { name: PIKO_ENROLLMENT_TOKEN, valueFrom: { secretKeyRef: { name: acme-gw-enroll, key: token } } }
```
Mount the folder, not single files, so replaced files are seen. In Kubernetes mount the whole Secret as a directory (never `subPath`), `defaultMode: 0400`, `readOnly: true`; give the pod `terminationGracePeriodSeconds` of at least drain timeout plus 30 s.

## 7. Production-readiness requirements
- Fast start (under 2 s to first attempt), crash-only design: no state except the credential file.
- Resource requests and limits in the example manifests; no goroutine or file-descriptor leak after 1,000 renewals (test).
- Backoff with jitter on every retry; no retry storm after an outage (all agents must not renew in lockstep; the ±10 % jitter and the backoff are tested).
- Clock handling: renewal timing uses a monotonic clock from receipt of the token; never depend on the agent's wall clock being correct.
- Semantic version in `tunnel_build_info` and `--version`; changelog; a `docs/runbook.md` with: certificate problem, credential rotated, revoked agent, enrollment failure, edge rejecting the client.

## 8. Repository layout
```
cmd/piko-tunnel/        main
internal/config/        flags, env, validation, exit codes
internal/tlsreload/     CertSource, shared tls.Config
internal/tokenclient/   Mint, Enroll
internal/credstore/     file store, k8s-secret store, shared interface
internal/tunnel/        manager, wrapper listener, state machine
internal/forward/       reverse proxy
internal/status/        health, readiness, metrics
internal/redact/
test/fakebackend/       configurable fake edge (200, 401, JSON 403, non-JSON 403, 409, 429, 5xx, slow; records request paths and headers)
test/e2e/               real Piko server at the pinned commit, with a JWKS served by the fake backend
deploy/docker/          Dockerfile, compose, systemd unit
deploy/k8s/             Deployment example mounting TLS and credential Secrets, NetworkPolicy
docs/                   README.md, NOTES.md, runbook.md
Makefile                lint test race license sbom
```
Initialise git in the working folder (`git init -b main`, `.gitignore`, first commit); one commit per section of this prompt; no remote, no push.

## 9. Acceptance tests (all with `-race`)

| ID | Test |
|---|---|
| P-01 | Flag and environment precedence; each validation error in section 3 exits 78 with a one-line message |
| P-02 | `--mtls=false`: no client certificate is offered to the fake backend or a TLS test server that logs the offered certificate |
| P-03 | `--mtls=true`: the same server sees the pair from the folder; a wrong key, an expired certificate and a missing `tls.key` are rejected at start |
| P-04 | Certificate reload by direct write and by Kubernetes-style symlink swap while a tunnel is up: next handshake offers the new serial, the open tunnel is not interrupted, a half-written pair keeps the old one |
| P-05 | Proxy: all connections (token calls and Piko) use a test CONNECT proxy; with `--proxy` empty none do |
| P-06 | Renewal at the configured fraction against a real Piko server, request every 50 ms for three token lifetimes (30 s lifetime): zero failures, zero dropped in-flight requests |
| P-07 | Backend 500 or hang during renewal: the current listener keeps serving; recovery when the backend returns |
| P-08 | Token 403: `Revoked`, tunnel ends at `exp`, `/readyz` false; flipping the fake to 200 recovers without a restart |
| P-09 | Token 401 three times: exit 78; 401 followed by a replaced credential file succeeds |
| P-10 | Unexpected Piko disconnect with an expired token: new token and listener, never the old token |
| P-11 | Static mode works against a Piko with a static key and logs the migration warning |
| P-12 | Forwarding: GET, large POST, streaming, server-sent events, WebSocket upgrade, backend down (502) |
| P-13 | SIGTERM with a request in flight: completes, exit 0 within the drain time |
| P-14 | Canary: no token, credential, enrollment token or key bytes in logs, metrics or errors |
| P-15 | Contract test pins the SDK surface used and fails the build if it changes |
| P-16 | Image runs non-root with a read-only root filesystem; licence (with the named exception), vulnerability and SBOM gates pass |
| P-17 | Enrollment: success writes the credential atomically with mode 0600 before the first token is used; the enrollment token file is not read on the next start |
| P-18 | Unwritable credential directory: exit 78 **before** any call to `/v1/enroll` |
| P-19 | Enroll `401`, `403`, `409` exit 78 with a clear message; a lost response followed by `409` is reported as needing a new enrollment token |
| P-20 | Restart after enrollment: the stored credential is used and renewals continue |
| P-21 | Edge rejection (TLS failure, `400`, `495`, `496`, non-JSON `403`): logged as a certificate problem, certificates reloaded, backoff applied, no tight loop; a JSON `403` enters `Revoked` instead |
| P-35 | UUID: generated once as a canonical lowercase version 4 UUID from `crypto/rand`, saved in the store **before** `/v1/enroll`; a restart, a retry and a lost response reuse it; `PIKO_AGENT_UUID` overrides it and a malformed value exits 78 |
| P-36 | `409` with `agent_kind: replicated` and a shared store: the agent polls `Load`, adopts the sibling's UUID and credential and continues; with no credential before `--enroll-timeout` it exits 78 naming the reset |
| P-37 | `409` with `agent_kind: single`, or with a non-shared store: exit 78 at once, no polling |
| P-38 | `--enroll-only`: enrolls, saves, exits 0, never opens a tunnel or listens; with an existing credential it does nothing and exits 0 |
| P-39 | Three simulated replicas against one fake API server and one fake enroll backend: exactly one enrollment reaches the backend as `200`, the others end with the same credential and UUID |
| P-40 | A `400` or `403` on enroll exits 78 with a clear message, does not poll, and does not log the key, the credential or the UUID's owner |
| P-33 | Cluster path: with `--piko-url https://h/proxy/k8` the token call goes to `/proxy/k8/v1/token`, the enroll call to `/proxy/k8/v1/enroll` and the tunnel upgrade to `/proxy/k8/piko/v1/upstream/<endpoint>` (verified against a fake edge that records paths); a URL with a trailing slash behaves the same; the Phase 0 finding about the SDK is recorded in `docs/NOTES.md` |
| P-34 | Headers to the issuer: the agent never sends `X-Piko-Tenant-Id`, `X-Client-*` or `X-Piko-Cluster` (on `/v1/token` and `/v1/enroll`); `X-Piko-Endpoint-Id` is the only informational header. A fake issuer that behaves like the real one (403 `tenant_header_mismatch`) lets enroll and repeated renewals succeed with `--tenant-id piko-jwt` and the registry tenant `payments` |
| P-22 | 1,000 renewals: no goroutine or descriptor leak; renewals across 100 simulated agents are spread by jitter, not synchronized |
| P-23 | `/readyz` and `/healthz` behave as in section 5 (liveness independent of the backend) |
| P-24 | Enrollment token from `PIKO_ENROLLMENT_TOKEN` enrolls exactly as the file does (same request, credential written atomically with mode 0600, token not used on the next start); `os.Unsetenv` is called (a child process spawned by the test does not see it) |
| P-25 | Both sources set: exit 78 before any call to `/v1/enroll`; empty, whitespace-only, wrong-prefix and bad-character values exit 78 and the message does not contain the value |
| P-26 | Canary: the enrollment token from either source never appears in logs, metrics, error text, panics or the `--help` and `--version` output; there is no flag that accepts it (a test that tries `--enrollment-token=pke_x` gets "unknown flag") |
| P-27 | After successful enrollment from a file, the file is truncated and removed; a read-only mount only logs a warning and enrollment still succeeds |
| P-28 | `k8s-secret` store against a fake API server (TLS test server): `Load` decodes the key; empty key is "not found"; a missing Secret exits 78; the projected token file is re-read on each request (change it between calls) |
| P-29 | Probe: a dry-run `403` or `404` exits 78 naming the permission **before** `/v1/enroll` is called; a dry-run success lets enrollment proceed |
| P-30 | Save writes with the observed `resourceVersion`; a `409` where the key is now filled uses the stored credential and warns; a `409` otherwise retries up to 3 times |
| P-31 | Restart after enrollment reads the credential from the Secret and never calls `/v1/enroll`; no regular Kubernetes API calls while running; a `401` triggers one `GET` |
| P-32 | Environment audit: every flag has its variable; flag beats variable; `PIKO_URL` alias works; unknown `PIKO_*` names warn; credentials inside `--proxy` exit 78 and `PIKO_PROXY_AUTH_FILE` works; `HTTPS_PROXY` is used only when `--proxy` is empty; the effective-configuration log line contains no secret |

## 10. Definition of done
All tests pass; `docs/README.md` has the flag table, the folder layout, the Docker and Kubernetes examples, exit codes, and "What this program does not do" (certificate issuance and rotation; revoking a tunnel before token expiry; talking to the issuer). `docs/NOTES.md` lists open points (MPL-2.0 exception, anything that differs from this prompt, behavior of the real edge). Stop and ask only if: a dependency other than the named exception fails the licence gate; the SDK surface differs from section 1; the real Piko server behaves differently from section 1.
