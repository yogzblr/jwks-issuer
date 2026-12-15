# Build notes

Running record written by the build sessions: decisions, deviations from the prompts, measured behavior, exact versions, and test results. Newest section last. Nothing here is a claim unless a command or test backs it.

## Environment (session 0, 2026-12-15)

- Go: modules declare `go 1.25.5` (the pinned Piko requirement). The sandbox has go1.24.7 installed; `GOTOOLCHAIN=auto` downloaded and used `go1.25.5 linux/amd64` for all builds and tests. Container builds use `golang:1.25.5`.
- Docker 29.9.3, Compose v5.7.1 (the Docker daemon was not running in the sandbox; started by hand with `dockerd`).
- Quality tools: `gofmt`, `go vet`, `staticcheck 2026.2.2` (installed with `go install`), `go test -race`; `govulncheck` is installed but **skipped** here (see below).
- Host nginx for `config/nginx/test/run.sh`: `nginx-light 1.24.0` from Ubuntu (the compose stack itself runs 1.27.5).

Image tags (all pinned; none is `latest`). Licences are as published by each project, not independently audited here. They are run as containers only, never linked.

| Image | Tag | Digest (as pulled) | Licence |
|---|---|---|---|
| OpenBao | `openbao/openbao:2.7.3` (v2.7.3, commit 0439ef5) | `sha256:ba4b133eb958...` | MPL-2.0 (run only) |
| PostgreSQL | `postgres:18.7-alpine` | `sha256:160c9d77c84f...` | PostgreSQL licence |
| Flyway Community | `flyway/flyway:11.20.3-alpine` | `sha256:df06535dfd65...` | Apache-2.0 |
| NGINX | `nginx:1.27.5-alpine` | `sha256:65645c7bb6a0...` | BSD-2-Clause |
| Piko server | built from `github.com/andydunstall/piko` at `5582231` with its own `build/Dockerfile` (`golang:1.25.5` build stage, `sha256:8bbd14091f2c...`; runtime stage `alpine:latest`, which the Dockerfile does not let us pin: it resolved to Alpine 3.25.0, `sha256:694479177963...` on 2026-12-15) | n/a | MIT |
| Test helper programs | `alpine:3.22` runtime (3.22.8), built with `golang:1.25.5-alpine3.22` | n/a | this repository |

- `$ssl_client_*` formats produced by the `lb` service (measured; nginx 1.27.5, the same lines are in `docker logs piko-e2e-lb-1`):
  - `$ssl_client_verify`: `SUCCESS`; `NONE` when no certificate was sent (the request is then refused with 400 at the LB and never forwarded).
  - `$ssl_client_serial`: uppercase hex of the DER integer bytes, **always an even number of digits** (a leading zero is kept), for example `3149E9AEAEB3C4EA6FE3D9EFEAF7AC8D`. The first version of `certgen` used Go's `big.Int.Text(16)`, which drops the leading zero; this made the revocation key disagree for about one serial in sixteen. `certgen` now pads to even length (test `TestSerialHexIsEvenLengthUppercase`). The issuer and OCSP service must normalise the same way.
  - `$ssl_client_i_dn` and `$ssl_client_s_dn`: RFC 2253 order (most specific first, comma separated, no spaces after commas), for example issuer `CN=Piko Test CA,O=Piko Compose Test`, subject `CN=agent-a,OU=payments,O=Piko Compose Test`. This is identical to Go's `pkix.Name.String()`, which is what `certgen` writes into `agents.json` as `issuer_dn`.
  - `$ssl_client_escaped_cert`: URL-encoded PEM (about 1 KB for a P-256 leaf); `large_client_header_buffers 4 16k` is set in the LB simulation.
  - `$remote_addr` goes into `X-LB-Client-IP`.

## Known unverified items carried from the design

- Whether the Piko Go SDK keeps a URL path prefix (`/proxy/k8`): settle in session 5 (D-12).
- D-15: the certificate-issuing pipeline must register every client certificate (issuer id, serial, tenant, agent kind) in the issuer's registry before the agent enrolls. Agree this contract with the certificate service (replaces the old subject-OU rule, D-13). The OCSP service and the registry both key on the serial: decide whether revocation writes go to both (default) or the registry reads revocation status from the OCSP database.
- Real load balancer header names and formats.
- Istio policies, `externalTrafficPolicy: Local` and the proxy-port NetworkPolicy in a real cluster (not covered by compose).
- yamux licence (MPL-2.0) sign-off: D-10.
- Valkey client library licence (only if session 9 runs).

## Results

(Session 7 fills in the scenario table here: scenario, result, measured numbers, notes.)

## Session 0: foundations and the compose skeleton (2026-12-15)

What exists: the three Go modules (`issuer/`, `agent/`, `test/e2e/`, stubs only), `Makefile` (`build test lint licenses verify e2e-up e2e e2e-down nginx-test`), `scripts/licenses.py` (licence gate), `scripts/ci.sh`, and the compose stack in `deploy/compose/` without issuer and agent: `postgres`, `flyway`, `openbao`, `openbao-init`, `piko-k8`, `piko-agent`, `gateway-sim`, `edge`, `lb`, `ocsp-stub`, `echo`, `certgen` (and `forward-proxy` under profile `proxy`, not started by default).

### What was run and what it showed

| Command | Result |
|---|---|
| `make e2e-down && make e2e-up` | all 12 services healthy; one-shot jobs (`certgen`, `flyway`, `openbao-init`) exited 0; cold start about 16 s with images cached |
| `make e2e` (= `deploy/compose/scripts/check.sh`, 25 checks, run three times, also after a clean `e2e-down`/`e2e-up`) | all passed (first runs found two real defects, fixed: serial padding and NGINX upstream IPs, see below) |
| `make verify` | gofmt, vet, staticcheck, `go test -race`, licence gate: passed. `govulncheck`: **skipped**, `vuln.go.dev` is not reachable from this sandbox (the script prints SKIPPED, it does not count it as a pass). Run it where the network allows. |
| `make licenses` | passed (no third-party Go modules yet). The gate was also shown to fail: a scratch module importing `yamux` fails as `issuer` and is listed as the D-10 exception as `agent` |
| `make nginx-test` (`config/nginx/test/run.sh`) | `ALL PASS` (26 checks) with nginx 1.24.0 |

The 25 checks: service health; token request through `lb` with a valid certificate reaches `gateway-sim` (rewritten to `/v1/token`) and answers **502** because there is no issuer; no certificate, certificate from another CA, expired certificate, and forged `X-LB-*` headers without a certificate are each **400** from the LB; a forged `X-LB-Client-Serial` sent with a valid certificate is replaced by the LB value (the edge log shows the real serial, never the forged one); a revoked serial in `ocsp-stub` is **403**, an unrevoked agent is not affected, un-revoking restores it; stopping `ocsp-stub` refuses requests (fail closed, status **500**, see below) and restarting it restores service; the legacy port answers 404 for `/proxy/k8/v1/token`, `/proxy/k8/v1/enroll`, `/v1/token`, `/v1/enroll`; the OpenBao Transit key `piko-jwt` (ecdsa-p256, not exportable) signs with the issuer's periodic token (720 h period, only policy `piko-issuer`), that token cannot rotate, the rotation token cannot sign; the runtime PostgreSQL role cannot run DDL and Flyway applied V1.

### Measured behavior and decisions

- **Piko starts with an unreachable JWKS.** With `upstream.auth.jwks.endpoint` pointing at a host that does not resolve, `piko server` logs `Failed to refresh HTTP JWK Set ...` and keeps running (health 200, proxy and upstream listeners up). `piko-k8` and `piko-agent` are therefore healthy before the issuer exists. Until a JWKS can be fetched they cannot verify tokens (not tested here; session 4 tests the accept path).
- **Piko Dockerfile and the sandbox network.** Container builds in this sandbox cannot download Go modules (the egress proxy re-signs TLS with a CA the build containers do not trust). `scripts/prepare-piko.sh` therefore clones Piko at `5582231` into `.generated/piko-src`, checks that the tree is unmodified, and runs `go mod vendor` on the host; the container build then uses Piko's own `build/Dockerfile` unchanged, with the added `vendor/` directory (build input only, Piko source not modified). The same trick (or a CA mount) will be needed for the issuer and agent images in sessions 4 and 6 in this sandbox; on a normal network it is not needed.
- **Docker Hub rate limit (HTTP 429).** `scripts/prepare-images.sh` pulls missing base images from Docker Hub and falls back to the `public.ecr.aws/docker/library/*` mirror, re-tagging them.
- **OpenBao 2.7.3 has no `file` storage backend** (`unknown storage type file`). The stack uses single-node `raft` storage in a named volume. The `openbao` entrypoint auto-unseals from `/admin/unseal.key` (admin volume, test only), so a stopped and restarted OpenBao (scenario E-11) comes back unsealed. The root token and unseal key are in the `openbao-admin` volume; the issuer mounts only `openbao-tokens`.
- **Policies** are shipped in `issuer/deploy/openbao/issuer-sign.hcl` and `issuer-rotate.hcl`; tokens are periodic (`-period=720h`), orphan, `-no-default-policy` (so `auth/token/renew-self` and `lookup-self` are listed in the policies). Token files are mode 444 in the shared volume (test only; the issuer runs as another uid).
- **Revocation outage status is 500, not 403.** NGINX `auth_request` turns an unreachable or failing status service into 500 for the main request. The request is refused and never forwarded, which is what the config's comment ("anything else = unknown, request refused (fail closed)") requires; E-05 (session 7) must expect 500 for "ocsp stopped", 403 for "revoked".
- **Rejected client certificates are 400 at the LB** (`ssl_verify_client on`: `NONE`/failed verification gives NGINX's 400 page, not a TLS alert), for missing certificate, wrong CA and expired.
- **NGINX resolves upstream names once, at start.** The edge restarted `ocsp-stub` onto a different address in one run and the edge kept the stale address. The compose stack now gives `gateway-sim`, `ocsp-stub`, `piko-k8`, `piko-agent`, `edge` and `lb` fixed addresses in `172.30.77.0/24` (as the static node IPs of production do). The issuer is deliberately not in the edge config: `gateway-sim` resolves it per request (Docker DNS, `valid=2s`), so it may be absent at start and answers 502.
- **`gateway-sim` simulates, it does not reproduce, Istio.** Four exact POST paths, `X-Client-Verify` must be `SUCCESS` (else 403), `X-Piko-Cluster` must match the path (else 404), non-POST is 403 (Istio would differ). Istio policies, `externalTrafficPolicy: Local` and the Kubernetes NetworkPolicy are not covered and need a real cluster (for example kind with Istio).
- **The real `config/nginx/piko-edge.conf` is reused unchanged.** `render-edge.sh` substitutes `<LB_CIDR>` (172.30.77.0/24), the four upstream blocks (one compose address each), and the access-log path (stdout, so the secrets scan of E-18 can read it); it appends the legacy listener on port 8082 (404 for everything except `/healthz`). It fails if a `<PLACEHOLDER>` or a `10.0.0.` address is left. No file under `config/` was changed.
- **Certificates** (`test/e2e/certgen`, standard library only) are written to `deploy/compose/.generated/certs` (gitignored): `piko-test-ca.pem`, `other-test-ca.pem`, `lb.pem/.key`, one cert/key pair per agent, `agents.json` (name, tenant to register, `agent_kind`, `registered`, serial, issuer DN, subject DN, CA). Subjects carry an OU on purpose and for `agent-c` and `agent-d` the OU disagrees with the tenant to register, so tests can show the subject is ignored (D-15). The seed step that registers them in the issuer's registry belongs to session 4 (the issuer does not exist yet).
- **Published ports** (all 127.0.0.1): `lb` 18443, `piko-k8` proxy 18000, `piko-agent` proxy 18010. The OCSP stub's control API is not published; tests drive it with `docker compose exec ocsp-stub /usr/local/bin/prog ctl METHOD PATH`.
- **PostgreSQL roles:** `piko_migrate` (owns database and schema, used by Flyway) and `piko_issuer` (runtime, no DDL, default privileges for tables and sequences created by the migration role). Passwords are generated by `up.sh` into `.generated/secrets.env` (mode 600, gitignored).
- **`make e2e-up` waits itself** instead of `docker compose up --wait`, because `--wait` reports the exit-0 one-shot jobs as failures.
- **Piko CLI:** there is no `piko version` command at this commit; the version string is baked in (`-X ...build.Version=5582231`) and shows in the server's start-up log line.

### Not done in session 0 (as planned)

Issuer, agent, the seed step, the Go scenarios E-01 to E-23, the `ha` and `agents` profiles. `forward-proxy` is built but only defined under profile `proxy`.

## Session 5 (agent track): agent foundation (2026-12-15)

### Phase 0: Piko SDK and a URL path prefix (D-12), resolved

Source read at the pinned commit `5582231` (`client/upstream.go`, `pkg/websocket/conn.go`, `client/listener.go`) and confirmed by a test (`agent/internal/sdkcontract`, run against an `httptest` server that records the request path):

- `Upstream.listenURL` copies `URL` and does `listenURL.Path += "/piko/v1/upstream/" + endpointID`. **A prefix is kept**: `https://h/proxy/k8` gives `wss://h/proxy/k8/piko/v1/upstream/<id>`. Decision: **use the SDK as is** (D-12 resolved in `docs/DECISIONS.md`).
- **Trailing slash:** `https://h/proxy/k8/` would give `.../k8//piko/v1/...` (the SDK appends without cleaning). The agent normalizes the base URL (trims trailing slashes) before handing it to the SDK and before building token and enroll URLs. The test pins the SDK behavior so a change shows up.
- Other SDK facts confirmed from source and relevant to the design:
  - `Token` and `TenantID` become `Authorization: Bearer <token>` and `x-piko-tenant-id` on the websocket handshake only; the string is read on every (re)connect from the same `*Upstream`.
  - **The SDK listener reconnects on its own with the same `Upstream`, hence the same (possibly expired) token.** The retryable codes are 408, 429, 500, 502, 503, 504 and transport errors; anything else (401, 403, 400 from the edge) is a non-retryable error that makes `Accept` return an error. So the agent must treat an `Accept` error as "mint a new token, build a new `Upstream`, new `Listen`" (P-10) and must never rely on the SDK's reconnect after the token expired.
  - `ProxyURL` is applied through gorilla/websocket `Dialer.Proxy`, so an HTTP proxy uses CONNECT.
  - A non-retryable handshake error has the message `"<status>: <err>"`; for a JSON body the SDK replaces the error text with the `error` field. The status code is only available inside the string; session 6 parses it to tell edge 400/403 (certificate problem) from 401.
- The SDK module pulls in `go.uber.org/zap`, `gorilla/websocket` (BSD-2), `andydunstall/yamux` (MPL-2.0, D-10 exception, `agent/` only) and others; `make licenses` shows them.

### Layout and decisions (session 5)

`agent/internal/`: `exit` (codes 0, 1, 78), `redact` (`Secret` prints a placeholder through every formatting path), `logging`, `config` (flags, `PIKO_*`, validation), `tlsreload`, `credstore` (`file`, `k8s-secret`, `Memory` for tests), `tokenclient` (`Mint`, `Enroll`), `enroll` (`Bootstrap`), `app` (wiring, returns the exit code), `sdkcontract` (P-15). Test helpers (not shipped): `agent/test/fakebackend` (fake edge), `agent/test/fakek8s` (fake Kubernetes API), `agent/test/pki`.

- **Flag parsing uses the standard library** (`flag`). `--enrollment-token=x` gives `unknown flag --enrollment-token` and never echoes the value. Flags added beyond the prompt table (each with its `PIKO_` variable): `--proxy-auth-file`, `--agent-uuid`, `--version`. `--endpoint-id` and `--endpoint-url` are not required with `--enroll-only`.
- **Proxy:** `--proxy` accepts `http` and `socks5` (what `gorilla/websocket`, used by the SDK, can dial). Credentials in the URL exit 78. `HTTPS_PROXY`/`NO_PROXY` (and lower case) are used only when `--proxy` is unset (`x/net/http/httpproxy`).
- **Enrollment token:** read from `PIKO_ENROLLMENT_TOKEN` once, then `os.Unsetenv` (tested with a child process). Both sources set is refused in config. Format checks happen only when no credential exists, so with a stored credential the token file is never read (tested).
- **Credential store interface** differs slightly from the prompt text, same behavior: `Load() Record{AgentUUID, Credential}`, `SaveUUID` (returns the UUID now stored; a sibling's if it won), `SaveCredential` (returns the stored value and whether it was ours), `Probe`, `Shared`, `CacheCredential`. The file store keeps the UUID in `<credential-file>.uuid`, created with an exclusive `link`, so replicas on one volume converge; the credential is written temp + fsync + rename, mode 0600. `Shared()` is true for the file store (a `409 replicated` waits for the credential file; on a volume that is not shared it times out and exits 78). The Kubernetes store follows the prompt (GET, dry-run PATCH probe, PUT with `resourceVersion`, 3 attempts on conflict, a filled key means use theirs, projected token re-read per request, one retry on 5xx and network errors).
- **Credential caching:** the file is re-read on every renewal; the Kubernetes store is read at start and again only after a `401` (tested: 5 renewals make 1 GET; a 401 after rotation makes exactly one more).
- **Token lifetime:** `expires_at` minus a 1 s guard; if `expires_in` disagrees by more than 60 s, `expires_in` from receipt is used and a warning is logged. Redirects are never followed.
- **Edge versus issuer:** `403` with `application/json` is `Revoked`; `403`, `495`, `496` or `400` without JSON, and TLS verification or alert errors, are `Edge` (certificate problem); error texts carry only the kind and status, never a body.
- **Exit codes in enrollment:** `400/401/403` and an edge answer: 78; `409`: 78 (or wait, for `replicated` on a shared store; timeout 78 naming the reset); network, 5xx and 429 retry with backoff and `Retry-After` until `--enroll-timeout`, then 1; a credential that cannot be saved after a successful enrollment: 1 with a message that a reset and a new key are needed; an unreadable file-store location: 78.
- **The fake edge** checks `409` (certificate already enrolled) before consuming the one-time key, so replicas that share one key and one certificate get `409`, as D-15 describes. The real order is the issuer track's (session 3); confirm it in session 7 (E-20).

### Session 5 results (what was run)

| Command | Result |
|---|---|
| `cd agent && go test -race -count=1 ./...` | all packages pass |
| `staticcheck ./...` (2026.2.2), `go vet ./...`, `gofmt -l` | clean |
| `make licenses` | passes: piko (MIT), gorilla/websocket (BSD-2), zap and multierr (MIT), x/net, x/sync, x/text (BSD-3), **yamux (MPL-2.0) listed as the D-10 exception, agent only**; issuer and test/e2e have none |
| `sh scripts/ci.sh` (`make verify`) | ok; `govulncheck` **skipped**: `vuln.go.dev` is blocked by the sandbox proxy |
| P-tests covered with the fake edge only | P-01, P-02, P-03, P-05 (token-call half), P-09 (re-read half), P-14 and P-26 (enrollment and enroll-only output), P-15, P-17 to P-20, P-21 (classification half), P-24 to P-27, P-28 to P-32, P-33 (token and enroll paths; SDK half in `sdkcontract`), P-34, P-35 to P-40 |
| Left for session 6 (need the tunnel manager) | P-04 (tunnel stays up during a reload), P-05 (Piko half), P-06 to P-08, P-09 (three 401s exit 78), P-10 to P-13, P-16, P-21 (backoff loop), P-22, P-23, P-32 (metrics part) |

## Session 6 (agent track): agent tunnel, forwarding, image (2026-12-15)

What exists now: `agent/internal/tunnel` (manager, wrapper listener, state machine), `forward` (reverse proxy), `status` (health, readiness, Prometheus), `app.RunTunnel` (wiring), `agent/Dockerfile`, `agent/docs/{README,runbook}.md`, `agent/deploy/{k8s,docker}`, the compose profile `agents` (services `piko-static`, `agent-static`), `make agent-image`, `make agent-smoke`, and test helpers `agent/test/{pikoserver,statickeys}`.

### Findings about Piko at `5582231` (measured against the real binary, not assumed)

1. **A tenant selector needs `upstream.tenants`.** Piko's multi-tenant verifier refuses any non-empty `x-piko-tenant-id` with `unknown tenant` (a `401` to the agent) unless that id is listed under `upstream.tenants`; with only `upstream.auth` (the "default tenant") a request that **carries** the header is refused, and a request that carries none is accepted. The prompt makes `--tenant-id piko-jwt` mandatory, so every Piko server the agent talks to must be configured with `upstream.tenants: [{id: piko-jwt, auth: {...}}]`. **The session 0 compose files `deploy/compose/piko/server-k8.yaml` and `server-agent.yaml` use `upstream.auth` and would therefore reject this agent.** Not changed here (issuer track owns the JWKS side of those files and session 4 adds `deploy/piko/values-auth.yaml`). **Action for the person and for sessions 4 and 7:** move `upstream.auth` into `upstream.tenants[0].auth` (id `piko-jwt`) in both compose Piko configs and in `values-auth.yaml`, or accept an agent that sends no tenant header. The `agents` profile uses its own generated config with tenants (`deploy/compose/.generated/static/piko-static.yaml`). Recorded in the runbook.
2. **GoAway costs one request per renewal.** When the agent retired the old listener with `Close()` (GoAway) at handoff, the real Piko server answered exactly one request per renewal with `502 {"error":"upstream unreachable"}`: Piko only learns the session is gone when it next dials it (`upstream.ErrGone`), removes it then, and does **not** retry the failed request. Measured: 7 failures in 300 requests over 7 renewals. The agent therefore does **not** send GoAway at handoff. The old session keeps serving (Piko balances across both), and is closed once none of its connections is serving a request (checked every 25 ms, two idle looks) or after `--drain-timeout`. A connection counts as busy from the moment it is accepted until the server reports it idle, so a stream whose request has not arrived yet is not cut. With this, P-06 shows zero failures (below). A sub-millisecond race remains (Piko opening a stream in the instant we close an idle session); it was not observed in 3 full runs. This differs from Prompt 2 section 4.4 step 3 ("Close() the old listener and Shutdown() it after the drain timeout"); the prompt's own premise is "without losing requests beyond a measured window", and the measured window with GoAway was one request per renewal. GoAway is still sent at shutdown and at the token's `exp` (so the SDK never reconnects with an expired token).
3. **The SDK reconnects by itself with the same token** (see session 5 notes). The agent closes its own side at `exp` (`Close()` cancels the SDK's reconnect), so an expired token is never presented. If the SDK gives up (non-retryable error), `Accept` fails and the manager mints a fresh token and opens a new listener at once (tested with a real Piko restart: P-10).
4. **Piko disconnects the client at the token's `exp`** (the JWT `exp` is whole seconds; the issuer's `expires_at` may be up to 1 s later). Renewal at 60 % leaves a wide margin.
5. A Piko server that is down for longer than a token's life: renewals mint tokens fine but cannot connect; the old listener is closed at `exp`; when Piko is back the next attempt (backoff, at most 60 s) connects with a fresh token. Measured with a 4 s token and a 6 s outage: traffic resumed with every listener using a different token.

### Decisions and deviations (session 6)

- **No `LimitListener`.** The connection cap (`--max-connections`) is a semaphore in the manager, released when a stream closes, because the cap and the "busy" accounting need the same per-connection wrapper.
- **First token:** the token returned by enrollment is used for the first listener (no second mint); a replica that adopted a sibling's credential mints its own.
- **Boot:** a first-token failure is retried with backoff for `--enroll-timeout` (default 5 m), then exit 1, rather than failing at once (Prompt 2 4.4 step 1 says synchronous failure is fatal): a JSON `403` at boot enters `Revoked` and polls instead of exiting (a restart loop would only hammer the issuer). A Piko `401` on the first connect is exit 78; other first-connect failures exit 1.
- **Token HTTP client** uses a new connection per call (`DisableKeepAlives`): calls are minutes apart, a renewed certificate is offered at once, and no idle connection lingers. Found by test P-04, which saw the old serial on a reused connection.
- **`/readyz`** also needs the active token to have more than 20 % of its life left, as specified; in static mode the token has no known expiry and counts as full.
- **Version** `0.1.0` (set with `-ldflags` in the image).
- **Image:** `golang:1.25.5-alpine3.22` build stage, `scratch` runtime with the CA bundle, user `65532:65532`, no shell, `/var/lib/piko-tunnel` created owned by 65532 (the only writable path). Base images are **not pinned by digest** (Prompt 2 asks for it; the sandbox pulled by tag through a mirror; pin in a real pipeline). cosign and SBOM are **not done** (no signing key or tool here); recorded as open.
- **Compose `agents` profile** (appended to `docker-compose.yml`, nothing else changed): `piko-static` (Piko at the pinned commit, config with one static ES256 key generated by `agent/test/statickeys`, private key discarded, published on `127.0.0.1:18020`) and `agent-static` (read-only rootfs, caps dropped, static auth mode, token file mounted read-only). JWT mode against the real issuer is session 7.

### Session 6 results (what was run)

Real-Piko tests use `PIKO_BIN` = a binary built from commit `5582231` (`go build .` in the cloned source); without it they **skip with a message** (`make verify` in an environment without the binary reports them as skipped).

| Test | Result |
|---|---|
| P-06 with the prompt's 30 s token lifetime (`PIKO_P06_LIFETIME=30s`, 90 s, `-race`) | 1800 requests, **0 failed**, longest gap between successes 74 ms, 6 listeners opened (5 renewals) |
| P-06 default (12 s lifetime, 3 lifetimes = 36 s), run 4 times | 720 requests each, 0 failed in the last 3 runs; the first run (before the busy-from-accept change) had 1 failure of 720 |
| P-04 (certificate replaced while the tunnel is up) | next token call offers the new serial, requests never fail, one reload |
| P-05 (CONNECT proxy for the Piko leg; token leg tested in `tokenclient`) | the proxy sees exactly the CONNECT to the Piko address |
| P-10 (Piko outage longer than a token) | resumes; no token reused for a new listener |
| P-11 (static mode, real Piko) | traffic flows, migration warning logged, no token call, token not logged |
| Whole agent vs real Piko (enroll, tunnel, status endpoints, canary scan of logs and metrics, clean stop) | exit 0, no secret in any output |
| P-07, P-08, P-09, P-13, P-21 (loop), P-22 | unit tests with a fake listener and minter (`internal/tunnel`), including 1000 renewals with no goroutine or descriptor growth |
| P-12 | forwarder tests: path, query, Host, platform headers, 8 MB POST, streaming/SSE (first event not buffered), WebSocket, backend down (502, generic body), slow backend, https backend verification |
| P-23 | `internal/status` tests |
