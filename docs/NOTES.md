# Build notes

Running record written by the build sessions: decisions, deviations from the prompts, measured behavior, exact versions, and test results. Newest section last. Nothing here is a claim unless a command or test backs it.

## Findings index (K-1 to K-9)

| ID | Title | Found by | Status | Commit |
|---|---|---|---|---|
| K-1 | Piko configs need `upstream.tenants`; `upstream.auth` refuses the agent's tenant header | validation run 1, real agent | fixed | b8ca626 |
| K-2 | Go toolchain and `x/net` had known vulnerabilities | `govulncheck` | fixed (Go 1.26.12) | 9b4ce53 |
| K-3 | Images pinned by tag, not digest | validation run 1 | open | |
| K-4 | Agent sent the Piko selector as `X-Piko-Tenant-Id`; renewal refused | reading the first renewal | fixed | 1dc50c0 |
| K-5 | Listener handoff race loses requests at renewal | P-04, P-06 | reduced; residual accepted for phase 1 | 582214b |
| K-6 | `tunnel_enrollments_total` was never counted | E-20 | fixed | c7e2ddf |
| K-7 | Replicas sharing a one-time key exited 78 | E-20 | fixed | d52513c |
| K-8 | Credentials in `HTTPS_PROXY` / `HTTP_PROXY` were accepted | review after session 7 | fixed | 680d0d4 |
| K-9 | On a fresh clone the issuer cannot read its database password (`up.sh`) | session 8 baseline | fixed | 3e5db5a |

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

The session 7 scenario table is under `## Validation run 4` at the end of this file.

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

## Session 1 (issuer track): issuer foundation (2026-12-15)

What exists in `issuer/internal/`: `config` (all settings of prompt 3 section 9, `_FILE` indirection, exit 78), `clock`, `uuidx` (v4/v7 generate and strict validation), `openbao` (plain `net/http` Transit client: sign, read key, create, rotate, health, token renew/lookup; token from a file that is re-read on change and after a 403, or kubernetes login; bounded concurrency, 2 s connect and 5 s total timeouts, circuit breaker), `keyring` (key_state lifecycle, RFC 7638 `kid`, JWKS build, last-good-set on failure), `token` (JWT profile, local verification of every fresh signature), `jwks` and `ops` handlers, `obs` (slog JSON logger, Prometheus metrics on a private registry), `store` (pgx pool with a password file re-read per connection, Flyway schema window check), `migrations` (lint), `app` (listeners, readiness, graceful shutdown), `testutil` (fake OpenBao, strict verifier, JWKS parser, integration environment). Flyway files: `issuer/migrations/V2__schema.sql` (V1 stays the empty baseline).

### What was run and what it showed

| Command | Result |
|---|---|
| `make test-integration` (starts only `postgres`, `flyway`, `openbao`, `openbao-init` from compose with `docker-compose.itest.yml`, which publishes them on 127.0.0.1:15432 and :18200, then `go test -race ./...` in `issuer/` with `.generated/itest.env`) | all packages pass; 8 integration tests ran (not skipped): F-01, F-02, schema constraints, OpenBao policies and signature, real-Transit token verified by both verifiers, database password file re-read, app end to end, app not ready with a bad OpenBao token |
| `make verify` | gofmt, vet, staticcheck 2026.2.2, `go test -race` for all modules and the licence gate pass. `govulncheck`: **skipped** (`vuln.go.dev` is blocked by the sandbox proxy) |
| `make licenses` | passes; 16 third-party modules in `issuer/` (MIT: pgx, puddle, golang-jwt, perks, xxhash and others; Apache-2.0: prometheus client_golang, client_model, common, procfs; BSD-3: x/sys, x/sync, x/text, protobuf, goautoneg). No MPL |

Without the environment variables the integration tests skip with a one-line reason (`SKIPPED: integration environment not set`); plain `go test ./...` therefore reports them skipped, never passed.

### Decisions and measured behavior

- **Real OpenBao 2.7.3 matches the prompt**: `transit/sign/piko-jwt` with `key_version`, `hash_algorithm=sha2-256`, `marshaling_algorithm=jws` returns `vault:v<N>:<unpadded base64url r||s>` (64 bytes); the signature verifies with the PEM public key from `transit/keys/piko-jwt` (`ecdsa.Verify`, SHA-256). The shipped signing policy lets the token sign and read the key and renew itself; it cannot rotate or create; the rotation token cannot sign (both tested against the real server).
- **`kid`** is the RFC 7638 thumbprint computed by the issuer from the Transit public key (members `crv,kty,x,y`, coordinates padded to 32 bytes). The test JWKS parser recomputes it independently and rejects any other `kid`.
- **Key state in session 1**: the first Transit version found with no `key_state` row becomes `active`, any later new version becomes `next` (published, never signing). The lifecycle (promotion after the publish delay, retirement, emergency removal, the pre-staged `next` key and its creation) is session 4. The unique partial index `key_state_one_active` guarantees one active row even when replicas race; racing replicas insert the same deterministic row (`ON CONFLICT DO NOTHING`).
- **Schema window** `store.MinSchema/MaxSchema` is compiled in (2..2). A unit test fails if the highest `V*.sql` differs from `MaxSchema`, so the window cannot be forgotten.
- **Startup**: the ops and JWKS listeners come up first (liveness 200, readiness 503, JWKS 503 until a key set exists); the schema is awaited up to `SCHEMA_WAIT` (exit 1 afterwards); the first key load retries with backoff; nothing crashes when OpenBao is wrong or down (tested with a bad token).
- **Readiness** (`/readyz`) = schema confirmed, database ping, OpenBao reachable or a successful call in the last 30 s, JWKS non-empty, an active key. The body names the failing checks, never the error text; liveness has no dependency.
- **Deviation: `events` table** is in the main schema (V2) because compose has one database. `EVENTS_DATABASE_URL` is parsed but a separate events database is not built yet (`db/migration-events` is not created). Recorded in open items.
- **Deviation: `agents.agent_kind`, `client_certs`, enrollment key columns and `agent_certs.issuer_id/serial`** are not in V2; they arrive in V3 in session 2 as the D-15 block describes ("gains").
- **`TOKEN_TTL_MIN`** (default 60 s) is the test-only floor required by master section 3.3; the 900 s cap is checked in config, in `token.New`, and again in `Issue`.
- **No clock skew allowance, no `nbf`** in tokens (profile). `iat` is truncated to whole seconds.
- Integration tests use the shared compose database and delete the rows they create (migration role, test setup only). The compose `piko-jwt` key is only read and signed with; rotation tests (session 4) must use a throwaway key.
- **Image tags used by `make test-integration`**: unchanged from session 0 (`postgres:18.7-alpine`, `openbao/openbao:2.7.3`, `flyway/flyway:11.20.3-alpine`, `alpine:3.22` to read the token volumes). In this sandbox Docker Hub returned 429 for postgres and alpine and the ECR mirror returned "Data limit exceeded" for several minutes; a retry loop got them.
- Go: `go1.25.5` through `GOTOOLCHAIN=auto` (sandbox default go1.24.7). staticcheck 2026.2.2.

### Open items from session 1

- Separate events database (`EVENTS_DATABASE_URL`) and its migration location.
- Kubernetes auth login (`K8sLogin`) is implemented and parsed, but only unit-level reasoning covers it; there is no kubernetes auth method in compose.
- `govulncheck` has not run anywhere yet.

## Session 2 (issuer track): service API (2026-12-15)

What exists: `issuer/internal/service` (the `/internal/v1` API, mesh and mtls authentication, scope checks), `store` functions for tenants, endpoints, agents, enrollment keys, the certificate registry and audit, `events` (asynchronous at-most-once recorder), `secrets` (`pkc_` and `pke_` generation, SHA-256, constant-time compare), `certid` (registry key from a parsed certificate), Flyway `V3__d15_registry_enrollment.sql`, `issuer/docs/openapi-service.yaml`. The service listener is wired in `app` (default `:8443`; plain HTTP in `mesh`, TLS with required client certificates in `mtls`).

### What was run and what it showed

| Command | Result |
|---|---|
| `make test-integration` | every package passes with `-race`; the service tests (S-01 mtls and scope matrix, S-03 reload, S-06 enrollment TTL, R-07 cascade, R-09, R-10 registry authorization) and the store tests (one-time use, exact use counting under 30 concurrent redemptions of a 7-use key, expiry boundary to the nanosecond, endpoint conflict rules, one certificate one agent, credential grace, reset) ran against the real PostgreSQL |
| `make verify` | gofmt, vet, staticcheck, race tests, licence gate pass; `govulncheck` skipped as in session 1 |

Integration tests that need PostgreSQL create an **isolated schema** per test (`testutil.IntEnv.SchemaDB`): the migration role applies the shipped `V*.sql` files with a `search_path`, the runtime role gets DML on that schema, and the schema is dropped at cleanup. Packages can therefore run in parallel. This applies the same SQL files Flyway applies to the compose database, but not through Flyway itself; the compose database is migrated by the Flyway container (`itest-up.sh` now always re-runs it, so a new migration reaches an existing volume).

### Decisions and interpretations

- **Single key = enrollment key with `max_uses = 1`.** One atomic `UPDATE ... WHERE status='active' AND expires_at > now AND used_count < max_uses` counts a use (`store.UseKey`); with any number of concurrent callers exactly `max_uses` succeed. The key reaches status `used` when `used_count = max_uses` (both kinds). A check constraint stops `used_count > max_uses`.
- **Mesh mode grants every scope** to whatever reaches the listener; the Istio `AuthorizationPolicy` decides who that is (as the prompt says). The URI from `X-Forwarded-Client-Cert`, if the sidecar sets one, names the actor in the audit row; otherwise the actor is `mesh`. In `mtls` mode the client file (`SERVICE_CLIENTS_FILE`, JSON) maps CN, DNS SAN or URI SAN to scopes; a valid certificate that is not in the file is refused with 401/403. The client file, the CA file and the server certificate are re-read when they change (checked once a second); a broken new file keeps the previous content and is logged (tested).
- **Scopes per route**: tenants, endpoints, agents, keys, audit: `admin`. Enrollment keys: `enroll-admin` or `admin`. Registry writes: `cert-registry` only; registry reads: `cert-registry` or `admin`. `enroll-admin` cannot read the registry.
- **Registry cascade** (PATCH): status to `disabled` or `revoked`, or a move to another tenant, sets the bound agent to `disabled` in the same transaction. **The credential is left in place** so the next `/v1/token` is answered `403` (disabled) as R-07 and E-23 require, not `401`. Two audit rows are written (`client_cert.update` and `agent.disable_cascade`). Setting the row back to `active` does not re-enable the agent; an operator patches the agent or uses `reset-enrollment`. Registry key normalisation: `issuer_id` lowercase hex, `serial` as minimal big-endian bytes in lowercase hex (so `0ABC`, `0abc`, `00:0a:bc` are one key); `certid.FromCertificate` computes the same from a parsed certificate (tested), which the edge (session 3) must use. A database check constraint refuses non-canonical keys.
- **`reset-enrollment` deletes the agent row** (and its credential, certificate binding and endpoint assignments) rather than keeping a disabled shell: that is what frees the UUID and the certificate for a new enrollment, and audit rows survive. The old credential is then refused as an unknown credential (`401`), the same as any wrong credential.
- **Tenant default endpoints** live in `tenants.default_endpoints` (V3); the registry row's `endpoints` (nullable) overrides them. Both are consumed at enrollment (session 3).
- **Enrollment key creation**: a tenant key needs `max_uses` (1 to `ENROLLMENT_KEY_MAX_USES`), carries no agent id or endpoints, and needs `ENROLLMENT_MODES` to include `tenant` (`400 mode_disabled` otherwise; the edge's `401` for presenting such a key is session 3). A single key may carry a pre-assigned agent id (canonical lowercase UUID v4/v7) and endpoints that must exist in the tenant and cluster. The tenant must be `active`. `ttl` omitted uses `ENROLLMENT_TOKEN_TTL`; above `ENROLLMENT_TOKEN_MAX_TTL` is `400 ttl_too_long`, never capped; below 1 minute or unparsable is `400 invalid_ttl`. The token is in the creation response only; reads and list never carry it or its hash, and a test scans logs, reads and audit rows for the token and credential material.
- **Audit is part of the change's transaction**; if the audit insert fails the change is rolled back and the answer is `503 audit_unavailable` (tested by adding a failing check constraint). Refused requests and reads write no audit row; refusals are logged (without bodies).
- **Events** are queued (1024) and written by one goroutine after the commit; a full queue or a failed write drops the event and counts `issuer_event_drops_total`; `Emit` never blocks and is safe after `Close` (a defect found by the test: it panicked and was answered 500).
- **Key routes**: `GET /keys` lists the published keys; `POST /keys/rotate` and `POST /keys/{kid}/remove` answer `501 not_implemented` until session 4 wires `KeyOps`.
- **OpenAPI**: `issuer/docs/openapi-service.yaml`; a test fails if it lists a different set of paths than the server routes.
- **Not in this session** (session 3): `/v1/enroll`, `/v1/token`, the edge listener, enrollment redemption (the store primitives are ready and tested: `FindEnrollKeyByHash`, `UseKey`, `InsertAgent`, `BindCert`, `AgentCredentialByHash`), R-01 to R-06 end to end, T-tests, S-05.

### Open items from session 2

- In compose the service listener will use mTLS with a certificate from `certgen`; the port is not published in the master prompt's list (session 4 decides and records how the seed step and the tests reach it).

## Session 3 (issuer track): edge listener (2026-12-15)

What exists: `issuer/internal/edge` (`POST /v1/token`, `POST /v1/enroll`, the header contract, the D-15 enrollment algorithm, the failure limiter), the edge listener wired in `app` (default `:8080`), `store/edge.go` (token view, endpoint refs, certificate lookups, the `RegistryReads` counter exported as `issuer_registry_reads_total`), `issuer/docs/openapi-edge.yaml`.

### What was run and what it showed

| Command | Result |
|---|---|
| `make test-integration` | all packages pass with `-race`. The edge tests drive the listener through a fake gateway that sets the header contract, with a real PostgreSQL schema per test and a fake OpenBao (Transit signature format verified against the real OpenBao in session 1): T-01 to T-07, R-01 to R-10 (R-09 config exit 78 is in the config tests), S-02 (listener matrix in `itest`), S-04, S-05, A-01 (closed and open), F-01 and F-02 from session 1, control 6 (throttling), control 9 (identical answers), 50 concurrent refreshes with unique `jti`, the property test of empty endpoints, secrets scan of logs, audit rows, error bodies and metric labels |
| `make verify` | passes; `govulncheck` skipped as before |

### Decisions and interpretations

- **Error bodies**: `400 {"error":"bad_request"}`, `401 unauthorized`, `403 forbidden`, `404 not_found`, `405 method_not_allowed`, `413 too_large`, `429 rate_limited` (+ `Retry-After`), `503 unavailable` (+ `Retry-After: 5`), and for a second enrollment `409 {"error":"already_enrolled","agent_kind":"single|replicated"}`. All `application/json`, `Cache-Control: no-store`. The reason of a refusal is only in the audit row (`reason_code`).
- **Order of checks in `/v1/enroll`** (as D-15, one transaction): header contract → registry (row locked `FOR UPDATE`, which serialises enrollments of one certificate) → key (row locked: mode, status, expiry, uses left, source CIDR: `401`; cluster, tenant: `403`) → tenant active → UUID (`400`, mismatch with a pre-assigned id `403`) → certificate already has an agent (`409`) → UUID bound elsewhere (`403 uuid_conflict`) → endpoints from the registry row or tenant default → insert agent, bind certificate, assign endpoints (`endpoint_conflict` `403`), **count the key use**, sign the first token, write the audit row, commit. A refusal rolls everything back, then its denial audit row is written outside the transaction. A signing or audit failure (closed mode) also rolls back, so a failed enrollment never burns a key (tested with OpenBao down).
- **The registry check precedes the key check**, so an unregistered certificate gets `403` even with an unknown key (no oracle for "this certificate is registered").
- **Cluster mismatch between the key and the request is `403`** (the prompt lists it both among the `401` checks and in the `403` summary; the summary wins). A tenant key presented while `ENROLLMENT_MODES` excludes it is `401`, byte-identical to an unknown key (tested). A key that is exhausted, expired, revoked, out of CIDR range or unknown: the same `401`.
- **Lost response**: a *single* key that was redeemed is `used`; a retry with it is `401`, with another valid key `409`. The agent cannot recover the credential of a `single` agent by itself: the operator runs `reset-enrollment` and issues a new key. For a `replicated` agent the `409` tells the agent to wait for the credential its sibling saved. This is the documented behavior for E-09 and E-20/E-22.
- **Endpoints**: the agent gets the registry row's list, or the tenant default policy when the row has none; endpoints that do not exist or belong to another tenant refuse the enrollment (`endpoint_invalid`), revoked ones are dropped, an endpoint already assigned to another agent is refused unless `shared`, and an enrollment with nothing in the enrolled cluster is refused (`no_endpoints`): a token with empty `piko.endpoints` is never produced. The request body and `X-Piko-*` headers cannot add or choose anything (tested).
- **`/v1/token`**: credential (current, or the previous one inside `CREDENTIAL_GRACE`) → agent and tenant `active` → certificate binding (`CERT_BINDING=require` default; `audit` logs and writes an `audit_only` row; `off` needs `DEV_MODE`) → `X-Piko-Tenant-Id`/`-Endpoint-Id` cross-checks → endpoints: the agent's active endpoints in the requested cluster, narrowed by an optional body list; naming an unassigned, revoked or other-cluster endpoint refuses the whole request; revoked endpoints are dropped from the default list; none left is `403`. Unknown agent, wrong credential, malformed header and a credential of the wrong shape all hash the presented value and run the same lookup and answer the same `401` (timing within a factor of 4 in a test; not a formal constant-time proof).
- **Audit in the edge**: a successful token or enrollment writes its audit row *before* the response; with `AUDIT_FAIL_MODE=closed` a failed write means `503` and no token (enrollment: rollback). Denials write a best-effort row (not for `429` responses, so a flood of failures cannot fill the audit table). Rows carry the certificate identity computed from the PEM and the claimed `X-Client-*` values side by side (T-02), never a credential or token.
- **Limiter** (`RATE_LIMIT_MAX_FAILURES`, `RATE_LIMIT_WINDOW`, in memory per replica, fixed windows): keys are (source address, first 12 characters of the presented secret) and, once the agent is known, the agent id. A request is always evaluated first; only a request that would FAIL is answered `429` once a key is over the limit. A valid credential is never throttled (tested: 20 failures then 20 valid renewals from the same source; a re-enabled agent with a valid credential is not throttled by its earlier failures). Cost of this choice: a flood of bad credentials still costs one hash and one indexed query each; the load balancer and NGINX in front are expected to bound volume. Counters are not shared between replicas (documented per prompt).
- **`X-Forwarded-For`, `X-Client-Serial`, `-Subject`, `-Issuer`, `-Fingerprint`** are recorded (control characters removed, capped at 256 characters) and never used.
- **Repeated critical headers** (`X-Client-Verify`, `X-Client-Cert`, `X-Piko-Cluster`, `Authorization`) count as absent (`403` or `401`).
- **Dev tenant sources** (`CERT_TENANT_SOURCE=subject_ou`, `san_uri_prefix:<prefix>`, `DEV_MODE=true` only) synthesise a registry row (agent kind `single`, tenant default endpoints); tested with `subject_ou`.
- **Edge request body limit** is 4 KiB; the enroll body ignores unknown fields on purpose (a tenant or endpoints in the body must change nothing, R-02 and R-08).
- **The service listener has no `/v1/token`** and the edge has no `/internal/v1/...`: both asserted, together with the whole listener matrix in `internal/itest` (S-02).

### Open items from session 3

- A formal constant-time claim for credential verification is not made; the equal-work approach is tested for status, body and rough timing only.
- The limiter is per replica; with N replicas an attacker gets N times the failure budget before `429`. Failing requests are the only ones affected.

## Session 4 (issuer track): production readiness, image, compose (2026-12-15)

What exists: key lifecycle with the pre-staged next key (`keyring/lifecycle.go`: `Maintain`, `Rotate`, `Remove`; PostgreSQL advisory lock `Transact`), `POST /keys/rotate` and `/keys/{kid}/remove`, `issuer_active_key_age_seconds` and `issuer_registry_reads_total`, the break-glass listener, `issuer/Dockerfile` (distroless `static-debian12:nonroot` pinned `sha256:afa5c872c891...`, uid 65532, no shell) with a `piko-issuer healthcheck` subcommand, `issuer/deploy/piko/values-auth-k8.yaml` and `-agent.yaml`, `issuer/deploy/k8s/piko-proxy-access.yaml` (a copy of `config/k8s/04-piko-proxy-access.yaml`, a test fails if they differ), `internal/deploylint` (lint tests), `issuer/docs/config.md`, `issuer/docs/runbook.md`, and in compose: `issuer`, `issuer-2` (profile `ha`) and a one-shot `seed` service, `test/e2e/seed` (stdlib), a service PKI in `certgen`, `scripts/prepare-issuer.sh`.

### What was run and what it showed

| Command | Result |
|---|---|
| `make test-integration` | every package passes with `-race`: K-01 lifecycle (unit, plus the PostgreSQL `Transact`/advisory-lock path through the service routes), P-01 probes, P-02 graceful shutdown, M-01 at the application level, lint tests, and all earlier tests |
| `make verify`, `make licenses` | pass (`gopkg.in/yaml.v3` added: Apache-2.0/MIT, test only); `govulncheck` skipped (vuln.go.dev blocked) |
| `make e2e-up` (from the cached images) | all services healthy: `issuer` healthy, `seed` exited 0 (2 tenants, 5 endpoints, 7 certificates registered) |
| `make e2e` | all checks pass, including the session 4 exit criteria: a key created through the mTLS service API (scope `enroll-admin`), `agent-a` enrolled through `lb` (credential and first JWT returned), `/v1/token` through `lb` returns a JWT, a wrong credential is `401`, a second enrollment of the certificate is `409`, the JWKS Piko fetches holds only EC P-256 ES256 keys, and **a hand-made `piko agent http orders-api echo:9000 --connect.token <JWT>` is accepted by the compose `piko-k8` and carries traffic to the echo backend (200)**, while a JWT whose `piko.endpoints` lacks `billing-api` gets no listener for it |
| profile `ha` | `issuer-2` becomes healthy and serves the same JWKS as `issuer` |
| image | runs as `65532:65532`, `sh` does not exist in it; the compose container is `read_only` with `cap_drop: ALL` and `no-new-privileges` |

### Decisions and interpretations

- **Key lifecycle** (K-01): `Maintain` (on start and every 60 s on every replica, serialised by `pg_advisory_xact_lock`) syncs Transit versions into `key_state`, creates the **next** key in Transit when none is published (only when `OPENBAO_ROTATE_TOKEN_FILE` is set; otherwise `issuer_keys{state="next"}` stays 0, which is the alert), promotes it when the active key is older than `ROTATION_PERIOD` and the next key has been published for `JWKS_CACHE_TTL + 120 s`, and persists the removal of retired keys older than `900 s + JWKS_CACHE_TTL + 120 s`. `POST /keys/rotate` refuses with `409 next_key_not_ready` before the delay. Removing the active key promotes the next key immediately (no delay), then removes the old key from the JWKS and creates a new next key; a test signs from 4 goroutines during the removal and sees no failure. If there is no next key and no rotation token, removing the only key is refused (`409 no_next_key`): the issuer would be unable to sign. Promotion, state changes and their audit row are one transaction; the Transit key creation is outside it (an orphan Transit version is picked up as the next key at the next sync). With several `next` rows (an operator rotated Transit by hand) the lowest version is promoted.
- **In compose the issuer therefore creates a second Transit version of `piko-jwt` at start** (state `next`). The session 0 smoke check that expected `vault:v1:` now accepts any version.
- **Readiness** uses a 30 s grace for "OpenBao reachable or a recent successful call"; tests shorten it with `App.SetTimings`.
- **Break-glass**: `BREAKGLASS_ADDR` must be a loopback address (else exit 78); the handler is the service API with a fixed principal `breakglass` holding only `admin` (so registry writes are refused) and audits as `breakglass`.
- **Compose settings that differ from production**: `TOKEN_TTL=20s` with `TOKEN_TTL_MIN=10s` (production 600 s, cap 900 s, floor 60 s), `JWKS_CACHE_TTL=10s` (equal to Piko's `cache_ttl`; production 10 m), `ENROLLMENT_TOKEN_TTL=5m`, `CREDENTIAL_GRACE=30s`, `RATE_LIMIT_MAX_FAILURES=30` per `30s`, `PRESTOP_DELAY=1s`, `SERVICE_AUTH=mtls` with a test service CA (**no Istio mesh in compose; the `mesh` mode is covered by unit and integration tests only**). The issuer's ISSUER_URL is `https://issuer.piko.test` (a name only, never fetched; it equals Piko's `upstream.auth.issuer`).
- **Deviation from the master prompt's list of published ports**: besides `lb`, the Piko proxy ports and the issuer ops port (`127.0.0.1:19090`), the **service listener is published on `127.0.0.1:18444`** so the host-side tests and the check script can create enrollment keys. It requires a client certificate.
- **Seed**: tenants `payments` (default endpoint `orders-api`) and `retail` (`shop-api`); endpoints `orders-api`, `billing-api` and `batch-api` (cluster `agent`) are `shared`, `ledger` is not; registry rows `agent-a: [orders-api, ledger]`, `agent-b: [orders-api, billing-api]`, `agent-c` (retail): `[shop-api]`, `agent-d` (replicated): `[orders-api]`, `agent-e: [billing-api]`; `agent-expired` and `agent-other-ca` are also registered (the LB refuses them before the issuer sees them). `agent-unregistered` is not. Registry keys use the issuer's canonical form (lowercase hex AuthorityKeyId, minimal big-endian serial). The subjects' OUs still disagree with the registry for `agent-c` and `agent-d`, which proves the subject is ignored.
- **Container builds and Go modules**: as in session 0, the sandbox cannot download modules inside a build; `scripts/prepare-issuer.sh` stages `.generated/issuer-src` with a `vendor/` made on the host (the Dockerfile uses `vendor/` when present and works online without it).
- **Image pulls**: Docker Hub returned 429 and the ECR mirror's CDN was blocked for several minutes; a retry loop got `golang:1.25.5-alpine3.22`, `nginx:1.27.5-alpine` and `alpine:latest`. `gcr.io/distroless/static-debian12:nonroot` pulled directly.
- **Lint tests** (`internal/deploylint`): both values files and both compose Piko configs have `issuer`, `audience`, `jwks.endpoint`, `cache_ttl`, `timeout`, no `proxy.auth`, no `file://`, no `piko-proxy:` audience, and distinct audiences; the proxy-access file parses, contains a `NetworkPolicy` selecting the Piko pods and an `AuthorizationPolicy`, and lists ports 8000 to 8003; the linter is shown to fail on bad input.

### Not built in this session (listed so nothing is implied)

The Helm chart (`deploy/helm/piko-issuer`: Deployment, PodDisruptionBudget, NetworkPolicy, PeerAuthentication and AuthorizationPolicy objects, ServiceMonitor, PrometheusRule, dashboard, ExternalSecret stubs, Flyway Job hook), test H-01 and H-02 (they need the chart and a cluster with Istio), the backup and restore procedure with RPO and RTO, cosign signing, SBOM, a Renovate or Dependabot file, `promtool check metrics` (not installed here), and a separate events database. The master prompt's session 4 list does not include the chart; the design prompt does, so it remains open.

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

## Validation run (2026-12-15, WSL2 Ubuntu 22.04, kernel 6.6.87.2-microsoft-standard-WSL2, commit 6f11b84)

Logs: `/tmp/validation/` (not committed). Piko built from `5582231` into `/tmp/validation/piko` (source tree clean). Stages 0 and A ran first; Docker became available afterwards and stages B and C ran in a second pass (details below).

Missing inputs: `docs/VALIDATE-WSL2.md` and `docs/prompts/05-validate-and-fix-prompt.md` are not in the repository (no branch has them). The run followed the prompt as pasted. The section 6 symptom table could not be updated for that reason; the symptoms below belong there once the file exists.

| Stage | Command | Result | Counts |
|---|---|---|---|
| 0 | environment | partial | Go 1.26.6 (>= 1.25.5), gcc, git, make, python3, openssl, curl, staticcheck present; nginx installed with apt; **docker missing**; clock differs from github.com by about 8 s |
| 0 | build Piko `5582231` | pass | `git status --porcelain` empty |
| A | `make verify` (Go 1.26.6) | fail | gofmt, vet, staticcheck, tests pass; govulncheck reports 14 standard-library findings for 1.26.6 (fixed in 1.26.12) |
| A | `make verify` (Go 1.26.12) | fail | all steps pass except govulncheck on `agent` (GO-2026-7051, see K-2) |
| A | `go test -race -count=1 -v` | pass | issuer 115 pass, 71 skipped; agent 147 pass, 0 skipped; test/e2e 7 pass, 0 skipped; `PIKO_BIN` set, no real-Piko test skipped |
| A | `make licenses` | pass | issuer, agent (yamux MPL-2.0 exception D-10), test/e2e |
| A | `make nginx-test` | pass | ALL PASS |
| A | `go test -race -count=3 ./...` issuer | pass | |
| A | `go test -race -count=3 ./...` agent | **fail once**, then pass 14 more runs | see failure 3 |
| B | `make test-integration`, run twice | pass, pass | 186 tests pass, 0 skipped (`-v`), second run needed no cleanup |
| C | `make e2e-up` | pass on the second try | the first try failed, see failure 7 |
| C | `make e2e` before the K-1 fix | pass | 33 checks (PROGRESS.md says 42; the script prints 33 `PASS` lines), 0 failed, 0 skipped |
| C | `make agent-smoke` | pass | all 6 ok lines |
| C | JWT-mode agent against compose (K-1) | **fail, then fixed** | `exiting ... Piko refused the token (401)`, Piko log `auth unknwon tenant`; after the fix: tunnel `Ready`, request through proxy port 18000 returned 200 from echo |
| C | `make e2e` after the K-1 fix | pass | 34 checks, 0 failed |

### Failures

1. **No `docker` in WSL.** Class: environment. `docker` prints "could not be found in this WSL 2 distro"; Docker Desktop exists on Windows (`/mnt/c/Program Files/Docker`) and the user is in the `docker` group. Fix (person): Docker Desktop, Settings, Resources, WSL integration, enable for this distro, then reopen the shell and check `docker compose version`. Not fixed here.
2. **`govulncheck` from `/snap/bin` was built with an older Go** ("package requires newer Go version go1.25"). Class: environment. Fixed by `go install golang.org/x/vuln/cmd/govulncheck@latest` (in `~/go/bin`, which must precede `/snap/bin` in `PATH`). Add to the section 6 table.
3. **`TestRealPikoRenewalContinuity` (P-06) failed once**: one request in 720 returned `502 {"error":"upstream unreachable"}` during a renewal (`-race -count=3 ./...`, all packages running in parallel). Not reproduced in 8 isolated runs and 6 more full-package runs. Class: not decided. `tunnel.go` `retire` documents a residual sub-millisecond race when the idle old session is closed, and Piko at `5582231` does not retry. NOTES "Session 6" already records one such failure before the busy-from-accept change. Nothing changed: widening a timeout or tolerating a failure would weaken P-06. Open question for the design: is "zero failures" achievable against this Piko commit, or should P-06 allow one request per N renewals under load?
4. **Clock skew of about 8 s** against `github.com` (the host clock is ahead). Environment, reported only. Not corrected; it matters for JWT `nbf`/`exp` and TLS tests that use the host clock and a container clock together. Fix (person, PowerShell): `wsl --shutdown`, or `sudo hwclock -s` (did not help here).
5. **govulncheck, standard library:** the pinned `go 1.25.5` and the local 1.26.6 both predate fixes (1.26.9 to 1.26.12). Not changed (K-2 rule). Decision for the person: move the toolchain pin and the Dockerfiles together.
6. **govulncheck, module `golang.org/x/net` v0.57.0 in `agent`** (GO-2026-7051, reachable). Fixed in v0.64.0, but that version requires `go 1.26.0`, so `go get` raises the `go` directive from 1.25.5. Reverted; deciding this means changing the pinned toolchain, which is the person's call. `issuer` and `test/e2e` are clean with Go 1.26.12. `staticcheck` built with Go 1.26 cannot analyse under Go 1.27.0, so `make verify` cannot run under 1.27.0 until staticcheck is rebuilt.

7. **`make e2e-up` first try: `failed to solve: image "docker.io/piko-compose/piko:5582231": already exists`.** Class: environment (Docker 29 with the containerd image store and Ubuntu's `docker-compose-v2` 2.40.3: `piko-k8`, `piko-agent` and `piko-static` build the same tag in parallel). The second `make e2e-up` passed. Not fixed in code; may recur on a clean machine. Add to the section 6 table.
8. **`docker` credential helper**: `~/.docker/config.json` named `desktop.exe`, which cannot run here (`exec format error`), so pulls failed. The daemon is a native Engine in WSL. Replaced the file by `{}` (backup `~/.docker/config.json.bak-validation`). Environment. Also needed `apt install docker-compose-v2` (the CLI had only Compose 1.29). `docker buildx` is not installed.
9. **K-1 confirmed and fixed** (defect in the compose and Helm configs). Symptom: the real agent in JWT mode exits 78, `Piko refused the token (401)`. Root cause: `upstream.auth` only covers the default tenant; the agent always sends `x-piko-tenant-id: piko-jwt`. Fix: `upstream.tenants: [{id: piko-jwt, auth: ...}]` in `deploy/compose/piko/server-k8.yaml`, `server-agent.yaml`, `issuer/deploy/piko/values-auth-k8.yaml` and `values-auth-agent.yaml`; `proxy` still has no auth (D-14), per-cluster audience kept. The `config/` and `docs/design/` texts did not show the old form (the PDFs were not searched or regenerated; see `docs/design/DIVERGENCES.md`). Regression test: `deploy/compose/scripts/check.sh` now starts the Piko agent with `--connect.tenant-id piko-jwt` (it failed with 502 before the fix, passes after). Security note: with `upstream.tenants` and no `upstream.auth` Piko has no open default tenant, verified: an agent without a token is refused, with or without the tenant id; new check "an agent with the tenant id but no token is refused". The old check "piko-k8 accepted the issued JWT" sent no tenant id, which the real agent never does, and Piko now refuses it; that is why that check now sends `--connect.tenant-id piko-jwt` (it checks the path the real agent uses).

### K-3 images pinned by tag only (not changed)

`issuer/Dockerfile`: `golang:1.25.5` (`sha256:8bbd14091f2c...`); the runtime image is already pinned by digest. `agent/Dockerfile` and `test/e2e/Dockerfile`: `golang:1.25.5-alpine3.22` (`sha256:3587db7cc965...`); `test/e2e/Dockerfile` also `alpine:3.22` (`sha256:49340b346798...`); the agent final stage is `scratch`. `deploy/compose/.env.example`: `postgres:18.7-alpine` (`sha256:160c9d77c84f...`), `flyway/flyway:11.20.3-alpine` (`sha256:07f65a04ac51...`), `openbao/openbao:2.7.3` (`sha256:ba4b133eb958...`), `nginx:1.27.5-alpine` (`sha256:65645c7bb6a0...`). Full digests: the local pull on this machine, `/tmp/validation/K3-digests.txt`. Obtained with `docker pull` and `RepoDigests`, since `buildx imagetools` is not installed.

### Skipped

All 71 issuer skips in stage A are `SKIPPED: integration environment not set`; in stage B there are none. Not run: `make verify` after the K-1 change (only YAML and `check.sh` changed; its govulncheck step still fails on the open toolchain item), `make e2e-down` was run at the very end.

### Open items

- P-06 residual race (item 3).
- K-3: images listed above, pinning is the person's decision.
- The `agent` tests run time-based P-06 under load; a retry of the full `-count=3` agent run in a loaded CI may fail again (item 3).
- `docs/VALIDATE-WSL2.md` and prompt 05 missing from the repository.

### Follow-up: toolchain raised to Go 1.26.12 (K-2, decided by the person)

- `go 1.26.12` in `issuer`, `agent` and `test/e2e` `go.mod`; `golang:1.26.12` (issuer) and `golang:1.26.12-alpine` (agent, test/e2e; no `-alpine3.22` tag exists for 1.26.12) in the Dockerfiles. `deploy/compose/scripts/prepare-images.sh` pulls the new tags and keeps `golang:1.25.5` only for Piko's own Dockerfile, which is not modified. The decision text in `docs/prompts` and the earlier "go 1.25.5" lines above describe the old pin.
- `golang.org/x/net` v0.57.0 to v0.64.0 in `agent` (GO-2026-7051), with `x/sync`, `x/sys`, `x/text` raised by `go mod tidy`. Licences unchanged (`make licenses` ok).
- Effect of the new `go` directive: staticcheck reported SA1019 for `ecdsa.PublicKey.X/Y`. Fixed in `issuer/internal/keyring/ring.go` (`PublicKey.Bytes`) and `issuer/internal/testutil/verify.go` (`ecdsa.ParseUncompressedPublicKey`, which also checks the point is on the curve); existing keyring, JWKS and token tests cover both.
- `make verify` now passes end to end under Go 1.26.12: govulncheck "No vulnerabilities found" for agent and test/e2e, 0 affected for issuer, nothing skipped. It needs a staticcheck and govulncheck built with Go 1.26 and `GOTOOLCHAIN=go1.26.12` (or newer) on this machine.
- `make verify` also exposed that `issuer/internal/deploylint` still linted the old `upstream.auth` shape after the K-1 change. Test wrong, not a control: it now reads `upstream.tenants[piko-jwt].auth`, applies the same rules (issuer, audience per cluster, JWKS endpoint, cache_ttl, timeout, no `file://`, no `proxy.auth`, no proxy audience), additionally fails when the tenant is missing or when `upstream.auth` is set, and a baseline document proves each bad case fails for its own reason.
- After the change: `make test-integration` passes, `make e2e-up`, `make e2e` (34 checks) and `make agent-smoke` pass with the rebuilt images, and `go test -race -count=3 ./...` in `agent` passed once more (the P-06 flake did not recur; item 3 stays open).
- Still open: images are tag-pinned (K-3), `docs/design/*.pdf` unchecked.

## Finding K-4: the agent sent the Piko selector as `X-Piko-Tenant-Id` (found 2026-12-16)

- **Defect.** The token client set `X-Piko-Tenant-Id` to `--tenant-id` (`piko-jwt`, the Piko tenant selector) on `/v1/enroll` and `/v1/token`. The issuer cross-checks that header with the agent's registry tenant (for example `payments`) and answers `403 tenant_header_mismatch`. Enrollment never compares the header, so the first token worked; the first renewal was refused (`Revoked` state in the agent) and Piko dropped the tunnel at `exp`. The renewal tests used fakes that did not compare the header, and the earlier validation exercised only the first token.
- **Fix** (`agent/`): the token client has no tenant field and never sends `X-Piko-Tenant-Id`; `app.go` no longer wires it. The selector goes to Piko only (`tunnel.Config.TenantID`). The issuer's cross-check is unchanged.
- **`X-Piko-Endpoint-Id` kept.** The agent registers `--endpoint-id`; the issuer's `Assigned` list holds the endpoints written at enrollment from the registry row or the tenant default (`edge/enroll.go`), shared by all replicas of a replicated agent (one certificate, one agent id). The soak agent (`orders-api`, an explicit assignment of agent-a) renews cleanly. A configured endpoint that is not assigned is refused by Piko anyway (the token lacks it). No doubt found, so it stays.
- **Tests.** `fakebackend.Fake.RealTenant` makes the fake issuer behave like the real one. `tokenclient`: `TestRenewalWithPikoSelectorConfigured` (enroll, then renew twice with `--tenant-id piko-jwt` and real tenant `payments`) and P-34 (`TestHeaders`, now also on `/v1/enroll`: none of `X-Piko-Tenant-Id`, `X-Client-*`, `X-Lb-*`, `X-Piko-Cluster`). The tunnel test that asserted the old header (`TenantID: "piko-jwt"` on the token client, P-34 in `piko_test.go`) now asserts its absence: it encoded the defect. `deploy/compose/scripts/check.sh` (+4 PASS): a `/v1/token` call with `X-Piko-Tenant-Id: piko-jwt` is 403; with `payments` 200; with no tenant header 200; the real agent image enrolls and renews 3 times. `deploy/compose/scripts/agent-renewal.sh [N]` runs the real agent (mTLS, `--tenant-id piko-jwt`, cert of tenant `payments`) through the real LB, NGINX, gateway-sim and issuer to the real Piko, one request per second, until N renewals; `make e2e` now builds the agent image first.

## Validation run 2 (2026-12-16, WSL2 Ubuntu 22.04, branch `fix/k4-tenant-header`)

Base: the branch was cut from `fix/validation-2026-12-15` (094a9dd), because `main` did not yet have the Validation run section, the K-1 Piko config fix and the Go 1.26.12 pin when this run was made (historical; K-4 and that branch have since been merged into `main`). Merged as PRs 7 to 9. Logs: the session scratchpad (not committed). Toolchain: `go1.26.12` through `GOTOOLCHAIN` (the system `go` is 1.26.6 and switches by itself inside the modules); Docker 29.1.3, Compose 2.40.3; `~/.docker/config.json` is `{}` (kept from the first run, no change made now); `git status` clean at the start; Piko `5582231` built earlier into `/tmp/validation/piko` (source tree has only the untracked `vendor/` made by `prepare-piko.sh`).

### Red, then green

| Level | On the unfixed code | After the fix |
|---|---|---|
| `tokenclient` unit (fake issuer with the real cross-check) | `TestHeaders`: `forbidden header sent: X-Piko-Tenant-Id`; `TestRenewalWithPikoSelectorConfigured`: `renewal 1: token: HTTP 403 (revoked)` | pass |
| Real agent, real stack, `agent-renewal.sh 5` (commit c8d05b9, image built from the unfixed source) | `renewals=1 renew_failures=1 requests=11 non_2xx=0 seconds=9`, agent log: `the issuer refused to mint a token (403) ... state Revoked`, FAILED | `renewals=5 renew_failures=0 requests=53 non_2xx=0 seconds=53`, ok |

The unit red output is the two lines quoted in the table (commit 951c4ac is the failing state); the integration level is the compose stack rather than `issuer/internal/itest`: that module cannot import the agent (separate module, `internal/`), so the real agent code runs as the image. `make test-integration` therefore does not contain a K-4 test; `make e2e` does.

### Results

| Command | Result | Count | Time |
|---|---|---|---|
| `go version`, `docker version`, `docker compose version`, `git status` | go1.26.12 (via toolchain), Docker 29.1.3, Compose 2.40.3, clean | | |
| `make build` | pass | | 17 s |
| `make lint` | pass (gofmt, vet, staticcheck all ran) | | 4 s |
| `make licenses` | pass | | 1 s |
| `make test` (race) | pass | 36 packages ok; real-Piko tests skipped here because `PIKO_BIN` was unset (see below) | 22 s |
| agent `go test -race -v ./...` with `PIKO_BIN` set, run 1 | pass | 149 pass, 0 fail, 0 skip | |
| same, run 2 | **1 failure**: `TestRealPikoCertReloadWhileTunnelUp` (P-04), see below | 148 pass, 1 fail, 0 skip | |
| `make verify` | pass; govulncheck: agent and test/e2e no vulnerabilities, issuer none affected (govulncheck built with Go 1.26.6, run under `GOTOOLCHAIN=go1.26.12`, so the standard-library scan used 1.26.12) | | 32 s |
| `make e2e-up` | pass on the first try (no `already exists`) | | |
| `make test-integration` | pass | 19 packages; `-v` re-run: 186 pass, 0 fail, 0 skip | 44 s |
| `make e2e` | pass | 38 PASS, 0 FAIL (34 before; +3 header checks, +1 real-agent renewal) | 85 s |
| `make agent-image`, `make agent-smoke` | pass | 5 ok lines + "agent smoke: ok" | |
| renewal soak, real agent, `agent-renewal.sh 10` | pass | **10 renewals, 108 requests (one per second, 109 s), 0 non-2xx, 0 renewal failures**; token lifetime is the stack's test value 20 s (floor 10 s), not 60 s | 109 s |
| P-06 `TestRealPikoRenewalContinuity` alone | pass | 720 requests, 0 failed, longest gap 75 ms, 6 listeners | 36 s |
| P-06 in full agent suite, run 1 and run 2 | pass, pass | 720 requests, 0 failed, gap 74 ms | 36 s each |
| `make e2e-down` | containers, network and volumes removed; the first call failed on `rm -rf .generated/certs` (root-owned files from certgen); fixed in `down.sh` and re-run; `docker ps -a` empty; nothing tracked under `.generated/` (ignored) | | |
| `make nginx-test` | ALL PASS, but only after `e2e-down` (see below) | | 1 s |

### Anything not as asked, and new findings

- **`make nginx-test` ran last, not third.** Its stubs bind 127.0.0.1:19090, which the compose issuer publishes (ops port) while the stack is up; the first attempt failed with `Address already in use` and left an nginx and a stub running (started by me, killed by pid). It passes with the stack down. Environment/ordering, not a defect of the config.
- **`make test` skipped the real-Piko tests** (no `PIKO_BIN`); the agent runs above are the ones with real Piko (0 skipped).
- **P-04 `TestRealPikoCertReloadWhileTunnelUp` is flaky** (new): 1 request in the test failed while the certificate was replaced. Rate: 3 failures in 30 isolated runs on this branch, 1 in 30 on the previous commit 094a9dd (so not caused by K-4). Logs only show state Ready then Stopped; the same family as the P-06 `retire` race (idle old session closed while Piko still routes one request to it) is likely but not confirmed. Not changed; no test weakened. Open item; this and P-06 should be decided together.
- **P-06 did not fail** in three runs (alone, two full suites). The earlier 1-in-720 failure stays open.
- **`down.sh` defect fixed:** certgen writes `.generated/certs` as root, so `make e2e-down` failed for the host user; it now falls back to removing the folder through a container.
- **Observation A done** (small): on a 401 from `/v1/enroll` the agent re-reads the credential store once and adopts a sibling's credential, otherwise exit 78 as before. Test `TestUnauthorizedAdoptsSiblingCredential`. One existing assertion was adjusted, not deleted: `TestRefusalsExit78` said the store is loaded at most once; for the 401 case it now allows the one extra read (any polling still fails the test). Not run against a real multi-replica start.
- **PROGRESS.md said 42 checks for `make e2e`; the script printed 33, 34 after K-1, and 38 now.** Corrected.
- Not done: `docs/design/*.pdf` not searched or regenerated (recorded in DIVERGENCES.md); no push, no PR.

## Finding K-5: listener handoff race (found and reduced 2026-12-16)

**Symptom.** P-06 (`TestRealPikoRenewalContinuity`, once 1 of 720) and P-04 (`TestRealPikoCertReloadWhileTunnelUp`, about 3 in 30 runs) failed with `502 {"error":"upstream unreachable"}` around a renewal. The earlier note in session 6 ("a sub-millisecond race remains") was too optimistic: it holds at 20 requests per second and not under load.

**Stress harness** (`agent/internal/tunnel/stress_test.go`, build tag `stress`, not in `make test`): token lifetime 3 s (the minimum that leaves a usable lifetime after the client's 1 s skew guard and the second resolution of `expires_at`; 2 s is refused as "no usable lifetime"), renewal fraction 0.5 (a renewal about every 0.5 to 1 s), 8 clients flat out, two CPU-burning goroutines, `GOMAXPROCS=2`, `-race`, 60 s, real Piko `5582231`. It records for every failure: start time, duration, status, body, whether the request ever reached the backend, which sessions were open, time since the last `Shutdown`/`Close` and since the last Ready. Run: `GOMAXPROCS=2 PIKO_BIN=... go test -race -tags stress -count=1 -run TestRealPikoHandoffStress -v ./internal/tunnel`.

**Red baseline (current `main`, 5 runs of 60 s):** 232 to 241 failed requests per run, 62 to 65 renewals, **3.63 to 3.76 failed requests per renewal** (about 3.5 % of all requests). Of 1179 failures all were 502; 1174 never reached the backend; 1166 happened within about 40 ms after a `Shutdown()` of the old session. Piko's log for these: `proxy request ... EOF`.

**Root cause (from the evidence).**
- **H1 (a stream Piko already opened is killed by our close): supported**, in two classes visible in the per-request timings: (a) requests that started up to about 20 ms before the `Shutdown` and were still on the way to the agent (not yet accepted, so invisible to the busy counter); (b) requests that started 0.1 to 1 ms *after* our `Shutdown` and were still routed to the old session, because Piko keeps a session in its registry until it notices the close (about 1 to 2 ms). Class (b) is inherent to any close we initiate: with 8 concurrent clients the 4 whose round-robin slot is the old session fail together (the bursts of 4 in the logs). Waiting longer or looking at `busy` does not help (a Poisson stream has the same chance at every instant).
- **H2 (`Shutdown()` sends GoAway): refuted.** SDK `client/listener.go:119-127`: `Shutdown` is `sess.Close()` (closes the connection, no GoAway); `Close` at `:108-117` is `sess.GoAway()`. The retire path does what its comment says.
- **H3 (our expiry timer closes at the deadline): supported as a second, load-dependent cause.** Every session's timer called `Close()` (GoAway) at the token's deadline, also for a retired session that was still open (with 1 s tokens in the stress, whenever the idle close had not happened yet). 13 of the 1179 baseline failures followed a `goaway`; it showed up strongly in an intermediate variant. With 600 s tokens it is irrelevant, but it was wrong.
- **H4 (P-04 has a second cause): not supported.** P-04 is the same window at 20 requests per second with renewals every second; after the fix 100 of 100 runs passed apart from one Piko port collision (below).

**Candidate A (let Piko end the old session at exp) was implemented and measured, and rejected.** Piko, at the token's exp, removes the session from its registry and closes it (`server/upstream/server.go:216-262`), cutting every request in flight on it. Results: stress 1.69 failed per renewal, and the failures were requests that had reached the backend (`reached_backend=true`); P-06 failed 3 of 720 (all at the old tokens' exp). The loss is `rate on the old session x request duration`, which is worse than the close window for normal requests. The patch is kept in the session scratchpad only.

**Fix (candidate B, "time the close", `agent/internal/tunnel/tunnel.go`).** No GoAway at handoff (unchanged). The old session is closed (hard `Shutdown`) only when all of these hold: at least `quietAfterReady` (300 ms) after the new session is Ready (Piko has registered it; an empty registry would answer "no available upstreams"); it is idle; and either the most recent stream on any session was accepted by it (Piko's round robin over two sessions has just moved past it, so the next request goes to the other session and the one after arrives later than Piko needs to notice) or nothing was accepted for `sparseTraffic` (300 ms). The check runs whenever the session goes idle and every 25 ms; `DrainTimeout` stays the upper limit. With three or more open sessions the old rule (two idle looks) applies. A retired session no longer gets the GoAway at its deadline (that timer is replaced by a close `expiryMargin` = 3 s after the deadline, in case Piko has not ended it), and the end of a retired session (by Piko at exp) is now forgotten (`handleEnd`). The round-robin rule relies on Piko's load balancer (`server/upstream/manager.go`, strict rotation); it is a heuristic that only reduces the loss, nothing depends on it for correctness.

**What it achieves, honestly.**

| Measure | Before (main) | After |
|---|---|---|
| Stress, failed requests per renewal (60 s, 8 clients flat out, CPU load, `-race`) | 3.63 to 3.76 (5 runs) | **0.66 to 1.25** (10 runs: 43, 66, 43, 79, 48, 50, 55, 78, 48, 60 failures in 63 to 68 renewals) |
| P-04, 50 runs, `-race`, isolated | about 3 failures in 30 | first batch 49 pass, 1 fail (Piko failed to start: `gossip: listen ... address already in use`, a port collision in the test server, not a handoff failure); second batch 50 of 50 |
| P-06, 50 runs, `-race`, isolated | 1 failure in 720 seen once | **50 of 50, 720 requests each, 0 failed** |
| Full agent suite with `PIKO_BIN` | | 152 pass, 0 fail, 0 skipped (P-04 and P-06 inside) |

**The required "zero failures in every stress run" is NOT met.** About 0.8 % of the requests still fail under the stress load, in the two windows above (class (a) and (b)); with 8 concurrent clients flat out the round-robin heuristic cannot hold. This is a property of the handoff against Piko `5582231`, which has no graceful drain: the only lossless removal does not exist, GoAway loses a request per renewal, Piko's own exp close cuts in-flight requests. Production exposure: one handoff per 6 minutes at the production settings (600 s tokens, fraction 0.6); at 100 requests per second and a 2 ms window that is on the order of 0.1 lost request per handoff. Decision for the person: accept this, or ask upstream Piko for a graceful session drain (a session that stops being selected before it is closed).

**Regression guards** (`agent/internal/tunnel/handoff_test.go`, no real Piko): `TestRetiredSessionNotGoAwayedAtDeadline` (a busy retired session is not GoAway'd at its deadline and is closed once idle) and `TestRetiredSessionClosedOnlyWhenRoundRobinPastIt` (an idle old session stays open while traffic flows to the new one and closes right after it served a stream) fail on the old code (checked) and pass now; `TestStopClosesRetiredSessions` (graceful stop closes a busy retired session). The cap on retired sessions of candidate A is not needed: with B a retired session lives at most `DrainTimeout`.

## Validation run 3 (2026-12-16, branch `fix/handoff-race`, from `main` cb3edae)

Toolchain as in run 2 (`GOTOOLCHAIN=go1.26.12`, Docker 29.1.3, Compose 2.40.3, Piko `5582231` binary `/tmp/validation/piko`). Merged (PR #10).

| Command | Result | Count | Time |
|---|---|---|---|
| `make build` | pass | | 5 s |
| `make lint` | pass | | 7 s |
| `make licenses` | pass | | 1 s |
| `make test` (race; `PIKO_BIN` unset, so real-Piko tests not run here) | pass | 36 packages | 29 s |
| `make verify` | pass; govulncheck: no vulnerabilities (agent, test/e2e), issuer none affected | | 35 s |
| agent `go test -race -v ./...` with `PIKO_BIN` | pass | 152 pass, 0 fail, 0 skip | |
| `make e2e-up` | pass, first try | | 24 s |
| `make test-integration` | pass | 19 packages | 45 s |
| `make e2e` | pass | 38 PASS, 0 FAIL | 80 s |
| `make agent-image`, `make agent-smoke` | pass | smoke: 5 ok + "agent smoke: ok" | |
| `agent-renewal.sh 10` (image with the fix) | pass | 10 renewals, 108 requests, 0 non-2xx, 0 renewal failures | 111 s |
| stress x10 | **not zero** | see the table in K-5 | 11 min |
| P-04 x50 twice, P-06 x50 | 49+50 of 100 pass (1 infrastructure failure), 50 of 50 | | |
| `make e2e-down` | ok; `docker ps -a` empty | | |
| `make nginx-test` (stack down) | ALL PASS | | |

`git status`: only the documentation files of this run were uncommitted at that point; nothing tracked under `deploy/compose/.generated/` (ignored). Not run: nothing skipped. New: the P-04 port collision above (the test server picks free ports and releases them before Piko binds; a race in `agent/test/pikoserver`, left alone). Stale items fixed: PROGRESS/NOTES "not pushed" for K-4, the Base paragraph of Validation run 2, `config/README.md` header table.

## Follow-up (2026-12-16): residual loss accepted, test helper fixed, upstream issue drafted

- **Decision (Yogesh): the residual handoff loss of K-5 is accepted for phase 1** (about 0.8 % of requests under the flat-out stress load; on the order of 0.1 lost request per handoff at 100 requests per second with production settings, one handoff per about 6 minutes). Callers of the tunnel must treat a `502 upstream unreachable` as retryable. The real fix needs a graceful session drain in Piko; Piko is never modified here, so an upstream issue is drafted in `docs/upstream/piko-graceful-session-drain.md` (not filed; file it when you decide to).
- **`agent/test/pikoserver`: port collision fixed.** The helper picked free ports, released them and only then started Piko, so another process could take a port in between and Piko exited with `address already in use` (seen once in the P-04 batch of Validation run 3). `Start` now detects an early exit with that message and retries up to 5 times with fresh ports (logged); any other early exit, or no health in 10 s, still fails the test with Piko's output. `Restart` waits on the exit channel owned by `tryStart`. This changes the test helper only. **Verification status: gofmt clean and `go vet` clean against a stub of `fakebackend` with Go 1.24 in a scratch module; the real agent suite with `PIKO_BIN` was not run in this change (the author's sandbox has no Go 1.26.12 and no Piko), so run `cd agent && PIKO_BIN=... go test -race -count=1 ./...` and `-run 'TestRealPiko' -count=20` before relying on it.**

## Session 7: end-to-end scenarios E-01 to E-23 (2026-12-16, branch `feat/session-7-e2e`, from `main` ee07bfb)

What exists: `test/e2e/scenarios` (standard library only). Scenario files are behind the build tag `e2e`; the helpers without the tag (load runner and bounds, JWT check, secrets scanner, results table, compose arguments) have unit tests that run in `make test`. `make e2e` runs `check.sh` and then the scenarios; the table is printed and written to `test/e2e/.results/e2e-results.md` (ignored by git). Order: E-01 to E-23 without stopping a service, then E-15, E-05, E-11, E-12, and E-18 last (by file name). No top-level test is parallel: the scenarios share the few registered certificates and one stack.

Baseline before any change (`make e2e-down && make e2e-up && make e2e` on `main` ee07bfb): pass, 38 shell checks, real-agent renewal included.

Compose change: `issuer-2` (profile `ha`) also answers to the network name `issuer`, as a Service with two endpoints does, so the gateway and Piko can reach either replica (E-15).

### Finding K-6: the agent never counted enrollments (found by E-20)

`tunnel_enrollments_total{result}` is specified (prompt 2) and documented in `agent/docs/README.md`, but stayed empty: enrollment runs before the tunnel phase creates the metrics and nothing carried the result over. Fix (c7e2ddf): the results are kept in `app.Deps` and counted when the metrics exist. Regression test `TestEnrollmentIsCountedInMetrics` (failed before the fix). Not covered: a start that ends in the enrollment phase (refused, timeout, `--enroll-only`) has no metrics endpoint, so those results are only in the log.

### Finding K-7: replicas sharing a one-time key exited 78 (found by E-20)

With three replicas of a `replicated` agent and a one-time key, the two losers are answered `401` (the key is checked before the `409`) as soon as the winner's transaction commits, before the winner has saved the credential. The single immediate re-read of the store (observation A of validation run 2) found nothing and both exited 78. Fix (d52513c): for a shared store, wait one poll interval (2 s) before that one re-read. Still one request and one re-read, so P-19/P-40 are unchanged. Cost: an agent with a really bad key exits 2 s later. Regression test `TestUnauthorizedWaitsForSiblingBeforeReread` (failed before the fix). A winner that needs more than 2 s to save still leaves the losers exiting 78; a restart then finds the credential.

### Tests that were wrong (the product was right)

- **E-09, full run 1: red.** A key with a 1 minute lifetime was accepted 62 s of *monotonic* time later. By the database it was redeemed 59.97 s after creation, 29 ms before `expires_at`: the host's wall clock had stepped back during the sleep. The test now waits until `expires_at` has passed on the wall clock.
- **E-11** first measured from the start of `docker compose stop openbao`, which takes about 10 s (the test entrypoint does not pass SIGTERM on) while OpenBao still signs; one passing run showed 24.5 s against the 25 s bound. It now uses `docker compose kill`. The bounds did not change.
- **E-15** used `docker compose start issuer`, which also re-ran the one-shot jobs the issuer depends on; `certgen` wrote a new CA under the running stack and E-05, E-11 and E-12 failed after it. The replicas are now started and stopped with `docker start` and `docker stop`.
- Harness defects fixed while writing: resources made in a sub-step were removed at the end of the step (E-01); E-20's first replicas were still running when the second mode reset their agent.

### Measured behaviour worth knowing

- **Lost enrollment response (E-09):** retry with the same key `401`, with another key `409` and that key is not counted; one agent with one credential exists at the issuer and the agent cannot get it. It exits 78; an operator runs `reset-enrollment` and issues a new key. This is the documented design (session 3).
- **E-16:** deleting the credential file without a key gives exit 78 "no credential is stored and no enrollment token", not `409`; with a new key it is exit 78 on `409`.
- **E-05:** a revoked certificate is `403` (not JSON); a stopped `ocsp-stub` is `500` (NGINX `auth_request`), refused and never forwarded.
- **E-10:** `POST /keys/rotate` is refused (`409 next_key_not_ready`) until the next key has been published for `JWKS_CACHE_TTL` + 120 s.
- **E-11:** readiness fails only after the 30 s grace (measured 26 to 38 s after the stop); token calls are `503` at once.
- **Host clock:** on this WSL2 host the wall clock steps back about 1.1 s roughly every 32 s (measured: -2.23 s against the monotonic clock over 70 s).
- **E-17:** credentials are rejected in `--proxy` / `PIKO_PROXY` as specified. `HTTPS_PROXY` with `user:password@` is not checked (the specification does not ask for it, and the agent logs only the proxy's source).

### Shell checks now duplicated by Go scenarios

| Shell check (`check.sh`) | Scenario |
|---|---|
| every service healthy, one-shot jobs exited 0 | E-01 |
| token request through lb reaches gateway-sim, visible in its log | E-06 |
| no certificate, other CA, expired, forged `X-LB-*` without a certificate | E-06 |
| LB serial reaches the edge, forged serial never does | E-06 |
| revoked serial, other agent unaffected, un-revoke, `ocsp-stub` stopped and back | E-05 |
| legacy port, four paths | E-13 |
| OpenBao: signs, periodic token, cannot rotate, rotation token cannot sign, key type | E-11 |
| runtime role has no DDL (now asked with `has_schema_privilege`), Flyway at V3 | E-12 |
| enrollment key created, agent enrolled, `/v1/token` returns a JWT, JWKS ES256 only, `piko-k8` accepts the JWT | E-01 |
| `X-Piko-Tenant-Id` selector `403`, registry tenant `200`, agent-shaped `200`, wrong credential `401` | E-06 |
| second enrollment `409` | E-09 |
| no token refused by Piko; JWT without the endpoint refused | E-03, E-04 (websocket upgrade probes rather than a `piko agent` container) |
| real agent enrolls and renews 3 times (`agent-renewal.sh 3`) | E-02 |

**Not fully duplicated, keep:** `agent-renewal.sh` requires zero non-2xx, while E-02 allows 1 `502 upstream unreachable` per renewal (K-5) at 10 times the rate; `agent-smoke.sh` covers the static auth mode and the image properties (user 65532, read-only root, no shell), which no scenario checks.

## Open issues (session 7)

Merged into the consolidated list at the end of this file.

## Validation run 4 (2026-12-16, WSL2 Ubuntu, branch `feat/session-7-e2e`)

Toolchain: `GOTOOLCHAIN=go1.26.12`, Docker 29.1.3, Piko `5582231` (`/tmp/validation/piko`).

Full runs, each `make e2e-down && make e2e-up && make e2e`:

| Run | Commit | Shell checks | Scenarios |
|---|---|---|---|
| 1 | 559db9e | 38 PASS | **22 PASS, 1 FAIL (E-09, test wrong, see Session 7)** |
| 2 | 82b1b0a | 38 PASS | 23 PASS |
| 3 | 82b1b0a | 38 PASS | 23 PASS |
| 4 | 6d65b1f (final code) | 38 PASS | 23 PASS |
| 5 | 6d65b1f (final code) | 38 PASS | 23 PASS |

No `image already exists` retry was needed. Runs 4 and 5 follow the last change to the tests.

Regression sequence (on 82b1b0a plus the then uncommitted scenario additions; only `e2e`-tagged files changed afterwards):

| Command | Result |
|---|---|
| `make build`, `make lint`, `make licenses`, `make test`, `make verify` | pass |
| agent `go test -race -v ./...` with `PIKO_BIN` | 154 pass, 0 fail, 0 skip |
| `make test-integration` | pass |
| `make agent-smoke` | pass |
| `agent-renewal.sh 10` | 10 renewals, 110 requests, 0 non-2xx, 0 renewal failures |
| `make e2e-down`, then `make nginx-test` | pass, ALL PASS |

Results table of run 5:

| Scenario | Result | Measured | Notes |
|---|---|---|---|
| E-01 | PASS | container start to first 200: 0.6s | claims checked: iss, aud, typ, alg, client_id, tenant, piko.endpoints, kid found in JWKS and signature verified |
| E-02 | PASS | run 75.3s, 10 req/s: requests=753 failed=0 longest gap 108ms, renewals=7, renew failures=0, max upstream sessions seen=2 | failures: none |
| E-03 | PASS | k8 token at piko-k8 (control): 101; agent token at piko-agent (control): 101; k8 token at piko-agent: 401; k8 token at piko-agent, agent-cluster endpoint: 401; agent token at piko-k8: 401; tenant id but no token at piko-k8: 401 |  |
| E-04 | PASS | upgrade for b with a token for a: 401; agent with --endpoint-id outside its list: exit 78 | row without endpoints: piko.endpoints = tenant default [orders-api]; enrollment with nothing to assign: 403 no_endpoints, no token with an empty list |
| E-05 | PASS | revoked: token call and upgrade 403 (not JSON); agent-b unaffected; un-revoked: token 200, upgrade 101; ocsp-stub stopped: 500 (auth_request error, not forwarded); ocsp-stub back: token 200 after 0.0s |  |
| E-06 | PASS | forged headers: 200 with aud piko-k8; audit source_ip=172.30.77.1, serial = agent-a's; no certificate: 400 at the LB; other CA: 400 at the LB; expired: 400 at the LB | X-Piko-Tenant-Id: piko-jwt gives 403 (audit tenant_header_mismatch); the real agent's header shape gives 200 |
| E-07 | PASS | first token call after the revoke: issuer JSON 403 after 25ms; last successful request 14.6s after the revoke (bound 25.0s), then 134 requests all refused (310 total) |  |
| E-08 | PASS | 403, body identical to the other 403s, audit reason binding_mismatch |  |
| E-09 | PASS | reuse 401, second enrollment of one certificate 409, expired (1m ttl, tried 2 s after expires_at) 401; retry with the same key: 401; with a second key: 409; used_count first=1 second=0; agents rows=1 | lost response: the agent cannot recover by itself (the credential is only in the lost reply); it exits 78, an operator runs reset-enrollment and issues a new key. No second key is burnt; one agent with one credential exists at the issuer |
| E-10 | PASS | kid changed; JWKS serves 3 keys; upgrade after 11s: old token 101, new token 101; load across the rotation: requests=320 failed=0 longest gap 109ms, renewals=2 | waited 2.0s for the next key to be old enough (published cache_ttl + 120 s); failures: none |
| E-11 | PASS | token call 503 and enroll 503 at once; readiness failed 27.1s after the stop (30 s grace); existing tunnel served for 13.6s after the stop (bound: more than 6 s, at most 25.0s); recovery: ready after 5.0s, agent tunnel back after 29.1s, issuer not restarted |  |
| E-12 | PASS | audit insert revoked: token call 503, enroll 503, no credential, key not counted; stopped: token call 503, enroll 503; readiness failed 0.5s after the check started (1.0s after the stop); recovery: ready 1.0s after the start, issuer not restarted, key still usable |  |
| E-13 | PASS | legacy port 8082: 404 for the 6 token/enroll paths (GET and POST); service/JWKS/ops paths through the LB: not served |  |
| E-14 | PASS | published: piko-e2e-lb-1 127.0.0.1:18443, piko-e2e-issuer-1 127.0.0.1:18444, piko-e2e-issuer-1 127.0.0.1:19090, piko-e2e-piko-agent-1 127.0.0.1:18010, piko-e2e-piko-k8-1 127.0.0.1:18000 | inside the compose network piko-k8:8000 answers without a token (D-14). A production NetworkPolicy must allow ingress to the Piko ports 8000 (and 8002 admin) only from the internal workloads and monitoring that need them, and 8001 only from the edge |
| E-15 | PASS | JWKS of both replicas byte-identical (625 bytes); enrolled via replica 2, renewed via replica 1; both tokens accepted by Piko (101) |  |
| E-16 | PASS | restart: tunnel back after 0.8s, enroll audit rows=0, token rows=1; credential deleted, no key: exit 78 (no credential, no enrollment token); with a new key: exit 78 (409 already_enrolled), key use not counted |  |
| E-17 | PASS | credentials in the proxy URL (flag): exit 78, URL not printed; credentials in the proxy URL (variable): exit 78, URL not printed; tunnel, enrollment and a renewal through CONNECT; a direct agent on the same network reaches nothing |  |
| E-18 | PASS | 14 container logs, 30 removed containers, audit and event rows: 6180 lines, 0 findings | known values searched: JWT 40, OpenBao issuer.token 1, OpenBao root.token 1, OpenBao rotate.token 1, OpenBao unseal.key 1, PostgreSQL password (MIGRATE_PASSWORD) 1, PostgreSQL password (POSTGRES_PASSWORD) 1, PostgreSQL password (RUNTIME_PASSWORD) 1, credential 25, enrollment key 36, proxy password 1 |
| E-19 | PASS | a 200, unregistered 403, c 403 (audit: registry_unknown, key_tenant_mismatch), b 200, d 401; used_count 2 exactly, status used; R-10: enroll-admin registry write 403, cert-registry key creation 403 |  |
| E-20 | PASS | tenant key: enroll ok=1, refused=[already_enrolled already_enrolled], replicas exited=0, adopted=2, used_count=1, agents rows=1; tenant key: 90 requests spread over the replicas [30 30 31], failed=0; one-time key: enroll ok=1, refused=[key_not_active key_not_active], replicas exited=0, adopted=2, used_count=1, agents rows=1; one-time key: 90 requests spread over the replicas [30 30 31], failed=0 |  |
| E-21 | PASS | 403, audit uuid_conflict, key not counted, agent-a unchanged and still served |  |
| E-22 | PASS | lost volume: exit 78 (409); after reset-enrollment and a new key the tunnel is back; old credential 401 |  |
| E-23 | PASS | registry reads: +2 at enrollment, +0 across 5 token calls and an agent renewal; row disabled: agent disabled in the same call, next token call JSON 403; last successful request 14.7s after the revoke (bound 25.0s), then 133 requests all refused (310 total); row moved to retail: agent disabled in the same call, next token call JSON 403; last successful request 15.8s after the revoke (bound 25.0s), then 121 requests all refused (309 total) |  |

## Review fixes after session 7 (2026-12-16, branch `fix/lint-e2e-tag-and-proxy-env`)

- **Lint gap closed.** `make lint` and `scripts/ci.sh` only saw files without build tags, so the 3,277 lines of end-to-end scenarios (tag `e2e`) and the handoff stress test (tag `stress`) were never vetted. Both now run `go vet -tags e2e` (module `test/e2e`) and `go vet -tags stress` (module `agent`), and `staticcheck` with the same tags when it is installed (otherwise reported as SKIPPED, as before). Run here: both vets clean on the current code; `staticcheck` is not installed in the author's sandbox, so it was **not** run with the tags.
- **K-8: credentials in `HTTPS_PROXY` / `HTTP_PROXY` were accepted.** E-17 covers `--proxy` and `PIKO_PROXY`, and the specification says credentials in a proxy URL are not accepted; the environment variables were used unchecked. Now, when `--proxy` is unset, a value with userinfo (also without a scheme, as `user:pass@host:port`, and an unparsable value containing `@`) stops the start with exit 78 and a message that names the variable and never prints the value. When `--proxy` is set the environment is not used and not checked. Test `TestEnvProxyCredentialsAreRefused` failed before the change (no error) and passes after; `go test -race ./...` in `agent` passes (real-Piko tests skip without `PIKO_BIN`, so run them with `PIKO_BIN` before relying on this). **Compatibility:** an agent that today runs behind a proxy with credentials in `HTTPS_PROXY` stops starting after this change and needs `--proxy-auth-file` (a file with `user:password`) instead.
- Not run for this change: `make e2e` (no Docker-based run). E-17 does not yet have a scenario for `HTTPS_PROXY` with credentials; the unit test covers it.

## Release v0.1.0 (session 8, 2026-12-16 and 17)

Code at `45947fd` (main after PR 13); the commits on `docs/session-8-release` change only `README.md` and `docs/`. Toolchain: Go 1.26.12, Docker 29.1.3, Compose 2.40.3, WSL2 Ubuntu 22.04.

### Baseline: `make e2e-down && make verify && make e2e-up && make e2e`

| Attempt | Result |
|---|---|
| 1 | `make verify` failed: `link: main: reference to nonexistent package .../issuer/internal/certid` (bad Go build cache entry; passed with a fresh cache) |
| 2, 3 | `make e2e-up` failed: OpenBao exited 139. `bao version` alone segfaulted in the local image; pulling the same digest again cured it |
| 4 (at `fb853a2`) | pass: 38 shell checks, 23 of 23 scenarios, but on the damaged disk |
| | A walkthrough then failed because `/etc/passwd` in the local `golang:1.25.5` image was binary garbage. The next boot logged `Filesystem error recorded from previous mount: IO failure`; the disk was repaired by the person |
| 5 (after the repair, `.generated/` removed) | `make e2e-up` failed: `image ... already exists` |
| 6 (same) | `make e2e-up` failed: issuer unhealthy, K-9 |
| 7 (at `7703c08`, K-9 worked around) | **pass**: `verify` ok, nothing SKIPPED (34 s), `e2e-up` 38 s, `e2e` 501 s, 38 shell checks, 23 of 23 scenarios |

That attempts 1 to 4 were caused by the disk is likely, not proven. `verify` used a fresh Go build and module cache.

### Clean-machine README walkthrough

Fresh local clone of the branch (the one substitution for the GitHub URL), empty `HOME`, system Go 1.26.6, this project's images and the Docker build cache removed. Base images and system packages stayed; this is the same laptop, not a new machine. Every `bash` block of the README ran unchanged, in order, in one shell:

| Block | Seconds |
|---|---|
| install `staticcheck`, `govulncheck` | 15 |
| build Piko `5582231` | 14 |
| quick start: clone, `e2e-up`, `e2e`, `e2e-down` | 584 |
| run the agent by hand (5 blocks; request through the tunnel answered `200`) | 60 |

Result: pass, 38 shell checks, 23 of 23 scenarios. The first `e2e-up` hit `already exists` and the written retry got past it. Then, in the same clone: `make build` (12 s), `test` (94 s, with `PIKO_BIN`), `lint` (16 s), `licenses`, `verify` (74 s), `test-integration` (39 s), `e2e-down`, `agent-image`, `agent-smoke` (14 s), `e2e-down`, `nginx-test`: all exit 0, no SKIPPED line. Agent suite with `PIKO_BIN` and `-v`: 155 pass, 0 fail, 0 skip (this also covers the K-8 change against a real Piko).

Not run: the `apt install` line, and the troubleshooting fixes (`go clean -cache`, `chmod`).

README fixes made during the walkthroughs: the `PATH` export is a command; `mkdir -p .../issuer-secrets` before the first `e2e-up` (K-9); `make e2e-up || make e2e-up` (image build race); two troubleshooting rows. The rest of the README is new in this session.

### K-9 fixed (same session, on the person's decision)

`up.sh`, `itest-up.sh` and `agent-smoke.sh` set `umask 077` when first writing `secrets.env` and did not restore it. It is now set in a subshell, and `up.sh` also repairs the folder mode (commit 3e5db5a, a script change, which the session otherwise did not allow). Regression test `TestUpScriptLeavesIssuerSecretsReadable` runs the real `up.sh` with docker and the prepare steps stubbed, under umask 022 and 077; it failed before (mode 700) and passes. The README no longer has the `mkdir` line or its troubleshooting row.

Walkthrough repeated on a fresh clone at f28ae3d, same conditions: all blocks pass (quick start 600 s), 38 shell checks, 23 of 23 scenarios, `200` by hand; the image build race occurred once and the retry got past it. As the first command on another fresh clone, `make agent-smoke` and `make test-integration` pass. The other make targets were not repeated separately; the final run below includes `verify`.

### Hygiene

- `make licenses`: ok. The only exception is `yamux` (MPL-2.0) in `agent/` (D-10).
- Nothing tracked under `deploy/compose/.generated/` or `test/e2e/.results/`; both are ignored.
- Secret patterns over tracked files (`pke_`, `pkc_`, `eyJ`, private key headers): every hit is a test fixture. `pke_`: fixed fake strings in agent tests (5). `pkc_`: `TOPSECRET` and `realtest` in agent tests (4). `eyJ`: hand-written JWT headers or payloads such as `{"alg":"ES256"}` and `{"x":1}` in tests and `check.sh` (6). Private key: a dummy `AAAA` block and the scanner's own pattern and test (3).
- 18 relative links in the Markdown files (all in `README.md`), none dead.

The run on the final commit and the tag are recorded in the message of the annotated tag `v0.1.0`.

## Validation run 5 (2026-12-17, WSL2 Ubuntu after disk repair, tag v0.1.0)

Result: **pass**. No product code, test or README change. Run from a fresh clone of `main` at `624fda6`, which is three commits after `v0.1.0`; `git diff v0.1.0 HEAD --stat` is not empty but lists only five files under `docs/`.

### Environment

| Item | Value |
|---|---|
| Kernel | `6.6.87.2-microsoft-standard-WSL2` |
| Go | host `go1.26.6`; in the modules `go1.26.12` (downloaded by the toolchain); the Piko binary was built with `go1.26.6` |
| Docker, Compose | 29.1.3 (containerd 2.2.1), 2.40.3 |
| Memory, disk | 15 GiB RAM, `/` 1007 GiB with 924 GiB free at the start |
| Piko | `558223199257e23cdce533cf21477446228caebe` |
| Clock | 12:05 IST, within about 1 s of an HTTP `Date` header |

### Disk health

| Reading | `tune2fs -l /dev/sdd` | `dmesg` (sudo), ext4 and I/O errors |
|---|---|---|
| Before (about 12:05) | state `clean`, no error count | no lines |
| After (12:36) | state `clean`, no error count | no lines |

The `dmesg` ring had wrapped (its first line was from 09:37, the boot was at 08:25), so those readings do not cover the whole boot. `journalctl -k -b`, read once after the run, does: its only ext4 or I/O matches are the three mount messages (`sda`, `sdb`, `sdd`).

### Commands

"Second clone" is the clone made by the README Quick start in an empty directory. All exit codes were 0.

| Command | Where | Result | Seconds |
|---|---|---|---|
| `go install honnef.co/go/tools/cmd/staticcheck@latest` | - | ok (2026.2.2) | 6s |
| `go install golang.org/x/vuln/cmd/govulncheck@latest` | - | ok (v1.11.0) | 1s |
| `git clone https://github.com/andydunstall/piko.git ~/piko-src && git -C ~/piko-src checkout 5582231` | - | ok, at 5582231 | 2s |
| `go build -o ~/piko-5582231 .` | - | ok | 9s |
| `make build` | first clone | pass | 2s |
| `make lint` | first clone | pass, no SKIPPED line | 9s |
| `make licenses` | first clone | licence gate: ok | 1s |
| `make test` | first clone | pass | 71s |
| `make verify` | first clone | ci: ok, no SKIPPED line | 80s |
| `go test -race -count=1 -v ./...` | agent/ | 155 pass (114 top-level), 0 fail, 0 skip; 7 TestRealPiko* ran | 62s |
| `go test -race -count=30 -v -run '^TestRealPikoCertReloadWhileTunnelUp$' ./internal/tunnel/` | agent/ | 30 pass, 0 fail | 47s |
| `go test -race -count=5 -v -run '^TestRealPikoRenewalContinuity$' ./internal/tunnel/` | agent/ | 5 pass, 0 fail; P-06 720 requests, 0 failed in each | 183s |
| `git clone https://github.com/yogzblr/jwks-issuer.git` | second clone | ok, 624fda6 | 1s |
| `make e2e-up \|\| make e2e-up` | second clone | stack up on the first attempt | 40s |
| `make e2e` | second clone | 38 shell checks, 23/23 scenarios | 477s |
| `make e2e-down` | second clone | ok | 12s |
| `make e2e-down` | second clone | ok | 1s |
| `make e2e-up` | second clone | ok | 40s |
| `make e2e` | second clone | 38 shell checks, 23/23 scenarios | 487s |
| `make e2e-down` | second clone | ok | 13s |
| `make nginx-test` | second clone | ALL PASS | 1s |
| `make test-integration` | second clone | pass | 40s |
| `. deploy/compose/.generated/itest.env && cd issuer && go test -race -count=1 -v ./...` | second clone | 186 pass (155 top-level), 0 fail, 0 skip | 26s |
| `make agent-smoke` | second clone | agent smoke: ok | 13s |
| `make e2e-down` | second clone | ok | 11s |
| `make e2e-up` | second clone | ok | 40s |
| `deploy/compose/scripts/agent-renewal.sh 10` | second clone | 10 renewals, 110 requests, 0 non-2xx, 0 renewal failures | 115s |
| `make e2e-down` | second clone | ok; docker ps -a empty | 13s |

### Scenario results (first full run)

| Scenario | Result | Measured | Notes |
|---|---|---|---|
| E-01 | PASS | container start to first 200: 0.7s | claims checked: iss, aud, typ, alg, client_id, tenant, piko.endpoints, kid found in JWKS and signature verified |
| E-02 | PASS | run 75.1s, 10 req/s: requests=750 failed=0 longest gap 109ms, renewals=6, renew failures=0, max upstream sessions seen=2 | failures: none |
| E-03 | PASS | k8 token at piko-k8 (control): 101; agent token at piko-agent (control): 101; k8 token at piko-agent: 401; k8 token at piko-agent, agent-cluster endpoint: 401; agent token at piko-k8: 401; tenant id but no token at piko-k8: 401 |  |
| E-04 | PASS | upgrade for b with a token for a: 401; agent with --endpoint-id outside its list: exit 78 | row without endpoints: piko.endpoints = tenant default [orders-api]; enrollment with nothing to assign: 403 no_endpoints, no token with an empty list |
| E-05 | PASS | revoked: token call and upgrade 403 (not JSON); agent-b unaffected; un-revoked: token 200, upgrade 101; ocsp-stub stopped: 500 (auth_request error, not forwarded); ocsp-stub back: token 200 after 0.0s |  |
| E-06 | PASS | forged headers: 200 with aud piko-k8; audit source_ip=172.30.77.1, serial = agent-a's; no certificate: 400 at the LB; other CA: 400 at the LB; expired: 400 at the LB | X-Piko-Tenant-Id: piko-jwt gives 403 (audit tenant_header_mismatch); the real agent's header shape gives 200 |
| E-07 | PASS | first token call after the revoke: issuer JSON 403 after 20ms; last successful request 13.9s after the revoke (bound 25.0s), then 141 requests all refused (310 total) |  |
| E-08 | PASS | 403, body identical to the other 403s, audit reason binding_mismatch |  |
| E-09 | PASS | reuse 401, second enrollment of one certificate 409, expired (1m ttl, tried 2 s after expires_at) 401; retry with the same key: 401; with a second key: 409; used_count first=1 second=0; agents rows=1 | lost response: the agent cannot recover by itself (the credential is only in the lost reply); it exits 78, an operator runs reset-enrollment and issues a new key. No second key is burnt; one agent with one credential exists at the issuer |
| E-10 | PASS | kid changed; JWKS serves 3 keys; upgrade after 11s: old token 101, new token 101; load across the rotation: requests=320 failed=0 longest gap 109ms, renewals=3 | waited 2.0s for the next key to be old enough (published cache_ttl + 120 s); failures: none |
| E-11 | PASS | token call 503 and enroll 503 at once; readiness failed 26.4s after the stop (30 s grace); existing tunnel served for 14.1s after the stop (bound: more than 6 s, at most 25.0s); recovery: ready after 5.0s, agent tunnel back after 27.4s, issuer not restarted |  |
| E-12 | PASS | audit insert revoked: token call 503, enroll 503, no credential, key not counted; stopped: token call 503, enroll 503; readiness failed 0.0s after the check started (0.4s after the stop); recovery: ready 1.0s after the start, issuer not restarted, key still usable |  |
| E-13 | PASS | legacy port 8082: 404 for the 6 token/enroll paths (GET and POST); service/JWKS/ops paths through the LB: not served |  |
| E-14 | PASS | published: piko-e2e-lb-1 127.0.0.1:18443, piko-e2e-issuer-1 127.0.0.1:18444, piko-e2e-issuer-1 127.0.0.1:19090, piko-e2e-piko-k8-1 127.0.0.1:18000, piko-e2e-piko-agent-1 127.0.0.1:18010 | inside the compose network piko-k8:8000 answers without a token (D-14). A production NetworkPolicy must allow ingress to the Piko ports 8000 (and 8002 admin) only from the internal workloads and monitoring that need them, and 8001 only from the edge |
| E-15 | PASS | JWKS of both replicas byte-identical (625 bytes); enrolled via replica 2, renewed via replica 1; both tokens accepted by Piko (101) |  |
| E-16 | PASS | restart: tunnel back after 1.0s, enroll audit rows=0, token rows=1; credential deleted, no key: exit 78 (no credential, no enrollment token); with a new key: exit 78 (409 already_enrolled), key use not counted |  |
| E-17 | PASS | credentials in the proxy URL (flag): exit 78, URL not printed; credentials in the proxy URL (variable): exit 78, URL not printed; tunnel, enrollment and a renewal through CONNECT; a direct agent on the same network reaches nothing |  |
| E-18 | PASS | 14 container logs, 30 removed containers, audit and event rows: 6129 lines, 0 findings | known values searched: JWT 40, OpenBao issuer.token 1, OpenBao root.token 1, OpenBao rotate.token 1, OpenBao unseal.key 1, PostgreSQL password (MIGRATE_PASSWORD) 1, PostgreSQL password (POSTGRES_PASSWORD) 1, PostgreSQL password (RUNTIME_PASSWORD) 1, credential 25, enrollment key 36, proxy password 1 |
| E-19 | PASS | a 200, unregistered 403, c 403 (audit: registry_unknown, key_tenant_mismatch), b 200, d 401; used_count 2 exactly, status used; R-10: enroll-admin registry write 403, cert-registry key creation 403 |  |
| E-20 | PASS | tenant key: enroll ok=1, refused=[already_enrolled already_enrolled], replicas exited=0, adopted=2, used_count=1, agents rows=1; tenant key: 90 requests spread over the replicas [31 30 30], failed=0; one-time key: enroll ok=1, refused=[key_not_active key_not_active], replicas exited=0, adopted=2, used_count=1, agents rows=1; one-time key: 90 requests spread over the replicas [30 31 30], failed=0 |  |
| E-21 | PASS | 403, audit uuid_conflict, key not counted, agent-a unchanged and still served |  |
| E-22 | PASS | lost volume: exit 78 (409); after reset-enrollment and a new key the tunnel is back; old credential 401 |  |
| E-23 | PASS | registry reads: +2 at enrollment, +0 across 5 token calls and an agent renewal; row disabled: agent disabled in the same call, next token call JSON 403; last successful request 14.8s after the revoke (bound 25.0s), then 132 requests all refused (310 total); row moved to retail: agent disabled in the same call, next token call JSON 403; last successful request 14.7s after the revoke (bound 25.0s), then 133 requests all refused (310 total) |  |

### Compared with validation run 4 (its run 5)

| Value | Run 4 | This run, 1st | This run, 2nd |
|---|---|---|---|
| E-02 requests / failed / longest gap / renewals | 753 / 0 / 108 ms / 7 | 750 / 0 / 109 ms / 6 | 755 / 0 / 110 ms / 6 |
| E-07 first 403 after revoke / last success | 25 ms / 14.6 s | 20 ms / 13.9 s | 14 ms / 14.6 s |
| E-11 readiness fails / tunnel served / ready again / tunnel back | 27.1 / 13.6 / 5.0 / 29.1 s | 26.4 / 14.1 / 5.0 / 27.4 s | 26.4 / 14.3 / 3.0 / 28.9 s |
| E-12 readiness fails after check start / after stop | 0.5 / 1.0 s | 0.0 / 0.4 s | 0.0 / 0.4 s |

Of the values the prompt names (E-02, E-07, E-11) none moved by more than 50 %. E-12 did (both sub-second, faster).

### Skipped or not exercised

- No test or check reported a skip.
- A first image build: project and base images from earlier runs were on the machine, so `e2e-up` took about 40 s and the image build race (open issue 1) had no chance to show. No retry was used.
- The README `apt install` line, the troubleshooting fixes, and "Running the agent against the compose stack by hand" (not asked for).
- `docs/VALIDATE-WSL2.md` was not walked through.

### Deviations

- The session started in a directory that was not the clone described (see below), so a new clone was made in `~/jwks-issuer-validation-run5`.
- `main` is past the tag by documentation commits (above).
- README followed as written. `~/.docker/config.json` still names `desktop.exe`; `docker run hello-world` and `docker pull hello-world` worked, so the README fix was not applied.
- Extra commands: the integration tests were run a second time with `-v` to count them; `make e2e-down` ran twice between the two full runs (end of the Quick start, then start of the repeat).

### Failures and findings

No check failed. Two observations, both environment, neither in the repository under test:

- The starting directory `~/jwtissuer` (an older repository at `48d09ae`, no remote, no tags) has its tracked source files deleted from the working tree. `git fsck --full` printed nothing. The cause was not established; it was left untouched.
- `make nginx-test` prints an `alert` that nginx cannot open `/var/log/nginx/error.log` when not run as root; the test ends `ALL PASS`.

## Open issues

Consolidated 2026-12-17 from all sections. Owner of each: me.

| # | Issue | Proposed next step |
|---|---|---|
| 1 | Image build race: `piko:5582231 already exists` on a first build | Give the Piko image one builder in compose (`build` on one service only) |
| 2 | K-5 residual loss at each renewal (accepted for phase 1) | File the drafted upstream issue |
| 3 | K-3: images pinned by tag only; no cosign, no SBOM | Pin digests in a release pipeline |
| 4 | D-10: `yamux` MPL-2.0 sign-off | Ask legal |
| 5 | No real Kubernetes, Istio, NetworkPolicy, load balancer or Kubernetes Secret store test; Kubernetes auth to OpenBao never run | A kind or staging cluster run (`RELEASE-v0.1.0.md`) |
| 6 | No Helm chart, alerts, dashboard, backup and restore procedure | Plan the deployment work |
| 7 | `EVENTS_DATABASE_URL` is accepted and ignored | Build it or refuse the setting |
| 8 | Lost enrollment response needs an operator (design) | Keep; make sure operators know the runbook |
| 9 | Certificate service must register certificates before enrollment (D-15) and revoke in both places | Agree the contract |
| 10 | No OCSP service (`ocsp-stub`); Valkey client licence unchecked | Session 9 or an existing responder |
| 11 | Credential checks are equal-work, not formally constant-time; the failure limiter is per replica | Accept or review |
| 12 | Design PDFs and deck not compared with the code | Extract the text and finish `design/DIVERGENCES.md` |
| 13 | Questions in `design/DIVERGENCES.md` (reset deletes the agent row) and "to confirm" in `DECISIONS.md` | Answer them |
| 14 | E-17 has no `HTTPS_PROXY` with credentials case (unit test only) | Add the scenario |
| 15 | `down.sh` says `make clean-generated` removes the kept files; there is no such target | Fix the comment or add the target |
| 16 | Test stack: `docker compose start <issuer>` re-runs `certgen` and writes a new CA | Keep an existing CA |
| 17 | Test stack: the OpenBao entrypoint does not pass SIGTERM on | Forward the signal |
| 18 | WSL2 clock steps of about 1 s; E-18 run alone relies on patterns | None; known limits |
| 19 | This laptop: WSL disk IO failure on 2026-12-16; the Go module cache still held a corrupt zip (`go-jose` v4.1.5) on 2026-12-17 | `go clean -modcache`; watch `dmesg`, check the drive |
