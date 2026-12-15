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
