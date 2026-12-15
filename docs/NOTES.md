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
