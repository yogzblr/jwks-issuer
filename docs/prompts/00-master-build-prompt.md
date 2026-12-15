# Master build prompt: issuer, agent and a docker-compose end-to-end test

Version 1.0, 2026-12-14. Use this file to drive Claude Code through **several sessions**. Each session does one slice, leaves the repository green, records what it learned, and stops. Do not try to do two sessions in one run.

Start every session with this launcher line (change the number):

> Read `CLAUDE.md`, `docs/PROGRESS.md` and `docs/prompts/00-master-build-prompt.md`. Run **SESSION n** only, exactly as described there, then stop.

## 0. What is being built

| Piece | Spec | Where it lives |
|---|---|---|
| `piko-issuer` (Go): issues per-agent ES256 JWTs, signs through OpenBao Transit, serves the JWKS, enrolls agents | `docs/prompts/prompt-3-build-piko-issuer.md` (v3.2) | `issuer/` |
| `piko-tunnel` agent (Go): mTLS client, enrolls, renews its own token, opens Piko tunnels | `docs/prompts/prompt-2-new-piko-tunnel-agent.md` (v3.2) | `agent/` |
| docker-compose test stack: OpenBao, PostgreSQL, Piko servers, NGINX (load balancer and edge), gateway simulation, OCSP stub, echo backend | section 3 of this file | `deploy/compose/`, `test/e2e/` |
| `piko-ocsp` (optional last session) | `docs/prompts/prompt-4-build-ocsp-status-service.md` | `ocsp/` |

Design background (read the parts you need, not all of it): `docs/design/Piko-JWKS-Architecture-and-Security-Design.pdf`, `docs/DECISIONS.md`, `config/README.md`. Prompt 1 (Kubernetes manager) is **not** part of this build.

## 1. Rules for every session

1. **Order of reading:** `CLAUDE.md`, `docs/PROGRESS.md`, `docs/NOTES.md`, the session section below, then the spec prompt that section names. Read the code that already exists before changing it.
2. **One session only.** Stop at its exit criteria. If you finish early, do not start the next session; use the time to re-run the full checks and fix what they show.
3. **Precedence.** This file overrides Prompts 2 and 3 on: repository layout (section 2), git policy (rule 6), where tests run (docker compose, section 3), and the "Environment differences" in section 5. On everything else the prompt rules. Where a prompt and a **verified fact** disagree (for example how Piko behaves), check against the pinned Piko source, record the finding in `docs/NOTES.md` and follow the fact. Never silently pick one.
4. **Piko is never modified.** The compose stack builds the Piko server from `github.com/andydunstall/piko` at commit `5582231` using its own `build/Dockerfile`. Piko is MIT licensed; it runs as a container only.
5. **Licence gate (hard rule).** Go dependencies must be Apache-2.0, MIT, BSD-2/3 or ISC. The agent pulls in the Piko SDK, which pulls in `github.com/andydunstall/yamux` (MPL-2.0, decision D-10): it is allowed **only in the `agent/` module**, listed in `docs/NOTES.md`, and must never appear in `issuer/` or `ocsp/`. Container images that are only run (OpenBao, PostgreSQL, NGINX, Flyway Community, Piko) are not dependencies, but record each image, tag and licence in `docs/NOTES.md`. `make licenses` must fail on any other licence. Stop and ask if a dependency cannot pass.
6. **Git.** Work on the branch the person gave you, or create `build/session-<n>`. Commit after each phase with a message that says what and why. Never commit secrets, keys, certificates or `.generated/`. **Do not push** unless the person running you has said so in this session; if you cannot tell, leave commits local and say so in the handoff.
7. **Tests are the proof.** Every control in the specs becomes a test. Run with `-race`. Run the full check (`make verify`) before you stop. Never write "passes" for something you did not run. A test that cannot run (no Docker, no network) is reported as skipped with the reason, never as passed.
8. **Records.** At the end of each session: tick `docs/PROGRESS.md`; append to `docs/NOTES.md` (decisions, deviations from the prompts, measured behavior, exact image tags and Go version, commands that worked); write the handoff block (section 6) as the last thing you print.
9. **Do not guess.** Where a spec says "verify" or "Phase 0", do it and write down the result. Where something is unclear and a wrong guess is expensive, stop and ask. Otherwise choose the simplest option that satisfies the spec and record it.
10. **Go version.** Use the toolchain the pinned Piko module requires (`go 1.25.5` in its `go.mod`) for both modules, so the agent can import the Piko SDK. Record the exact version in `docs/NOTES.md`.
11. **Quality tools:** `gofmt`, `go vet`, `staticcheck`, `govulncheck`, `go test -race`. Do not add GPL-licensed linters to the build.

## 2. Repository layout (create in session 0, keep stable)

```
issuer/        go.mod (module github.com/yogzblr/jwks-issuer/issuer)
  cmd/piko-issuer/  internal/...  migrations/  docs/openapi-service.yaml  deploy/piko/values-auth.yaml  Dockerfile
agent/         go.mod (module github.com/yogzblr/jwks-issuer/agent)
  cmd/piko-tunnel/  internal/...  Dockerfile
ocsp/          (session 9 only)
test/e2e/      go.mod (module github.com/yogzblr/jwks-issuer/test/e2e), scenario tests, helpers
  ocsp-stub/   echo/   forward-proxy/   certgen/      (small stdlib-only Go programs, one per directory)
deploy/compose/  docker-compose.yml  .env.example  openbao/  nginx/  piko/  scripts/
config/        production edge configuration (already in the repo; the compose stack REUSES these files, see 3.4)
docs/          design, prompts, DECISIONS.md, PROGRESS.md, NOTES.md
Makefile       build, test, lint, licenses, verify, e2e-up, e2e, e2e-down
```

Where Prompt 3 mentions `docs/`, `deploy/`, `cmd/`, `internal/`, it means those folders **inside `issuer/`**. For Prompt 2 the same applies inside `agent/`. Both prompts say "no remote, no push" and "git init": ignore the `git init` part, the repository exists; keep "no push" per rule 6.

## 3. The compose test stack

Everything runs from `deploy/compose/docker-compose.yml`. `make e2e-up` brings it up and waits for health; `make e2e` runs the scenarios; `make e2e-down` removes containers, networks and volumes. Pin every image to a tag (no `latest`) and record tags in `docs/NOTES.md`. Nothing but the load-balancer simulation, the Piko proxy ports for tests, and the issuer ops port is published, and only on `127.0.0.1`.

### 3.1 Services

| Service | What | Notes |
|---|---|---|
| `postgres` | PostgreSQL (current major, pinned) | Database `piko_issuer`; separate migration and runtime roles (the runtime role has no DDL), as the issuer prompt requires |
| `flyway` | Flyway Community image, runs once | Applies `issuer/migrations`; the issuer starts only after it finished |
| `openbao` | Official OpenBao image, server mode | The first build used v2.7.3; use that or newer and pin it. File or in-memory storage is fine for the test |
| `openbao-init` | One-shot job (small shell script in `deploy/compose/openbao/`) | Initializes and unseals if not in dev mode, enables Transit, creates key `piko-jwt` of type `ecdsa-p256`, writes the HCL policies shipped by the issuer (sign and read key; separate rotate policy), creates **periodic tokens** for the issuer and a rotation token, writes them to a shared volume as files read through `OPENBAO_TOKEN_FILE` and `OPENBAO_ROTATE_TOKEN_FILE`. No root token is given to the issuer |
| `issuer` | Built from `issuer/Dockerfile` | Listeners: edge 8080, jwks 8081, service 8443, ops 9090 (as the prompt). Mesh mTLS does not exist here: run with `SERVICE_AUTH=mtls` or the documented test mode and record which. Optional second replica under compose profile `ha` |
| `piko-k8`, `piko-agent` | Piko server built from commit `5582231`, one per cluster | `server.yaml` per cluster with `upstream.auth.{issuer,audience,jwks.{endpoint,cache_ttl,timeout}}`. **No** `proxy.auth` (decision D-14). `cache_ttl` short (for example 10s) so key rotation can be tested; record that this differs from production (10m). Distinct audiences |
| `gateway-sim` | Small NGINX that simulates the Istio gateway | Four exact paths, POST only, checks `X-Client-Verify: SUCCESS` and the cluster header against the path, rewrites to `/v1/token` or `/v1/enroll`, forwards to `issuer:8080`. **It is a simulation: Istio policies are not tested here** (record that) |
| `edge` | NGINX running the **real** `config/nginx/piko-edge.conf` and snippets | Rendered by `deploy/compose/scripts/render-edge.sh` (see 3.4). Listens on 8081 for the `lb` service only |
| `lb` | NGINX terminating mTLS, simulating the load balancer | `ssl_verify_client on` against the test CA; sets `X-LB-Client-Verify`, `-Cert` (escaped PEM), `-Serial`, `-Issuer`, `-Subject`, `-IP` from `$ssl_client_*` and **overwrites any client value**; forwards plain HTTP to `edge:8081`. The exact serial and issuer formats it produces are recorded in `docs/NOTES.md` and are what the OCSP stub and the issuer must parse |
| `ocsp-stub` | `test/e2e/ocsp-stub` (stdlib Go) | `GET /v1/status` (headers `X-Client-Issuer`, `X-Client-Serial`) answers 200 good or 403 revoked; `PUT`/`DELETE /v1/revocations/{issuer}/{serial}` to change state in tests; in memory. The real service is Prompt 4 |
| `echo` | `test/e2e/echo` (stdlib Go) | HTTP backend that returns method, path, headers and a body marker, to prove traffic crossed the tunnel |
| `forward-proxy` | `test/e2e/forward-proxy` (stdlib Go) | HTTP CONNECT proxy for the agent-behind-a-proxy scenario; compose profile `proxy` |
| `agent-*` | Built from `agent/Dockerfile` | Run by the tests with different certificates and settings (profile `agents`, or started by the test through the Docker CLI) |

### 3.2 Certificates (no secrets in git)

`test/e2e/certgen` generates, with Go's standard library only, into `deploy/compose/.generated/` (gitignored): a test CA; the `lb` server certificate (SANs `localhost` and the compose name); client certificates: `agent-a` (tenant `payments`), `agent-b` (tenant `payments`), `agent-c` (tenant `retail`, used for revocation), `agent-d` and `agent-e` (tenant `payments`, for the reusable-key scenarios), `agent-unregistered` (valid certificate, never registered), `agent-expired`, and `agent-other-ca` signed by a second CA. Since decision D-15 the tenant is **not** read from the subject: a seed step in `make e2e-up` registers every certificate except `agent-unregistered` in the issuer's certificate registry through the service API (scope `cert-registry`) with its tenant and `agent_kind` (`agent-d` is `replicated`, the others `single`). Put a misleading tenant in some subjects on purpose (for example `agent-c` with the OU `payments`) to prove the subject is ignored. Record each serial and issuer id in a file the tests read.

### 3.3 Settings used in the test (document every difference from production)

- Token TTL short (for example 20 s, renewal at about 12 s) through a test-only minimum (`TOKEN_TTL_MIN`); production keeps 600 s and the 900 s cap, and a test proves the cap still holds.
- Enrollment-token TTL short for the expiry scenario.
- Rate limits low enough to test throttling of failures without slowing the other scenarios.
- Piko `jwks.cache_ttl` 10 s.

### 3.4 Reuse the production edge files, do not fork them

`render-edge.sh` copies `config/nginx/piko-edge.conf` and `snippets/*` and substitutes only the placeholders (`<LB_CIDR>` with the compose network range, node addresses and ports with compose service names, the cluster upstreams with `piko-k8:8001` and `piko-agent:8001`, `istio_gw` with `gateway-sim`, the OCSP upstream with `ocsp-stub`). If a change to the real files is needed to make them work, make it in `config/` and record it in `docs/NOTES.md`; the NGINX behavioral test (`config/nginx/test/run.sh`) must keep passing. Add a legacy listener on a second port in the `edge` container that answers 404 for the enroll and token paths (scenario E-13).

## 4. Sessions

Tracks: after SESSION 0, **issuer sessions 1-4 and agent sessions 5-6 are independent** and may run in parallel in separate git worktrees (they only share the edge contract in `docs/prompts`). SESSION 7 needs both. Use short, focused sessions; if a session overruns, split it and note the split in `docs/PROGRESS.md`.

### SESSION 0: foundations and the compose skeleton
Read: this file, `config/README.md`, `config/nginx/piko-edge.conf`.
Do: create the layout (section 2), the three Go modules with a `Makefile` and `make verify`, the licence gate (`make licenses`), CI script (`scripts/ci.sh`, no vendor-specific workflow yet), `.gitignore` additions, and the compose stack **without issuer and agent**: `postgres`, `flyway` (with an empty first migration), `openbao`, `openbao-init`, `piko-k8`, `piko-agent` (they will reject tokens until the issuer exists; they start even when the JWKS is unreachable, record this), `gateway-sim`, `edge`, `lb`, `ocsp-stub`, `echo`, `certgen`.
Exit criteria: `make e2e-up` reports every service healthy; with `curl` through `lb` and a client certificate, a token request reaches `gateway-sim` (answers 502 because no issuer exists) and a request without a client certificate is refused; a revoked serial in `ocsp-stub` is refused with 403; the OpenBao Transit key signs a test payload with the periodic token; `make licenses` and `make verify` pass on the empty modules; `config/nginx/test/run.sh` passes. Record the `$ssl_client_*` formats and every image tag in `docs/NOTES.md`.

### SESSION 1: issuer foundation (Prompt 3 sections 2, 5, 6, 8, 9, phase 1-2)
Do: `issuer` module: configuration from environment with `_FILE` for secrets, structured logging, ops listener (health, readiness, metrics), PostgreSQL access with the migration and runtime roles, Flyway migrations for the whole schema of Prompt 3 section 6 (including `endpoints.cluster` and `agent_certs`), the OpenBao Transit client over plain HTTP (token from file with renewal, no HashiCorp library), key handling (`kid` as the RFC 7638 thumbprint computed from the Transit public key), the JWKS listener, the JWT builder, and the **independent strict verifier** used by tests.
Exit criteria: unit tests and integration tests against the compose `postgres` and `openbao` pass with `-race` (`make test-integration`); a token signed through Transit verifies with the strict verifier and with `golang-jwt/jwt/v5`; tampered tokens, `alg` changes and wrong `aud` are rejected; the JWKS contains only EC P-256 ES256 keys. Commit per phase.

### SESSION 2: issuer service API (Prompt 3 section 3, 11 related tests)
Do: the service listener (`/internal/v1`): tenants, endpoints (with cluster), agents, enrollment tokens (TTL from `ENROLLMENT_TOKEN_TTL` with `ENROLLMENT_TOKEN_MAX`; body includes `cluster`), revocation of agents, endpoints and tenants, audit rows, `SERVICE_AUTH` modes, OpenAPI file, `Cache-Control: no-store` everywhere; and, from decision D-15, the **certificate registry** routes (scope `cert-registry`, with the cascade that disables the bound agent when a row is disabled, revoked or moved), enrollment keys of kind `single` and `tenant` (`ENROLLMENT_MODES`, `max_uses`, `source_cidrs`), `agents/{id}/reset-enrollment`, and the new tables (Prompt 3, D-15 block).
Exit criteria: API tests pass including authorization of each route per principal, the audit write for every change, one-time use semantics of single keys and exact use counting of tenant keys at the store level, and R-06, R-07 (cascade), R-09 and R-10 (registry route authorization).

### SESSION 3: issuer edge listener (Prompt 3 section 2 edge listener, 3 header contract, 7)
Do: the `edge` listener on 8080 with `POST /v1/enroll` and `POST /v1/token`, the header contract (`X-Client-Verify`, `X-Client-Cert` parsed and hashed by the issuer itself, `X-Piko-Cluster`, `X-Real-IP`, `X-Forwarded-For`, optional `X-Piko-Tenant-Id` and `-Endpoint-Id` as cross-checks only), the D-15 enrollment algorithm (registry lookup at enrollment only, tenant from the registry, agent-generated UUID bound to the certificate, `409` for a second enrollment, endpoints from policy only), credential issue and verification (hash in PostgreSQL, constant time), certificate binding, cluster to audience mapping, issuance rule (no token for a revoked agent, endpoint or tenant; revoked endpoints dropped; none left means refused), JSON error bodies, failure throttling that never blocks a valid credential, fail-closed audit, the controls of section 7 as named tests (T-01 to T-07, R-01 to R-10, H-01, H-02, S-01 to S-06 as they appear in the prompt).
Exit criteria: the test list of the prompt for these areas passes with `-race`; no response body or log line contains a credential, enrollment token or JWT (a test scans them).

### SESSION 4: issuer production readiness and image (Prompt 3 sections 5, 8, 10, 12)
Do: key rotation through Transit (rotate, new `kid`, old key kept in the JWKS), graceful shutdown, metrics, readiness that reflects OpenBao and PostgreSQL, break-glass listener off by default, `Dockerfile` (distroless or scratch, non-root, no shell, read-only filesystem), `deploy/piko/values-auth.yaml` per cluster with lint tests (no `proxy.auth`, audience present), a lint test that `config/k8s/04-piko-proxy-access.yaml` parses and lists ports 8000-8003, and add `issuer` (and the `ha` replica profile) to compose.
Exit criteria: `make e2e-up` brings the issuer up healthy; through `lb` with `agent-a`, an enrollment with a key created by the test via the service API (the certificate registered by the seed step) returns a credential, and `/v1/token` returns a JWT that the compose `piko-k8` accepts on a hand-made `piko agent` or SDK test client; `make verify` and `make licenses` pass.

### SESSION 5: agent foundation (Prompt 2 sections 1-4, Phase 0)
Do first: **Phase 0**: with the pinned Piko source (`client.Upstream`), find out whether a URL path prefix such as `https://host/proxy/k8` survives into `/piko/v1/upstream/<endpoint>`. Write the answer and a decision (use the SDK as is, or build the upstream URL in the agent) into `docs/NOTES.md` and resolve D-12 in `docs/DECISIONS.md`. Then: the `agent` module, flags and environment variables with the audit table of the prompt, `tlsreload` (certificate and key re-read without restart), `tokenclient` (renew at about 60% of life, backoff, JSON versus non-JSON 403 handling), enrollment (agent-generated UUID saved before the call, `409` handling, `--enroll-only`; Prompt 2 section 4.3 as changed by D-15), the credential store (file on a mounted volume; Kubernetes Secret mode may be stubbed behind an interface and tested with a fake), and a **fake edge** test server per the prompt (P-tests).
Exit criteria: all P-tests that need only the fake edge pass with `-race`, including P-35 to P-40.

### SESSION 6: agent tunnel, forwarding, image (Prompt 2 sections 4.4-10)
Do: the tunnel manager on the Piko SDK (`Listen`, reconnect with backoff and jitter, new token on each reconnect, tunnel closes at expiry and re-opens with the renewed token without losing requests beyond a measured window), forwarding to the local backend, optional outbound HTTP proxy, metrics and logging (no secrets), `Dockerfile` (non-root, no shell), the licence record for yamux (D-10), and add an `agent` build and a runnable `agents` compose profile.
Exit criteria: P-tests pass, including against a real `piko-k8` from compose with static (non-issuer) keys if the issuer is not yet merged; `make licenses` shows only the documented yamux exception in `agent/`.

### SESSION 7: end-to-end scenarios (needs sessions 1-6)
Do: implement `test/e2e` scenarios, one Go test each, using the Docker CLI or the Docker API client (stdlib or an Apache-2.0/MIT library; check the licence) to start and stop agents and to stop OpenBao and PostgreSQL. Run until green; fix defects in the product code, not in the tests, unless the test is wrong (explain which in `docs/NOTES.md`).

| ID | Scenario | Expected |
|---|---|---|
| E-01 | Enroll with a one-time token through `lb`, get a token, open the tunnel for endpoint `orders-api`, call it through the `piko-k8` proxy port | Echo response comes back through the tunnel |
| E-02 | Renewal: run across at least three token lifetimes | Tunnel works throughout; measure and record the longest gap; no reconnect storm |
| E-03 | Token for cluster `k8` presented to `piko-agent` | Refused (audience) |
| E-04 | Agent limited to endpoint `a` tries to serve `b` | Refused; `piko.endpoints` is never empty |
| E-05 | Revoke the serial in `ocsp-stub` | Token call and tunnel upgrade both 403 from NGINX (not JSON); works again after un-revoking; stop `ocsp-stub`: refused (fail closed) |
| E-06 | Spoofing: send `X-LB-*`, `X-Client-*` and `X-Piko-Cluster` headers from the client; connect without a certificate; connect with the other-CA certificate and an expired certificate | Client values never reach the issuer; no certificate or wrong CA or expired is refused at the LB |
| E-07 | Revoke the agent through the service API | Next token call returns issuer JSON 403; the tunnel ends within one token lifetime; agent logs it clearly |
| E-08 | Use agent A's credential with agent B's certificate | 403 (binding) |
| E-09 | Enrollment token reuse, expiry, and a lost response (retry must not burn a second token) | One-time, expired refused, documented behavior |
| E-10 | Rotate the Transit key | JWKS serves old and new keys; new tokens carry the new `kid`; Piko accepts both after `cache_ttl`; tunnel continues |
| E-11 | Stop OpenBao | Issuer readiness fails, token calls 503, existing tunnels survive until expiry; recovery works without restart |
| E-12 | Stop PostgreSQL | Fail-closed audit: 503, no token issued; recovery works |
| E-13 | Legacy listener | `/proxy/*/v1/token` and `/v1/enroll` on the legacy port answer 404 |
| E-14 | Proxy port (D-14) | Reachable without a token only inside the compose network; confirm the published test port is bound to 127.0.0.1 and that no production-style exposure exists |
| E-15 | Two issuer replicas (profile `ha`) | Tokens from either verify; identical JWKS |
| E-16 | Agent restart | Reuses the stored credential, no re-enrollment; deleting the credential file needs a new enrollment token |
| E-17 | Agent through `forward-proxy` | Tunnel works through CONNECT; credentials in the proxy URL are rejected |
| E-18 | Secrets scan | After the run, no credential, enrollment token or JWT appears in any container log or in issuer audit rows |
| E-19 | Reusable tenant key (D-15): create a `tenant` key for `payments` with `max_uses=2`; enroll `agent-a` and `agent-b` with it, then `agent-d`; also try `agent-unregistered` and `agent-c` (tenant `retail`) with it | First two succeed; third refused (`401`, exhausted); `agent-unregistered` refused (`403`) and `agent-c` refused (`403`, tenant mismatch); neither burns a use; `used_count` is exact |
| E-20 | Replicated agent (D-15): `agent-d` (`replicated`) started as three replicas that share one credential volume, no pre-enrollment | Exactly one enrollment succeeds; the others get `409`, wait, adopt the same UUID and credential; all three tunnels serve `orders-api`; echo shows requests spread across the three replicas; one `agents` row exists. The Kubernetes Secret store is covered only by the agent's fake API server tests (P-28 to P-31, P-39), not here |
| E-21 | UUID conflict (D-15): `agent-c` enrolls with the UUID already used by `agent-a` | `403`, `uuid_conflict` in the audit, nothing changes for `agent-a` |
| E-22 | Single agent lost volume (D-15): delete `agent-a`'s credential volume and restart | Agent exits 78 on `409` (single); after `reset-enrollment` and a new key it enrolls again; the old credential is refused |
| E-23 | Registry change (D-15): set `agent-b`'s registry row to `disabled`, then move it to tenant `retail` | The bound agent is disabled in the same call; next token call is issuer JSON `403`; the tunnel ends within one token lifetime; refresh made no registry read (query counter metric) |

Exit criteria: `make e2e` passes from a clean checkout (`make e2e-down && make e2e-up && make e2e`); the results table (scenario, result, measured numbers, notes) is in `docs/NOTES.md`; every skipped or failing scenario has a reason and an issue entry.

### SESSION 8: reconciliation and release
Do: run `make e2e-down && make verify && make e2e-up && make e2e` from scratch; update `README.md` (quick start, layout, status), `docs/NOTES.md`, `docs/DECISIONS.md` (resolve D-12 with what was found; D-13 was closed by D-15, record that the tenant is read from the registry; update D-15 with anything the build changed), `docs/PROGRESS.md`; list every difference between the built system and the architecture PDF in `docs/design/DIVERGENCES.md` (the PDF is not regenerated); tag `v0.1.0` locally.
Exit criteria: a person can follow the README from a clean machine with Docker to a passing `make e2e`.

### SESSION 9 (optional): `piko-ocsp`
Do: build Prompt 4 in `ocsp/`, with its own tests, then replace `ocsp-stub` in compose with the real service backed by Valkey and PostgreSQL; rerun E-05 and add a write-through revocation test. Licence check on the Valkey client library first (stop and ask if it is not BSD, MIT, Apache or ISC).

## 5. Environment differences (known, accepted, recorded)

- No Istio in compose: `gateway-sim` stands in. Istio policies, `externalTrafficPolicy: Local` and the Kubernetes NetworkPolicy are tested later on a real cluster (for example kind with Istio); record that in `docs/NOTES.md`.
- The load balancer is NGINX; its header values come from `$ssl_client_*` and may differ from your production load balancer. Mapping is documented in `config/README.md`.
- OpenBao authentication in compose is a periodic token from a file; Kubernetes auth is not exercised.
- Short token lifetimes and a short JWKS cache TTL are test settings only.

## 6. Handoff block (the last thing every session prints)

```
SESSION <n> HANDOFF
Done:        <what exists and works, one line each>
Verified by: <exact commands run and their result; skipped tests with reasons>
Changed docs: <files>
Deviations:  <from the prompts or design, with where recorded>
Open items:  <decisions or unknowns for the person>
Next:        SESSION <m> (<one line>)
Commits:     <hashes>   Pushed: yes/no
```

## 7. If a session gets stuck

Do not loop. After two honest attempts at the same failure: write what you tried, what you saw and what you think is wrong in `docs/NOTES.md`; finish whatever else the session can complete; mark the item blocked in `docs/PROGRESS.md`; stop with the handoff block. A blocked item is a correct result; a green test that proves nothing is not.
