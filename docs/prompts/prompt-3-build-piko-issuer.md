# Prompt 3 (v3.2): production-ready `piko-issuer` (Go), signing through OpenBao Transit

You are Claude Code working in the user's laptop folder. A first version of `piko-issuer` may already exist there (built from v1 of this prompt; see `docs/NOTES.md`, which records tested OpenBao behavior, design decisions and results). **Read `docs/NOTES.md` and the code first.** This prompt is the full target specification. Where the code already meets it, keep it and keep its tests green; where it differs, change it. If the folder is empty, build everything from scratch.

**What changed in v3.2 (decision D-15).** The tenant is no longer read from the certificate subject. A **certificate registry** maps (issuer id, serial) to a tenant; it is read **only at enrollment**, never at token refresh. Enrollment keys can be **reusable per tenant** (`ENROLLMENT_MODES`, default `single`). The agent generates its own **UUID**, which becomes the agent id; the issuer binds it to the certificate and never trusts it for authorization. Replicated agents (Kubernetes) share one agent id and one credential; single agents (VMs) do not. `CERT_TENANT_RULE` is replaced by `CERT_TENANT_SOURCE` (decision D-13 is closed by D-15). The enroll call also now carries the enrollment token in `Authorization: Bearer pke_..` (as prompt 2 already says) and the UUID in the JSON body. See the **D-15 block** after the enroll-admin scope.

**What changed in v3.1.** Decision D-14: the Piko **proxy** port has no token authentication in phase 1, so the issuer issues **agent (upstream) tokens only** and must not issue tokens for any proxy audience. Proxy credentials are a documented phase 2 design (section 14, not built now). Nothing else in v3 changes.

**What changed in v3 (edge topology).** The load balancer terminates mTLS. NGINX checks revocation through an OCSP service and routes by path. An **Istio ingress gateway** replaces the separate enrollment backend: it forwards `/v1/enroll` and `/v1/token` straight to the issuer. The issuer therefore gets an **`edge` listener** that serves those two agent-facing calls itself, reading the client-certificate identity from a fixed **header contract** (section 3). The broker scope and the JSON `cert` object are gone. The service listener keeps only the internal enrollment-token and admin routes. Inside the mesh mTLS is STRICT and Istio `AuthorizationPolicy` objects (ready-made in `config/istio/`) decide which service account may reach which port. Between NGINX and the gateway there is **no mTLS in phase 1** (trusted network, source-address allowlist).

Start by checking `git status`. If the folder is not a repository, run `git init -b main` with a `.gitignore` (binaries, `bin/`, `dist/`, `.env*`, `*.pem`, `*.key`, `coverage.*`, `tmp/`). Commit in small steps, one per phase in section 12, never commit secrets, no remote, no push. Record every assumption, deviation and open question in `docs/NOTES.md`; read it before you stop.

---

## 1. Context and decisions already made (do not re-decide)

**Piko is not modified.** It validates agent JWTs against the issuer's JWKS. Verified facts about Piko at commit `5582231` (`pkg/auth/jwtverifier.go`, `jwks.go`):
- It reads `exp`, `iss` and `aud` (only if configured), `nbf` and `iat` (library defaults, no leeway) and the claim `piko.endpoints` (string array under the key `piko`).
- **An empty or missing `piko.endpoints` grants every endpoint.** `exp` is optional for Piko, and when present Piko closes the tunnel at `exp`. With a JWKS Piko sets no algorithm allow-list. `jwks.cache_ttl` and `jwks.timeout` have no defaults. Piko starts even if the JWKS is unreachable (it then refuses all tokens until a refresh succeeds), keeps the last keys if the JWKS later disappears, and refreshes early on an unknown `kid` at most about once per 5 minutes. A `file://` JWKS never reloads.
- Piko has no revocation and cannot disconnect a client before `exp`. **Token lifetime is the revocation bound.**
Because Piko will not change, **the issuer must be strict where Piko is lenient** (section 7), and the deployment must configure Piko correctly (section 10).

**Path and trust.**
```
agent --(optional proxy)--> LB (terminates mTLS, validates the chain, adds X-LB-* headers)
   --> NGINX :8081 (LB addresses only; checks the LB verdict; asks the OCSP service about issuer+serial; routes by path)
        |-- /proxy/<cluster>/...                     --> Piko NodePorts --(JWKS, internal)--> issuer :8081
        '-- /proxy/<cluster>/v1/enroll|token (exact) --> Istio ingress gateway --(mesh mTLS)--> issuer :8080 (edge)
```
- The LB validates the client certificate chain. NGINX trusts the LB headers only from the LB addresses, rejects a missing or non-`SUCCESS` verdict, and calls the OCSP service with the certificate's issuer and serial on every request. The JWT authorizes endpoints and is validated by Piko.
- **Only these callers reach the issuer:** the Istio ingress gateway (edge port, `POST /v1/token` and `/v1/enroll` only), the Piko servers (JWKS port), internal enrollment services (enrollment-token routes) and admin tooling (service port, separate principals), and Prometheus (ops port). Nothing else is routed; NGINX has no route to the issuer.
- **The gateway is a pass-through.** It checks method, path, the cluster header and that the LB verdict is `SUCCESS`, then forwards. It makes no authorization decision. **All decisions are the issuer's.**
- Issuance rule: **no token if the agent, any requested endpoint, or the tenant is revoked or disabled**; a revoked endpoint is dropped from the list; if none is left the request is refused. This takes effect at the next renewal, within one token lifetime.
- Agents hold a long-lived **credential** (`pkc_` + 32 random bytes, base64url) and renew by calling `/v1/token` at about 60 % of the token lifetime, through the edge. They never address the issuer.
- **Clusters.** Each Piko service is a cluster (`k8`, `agent`, ...), reached under `/proxy/<cluster>/`. Every endpoint belongs to exactly one cluster. A token is issued only for the cluster named in the request, and its `aud` is that cluster's audience.

**Do not use the HashiCorp or OpenBao Go client libraries** (MPL-2.0 is outside the licence rule). Call OpenBao with `net/http`. **Licences:** Apache-2.0, MIT, BSD-2/3 and ISC only, including transitive dependencies (CI gate with `go-licenses`). OpenBao and Flyway are run as separate containers and never linked.

## 2. Listeners (each separate; no route is shared)

| Listener | Default | Routes | Who may reach it |
|---|---|---|---|
| `edge` | `:8080` (HTTP behind the Istio sidecar) | `POST /v1/token`, `POST /v1/enroll` (section 3) | the Istio ingress gateway service account only |
| `service` | `:8443` (HTTP behind the sidecar in `mesh` mode; TLS in `mtls` mode) | `/internal/v1/...` enrollment-token and admin routes | internal enrollment services and admin tooling, separate principals |
| `jwks` | `:8081` | `GET /.well-known/jwks.json` | Piko pods only |
| `ops` | `:9090` | `/healthz`, `/readyz`, `/metrics` | kubelet and Prometheus |
| `breakglass` | disabled by default; `127.0.0.1:8082` if enabled | the admin routes of the service API | `kubectl port-forward` by operators |

- Test that no route other than those above answers on any listener, and that `/internal/v1/...` never answers on the edge listener.
- **Service authentication, two modes (`SERVICE_AUTH`).** `mesh` (phase 1 default): the pod sits behind the Istio sidecar with `PeerAuthentication` STRICT, and the `AuthorizationPolicy` objects in `config/istio/02-authorization-policies.yaml` allow each port to specific service accounts and paths. The application then trusts what reaches it, which is only safe with the sidecar and the policies in place. `mtls`: the issuer itself requires a client certificate signed by `SERVICE_CLIENT_CA_FILE` and maps the SAN or subject to scopes (`enroll-admin`, `admin`) through `SERVICE_CLIENTS_FILE`; use it where there is no mesh. Development mode may allow a bearer token from a file (`DEV_MODE=true` only).
- In `mesh` mode the chart must also ship the `PeerAuthentication` (STRICT) and the `AuthorizationPolicy` objects, and the NetworkPolicy of this section as a second layer. Document that disabling the sidecar injection removes the protection of the edge listener, and add a startup warning when `MESH_TRUST_ACK=true` is not set.
- NetworkPolicy (shipped in the chart): ingress to `edge` only from the Istio ingress gateway pods; to `jwks` only from the Piko pods; to `service` only from the enrollment-service and admin namespaces; to `ops` only from the monitoring namespace; egress only to PostgreSQL, OpenBao and DNS.

## 3. Service API (`/internal/v1`, JSON, every response `Cache-Control: no-store`)

**Edge API (agent-facing, on the `edge` listener; JSON, every response `Cache-Control: no-store`)**

Headers the issuer requires. NGINX sets them on every request, the gateway forwards them, and no client can supply them (the issuer does not rely on that; it rejects anything malformed):

| Header | Rule |
|---|---|
| `X-Client-Verify` | must be exactly `SUCCESS`, else `403` |
| `X-Client-Cert` | URL-encoded PEM of the leaf certificate; parse it (`net/url` unescape, `x509.ParseCertificate`); missing or unparsable: `403`. Compute the SHA-256 fingerprint, the serial and the subject yourself; the other `X-Client-*` headers are for audit only and are never used for a decision |
| `X-Piko-Cluster` | must be one of the configured clusters (`CLUSTERS`, section 9), else `403`; selects the audience and restricts the endpoints to that cluster |
| `X-Real-IP` | source address for audit and rate limiting |
| `X-Request-Id` | copied into logs and the audit row; generated if absent |
| `X-Piko-Tenant-Id`, `X-Piko-Endpoint-Id` | optional claims from the agent. **Never authority.** If present they must equal the agent's own tenant and be among its assigned endpoints, else `403` |
| `Authorization` | `Bearer pkc_...` on `/v1/token`; `Bearer pke_...` (enrollment token) on `/v1/enroll` |

- `POST /v1/token`: body optional `{"endpoints":["a"]}` (a subset of the agent's active assigned endpoints in the requested cluster). Response `200` `{"access_token":"<jwt>","token_type":"Bearer","expires_at":"..","expires_in":600}`.
  - Checks, in constant time and with the same response for unknown agent and wrong credential: credential hash (or the previous hash within `CREDENTIAL_GRACE`); agent `active`; tenant `active`; each endpoint `active`, assigned and in the requested cluster; **cert binding** (`CERT_BINDING=require|audit|off`; in `require`, the certificate fingerprint must match the agent's registered binding the tenant comes from the agent record that enrollment fixed from the registry and is **not** re-derived from the certificate at refresh, and the registry is **not** read; `off` only with `DEV_MODE=true`); the optional tenant and endpoint headers.
  - **Every error response is `application/json`** (`{"error":"unauthorized"}` or `{"error":"forbidden"}`), so that an agent can tell an issuer `403` ("revoked") from an NGINX `403` (certificate problem, `text/html`). Test it (T-07).
  - Errors: `401` bad credential; `403` anything revoked, not assigned, wrong cluster, header or binding failure (identical body, reason only in the audit log); `429` with `Retry-After`; `503` if OpenBao or the database is unavailable. **Never issue a token without a successful signature; never fall back to a local key.**
- `POST /v1/enroll`: `Authorization: Bearer pke_..`, body `{"agent_uuid":"<uuid>"}`. Redeems an enrollment key in **one transaction** following the D-15 block (header contract, registry lookup, key lock, UUID checks, create the agent with the tenant and endpoints from the registry, bind the certificate, issue the credential, sign the first access token). Response `200` `{"agent_id","tenant_id","agent_kind","credential":"pkc_..","access_token","expires_at","expires_in"}`; the credential is returned once. `401` unknown, expired, used or disabled key (indistinguishable), `403` header, registry, tenant, UUID or cluster failure (identical body, reason only in the audit log), `409` this certificate is already enrolled (body `{"error":"already_enrolled","agent_kind":"single|replicated"}`), `400` malformed UUID, `429`. Every check that can fail runs **before** a key use is counted, so a refused request never burns a key. Exactly one of N concurrent enrollments wins (tested). The cluster must equal the cluster recorded on the key.
- The Istio gateway rewrites `/proxy/<cluster>/v1/token` to `/v1/token`; the issuer never sees the `/proxy` prefix.

**Enroll-admin scope** (the internal enrollment services, on the `service` listener)
- `POST /internal/v1/enrollment-tokens`: body `{"tenant_id","agent_id","cluster","endpoints":[..],"ttl":"48h"}` (`ttl` optional); returns a `pke_` token **once**, stored as SHA-256, single use, bound to the tenant, agent id and endpoints. The lifetime comes from configuration (section 9): `ENROLLMENT_TOKEN_TTL` is the default used when `ttl` is omitted and `ENROLLMENT_TOKEN_MAX_TTL` is the ceiling; a request above the ceiling is refused with `400`, never silently capped. Both are read from the ConfigMap at start (a change needs a rollout); neither is hard-coded. `DELETE /internal/v1/enrollment-tokens/{id}` revokes it. `GET` lists metadata only, never the token.

**Certificate registry and enrollment keys (decision D-15)**
- **Registry.** Table `client_certs`, primary key (`issuer_id`, `serial`), where `issuer_id` is the hex `AuthorityKeyId` of the leaf certificate (fallback: SHA-256 of the raw issuer DN) and `serial` is the serial as a lowercase hex string, both computed by the issuer from the parsed PEM. Columns: `tenant_id` (foreign key), `agent_kind` (`single` or `replicated`), `endpoints` (optional list; null means the tenant's default policy), `status` (`active|disabled|revoked`), `not_after`, `created_by`, `created_at`. The registry is written **only** through the service listener by a new principal scope `cert-registry` (the certificate-issuing pipeline). The edge listener never writes it; the agent can never influence it.
- **Registry routes (service listener, scope `cert-registry`).** `POST /internal/v1/client-certs`, `GET /internal/v1/client-certs/{issuer_id}/{serial}`, `PATCH ...` (change `status`, `tenant_id`, `agent_kind`, `endpoints`). No delete. A `PATCH` that disables or revokes the row, or moves it to another tenant, **disables the agent and credential bound to that certificate in the same transaction** and writes an audit row; tokens already issued stay valid for at most one token lifetime. Revocation of the certificate itself is still the OCSP service's job (checked by NGINX on every request); the pipeline calls both.
- **Enrollment keys, two kinds.** `single` (the existing one-time `pke_` token: tenant, agent id and endpoints may be pre-assigned) and `tenant` (reusable, still `pke_`, SHA-256 at rest, shown once): fields `tenant_id`, `cluster`, `max_uses` (required, at most `ENROLLMENT_KEY_MAX_USES`, default 500), `used_count`, `expires_at` (lifetime from `ENROLLMENT_TOKEN_TTL` and `ENROLLMENT_TOKEN_MAX_TTL` as for single tokens), optional `source_cidrs`, `status`. Create with `kind` in the body of the existing create route; revoke with the existing delete route. A key with `used_count = max_uses`, an expired or a revoked key is refused with the same `401` as an unknown key. **Multi-tenant keys (a list of allowed tenants) are not built in phase 1**; keep the schema free of anything that would prevent them later.
- **`ENROLLMENT_MODES`** (default `single`; `single,tenant` enables tenant keys). A tenant key presented while the mode is off gets the same `401` as an unknown key. Unknown values exit 78.
- **Enrollment algorithm (one transaction; no state changes unless every check passes).**
  1. Header contract and PEM parse (T-01, T-02). Compute `issuer_id`, `serial`, fingerprint.
  2. Registry lookup. Missing, not `active`, expired (`not_after`) or an unknown `issuer_id`: `403`. This happens **before** the key is touched. `CERT_TENANT_SOURCE=registry` (default; `subject_ou` and `san_uri_prefix:<prefix>` exist only with `DEV_MODE=true` for tests without a registry).
  3. Lock the key row (`FOR UPDATE`). Check hash, status, expiry, cluster, mode, source CIDR and `used_count < max_uses`: else `401`. The key's tenant must equal the registry row's tenant: else `403` (the key is not counted). For a `single` key carrying a pre-assigned tenant and agent id, both must match the registry and the UUID (if sent) must equal the pre-assigned agent id.
  4. Validate `agent_uuid`: canonical lowercase UUID, version 4 or 7, not the nil UUID: else `400`. Required for `tenant` keys; for a `single` key with a pre-assigned agent id it is optional. **The UUID is a label, never authority.**
  5. Uniqueness. A certificate that already has an agent: `409` (the same for any UUID; the key is not counted). A UUID already used by an agent bound to a different certificate: `403` with audit reason `uuid_conflict`. `agent_id` is unique across all tenants (unique index).
  6. Create the agent with `agent_id` = the UUID (or the pre-assigned id), the tenant from the registry, and the endpoints from the registry row or the tenant's default policy. **The request can never add or choose an endpoint.** An endpoint that would end up assigned to a second agent is refused (`403`, audit reason `endpoint_conflict`) unless the endpoint row has `shared = true` (default false; set by an admin; this is how Kubernetes replicas of one agent are fine and two different agents cannot take one endpoint id).
  7. Bind the certificate (fingerprint), create the credential, count the key use (`used_count + 1`, mark a single key used), write the audit row (fail closed), sign the first token. Commit.
- **Refresh (`/v1/token`) never reads the registry.** It checks the credential, the fingerprint binding, the agent, tenant and endpoint status, exactly as before. A registry change reaches refresh only through the cascade in the `PATCH` above.
- **`agent_kind`.** Stored on the registry row and copied to the agent. `single`: one instance expected; a second enrollment is an operator problem. `replicated`: several instances share one certificate, one agent id and one credential; the enroll `409` tells the agent to wait for the credential its sibling saves (prompt 2, section 4.3). The issuer must allow concurrent `/v1/token` calls for one agent (unique `jti` per token) and rate-limit per agent, not per credential.
- **Reset.** `POST /internal/v1/agents/{id}/reset-enrollment` (admin scope): removes the credential and the certificate binding and frees the UUID so the same certificate can enroll again (for a lost VM volume). Audited; the agent is disabled until it enrolls again.
- **Tables.** New: `client_certs`. `agents` gains `agent_kind`; `enrollment_tokens` gains `kind` (`single|tenant`), `tenant_id`, `max_uses`, `used_count`, `source_cidrs`; `endpoints` gains `shared`. Flyway migration files, backward compatible.

**Admin scope**
- Tenants, endpoints, agents: create, read, change status (`tenant: active|disabled|revoked`, `endpoint: active|revoked`, `agent: active|disabled`), assign endpoints, `rotate-credential` (new credential returned once; the previous one valid for `CREDENTIAL_GRACE`, default 10 min), `tenants/{id}/revoke-all`.
- Keys: `GET /keys`, `POST /keys/rotate`, `POST /keys/{kid}/remove` (emergency, response warns about live tunnels).
- `GET /audit?since=`.
All changes write an audit row and an event.

## 4. JWT profile (exact)

Header: `{"alg":"ES256","typ":"at+jwt","kid":"<RFC 7638 thumbprint>"}`.
Claims: `{"iss":"<ISSUER_URL>","aud":"<audience of the requested cluster>","sub":"<agent id>","client_id":"<agent id>","tenant":"<tenant id>","iat":<now>,"exp":<now+TTL>,"jti":"<uuid>","piko":{"endpoints":[...]}}`.
- TTL default 600 s, **hard maximum 900 s enforced in config validation and again at signing**. `exp` is always present.
- No `nbf`. `iat` is `now`.
- `piko.endpoints` is **never empty** and holds only active, assigned endpoints.
- ES256 only, raw `r‖s` signature. **One `aud` per cluster**, from the `CLUSTERS` setting; a token for `k8` must be rejected by the `agent` Piko cluster because its `aud` differs (Piko must therefore be configured with its own `audience`, section 10).
- No personal or secret data in the token.

## 5. Signing and keys (OpenBao Transit)
- Transit key type `ecdsa-p256`, non-exportable, `allow_plaintext_backup=false`. The issuer picks the key **version** to sign with. Sign with `POST /transit/sign/<key>` (`key_version`, `hash_algorithm=sha2-256`, `marshaling_algorithm=jws`, `input` = base64 of the signing input); the result is `vault:v<N>:<unpadded base64url r‖s>`. These details were verified against OpenBao v2.7.3 (see `docs/NOTES.md`); re-verify on the pinned image.
- **Verify every fresh signature locally** against the cached public key before returning a token; on failure return `503` and count it.
- **Pre-staged next key (new):** always keep exactly one `next` key published in the JWKS in addition to the `active` key. A rotation (scheduled by `ROTATION_PERIOD`, default 90 days, or on demand) promotes `next` to `active` only if it has been published for at least `PUBLISH_DELAY = JWKS_CACHE_TTL + 120 s`, retires the old key (kept in the JWKS for `TTL_MAX + JWKS_CACHE_TTL + 120 s`), then creates the next `next` key in Transit. Emergency removal of the active key therefore promotes the already published `next` key at once and never leaves the issuer unable to sign.
- All replicas derive the same effective state from `key_state` plus the clock (keep the v1 computation), and one replica (advisory lock) persists transitions and creates keys. Replica clocks must be NTP-synchronised (documented; the wall-clock step finding in `docs/NOTES.md` stays).
- The OpenBao token comes from the `kubernetes` auth method (role, projected service-account token with an audience) or from a file (dev). Renew or re-login before expiry and on `403`. Policy: `update` on `transit/sign/<key>`, `read` on `transit/keys/<key>`; a separate rotation token (`OPENBAO_ROTATE_TOKEN_FILE`) for `transit/keys/<key>/rotate` and key creation. Policies are shipped as HCL.
- The signing client: one shared `http.Client`, timeouts (connect 2 s, total 5 s), bounded concurrency, circuit breaker that returns `503` fast.
- `GET /.well-known/jwks.json` (internal listener): keys in state `next`, `active`, `retired`; **only EC P-256 keys, each with `kid`, `alg: ES256`, `use: sig`**; served from memory, `Cache-Control: public, max-age=60`; rebuilt on state change and reconciled with Transit every 60 s; if OpenBao is unreachable keep serving the last good set and report it on `/readyz` and a metric.

## 6. Data and migrations (Flyway)
- **Flyway runs as a separate step, not inside the service.** Migrations are plain SQL named `V<number>__<description>.sql` under `db/migration` (main) and `db/migration-events` (events database or schema). Use the Flyway Community container image pinned by digest (confirm its licence in the licence check and record it).
- In Kubernetes Flyway runs as a Job (Helm `pre-install` and `pre-upgrade` hook, or an init container) using a **migration role** that may change schema. The service uses a **runtime role** that may only read and write data. Test that the runtime role cannot run DDL.
- At start the service checks `flyway_schema_history`: it requires the latest applied version to be within `[MIN_SCHEMA, MAX_SCHEMA]` baked into the binary, and stays not ready (and exits non-zero after `SCHEMA_WAIT`, default 2 min) otherwise. It never migrates.
- **Migrations must be backward compatible** (expand then contract) so replicas of the previous release keep working during a rollout. Add a lint test that rejects `DROP`, `RENAME` and `ALTER ... TYPE` in a `V` file unless it carries a `-- contract` marker and is not in the same release as the code change.
- Replace the v1 embedded migration runner and its tests. Existing SQL moves into Flyway files, keeping the same schema.
- Tables (as in v1): `tenants`, `endpoints` (with a `cluster` column, required), `agent_certs` (certificate fingerprint binding per agent), `agents` (with `credential_hash`, `prev_credential_hash`, `prev_valid_until`), `agent_endpoints`, `key_state`, `enrollment_tokens`, `audit`, and the `events` table in the events database.
- Credentials and enrollment tokens are stored only as SHA-256 hashes (they are 256-bit random); compare in constant time.
- Database credentials come from a file; use the pgx `BeforeConnect` hook to re-read it so a rotated password applies to new connections without a restart.

## 7. Controls where Piko is lenient (make each one a test)
1. Every token has `exp`, `iss`, `aud`, `iat`, `jti`, `kid`, `typ=at+jwt`; `exp - iat` is at most 900 s.
2. `piko.endpoints` is never empty or missing.
3. The JWKS contains only EC P-256 keys with `alg: ES256`; never an `oct` or RSA key; never an unknown parameter such as `jku`.
4. An **independent strict verifier** in the tests (`golang-jwt/jwt/v5` with `WithValidMethods(["ES256"])`, `WithExpirationRequired`, issuer, audience) accepts the tokens and rejects tampered ones (`alg: none`, `alg: HS256` signed with the public key bytes, wrong `aud`, wrong `iss`, expired, altered claims).
5. Token responses and every service response carry `Cache-Control: no-store`.
6. Rate limiting never blocks a valid credential. Throttle **failures only**, keyed by (source, credential prefix) and by agent id, in memory per replica (documented). A burst of bad requests from one source must not stop valid renewals from the same source (test it).
7. Audit is fail-closed by default (`AUDIT_FAIL_MODE=closed`: if the audit row cannot be written, return `503` and issue nothing). `open` is an opt-in setting and is logged at start. Events (the `events` table) stay asynchronous and at-most-once, and never block issuance.
8. **No proxy-audience tokens (D-14).** The issuer only ever sets `aud` to an upstream cluster audience from `CLUSTERS`; a request that would produce any other audience is refused, and a test checks that no token with an `aud` starting `piko-proxy:` can be obtained by any route.
9. Constant-time comparisons; same body and similar timing for unknown agent, wrong credential and malformed header.

## 8. Production-ready requirements (cloud native)
- **Logging:** `log/slog` JSON to **stdout only**; fixed fields (`time`, `level`, `msg`, `component`, `request_id`, `agent_id`, `tenant`, `result`, `reason_code`); never tokens, credentials, keys, enrollment tokens or secrets (canary test). No log files.
- **Metrics:** official `prometheus/client_golang` (Apache-2.0) replaces the v1 hand-written registry. Include: `issuer_tokens_issued_total`, `issuer_tokens_denied_total{reason}` (a fixed, small reason set), `issuer_sign_duration_seconds` (histogram), `issuer_openbao_up`, `issuer_openbao_requests_total{op,code}`, `issuer_keys{state}`, `issuer_jwks_keys`, `issuer_enrollments_total{result}`, `issuer_audit_write_failures_total`, `issuer_event_drops_total`, `issuer_db_pool_*`, `issuer_schema_version`, `issuer_build_info`, standard Go and process collectors. **No label may carry an agent, token, tenant or endpoint ID.** Ship a `ServiceMonitor`, a `PrometheusRule` (alerts: OpenBao down, signing errors, no `next` key, active key older than the rotation period plus a margin, audit failures, 5xx rate, schema behind, JWKS empty) and a dashboard JSON.
- **Configuration:** non-secret settings from a **ConfigMap** (`envFrom`); secrets only as **files** from a Secret (`*_FILE`). A checksum annotation of the ConfigMap triggers a rollout on change. These files are re-read without a restart: the OpenBao token and rotation token, the service client CA and mapping, the database password. Document each setting in `docs/config.md`.
- **Probes:** `startupProbe` (schema and first JWKS built), `livenessProbe` `/healthz` (process only, no dependency), `readinessProbe` `/readyz` (schema version ok, database reachable, OpenBao reachable or a recent successful sign, JWKS non-empty, an `active` key exists).
- **Shutdown:** on `SIGTERM` fail readiness, wait `PRESTOP_DELAY` (default 5 s), drain in-flight requests up to 20 s, close pools; `terminationGracePeriodSeconds` at least 30 s.
- **Chart (`deploy/helm/piko-issuer`):** Deployment with 2 or more replicas, topology spread across zones, `PodDisruptionBudget` (min available 1), resource requests and limits, optional HPA, the restricted Pod Security profile (non-root UID 65532, read-only root filesystem, no privilege escalation, all capabilities dropped, `seccomp: RuntimeDefault`), `automountServiceAccountToken` only for the projected OpenBao token, NetworkPolicy of section 2, ConfigMap, ExternalSecret stubs, Flyway Job hook, ServiceMonitor, PrometheusRule. Piko's own values example (section 10) lives in `deploy/piko/`.
- **Supply chain:** distroless static image pinned by digest, cosign signature, SBOM (`syft`), `govulncheck`, `staticcheck`, `-race`, `go-licenses` gate, Renovate or Dependabot config.
- **Data protection:** documented PostgreSQL backup and restore procedure and a restore test in the runbook (RPO and RTO as numbers to be agreed); OpenBao Transit key backup policy (the key is non-exportable, so recovery relies on OpenBao's own backup and unseal procedure, documented).
- **Resilience:** timeouts and backoff on every outbound call, bounded concurrency, circuit breaker for OpenBao, graceful degradation (JWKS keeps serving when OpenBao is down; token issuance stops).
- **Versioning:** the service API is versioned (`/internal/v1`); an OpenAPI file `docs/openapi-service.yaml` is the contract for the enrollment services (and `docs/openapi-edge.yaml` for the agent-facing calls and the header contract).

## 9. Configuration reference (environment, with `_FILE` for secrets)
`EDGE_ADDR`, `SERVICE_ADDR`, `SERVICE_AUTH` (`mesh` or `mtls`), `MESH_TRUST_ACK`, `SERVICE_TLS_CERT_FILE`, `SERVICE_TLS_KEY_FILE`, `SERVICE_CLIENT_CA_FILE`, `SERVICE_CLIENTS_FILE` (the last three only in `mtls` mode), `CLUSTERS` (map `name=audience`, for example `k8=piko-k8,agent=piko-agent`), `CERT_TENANT_SOURCE` (`registry` by default; `subject_ou` or `san_uri_prefix:<prefix>` only with `DEV_MODE=true`), `ENROLLMENT_MODES` (`single` default, or `single,tenant`), `ENROLLMENT_KEY_MAX_USES` (default 500), `JWKS_ADDR`, `OPS_ADDR`, `BREAKGLASS_ADDR`, `ISSUER_URL`, `TOKEN_TTL` (600s, max 900s), `DATABASE_URL`, `DATABASE_PASSWORD_FILE`, `EVENTS_DATABASE_URL`, `CERT_BINDING`, `ENROLLMENT_TOKEN_TTL` (default `15m`; set `48h` where agents self-enroll from a file), `ENROLLMENT_TOKEN_MAX_TTL` (default `48h`; startup fails if the default exceeds it or if either is below `1m`), `OPENBAO_ADDR`, `OPENBAO_CACERT_FILE`, `OPENBAO_AUTH`, `OPENBAO_K8S_ROLE`, `OPENBAO_TOKEN_FILE`, `OPENBAO_ROTATE_TOKEN_FILE`, `TRANSIT_MOUNT`, `TRANSIT_KEY`, `AUTO_CREATE_KEY`, `ROTATION_PERIOD`, `JWKS_CACHE_TTL` (must equal Piko's `cache_ttl`), `CREDENTIAL_GRACE`, `AUDIT_FAIL_MODE`, `RATE_LIMIT_*`, `MIN_SCHEMA`/`MAX_SCHEMA` (compiled in), `LOG_LEVEL`, `DEV_MODE`. Config errors exit 78 with one clear line.

## 10. How Piko must be configured (ship as `deploy/piko/values-auth.yaml` and test it)

**Decision D-14 (phase 1): the Piko proxy port (8000) has no token authentication.** Its callers are controlled workloads in the same cluster; the network is the control (a NetworkPolicy to labelled caller namespaces and an Istio DENY policy by service account, ready-made in `config/k8s/04-piko-proxy-access.yaml`). Configure only the `upstream.auth` block. Do **not** add `proxy.auth` in phase 1.

```yaml
upstream:
  auth:
    issuer: <ISSUER_URL>          # must equal the token iss
    audience: <CLUSTER AUDIENCE>  # one value per Piko cluster; must equal the aud the issuer sets for that cluster
    jwks:
      endpoint: http://piko-issuer-jwks.<ns>.svc:8081/.well-known/jwks.json
      cache_ttl: 10m
      timeout: 5s
```
- One values file per cluster (`k8`, `agent`), each with its own `audience`. Piko ignores `aud` when it is not configured, so a missing `audience` silently lets a token from one cluster work on another.
- Never `file://` (it does not reload). Start the issuer before Piko, and alert on Piko log lines about JWKS refresh errors. Add a deployment lint test that fails when `issuer`, `audience`, `cache_ttl` or `timeout` is missing under `upstream.auth`, and a test that the values file contains **no** `proxy.auth` block (D-14). Ship `deploy/k8s/piko-proxy-access.yaml` (a copy of `config/k8s/04-piko-proxy-access.yaml`, one per Piko namespace) and a lint test that it parses and contains a NetworkPolicy that selects the Piko pods and lists ports 8000, 8001, 8002 and 8003.

## 11. Tests (all with `-race`)
Unit tests use a fake OpenBao. Integration tests (I) use a real OpenBao and PostgreSQL from pinned images (as in v1: pin by digest, container CLI or testcontainers-go; skip with a clear one-line reason if Docker is not available; also support an OpenBao started by hand). Flyway runs from its pinned image in the test setup.

Keep the v1 tests I-01 to I-17 (updated to call the edge API through a **fake gateway** that sets the header contract, instead of the removed public endpoint) and E-01, E-02 (real Piko at the pinned commit, build tag `e2e`). Add:

| ID | Test |
|---|---|
| S-01 | `SERVICE_AUTH=mtls`: no client certificate refused; certificate from another CA refused; scope matrix (`enroll-admin`, `admin`) enforced route by route. `SERVICE_AUTH=mesh`: starts with a warning unless `MESH_TRUST_ACK=true`; routes answer as specified |
| S-02 | Listener isolation: `/v1/token` and `/v1/enroll` answer only on `edge`; `/internal/v1/...` never on `edge`; JWKS only on `jwks`; nothing answers on any other path or listener |
| S-03 | CA bundle and client mapping changes are picked up without restart; rotated OpenBao token file and database password file are picked up without restart |
| S-04 | Enrollment: create, redeem once, concurrent redemptions (one wins), expiry, revoke, binding, registry or UUID failure does not burn the key, key never appears in logs |
| S-05 | Enrollment-token routes (service listener) cannot mint tokens or redeem; the edge listener cannot create enrollment tokens |
| S-06 | Enrollment TTL from configuration: omitted `ttl` uses `ENROLLMENT_TOKEN_TTL`; an explicit `ttl` above `ENROLLMENT_TOKEN_MAX_TTL` is refused with `400`; a default above the maximum, or an unparsable value, exits 78 at start; the token expires exactly at the configured time (fake clock) and is refused with the same `401` as an unknown token |
| R-01 | Registry gate: a serial that is not registered, a registered serial under another `issuer_id`, a `disabled` or `revoked` row and an expired row are all refused at enroll with the same `403`; the enrollment key is not counted and a single key is not burned |
| R-02 | Tenant comes from the registry only: a tenant in the body, in `X-Piko-Tenant-Id` or in the certificate subject changes nothing; a key whose tenant differs from the registry tenant is refused (`403`) and not counted |
| R-03 | Tenant key limits: the `max_uses + 1`th enrollment is refused (`401`, same as unknown); with `max_uses + 5` concurrent enrollments from distinct registered certificates exactly `max_uses` succeed and `used_count` is exact; expiry (fake clock), revoke and `source_cidrs` each refuse; `max_uses` above `ENROLLMENT_KEY_MAX_USES` is refused at creation (`400`) |
| R-04 | UUID: nil, version 1, uppercase, truncated and non-UUID values give `400`; a UUID already bound to another certificate gives `403` and changes nothing (agent, credential, key count) |
| R-05 | One certificate, one agent: a second enrollment with the same certificate (same or other UUID) gives `409` with `agent_kind`, the stored credential is unchanged and the key is not counted; 10 concurrent enrollments with the same certificate and UUID give exactly one `200` and nine `409` |
| R-06 | Reset: `reset-enrollment` disables the agent, removes the credential and binding, and the same certificate can then enroll again (new credential, old one refused); audited |
| R-07 | Refresh does not read the registry (a query counter shows zero reads on `/v1/token`); disabling, revoking or moving the registry row disables the agent in the same transaction and the next `/v1/token` is `403`; a `PATCH` is audited |
| R-08 | Endpoints come from the registry row or the tenant default only: an endpoint in the request is ignored or refused; an endpoint already assigned to another agent is refused unless `shared = true`; replicas of one agent are unaffected |
| R-09 | `ENROLLMENT_MODES=single`: a tenant key gets the same `401` as an unknown key; unknown mode values and `CERT_TENANT_SOURCE=subject_ou` without `DEV_MODE=true` exit 78 |
| R-10 | Registry writes only on the service listener with scope `cert-registry`; no registry route on the edge; replicas of one agent refresh concurrently (50 parallel `/v1/token`, unique `jti`, no error) |
| T-01 | Header contract, token and enroll: missing or non-`SUCCESS` `X-Client-Verify`, missing, malformed or non-PEM `X-Client-Cert`, and missing or unknown `X-Piko-Cluster` are all refused with the same `403` and no token; an enrollment token is not consumed by any of them |
| T-02 | Certificate identity is taken from the parsed PEM only: a request whose `X-Client-Serial`, `-Subject` or `-Issuer` disagree with the PEM is decided by the PEM, and the audit row records both |
| T-03 | Cluster selects the audience: the same agent gets `aud` of `k8` or `agent` according to `X-Piko-Cluster`; an endpoint registered in another cluster is refused; the strict verifier configured for one cluster rejects the other cluster's token |
| T-04 | Optional `X-Piko-Tenant-Id` and `X-Piko-Endpoint-Id`: matching values accepted, absent accepted, a different tenant or an unassigned endpoint refused (`403`, identical body); the headers never widen what the agent record allows |
| T-05 | Certificate binding: registered at enrollment from the header certificate; a different certificate on a later `/v1/token` is refused in `require`, logged in `audit`; a certificate from another tenant is refused |
| T-06 | The edge listener carries no `/internal/v1` route, and the service listener carries no `/v1/token`; a request with a `/proxy/<cluster>` prefix is `404` (the gateway rewrites it) |
| T-07 | Every non-2xx response on the edge has `Content-Type: application/json` and the fixed body for its status; `403` bodies are identical whatever the reason |
| F-01 | Flyway from empty creates the schema; service stays not ready with an older or newer schema outside the window and exits after `SCHEMA_WAIT` |
| F-02 | Runtime role cannot run DDL; migration role can |
| F-03 | Migration lint rejects destructive statements without the `-- contract` marker |
| J-01..J-08 | One test per control in section 7, including the independent strict verifier and the tamper cases |
| K-01 | Pre-staged key: always exactly one `next` key; promotion only after the publish delay; emergency removal promotes `next` at once and signing continues without a gap |
| M-01 | `/metrics` is valid exposition format (`promtool check metrics` if present); no label contains an ID (scan test); the listed metrics exist |
| P-01 | Probes behave as specified: liveness independent of dependencies; readiness drops on database, OpenBao, schema or key failure |
| P-02 | Graceful shutdown: in-flight request completes, readiness fails first |
| H-01 | `helm template` plus `kubeconform` (skip if absent): chart renders; NetworkPolicy ingress sources are exactly the gateway pods (edge), the Piko pods (jwks), the enrollment-service and admin namespaces (service) and the monitoring namespace (ops); securityContext fields are set; `PeerAuthentication` is STRICT and the `AuthorizationPolicy` objects match `config/istio/` |
| H-02 | In a cluster with Istio (`kind` plus Istio, skip if absent): a request to the edge port from a pod other than the gateway is refused by the sidecar (`403 RBAC`); the gateway accepts only `POST` on the four enrollment paths and only from the NGINX address block; a request with a cluster header that disagrees with the path gets `404` |
| A-01 | `AUDIT_FAIL_MODE=closed`: a failing audit write returns `503` and issues no token; `open` issues and counts the failure |

Update E-01 and E-02 to use the Piko values of section 10. Add one more e2e step: a token whose `piko.endpoints` is empty must never be produced by the issuer under any input (property test with random inputs).

## 12. Phases and commits
1. Repository state check, `docs/NOTES.md` review, mapping of existing code to this spec in a short plan file (`docs/PLAN-v2.md`).
2. Replace the migration runner with Flyway (files, Job, schema check, roles).
3. Listener restructure: add the `edge` listener (header contract), the `service` listener (`mesh` and `mtls` modes), the `jwks` and `ops` listeners, break-glass; clusters and audiences.
4. `/v1/token` and `/v1/enroll` on the edge with the header contract, enrollment-token admin routes, certificate binding from the PEM, a fake gateway (test client that sets the headers) for tests.
5. JWT profile changes (`typ`, `client_id`, `no-store`), strict-verifier tests, rate limit fix, audit fail-closed.
6. Pre-staged next-key lifecycle and its tests.
7. Metrics with the official client, logging review, probes, graceful shutdown, file re-read for rotating secrets.
8. Helm chart, NetworkPolicy, Istio `PeerAuthentication` and `AuthorizationPolicy` objects (start from `config/istio/`), ServiceMonitor, PrometheusRule, ExternalSecret stubs, one Piko values file per cluster and lint test.
9. Integration tests updated and extended; e2e with Piko.
10. Docs: README, `docs/config.md`, `docs/openapi-service.yaml`, `docs/runbook.md` (onboard, enroll, revoke agent/endpoint/tenant, rotate credential, rotate key, emergency removal and its limit, OpenBao outage, database restore, Flyway failure), CI.

## 13. Definition of done
Everything builds and passes with `-race`; integration tests pass against a real OpenBao and PostgreSQL, or are skipped with a stated reason; licence gate, `go vet`, `staticcheck` and `govulncheck` are clean; the image is non-root with no shell; the chart renders and passes lint. `docs/NOTES.md` lists every deviation and every behavior that differed from this prompt. Stop and ask only if: a dependency fails the licence gate (Flyway or anything else); OpenBao Transit cannot produce the JWS signature described; the current folder is not the one the user intended; the existing code conflicts with this spec in a way that needs a product decision.

## 14. Phase 2 (design only, do not build now): proxy credentials

Record this in `docs/NOTES.md` as the planned extension, and keep the code ready for it (clean scope names, per-cluster configuration), but build none of it in this pass.
- A **proxy credential** per endpoint (named per caller), prefix `pkx_`; hash in PostgreSQL (`proxy_credentials`: endpoint, cluster, caller name, hash, state, created, revoked); the secret is written to OpenBao KV v2 at `kv/piko/<tenant>/<endpoint>/proxy/<caller>` through plain HTTP (no HashiCorp client library). The issuer's KV policy allows create and update on `kv/data/piko/*` only, no read.
- A caller reads the secret from KV through its own OpenBao login and exchanges it for a **600 s token** with `aud` `piko-proxy:<cluster>` and `piko.endpoints` set to that endpoint (never empty). The same revocation bound as agents applies. Piko then needs a `proxy.auth` block per cluster with that audience and the same JWKS.
- Created by a separate service-API call (optionally triggered by an enrollment token with `proxy_access: true`); never returned to the agent. Creation is idempotent with a reconcile job so KV and PostgreSQL cannot drift.
- Open: how callers reach the issuer (a separate route with its own network protection, since they have no client certificate).
