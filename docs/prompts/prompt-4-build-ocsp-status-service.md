# Prompt 4: build the `piko-ocsp` revocation status service (Go)

You are an AI coding agent. Build a small, production-ready Go service, `piko-ocsp`, that answers one question for NGINX: **is this client certificate (issuer, serial) revoked?** NGINX calls it with `auth_request` on every request that reaches the Piko edge, and refuses the request unless the answer is `200`.

Start with `git status`; if the folder is not a repository run `git init -b main` with a `.gitignore`. Commit in small steps, never commit secrets, no remote. Record assumptions, deviations and open questions in `docs/NOTES.md`; read it before you stop.

**Licence rule:** Apache-2.0, MIT, BSD-2/3 and ISC only, including transitive dependencies (CI gate with `go-licenses`). Valkey (BSD-3) is run as a separate container and never linked. For the client library use `github.com/valkey-io/valkey-go` or `github.com/redis/go-redis/v9`; confirm the licence of the one you choose with the gate and record it. PostgreSQL driver: `pgx` (MIT).

## 1. Context (do not re-decide)

```
LB (terminates mTLS) -> NGINX :8081 --(GET /v1/status, headers X-Client-Issuer, X-Client-Serial)--> piko-ocsp
piko-ocsp: Valkey (cache) -> PostgreSQL (source of truth) -> optional upstream CA OCSP responder
```
- The LB already validated the chain. This service only decides **revoked or not**, for a certificate identified by issuer and serial. It never receives the certificate body.
- NGINX caches nothing. This service is on the path of every enrollment, token and tunnel-connect request, so it must be fast (target p99 under 5 ms on a cache hit), highly available (2 or more replicas) and **fail closed**.
- Revocation takes effect for new requests within seconds when the revocation is recorded through this service's API (write-through) and within one cache TTL (at most 10 minutes) when the database is updated by another route.
- Open tunnels are not affected (Piko cannot disconnect early); they end at token expiry, at most 10 minutes.

## 2. API

`GET /v1/status` (called by NGINX; no body)
- Headers: `X-Client-Issuer` (issuer DN exactly as the LB reports it), `X-Client-Serial` (hex), optional `X-Request-Id`.
- `200` good; `403` revoked **or** issuer not in the allowlist **or** malformed input; `503` if neither Valkey nor the database can answer. Empty body, `Cache-Control: no-store`. Anything other than `200` makes NGINX refuse the request.
- Normalize before lookup: serial to lower-case hex without leading zeros or `0x` and colons; issuer DN to a canonical form (RFC 4514 string, trimmed, case-folded attribute types). Map the issuer to a short `issuer_id` from the allowlist (`ISSUERS_FILE`, a ConfigMap: DN, id, optional upstream OCSP responder URL and CA certificate). **Unknown issuer: `403`, never cached as good.**

Revocation API (internal, separate listener `:8443`, access through Istio `AuthorizationPolicy` for the revocation writers)
- `PUT /v1/revocations/{issuer_id}/{serial}` body `{"reason":"keyCompromise","revoked_at":"..."}`: write the row, then set the Valkey key to `revoked` (no TTL). `DELETE` for certificate-hold release: delete the row, then delete the Valkey key. Both write an audit row.
- `POST /v1/revocations/import` for CRL imports: body is a CRL (DER or PEM) plus `issuer_id`; verify the signature against the issuer CA certificate, reject if `nextUpdate` has passed or `thisUpdate` is older than the one already imported, then upsert in one transaction and set the Valkey keys. Record `crl_this_update`, `crl_next_update` per issuer.
- `GET /v1/issuers/{issuer_id}/feed` returns the age of the last import and `nextUpdate` (used by the readiness check and metrics).

## 3. Lookup and cache

1. Validate and normalize; unknown issuer: `403`.
2. `GET cert:<issuer_id>:<serial>` from Valkey. `revoked`: `403`. `good`: `200`.
3. Miss: single-flight per key (`golang.org/x/sync/singleflight`), query PostgreSQL (`revocations` table, primary key `(issuer_id, serial)`). A row: set Valkey `revoked` (no TTL) and answer `403`. No row: set Valkey `good` with a TTL of `GOOD_TTL` (default 10 minutes, hard maximum 10 minutes, plus up to 10 % random jitter) and answer `200`.
4. If an upstream CA OCSP responder is configured for the issuer, a miss also asks it (timeout 1 s) and the result is stored like a database result; an unreachable responder is **not** treated as good: use the database answer only if the feed for that issuer is fresh, otherwise `503`.
5. **Valkey down:** answer from PostgreSQL directly, behind a circuit breaker (no waiting on Valkey timeouts), and keep serving. **PostgreSQL down and a cache miss:** `503`. A cache hit still answers.
6. **Feed freshness (fail closed):** if an issuer's imported CRL is past `nextUpdate` plus `FEED_GRACE` (default 15 minutes), answers for that issuer's *good* results become `503` (revoked results still answer `403`). This is configurable per issuer (`require_fresh_feed: true|false`) because some issuers are revoked only through the write-through API.
7. Small in-process cache for `revoked` only (a few seconds) is allowed; never cache `good` in process for longer than 5 seconds.
8. Valkey must be authenticated (ACL user with a restricted command set) and reachable only by this service and the revocation writer; a lost or flushed cache is safe (refetch). Valkey TLS optional (`VALKEY_TLS=true`).

## 4. Data (Flyway, as in the issuer prompt)
Tables: `issuers` (id, dn, upstream OCSP URL, require_fresh_feed, crl_this_update, crl_next_update, last_import_at), `revocations` (issuer_id, serial, reason, revoked_at, source, created_at; primary key `(issuer_id, serial)`), `audit`. Migrations run as a separate Flyway Job with a migration role; the service uses a runtime role that cannot run DDL and checks the schema version window at start, as in the issuer prompt.

## 5. Production requirements
- Logging: `log/slog` JSON to stdout; fields `request_id`, `issuer_id`, `result` (`good|revoked|unknown_issuer|error`), `cache` (`hit|miss|bypass`), latency; **never the serial of a good certificate at info level** (serials only on `revoked` and error). No secrets.
- Metrics (official `prometheus/client_golang`): `ocsp_requests_total{result,cache}`, `ocsp_request_duration_seconds` (histogram), `ocsp_valkey_up`, `ocsp_db_up`, `ocsp_feed_age_seconds{issuer}`, `ocsp_feed_next_update_seconds{issuer}`, `ocsp_revocations_total`, `ocsp_circuit_state`. No label may carry a serial. Alerts: error rate, p99 above 20 ms, feed stale, Valkey down, DB down.
- Probes: liveness `/healthz` (process); readiness `/readyz` (database reachable, schema ok, every `require_fresh_feed` issuer fresh; Valkey down does **not** fail readiness).
- Config from a ConfigMap, secrets from files (`*_FILE`, re-read without restart): `LISTEN_ADDR`, `ADMIN_ADDR`, `OPS_ADDR`, `DATABASE_URL`, `DATABASE_PASSWORD_FILE`, `VALKEY_ADDR`, `VALKEY_PASSWORD_FILE`, `ISSUERS_FILE`, `GOOD_TTL`, `FEED_GRACE`, `LOG_LEVEL`. Config errors exit 78.
- Graceful shutdown (fail readiness, drain), non-root distroless image pinned by digest, restricted Pod Security, PDB with 2 or more replicas, topology spread, NetworkPolicy (ingress `LISTEN_ADDR` only from the NGINX addresses, admin only from the revocation writers), Helm chart, `govulncheck`, `staticcheck`, `-race`, SBOM.
- Istio: the chart ships an `AuthorizationPolicy` allowing the status port only from the NGINX source addresses (if NGINX is outside the mesh, use the NetworkPolicy and a source-address rule) and the admin port only from the revocation-writer service accounts.

## 6. Tests (all with `-race`; integration tests use real Valkey and PostgreSQL containers, skipped with a one-line reason if Docker is absent)

| ID | Test |
|---|---|
| O-01 | Good certificate: `200`, cache filled with TTL at most 10 minutes plus jitter; second call is a cache hit with no database query |
| O-02 | Revoked in the database: `403`, cached without TTL; `PUT` revocation after a cached `good` flips the next answer to `403` immediately (write-through) |
| O-03 | Unknown issuer, empty or malformed serial or issuer: `403`, never cached as good |
| O-04 | Normalization: upper/lower case, leading zeros, `0x`, colons in the serial and DN spacing and case all hit the same key |
| O-05 | Valkey down: answers from the database, no timeout stall (circuit breaker); Valkey back: cache refills |
| O-06 | Database down: cache hit still answers; cache miss returns `503`; nothing is answered `200` without a source |
| O-07 | Single-flight: 200 concurrent misses for one key cause one database query |
| O-08 | CRL import: bad signature, expired `nextUpdate` and older `thisUpdate` are rejected; a good import revokes the listed serials and sets Valkey keys; a serial removed in a newer CRL (hold release) becomes good after `DELETE` or TTL expiry |
| O-09 | Feed freshness: a stale feed with `require_fresh_feed` turns good answers into `503` and readiness false; revoked answers stay `403`; an issuer without the setting is unaffected |
| O-10 | Hold release: `DELETE` removes the row and the key; next lookup is good |
| O-11 | Performance: 5,000 requests per second on cache hits on one replica with p99 under 5 ms (documented hardware) |
| O-12 | NGINX integration: with the real `config/nginx/piko-edge.conf`, a revoked serial gets `403` on both a tunnel upgrade and a token call; service stopped gives a refused request (fail closed) |
| O-13 | No secrets or good-certificate serials at info level; metrics labels contain no serial (scan test) |
| O-14 | Flyway: runtime role cannot run DDL; schema window enforced; Helm chart renders; policies match the NetworkPolicy and AuthorizationPolicy examples |

## 7. Definition of done
Everything builds and passes with `-race`; integration tests pass or are skipped with a stated reason; licence gate, `go vet`, `staticcheck` and `govulncheck` are clean; image is non-root with no shell; chart renders and passes lint. `docs/NOTES.md` lists every deviation. Stop and ask only if: a dependency fails the licence gate; the revocation feed format from the certificate service is not CRL and not the write-through API (a product decision on the feed); NGINX cannot send the issuer DN in a form that can be normalized to the allowlist.
