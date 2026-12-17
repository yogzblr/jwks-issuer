# Divergences between the design and the code

Last updated 2026-12-16 (session 8, code at `45947fd`).

**What was compared, and what was not.** The design statements below come from the v3.2 specification prompts (`docs/prompts/prompt-2-...`, `prompt-3-...`), the master build prompt and `docs/DECISIONS.md`, checked against the code and compose files. **The text of the two PDFs was not extracted or compared** (no PDF text tool on the build machine, and installing one was not allowed), so no PDF page numbers are given and there may be differences that only the PDFs show. The PDFs are not regenerated.

Type: **doc** = documentation only, the system does what the design intends; **behaviour** = the built system behaves differently or lacks something; **question** = open for you.

## Piko, edge and agent

| # | Design says (source) | Built | Why, record | Type |
|---|---|---|---|---|
| 1 | Piko is configured with `upstream.auth` (prompt 3 §10) | `upstream.tenants: [{id: piko-jwt, auth}]` in the compose configs and `issuer/deploy/piko/` | Piko `5582231` refuses the tenant header the agent must send; K-1 | behaviour |
| 2 | Earlier design text: the agent sends `X-Piko-Tenant-Id`. Prompt 2 v3.2 §2 is already corrected; the PDFs were not checked | The agent never sends it; `X-Piko-Endpoint-Id` stays | It is the Piko selector, not the customer tenant; K-4 | doc |
| 3 | Renewal: connect the new listener, then `Close()` the old one and `Shutdown()` after `--drain-timeout` (prompt 2 §4.4) | No GoAway at handoff. The old session is closed when idle and Piko's round robin has moved past it; `--drain-timeout` is the limit; a 3 s safety close after the token deadline | GoAway lost one request per renewal; K-5, NOTES "Session 6" | behaviour |
| 4 | Handoff without losing requests (prompt 2, P-06) | About 0.8 % of requests can get `502 upstream unreachable` under flat-out stress; accepted for phase 1 | Piko has no graceful drain; K-5, D-17 | behaviour |
| 5 | A first-connect failure is fatal (prompt 2 §4.4 step 1) | A transient first-token failure is retried for `--enroll-timeout`, then exit 1; a JSON `403` at boot enters `Revoked` and polls | A restart loop would only hammer the issuer; NOTES "Session 6" | behaviour |
| 6 | Replicas sharing a key: the loser gets `409` and waits for the sibling's credential (prompt 2 §4.3 step 4) | With a one-time key the losers get `401` (the key is checked first). On a shared store the agent waits one poll interval (2 s) and re-reads once; a winner slower than that still leaves them exiting 78 | K-7 | behaviour |
| 7 | A retry after a lost enrollment response is answered `409` (prompt 2 §4.3 step 4) | With the same one-time key the answer is `401`; with a new key `409`. Either way an operator must `reset-enrollment` | NOTES "Session 3", E-09 | behaviour |
| 8 | `tunnel_enrollments_total{result}` (prompt 2 §5) | Counted only once the agent reaches the tunnel phase: refused, timed-out and `--enroll-only` runs are only in the log | K-6 | behaviour |
| 9 | Credentials are rejected in `--proxy` (prompt 2 §3.1) | Also rejected in `HTTPS_PROXY` and `HTTP_PROXY` (exit 78). An agent that relied on them needs `--proxy-auth-file` | K-8 | behaviour |
| 10 | Image: distroless `static`, pinned by digest, signed, with SBOM (prompt 2 §6) | `scratch` with a CA bundle, build stage pinned by tag, not signed, no SBOM | NOTES "Session 6", K-3 | behaviour |

## Issuer

| # | Design says (source) | Built | Why, record | Type |
|---|---|---|---|---|
| 11 | `reset-enrollment` removes the credential and binding; the agent is disabled until it enrolls again (prompt 3 §3) | The agent row is deleted, with its binding and endpoint assignments; audit rows stay | Frees the UUID and certificate; NOTES "Session 2" | question: is deleting the row acceptable? |
| 12 | Disabling a registry row disables the agent **and credential** (prompt 3 §3) | The agent is disabled; the credential is left in place, so `/v1/token` answers `403`, not `401`. Re-activating the row does not re-enable the agent | R-07 and E-23 need `403`; NOTES "Session 2" | behaviour |
| 13 | Events in a separate database or schema, `db/migration-events` (prompt 3 §6) | Events are in the main database. `EVENTS_DATABASE_URL` is accepted and **ignored** | NOTES "Session 1" | question: build it, or refuse the setting? |
| 14 | Helm chart with PodDisruptionBudget, NetworkPolicy, PeerAuthentication, AuthorizationPolicy, ServiceMonitor, PrometheusRule, dashboard, ExternalSecret stubs, Flyway Job; tests H-01, H-02 (prompt 3 §8) | Not built. `config/istio/` and `config/k8s/` hold hand-written edge and proxy-port policies | NOTES "Session 4" | behaviour |
| 15 | Images pinned by digest, cosign, SBOM, Renovate or Dependabot, backup and restore procedure with RPO and RTO (prompt 3 §6, §8) | Only the issuer runtime image is pinned by digest; the rest is not built | NOTES "Session 4", K-3 | behaviour |
| 16 | Licence gate uses `go-licenses` (prompt 3 §1) | `scripts/licenses.py` | Same policy | doc |
| 17 | Go 1.25.5 or later (prompt 2 §1) | Go 1.26.12 | `govulncheck` findings; K-2, D-19 | doc |
| 18 | Cluster mismatch between key and request is listed under both `401` and `403` (prompt 3 §3) | `403` | NOTES "Session 3" | doc |
| 19 | `TOKEN_TTL` floor | `TOKEN_TTL_MIN` (default 60 s) lets the test stack use 20 s | Test setting; NOTES "Session 1" | doc |

## Test stack (not production)

| # | Design says | Built | Why, record | Type |
|---|---|---|---|---|
| 20 | An OCSP service (`piko-ocsp`) answers NGINX (design, D-5) | `ocsp-stub`; session 9 not built | Optional session | behaviour: production needs a real responder |
| 21 | An Istio gateway in front of the issuer | `gateway-sim` (NGINX). Istio policies, `externalTrafficPolicy: Local` and NetworkPolicy are not exercised | NOTES "Session 0" | doc |
| 22 | The production load balancer's answers and header names | NGINX stands in: `400` for a missing or bad certificate; a real load balancer may differ. A stopped status service gives `500`, not `403` | NOTES "Session 0" | doc |
| 23 | Only the lb, the Piko proxy ports and the issuer ops port are published (master prompt §3) | The service listener is also published on `127.0.0.1:18444` | Tests create keys; NOTES "Session 4" | doc |
| 24 | | `issuer-2` (profile `ha`) also answers to the name `issuer` | E-15; NOTES "Session 7" | doc |

## Open question about the documents

The PDFs should be searched for `upstream.auth`, `X-Piko-Tenant-Id`, the handoff description and the reset and lost-response behaviour, and refreshed. `docs/README.md` called the architecture PDF version 3.1 while `docs/DECISIONS.md` cites 3.2; which version the file is has not been checked.
