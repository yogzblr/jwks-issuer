# Build progress

Update this file at the end of every session. Tick items only when their exit criteria in `docs/prompts/00-master-build-prompt.md` were met and verified.

| Session | Scope | Status | Date | Branch or commit | Notes |
|---|---|---|---|---|---|
| 0 | Foundations and compose skeleton | done (govulncheck skipped: database host not reachable from the sandbox) | 2026-12-15 | branch `claude/tender-einstein-aehvsv` | `make e2e-up`, `make e2e` (25 checks), `make verify`, `make licenses`, `make nginx-test` pass; see NOTES.md |
| 1 | Issuer foundation (config, DB, OpenBao Transit, JWKS, JWT) | not started | | | |
| 2 | Issuer service API | not started | | | |
| 3 | Issuer edge listener and controls | not started | | | |
| 4 | Issuer production readiness and image | not started | | | |
| 5 | Agent foundation and Phase 0 SDK path-prefix check | done (govulncheck skipped: `vuln.go.dev` blocked by the sandbox proxy) | 2026-12-15 | branch `build/agent-track` | D-12 resolved (SDK keeps the prefix); P-35 to P-40 and the other fake-edge P-tests pass with `-race`; see NOTES.md "Session 5 (agent track)" |
| 6 | Agent tunnel, forwarding, image | done (govulncheck skipped; cosign and SBOM not done; real-Piko tests need `PIKO_BIN` and skip without it) | 2026-12-15 | branch `build/agent-track` | P-06 with a 30 s token: 1800 requests, 0 failed, against real Piko; `make agent-smoke` passes (non-root, read-only rootfs, no shell); finding: Piko needs `upstream.tenants` for the tenant header (compose Piko configs must change), see NOTES.md "Session 6 (agent track)" |
| 7 | End-to-end scenarios E-01 to E-23 | not started | | | |
| 8 | Reconciliation and release | not started | | | |
| 9 | `piko-ocsp` (optional) | not started | | | |

Order: 0, then {1-4} and {5-6} in parallel or in sequence, then 7, 8, optionally 9.

## Blocked items

None yet.
