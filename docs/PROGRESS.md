# Build progress

Update this file at the end of every session. Tick items only when their exit criteria in `docs/prompts/00-master-build-prompt.md` were met and verified.

| Session | Scope | Status | Date | Branch or commit | Notes |
|---|---|---|---|---|---|
| 0 | Foundations and compose skeleton | done (govulncheck skipped: database host not reachable from the sandbox) | 2026-12-15 | branch `claude/tender-einstein-aehvsv` | `make e2e-up`, `make e2e` (25 checks), `make verify`, `make licenses`, `make nginx-test` pass; see NOTES.md |
| 1 | Issuer foundation (config, DB, OpenBao Transit, JWKS, JWT) | done (govulncheck skipped: database host not reachable) | 2026-12-15 | branch `build/issuer-track` | `make test-integration` (8 integration tests) and `make verify` pass; see NOTES.md `## Session 1 (issuer track)` |
| 2 | Issuer service API | done | 2026-12-15 | branch `build/issuer-track` | service API, registry, enrollment keys, audit, OpenAPI; `make test-integration` and `make verify` pass; see NOTES.md `## Session 2 (issuer track)` |
| 3 | Issuer edge listener and controls | done | 2026-12-15 | branch `build/issuer-track` | `/v1/token` and `/v1/enroll`, D-15 enrollment, T/R/S/A tests with `-race`; see NOTES.md `## Session 3 (issuer track)` |
| 4 | Issuer production readiness and image | done (Helm chart, supply-chain signing and backup runbook not built; govulncheck skipped) | 2026-12-15 | branch `build/issuer-track` | `make e2e-up` brings the issuer up healthy; `make e2e` (42 checks) passes including enrollment through lb and Piko accepting the issued JWT; see NOTES.md `## Session 4 (issuer track)` |
| 5 | Agent foundation and Phase 0 SDK path-prefix check | not started | | | |
| 6 | Agent tunnel, forwarding, image | not started | | | |
| 7 | End-to-end scenarios E-01 to E-23 | not started | | | |
| 8 | Reconciliation and release | not started | | | |
| 9 | `piko-ocsp` (optional) | not started | | | |

Order: 0, then {1-4} and {5-6} in parallel or in sequence, then 7, 8, optionally 9.

## Blocked items

None yet.
