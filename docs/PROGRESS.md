# Build progress

Update this file at the end of every session. Tick items only when their exit criteria in `docs/prompts/00-master-build-prompt.md` were met and verified.

| Session | Scope | Status | Date | Branch or commit | Notes |
|---|---|---|---|---|---|
| 0 | Foundations and compose skeleton | done (govulncheck skipped: database host not reachable from the sandbox) | 2026-12-15 | branch `claude/tender-einstein-aehvsv` | `make e2e-up`, `make e2e` (25 checks), `make verify`, `make licenses`, `make nginx-test` pass; see NOTES.md |
| 1 | Issuer foundation (config, DB, OpenBao Transit, JWKS, JWT) | done (govulncheck skipped: database host not reachable) | 2026-12-15 | branch `build/issuer-track` | `make test-integration` (8 integration tests) and `make verify` pass; see NOTES.md `## Session 1 (issuer track)` |
| 2 | Issuer service API | done | 2026-12-15 | branch `build/issuer-track` | service API, registry, enrollment keys, audit, OpenAPI; `make test-integration` and `make verify` pass; see NOTES.md `## Session 2 (issuer track)` |
| 3 | Issuer edge listener and controls | done | 2026-12-15 | branch `build/issuer-track` | `/v1/token` and `/v1/enroll`, D-15 enrollment, T/R/S/A tests with `-race`; see NOTES.md `## Session 3 (issuer track)` |
| 4 | Issuer production readiness and image | done (Helm chart, supply-chain signing and backup runbook not built; govulncheck skipped) | 2026-12-15 | branch `build/issuer-track` | `make e2e-up` brings the issuer up healthy; `make e2e` passed (42 was an error; the script printed 33, then 34 after K-1, 38 after K-4: see NOTES.md `## Validation run 2`) including enrollment through lb and Piko accepting the issued JWT; see NOTES.md `## Session 4 (issuer track)` |
| 5 | Agent foundation and Phase 0 SDK path-prefix check | done (govulncheck skipped: `vuln.go.dev` blocked by the sandbox proxy) | 2026-12-15 | branch `build/agent-track` | D-12 resolved (SDK keeps the prefix); P-35 to P-40 and the other fake-edge P-tests pass with `-race`; see NOTES.md "Session 5 (agent track)" |
| 6 | Agent tunnel, forwarding, image | done (govulncheck skipped; cosign and SBOM not done; real-Piko tests need `PIKO_BIN` and skip without it) | 2026-12-15 | branch `build/agent-track` | P-06 with a 30 s token: 1800 requests, 0 failed, against real Piko; `make agent-smoke` passes (non-root, read-only rootfs, no shell); finding: Piko needs `upstream.tenants` for the tenant header (compose Piko configs must change), see NOTES.md "Session 6 (agent track)" |
| fix | K-4: agent never sends `X-Piko-Tenant-Id` to the issuer; renewal checks and soak against the real stack; enroll 401 adopts a sibling's credential | done, merged (PRs 7 to 9) | 2026-12-16 | branch `fix/k4-tenant-header` | `make e2e` prints 38 PASS; `deploy/compose/scripts/agent-renewal.sh` (10 renewals, 108 requests, 0 non-2xx); open: P-04 `TestRealPikoCertReloadWhileTunnelUp` flake (1 in 30 on the previous commit too); see NOTES.md `## Validation run 2` |
| fix | K-5: listener handoff race (P-04/P-06 flakes): close of the old session timed, no GoAway at a retired session's deadline; stress harness (`-tags stress`) | done, merged (PR 10); stress not zero (about 0.8 % of requests at 8 clients flat out, was 3.5 %) | 2026-12-16 | branch `fix/handoff-race` | P-06 50 of 50, P-04 99 of 100 (1 test-server port collision); decision: residual accepted, upstream issue drafted in `docs/upstream/`; see NOTES.md `## Finding K-5` and `## Validation run 3` |
| 7 | End-to-end scenarios E-01 to E-23 | done (Istio, NetworkPolicy and the Kubernetes Secret store against a real API server are not covered by compose) | 2026-12-16 | branch `feat/session-7-e2e` | `make e2e`: 38 shell checks and 23 scenarios pass in runs 2 to 5 from scratch; run 1 was red on E-09 (test wrong); agent fixes K-6 and K-7; see NOTES.md `## Session 7` and `## Validation run 4` |
| 8 | Reconciliation and release | done (design PDFs not compared) | 2026-12-17 | branch `docs/session-8-release`, tag `v0.1.0` (annotated, pushed) | README rewritten and walked through on a clean clone; DIVERGENCES, DECISIONS, RELEASE-v0.1.0; see NOTES.md `## Release v0.1.0` |
| check | Revalidate v0.1.0 on WSL2 after the disk repair | done (first image build not exercised: images were cached) | 2026-12-17 | branch `docs/validation-run-5` | pass: 38 shell checks and 23 scenarios twice, agent 155 tests and integration suite with 0 skips, disk state `clean`; see NOTES.md `## Validation run 5` |
| 9 | `piko-ocsp` (optional) | optional, not started | | | |

Order: 0, then {1-4} and {5-6} in parallel or in sequence, then 7, 8, optionally 9.

## Blocked items

None. Open issues: NOTES.md `## Open issues`.
