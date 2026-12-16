# Prompt 06: fix the token-renewal tenant-header defect (K-4) and redo the validation

Save as `docs/prompts/06-fix-tenant-header-and-revalidate-prompt.md`. Paste the section "Prompt" into Claude Code, started in the root of a clean clone of `github.com/yogzblr/jwks-issuer` (WSL2 Ubuntu, Docker running).

## Prompt

You are working in the jwks-issuer repository. Read `CLAUDE.md`, `docs/PROGRESS.md`, `docs/NOTES.md` (especially "Validation run (2026-12-15 ...)") and `docs/DECISIONS.md` (D-14, D-15) first. Obey `CLAUDE.md`: Piko (commit `5582231`) is never modified, licences stay Apache-2.0/MIT/BSD/ISC (yamux only in `agent/`), no secrets in git, **do not push** and do not open a PR unless I tell you so in this session, and report honestly what you ran and what it showed (a skipped test is reported as skipped).

### The defect (K-4), already confirmed by reading the code

The agent's token client sends the header `X-Piko-Tenant-Id` on `POST /v1/enroll` and `POST /v1/token`, with the value of `--tenant-id` (`agent/internal/app/app.go:107` passes `TenantID: cfg.TenantID`; `agent/internal/tokenclient/tokenclient.go:237-238` sets the header). But `--tenant-id` is the **Piko tenant selector** (`piko-jwt`), sent to Piko as `x-piko-tenant-id` because Piko refuses a tenant not listed under `upstream.tenants` (K-1). It is not the customer tenant. The issuer treats `X-Piko-Tenant-Id` as a cross-check claim: `issuer/internal/edge/token.go` (around line 113) answers `403 tenant_header_mismatch` when it differs from the agent's real tenant (the registry tenant, e.g. `payments`). Enrollment never compares the header, so the first token works; **the first renewal is refused**, and Piko then drops the tunnel at `exp`. Nothing caught it because the renewal tests used a fake issuer and the validation run only exercised the first token.

Design decision for the fix (do not change the issuer's cross-check; the design says the headers are never authority and must match when present):
1. The agent must **never send `X-Piko-Tenant-Id` to the issuer**. The Piko selector belongs on the Piko connection only. Remove the `TenantID` field from the token client (or stop setting the header), and remove the wiring in `app.go`.
2. Keep `X-Piko-Endpoint-Id` only if it carries the Piko endpoint id the agent registers, which must be among the agent's assigned endpoints. Check that this holds for a replicated agent and for an agent whose endpoint comes from the tenant default; if there is any doubt, stop sending it as well and say so.
3. Update the design text, not the generated PDFs: `docs/prompts/prompt-2-new-piko-tunnel-agent.md` (the sentence about optional informational headers, the `--tenant-id` row, and test P-34 now say: the agent never sends `X-Piko-Tenant-Id`, `X-Client-*` or `X-Piko-Cluster`), `docs/NOTES.md` (new finding K-4), `docs/PROGRESS.md`, and `docs/design/DIVERGENCES.md` if a design document says otherwise. Do not regenerate `docs/design/*.pdf`.

### Work order

Create a branch `fix/k4-tenant-header` from `main`. Use the task list. Make small commits.

**Step 1: reproduce first (red).** Before changing code, write a test that fails on today's `main` for the right reason:
- Unit level (`agent/internal/tokenclient`): a fake issuer that behaves like the real one (compares `X-Piko-Tenant-Id` with a configured real tenant such as `payments`, answers 403 `tenant_header_mismatch` on a difference). The agent is configured with `--tenant-id piko-jwt`. Enroll, then renew: today the renewal fails.
- Integration level (`issuer/internal/itest` or the compose e2e, whichever already runs the real issuer with a real Postgres and OpenBao): enroll an agent for tenant `payments` (not `piko-jwt`) through the real agent code, wait for or force a renewal (use the test-only TTL floor `TOKEN_TTL_MIN` and a short `TOKEN_TTL`, or call the renewal entry point directly if one exists) and assert the second token is issued and the tunnel stays up past the first token's `exp`. Show the failing output on `main` in your report.

**Step 2: fix** as described above. Make the tests green. Keep P-34 meaningful: assert that none of `X-Piko-Tenant-Id`, `X-Client-*`, `X-Piko-Cluster` is ever sent.

**Step 3: close the gap in the stack checks.** Extend `deploy/compose/scripts/check.sh` (or `agent-smoke.sh`) with a renewal check through the real LB, NGINX, gateway-sim and issuer path: a certificate whose registry tenant is **not** `piko-jwt`, enroll, then a second `/v1/token` call that carries `X-Piko-Tenant-Id: piko-jwt` must be `403`, and the real agent's renewal (no such header) must succeed. Update the expected number of checks in `docs/PROGRESS.md` to the number the script really prints (it printed 33/34 where PROGRESS said 42; report the real count and correct the document).

**Step 4: optional hardening, a separate commit, only if small and clean.** Observation A: when several replicas of a replicated agent start together with a one-time (`single`) enrollment key, the second replica gets `401` and exits 78 instead of taking the 409 wait path. Make the agent, on a 401 from enroll, re-read the credential store once (a sibling may have enrolled in the meantime) and adopt the credential if it is there; otherwise keep exit 78. Add a test. If this is not small, do not do it; write it as an open item in `docs/NOTES.md`.

### Step 5: redo the validation (everything below must really be run, in this order)

Record every command and its result. Stop and fix on the first failure unless it is the already-documented environment issue; do not edit tests to make them pass.

1. Environment: `go version` (must be 1.26.12 or newer), `docker version`, `docker compose version`, `git status` clean. If the Docker credential helper is broken, use an empty `DOCKER_CONFIG` for the run, not a change to my global config.
2. `make build`, `make lint`, `make licenses`, `make test` (race detector on), `make verify`. `govulncheck` and `staticcheck` must use the toolchain from step 1; if they cannot run, say so and mark them skipped.
3. `make nginx-test`.
4. `make test-integration` (real Postgres and OpenBao). Include the new K-4 integration test.
5. `make e2e-up`. If it fails with `image ... already exists`, run it once more and record that it needed a retry (known issue K-3 area); if it fails twice, diagnose, do not loop.
6. `make e2e`. Record the printed number of checks and any failure.
7. `make agent-image` and `make agent-smoke`. In addition, run one **long renewal soak** with the real agent against the real issuer and real Piko with `TOKEN_TTL` shortened by the test-only floor (for example 60 s) for at least 5 renewals, sending a request through the tunnel once per second the whole time. Report: renewals done, requests sent, non-2xx count. This is the test that would have caught K-4.
8. `TestRealPikoRenewalContinuity` (P-06) at least 3 times, once alone and twice in the full suite. Report each result. P-06 failed once before (1 of 720 requests got 502 during a renewal under parallel load, the residual race around `retire` in `agent/internal/tunnel/tunnel.go`). Do not hide a repeat; if it fails again, collect the logs and say whether it is the same race. Fixing that race is out of scope unless the fix is clearly local and safe; if you attempt it, put it in its own commit with its own test.
9. `make e2e-down` and confirm that nothing is left running (`docker ps`) and that no secret files are tracked (`git status`, check `deploy/compose/.generated/` is ignored).

### Report

Append a section "Validation run 2 (date, commit)" to `docs/NOTES.md` with: what was run, results table (command, result, count of tests or checks, duration), K-4 description and fix, the red-then-green evidence, the soak numbers, P-06 results, anything skipped, anything new found. Update `docs/PROGRESS.md`. Commit on the branch. Then give me a short summary in the chat. **Do not push.** Ask me whether to push the branch and open a PR.

### Do not

Do not change the issuer's cross-check of `X-Piko-Tenant-Id` or `X-Piko-Endpoint-Id`, the JWT profile, D-14 (no auth on the Piko proxy port in phase 1) or any Piko configuration other than what a failing check proves is wrong. Do not weaken or delete an existing test. Do not regenerate the design PDFs.
