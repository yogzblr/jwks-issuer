# Prompt 07: find and fix the listener-handoff race (P-04 and P-06 flakes)

Save as `docs/prompts/07-fix-handoff-race-prompt.md`. Paste the section "Prompt" into Claude Code, started in the root of a clean clone of `github.com/yogzblr/jwks-issuer` on `main` (WSL2 Ubuntu, Docker running).

## Prompt

You are working in the jwks-issuer repository on `main`. Read `CLAUDE.md`, `docs/PROGRESS.md`, `docs/NOTES.md` (sections "Validation run", "Finding K-4", "Validation run 2", and the session 6 notes on listener handoff, measurement 2 "GoAway costs one request per renewal") and the code in `agent/internal/tunnel/tunnel.go` (`connect`, `retire`, `drop`, `genConn`, `feed`, the `expiry` timer, `handleEnd`). Obey `CLAUDE.md`: Piko (commit `5582231`) is never modified, licences stay Apache-2.0/MIT/BSD/ISC, no secrets in git, **do not push** and do not open a PR unless I say so in this session, report honestly (a skipped or flaky test is reported as such, never quietly retried until green).

### Problem

Two real-Piko tests in `agent/internal/tunnel/piko_test.go` are flaky:
- **P-06** `TestRealPikoRenewalContinuity`: failed once, 1 request of 720 got `502` during a renewal (before the busy-from-accept change); not seen since in 3 runs.
- **P-04** `TestRealPikoCertReloadWhileTunnelUp` (token lifetime 3 s, so a renewal about every 1.5 s, one request every 50 ms): about 3 failures in 30 isolated runs, also 1 in 30 on an older commit. Logs only show state Ready then Stopped.

Both are the same family: a request fails with `502 upstream unreachable` around a handoff, when the agent retires the previous listener after a renewal. Known facts (NOTES, measured): after a GoAway Piko only notices the session is gone when it next dials it, and does not retry that request, so GoAway at handoff loses one request per renewal; the current code therefore closes an idle old session instead (`retire` polls `busy`, two idle looks 25 ms apart, then `drop` calls `g.ln.Shutdown()`); Piko itself disconnects an upstream at the token's `exp`; the old token is still valid until `exp`.

### Hypotheses to test (do not assume; measure)

H1. A request that Piko has already routed to the old session, but whose stream has not been accepted by the agent yet, is invisible to the `busy` counter (busy is set on Accept). Closing the session in that window kills the request. This window cannot be closed by looking at `busy` alone, however long the idle period is, because Piko keeps choosing the old session for as long as it is registered.
H2. `drop` calls `Shutdown()`. Check in the SDK source (module cache, version in `agent/go.mod`) what `Shutdown()` does compared with `Close()`: if it sends GoAway first, the retire path contradicts its own comment and reintroduces the measured 502.
H3. The `expiry` timer closes the listener at `exp` from our side. If it fires at the same moment as Piko's own close at `exp`, or just before, the agent's own close can race with a request just like H1.
H4. P-04 specifically may have a second cause (the TLS reload path, the token client's connection use, the test's own client). Do not assume it is H1.

### Candidate fix to evaluate first (A: let Piko end the old session)

Do not close the old session ourselves in the normal case. Keep it accepting and serving until Piko ends it at the old token's `exp` (a close that Piko itself initiates, so Piko removes the session from its registry before or while closing, with no dial in flight to a session it already knows is gone). Consequences to handle:
- the `expiry` timer must fire after `exp` plus a margin (for example 2 s), only as a safety net;
- when Piko closes the old session, the SDK listener may try to reconnect with the expired token and get a non-retryable 401; `handleEnd` already treats the end of a retired listener as normal, keep that, and make sure it never counts towards the "three 401s exit 78" rule and never mints a token;
- with the renewal fraction used in production (renew after about half of the lifetime) at most about two sessions are open at once; check what happens with a small fraction or a very short lifetime and put a hard cap on the number of retired-but-open sessions (close the oldest idle one beyond the cap, and say so in the log);
- the drain timeout and the graceful-stop path (`stop`) must still behave: on stop, GoAway or close every session as before.
Candidate B (only if A fails measurably): keep the idle-close, but add a quiet period measured from the moment the new session is Ready, longer than the worst observed agent-to-Piko stream-open latency, and report honestly that this reduces the probability and does not remove it.
Do not use GoAway for the handoff. Do not modify Piko. Do not add retries that replay a request (the agent does not own the request).

### Work order

Branch `fix/handoff-race` from `main`. Use the task list; small commits.

1. **Make the failure reproducible and observable first.** Add a stress harness in the tunnel package tests (build-tagged or env-gated, not part of the default `make test`), for example `TestRealPikoHandoffStress`: very short token lifetime (1 to 2 s if the test issuer allows it, minimum lifetime allowed by the test stub), renewal fraction 0.5, `GOMAXPROCS=2`, 8 concurrent clients sending as fast as possible for 60 s, with a background CPU load, `-race` on. On every failed request record: timestamp, status, response body, which listener generations existed, the time since the last `drop`, the time since the new listener became Ready, and whether the failed request's stream ever reached the agent (add a debug counter or log at Accept). Run it on current `main` at least 5 times and report the failure rate (failed requests per renewal). This is the red baseline. If you cannot reproduce at all, say so and escalate the load; do not proceed to a fix you cannot measure.
2. **Decide the root cause from evidence.** Tell me which of H1 to H4 the logs support (a failed request whose stream never reached the agent supports H1; a failure right after `Shutdown()` supports H2). Quote the SDK's `Shutdown()` behaviour from the source with file and line.
3. **Implement candidate A** (or B if A fails), with the smallest change in `tunnel.go`. Keep `retire`/`drop` readable; update their comments, which must match what the code does.
4. **Prove it.** Run the stress harness 10 times with the fix: required result is zero failed requests in every run and at least 30 renewals per run. Then run P-04 and P-06 each 50 times in isolation (`-count=50`, `-race`) and once each inside the full agent suite with `PIKO_BIN` set. Required: 0 failures. If any failure remains, keep its logs, say what it is, and do not claim the flake fixed.
5. **Regression guards.** Add a deterministic unit test (fake listener, no real Piko) that fails on the old behaviour: the retired session is not closed by the manager before the old token's `exp` plus margin while it is idle; it stays serving requests; the cap on retired sessions works; `stop` still closes everything. Keep all existing P tests; do not weaken or delete any.
6. **Run the full validation again, in this order, and report each result:** `make build`, `make lint`, `make licenses`, `make test` (race), `make verify`, `make test-integration`, `make e2e-up`, `make e2e`, `make agent-image`, `make agent-smoke`, `deploy/compose/scripts/agent-renewal.sh 10`, `make e2e-down`, then `make nginx-test` with the stack down. Check `git status` for untracked secrets and that `deploy/compose/.generated/` is ignored.
7. **Docs.** Append "Finding K-5: listener handoff race" and "Validation run 3" to `docs/NOTES.md` (red baseline rate, root cause with evidence, fix, 10 stress runs, 50 x P-04, 50 x P-06, full results table, anything skipped). Update `docs/PROGRESS.md`. Also fix these stale items from the last review: `PROGRESS.md` and `NOTES.md` still say "not pushed" for K-4 (it is merged), the NOTES "Base" paragraph of Validation run 2 says `main` lacks the validation section (no longer true), and `config/README.md` line about `X-Piko-Tenant-Id` / `X-Piko-Endpoint-Id` must say the agent never sends `X-Piko-Tenant-Id` and may send only `X-Piko-Endpoint-Id`.
8. Commit on the branch. Give me a short summary in the chat. **Do not push.** Ask me whether to push the branch and open a PR.

### Do not

Do not modify Piko or its configuration, do not change the JWT profile, the issuer, D-14, or the token TTL defaults, do not add request replay or retries in the agent, do not increase timeouts or sleeps in tests to hide a race, do not mark a test as skipped to get green, and do not regenerate the design PDFs.
