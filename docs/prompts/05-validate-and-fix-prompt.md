# Prompt 5: validate the build on this machine, then fix what fails

For Claude Code running **inside WSL2 Ubuntu** (or any Linux with Docker), in a clone of `yogzblr/jwks-issuer` on the Linux filesystem. It runs the checks of `docs/VALIDATE-WSL2.md`, finds out why anything fails, fixes real defects with tests, and reports. It does not build new features (the scenarios E-01 to E-23 are session 7 of `docs/prompts/00-master-build-prompt.md`).

**Launcher line (paste this):**

> Read `CLAUDE.md`, `docs/PROGRESS.md`, `docs/NOTES.md`, `docs/VALIDATE-WSL2.md` and `docs/prompts/05-validate-and-fix-prompt.md`. Run the validation exactly as described there, fix what the rules allow, then stop and report.

---

## Role and rules

You validate and repair what sessions 0 to 6 built. Everything in `CLAUDE.md` applies. In addition:

1. **Work on a branch** `fix/validation-<date>` from `main`. Commit small, one cause per commit, with the commit trailers the repo already uses. **Do not push** unless the person says so in this session.
2. **Never make a check pass by weakening it.** Do not delete, skip, loosen or re-tolerance a test, remove a security control (the header contract, `X-Client-Verify`, the registry gate, fail-closed behavior, no-store headers, secret redaction), or raise a timeout to hide a race. A test may be changed only when the test is wrong, and then the commit message says why and what the test now checks that it did not before.
3. **Piko's source is never modified.** Compose builds it at commit `5582231`; configuration may change, source may not.
4. **Licences:** Apache-2.0, MIT, BSD-2/3 or ISC only (yamux MPL-2.0 only in `agent/`, D-10). Run `make licenses` after any dependency change. Keep dependency changes to the minimum needed.
5. **No secrets in git:** nothing under `deploy/compose/.generated/`, no keys, tokens, `.env`.
6. **Report honestly:** what you ran, what it printed, what you changed. A skipped check is reported as skipped, never as passed. If you could not run something, say so and why.
7. **Do not invent behavior.** Where the design is silent, follow `docs/DECISIONS.md` and the prompts in `docs/prompts/`; if still unclear, record the question in `docs/NOTES.md` under `## Validation run` and leave the code alone.
8. **Limit retries.** For one failure, at most three fix attempts. Then stop work on it and report the evidence (command, output, hypotheses tried).
9. Run long commands in the foreground with a long timeout, or in the background with their output going to a file in `/tmp`; read the file. Do not poll in a tight loop.
10. Stop only processes and containers you started. `make e2e-down` deletes the generated certificates and volumes: run it only at the very end, after the logs you need are saved under `/tmp/validation/`.

## Stage 0: the environment

Create `/tmp/validation/` and record in `/tmp/validation/00-env.txt`: `uname -a`, `cat /etc/os-release`, `go version`, `docker version`, `docker compose version`, `git rev-parse HEAD`, `nproc`, `free -h`, `df -h .`, `pwd`, `date -u`.

Then check, and fix by installing or reporting (not by changing code):

- Inside WSL2: `uname -r` should contain `microsoft`. If not WSL2, continue and say so.
- The repo is not under `/mnt/<drive>`. If it is, stop and tell the person to clone into the Linux home (slow builds and broken file modes make results meaningless).
- Tools from `docs/VALIDATE-WSL2.md` section 1 exist: Go 1.25.5 or newer, gcc, git, make, python3, openssl, curl, nginx, `staticcheck`, `govulncheck`, Docker with Compose v2 working without sudo. Install what is missing if you can (`apt`, `go install`); if a step needs the person (Docker Desktop integration, `docker` group), say exactly what to do and stop that stage.
- Clock sanity: `date -u` against `curl -sI https://github.com | grep -i '^date:'`; a difference over 5 seconds is reported (it breaks JWT and TLS tests).
- Build the real Piko binary: clone `https://github.com/andydunstall/piko.git` to `/tmp/validation/piko-src`, check out `5582231`, `go build -o /tmp/validation/piko .`, and `export PIKO_BIN=/tmp/validation/piko` for every later stage. Confirm `git -C /tmp/validation/piko-src status --porcelain` is empty.

## Stage A: no containers

Run, saving full output to `/tmp/validation/A-*.log`:

1. `make verify`. Then list every `SKIPPED` line and every skipped test:
   `cd <module> && go test -race -count=1 -v ./... 2>&1 | grep -E '^\s*--- (SKIP|FAIL)'` for `issuer`, `agent`, `test/e2e`. For each skip, say whether it is expected (integration environment not set: expected until stage B; `PIKO_BIN`: must **not** skip now; network: investigate). `govulncheck` must actually run here; if it prints findings, go to "Findings from govulncheck" below.
2. `make licenses`.
3. `make nginx-test`.
4. Flakiness check: run `go test -race -count=3 ./...` in `agent` and `issuer` (the latter without the integration environment). A test that fails once in three is a defect to fix (usually a race or a timing assumption in the code, not a reason to widen a timeout).

## Stage B: integration

`make test-integration`. It must pass with no `SKIPPED: integration environment not set`. Also run it twice in a row (the second run must pass without manual cleanup).

## Stage C: the stack

1. `make e2e-up`. If it fails, save `docker compose ps -a` and `logs --no-color` to `/tmp/validation/C-compose.log` before doing anything else.
2. `make e2e`: every check must pass, none skipped. Record the count.
3. `make agent-smoke`.
4. **JWT mode agent against the compose Piko servers** (the part session 6 could not do, see `docs/NOTES.md` "Session 6", finding 1): start the agent in JWT mode against the compose stack the way session 7 will (enroll with a key created through the issuer service API for a seeded, registered certificate; `--tenant-id piko-jwt`; Piko `k8`). Expectation from the design: the tunnel comes up and a request through the Piko proxy port reaches the echo service. If Piko answers `401 unknown tenant`, that is **known issue K-1** below.

## Known issues to confirm and fix

**K-1: Piko `upstream.tenants`.** Session 6 found that Piko at `5582231` refuses an agent that sends `x-piko-tenant-id` unless the id is listed under `upstream.tenants`. `deploy/compose/piko/server-k8.yaml` and `server-agent.yaml` use `upstream.auth`. Confirm with the real stack (step C4), and if confirmed:
- Change both compose Piko configs to `upstream.tenants: [{id: piko-jwt, auth: {...same jwks block...}}]`. Keep `proxy` without `auth` (D-14) and keep the per-cluster `audience`.
- Make the same change in `issuer/deploy/piko/values-auth-k8.yaml` and `values-auth-agent.yaml`, and in the Piko configuration shown in `docs/design/` and `config/` **only if** they show the old form (do not regenerate the PDFs; list them in `docs/design/DIVERGENCES.md` instead).
- Add a check to `deploy/compose/scripts/check.sh` or a Go test under `test/e2e/` that fails if the agent cannot connect with the tenant id, so this cannot regress.
- Record the change in `docs/NOTES.md`.

**K-2: Findings from govulncheck.** If `govulncheck` reports a reachable vulnerability, update only the affected module to the fixed version (`go get <mod>@<fixed>` then `go mod tidy`), rerun `make verify` and `make licenses`, and record each finding and fix. A vulnerability in the standard library is fixed by the Go toolchain version in `go.mod` and the Dockerfiles together; report instead of changing the pinned `1.25.5` if a newer patch exists, and let the person decide.

**K-3: Images not pinned by digest.** Report which base images in `issuer/Dockerfile`, `agent/Dockerfile`, `test/e2e/Dockerfile` and `deploy/compose/.env.example` are pinned by tag only, with the current digests (`docker buildx imagetools inspect <image>`). Do not change them in this run unless the person asks.

## Triage and fixing

For every failure, in this order:

1. **Capture:** the command, the exit code, the last 40 lines of output, and the relevant container logs.
2. **Classify** into exactly one of:
   - **Environment** (WSL2, Docker, network, clock, ports, memory, line endings, missing tool): fix the environment if you can, otherwise tell the person the exact command. Add the symptom and fix to the table in `docs/VALIDATE-WSL2.md` section 6 if it is not there.
   - **Defect in the code**: write or find the test that fails for this reason first (a unit test where possible, else a check in `check.sh`), watch it fail, make the smallest fix, watch it pass, then rerun the stage and `make verify`.
   - **Defect in a test or script**: fix it, and say in the commit why the old check was wrong.
   - **Gap in the design or an open decision**: do not guess. Record it in `docs/NOTES.md` and move on.
3. **After each fix** rerun the affected stage from its start. Do not move to a later stage while an earlier one fails.
4. **Security-relevant failures** (anything touching the header contract, the registry, enrollment, token binding, redaction, no-store, or fail-closed behavior) get a regression test even if the fix is one line, and the commit message names the control.

## Finish

1. Run `make e2e-down` last, after copying logs to `/tmp/validation/`.
2. Write the report into `docs/NOTES.md` under `## Validation run (<date>, <machine>)`:
   - a table: stage, command, result (pass, fail, skipped, fixed), and counts (tests, checks);
   - each failure: symptom, class, root cause, fix commit, regression test;
   - everything skipped and why;
   - open items (including K-3, anything you could not run, anything blocked on the person).
3. Update `docs/PROGRESS.md` only under "Blocked items" if something blocks session 7. Do not tick or change any session status.
4. Final message to the person: the table, the commits, the open items, and the sentence "Not pushed." Do not claim the scenarios E-01 to E-23 are validated; they are not written yet.
