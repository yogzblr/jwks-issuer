# Prompt 10: revalidate v0.1.0 on WSL2 after the machine was repaired

Save as `docs/prompts/10-revalidate-v0.1.0-prompt.md`. Paste the section "Prompt" into Claude Code, started in the root of a clean clone of `github.com/yogzblr/jwks-issuer` on `main` (WSL2 Ubuntu, Docker running, `gcc`, `nginx`, `python3`, `curl`, `openssl`). Takes about 60 to 90 minutes, most of it waiting for images and the scenarios.

Why this exists: `v0.1.0` was last validated on this machine before its disk was repaired (an NTFS cross-link between the Ubuntu virtual disk and shadow copy storage damaged the ext4 filesystem and Docker's image store; both were repaired and Docker was reset from scratch). This run proves that the release still passes everything on the repaired machine, from a clean clone, using only what the README says. It is a validation run, not a development session.

## Prompt

You are validating release `v0.1.0` of the jwks-issuer repository. Read `CLAUDE.md`, `README.md`, `docs/PROGRESS.md`, `docs/RELEASE-v0.1.0.md`, and the sections "Validation run 4" and "Release v0.1.0" of `docs/NOTES.md` first. Obey `CLAUDE.md`: no secrets in commits, **do not push**, be honest in reports (say what you ran and what it showed; a skipped test is reported as skipped).

**Rules for this session**
- Change no product code unless a check fails for a reason in the code. If one does: reproduce it with a test that fails first (red), fix it, show it green, and put the fix in its own commit. Never edit a test to make it pass unless you can show the test is wrong, and say so.
- Do not loop. A failure that repeats twice is diagnosed, not retried a third time. Known and documented: the first `make e2e-up` can fail once with `image "docker.io/piko-compose/piko:5582231": already exists` (NOTES, open issue 1); one retry is allowed and must be recorded.
- Classify every failure as **code**, **test**, **documentation** or **environment**, with evidence. Environment problems are reported, not worked around silently.
- Use the task list. The last task is checking your own report against the command output.

### Step 0: environment and disk health (record every output)

1. `git status` (clean), `git rev-parse HEAD`, `git describe --tags` (expect `v0.1.0`, and `main` has no code change after it: `git diff v0.1.0 HEAD --stat` is empty).
2. `uname -r`, `go version` (the modules need 1.26.12; a newer or older Go that downloads the toolchain is fine, say which ran), `docker version`, `docker compose version`, `free -h`, `df -h /`, `date` (the WSL2 clock steps back now and then; if it is off by more than a few seconds, say so before the token tests).
3. Filesystem health, because this machine had corruption: `findmnt -no SOURCE /`, then `sudo tune2fs -l <that device> | grep -i -e state -e 'error'` (expect `clean`, no error count; if `sudo` is not available, say it was not run), and `sudo dmesg | grep -i -e ext4 -e 'i/o error' | tail -20`.
4. `docker run --rm hello-world`. If image pulls fail with `exec format error` or a `desktop.exe` credential helper, use the README fix (an empty JSON object in `~/.docker/config.json`) and record that you did.
5. Install the tools the README lists: `staticcheck`, `govulncheck`, and a Piko binary at the pinned commit (`git clone https://github.com/andydunstall/piko.git ~/piko-src && git -C ~/piko-src checkout 5582231 && (cd ~/piko-src && go build -o ~/piko-5582231 .)`; then `export PIKO_BIN=$HOME/piko-5582231`). Do this by following the README, and write down any step in the README that is wrong or missing.

### Step 1: static checks and unit tests

`make build`, `make lint`, `make licenses`, `make test`, `make verify`. `staticcheck` and `govulncheck` must really run; if either cannot (for example `vuln.go.dev` is unreachable), mark that part **skipped**, not passed.

### Step 2: the agent against a real Piko

1. `cd agent && go test -race -count=1 -v ./...` with `PIKO_BIN` set. Report passes, failures and skips by number; the real-Piko tests must not be skipped (`TestRealPiko*`, seven of them).
2. Flake check: `TestRealPikoCertReloadWhileTunnelUp` with `-count=30`, and `TestRealPikoRenewalContinuity` with `-count=5` (it takes about 36 s each; the log line `P-06:` gives requests and failures). A failure here is a finding even if a rerun passes.

### Step 3: the stack, from scratch, following only the README

1. In a **new, empty directory**, `git clone` the repository again and follow the README "Quick start" literally: `make e2e-up || make e2e-up`, `make e2e`, `make e2e-down`. Do not use anything from the first clone (generated files, built images from earlier runs are fine, the Docker store was reset on this machine anyway). If you have to deviate from the README, record exactly where and why.
2. The shell part must end with `check: all passed`, the Go part with `ok`. Copy `test/e2e/.results/e2e-results.md` into your report. Expect 38 shell checks and 23 scenarios; if the numbers differ, say so and find out why.
3. Run the whole sequence (`make e2e-down && make e2e-up && make e2e`) **a second time** from the same clone. Two clean runs in a row are required. Compare the measured values (E-02 requests and gaps, E-07 and E-11 times) with "Validation run 4" in `docs/NOTES.md` and mention any that moved by more than 50 %.

### Step 4: the remaining targets

In this order, each from a stack state the README allows:
1. `make e2e-down`, then `make nginx-test` (needs the stack down, both use port 19090).
2. `make test-integration` (real PostgreSQL and OpenBao). Report the count of tests that ran and that none skipped.
3. `make agent-smoke`.
4. `make e2e-down && make e2e-up`, then `deploy/compose/scripts/agent-renewal.sh 10`: 10 renewals, 0 non-2xx, 0 renewal failures expected.
5. `make e2e-down` at the end; confirm `docker ps -a` shows no `piko-e2e` containers left.

### Step 5: disk health again

Repeat Step 0 point 3 (`tune2fs` state, `dmesg` for ext4 and I/O errors). **Any new ext4 or I/O error line, or a filesystem state other than `clean`, is the most important finding of this run**: stop the validation there, report it first, and do not continue writing large amounts of data.

### Step 6: the report and the commit

Create a branch `docs/validation-run-5`. Add a section `## Validation run 5 (<date>, WSL2 Ubuntu after disk repair, tag v0.1.0)` to `docs/NOTES.md` with: environment (kernel, Go, Docker, Piko commit), a table of every command with its result and duration, the scenario results table, what was skipped and why, every deviation from the README, every failure with its classification, and the two disk-health readings. Add one row to `docs/PROGRESS.md`. If the README or `docs/VALIDATE-WSL2.md` was wrong, fix it in a separate commit and mention it. Commit; **do not push**.

Final answer, short: pass or fail per step, the numbers (shell checks, scenarios, agent tests with skips), anything skipped, anything that deviated from the README, and the two disk-health readings. Nothing in the answer may be a claim you did not see in command output.
