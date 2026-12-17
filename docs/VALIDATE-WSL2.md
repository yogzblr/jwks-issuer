# Validating the build on WSL2 (Ubuntu)

Written after session 6 and partly out of date: sessions 7 and 8 are done since, the scenarios E-01 to E-23 exist, and the Go toolchain is now 1.26.12 (not 1.25.5 as below). The root `README.md` is the current setup guide. Still not built: `piko-ocsp` (session 9). This guide checks that what exists works on your machine. Run the stages in order; each one needs the one before it to pass.

## 1. Prerequisites

| Need | Check | Notes |
|---|---|---|
| WSL2 with Ubuntu 22.04 or 24.04 | `uname -r` shows `microsoft-standard-WSL2` | Run everything inside Ubuntu, not in PowerShell |
| Docker with Compose v2 | `docker compose version` | Docker Desktop with "WSL integration" turned on for your distro, or Docker Engine installed in Ubuntu. Use `docker compose`, not `docker-compose` |
| Docker works without sudo | `docker run --rm hello-world` | If "permission denied": `sudo usermod -aG docker $USER`, then close and reopen the terminal |
| Go 1.25.5 | `go version` | Required by every `go.mod`. A newer Go also works (it downloads the 1.25.5 toolchain) |
| gcc, git, make, python3, openssl, curl | `gcc --version` etc. | `gcc` is needed for `go test -race` |
| nginx | `nginx -v` | Only for `make nginx-test` |
| At least 8 GB for WSL2 | `free -h` | If lower, see "Build is killed or very slow" in section 6 |

```bash
sudo apt update
sudo apt install -y build-essential git make curl openssl python3 ca-certificates nginx

# Go 1.25.5 (skip if `go version` already shows it)
curl -LO https://go.dev/dl/go1.25.5.linux-amd64.tar.gz
sudo rm -rf /usr/local/go && sudo tar -C /usr/local -xzf go1.25.5.linux-amd64.tar.gz
echo 'export PATH=$PATH:/usr/local/go/bin:$HOME/go/bin' >> ~/.bashrc && . ~/.bashrc

go install honnef.co/go/tools/cmd/staticcheck@latest
go install golang.org/x/vuln/cmd/govulncheck@latest
```

## 2. Get the code (inside the Linux filesystem)

```bash
cd ~ && git clone https://github.com/yogzblr/jwks-issuer.git && cd jwks-issuer
git log --oneline | head -3
```

Do **not** clone under `/mnt/c/...`: builds are slow, file modes break (the compose scripts and the 0600 secrets), and Windows line endings can break the `.sh` files (the repo sets `eol=lf`, but a Windows git can still override it).

## 3. Stage A: no containers (about 5 to 10 minutes)

```bash
make verify          # gofmt, vet, staticcheck, go test -race for issuer, agent, test/e2e, licence gate, govulncheck
make licenses
make nginx-test      # edge config against stub backends
```

Expect `ci: ok`. Two things matter in the output:
- **`SKIPPED` lines.** `make verify` prints them and still exits 0. Read them. On WSL2 with normal internet `govulncheck` should run (it was skipped in the build sandbox).
- **Skipped tests.** Tests that need a real Piko binary skip unless `PIKO_BIN` is set. Build it once and export it:

```bash
git clone https://github.com/andydunstall/piko.git ~/piko-src
git -C ~/piko-src checkout 5582231
(cd ~/piko-src && go build -o ~/piko-5582231 .)
export PIKO_BIN=$HOME/piko-5582231
(cd agent && go test -race -count=1 -v ./... 2>&1 | grep -E "^(--- SKIP|SKIP|FAIL|ok)" | sort | uniq -c)
```

You want no `FAIL` and no skips about `PIKO_BIN`. A skip about the integration environment is expected until stage B.

## 4. Stage B: issuer integration tests (needs Docker)

```bash
make test-integration   # starts postgres and openbao on 127.0.0.1:15432 and :18200, then runs the issuer tests with -race
```

Expect all issuer packages to pass, with no `SKIPPED: integration environment not set`.

## 5. Stage C: the whole stack

```bash
make e2e-up       # builds Piko (pinned commit), issuer, agent images; starts postgres, openbao, issuer, lb, gateway-sim, edge, two Pikos...
make e2e          # smoke checks through the load balancer: expect every check to PASS and none to FAIL (`docs/NOTES.md` recorded 42 after session 4)
make agent-smoke  # agent image: non-root, read-only filesystem, no shell, tunnel to a real Piko with a static key
make e2e-down     # removes containers, volumes and generated certificates
```

The first `make e2e-up` downloads images and Go modules and takes 5 to 15 minutes. If it fails, do not run `e2e-down` yet; save the logs first:

```bash
cd deploy/compose
docker compose --env-file .env.example --env-file .generated/secrets.env ps -a
docker compose --env-file .env.example --env-file .generated/secrets.env logs --no-color > /tmp/compose.log
```

Published ports (all on 127.0.0.1): 18443 (load balancer), 18444 (issuer service listener), 19090 (issuer ops), 18000 and 18010 (Piko proxy ports for the `k8` and `agent` clusters), 18020 (static-key Piko for the agent smoke test), 15432 and 18200 (integration tests only). Free them first if something else uses them (`ss -ltnp | grep 18443`).

## 6. Typical WSL2 problems

| Symptom | Cause and fix |
|---|---|
| `permission denied` on `/var/run/docker.sock` | User not in the `docker` group (see section 1) |
| `docker: command not found` in Ubuntu | Docker Desktop: Settings, Resources, WSL integration, enable your distro |
| `\r: command not found` or `bad interpreter` in a script | Windows line endings. Re-clone inside WSL, or `git config core.autocrlf input` and `git checkout -- .` |
| Tests fail with expired or not-yet-valid tokens, or TLS "not yet valid" | The WSL2 clock drifted after Windows sleep. `sudo hwclock -s`, or `wsl --shutdown` from PowerShell and reopen |
| `go test -race` fails with `cgo` or `gcc` errors | `sudo apt install build-essential` |
| Docker Hub `429` on pull | The scripts retry through the AWS public mirror. If both fail, `docker login` or wait |
| Pulls or `go mod download` time out behind a corporate proxy | Set `HTTP_PROXY`/`HTTPS_PROXY` for Docker (Docker Desktop settings) and `GOPROXY`/`GOFLAGS=-mod=mod` as your network requires |
| `address already in use` | See the port list in section 5 |
| Build is killed or very slow | Out of memory. In Windows `%UserProfile%\.wslconfig` put `[wsl2]` then `memory=8GB`, `processors=4`, then `wsl --shutdown` |
| `govulncheck` reports `SKIPPED` | It cannot reach `vuln.go.dev` (network or proxy). Fix the network; do not treat the skip as a pass |

## 7. What passing means, and what it does not

Passing stages A to C means the code builds, the unit and integration tests pass, the stack starts, enrollment through the load balancer works, and Piko accepts the issued JWT. It does **not** show: the scenarios E-01 to E-23 (not written until session 7), a real Kubernetes cluster, the real load balancer's header names, Istio policies, or the NetworkPolicy on the proxy port. See "Known unverified items" in `docs/NOTES.md`.

## 8. Let Claude Code run this and fix what fails

Open Claude Code in the repo (in WSL) and give it the launcher line from `docs/prompts/05-validate-and-fix-prompt.md`. It runs the same stages, classifies each failure, fixes real defects with a test, and writes a report. It does not push.
