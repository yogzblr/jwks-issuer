# jwks-issuer

Per-agent JWT authorization for [Piko](https://github.com/andydunstall/piko) reverse tunnels, behind mTLS. Each agent holds a client certificate and a long-lived credential, and trades them for a short-lived ES256 token. An internal **issuer** decides everything: it enrolls agents against a certificate registry, signs tokens through OpenBao Transit and publishes the JWKS that Piko validates them with. Piko itself is **unmodified** (pinned commit `5582231`), so it only checks what a standard JWT can say: signature, issuer, audience, expiry and the endpoints the token may use.

## Standing assumptions (phase 1)

- The Istio gateway is a **pass-through**; the issuer decides everything.
- There is **no mTLS between NGINX and the gateway**. The agent's credential crosses that hop in clear; it is accepted on trusted networks only.
- **The Piko proxy port (8000) has no token authentication** (decision D-14). It is protected by a Kubernetes NetworkPolicy and an Istio DENY policy only. Without them, anyone who can reach port 8000 can use every tunnel.

## Architecture

```mermaid
flowchart LR
  A[agent piko-tunnel] -->|optional forward proxy| LB[load balancer<br/>terminates mTLS]
  LB --> N[NGINX<br/>revocation check]
  N -->|/proxy/cluster/v1/token and /v1/enroll| G[Istio gateway]
  G --> I[issuer]
  N -->|/proxy/cluster/ tunnel| P[Piko server]
  P -->|JWKS| I
  I --> O[OpenBao Transit]
  I --> DB[PostgreSQL]
  C[internal callers] -->|port 8000, no token, D-14| P
```

The agent uses one base URL per cluster (for example `https://piko.example.com/proxy/k8`) for both its tunnel and its token calls. In the compose stack, `gateway-sim` (an NGINX) stands in for the Istio gateway and `ocsp-stub` stands in for the revocation service.

## Repository layout

| Path | Contents |
|---|---|
| `issuer/` | The issuer service (Go), its database migrations, OpenBao policies, Piko values and Dockerfile |
| `agent/` | The `piko-tunnel` agent (Go), its Dockerfile and deployment examples |
| `test/e2e/` | End-to-end scenarios E-01 to E-23 and the small helper programs the compose stack runs |
| `deploy/compose/` | The test stack: compose file, scripts, NGINX and Piko configuration |
| `config/` | NGINX, Istio and Kubernetes configuration for the edge; see [config/README.md](config/README.md) |
| `scripts/` | CI entry point and licence gate |
| `docs/` | Design, decisions, notes, prompts; see [docs/README.md](docs/README.md) |

## Prerequisites

Tested on WSL2 Ubuntu 22.04 (x86-64). The versions are the ones used in the last run.

| Need | Version used | Check |
|---|---|---|
| Docker Engine | 29.1.3 | `docker version` works **without sudo** |
| Docker Compose v2 | 2.40.3 | `docker compose version` (not the old `docker-compose`). Ubuntu: `sudo apt install docker-compose-v2` |
| Go | 1.26.12 | `go version`. An older Go with toolchain support (1.21 or newer; 1.26.6 was tried) downloads 1.26.12 by itself. Needed on the host, not only in containers |
| Python | 3.10.12 (standard library only) | `python3 --version` |
| `make`, `git`, `openssl`, `curl` | distribution packages | |
| Network | | GitHub, the Go module proxy and Docker Hub (image pulls fall back to `public.ecr.aws`) |
| Free ports on 127.0.0.1 | | 18000, 18010, 18443, 18444, 19090 (and 18020, 19100 for the agent scripts) |
| Free Docker subnet | | `172.30.77.0/24` |

Optional:

- `gcc`, for `go test -race` (`make test`, `make verify`, `make test-integration`).
- `nginx`, for `make nginx-test` only.
- `staticcheck` (2026.2.2 used) and `govulncheck`; `make lint` and `make verify` print `SKIPPED` without them. Install them:

```bash
go install honnef.co/go/tools/cmd/staticcheck@latest
go install golang.org/x/vuln/cmd/govulncheck@latest
export PATH="$(go env GOPATH)/bin:$PATH"
```

- A Piko binary, only for the agent's real-Piko tests (they skip without `PIKO_BIN`). The compose stack builds its own Piko image from source and does not need it.

```bash
git clone https://github.com/andydunstall/piko.git ~/piko-src
git -C ~/piko-src checkout 5582231
(cd ~/piko-src && go build -o ~/piko-5582231 .)
export PIKO_BIN=$HOME/piko-5582231
```

## Quick start

```bash
git clone https://github.com/yogzblr/jwks-issuer.git
cd jwks-issuer
mkdir -p deploy/compose/.generated/issuer-secrets
make e2e-up || make e2e-up
make e2e
make e2e-down
```

Two lines there work around known problems (details in [docs/NOTES.md](docs/NOTES.md)):

- `mkdir` must come before the first `make e2e-up`. Without it the script creates that folder readable only by you, and the issuer container stays unhealthy.
- The first image build can fail with `image "docker.io/piko-compose/piko:5582231": already exists`; the second `make e2e-up` gets past it.

What the targets do:

- `make e2e-up` generates test certificates and passwords under `deploy/compose/.generated/`, clones Piko at the pinned commit, builds the images, starts the stack and waits until it is healthy.
- `make e2e` builds the agent image, runs the shell checks, then the scenarios E-01 to E-23. The scenarios take about 8 minutes. The results table is written to `test/e2e/.results/e2e-results.md`. It passes when the shell part ends with `check: all passed` and the Go part ends with `ok`.
- `make e2e-down` removes containers, networks, volumes and the test certificates. Generated passwords and the Piko source copy are kept.

If something goes wrong:

| Symptom | What to do |
|---|---|
| `make e2e-up`: `image "docker.io/piko-compose/piko:5582231": already exists` | Run `make e2e-up` again. Seen with Docker 29 and the containerd image store, where two services build the same tag at once |
| The issuer stays `unhealthy` and its log says `database password file: permission denied` | `chmod 755 deploy/compose/.generated/issuer-secrets`, then `make e2e-up` |
| Image pulls fail with `exec format error` or a `desktop.exe` credential helper (WSL2) | `~/.docker/config.json` names a Windows helper; replace the file's content with `{}` |
| `link: main: reference to nonexistent package ...` from `go test` | A bad entry in the Go build cache: `go clean -cache` |
| Token or key tests off by a second or two | The WSL2 clock steps back now and then; `wsl --shutdown` from Windows resets it |

## Make targets

| Target | What it does | Needs |
|---|---|---|
| `make build` | Builds `bin/piko-issuer` and `bin/piko-tunnel` | Go |
| `make test` | Unit tests with `-race` in all three modules; starts no containers | Go, gcc |
| `make lint` | `gofmt`, `go vet`, `staticcheck`, including the `e2e` and `stress` build tags | Go |
| `make licenses` | Fails on a dependency licence outside the policy | Go, Python |
| `make verify` | `scripts/ci.sh`: format, vet, staticcheck, race tests, licences, `govulncheck` | Go, gcc |
| `make e2e-up`, `make e2e`, `make e2e-down` | The compose stack, see above | Docker |
| `make test-integration` | Issuer integration tests against the compose PostgreSQL and OpenBao (leaves them running; `make e2e-down` removes them) | Docker, gcc |
| `make agent-image` | Builds the agent image `piko-compose/agent:dev` | Docker |
| `make agent-smoke` | Starts the `agents` profile (static token mode) and checks the image and one request | Docker |
| `make nginx-test` | Behavior test of `config/nginx/piko-edge.conf`; run it with the stack **down** (both use port 19090) | nginx |

## Running the agent against the compose stack by hand

This enrolls the test agent `agent-a` (tenant `payments`) and forwards a request to the `echo` service. Use a freshly started stack: `make e2e` leaves agents enrolled, and a certificate can enroll only once.

```bash
make e2e-down
make e2e-up
make agent-image
```

Prepare the certificate folder and a one-time enrollment key (the service API needs its own client certificate):

```bash
C=deploy/compose/.generated/certs
D=$(mktemp -d)
mkdir $D/mtls $D/enroll
cp $C/agent-a.pem $D/mtls/tls.crt
cp $C/agent-a.key $D/mtls/tls.key
cp $C/piko-test-ca.pem $D/mtls/ca.crt
curl -sS --cacert $C/piko-service-ca.pem --cert $C/svc-enroll.pem --key $C/svc-enroll.key -H 'Content-Type: application/json' -d '{"tenant_id":"payments","cluster":"k8"}' https://localhost:18444/internal/v1/enrollment-tokens | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"], end="")' > $D/enroll/key
chmod -R a+rX $D
```

Start the agent (the files in `$D` are throwaway test keys):

```bash
docker run -d --name piko-demo-agent --network piko-e2e_piko-net --read-only --tmpfs /var/lib/piko-tunnel:uid=65532,gid=65532,mode=0700 -v $D/mtls:/mtls:ro -v $D/enroll:/enroll:ro piko-compose/agent:dev --piko-url=https://lb:8443/proxy/k8 --tls-server-name=lb --tenant-id=piko-jwt --endpoint-id=orders-api --endpoint-url=http://echo:9000 --mtls=true --mtls-dir=/mtls --enrollment-token-file=/enroll/key --drain-timeout=5s
```

Send a request through the tunnel and look at the agent's log:

```bash
sleep 5
curl -sS -i -H 'x-piko-endpoint: orders-api' http://127.0.0.1:18000/hello
docker logs piko-demo-agent
```

Expect `200`. Clean up:

```bash
docker rm -f piko-demo-agent
rm -rf $D
make e2e-down
```

## Configuration

- Issuer: [issuer/docs/config.md](issuer/docs/config.md), [runbook](issuer/docs/runbook.md), API: [edge](issuer/docs/openapi-edge.yaml), [service](issuer/docs/openapi-service.yaml).
- Agent: [agent/docs/README.md](agent/docs/README.md), [runbook](agent/docs/runbook.md).
- Edge (load balancer, NGINX, Istio, Piko proxy port): [config/README.md](config/README.md).

## Security notes

- Never committed: keys, certificates, tokens, `.env` files and `deploy/compose/.generated/`.
- The compose stack uses **test-only values**: a 20 s token lifetime (production 600 s), a 10 s JWKS cache, short enrollment and credential grace times, low rate limits, and an OpenBao that unseals itself from a key kept in a volume. Do not copy them into production.
- Revoking an agent takes effect at its next renewal, so at most one token lifetime later (10 minutes at 600 s). A revoked certificate is refused at NGINX at once for new connections, but an open tunnel lives until its token expires.
- Callers of a tunnel must treat a `502 upstream unreachable` as retryable: a few requests can be lost when the agent replaces its session at renewal (finding K-5).

## Status

**Phase 1, not production ready.** What remains is listed in [docs/RELEASE-v0.1.0.md](docs/RELEASE-v0.1.0.md).

- **Built:** the issuer, the agent, the compose test stack, edge configuration files, and end-to-end scenarios E-01 to E-23.
- **Tested:** in docker-compose with real OpenBao, PostgreSQL, NGINX and Piko, and with unit and integration tests.
- **Not tested:** a real Kubernetes cluster, Istio, the NetworkPolicy, a real load balancer, the Kubernetes Secret credential store against a real API server.
- **Not built:** the OCSP status service (`ocsp-stub` stands in), the issuer Helm chart, image signing and SBOM.

More: [progress](docs/PROGRESS.md), [notes and findings](docs/NOTES.md), [decisions](docs/DECISIONS.md), [design](docs/design/) and [its differences from the code](docs/design/DIVERGENCES.md), [build prompts](docs/prompts/).

## Licence

Apache-2.0 (see [LICENSE](LICENSE)). Dependencies: Apache-2.0, MIT, BSD and ISC only, with one documented exception (`yamux`, MPL-2.0, in `agent/` only, decision D-10, legal sign-off still open).
