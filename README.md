# jwks-issuer

Per-agent JWT authorization for [Piko](https://github.com/andydunstall/piko) reverse tunnels, behind mTLS.

An internal **issuer** signs short-lived ES256 tokens (through OpenBao Transit) and publishes a JWKS that unmodified Piko servers use to validate them. A small **agent** (`piko-tunnel`) holds a client certificate and a long-lived credential, renews its own 10-minute token, and opens Piko tunnels. The edge (load balancer, NGINX, OCSP service, Istio gateway) authenticates the certificate and routes by path.

> **Status (2026-12-14): design and specifications complete; code not yet built.** The repository holds the architecture, build prompts and edge configuration. The build runs in sessions described in `docs/prompts/00-master-build-prompt.md`.

## How it fits

```
agent -> optional proxy -> load balancer (terminates mTLS) -> NGINX :8081 (OCSP check, path routing)
   /proxy/<cluster>/                 -> Piko server (validates JWT) -- JWKS --> issuer
   /proxy/<cluster>/v1/token|enroll  -> Istio ingress gateway --------------> issuer (edge :8080)
```

![Topology](docs/design/piko-topology.jpg)

| Property | Design |
|---|---|
| Who (authentication) | mTLS at the load balancer; NGINX asks an OCSP service about issuer and serial on every request |
| What (authorization) | JWT validated by Piko: signature (JWKS), `iss`, `aud` (one per cluster), `exp`, `piko.endpoints` |
| Revocation | At the next renewal, at most one token lifetime (600 s, cap 900 s); certificate revocation within seconds at NGINX |
| Signing | ES256, key in OpenBao Transit (non-exportable) |
| Piko proxy port | No token authentication in phase 1 (D-14); NetworkPolicy and Istio DENY policy are required |

## Repository map

| Path | Contents |
|---|---|
| `docs/design/` | Architecture and security design (PDF, v3.1), edge configuration guide (PDF), topology diagram (SVG, JPG) |
| `docs/presentations/` | Review deck (PPTX) |
| `docs/DECISIONS.md` | Decision register D-1 to D-14 |
| `docs/prompts/` | **Master multi-session build prompt (`00-...`)** and the four specification prompts: Kubernetes manager, `piko-tunnel` agent, `piko-issuer`, `piko-ocsp` |
| `docs/PROGRESS.md`, `docs/NOTES.md` | Build status and the running record of findings and results |
| `config/` | NGINX (with a behavioral test), Istio and Kubernetes policy files for the edge |
| `issuer/`, `agent/`, `test/e2e/`, `deploy/compose/` | Created by the build sessions |

## Building it

Install Docker and Claude Code, clone the repository, and run the sessions in order from the repository root. Each session starts with:

> Read `CLAUDE.md`, `docs/PROGRESS.md` and `docs/prompts/00-master-build-prompt.md`. Run **SESSION n** only, exactly as described there, then stop.

Sessions 1-4 (issuer) and 5-6 (agent) can run in parallel after session 0. Session 7 runs the end-to-end scenarios in docker-compose with OpenBao, PostgreSQL and real Piko servers.

## Licence

Apache-2.0 (see `LICENSE`). Dependency policy: Apache-2.0, MIT, BSD, ISC only; one documented exception (`yamux`, MPL-2.0, agent only, decision D-10).
