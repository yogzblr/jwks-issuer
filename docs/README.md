# Documentation index

| Document | Purpose |
|---|---|
| `design/Piko-JWKS-Architecture-and-Security-Design.pdf` | Architecture, security design, threat model, evaluation, decisions (34 pages) |
| `design/Piko-Edge-Configuration-Guide.pdf` | Step-by-step configuration of the load balancer, NGINX, Istio and Piko server, with tests and troubleshooting |
| `design/piko-topology.svg`, `.jpg` | Topology diagram (editable SVG) |
| `presentations/Piko-JWT-mTLS-Architecture-Deck.pptx` | Review deck |
| `DECISIONS.md` | Decision register D-1 to D-20 and standing assumptions |
| `prompts/00-master-build-prompt.md` | Multi-session build plan: issuer, agent, docker-compose end-to-end tests |
| `prompts/05-validate-and-fix-prompt.md` | Claude Code prompt: validate the build on WSL2 and fix what fails |
| `prompts/06-fix-tenant-header-and-revalidate-prompt.md` | Claude Code prompt: fix K-4 (tenant header) and revalidate |
| `prompts/07-fix-handoff-race-prompt.md` | Claude Code prompt: the listener handoff race (K-5) |
| `prompts/08-session-7-e2e-scenarios-prompt.md` | Claude Code prompt: session 7, scenarios E-01 to E-23 |
| `prompts/09-session-8-reconciliation-prompt.md` | Claude Code prompt: session 8, reconciliation and release v0.1.0 |
| `prompts/10-revalidate-v0.1.0-prompt.md` | Claude Code prompt: revalidate v0.1.0 on WSL2 from a clean clone and check disk health |
| `prompts/prompt-1-extend-k8s-manager.md` | Spec: extend the Go Kubernetes manager (not part of the first build) |
| `prompts/prompt-2-new-piko-tunnel-agent.md` | Spec (v3.2): `piko-tunnel` agent |
| `prompts/prompt-3-build-piko-issuer.md` | Spec (v3.2): `piko-issuer`; section 14 is the phase 2 proxy-credential design |
| `prompts/prompt-4-build-ocsp-status-service.md` | Spec: `piko-ocsp` revocation status service |
| `PROGRESS.md`, `NOTES.md` | Build status and findings |
| `RELEASE-v0.1.0.md` | What is not done before production (checklist) |
| `design/DIVERGENCES.md` | Differences between the design and the code |
| `VALIDATE-WSL2.md` | Older machine validation guide (the root README is current) |
| `upstream/piko-graceful-session-drain.md` | Draft upstream issue for Piko (not filed) |
| `../config/README.md` | Edge configuration files and go-live checklist |
