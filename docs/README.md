# Documentation index

| Document | Purpose |
|---|---|
| `design/Piko-JWKS-Architecture-and-Security-Design.pdf` | Architecture, security design, threat model, evaluation, decisions (34 pages) |
| `design/Piko-Edge-Configuration-Guide.pdf` | Step-by-step configuration of the load balancer, NGINX, Istio and Piko server, with tests and troubleshooting |
| `design/piko-topology.svg`, `.jpg` | Topology diagram (editable SVG) |
| `presentations/Piko-JWT-mTLS-Architecture-Deck.pptx` | Review deck |
| `DECISIONS.md` | Decision register D-1 to D-20 and standing assumptions |
| `prompts/00-master-build-prompt.md` | Multi-session build plan: issuer, agent, docker-compose end-to-end tests |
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
