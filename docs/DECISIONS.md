# Decision register

Source: architecture and security design, section 13.4 (version 3.2). Status column is updated by the build sessions.

| ID | Decision | Recommendation or outcome | Status |
|---|---|---|---|
| D-1 | Confirm the Istio gateway is a pass-through for the agent-facing calls and the issuer serves them | Yes, as designed | Decided |
| D-2 | Credential persistence after enrollment | Docker and VM: a file on a mounted volume. Kubernetes: the agent writes one pre-created Secret (Role limited to that Secret), or the enrollment service provisions it | Proposed |
| D-3 | Audit failure behavior | Fail closed | Decided |
| D-4 | Token lifetime | 600 s, hard cap 900 s | Decided |
| D-5 | Revocation check | NGINX asks the OCSP service (Valkey over PostgreSQL) on every request; no NGINX cache | Decided |
| D-6 | Rotation period | 90 days | Proposed |
| D-7 | Certificate binding mode | require in production | Proposed |
| D-8 | Single signing key set per service | Accept (section 8.3) | Proposed |
| D-9 | Raise Piko improvements upstream (empty-endpoint default, algorithm list, early disconnect) | Optional; not required for this design | Proposed |
| D-10 | Licence of andydunstall/yamux: MPL-2.0 file-level copyleft, pulled in by the Piko SDK used in piko-tunnel | Legal sign-off needed. Unmodified use may be acceptable; the alternative is to run the stock Piko agent binary with an external token refresher | Open: legal sign-off |
| D-11 | No mTLS between NGINX and the gateway in phase 1 | Accept on trusted networks with the source-address allowlist; plan TLS at the Gateway as the next step | Decided (phase 1) |
| D-12 | Piko Go SDK and a URL path prefix | Settle in the agent's Phase 0 check; otherwise the agent builds the upstream URL | Resolved (session 5, agent track): the SDK keeps a path prefix (`Path += "/piko/v1/upstream/"+id`), so use the SDK as is. The agent trims one trailing slash from the base URL first, because the SDK would otherwise send `//piko/...`. Test `internal/sdkcontract`. See NOTES.md |
| D-13 | Tenant from the client certificate (CERT_TENANT_RULE) | Superseded by D-15: the tenant comes from a certificate registry, not from the subject | Closed (superseded by D-15) |
| D-14 | No token authentication on the Piko proxy port in phase 1 | Accept: callers are internal workloads in the same cluster; controls are the NetworkPolicy and the Istio DENY policy; phase 2 adds per-endpoint proxy credentials in OpenBao KV exchanged for 600 s tokens | Decided (phase 1) |
| D-15 | Certificate registry, enrollment keys and agent identity | (1) Registry `client_certs` keyed by (issuer id, serial) gives the tenant, agent kind and endpoint policy; read **only at enrollment**, never at token refresh; written only by the certificate-issuing pipeline (scope `cert-registry`); changing or disabling a row disables the bound agent in the same transaction. (2) Enrollment keys: `single` (one-time, default) and reusable `tenant` keys (`max_uses`, expiry, optional CIDRs, `ENROLLMENT_MODES`); multi-tenant keys not built in phase 1. (3) The agent generates its UUID (v4), saves it before enrolling; the issuer binds it to the certificate and uses it as the agent id; never trusted for authorization; UUID reuse by another certificate is refused. (4) One certificate is one agent: a second enrollment gets `409`. (5) `agent_kind`: `single` (VM, one Docker image) or `replicated` (Kubernetes replicas share one certificate, one Secret, one agent id and one credential; enroll once through a Job with `--enroll-only`, or let the `409` wait path pick one enroller). (6) Endpoints come from the registry row or the tenant default, never from the request; an endpoint shared by two agents needs `shared = true` | Decided (phase 1), build in sessions 2, 3, 5 |

## Standing assumptions

- The tenant of an agent is fixed at enrollment from the certificate registry (D-15); token refresh does not re-read the registry.
- The Istio gateway is a pass-through; the issuer decides everything.
- No mTLS between NGINX and the gateway in phase 1 (trusted networks, source-address allowlist); the agent's credential crosses that hop in clear.
- The load balancer overwrites every `X-LB-*` header and only it can reach NGINX :8081.
- The Piko proxy port has no token authentication in phase 1 (D-14). Phase 2 plan: per-endpoint proxy credentials in OpenBao KV, exchanged at the issuer for 600 s tokens with audience `piko-proxy:<cluster>` (`docs/prompts/prompt-3-build-piko-issuer.md`, section 14).
