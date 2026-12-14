# Prompt 1: extend the existing Go Kubernetes manager with Piko tunnel, mTLS and JWT renewal settings

You are an AI coding agent working in an **existing** Go repository: our Kubernetes manager (an operator or controller that creates and manages workloads from a custom resource or a configuration API). This is a **modification**, not a new build. Keep every existing behavior, API and test working. All new fields are optional and, when absent, the manager behaves exactly as it does today.

Context documents (read first): `piko-jwks-implementation-spec.md` v3 (sections 2, 6, 7, 8) and `prompt-2-new-piko-tunnel-agent.md`. The workload that the manager deploys is the `piko-tunnel` program from Prompt 2; its flags and folder layout are the contract in section 4 below.

---

## 1. Assumptions (do not re-decide)

1. **Certificates for mTLS are managed outside the manager.** A separate service issues, deploys and rotates each client certificate into a Kubernetes Secret and works with the load balancer. The manager only **references** that Secret by name, **validates** it, mounts it into the workload and reports its state. It never creates, edits, renews or deletes a certificate or its Secret.
2. **The mTLS Secret** is of type `kubernetes.io/tls` (keys `tls.crt`, `tls.key`) and may also carry `ca.crt` (CA bundle for verifying the server certificate). It lives in the same namespace as the workload.
3. **JWT.** The workload renews its own short-lived token through the **edge** (NGINX and the Istio gateway forward the call to the issuer; the workload never addresses the issuer, which only Piko, the Istio gateway and internal services can reach) using an agent **credential** (`pkc_...`). In this document "JWT key" means that credential. The manager never holds or sees a signing key and never mints tokens. The credential is delivered in a Secret (for example by External Secrets Operator from OpenBao) that the manager references by name and key.
4. **Rotation is handled without restarts.** A rotated certificate or credential reaches the pod as an updated file in the mounted Secret volume; `piko-tunnel` re-reads it. The manager must **not** restart pods when Secret contents change.
5. Piko, the issuer and the edge (the load balancer, NGINX with its OCSP service, the Istio gateway) exist and are configured elsewhere. The manager only passes endpoints and settings to the workload.
6. **Decision D-14 (phase 1): the Piko proxy port (8000) has no token authentication.** It is protected by a NetworkPolicy and an Istio DENY policy that are deployed with Piko (`config/k8s/04-piko-proxy-access.yaml`), not by the manager. The manager must not expose port 8000 (no NodePort, Ingress or LoadBalancer), must not render any proxy token or `proxy.auth` setting, and must not mount proxy credentials. Callers of the proxy port are labelled by namespace (`piko-proxy-client=true`) outside this work.
7. **Licensing:** only Apache-2.0, MIT, BSD-2/3 and ISC dependencies. Do not add MPL, GPL, AGPL or BSL packages, including transitive ones. Run the repository's license gate, or add `go-licenses` if there is none.

---

## 2. Phase 0: discover before you change anything

Do this first and write the result to `docs/piko-extension-plan.md`. Do not edit code until the file exists. Ask the user only if something below cannot be answered from the repository.

1. How are desired workloads described today (a CRD with a Go type, a ConfigMap, a REST or gRPC API, a database)? Where is the type or schema defined, and where is it validated and defaulted?
2. Which Kubernetes objects does the manager create for a workload (Deployment, StatefulSet, Service, NetworkPolicy, ServiceAccount, ConfigMap)? Where is that rendering code?
3. Is there already a notion of a tunnel, agent, sidecar or endpoint, and of secrets references? How does the manager read Secrets today (cached informer, direct get, none), and with which RBAC?
4. How are status and conditions reported (CRD status, events, metrics, API fields)?
5. Which test style exists (unit, envtest, kind e2e), and how are CRDs and Helm charts generated (`controller-gen`, kubebuilder, hand-written)?
6. Is the workload a separate container image, a sidecar into customer workloads, or both?

State your answers, then your plan in the same file with the exact files you will touch. Choose the smallest change that fits the existing patterns.

---

## 3. What to add

Express these as new optional fields in the manager's existing configuration model (a CRD `spec` block, or the equivalent in its API). Use the names below; if the codebase has a naming convention that conflicts, follow the convention and keep the meaning.

```yaml
tunnel:                               # absent = feature off, current behavior
  pikoURL: https://piko.example.com/proxy/k8   # required; includes the cluster path (/proxy/<cluster>)
  proxy: ""                              # optional outbound proxy for Piko and the issuer
  tenantID: piko-jwt                     # x-piko-tenant-id selector, required
  endpointID: acme-gw                    # default: derived from the workload's existing name/endpoint
  endpointURL: http://127.0.0.1:3000     # default: the workload's existing target address
  mtls:
    enabled: false                       # on/off flag
    secretName: ""                       # required when enabled=true
  auth:
    mode: jwt                            # jwt | static (migration only)
    tokenURL: https://piko.example.com/proxy/k8   # base for /v1/token and /v1/enroll; default: pikoURL
    credentialSecretRef: { name: "", key: credential }   # required for jwt unless enrollment is used
    enrollmentTokenSecretRef: { name: "", key: token }   # optional one-time token (VM/Docker style); needs a writable credential volume
    credentialStore: secret-mount           # secret-mount (default: Secret mounted read-only) | k8s-secret (agent writes one named Secret; see below)
    enrollmentTokenAs: file                 # file (default, mounted) | env (PIKO_ENROLLMENT_TOKEN from secretKeyRef)
    tokenSecretRef:      { name: "", key: token }        # static mode only
    refreshFraction: "0.6"
    drainTimeout: 30s
  image: registry.example.com/piko-tunnel@sha256:...   # default from manager config
```

Behavior:

### 3.1 Rendering
- Add the `piko-tunnel` container (or sidecar, per phase 0 finding 6) with flags and environment exactly as in section 4. Never put a secret value in an environment variable, an argument or a ConfigMap: only file paths.
- **mTLS on:** mount the whole Secret `tunnel.mtls.secretName` as a directory at `/etc/piko/mtls`, `readOnly: true`, `defaultMode: 0400`, **no `subPath`** (a `subPath` mount never receives updates). Pass `--mtls=true --mtls-dir /etc/piko/mtls`.
- **mTLS off:** do not mount any certificate. Pass `--mtls=false`.
- **JWT mode:** mount the credential Secret as a directory at `/etc/piko/credential` (`items` limited to the referenced key), read-only, mode `0400`; pass `--credential-file /etc/piko/credential/<key>`.
- Workload hardening: non-root, read-only root filesystem, all capabilities dropped, `allowPrivilegeEscalation: false`, seccomp `RuntimeDefault`, `automountServiceAccountToken: false`, resource requests and limits, `terminationGracePeriodSeconds` of at least `drainTimeout + 30s`.
- Probes: liveness `/healthz`, readiness `/readyz` on `127.0.0.1:9100` (use an exec-less HTTP probe on the pod port; the status server binds to the pod address when running in a pod, so pass `--metrics-addr :9100` and restrict access with a NetworkPolicy).
- Optional NetworkPolicy (follow the manager's existing policy behavior): egress only to the Piko URL host, the issuer host, the proxy if set, the workload's target and DNS.

### 3.2 No restart on rotation
- Compute a checksum annotation from the **non-secret** configuration only (flags, image, secret names and keys). Never include Secret data or resource versions. A change of Secret **contents** must not trigger a rollout. A change of `secretName`, `mtls.enabled`, URLs or image must.
- Document this in the README, with the expected propagation delay (the kubelet refreshes Secret volumes within about a minute; `piko-tunnel` checks files every 5 s).

### 3.3 Validation (admission or first reconcile, whichever the manager uses)
Reject with a clear message or set a failing condition:
- `tunnel.pikoURL` whose path is not `/proxy/<cluster>` (one non-empty segment of letters, digits and dashes); `tunnel.auth.tokenURL` with a different cluster path than `pikoURL`.
- `tunnel.pikoURL` not `https` (allow `http` only if the manager already has an explicit insecure mode), unparsable URLs, unsupported proxy scheme.
- `mtls.enabled=true` and `secretName` empty; Secret missing; wrong type; missing `tls.crt` or `tls.key`; certificate and key do not match; certificate expired or not yet valid.
- `auth.mode=jwt` without `credentialSecretRef` and without `enrollmentTokenSecretRef`; `auth.mode=static` without `tokenSecretRef`.
- Warn (condition message, not failure): certificate expires in under 14 days; `mtls.enabled=false` while the manager is told the edge requires mTLS (only if such a setting exists); `static` mode in use.
- Parse certificates **in memory only**. Never log, store in status or emit as events any certificate body, key, credential or token. Subject, serial (hex) and not-after are allowed in status.

### 3.4 Secret watching, status and metrics
- Watch the Secrets referenced by managed workloads (index them by name) so that validation and status refresh when the **external** service rotates a certificate or credential, without restarting anything. Prefer a metadata-only informer plus an on-demand get, or the existing cached client, whichever matches the current code.
- `credentialStore: k8s-secret`: the workload gets `PIKO_CREDENTIAL_STORE=k8s-secret`, `PIKO_CREDENTIAL_SECRET_NAME` (from `credentialSecretRef.name`), `POD_NAMESPACE` from the downward API and `automountServiceAccountToken: true`. **The manager does not create the Role.** Granting `update` on a Secret would require the manager itself to hold that permission (Kubernetes escalation check) and would break the read-only rule below. The chart or GitOps creates, per agent: the empty Secret, a ServiceAccount, a Role with `get`, `update`, `patch` on that Secret by `resourceNames`, and a RoleBinding; the manager validates that they exist (read-only) and reports a clear status if not. Add the example manifests to the README.
- RBAC: `get`, `list`, `watch` on Secrets **only** in the namespaces the manager already manages (Role, not ClusterRole, if the manager is namespace-scoped). No `create`, `update`, `patch` or `delete` on Secrets. Show the RBAC diff in the pull request.
- Status conditions (or the equivalent): `MTLSReady` (True, False with reason, or Unknown when mTLS is off), `CredentialReady`, `TunnelReady` (derived from the pod's readiness, which reflects `/readyz`), and fields `certificateNotAfter`, `certificateSerial`.
- Events on: certificate expiring within 14 days, certificate replaced (new serial observed), validation failure.
- Metrics (follow the manager's existing registry): `manager_tunnel_cert_not_after_seconds{workload}`, `manager_tunnel_cert_valid{workload}`, `manager_tunnel_validation_failures_total{reason}`.

### 3.5 Backward compatibility
- Existing resources without `tunnel` render byte-for-byte identical objects (add a test that compares golden output before and after your change).
- New CRD fields are optional with defaults; CRD upgrade must not require migration. Update the generated CRD, the Helm chart or kustomize manifests, the RBAC and the docs.

---

## 4. Contract with `piko-tunnel` (from Prompt 2)

| Manager field | Flag passed |
|---|---|
| `tunnel.pikoURL` | `--piko-url` |
| `tunnel.proxy` (if set) | `--proxy` |
| `tunnel.tenantID` | `--tenant-id` |
| `tunnel.endpointID` | `--endpoint-id` |
| `tunnel.endpointURL` | `--endpoint-url` |
| `tunnel.mtls.enabled` | `--mtls=true` or `--mtls=false` |
| mounted Secret directory (mTLS on) | `--mtls-dir /etc/piko/mtls` (`tls.crt`, `tls.key`, optional `ca.crt`) |
| `tunnel.auth.mode` | `--auth-mode` |
| `tunnel.auth.tokenURL` | `--token-url` |
| credential Secret key | `--credential-file /etc/piko/credential/<key>` |
| static token Secret key | `--token-file /etc/piko/token/<key>` |
| `tunnel.auth.refreshFraction`, `drainTimeout` | `--refresh-fraction`, `--drain-timeout` |

Exit code `78` from the workload means a configuration error; surface it in the status message as such and do not restart-loop aggressively (rely on the normal back-off).

---

## 5. Tests and acceptance

| ID | Test |
|---|---|
| M-01 | Golden test: a resource without `tunnel` renders identical objects before and after |
| M-02 | `mtls.enabled=false`: no certificate volume or mount; `--mtls=false` |
| M-03 | `mtls.enabled=true`: Secret mounted as a directory with no `subPath`, read-only, mode 0400; `--mtls-dir` present |
| M-04 | Validation: every rejection and warning in 3.3, using Secrets with a wrong type, missing key, mismatched pair, expired, expiring in 10 days |
| M-05 | Rotation: replace the certificate in the Secret; status and `certificateSerial` update; **no pod restart and no new ReplicaSet** (envtest or kind) |
| M-06 | Rotation of the credential Secret: no pod restart; status stays `CredentialReady` |
| M-07 | Changing `secretName`, URL or image triggers a rollout; changing only Secret data does not |
| M-08 | RBAC: the manager's ServiceAccount cannot write Secrets (a `kubectl auth can-i` check in the e2e) |
| M-09 | No certificate, key, credential or token content appears in logs, events, status or metrics (canary values in the test Secrets) |
| M-10 | kind e2e: a workload with `tunnel` reaches a real Piko server through a fake issuer and a TLS test endpoint that requires a client certificate; mTLS off is refused by that endpoint, mTLS on is accepted |
| M-11 | Workload exit code 78 is reported as a configuration error in the status |
| M-12 | License gate, lint and unit tests pass with `-race`; CRD generation is clean (no diff) |

## 6. Definition of done
Phase 0 file exists and matches what you built. All tests above pass. README section "Piko tunnel settings" with the field table, the Secret layout, the rotation behavior (no restart; delay) and what the manager does **not** do (issue or rotate certificates, mint tokens, change the edge). Small commits, one per subsection of section 3. A pull request description listing the files changed, the RBAC diff and the CRD diff.

Stop and ask only if: the repository has no place where workload settings can be added without a breaking change; the license gate fails; a requirement here conflicts with how the manager must work today (explain the conflict and propose the smallest change).
