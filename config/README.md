# Edge configuration for the Piko JWT design (phase 1)

```
agent -> optional proxy -> LB (terminates mTLS) -> NGINX :8081 -> Piko NodePorts          (tunnels)
                                                              \-> Istio gateway NodePort -> issuer :8080   (enroll, token)
NGINX -> OCSP service (revocation check on every request)
Piko servers -> issuer :8081 (JWKS)         internal enrollment services -> issuer :8443 (enrollment tokens)
```

| File | What it is |
|---|---|
| `nginx/piko-edge.conf` | The NGINX listener: LB-only, header checks, OCSP `auth_request`, exact-path routing |
| `nginx/snippets/to-gateway.conf` | The header contract NGINX sends to the Istio gateway |
| `nginx/snippets/to-piko.conf` | Websocket settings for tunnels |
| `istio/01-gateway-routing.yaml` | Gateway and VirtualService (four paths only, cluster header, no retries on enroll) |
| `istio/02-authorization-policies.yaml` | NGINX-only gateway policy, STRICT mTLS, per-port issuer policies |
| `istio/03-services-nodeports.yaml` | NodePort services for Piko and the gateway, issuer Services |
| `k8s/04-piko-proxy-access.yaml` | Phase 1 (D-14): no token auth on the Piko proxy port; NetworkPolicy and Istio DENY policy restrict who can reach 8000 |

## Header contract (NGINX to gateway to issuer)

Set by NGINX on every request, overwriting any client value:

| Header | Value | Used by |
|---|---|---|
| `X-Client-Verify` | `SUCCESS` (from the LB) | gateway policy; issuer re-checks |
| `X-Client-Cert` | URL-encoded PEM of the leaf certificate | issuer (parses it, computes SHA-256, matches the binding) |
| `X-Client-Subject`, `-Serial`, `-Issuer` | LB values | audit only |
| `X-Piko-Cluster` | `k8` or `agent`, from the path | gateway route match; issuer sets `aud` from it |
| `X-Real-IP`, `X-Forwarded-For` | real client address | audit, rate limiting |
| `X-Request-Id` | NGINX request id | tracing |
| `Authorization` | passed through unchanged | issuer only |
| `X-Piko-Endpoint-Id` | optional, from the agent | format checked in NGINX, cross-checked by the issuer against the agent's assigned endpoints; never authority. The agent never sends `X-Piko-Tenant-Id` (its `--tenant-id` is the Piko selector, not the customer tenant; a value that differs from the registry tenant is refused with 403, K-4); a client that does send it must send the registry tenant |

## Before you go live

1. LB: confirm the exact header names it sends and map them to the `X-LB-*` names used in `piko-edge.conf`; the LB must overwrite them.
2. Piko: confirm the upstream port and the upstream path (`/piko/v1/upstream/<endpoint>`) on the pinned commit, and that the Go SDK keeps a path prefix in its URL. If not, the agent builds the URL itself (test P-33 in the agent prompt).
3. `externalTrafficPolicy: Local` on the gateway NodePort and only gateway nodes in `upstream istio_gw`; or firewall the NodePort and use `Cluster`.
4. The legacy NGINX port has no route to `/v1/enroll`, `/v1/token` or the gateway (it shares NGINX's address).
5. Test (negative): request from a non-NGINX address to the gateway is `403`; from a pod other than the gateway to the issuer edge port is `403 RBAC`; wrong cluster header is `404`.
6. Proxy port (8000) has no authentication in phase 1 (decision D-14). Apply `k8s/04-piko-proxy-access.yaml` in each Piko namespace, label the caller namespaces `piko-proxy-client=true`, and confirm there is no NodePort, Ingress or LoadBalancer on 8000. Test: a pod in an unlabelled namespace cannot connect to 8000; a labelled one can.
7. Open item: the plain NGINX to gateway hop carries the agent's credential (`Authorization: Bearer pkc_...`). Accepted for phase 1 on trusted networks; turn on TLS at the Gateway later without changing this contract.
