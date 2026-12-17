# v0.1.0: what is not done before production

`v0.1.0` is phase 1. It is **not production ready**. It has been exercised in docker-compose only. Work through this list before using it for real traffic. Findings and evidence are in `NOTES.md`; decisions in `DECISIONS.md`.

## Test stack

- [ ] Fix K-9 (a fresh clone needs the `mkdir` line in the README) and the image build race (NOTES.md, Open issues 1 and 2).

## Cluster and edge

- [ ] Run on a real Kubernetes cluster with Istio and a real load balancer that terminates mTLS. Confirm the header names it sends and map them to `X-LB-*` (`../config/README.md`, "Before you go live").
- [ ] Apply and test the Istio `AuthorizationPolicy` objects for the issuer (`../config/istio/02-authorization-policies.yaml`). In `mesh` mode the issuer grants **every scope** to whatever reaches the service listener, so the certificate registry, the trust anchor of enrollment, depends on these policies.
- [ ] Apply and test the D-14 NetworkPolicy and Istio DENY policy for the Piko proxy port (`../config/k8s/04-piko-proxy-access.yaml`), in every Piko namespace. There is no token authentication on port 8000.
- [ ] Decide whether the NGINX to gateway hop needs TLS: it carries the agent's credential in clear (D-11).
- [ ] Provide the revocation service NGINX asks: build session 9 (`piko-ocsp`) or connect an existing responder. Only `ocsp-stub` exists.
- [ ] Agree with the certificate service that it registers every certificate before enrollment (D-15) and revokes in both places.

## Issuer in production

- [ ] Production values (`../issuer/docs/config.md`): `TOKEN_TTL=600s`, no `TOKEN_TTL_MIN`, `CERT_BINDING=require`, `AUDIT_FAIL_MODE=closed`, `ENROLLMENT_MODES` as decided, `ENROLLMENT_KEY_MAX_USES`, `ENROLLMENT_TOKEN_TTL` and `_MAX_TTL`, `JWKS_CACHE_TTL` equal to Piko's `cache_ttl`, no `DEV_MODE`.
- [ ] OpenBao: create the Transit key and the two policies (`../issuer/deploy/openbao/`), and set up authentication. Kubernetes auth login has never run against a real OpenBao.
- [ ] Database: separate migration and runtime roles, backup and restore procedure with RPO and RTO (not written).
- [ ] Deployment manifests: there is no Helm chart, PodDisruptionBudget, issuer NetworkPolicy, ServiceMonitor, alert rules or dashboard.
- [ ] Events database: `EVENTS_DATABASE_URL` is accepted and ignored.

## Supply chain and agent

- [ ] Pin every image by digest (K-3); sign images with cosign and produce an SBOM.
- [ ] Legal sign-off for `yamux` (MPL-2.0) in the agent (D-10).
- [ ] Test the Kubernetes Secret credential store against a real API server (only a fake one so far).
- [ ] Check agents behind a proxy with credentials in `HTTPS_PROXY`: they must move to `--proxy-auth-file` (K-8).

## Behaviour to accept or change

- [ ] Revocation takes up to one token lifetime (10 minutes at 600 s); Piko cannot cut a live tunnel. Decide what to do for sensitive tenants (for example a shorter `TOKEN_TTL` for the whole cluster) (D-18).
- [ ] Accept the handoff loss at each renewal and tell callers to retry `502 upstream unreachable` (K-5, D-16, D-17). The upstream fix is drafted in `upstream/piko-graceful-session-drain.md`, not filed.

## Documents

- [ ] Compare and refresh the design PDFs (`design/`) and the review deck (`presentations/`): at least `upstream.tenants` and the agent header rule. The PDF text has not been compared with the code (`design/DIVERGENCES.md`).

## Operations runbooks

| Procedure | Where |
|---|---|
| Signing key rotation and emergency removal | `../issuer/docs/runbook.md` |
| `reset-enrollment` (lost volume) | `../issuer/docs/runbook.md` |
| Lost enrollment response (needs an operator: `reset-enrollment`, new key) | `../agent/docs/runbook.md`, "Enrollment failure" |
| Registry: add a certificate, revoke | `../issuer/docs/runbook.md` |
| Registry: move a certificate to another tenant | not written |
| OpenBao or database outage | `../issuer/docs/runbook.md` |
| Backup and restore | not written |
