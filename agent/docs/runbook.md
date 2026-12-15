# piko-tunnel runbook

Every message below is a one-line log entry on stdout (JSON) and, for start-up errors, on stderr.

## Certificate problem
Symptoms: `the edge rejected the request: this is a certificate problem, not a revoked agent`; `TLS handshake with the
edge was rejected`; `/readyz` false with `client certificate not valid`; metric `tunnel_renew_failures_total{reason="edge"}`.
1. `tunnel_cert_not_after_seconds` and the warnings (14 days, 3 days) show whether the certificate expired.
2. Check that the certificate service replaced `tls.crt` **and** `tls.key` together; a half-written pair is ignored and
   the previous pair stays in use (warning `files changed but are not usable`).
3. The agent reloads the files at most every 5 s and after every edge rejection; no restart is needed. A certificate that
   NGINX or the OCSP service refuses (revoked) answers `403` with a non-JSON body: ask for a new certificate.

## Credential rotated
The operator replaces the credential file (or updates the Secret). The agent reads the file on every renewal; the
Kubernetes store is read again after a `401`. A `401` followed by a changed credential is retried once. No restart.

## Revoked agent
Symptom: `the issuer refused to mint a token (403)`, state `Revoked`, `/readyz` false. The tunnel ends at the token's
expiry (at most one token lifetime). The agent polls every 60 s, so re-enabling the agent in the issuer recovers without a
restart. Nothing on the agent side fixes this: the agent, its endpoint, its tenant or its cluster was revoked or is not allowed.

## Enrollment failure (exit 78 unless noted)
* `enrollment refused (401)`: the key is unknown, expired, exhausted or already used. Ask for a new key.
* `enrollment refused (403)`: the certificate is not registered, the tenant does not match, or the UUID belongs to another
  certificate. The issuer never says which.
* `enrollment rejected by the edge`: a certificate problem, see above.
* `this certificate is already enrolled (409)`: for a **single** agent an operator must run `reset-enrollment` in the issuer
  and issue a new key; this is also what a lost enrollment response looks like (the credential was shown once and is gone).
  For a **replicated** agent the replicas wait up to `--enroll-timeout` for the credential a sibling saves; if none appears,
  reset the agent.
* `the credential store ... cannot be written, enrollment not attempted`: fix the volume or the RBAC (the Role needs get,
  update, patch on the Secret); the single-use key was not spent.
* `enrolled, but the credential could not be saved` (exit 1): the credential is lost; reset the agent and enroll again.
* Remove a spent enrollment token from its Secret; it is useless but should not linger.

## Edge rejecting the client
A `400`, `495`, `496` or non-JSON `403` from the edge is never a verdict on the agent: it is the load balancer or the
revocation check refusing the **certificate** (missing, wrong CA, expired, revoked, or the revocation service is down and
NGINX fails closed with `500`). Check the certificate first, then the edge.

## Piko refuses the token
`Piko refused the token (401)` at start: the issuer's JWKS, the cluster audience and the Piko `upstream` auth must agree.
Also check the **tenant selector**: Piko accepts a non-empty `x-piko-tenant-id` only for a tenant listed under
`upstream.tenants`; with only `upstream.auth` it answers `unknown tenant`.
