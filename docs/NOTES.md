# Build notes

Running record written by the build sessions: decisions, deviations from the prompts, measured behavior, exact versions, and test results. Newest section last. Nothing here is a claim unless a command or test backs it.

## Environment (fill in session 0)

- Go version:
- Docker and compose versions:
- Image tags and licences (OpenBao, PostgreSQL, NGINX, Flyway Community, Piko at `5582231`, others):
- `$ssl_client_*` formats produced by the `lb` service (serial, issuer, subject, escaped certificate):

## Known unverified items carried from the design

- Whether the Piko Go SDK keeps a URL path prefix (`/proxy/k8`): settle in session 5 (D-12).
- D-15: the certificate-issuing pipeline must register every client certificate (issuer id, serial, tenant, agent kind) in the issuer's registry before the agent enrolls. Agree this contract with the certificate service (replaces the old subject-OU rule, D-13). The OCSP service and the registry both key on the serial: decide whether revocation writes go to both (default) or the registry reads revocation status from the OCSP database.
- Real load balancer header names and formats.
- Istio policies, `externalTrafficPolicy: Local` and the proxy-port NetworkPolicy in a real cluster (not covered by compose).
- yamux licence (MPL-2.0) sign-off: D-10.
- Valkey client library licence (only if session 9 runs).

## Results

(Session 7 fills in the scenario table here: scenario, result, measured numbers, notes.)
