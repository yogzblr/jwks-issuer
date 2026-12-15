# piko-issuer runbook (short)

All service API calls need a principal with the right scope (`admin`, `enroll-admin`, `cert-registry`); see `openapi-service.yaml`.

**Onboard a tenant and an endpoint.** `POST /tenants`, `POST /endpoints` (tenant, cluster, `shared` only for endpoints that several different agents may serve). The certificate pipeline registers each client certificate with `POST /client-certs` (tenant, agent kind, optional endpoint list; none means the tenant's default policy) **before** the agent enrolls, and calls the OCSP service for revocation.

**Enroll an agent.** `POST /enrollment-tokens` (`kind: single` once, or `tenant` with `max_uses`). The key is shown once. The agent presents it with its certificate and its own UUID. A second enrollment of one certificate is `409`.

**Lost volume of a single agent.** `POST /agents/{id}/reset-enrollment`, then a new key. The old credential is refused at once; tokens already issued live at most one token lifetime.

**Revoke.** Agent: `PATCH /agents/{id}` `disabled`. Endpoint: `PATCH /endpoints/{id}` `revoked`. Tenant: `POST /tenants/{id}/revoke-all`. Certificate: registry `PATCH` to `disabled` or `revoked` (also disables the bound agent) **and** the OCSP service. Piko cannot cut a live tunnel: the bound is one token lifetime (at most 900 s).

**Rotate the credential of an agent.** `POST /agents/{id}/rotate-credential`; the previous credential works for `CREDENTIAL_GRACE`.

**Rotate the signing key.** The issuer keeps one `next` key published. Scheduled rotation happens by itself after `ROTATION_PERIOD`. On demand: `POST /keys/rotate` (409 `next_key_not_ready` until the next key has been in the JWKS for `JWKS_CACHE_TTL + 120 s`). The old key stays in the JWKS for `900 s + JWKS_CACHE_TTL + 120 s`.

**Emergency key removal.** `POST /keys/{kid}/remove`. Removing the active key promotes the published next key at once (signing never stops) and creates a new next key. Tokens signed with the removed key fail at Piko once its JWKS cache refreshes (at most `cache_ttl`); tunnels already up stay up until their token expires.

**OpenBao outage.** Token and enrollment calls answer 503 and issue nothing; the JWKS keeps serving the last good set; readiness fails. Recovery needs no restart (the token file is re-read, the circuit breaker closes after a successful call).

**Database outage.** Refresh and enrollment answer 503; nothing is issued without its audit row. The pool reconnects by itself; a rotated password in `DATABASE_PASSWORD_FILE` applies to new connections.

**Flyway failure.** The issuer stays not ready and exits non-zero after `SCHEMA_WAIT`. Fix the migration Job; the service never migrates. Migrations are backward compatible (expand, then contract; `-- contract` marks the destructive step, shipped one release later).

**Break-glass.** Set `BREAKGLASS_ADDR=127.0.0.1:8082`, `kubectl port-forward`, use the admin routes (audited as `breakglass`). Turn it off afterwards.

**Not covered here (not built in this pass):** the Helm chart, PodDisruptionBudget and NetworkPolicy manifests, backup and restore procedure and RPO/RTO numbers, supply-chain signing (cosign, SBOM).
