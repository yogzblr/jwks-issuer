-- Issuer schema (prompt 3 section 6). Backward compatible: expand only.
-- The runtime role gets read/write on these tables through default privileges set in deploy/compose/postgres/01-roles.sh
-- (in Kubernetes the Flyway Job's migration role grants the same).

CREATE TABLE tenants (
    id          text PRIMARY KEY CHECK (id ~ '^[a-z0-9][a-z0-9_-]{0,62}$'),
    name        text        NOT NULL DEFAULT '',
    status      text        NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled', 'revoked')),
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);

-- Every endpoint belongs to exactly one tenant and exactly one Piko cluster.
CREATE TABLE endpoints (
    id          text PRIMARY KEY CHECK (id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
    tenant_id   text        NOT NULL REFERENCES tenants (id),
    cluster     text        NOT NULL CHECK (cluster ~ '^[a-z0-9][a-z0-9_-]{0,62}$'),
    status      text        NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX endpoints_tenant_idx ON endpoints (tenant_id);

-- Agent ids are UUIDs chosen by the agent (decision D-15) or pre-assigned; text keeps both possible.
-- credential_hash is the SHA-256 of the pkc_ credential (256-bit random); NULL means no credential (reset).
CREATE TABLE agents (
    id                   text PRIMARY KEY CHECK (id ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$'),
    tenant_id            text        NOT NULL REFERENCES tenants (id),
    status               text        NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    credential_hash      bytea       CHECK (credential_hash IS NULL OR length(credential_hash) = 32),
    prev_credential_hash bytea       CHECK (prev_credential_hash IS NULL OR length(prev_credential_hash) = 32),
    prev_valid_until     timestamptz,
    created_at           timestamptz NOT NULL DEFAULT now(),
    updated_at           timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX agents_tenant_idx ON agents (tenant_id);
CREATE INDEX agents_credential_idx ON agents (credential_hash);

CREATE TABLE agent_endpoints (
    agent_id    text        NOT NULL REFERENCES agents (id),
    endpoint_id text        NOT NULL REFERENCES endpoints (id),
    created_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (agent_id, endpoint_id)
);
CREATE INDEX agent_endpoints_endpoint_idx ON agent_endpoints (endpoint_id);

-- Certificate binding: the SHA-256 fingerprint of the client certificate an agent enrolled with.
CREATE TABLE agent_certs (
    agent_id    text        NOT NULL REFERENCES agents (id),
    fingerprint bytea       NOT NULL CHECK (length(fingerprint) = 32),
    created_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (agent_id, fingerprint)
);
CREATE UNIQUE INDEX agent_certs_fingerprint_idx ON agent_certs (fingerprint);

-- Lifecycle of Transit key versions. kid is the RFC 7638 thumbprint of the public key.
CREATE TABLE key_state (
    kid            text PRIMARY KEY,
    version        integer     NOT NULL UNIQUE CHECK (version > 0),
    state          text        NOT NULL CHECK (state IN ('next', 'active', 'retired', 'removed')),
    public_key_pem text        NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now(),
    published_at   timestamptz NOT NULL DEFAULT now(),
    activated_at   timestamptz,
    retired_at     timestamptz
);
-- At most one active key at any time.
CREATE UNIQUE INDEX key_state_one_active ON key_state ((true)) WHERE state = 'active';

-- Single-use enrollment tokens (pke_...), stored as SHA-256 only. Reusable tenant keys are added in V3.
CREATE TABLE enrollment_tokens (
    id          uuid PRIMARY KEY,
    token_hash  bytea       NOT NULL UNIQUE CHECK (length(token_hash) = 32),
    agent_id    text,
    cluster     text        NOT NULL CHECK (cluster ~ '^[a-z0-9][a-z0-9_-]{0,62}$'),
    endpoints   text[]      NOT NULL DEFAULT '{}',
    status      text        NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'used', 'revoked')),
    expires_at  timestamptz NOT NULL,
    used_at     timestamptz,
    created_by  text        NOT NULL DEFAULT '',
    created_at  timestamptz NOT NULL DEFAULT now()
);

-- Audit rows. No foreign keys: audit outlives what it describes. Never holds a secret.
CREATE TABLE audit (
    id          bigserial PRIMARY KEY,
    at          timestamptz NOT NULL DEFAULT now(),
    request_id  text        NOT NULL DEFAULT '',
    actor       text        NOT NULL DEFAULT '',
    action      text        NOT NULL,
    result      text        NOT NULL,
    reason_code text        NOT NULL DEFAULT '',
    tenant_id   text        NOT NULL DEFAULT '',
    agent_id    text        NOT NULL DEFAULT '',
    source_ip   text        NOT NULL DEFAULT '',
    details     jsonb       NOT NULL DEFAULT '{}'
);
CREATE INDEX audit_at_idx ON audit (at);

-- Asynchronous, at-most-once events (never block issuance). A separate events database may hold this table instead.
CREATE TABLE events (
    id      bigserial PRIMARY KEY,
    at      timestamptz NOT NULL DEFAULT now(),
    type    text        NOT NULL,
    payload jsonb       NOT NULL DEFAULT '{}'
);
CREATE INDEX events_at_idx ON events (at);
