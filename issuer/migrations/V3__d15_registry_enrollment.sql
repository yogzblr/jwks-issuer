-- Decision D-15: certificate registry, reusable tenant enrollment keys, agent kind, shared endpoints.
-- Expand only: new columns have defaults, nothing is dropped or retyped.

-- The tenant default endpoint policy (used when a registry row has no endpoint list).
ALTER TABLE tenants ADD COLUMN default_endpoints text[] NOT NULL DEFAULT '{}';

-- An endpoint may be assigned to several agents only when shared (replicas of one agent need no flag: one agent row).
ALTER TABLE endpoints ADD COLUMN shared boolean NOT NULL DEFAULT false;

ALTER TABLE agents ADD COLUMN agent_kind text NOT NULL DEFAULT 'single' CHECK (agent_kind IN ('single', 'replicated'));

-- The certificate an agent is bound to, by registry key as well as by fingerprint: one certificate is one agent.
ALTER TABLE agent_certs ADD COLUMN issuer_id text;
ALTER TABLE agent_certs ADD COLUMN serial text;
CREATE UNIQUE INDEX agent_certs_cert_idx ON agent_certs (issuer_id, serial) WHERE issuer_id IS NOT NULL;

-- Enrollment keys: a single key is a key with max_uses = 1. used_count is only ever incremented by one atomic UPDATE.
ALTER TABLE enrollment_tokens ADD COLUMN kind text NOT NULL DEFAULT 'single' CHECK (kind IN ('single', 'tenant'));
ALTER TABLE enrollment_tokens ADD COLUMN tenant_id text REFERENCES tenants (id);
ALTER TABLE enrollment_tokens ADD COLUMN max_uses integer NOT NULL DEFAULT 1 CHECK (max_uses >= 1);
ALTER TABLE enrollment_tokens ADD COLUMN used_count integer NOT NULL DEFAULT 0 CHECK (used_count >= 0);
ALTER TABLE enrollment_tokens ADD COLUMN source_cidrs text[] NOT NULL DEFAULT '{}';
ALTER TABLE enrollment_tokens ADD CONSTRAINT enrollment_tokens_uses_chk CHECK (used_count <= max_uses);
CREATE INDEX enrollment_tokens_tenant_idx ON enrollment_tokens (tenant_id);

-- The certificate registry, written only through the service listener by the certificate pipeline (scope cert-registry).
-- issuer_id: hex AuthorityKeyId of the leaf (fallback: SHA-256 of the raw issuer DN). serial: minimal big-endian hex.
CREATE TABLE client_certs (
    issuer_id   text        NOT NULL CHECK (issuer_id ~ '^([0-9a-f]{2}){1,64}$'),
    serial      text        NOT NULL CHECK (serial ~ '^([0-9a-f]{2}){1,20}$'),
    tenant_id   text        NOT NULL REFERENCES tenants (id),
    agent_kind  text        NOT NULL DEFAULT 'single' CHECK (agent_kind IN ('single', 'replicated')),
    endpoints   text[],
    status      text        NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled', 'revoked')),
    not_after   timestamptz NOT NULL,
    created_by  text        NOT NULL DEFAULT '',
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (issuer_id, serial)
);
CREATE INDEX client_certs_tenant_idx ON client_certs (tenant_id);
