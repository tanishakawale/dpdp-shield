-- Run as database owner; application connects as a separate non-owner role.
CREATE SCHEMA IF NOT EXISTS shield;
CREATE TABLE IF NOT EXISTS shield.audit (
    tenant text NOT NULL,
    seq bigint GENERATED ALWAYS AS IDENTITY,
    request_id uuid NOT NULL,
    payload jsonb NOT NULL,
    previous char(64) NOT NULL,
    digest char(64) NOT NULL,
    PRIMARY KEY (tenant, seq),
    UNIQUE (tenant, request_id)
);
CREATE TABLE IF NOT EXISTS shield.vector_outbox (
    tenant text NOT NULL,
    request_id uuid NOT NULL,
    counts jsonb NOT NULL,
    indexed boolean NOT NULL DEFAULT false,
    PRIMARY KEY (tenant, request_id),
    FOREIGN KEY (tenant, request_id) REFERENCES shield.audit(tenant,request_id)
);
CREATE INDEX IF NOT EXISTS outbox_pending ON shield.vector_outbox(tenant,request_id) WHERE NOT indexed;
CREATE TABLE IF NOT EXISTS shield.vault (
    tenant text NOT NULL,
    id uuid NOT NULL,
    label text NOT NULL,
    nonce bytea NOT NULL CHECK (octet_length(nonce) = 12),
    ciphertext bytea NOT NULL,
    key_version integer NOT NULL CHECK (key_version > 0),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant,id)
);
ALTER TABLE shield.audit ENABLE ROW LEVEL SECURITY;
ALTER TABLE shield.audit FORCE ROW LEVEL SECURITY;
ALTER TABLE shield.vector_outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE shield.vector_outbox FORCE ROW LEVEL SECURITY;
ALTER TABLE shield.vault ENABLE ROW LEVEL SECURITY;
ALTER TABLE shield.vault FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_audit ON shield.audit;
CREATE POLICY tenant_audit ON shield.audit USING (tenant = current_setting('shield.tenant',true)) WITH CHECK (tenant = current_setting('shield.tenant',true));
DROP POLICY IF EXISTS tenant_outbox ON shield.vector_outbox;
CREATE POLICY tenant_outbox ON shield.vector_outbox USING (tenant = current_setting('shield.tenant',true)) WITH CHECK (tenant = current_setting('shield.tenant',true));
DROP POLICY IF EXISTS tenant_vault ON shield.vault;
CREATE POLICY tenant_vault ON shield.vault USING (tenant = current_setting('shield.tenant',true)) WITH CHECK (tenant = current_setting('shield.tenant',true));
REVOKE ALL ON SCHEMA shield FROM PUBLIC;
GRANT USAGE ON SCHEMA shield TO shield_app;
GRANT SELECT,INSERT ON shield.audit TO shield_app;
GRANT SELECT,INSERT,UPDATE(indexed) ON shield.vector_outbox TO shield_app;
GRANT SELECT,INSERT ON shield.vault TO shield_app;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA shield TO shield_app;
