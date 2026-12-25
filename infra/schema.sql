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

-- Phase 5: consent and resumable erasure. Existing unlinked synthetic records remain unlinked.
CREATE TABLE IF NOT EXISTS shield.subject (
    tenant text NOT NULL,
    id uuid NOT NULL,
    purpose text NOT NULL CHECK (purpose = 'support_demo'),
    notice_version text NOT NULL CHECK (notice_version = 'demo-v1'),
    expires_at timestamptz NOT NULL,
    state text NOT NULL DEFAULT 'active' CHECK (state IN ('active','erasure_pending','erased')),
    created_at timestamptz NOT NULL DEFAULT now(),
    erasure_id uuid,
    vault_deleted integer NOT NULL DEFAULT 0 CHECK (vault_deleted >= 0),
    vectors_targeted integer NOT NULL DEFAULT 0 CHECK (vectors_targeted >= 0),
    completed_at timestamptz,
    PRIMARY KEY (tenant,id),
    UNIQUE (tenant,erasure_id)
);
CREATE INDEX IF NOT EXISTS subject_retention ON shield.subject(tenant,state,expires_at);
ALTER TABLE shield.vault ADD COLUMN IF NOT EXISTS subject_id uuid;
ALTER TABLE shield.vector_outbox ADD COLUMN IF NOT EXISTS subject_id uuid;
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname='vault_subject_fk' AND conrelid='shield.vault'::regclass) THEN
        ALTER TABLE shield.vault ADD CONSTRAINT vault_subject_fk FOREIGN KEY (tenant,subject_id) REFERENCES shield.subject(tenant,id);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname='outbox_subject_fk' AND conrelid='shield.vector_outbox'::regclass) THEN
        ALTER TABLE shield.vector_outbox ADD CONSTRAINT outbox_subject_fk FOREIGN KEY (tenant,subject_id) REFERENCES shield.subject(tenant,id);
    END IF;
END $$;
CREATE INDEX IF NOT EXISTS vault_subject ON shield.vault(tenant,subject_id);
CREATE INDEX IF NOT EXISTS outbox_subject ON shield.vector_outbox(tenant,subject_id);
CREATE TABLE IF NOT EXISTS shield.erase_target (
    tenant text NOT NULL,
    subject_id uuid NOT NULL,
    request_id uuid NOT NULL,
    PRIMARY KEY (tenant,subject_id,request_id),
    FOREIGN KEY (tenant,subject_id) REFERENCES shield.subject(tenant,id)
);
ALTER TABLE shield.subject ENABLE ROW LEVEL SECURITY;
ALTER TABLE shield.subject FORCE ROW LEVEL SECURITY;
ALTER TABLE shield.erase_target ENABLE ROW LEVEL SECURITY;
ALTER TABLE shield.erase_target FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_subject ON shield.subject;
CREATE POLICY tenant_subject ON shield.subject USING (tenant = current_setting('shield.tenant',true)) WITH CHECK (tenant = current_setting('shield.tenant',true));
DROP POLICY IF EXISTS tenant_erase_target ON shield.erase_target;
CREATE POLICY tenant_erase_target ON shield.erase_target USING (tenant = current_setting('shield.tenant',true)) WITH CHECK (tenant = current_setting('shield.tenant',true));
GRANT SELECT,INSERT,UPDATE(state,erasure_id,vault_deleted,vectors_targeted,completed_at) ON shield.subject TO shield_app;
GRANT SELECT,INSERT,DELETE ON shield.erase_target TO shield_app;
GRANT DELETE ON shield.vault,shield.vector_outbox TO shield_app;
