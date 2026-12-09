-- Health Vault — Initial Zero-Knowledge Schema (PostgreSQL 13+)
-- Invariants:
--   1. Zero plaintext PII, medical records, credentials, PDF filenames, or raw keys.
--   2. Dual-layer vault isolation: SQL ACL (vault_members) + per-member wrapped_dek.
--   3. Client-bound AAD seq_num is separated from server monotonic sync_seq for safe concurrent sync.

BEGIN;

CREATE OR REPLACE FUNCTION set_updated_at()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = now();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- Shared monotonic sync cursor across vault_records and chat_messages so a single
-- since_sync_seq cursor in SYNC_REQ never skips records or messages.
CREATE SEQUENCE vault_sync_seq;

-- 1. Organizations (multi-tenant root: family now, healthcare agencies later)
CREATE TABLE organizations (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name        TEXT NOT NULL CHECK (length(trim(name)) > 0),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TRIGGER trg_organizations_updated_at
    BEFORE UPDATE ON organizations
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- 2. Users (opaque login_hash, Argon2id hash of client AuthKey, wrapped asymmetric key bundles)
CREATE TABLE users (
    id                    UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id                UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    login_hash            BYTEA NOT NULL UNIQUE CHECK (octet_length(login_hash) = 32),
    auth_hash             TEXT NOT NULL,
    kdf_salt              BYTEA NOT NULL CHECK (octet_length(kdf_salt) BETWEEN 16 AND 64),
    kdf_params            JSONB NOT NULL,
    x25519_pub            BYTEA NOT NULL CHECK (octet_length(x25519_pub) = 32),
    ed25519_pub           BYTEA NOT NULL CHECK (octet_length(ed25519_pub) = 32),
    wrapped_priv_keys     BYTEA NOT NULL,
    recovery_wrapped_keys BYTEA,
    encrypted_profile     BYTEA,
    role                  TEXT NOT NULL CHECK (length(trim(role)) > 0),
    disabled_at           TIMESTAMPTZ,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_users_org_id ON users(org_id);

CREATE TRIGGER trg_users_updated_at
    BEFORE UPDATE ON users
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- 3. Rotating Refresh Tokens (supports reuse detection via family_id)
CREATE TABLE refresh_tokens (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    family_id   UUID NOT NULL,
    token_hash  BYTEA NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    expires_at  TIMESTAMPTZ NOT NULL,
    revoked_at  TIMESTAMPTZ,
    replaced_by UUID REFERENCES refresh_tokens(id) ON DELETE SET NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_refresh_tokens_user_id ON refresh_tokens(user_id);
CREATE INDEX idx_refresh_tokens_family_id ON refresh_tokens(family_id);
CREATE INDEX idx_refresh_tokens_expires_at ON refresh_tokens(expires_at);

-- 4. Isolated Patient Vaults (metadata is encrypted client-side; zero plaintext patient names)
CREATE TABLE vaults (
    id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id         UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    encrypted_meta BYTEA NOT NULL,
    meta_nonce     BYTEA NOT NULL CHECK (octet_length(meta_nonce) = 24),
    key_epoch      INTEGER NOT NULL DEFAULT 1 CHECK (key_epoch >= 1),
    created_by     UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    archived_at    TIMESTAMPTZ,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_vaults_org_id ON vaults(org_id);

CREATE TRIGGER trg_vaults_updated_at
    BEFORE UPDATE ON vaults
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- 5. Vault Members (SQL ACL + per-member wrapped DEK; Admin re-grant updates wrapped_dek)
CREATE TABLE vault_members (
    vault_id           UUID NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
    user_id            UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role               TEXT NOT NULL CHECK (length(trim(role)) > 0),
    wrapped_dek        BYTEA NOT NULL,
    wrap_ephemeral_pub BYTEA CHECK (wrap_ephemeral_pub IS NULL OR octet_length(wrap_ephemeral_pub) = 32),
    wrap_nonce         BYTEA NOT NULL CHECK (octet_length(wrap_nonce) = 24),
    wrapped_by         UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    key_epoch          INTEGER NOT NULL DEFAULT 1 CHECK (key_epoch >= 1),
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (vault_id, user_id)
);

CREATE INDEX idx_vault_members_user_id ON vault_members(user_id);

CREATE TRIGGER trg_vault_members_updated_at
    BEFORE UPDATE ON vault_members
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- 6. Encrypted Vault Records (profile, medications, insurance, appointments, credentials)
CREATE TABLE vault_records (
    id          UUID PRIMARY KEY,
    vault_id    UUID NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
    record_type TEXT NOT NULL CHECK (length(trim(record_type)) > 0),
    seq_num     BIGINT NOT NULL CHECK (seq_num >= 1),
    sync_seq    BIGINT NOT NULL UNIQUE DEFAULT nextval('vault_sync_seq'),
    ciphertext  BYTEA NOT NULL,
    nonce       BYTEA NOT NULL CHECK (octet_length(nonce) = 24),
    signature   BYTEA NOT NULL CHECK (octet_length(signature) = 64),
    sender_id   UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    key_epoch   INTEGER NOT NULL DEFAULT 1 CHECK (key_epoch >= 1),
    deleted_at  TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_vault_records_vault_sync ON vault_records(vault_id, sync_seq);
CREATE INDEX idx_vault_records_vault_type ON vault_records(vault_id, record_type) WHERE deleted_at IS NULL;

CREATE TRIGGER trg_vault_records_updated_at
    BEFORE UPDATE ON vault_records
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- 7. Encrypted Documents (UUID object_key only; local SSD write-through + async MinIO sync)
CREATE TABLE documents (
    id                UUID PRIMARY KEY,
    vault_id          UUID NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
    object_key        UUID NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    encrypted_meta    BYTEA NOT NULL,
    meta_nonce        BYTEA NOT NULL CHECK (octet_length(meta_nonce) = 24),
    signature         BYTEA NOT NULL CHECK (octet_length(signature) = 64),
    sender_id         UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    key_epoch         INTEGER NOT NULL DEFAULT 1 CHECK (key_epoch >= 1),
    byte_size         BIGINT NOT NULL CHECK (byte_size >= 0),
    sha256_ciphertext BYTEA NOT NULL CHECK (octet_length(sha256_ciphertext) = 32),
    sync_status       TEXT NOT NULL DEFAULT 'pending' CHECK (sync_status IN ('pending', 'syncing', 'synced', 'failed')),
    sync_error        TEXT,
    synced_at         TIMESTAMPTZ,
    deleted_at        TIMESTAMPTZ,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_documents_vault_id ON documents(vault_id, created_at DESC);
CREATE INDEX idx_documents_sync_queue
    ON documents(sync_status, created_at)
    WHERE sync_status IN ('pending', 'failed') AND deleted_at IS NULL;

CREATE TRIGGER trg_documents_updated_at
    BEFORE UPDATE ON documents
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- 8. E2EE Per-Vault Chat Messages
CREATE TABLE chat_messages (
    id         UUID PRIMARY KEY,
    vault_id   UUID NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
    sender_id  UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    seq_num    BIGINT NOT NULL CHECK (seq_num >= 1),
    sync_seq   BIGINT NOT NULL UNIQUE DEFAULT nextval('vault_sync_seq'),
    ciphertext BYTEA NOT NULL,
    nonce      BYTEA NOT NULL CHECK (octet_length(nonce) = 24),
    signature  BYTEA NOT NULL CHECK (octet_length(signature) = 64),
    key_epoch  INTEGER NOT NULL DEFAULT 1 CHECK (key_epoch >= 1),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_chat_messages_vault_sync ON chat_messages(vault_id, sync_seq);

-- 9. Data-Driven PDF AcroForm Autofill Rules (non-sensitive, org-editable)
CREATE TABLE pdf_mapping_rules (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id        UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    field_pattern TEXT NOT NULL CHECK (length(trim(field_pattern)) > 0),
    match_type    TEXT NOT NULL CHECK (match_type IN ('exact', 'contains', 'regex')),
    profile_key   TEXT NOT NULL CHECK (length(trim(profile_key)) > 0),
    priority      INTEGER NOT NULL DEFAULT 100,
    enabled       BOOLEAN NOT NULL DEFAULT TRUE,
    created_by    UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_pdf_mapping_rules_org_active
    ON pdf_mapping_rules(org_id, priority ASC)
    WHERE enabled = TRUE;

CREATE TRIGGER trg_pdf_mapping_rules_updated_at
    BEFORE UPDATE ON pdf_mapping_rules
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- 10. IP-Hashed Audit Logs (zero plaintext PII or IP addresses)
CREATE TABLE audit_logs (
    id          BIGSERIAL PRIMARY KEY,
    org_id      UUID REFERENCES organizations(id) ON DELETE SET NULL,
    user_id     UUID REFERENCES users(id) ON DELETE SET NULL,
    vault_id    UUID REFERENCES vaults(id) ON DELETE SET NULL,
    action      TEXT NOT NULL CHECK (length(trim(action)) > 0),
    ip_hash     BYTEA NOT NULL CHECK (octet_length(ip_hash) = 32),
    status_code INTEGER NOT NULL,
    metadata    JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_audit_logs_org_created ON audit_logs(org_id, created_at DESC);
CREATE INDEX idx_audit_logs_user_created ON audit_logs(user_id, created_at DESC);

COMMIT;
