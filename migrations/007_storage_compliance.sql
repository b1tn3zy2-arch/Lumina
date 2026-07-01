-- Lumina STORAGE.md compliance — §1 PostgreSQL schema alignment
-- Only additive changes (no column drops, no renames, no type changes)

-- ─── §1a: Missing users columns ─────────────────────────
ALTER TABLE users ADD COLUMN IF NOT EXISTS domain TEXT NOT NULL DEFAULT 'lumina.io';
ALTER TABLE users ADD COLUMN IF NOT EXISTS deleted_at TIMESTAMPTZ;
ALTER TABLE users ADD COLUMN IF NOT EXISTS anonymized_at TIMESTAMPTZ;
ALTER TABLE users ADD COLUMN IF NOT EXISTS recovery_shares INTEGER NOT NULL DEFAULT 0;

-- ─── §1a: Domain+username unique index ──────────────────
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username_domain ON users(username, domain);
CREATE INDEX IF NOT EXISTS idx_users_public_key ON users(public_key);

-- ─── §1b: Missing devices columns ───────────────────────
ALTER TABLE devices ADD COLUMN IF NOT EXISTS last_ip_hash BYTEA;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS webauthn_credential_id BYTEA;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS webauthn_public_key BYTEA;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS webauthn_counter BIGINT NOT NULL DEFAULT 0;

-- ─── §1c: identity_keys table ───────────────────────────
CREATE TABLE IF NOT EXISTS identity_keys (
    id              BIGSERIAL PRIMARY KEY,
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    public_key      BYTEA NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at      TIMESTAMPTZ,
    revocation_cert BYTEA,
    UNIQUE (user_id),
    UNIQUE (public_key)
);

CREATE INDEX IF NOT EXISTS idx_identity_keys_user ON identity_keys(user_id);

-- ─── §1c: OTPK missing columns ──────────────────────────
ALTER TABLE one_time_pre_keys ADD COLUMN IF NOT EXISTS used_at TIMESTAMPTZ;
ALTER TABLE one_time_pre_keys ADD COLUMN IF NOT EXISTS used_by UUID;

-- ─── §1d: message_queue missing columns ──────────────────
ALTER TABLE message_queue ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ DEFAULT NOW() + INTERVAL '30 days';
ALTER TABLE message_queue ADD COLUMN IF NOT EXISTS conversation_id BYTEA;
ALTER TABLE message_queue ADD COLUMN IF NOT EXISTS padded_length INTEGER;
ALTER TABLE message_queue ADD COLUMN IF NOT EXISTS delivery_attempts INTEGER NOT NULL DEFAULT 0;

-- ─── §1d: message_acks table ────────────────────────────
CREATE TABLE IF NOT EXISTS message_acks (
    message_id      UUID NOT NULL,
    device_id       UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    acked_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (message_id, device_id)
);

CREATE INDEX IF NOT EXISTS idx_message_acks_device ON message_acks(device_id);

-- ─── §1d: media table (used by media.rs, missing from migrations) ──
CREATE TABLE IF NOT EXISTS media (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    media_id        TEXT NOT NULL UNIQUE,
    object_key      TEXT NOT NULL,
    mime_type       TEXT NOT NULL,
    file_size       BIGINT NOT NULL,
    encrypted_key   BYTEA,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_media_user ON media(user_id);
CREATE INDEX IF NOT EXISTS idx_media_media_id ON media(media_id);

-- ─── §1e: federation_servers missing columns ────────────
ALTER TABLE federation_servers ADD COLUMN IF NOT EXISTS host TEXT;
ALTER TABLE federation_servers ADD COLUMN IF NOT EXISTS port INTEGER DEFAULT 9443;
ALTER TABLE federation_servers ADD COLUMN IF NOT EXISTS messages_sent BIGINT NOT NULL DEFAULT 0;
ALTER TABLE federation_servers ADD COLUMN IF NOT EXISTS messages_failed BIGINT NOT NULL DEFAULT 0;

-- ─── §1e: federation_messages table ─────────────────────
CREATE TABLE IF NOT EXISTS federation_messages (
    id              BIGSERIAL PRIMARY KEY,
    message_id      UUID NOT NULL,
    from_domain     TEXT NOT NULL,
    to_domain       TEXT NOT NULL,
    encrypted_blob  BYTEA NOT NULL,
    status          TEXT NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending', 'delivered', 'failed', 'expired')),
    retry_count     INTEGER NOT NULL DEFAULT 0,
    next_retry_at   TIMESTAMPTZ,
    last_error      TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    delivered_at    TIMESTAMPTZ,
    UNIQUE (message_id, to_domain)
);

CREATE INDEX IF NOT EXISTS idx_federation_messages_status ON federation_messages(status, next_retry_at);
CREATE INDEX IF NOT EXISTS idx_federation_messages_domain ON federation_messages(to_domain, status);

-- ─── §1e: dead_letter_queue (used by federation.rs, missing from migrations) ──
CREATE TABLE IF NOT EXISTS dead_letter_queue (
    id              BIGSERIAL PRIMARY KEY,
    target_domain   TEXT NOT NULL,
    message_blob    BYTEA NOT NULL,
    error           TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ─── §1f: audit_log table ───────────────────────────────
CREATE TABLE IF NOT EXISTS audit_log (
    id              BIGSERIAL,
    event_type      TEXT NOT NULL,
    user_id_hash    BYTEA NOT NULL,
    device_id_hash  BYTEA,
    ip_hash         BYTEA,
    timestamp       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    details         JSONB
) PARTITION BY RANGE (timestamp);

CREATE TABLE IF NOT EXISTS audit_log_2026_06 PARTITION OF audit_log
    FOR VALUES FROM ('2026-06-01') TO ('2026-07-01');
CREATE TABLE IF NOT EXISTS audit_log_2026_07 PARTITION OF audit_log
    FOR VALUES FROM ('2026-07-01') TO ('2026-08-01');

CREATE INDEX IF NOT EXISTS idx_audit_event ON audit_log(event_type, timestamp);
CREATE INDEX IF NOT EXISTS idx_audit_user ON audit_log(user_id_hash, timestamp);

-- ─── §1a: user_contacts table ───────────────────────────
CREATE TABLE IF NOT EXISTS user_contacts (
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    contact_user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    display_name    TEXT,
    added_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    is_favorite     BOOLEAN NOT NULL DEFAULT false,
    is_blocked      BOOLEAN NOT NULL DEFAULT false,
    PRIMARY KEY (user_id, contact_user_id),
    CHECK (user_id != contact_user_id)
);

-- ─── CHECK constraints (non-breaking, existing data preserved) ──
-- NOTE: IF NOT EXISTS removed — runner catches 42710 (duplicate object)
ALTER TABLE users ADD CONSTRAINT chk_public_key_length
    CHECK (octet_length(public_key) = 32);
ALTER TABLE devices ADD CONSTRAINT chk_device_ik_length
    CHECK (device_ik IS NULL OR octet_length(device_ik) = 32);
ALTER TABLE signed_pre_keys ADD CONSTRAINT chk_spk_public_key_length
    CHECK (octet_length(public_key) = 32);
ALTER TABLE signed_pre_keys ADD CONSTRAINT chk_spk_signature_length
    CHECK (octet_length(signature) = 64);
ALTER TABLE one_time_pre_keys ADD CONSTRAINT chk_otpk_public_key_length
    CHECK (octet_length(public_key) = 32);
