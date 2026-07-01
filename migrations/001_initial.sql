-- Lumina Phase 1 – Initial Schema
-- PostgreSQL 16+

-- ─── Extensions ────────────────────────────────────────

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- ─── Users ─────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS users (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    username        TEXT NOT NULL UNIQUE,
    display_name    TEXT,
    public_key      BYTEA NOT NULL,          -- Ed25519 identity key
    seed_phrase_hash BYTEA NOT NULL,          -- Argon2id(client_hash || server_salt)
    server_salt     BYTEA NOT NULL,          -- Per-user salt
    avatar_url      TEXT,
    flags           INT4 NOT NULL DEFAULT 0, -- bitmask (suspended, bot, etc.)
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_users_username ON users (username);

-- ─── Devices ───────────────────────────────────────────

CREATE TABLE IF NOT EXISTS devices (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name            TEXT NOT NULL DEFAULT '',
    platform        TEXT NOT NULL DEFAULT '', -- "ios", "android", "desktop", "web"
    public_key_ed25519 BYTEA NOT NULL,
    public_key_x25519   BYTEA,
    auth_token_hash BYTEA,
    refresh_token_hash BYTEA,
    token_expires_at TIMESTAMPTZ,
    push_token      TEXT,
    push_service    TEXT,                    -- "apns", "fcm", "web_push"
    last_seen_at    TIMESTAMPTZ,
    is_active       BOOLEAN NOT NULL DEFAULT true,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_devices_user_id ON devices (user_id);
CREATE INDEX IF NOT EXISTS idx_devices_push ON devices (push_service, push_token)
    WHERE push_token IS NOT NULL;

-- ─── Pre‑Keys ──────────────────────────────────────────

CREATE TABLE IF NOT EXISTS signed_pre_keys (
    id              BIGSERIAL PRIMARY KEY,
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    device_id       UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    public_key      BYTEA NOT NULL,
    signature       BYTEA NOT NULL,
    key_type        TEXT NOT NULL DEFAULT 'curve25519', -- "curve25519" | "kyber768_x25519"
    expires_at      TIMESTAMPTZ NOT NULL,
    is_active       BOOLEAN NOT NULL DEFAULT true,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_spk_user_device ON signed_pre_keys (user_id, device_id);

CREATE TABLE IF NOT EXISTS one_time_pre_keys (
    id              BIGSERIAL PRIMARY KEY,
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    device_id       UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    key_id          INT4 NOT NULL,
    public_key      BYTEA NOT NULL,
    key_type        TEXT NOT NULL DEFAULT 'curve25519',
    is_used         BOOLEAN NOT NULL DEFAULT false,
    expires_at      TIMESTAMPTZ NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (device_id, key_id)
);

CREATE INDEX IF NOT EXISTS idx_otpk_user_device ON one_time_pre_keys (user_id, device_id);
CREATE INDEX IF NOT EXISTS idx_otpk_unused ON one_time_pre_keys (device_id, key_type)
    WHERE is_used = false;

-- ─── Message Queue (partitioned) ───────────────────────

CREATE TABLE IF NOT EXISTS message_queue (
    id              BIGSERIAL,
    recipient_id    UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    recipient_device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    sender_id       UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    sender_device_key BYTEA NOT NULL,
    ciphertext      BYTEA NOT NULL,
    content_type    INT2 NOT NULL,
    envelope_nonce  INT8 NOT NULL,
    sender_timestamp_ms INT8 NOT NULL,
    server_timestamp TIMESTAMPTZ NOT NULL DEFAULT now(),
    is_delivered    BOOLEAN NOT NULL DEFAULT false,
    is_read         BOOLEAN NOT NULL DEFAULT false,
    delivered_at    TIMESTAMPTZ,
    read_at         TIMESTAMPTZ,
    message_id     UUID,
    PRIMARY KEY (id, server_timestamp)
) PARTITION BY RANGE (server_timestamp);

-- Monthly partitions (created by cron / migration script)
DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_class WHERE relname = 'message_queue_202501') THEN
        CREATE TABLE message_queue_202501 PARTITION OF message_queue
            FOR VALUES FROM ('2025-01-01') TO ('2025-02-01');
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_class WHERE relname = 'message_queue_202502') THEN
        CREATE TABLE message_queue_202502 PARTITION OF message_queue
            FOR VALUES FROM ('2025-02-01') TO ('2025-03-01');
    END IF;
END $$;

CREATE INDEX IF NOT EXISTS idx_mq_recipient ON message_queue (recipient_device_id, is_delivered, server_timestamp);
CREATE INDEX IF NOT EXISTS idx_mq_sender ON message_queue (sender_id, server_timestamp);

-- ─── Federation ────────────────────────────────────────

CREATE TABLE IF NOT EXISTS federation_servers (
    id              SERIAL PRIMARY KEY,
    domain          TEXT NOT NULL UNIQUE,
    public_key      BYTEA NOT NULL,
    is_trusted      BOOLEAN NOT NULL DEFAULT false,
    last_seen_at    TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS federation_queue (
    id              BIGSERIAL PRIMARY KEY,
    target_domain   TEXT NOT NULL REFERENCES federation_servers(domain),
    envelope        BYTEA NOT NULL,
    is_delivered    BOOLEAN NOT NULL DEFAULT false,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_fed_q_domain ON federation_queue (target_domain, created_at);

-- ─── Push Tokens (redundant with devices.push_token, for analytics) ──

CREATE TABLE IF NOT EXISTS push_log (
    id              BIGSERIAL PRIMARY KEY,
    device_id       UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    push_service    TEXT NOT NULL,
    success         BOOLEAN NOT NULL,
    error_message   TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ─── Session / Rate Limit (ephemeral, but schema for pgeraser) ──

CREATE TABLE IF NOT EXISTS sessions (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    device_id       UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    token_hash      BYTEA NOT NULL UNIQUE,
    expires_at      TIMESTAMPTZ NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_sessions_device ON sessions (device_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions (expires_at);

-- ─── Messages ────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS messages (
    message_id      BYTEA PRIMARY KEY,
    conversation_id BYTEA NOT NULL,
    sender_id       TEXT NOT NULL,
    recipient_id    TEXT NOT NULL,
    encrypted_blob  BYTEA NOT NULL,
    sender_signature BYTEA NOT NULL,
    lamport_clock   BIGINT NOT NULL DEFAULT 0,
    protocol_version INTEGER NOT NULL DEFAULT 1,
    padded_length   INTEGER NOT NULL DEFAULT 0,
    priority        INTEGER NOT NULL DEFAULT 0,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_messages_conv ON messages(conversation_id, created_at ASC);
CREATE INDEX IF NOT EXISTS idx_messages_recipient ON messages(recipient_id, created_at DESC);
