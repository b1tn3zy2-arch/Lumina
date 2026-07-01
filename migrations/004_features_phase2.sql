-- Lumina Phase 2 – Full feature set
-- Lamport clocks, push encryption, delivery modes, auth logs, social recovery, federation TOFU

-- ─── Lamport clock + read_at in messages ─────────────────
ALTER TABLE message_queue ADD COLUMN IF NOT EXISTS lamport_clock BIGINT NOT NULL DEFAULT 0;
ALTER TABLE messages ADD COLUMN IF NOT EXISTS lamport_clock_updated_at TIMESTAMPTZ;
ALTER TABLE messages ADD COLUMN IF NOT EXISTS read_at TIMESTAMPTZ;

-- ─── delivery_mode DDL ──────────────────────────────────
-- 0=best_effort, 1=deliver_once, 2=deliver_ack, 3=deliver_read
ALTER TABLE message_queue ADD COLUMN IF NOT EXISTS delivery_ack_at TIMESTAMPTZ;
ALTER TABLE message_queue ADD COLUMN IF NOT EXISTS delivery_read_at TIMESTAMPTZ;

-- ─── Push token encryption ──────────────────────────────
ALTER TABLE devices ADD COLUMN IF NOT EXISTS push_token_encrypted BYTEA;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS push_token_iv BYTEA;

-- ─── Federation TOFU (mTLS) ────────────────────────────
ALTER TABLE federation_servers ADD COLUMN IF NOT EXISTS certificate_fingerprint BYTEA;
ALTER TABLE federation_servers ADD COLUMN IF NOT EXISTS m_tls_required BOOLEAN NOT NULL DEFAULT true;
ALTER TABLE federation_servers ADD COLUMN IF NOT EXISTS last_handshake_at TIMESTAMPTZ;

-- ─── Federation backpressure ───────────────────────────
ALTER TABLE federation_servers ADD COLUMN IF NOT EXISTS current_bucket_tokens REAL NOT NULL DEFAULT 100;
ALTER TABLE federation_servers ADD COLUMN IF NOT EXISTS bucket_last_refilled_at TIMESTAMPTZ NOT NULL DEFAULT now();
ALTER TABLE federation_servers ADD COLUMN IF NOT EXISTS backoff_until TIMESTAMPTZ;

-- ─── Social Recovery ───────────────────────────────────
CREATE TABLE IF NOT EXISTS recovery_shares (
    id              BIGSERIAL PRIMARY KEY,
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    guardian_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    share_index     INT4 NOT NULL,
    encrypted_share BYTEA NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (user_id, guardian_id, share_index)
);

CREATE INDEX IF NOT EXISTS idx_recovery_shares_user ON recovery_shares (user_id);
CREATE INDEX IF NOT EXISTS idx_recovery_shares_guardian ON recovery_shares (guardian_id);

-- ─── WebAuthn credentials ──────────────────────────────
CREATE TABLE IF NOT EXISTS webauthn_credentials (
    id              TEXT PRIMARY KEY,
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    credential_id   BYTEA NOT NULL UNIQUE,
    public_key_cose BYTEA NOT NULL,
    counter         BIGINT NOT NULL DEFAULT 0,
    rp_id           TEXT NOT NULL,
    transport_hints TEXT[] NOT NULL DEFAULT '{}',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at    TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_webauthn_user ON webauthn_credentials (user_id);

-- ─── Access Logs (separate buffer) ─────────────────────
CREATE TABLE IF NOT EXISTS access_logs (
    id              BIGSERIAL PRIMARY KEY,
    timestamp       TIMESTAMPTZ NOT NULL DEFAULT now(),
    method          TEXT NOT NULL,
    path            TEXT NOT NULL,
    status          INT2 NOT NULL,
    latency_ms      INT4 NOT NULL,
    user_id         UUID,
    device_id       UUID,
    ip_hash         TEXT NOT NULL,
    user_agent      TEXT
);

CREATE INDEX IF NOT EXISTS idx_access_logs_ts ON access_logs (timestamp);
CREATE INDEX IF NOT EXISTS idx_access_logs_user ON access_logs (user_id);

-- ─── IP salt rotation tracking ─────────────────────────
CREATE TABLE IF NOT EXISTS server_state (
    key             TEXT PRIMARY KEY,
    value           TEXT NOT NULL,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO server_state (key, value) VALUES ('ip_salt', encode(gen_random_bytes(16), 'hex'))
    ON CONFLICT (key) DO NOTHING;

-- ─── Monthly partitions for message_queue (2025-2026) ──
DO $$ BEGIN
    FOR month IN 1..12 LOOP
        IF NOT EXISTS (SELECT 1 FROM pg_class WHERE relname = 'message_queue_202503') THEN
            EXECUTE format('CREATE TABLE message_queue_202503 PARTITION OF message_queue
                FOR VALUES FROM (%L) TO (%L)',
                '2025-03-01', '2025-04-01');
        END IF;
    END LOOP;
END $$;

-- ─── Rotate IP salt daily (via pg_cron or manual trigger) ──
-- Requires pg_cron extension — in MVP this is done by the application at startup
