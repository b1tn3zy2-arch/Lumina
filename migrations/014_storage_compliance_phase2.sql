-- STORAGE.md compliance fixes — Phase 2
-- Tables for rate limiting, circuit breakers, audit constraints

CREATE TABLE IF NOT EXISTS rate_limit_buckets (
    id              BIGSERIAL,
    key             TEXT NOT NULL,
    window_start    TIMESTAMPTZ NOT NULL,
    count           INT4 NOT NULL DEFAULT 0,
    PRIMARY KEY (id)
);

CREATE INDEX IF NOT EXISTS idx_rlb_key_window ON rate_limit_buckets (key, window_start);

CREATE TABLE IF NOT EXISTS federation_circuit_breakers (
    domain          TEXT PRIMARY KEY,
    state           TEXT NOT NULL DEFAULT 'closed',
    failure_count   INT4 NOT NULL DEFAULT 0,
    last_failure_at TIMESTAMPTZ,
    opened_at       TIMESTAMPTZ,
    closed_at       TIMESTAMPTZ DEFAULT now()
);

-- Add missing user_id_hash column before CHECK constraint
ALTER TABLE access_logs ADD COLUMN IF NOT EXISTS user_id_hash BYTEA;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'ck_access_logs_user_id_hash'
    ) THEN
        ALTER TABLE access_logs ADD CONSTRAINT ck_access_logs_user_id_hash
            CHECK (user_id_hash IS NULL OR length(user_id_hash) = 64);
    END IF;
END $$;
