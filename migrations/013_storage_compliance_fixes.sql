-- STORAGE.md compliance fixes
-- Phase 1: domain column, CHECK constraints

ALTER TABLE users ADD COLUMN IF NOT EXISTS domain VARCHAR(255) NOT NULL DEFAULT 'lumina.io';
ALTER TABLE users ADD COLUMN IF NOT EXISTS home_server UUID;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'ck_users_username_format'
    ) THEN
        ALTER TABLE users ADD CONSTRAINT ck_users_username_format
            CHECK (username ~ '^[a-z0-9._-]{3,32}$');
    END IF;
END $$;

CREATE INDEX IF NOT EXISTS idx_users_domain ON users (domain);
