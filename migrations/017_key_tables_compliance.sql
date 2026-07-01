-- STORAGE.md compliance — one_time_pre_keys partitioning + signed_pre_keys status design
-- Entire migration guarded by idempotency check (Part 1 only runs once)
DO $$
BEGIN
    -- Guard: skip if one_time_pre_keys is already partitioned (has HASH partition strategy)
    IF NOT EXISTS (
        SELECT 1 FROM pg_class c JOIN pg_partitioned_table pt ON c.oid = pt.partrelid
        WHERE c.relname = 'one_time_pre_keys' AND pt.partstrat = 'h'
    ) THEN
        -- ═══════════════════════════════════════════════════
        -- Part 1: one_time_pre_keys → PARTITION BY HASH(user_id)
        -- ═══════════════════════════════════════════════════

        EXECUTE 'ALTER TABLE one_time_pre_keys RENAME TO one_time_pre_keys_old';

        EXECUTE '
            CREATE TABLE one_time_pre_keys (
                id              BIGSERIAL,
                user_id         UUID NOT NULL,
                device_id       UUID NOT NULL,
                key_id          INT4 NOT NULL,
                public_key      BYTEA NOT NULL,
                key_type        TEXT NOT NULL DEFAULT ''curve25519'',
                is_used         BOOLEAN NOT NULL DEFAULT false,
                expires_at      TIMESTAMPTZ NOT NULL,
                created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
                PRIMARY KEY (user_id, id),
                UNIQUE (user_id, device_id, key_id)
            ) PARTITION BY HASH (user_id)
        ';

        FOR i IN 0..3 LOOP
            EXECUTE format(
                'CREATE TABLE one_time_pre_keys_%s PARTITION OF one_time_pre_keys FOR VALUES WITH (MODULUS 4, REMAINDER %s)',
                i, i
            );
        END LOOP;

        CREATE INDEX IF NOT EXISTS idx_otpk_device ON one_time_pre_keys (device_id);
        CREATE INDEX IF NOT EXISTS idx_otpk_unused ON one_time_pre_keys (device_id, key_type) WHERE is_used = false;

        EXECUTE '
            INSERT INTO one_time_pre_keys (id, user_id, device_id, key_id, public_key, key_type, is_used, expires_at, created_at)
            SELECT id, user_id, device_id, key_id, public_key, key_type, is_used, expires_at, created_at
            FROM one_time_pre_keys_old
            ON CONFLICT (user_id, device_id, key_id) DO NOTHING
        ';

        EXECUTE 'DROP TABLE one_time_pre_keys_old';
    END IF;
END $$;

-- ═══════════════════════════════════════════════════════════
-- Part 2: signed_pre_keys — add status column with partial unique indexes
-- ═══════════════════════════════════════════════════════════
-- These are idempotent statements, safe to run every time

ALTER TABLE signed_pre_keys ADD COLUMN IF NOT EXISTS status TEXT;

-- Backfill status from is_active (only if is_active still exists)
DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_name = 'signed_pre_keys' AND column_name = 'is_active'
    ) THEN
        UPDATE signed_pre_keys SET status = CASE WHEN is_active THEN 'current' ELSE 'previous' END WHERE status IS NULL;
        ALTER TABLE signed_pre_keys DROP COLUMN IF EXISTS is_active;
    END IF;
END $$;

ALTER TABLE signed_pre_keys ALTER COLUMN status SET NOT NULL;
ALTER TABLE signed_pre_keys ADD CONSTRAINT ck_spk_status CHECK (status IN ('current', 'previous', 'expired', 'revoked'));

-- Partial unique indexes per spec
CREATE UNIQUE INDEX IF NOT EXISTS uq_spk_current ON signed_pre_keys (user_id, device_id) WHERE status = 'current';
CREATE INDEX IF NOT EXISTS idx_spk_previous ON signed_pre_keys (user_id, device_id) WHERE status = 'previous';
CREATE INDEX IF NOT EXISTS idx_spk_expired ON signed_pre_keys (user_id, device_id) WHERE status = 'expired';
