-- STORAGE.md compliance — message_queue columns + HASH-partitioned target table

-- Step 1: Add missing columns to existing message_queue
ALTER TABLE message_queue ADD COLUMN IF NOT EXISTS priority SMALLINT NOT NULL DEFAULT 0;

-- Add device_id as a synonym for recipient_device_id for spec compliance
ALTER TABLE message_queue ADD COLUMN IF NOT EXISTS device_id UUID;

-- Backfill device_id from recipient_device_id (skip if old schema gone — 016 already migrated)
DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_name = 'message_queue' AND column_name = 'recipient_device_id'
    ) THEN
        UPDATE message_queue SET device_id = recipient_device_id WHERE device_id IS NULL;
    END IF;
END $$;

-- Make device_id NOT NULL after backfill
ALTER TABLE message_queue ALTER COLUMN device_id SET NOT NULL;

CREATE INDEX IF NOT EXISTS idx_mq_priority ON message_queue (priority);

-- Step 2: Create the spec-compliant HASH-partitioned target table
-- (not yet switched to - requires planned migration with downtime)
CREATE TABLE IF NOT EXISTS message_queue_v2 (
    id              BIGSERIAL,
    device_id       UUID NOT NULL,
    encrypted_blob  BYTEA NOT NULL,
    conversation_id UUID,
    priority        SMALLINT NOT NULL DEFAULT 0,
    sender_id       UUID,
    sender_device_key BYTEA,
    content_type    INT2 NOT NULL DEFAULT 0,
    delivery_mode   SMALLINT NOT NULL DEFAULT 1,
    lamport_clock   BIGINT NOT NULL DEFAULT 0,
    message_id      UUID,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    status          VARCHAR(16) NOT NULL DEFAULT 'pending',
    expires_at      TIMESTAMPTZ,
    padded_length   INTEGER NOT NULL DEFAULT 0,
    delivery_attempts INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (device_id, id)
) PARTITION BY HASH (device_id);

-- Create 8 hash partitions
DO $$
DECLARE
    i INT;
BEGIN
    FOR i IN 0..7 LOOP
        IF NOT EXISTS (SELECT 1 FROM pg_class WHERE relname = 'message_queue_v2_' || i) THEN
            EXECUTE format(
                'CREATE TABLE message_queue_v2_%s PARTITION OF message_queue_v2 FOR VALUES WITH (MODULUS 8, REMAINDER %s)',
                i, i
            );
        END IF;
    END LOOP;
END $$;

CREATE INDEX IF NOT EXISTS idx_mq_v2_status ON message_queue_v2 (status);
CREATE INDEX IF NOT EXISTS idx_mq_v2_created ON message_queue_v2 (created_at);
