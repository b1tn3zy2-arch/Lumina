-- STORAGE.md compliance — migrate from message_queue (RANGE-partitioned) to message_queue_v2 (HASH-partitioned)
-- Only runs if old schema still present (idempotent guard)
DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_name = 'message_queue' AND column_name = 'recipient_device_id'
    ) THEN
        -- Step 1: Copy all existing data from the old message_queue to the v2 table
        INSERT INTO message_queue_v2 (
            device_id, encrypted_blob, sender_id, sender_device_key,
            content_type, message_id, created_at, status, id
        )
        SELECT
            recipient_device_id,
            ciphertext,
            sender_id,
            sender_device_key,
            content_type,
            gen_random_uuid(),
            server_timestamp,
            CASE
                WHEN is_read THEN 'read'
                WHEN is_delivered THEN 'delivered'
                ELSE 'pending'
            END,
            id
        FROM message_queue
        ON CONFLICT (device_id, id) DO NOTHING;

        -- Step 2: Drop old partitioned table
        DROP TABLE message_queue CASCADE;

        -- Step 3: Rename v2 table to message_queue
        ALTER TABLE message_queue_v2 RENAME TO message_queue;

        -- Step 4: Recreate indexes
        CREATE INDEX IF NOT EXISTS idx_mq_status ON message_queue (status);
        CREATE INDEX IF NOT EXISTS idx_mq_created ON message_queue (created_at);
    END IF;
END $$;
