-- Lumina Phase 1 – Sealed Sender + Delivery Modes

ALTER TABLE message_queue ALTER COLUMN sender_id DROP NOT NULL;
ALTER TABLE messages ALTER COLUMN sender_id DROP NOT NULL;

ALTER TABLE message_queue ADD COLUMN IF NOT EXISTS delivery_mode SMALLINT NOT NULL DEFAULT 1;
ALTER TABLE messages ADD COLUMN IF NOT EXISTS delivery_mode SMALLINT NOT NULL DEFAULT 1;

DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_name = 'message_queue' AND column_name = 'recipient_device_id'
    ) THEN
        CREATE INDEX IF NOT EXISTS idx_mq_undelivered ON message_queue (recipient_device_id, is_delivered, server_timestamp)
            WHERE is_delivered = false;
    END IF;
END $$;
