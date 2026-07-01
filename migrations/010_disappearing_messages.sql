-- Lumina REALTIME.md §3.6: Disappearing messages
-- Server-side expiry with push notification on deletion

ALTER TABLE messages ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ;
CREATE INDEX IF NOT EXISTS idx_messages_expires ON messages(expires_at)
    WHERE expires_at IS NOT NULL;

-- Track disappeared message events for push notifications
CREATE TABLE IF NOT EXISTS message_expirations (
    id              BIGSERIAL PRIMARY KEY,
    message_id      BYTEA NOT NULL REFERENCES messages(message_id) ON DELETE CASCADE,
    conversation_id BYTEA NOT NULL,
    sender_id       TEXT NOT NULL,
    recipient_id    TEXT NOT NULL,
    expired_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    notified        BOOLEAN NOT NULL DEFAULT false
);

CREATE INDEX IF NOT EXISTS idx_msg_expirations_notified ON message_expirations(notified, expired_at);
