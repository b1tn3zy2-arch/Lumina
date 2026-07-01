-- Lumina REALTIME.md §5.1: First-class reaction management
CREATE TABLE IF NOT EXISTS message_reactions (
    id                  BYTEA PRIMARY KEY,
    message_id          BYTEA NOT NULL REFERENCES messages(message_id) ON DELETE CASCADE,
    user_id             BYTEA NOT NULL,
    emoji               TEXT NOT NULL,
    encrypted_payload   BYTEA NOT NULL DEFAULT '',
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (message_id, user_id)
);

CREATE INDEX IF NOT EXISTS idx_reactions_message ON message_reactions(message_id);
