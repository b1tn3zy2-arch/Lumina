-- ─── Deleted Message Proof (§5) ──────────────────────────
-- Tracks deletion certificates for messages

CREATE TABLE IF NOT EXISTS message_deletions (
    target_message_id BYTEA NOT NULL,
    deleted_by_user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    delete_cert BYTEA NOT NULL,
    for_everyone BOOLEAN NOT NULL DEFAULT true,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (target_message_id, deleted_by_user_id)
);

CREATE INDEX IF NOT EXISTS idx_message_deletions_target ON message_deletions (target_message_id);
