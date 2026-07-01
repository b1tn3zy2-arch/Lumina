-- Lumina REALTIME.md §5: Phase 3 features

-- Mentions
CREATE TABLE IF NOT EXISTS message_mentions (
    id                  BIGSERIAL PRIMARY KEY,
    message_id          BYTEA NOT NULL REFERENCES messages(message_id) ON DELETE CASCADE,
    conversation_id     BYTEA NOT NULL,
    mentioned_user_id   BYTEA NOT NULL,
    mentioned_by_user_id BYTEA NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_mentions_user ON message_mentions(mentioned_user_id, created_at);
CREATE INDEX IF NOT EXISTS idx_mentions_message ON message_mentions(message_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_mentions_unique ON message_mentions(message_id, mentioned_user_id);

-- Replies
ALTER TABLE messages ADD COLUMN IF NOT EXISTS reply_to_message_id BYTEA;
CREATE INDEX IF NOT EXISTS idx_messages_reply_to ON messages(reply_to_message_id);

CREATE TABLE IF NOT EXISTS message_replies (
    id                  BIGSERIAL PRIMARY KEY,
    message_id          BYTEA NOT NULL REFERENCES messages(message_id) ON DELETE CASCADE,
    reply_to_message_id BYTEA NOT NULL,
    reply_to_user_id    TEXT NOT NULL,
    snippet             TEXT NOT NULL DEFAULT '',
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (message_id)
);

-- Polls
CREATE TABLE IF NOT EXISTS poll_votes (
    id                  BIGSERIAL PRIMARY KEY,
    poll_message_id     BYTEA NOT NULL REFERENCES messages(message_id) ON DELETE CASCADE,
    user_id             BYTEA NOT NULL,
    option_index        INTEGER NOT NULL,
    encrypted_vote      BYTEA NOT NULL,
    vote_signature      BYTEA NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (poll_message_id, user_id)
);

CREATE INDEX IF NOT EXISTS idx_poll_votes_poll ON poll_votes(poll_message_id);

-- Edit history
ALTER TABLE messages ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ;

CREATE TABLE IF NOT EXISTS message_edit_history (
    id                      BIGSERIAL PRIMARY KEY,
    message_id              BYTEA NOT NULL REFERENCES messages(message_id) ON DELETE CASCADE,
    previous_encrypted_blob BYTEA NOT NULL,
    edit_count              INTEGER NOT NULL,
    edited_at               TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_edit_history_message ON message_edit_history(message_id);
