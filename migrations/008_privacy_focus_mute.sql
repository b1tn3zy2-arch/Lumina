-- Lumina CLIENT.md §8c: Privacy settings
CREATE TABLE IF NOT EXISTS user_privacy_settings (
    user_id                     UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    online_status_visibility    TEXT NOT NULL DEFAULT 'everybody'
                                CHECK (online_status_visibility IN ('everybody', 'my_contacts', 'nobody')),
    read_receipts               BOOLEAN NOT NULL DEFAULT true,
    typing_indicator            BOOLEAN NOT NULL DEFAULT true,
    profile_photo_visibility    TEXT NOT NULL DEFAULT 'everybody'
                                CHECK (profile_photo_visibility IN ('everybody', 'my_contacts', 'nobody')),
    updated_at                  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO user_privacy_settings (user_id)
SELECT id FROM users
ON CONFLICT (user_id) DO NOTHING;

-- CLIENT.md §8b: Focus mode
CREATE TABLE IF NOT EXISTS user_focus_mode (
    user_id         UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    is_active       BOOLEAN NOT NULL DEFAULT false,
    started_at      TIMESTAMPTZ,
    duration_minutes INTEGER NOT NULL DEFAULT 0,
    allow_urgent    BOOLEAN NOT NULL DEFAULT true,
    expires_at      TIMESTAMPTZ,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- CLIENT.md §8b: Quiet/muted chats
CREATE TABLE IF NOT EXISTS conversation_mutes (
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    conversation_id BYTEA NOT NULL,
    muted_until     TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (user_id, conversation_id)
);

CREATE INDEX IF NOT EXISTS idx_conversation_mutes_user ON conversation_mutes(user_id);
