-- Lumina REALTIME.md §1: Call rooms (Phase 2 signaling)
CREATE TABLE IF NOT EXISTS call_rooms (
    id                  UUID PRIMARY KEY,
    conversation_id     BYTEA NOT NULL,
    creator_id          UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    is_video            BOOLEAN NOT NULL DEFAULT true,
    call_type           INTEGER NOT NULL DEFAULT 0,  -- 0=P2P, 1=SFU
    media_profiles      INTEGER NOT NULL DEFAULT 0,
    state               TEXT NOT NULL DEFAULT 'ringing'
                        CHECK (state IN ('ringing', 'connecting', 'connected', 'ended')),
    sfu_router_id       TEXT,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    ended_at            TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_call_rooms_conv ON call_rooms(conversation_id);
CREATE INDEX IF NOT EXISTS idx_call_rooms_creator ON call_rooms(creator_id);
CREATE INDEX IF NOT EXISTS idx_call_rooms_state ON call_rooms(state);

CREATE TABLE IF NOT EXISTS call_participants (
    room_id             UUID NOT NULL REFERENCES call_rooms(id) ON DELETE CASCADE,
    user_id             UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    device_id           UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    joined_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    left_at             TIMESTAMPTZ,
    is_speaking         BOOLEAN NOT NULL DEFAULT false,
    is_video_enabled    BOOLEAN NOT NULL DEFAULT true,
    is_audio_enabled    BOOLEAN NOT NULL DEFAULT true,
    PRIMARY KEY (room_id, user_id, device_id)
);

CREATE INDEX IF NOT EXISTS idx_call_participants_user ON call_participants(user_id);

CREATE TABLE IF NOT EXISTS call_events (
    id              BIGSERIAL PRIMARY KEY,
    room_id         UUID NOT NULL REFERENCES call_rooms(id) ON DELETE CASCADE,
    event_type      TEXT NOT NULL
                    CHECK (event_type IN ('offer', 'answer', 'ice', 'hangup', 'ring', 'join', 'leave', 'reconnect')),
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    payload         JSONB,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_call_events_room ON call_events(room_id, created_at);
