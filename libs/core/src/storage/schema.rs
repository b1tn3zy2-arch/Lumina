pub const CREATE_CONVERSATIONS: &str = "\
CREATE TABLE IF NOT EXISTS conversations (
    conversation_id     BLOB NOT NULL PRIMARY KEY,
    peer_user_id        TEXT NOT NULL,
    peer_public_key     BLOB,
    display_name        TEXT,
    last_message_id     BLOB,
    last_message_text   TEXT,
    last_timestamp      INTEGER NOT NULL,
    unread_count        INTEGER NOT NULL DEFAULT 0,
    priority            INTEGER NOT NULL DEFAULT 0,
    is_quiet            INTEGER NOT NULL DEFAULT 0,
    is_pinned           INTEGER NOT NULL DEFAULT 0,
    created_at          INTEGER NOT NULL,
    updated_at          INTEGER NOT NULL
);";

pub const CREATE_MESSAGES: &str = "\
CREATE TABLE IF NOT EXISTS messages (
    message_id          BLOB NOT NULL PRIMARY KEY,
    conversation_id     BLOB NOT NULL REFERENCES conversations(conversation_id),
    sender_user_id      TEXT NOT NULL,
    sender_device_id    BLOB,
    message_type        INTEGER NOT NULL DEFAULT 0,
    plaintext           BLOB,
    media_id            BLOB,
    media_key           BLOB,
    mime_type           TEXT,
    file_size           INTEGER,
    encrypted_payload   BLOB,
    protocol_version    INTEGER NOT NULL DEFAULT 1,
    sender_chain_index  INTEGER,
    status              INTEGER NOT NULL DEFAULT 0,
    lamport_clock       INTEGER NOT NULL,
    created_at          INTEGER NOT NULL,
    delivered_at        INTEGER,
    read_at             INTEGER,
    expires_at          INTEGER
);";

pub const CREATE_SESSIONS: &str = "\
CREATE TABLE IF NOT EXISTS sessions (
    session_id          BLOB NOT NULL PRIMARY KEY,
    conversation_id     BLOB NOT NULL,
    peer_user_id        TEXT NOT NULL,
    peer_device_id      BLOB,
    our_device_id       BLOB,
    shared_secret       BLOB,
    root_key            BLOB NOT NULL,
    send_chain_key      BLOB,
    recv_chain_key      BLOB,
    send_message_number INTEGER NOT NULL DEFAULT 0,
    recv_message_number INTEGER NOT NULL DEFAULT 0,
    prev_send_number    INTEGER NOT NULL DEFAULT 0,
    dh_ratchet_private  BLOB,
    dh_ratchet_public   BLOB,
    their_dh_public     BLOB,
    protocol_version    INTEGER NOT NULL DEFAULT 1,
    created_at          INTEGER NOT NULL,
    updated_at          INTEGER NOT NULL,
    is_active           INTEGER NOT NULL DEFAULT 1
);";

pub const CREATE_KEYS: &str = "\
CREATE TABLE IF NOT EXISTS keys (
    key_id              TEXT NOT NULL PRIMARY KEY,
    key_type            TEXT NOT NULL,
    public_key          BLOB NOT NULL,
    private_key         BLOB NOT NULL,
    signature           BLOB,
    is_uploaded         INTEGER NOT NULL DEFAULT 0,
    created_at          INTEGER NOT NULL,
    expires_at          INTEGER
);";

pub const CREATE_PENDING_MESSAGES: &str = "\
CREATE TABLE IF NOT EXISTS pending_messages (
    message_id          BLOB NOT NULL PRIMARY KEY,
    conversation_id     BLOB NOT NULL,
    recipient_id        TEXT NOT NULL,
    encrypted_blob      BLOB NOT NULL,
    padded_length       INTEGER NOT NULL,
    lamport_clock       INTEGER NOT NULL,
    priority            INTEGER NOT NULL DEFAULT 0,
    created_at          INTEGER NOT NULL,
    retry_count         INTEGER NOT NULL DEFAULT 0,
    next_retry_at       INTEGER
);";

pub const ALL_TABLES: [&str; 5] = [
    CREATE_CONVERSATIONS,
    CREATE_MESSAGES,
    CREATE_SESSIONS,
    CREATE_KEYS,
    CREATE_PENDING_MESSAGES,
];

pub fn create_all_tables(conn: &rusqlite::Connection) -> rusqlite::Result<()> {
    for table in &ALL_TABLES {
        conn.execute(table, [])?;
    }
    Ok(())
}
