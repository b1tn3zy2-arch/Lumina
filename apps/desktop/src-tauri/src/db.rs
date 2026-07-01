use std::sync::Mutex;

use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS identity_keys (
    id INTEGER PRIMARY KEY CHECK(id = 1),
    seed_phrase_hash BLOB NOT NULL,
    secret_key BLOB NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    conversation_id BLOB NOT NULL,
    peer_user_id TEXT NOT NULL,
    peer_identity_key BLOB NOT NULL,
    peer_spk BLOB NOT NULL,
    ratchet_state BLOB,
    device_id BLOB NOT NULL DEFAULT x'00',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (conversation_id, peer_user_id)
);

CREATE TABLE IF NOT EXISTS pre_keys (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    key_type TEXT NOT NULL,
    key_id INTEGER NOT NULL,
    private_key BLOB NOT NULL,
    public_key BLOB NOT NULL,
    signature BLOB,
    created_at INTEGER NOT NULL,
    UNIQUE(key_type, key_id)
);

CREATE TABLE IF NOT EXISTS conversations (
    conversation_id BLOB PRIMARY KEY,
    peer_user_id TEXT NOT NULL,
    peer_display_name TEXT,
    last_message_text TEXT,
    last_message_at INTEGER,
    unread_count INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS messages (
    message_id BLOB PRIMARY KEY,
    conversation_id BLOB NOT NULL,
    sender_user_id TEXT NOT NULL,
    plaintext BLOB,
    status INTEGER NOT NULL DEFAULT 0,
    lamport_clock INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_messages_conv ON messages(conversation_id, created_at);

CREATE TABLE IF NOT EXISTS pending_outgoing (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    conversation_id BLOB NOT NULL,
    peer_user_id TEXT NOT NULL,
    plaintext BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    retry_count INTEGER NOT NULL DEFAULT 0
);
";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConversationRow {
    pub conversation_id: Vec<u8>,
    pub peer_user_id: String,
    pub peer_display_name: Option<String>,
    pub last_message_text: Option<String>,
    pub last_message_at: Option<i64>,
    pub unread_count: i64,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessageRow {
    pub message_id: Vec<u8>,
    pub conversation_id: Vec<u8>,
    pub sender_user_id: String,
    pub plaintext: Option<Vec<u8>>,
    pub status: i64,
    pub lamport_clock: i64,
    pub created_at: i64,
}

pub struct LocalStore {
    conn: Mutex<Connection>,
}

impl LocalStore {
    pub fn open(path: &std::path::Path) -> Result<Self, String> {
        let conn = Connection::open(path).map_err(|e| format!("DB open failed: {e}"))?;
        conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;")
            .map_err(|e| format!("DB pragma failed: {e}"))?;
        conn.execute_batch(SCHEMA)
            .map_err(|e| format!("DB schema failed: {e}"))?;
        // Add lamport_clock column for sessions (idempotent via ignoring error)
        let _ = conn.execute_batch(
            "ALTER TABLE sessions ADD COLUMN lamport_clock INTEGER NOT NULL DEFAULT 0;",
        );
        let _ = conn.execute_batch(
            "ALTER TABLE pending_outgoing ADD COLUMN lamport_clock INTEGER NOT NULL DEFAULT 0;",
        );
        Ok(Self { conn: Mutex::new(conn) })
    }

    #[allow(dead_code)]
    pub fn open_in_memory() -> Result<Self, String> {
        let conn = Connection::open_in_memory()
            .map_err(|e| format!("DB open failed: {e}"))?;
        conn.execute_batch(SCHEMA)
            .map_err(|e| format!("DB schema failed: {e}"))?;
        Ok(Self { conn: Mutex::new(conn) })
    }

    // ─── Identity keys ───────────────────────────────────

    pub fn save_identity_key(&self, seed_phrase_hash: &[u8], secret_key: &[u8; 32]) -> Result<(), String> {
        self.conn.lock().unwrap()
            .execute(
                "INSERT OR REPLACE INTO identity_keys (id, seed_phrase_hash, secret_key) VALUES (1, ?1, ?2)",
                params![seed_phrase_hash, secret_key.as_slice()],
            )
            .map_err(|e| format!("Save identity key failed: {e}"))?;
        Ok(())
    }

    pub fn get_identity_key(&self) -> Result<Option<(Vec<u8>, Vec<u8>)>, String> {
        let guard = self.conn.lock().unwrap();
        let mut stmt = guard.prepare("SELECT seed_phrase_hash, secret_key FROM identity_keys WHERE id = 1")
            .map_err(|e| format!("Query identity key failed: {e}"))?;
        let result = stmt
            .query_row([], |row| Ok((row.get(0)?, row.get(1)?)))
            .ok();
        Ok(result)
    }

    // ─── Conversations ───────────────────────────────────

    pub fn get_conversations(&self) -> Result<Vec<ConversationRow>, String> {
        let guard = self.conn.lock().unwrap();
        let mut stmt = guard.prepare(
            "SELECT conversation_id, peer_user_id, peer_display_name, \
                    last_message_text, last_message_at, unread_count, created_at \
             FROM conversations ORDER BY COALESCE(last_message_at, created_at) DESC",
        )
        .map_err(|e| format!("Query conversations failed: {e}"))?;
        let rows = stmt
            .query_map([], |row| {
                Ok(ConversationRow {
                    conversation_id: row.get(0)?,
                    peer_user_id: row.get(1)?,
                    peer_display_name: row.get(2)?,
                    last_message_text: row.get(3)?,
                    last_message_at: row.get(4)?,
                    unread_count: row.get(5)?,
                    created_at: row.get(6)?,
                })
            })
            .map_err(|e| format!("Map conversations failed: {e}"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("Collect conversations failed: {e}"))?;
        Ok(rows)
    }

    #[allow(dead_code)]
    pub fn upsert_conversation(
        &self,
        conversation_id: &[u8],
        peer_user_id: &str,
        peer_display_name: Option<&str>,
    ) -> Result<(), String> {
        let now = chrono::Utc::now().timestamp_millis();
        self.conn.lock().unwrap()
            .execute(
                "INSERT INTO conversations (conversation_id, peer_user_id, peer_display_name, created_at) \
                 VALUES (?1, ?2, ?3, ?4) \
                 ON CONFLICT(conversation_id) DO UPDATE SET \
                 peer_display_name = COALESCE(?3, peer_display_name)",
                params![conversation_id, peer_user_id, peer_display_name, now],
            )
            .map_err(|e| format!("Upsert conversation failed: {e}"))?;
        Ok(())
    }

    // ─── Messages ────────────────────────────────────────

    pub fn insert_message(&self, msg: &MessageRow) -> Result<(), String> {
        self.conn.lock().unwrap()
            .execute(
                "INSERT OR IGNORE INTO messages \
                 (message_id, conversation_id, sender_user_id, plaintext, status, lamport_clock, created_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    msg.message_id,
                    msg.conversation_id,
                    msg.sender_user_id,
                    msg.plaintext,
                    msg.status,
                    msg.lamport_clock,
                    msg.created_at,
                ],
            )
            .map_err(|e| format!("Insert message failed: {e}"))?;
        Ok(())
    }

    // ─── Sessions (Ratchet state) ────────────────────

    pub fn save_session(
        &self,
        conversation_id: &[u8],
        peer_user_id: &str,
        peer_identity_key: &[u8],
        peer_spk: &[u8],
        ratchet_state: Option<&[u8]>,
        lamport_clock: i64,
    ) -> Result<(), String> {
        let now = chrono::Utc::now().timestamp_millis();
        self.conn.lock().unwrap()
            .execute(
                "INSERT OR REPLACE INTO sessions \
                 (conversation_id, peer_user_id, peer_identity_key, peer_spk, ratchet_state, created_at, updated_at, lamport_clock) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6, ?7)",
                params![
                    conversation_id,
                    peer_user_id,
                    peer_identity_key,
                    peer_spk,
                    ratchet_state,
                    now,
                    lamport_clock,
                ],
            )
            .map_err(|e| format!("Save session failed: {e}"))?;
        Ok(())
    }

    #[allow(clippy::type_complexity)]
    pub fn get_session(
        &self,
        conversation_id: &[u8],
    ) -> Result<Option<(String, Vec<u8>, Vec<u8>, Option<Vec<u8>>, i64)>, String> {
        let guard = self.conn.lock().unwrap();
        let mut stmt = guard.prepare(
            "SELECT peer_user_id, peer_identity_key, peer_spk, ratchet_state, lamport_clock \
             FROM sessions WHERE conversation_id = ?1",
        )
        .map_err(|e| format!("Query session failed: {e}"))?;
        let result = stmt
            .query_row(params![conversation_id], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, Option<Vec<u8>>>(3)?,
                    row.get::<_, i64>(4)?,
                ))
            })
            .ok();
        Ok(result)
    }

    pub fn delete_session(&self, conversation_id: &[u8]) -> Result<(), String> {
        self.conn.lock().unwrap()
            .execute(
                "DELETE FROM sessions WHERE conversation_id = ?1",
                params![conversation_id],
            )
            .map_err(|e| format!("Delete session failed: {e}"))?;
        Ok(())
    }

    // ─── Pre-keys (SPK + OTPK) ───────────────────────

    pub fn save_pre_key(
        &self,
        key_type: &str,
        key_id: u32,
        private_key: &[u8],
        public_key: &[u8],
        signature: Option<&[u8]>,
    ) -> Result<(), String> {
        let now = chrono::Utc::now().timestamp_millis();
        self.conn.lock().unwrap()
            .execute(
                "INSERT OR REPLACE INTO pre_keys (key_type, key_id, private_key, public_key, signature, created_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![key_type, key_id, private_key, public_key, signature, now],
            )
            .map_err(|e| format!("Save pre-key failed: {e}"))?;
        Ok(())
    }

    pub fn get_pre_keys(
        &self,
        key_type: &str,
    ) -> Result<Vec<(u32, Vec<u8>, Vec<u8>, Option<Vec<u8>>)>, String> {
        let guard = self.conn.lock().unwrap();
        let mut stmt = guard.prepare(
            "SELECT key_id, private_key, public_key, signature \
             FROM pre_keys WHERE key_type = ?1 ORDER BY key_id ASC",
        )
        .map_err(|e| format!("Query pre-keys failed: {e}"))?;
        let rows = stmt
            .query_map(params![key_type], |row| {
                Ok((
                    row.get::<_, u32>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, Option<Vec<u8>>>(3)?,
                ))
            })
            .map_err(|e| format!("Map pre-keys failed: {e}"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("Collect pre-keys failed: {e}"))?;
        Ok(rows)
    }

    pub fn delete_pre_keys(&self, key_type: &str) -> Result<(), String> {
        self.conn.lock().unwrap()
            .execute(
                "DELETE FROM pre_keys WHERE key_type = ?1",
                params![key_type],
            )
            .map_err(|e| format!("Delete pre-keys failed: {e}"))?;
        Ok(())
    }

    pub fn get_messages(
        &self,
        conversation_id: &[u8],
        limit: i64,
        offset: i64,
    ) -> Result<Vec<MessageRow>, String> {
        let guard = self.conn.lock().unwrap();
        let mut stmt = guard.prepare(
            "SELECT message_id, conversation_id, sender_user_id, plaintext, \
                    status, lamport_clock, created_at \
             FROM messages WHERE conversation_id = ?1 \
             ORDER BY created_at ASC LIMIT ?2 OFFSET ?3",
        )
        .map_err(|e| format!("Query messages failed: {e}"))?;
        let rows = stmt
            .query_map(params![conversation_id, limit, offset], |row| {
                Ok(MessageRow {
                    message_id: row.get(0)?,
                    conversation_id: row.get(1)?,
                    sender_user_id: row.get(2)?,
                    plaintext: row.get(3)?,
                    status: row.get(4)?,
                    lamport_clock: row.get(5)?,
                    created_at: row.get(6)?,
                })
            })
            .map_err(|e| format!("Map messages failed: {e}"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("Collect messages failed: {e}"))?;
        Ok(rows)
    }

    // ─── Pending outgoing (offline queue) ─────────────

    pub fn insert_pending_outgoing(
        &self,
        conversation_id: &[u8],
        peer_user_id: &str,
        plaintext: &[u8],
    ) -> Result<i64, String> {
        let now = chrono::Utc::now().timestamp_millis();
        let id = self.conn.lock().unwrap()
            .execute(
                "INSERT INTO pending_outgoing (conversation_id, peer_user_id, plaintext, created_at) \
                 VALUES (?1, ?2, ?3, ?4)",
                params![conversation_id, peer_user_id, plaintext, now],
            )
            .map_err(|e| format!("Insert pending outgoing failed: {e}"))?;
        Ok(id as i64)
    }

    pub fn get_pending_outgoing(&self) -> Result<Vec<PendingOutgoingRow>, String> {
        let guard = self.conn.lock().unwrap();
        let mut stmt = guard.prepare(
            "SELECT id, conversation_id, peer_user_id, plaintext, created_at, retry_count \
             FROM pending_outgoing ORDER BY created_at ASC",
        )
        .map_err(|e| format!("Query pending outgoing failed: {e}"))?;
        let rows = stmt
            .query_map([], |row| {
                Ok(PendingOutgoingRow {
                    id: row.get(0)?,
                    conversation_id: row.get(1)?,
                    peer_user_id: row.get(2)?,
                    plaintext: row.get(3)?,
                    created_at: row.get(4)?,
                    retry_count: row.get(5)?,
                })
            })
            .map_err(|e| format!("Map pending outgoing failed: {e}"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("Collect pending outgoing failed: {e}"))?;
        Ok(rows)
    }

    pub fn delete_pending_outgoing(&self, id: i64) -> Result<(), String> {
        self.conn.lock().unwrap()
            .execute(
                "DELETE FROM pending_outgoing WHERE id = ?1",
                params![id],
            )
            .map_err(|e| format!("Delete pending outgoing failed: {e}"))?;
        Ok(())
    }

    pub fn increment_pending_retry(&self, id: i64) -> Result<(), String> {
        self.conn.lock().unwrap()
            .execute(
                "UPDATE pending_outgoing SET retry_count = retry_count + 1 WHERE id = ?1",
                params![id],
            )
            .map_err(|e| format!("Increment retry failed: {e}"))?;
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingOutgoingRow {
    pub id: i64,
    pub conversation_id: Vec<u8>,
    pub peer_user_id: String,
    pub plaintext: Vec<u8>,
    pub created_at: i64,
    pub retry_count: i64,
}
