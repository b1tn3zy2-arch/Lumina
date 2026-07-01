use rusqlite::{params, Connection, Result};
use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::protocol::Envelope;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredMessage {
    pub message_id: Vec<u8>,
    pub conversation_id: Vec<u8>,
    pub sender_user_id: String,
    pub message_type: u32,
    pub plaintext: Option<Vec<u8>>,
    pub status: u32,
    pub lamport_clock: u64,
    pub created_at: i64,
}

pub struct MessageStore<'a> {
    conn: &'a Connection,
}

impl<'a> MessageStore<'a> {
    pub fn new(conn: &'a Connection) -> Self {
        Self { conn }
    }

    pub fn insert_incoming(
        &self,
        envelope: &Envelope,
        plaintext: &[u8],
    ) -> Result<(), CoreError> {
        let now = chrono::Utc::now().timestamp_millis();
        self.conn
            .execute(
                "INSERT OR IGNORE INTO messages \
                 (message_id, conversation_id, sender_user_id, plaintext, \
                  encrypted_payload, protocol_version, status, lamport_clock, created_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1, ?7, ?8)",
                params![
                    &envelope.message_id,
                    &envelope.conversation_id,
                    envelope.sender_id.as_deref().unwrap_or("unknown"),
                    plaintext,
                    &envelope.encrypted_blob,
                    envelope.protocol_version,
                    envelope.lamport_clock,
                    now
                ],
            )
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn insert_outgoing(
        &self,
        conversation_id: &[u8],
        recipient_id: &str,
        plaintext: &[u8],
        encrypted_blob: &[u8],
        lamport_clock: u64,
    ) -> Result<Vec<u8>, CoreError> {
        let message_id = uuid::Uuid::now_v7();
        let now = chrono::Utc::now().timestamp_millis();

        self.conn
            .execute(
                "INSERT INTO messages \
                 (message_id, conversation_id, sender_user_id, plaintext, \
                  encrypted_payload, status, lamport_clock, created_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6, ?7)",
                params![
                    message_id.as_bytes(),
                    conversation_id,
                    recipient_id,
                    plaintext,
                    encrypted_blob,
                    lamport_clock,
                    now
                ],
            )
            .map_err(|e| CoreError::Storage(e.to_string()))?;

        Ok(message_id.as_bytes().to_vec())
    }

    pub fn get_messages(
        &self,
        conversation_id: &[u8],
        limit: u32,
        offset: u32,
    ) -> Result<Vec<StoredMessage>, CoreError> {
        let mut stmt = self
            .conn
            .prepare_cached(
                "SELECT message_id, conversation_id, sender_user_id, message_type, \
                        plaintext, status, lamport_clock, created_at \
                 FROM messages WHERE conversation_id = ?1 \
                 ORDER BY created_at ASC LIMIT ?2 OFFSET ?3",
            )
            .map_err(|e| CoreError::Storage(e.to_string()))?;

        let messages = stmt
            .query_map(params![conversation_id, limit, offset], |row| {
                Ok(StoredMessage {
                    message_id: row.get(0)?,
                    conversation_id: row.get(1)?,
                    sender_user_id: row.get(2)?,
                    message_type: row.get(3)?,
                    plaintext: row.get(4)?,
                    status: row.get(5)?,
                    lamport_clock: row.get(6)?,
                    created_at: row.get(7)?,
                })
            })
            .map_err(|e| CoreError::Storage(e.to_string()))?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| CoreError::Storage(e.to_string()))?;

        Ok(messages)
    }
}
