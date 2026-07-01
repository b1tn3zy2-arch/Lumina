use rusqlite::{params, Connection, Result};

use crate::error::CoreError;

pub struct SessionStore<'a> {
    conn: &'a Connection,
}

impl<'a> SessionStore<'a> {
    pub fn new(conn: &'a Connection) -> Self {
        Self { conn }
    }

    pub fn get_session(
        &self,
        conversation_id: &[u8],
        device_id: &[u8],
    ) -> Result<Option<Vec<u8>>, CoreError> {
        let mut stmt = self
            .conn
            .prepare_cached(
                "SELECT root_key FROM sessions WHERE conversation_id = ?1 AND our_device_id = ?2",
            )
            .map_err(|e| CoreError::Storage(e.to_string()))?;

        let result = stmt
            .query_row(params![conversation_id, device_id], |row| {
                row.get::<_, Vec<u8>>(0)
            })
            .ok();

        Ok(result)
    }

    pub fn save_session(
        &self,
        conversation_id: &[u8],
        peer_user_id: &str,
        device_id: &[u8],
        root_key: &[u8; 32],
    ) -> Result<(), CoreError> {
        let now = chrono::Utc::now().timestamp_millis();
        self.conn
            .execute(
                "INSERT OR REPLACE INTO sessions \
                 (session_id, conversation_id, peer_user_id, our_device_id, root_key, \
                  send_message_number, recv_message_number, prev_send_number, \
                  protocol_version, created_at, updated_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, 0, 0, 0, 1, ?6, ?6)",
                params![
                    hex::encode(conversation_id),
                    conversation_id,
                    peer_user_id,
                    device_id,
                    root_key.as_slice(),
                    now
                ],
            )
            .map_err(|e| CoreError::Storage(e.to_string()))?;

        Ok(())
    }
}
