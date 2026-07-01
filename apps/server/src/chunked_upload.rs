// ─── Chunked Media Upload ────────────────────────────────
// REALTIME.md §3.1: Large files (>50MB) use chunked upload
// over WebTransport Stream 4 with resume support.
//
// Protocol:
//   Client → Server: FRAME_MEDIA_CHUNK(transfer_id, offset, data, is_final)
//   Server → Client: FRAME_MEDIA_CHUNK_ACK(transfer_id, received_offset, next_offset)

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use sha2::{Digest, Sha256};
use prost::Message;
use tokio::sync::RwLock;
use uuid::Uuid;

const MAX_CHUNK_SIZE: usize = 1_048_576;     // 1MB per chunk
const MAX_TRANSFER_SIZE: usize = 500 * MAX_CHUNK_SIZE; // 500MB max total
const TRANSFER_TIMEOUT: Duration = Duration::from_secs(3600); // 1 hour
const MAX_CONCURRENT_TRANSFERS: usize = 32;

#[derive(Debug)]
#[allow(dead_code)]
struct ChunkTransfer {
    transfer_id: Uuid,
    user_id: Uuid,
    filename: String,
    mime_type: String,
    total_size: usize,
    received_size: usize,
    chunks: Vec<Option<Vec<u8>>>,
    chunk_count: usize,
    sha256_hash: String,
    created_at: chrono::DateTime<chrono::Utc>,
    last_activity: chrono::DateTime<chrono::Utc>,
    is_complete: bool,
}

pub struct ChunkUploadManager {
    transfers: RwLock<HashMap<Uuid, ChunkTransfer>>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ChunkAck {
    pub transfer_id: String,
    pub received_offset: usize,
    pub next_offset: usize,
    pub is_complete: bool,
    pub media_id: Option<String>,
    pub error: Option<String>,
}

impl ChunkUploadManager {
    pub fn new() -> Self {
        Self {
            transfers: RwLock::new(HashMap::new()),
        }
    }

    /// Initialize a new chunk transfer
    pub async fn init_transfer(
        &self,
        user_id: Uuid,
        filename: String,
        mime_type: String,
        total_size: usize,
    ) -> Result<(Uuid, usize), String> {
        if total_size > MAX_TRANSFER_SIZE {
            return Err(format!("File too large: {} (max {})", total_size, MAX_TRANSFER_SIZE));
        }

        let transfers = self.transfers.read().await;
        let active_count = transfers.len();
        if active_count >= MAX_CONCURRENT_TRANSFERS {
            return Err("Too many concurrent uploads".into());
        }
        drop(transfers);

        let chunk_count = (total_size + MAX_CHUNK_SIZE - 1) / MAX_CHUNK_SIZE;
        let transfer_id = Uuid::now_v7();

        let transfer = ChunkTransfer {
            transfer_id,
            user_id,
            filename,
            mime_type,
            total_size,
            received_size: 0,
            chunks: vec![None; chunk_count],
            chunk_count,
            sha256_hash: String::new(),
            created_at: chrono::Utc::now(),
            last_activity: chrono::Utc::now(),
            is_complete: false,
        };

        self.transfers.write().await.insert(transfer_id, transfer);
        Ok((transfer_id, MAX_CHUNK_SIZE))
    }

    /// Receive a chunk. Returns Some(ChunkAck) if chunk was processed.
    /// Returns error if chunk is invalid or transfer doesn't exist.
    pub async fn receive_chunk(
        &self,
        transfer_id: &Uuid,
        user_id: Uuid,
        offset: usize,
        data: Vec<u8>,
        is_final: bool,
    ) -> Result<ChunkAck, String> {
        let mut transfers = self.transfers.write().await;
        let transfer = transfers
            .get_mut(transfer_id)
            .ok_or_else(|| "Transfer not found".to_string())?;

        if transfer.user_id != user_id {
            return Err("User mismatch".into());
        }

        if transfer.is_complete {
            return Err("Transfer already complete".into());
        }

        if data.len() > MAX_CHUNK_SIZE {
            return Err(format!("Chunk too large: {} (max {})", data.len(), MAX_CHUNK_SIZE));
        }

        let chunk_index = offset / MAX_CHUNK_SIZE;
        if chunk_index >= transfer.chunk_count {
            return Err(format!("Chunk index out of bounds: {} >= {}", chunk_index, transfer.chunk_count));
        }

        if transfer.chunks[chunk_index].is_some() {
            // Duplicate chunk — skip but acknowledge
            let next_offset = transfer.received_size;
            return Ok(ChunkAck {
                transfer_id: transfer_id.to_string(),
                received_offset: offset,
                next_offset,
                is_complete: false,
                media_id: None,
                error: None,
            });
        }

        transfer.chunks[chunk_index] = Some(data);
        transfer.received_size += transfer.chunks[chunk_index].as_ref().map(|d| d.len()).unwrap_or(0);
        transfer.last_activity = chrono::Utc::now();

        // Check if complete
        if is_final && transfer.received_size >= transfer.total_size {
            transfer.is_complete = true;
        }

        let next_offset = transfer.received_size;

        if transfer.is_complete {
            // All chunks received — assemble and compute hash
            let mut all_data = Vec::with_capacity(transfer.total_size);
            for chunk in &transfer.chunks {
                if let Some(data) = chunk {
                    all_data.extend_from_slice(data);
                }
            }

            let hash = hex::encode(Sha256::digest(&all_data));
            transfer.sha256_hash = hash;

            // Transfer is complete; the caller should upload to S3
            let ack = ChunkAck {
                transfer_id: transfer_id.to_string(),
                received_offset: offset,
                next_offset: transfer.total_size,
                is_complete: true,
                media_id: Some(Uuid::now_v7().to_string()),
                error: None,
            };

            return Ok(ack);
        }

        Ok(ChunkAck {
            transfer_id: transfer_id.to_string(),
            received_offset: offset,
            next_offset,
            is_complete: false,
            media_id: None,
            error: None,
        })
    }

    /// Get assembled data for a completed transfer
    pub async fn get_assembled_data(&self, transfer_id: &Uuid) -> Option<Vec<u8>> {
        let transfers = self.transfers.read().await;
        let transfer = transfers.get(transfer_id)?;

        if !transfer.is_complete {
            return None;
        }

        let mut all_data = Vec::with_capacity(transfer.total_size);
        for chunk in &transfer.chunks {
            if let Some(data) = chunk {
                all_data.extend_from_slice(data);
            }
        }

        Some(all_data)
    }

    /// Remove completed/expired transfer
    pub async fn remove_transfer(&self, transfer_id: &Uuid) {
        self.transfers.write().await.remove(transfer_id);
    }

    /// Clean up stale transfers
    pub async fn cleanup(&self) {
        let now = chrono::Utc::now();
        let stale: Vec<Uuid> = {
            let transfers = self.transfers.read().await;
            transfers
                .iter()
                .filter(|(_, t)| (now - t.last_activity).num_seconds() > TRANSFER_TIMEOUT.as_secs() as i64)
                .map(|(id, _)| *id)
                .collect()
        };

        if !stale.is_empty() {
            let mut transfers = self.transfers.write().await;
            for id in stale {
                transfers.remove(&id);
            }
        }
    }

    /// Get transfer info (for resume)
    pub async fn get_transfer_info(
        &self,
        transfer_id: &Uuid,
    ) -> Option<(usize, usize, bool)> {
        let transfers = self.transfers.read().await;
        let transfer = transfers.get(transfer_id)?;
        Some((transfer.received_size, transfer.total_size, transfer.is_complete))
    }
}

// ─── WebTransport frame handler ──────────────────────────

#[derive(prost::Message, Clone)]
pub struct MediaChunkFrame {
    #[prost(bytes, tag = 1)]
    pub transfer_id: Vec<u8>,
    #[prost(uint64, tag = 2)]
    pub offset: u64,
    #[prost(bytes, tag = 3)]
    pub data: Vec<u8>,
    #[prost(bool, tag = 4)]
    pub is_final: bool,
    #[prost(string, tag = 5)]
    pub filename: String,
    #[prost(string, tag = 6)]
    pub mime_type: String,
    #[prost(uint64, tag = 7)]
    pub total_size: u64,
}

#[derive(prost::Message, Clone)]
pub struct MediaChunkAckFrame {
    #[prost(bytes, tag = 1)]
    pub transfer_id: Vec<u8>,
    #[prost(uint64, tag = 2)]
    pub received_offset: u64,
    #[prost(uint64, tag = 3)]
    pub next_offset: u64,
    #[prost(bool, tag = 4)]
    pub is_complete: bool,
    #[prost(bytes, tag = 5)]
    pub media_id: Vec<u8>,
    #[prost(uint32, tag = 6)]
    pub error_code: u32,
}

/// Handle an incoming media chunk frame from WebTransport Stream 4
pub async fn handle_media_chunk(
    manager: &Arc<ChunkUploadManager>,
    payload: &[u8],
    user_id: Uuid,
) -> Result<Vec<u8>, String> {
    let frame = MediaChunkFrame::decode(payload)
        .map_err(|e| format!("Failed to decode chunk frame: {e}"))?;

    let transfer_id = Uuid::from_slice(&frame.transfer_id)
        .map_err(|_| "Invalid transfer_id UUID".to_string())?;

    // For the first chunk (offset=0), data contains the init info
    if frame.offset == 0 && frame.total_size > 0 {
        let (tid, _) = manager
            .init_transfer(
                user_id,
                frame.filename.clone(),
                frame.mime_type.clone(),
                frame.total_size as usize,
            )
            .await
            .map_err(|e| format!("Init failed: {e}"))?;

        let resp_frame = MediaChunkAckFrame {
            transfer_id: tid.as_bytes().to_vec(),
            received_offset: 0,
            next_offset: 0,
            is_complete: false,
            media_id: vec![],
            error_code: 0,
        };

        let mut buf = Vec::new();
        resp_frame.encode(&mut buf).map_err(|e| format!("Encode error: {e}"))?;
        return Ok(buf);
    }

    let ack = manager
        .receive_chunk(
            &transfer_id,
            user_id,
            frame.offset as usize,
            frame.data,
            frame.is_final,
        )
        .await
        .map_err(|e| format!("Chunk receive error: {e}"))?;

    let media_id = ack.media_id.as_ref().map(|m| m.as_bytes().to_vec()).unwrap_or_default();

    let resp_frame = MediaChunkAckFrame {
        transfer_id: transfer_id.as_bytes().to_vec(),
        received_offset: ack.received_offset as u64,
        next_offset: ack.next_offset as u64,
        is_complete: ack.is_complete,
        media_id,
        error_code: if ack.error.is_some() { 1 } else { 0 },
    };

    let mut buf = Vec::new();
    resp_frame.encode(&mut buf).map_err(|e| format!("Encode error: {e}"))?;
    Ok(buf)
}

// ─── Cleanup task ────────────────────────────────────────

pub async fn cleanup_loop(manager: Arc<ChunkUploadManager>) {
    let mut interval = tokio::time::interval(Duration::from_secs(120));
    loop {
        interval.tick().await;
        manager.cleanup().await;
    }
}
