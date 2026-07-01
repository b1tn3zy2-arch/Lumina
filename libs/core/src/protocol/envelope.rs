use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceId {
    pub device_uuid: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Envelope {
    pub message_id: Vec<u8>,
    pub conversation_id: Vec<u8>,
    pub recipient_id: String,
    pub sender_id: Option<String>,
    pub device_id: String,
    pub sender_devices: Vec<DeviceId>,
    pub priority: u32,
    pub padded_length: u32,
    pub lamport_clock: u64,
    pub created_at_rounded: u64,
    pub encrypted_blob: Vec<u8>,
    pub sender_signature: Vec<u8>,
    pub protocol_version: u32,
    pub content_type: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedPayload {
    pub ciphertext: Vec<u8>,
    pub ephemeral_key: Vec<u8>,
    pub nonce: Vec<u8>,
    pub message_type: u32,
    pub content_version: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TextContent {
    pub encrypted_text: Vec<u8>,
    pub content_hint: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MediaContent {
    pub media_key: Vec<u8>,
    pub media_id: Vec<u8>,
    pub mime_type: String,
    pub file_size: u32,
    pub duration_sec: Option<u32>,
    pub thumbnail_hash: Option<Vec<u8>>,
}
