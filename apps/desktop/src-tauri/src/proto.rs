use prost::Message;

// ─── Padding helpers (mirrors server proto) ────────────

/// Pads message payload to 256 bytes with random data
pub fn pad_message(data: &mut Vec<u8>) {
    let target = 256usize;
    if data.len() < target {
        let pad_len = target - data.len();
        let mut rng = rand::thread_rng();
        use rand::Rng;
        data.extend(std::iter::repeat_with(|| rng.r#gen::<u8>()).take(pad_len));
    }
}

/// Strips padding from data (assumes first N meaningful bytes)
pub fn strip_padding(data: &[u8], original_len: usize) -> &[u8] {
    &data[..original_len.min(data.len())]
}

// ─── Envelope protobuf types ───────────────────────────

#[derive(Message, Clone, PartialEq)]
pub struct MessageId {
    #[prost(bytes, tag = 1)]
    pub uuid: Vec<u8>,
}

#[derive(Message, Clone, PartialEq)]
pub struct RecipientId {
    #[prost(string, tag = 1)]
    pub domain: String,
    #[prost(bytes, tag = 2)]
    pub user_uuid: Vec<u8>,
}

#[derive(Message, Clone, PartialEq)]
pub struct SenderId {
    #[prost(string, tag = 1)]
    pub username: String,
    #[prost(string, tag = 2)]
    pub domain: String,
    #[prost(bytes, tag = 3)]
    pub user_uuid: Vec<u8>,
}

#[derive(Message, Clone, PartialEq)]
pub struct DeviceId {
    #[prost(bytes, tag = 1)]
    pub device_uuid: Vec<u8>,
}

#[derive(Message, Clone, PartialEq)]
pub struct Envelope {
    #[prost(message, tag = 1)]
    pub message_id: Option<MessageId>,
    #[prost(message, tag = 2)]
    pub conversation_id: Option<MessageId>,
    #[prost(message, tag = 3)]
    pub recipient_id: Option<RecipientId>,
    #[prost(message, tag = 4)]
    pub sender_id: Option<SenderId>,
    #[prost(message, tag = 5)]
    pub device_id: Option<DeviceId>,
    #[prost(message, repeated, tag = 6)]
    pub sender_devices: Vec<DeviceId>,
    #[prost(uint32, tag = 7)]
    pub priority: u32,
    #[prost(uint32, tag = 8)]
    pub padded_length: u32,
    #[prost(uint64, tag = 9)]
    pub lamport_clock: u64,
    #[prost(uint64, tag = 10)]
    pub created_at_rounded: u64,
    #[prost(bytes, tag = 11)]
    pub encrypted_blob: Vec<u8>,
    #[prost(bytes, tag = 12)]
    pub sender_signature: Vec<u8>,
    #[prost(uint32, tag = 13)]
    pub protocol_version: u32,
    #[prost(uint32, tag = 21)]
    pub content_type: u32,
}

pub const CONTENT_TYPE_CHAT: u32 = 0;
pub const CONTENT_TYPE_DELETE: u32 = 5;
pub const CONTENT_TYPE_REPLY: u32 = 10;
pub const CONTENT_TYPE_FORWARD: u32 = 11;
pub const CONTENT_TYPE_POLL: u32 = 12;
pub const CONTENT_TYPE_POLL_VOTE: u32 = 13;
pub const CONTENT_TYPE_EDIT: u32 = 14;
pub const CONTENT_TYPE_MENTION: u32 = 15;

#[derive(Message, Clone, PartialEq)]
pub struct EncryptedPayload {
    #[prost(bytes, tag = 1)]
    pub ciphertext: Vec<u8>,
    #[prost(bytes, tag = 2)]
    pub ephemeral_key: Vec<u8>,
    #[prost(bytes, tag = 3)]
    pub nonce: Vec<u8>,
    #[prost(uint32, tag = 4)]
    pub message_type: u32,
    #[prost(uint32, tag = 5)]
    pub content_version: u32,
}

#[derive(Message, Clone, PartialEq)]
pub struct TextMessage {
    #[prost(bytes, tag = 1)]
    pub encrypted_text: Vec<u8>,
    #[prost(uint32, tag = 2)]
    pub content_hint: u32,
}

// ─── WebSocket sync protobuf types ─────────────────────

#[derive(Message, Clone, PartialEq)]
pub struct SyncRequest {
    #[prost(uint32, tag = 1)]
    pub request_id: u32,
    #[prost(message, tag = 2)]
    pub last_message_id: Option<MessageId>,
    #[prost(uint64, tag = 3)]
    pub last_lamport_clock: u64,
    #[prost(uint32, tag = 4)]
    pub filter: u32,
    #[prost(uint32, tag = 5)]
    pub batch_size: u32,
}

#[derive(Message, Clone, PartialEq)]
pub struct SyncResponse {
    #[prost(uint32, tag = 1)]
    pub request_id: u32,
    #[prost(message, repeated, tag = 2)]
    pub messages: Vec<Envelope>,
    #[prost(bool, tag = 3)]
    pub has_more: bool,
    #[prost(message, tag = 4)]
    pub next_cursor: Option<MessageId>,
    #[prost(int64, tag = 5)]
    pub server_time: i64,
}

#[derive(Message, Clone, PartialEq)]
pub struct AuthFrame {
    #[prost(bytes, tag = 1)]
    pub device_id: Vec<u8>,
    #[prost(uint32, tag = 2)]
    pub session_version: u32,
    #[prost(uint32, repeated, tag = 3)]
    pub supported_features: Vec<u32>,
}

#[derive(Message, Clone, PartialEq)]
pub struct AuthResponseFrame {
    #[prost(bytes, tag = 1)]
    pub session_id: Vec<u8>,
    #[prost(uint32, tag = 2)]
    pub heartbeat_interval_ms: u32,
    #[prost(uint32, repeated, tag = 3)]
    pub server_features: Vec<u32>,
    #[prost(uint32, tag = 4)]
    pub protocol_version: u32,
}

#[derive(Message, Clone, PartialEq)]
pub struct AckFrame {
    #[prost(message, repeated, tag = 1)]
    pub message_ids: Vec<MessageId>,
}

#[derive(Message, Clone, PartialEq)]
pub struct Heartbeat {}

#[derive(Message, Clone, PartialEq)]
pub struct TypingFrame {
    #[prost(bytes, tag = 1)]
    pub conversation_id: Vec<u8>,
    #[prost(bool, tag = 2)]
    pub is_typing: bool,
    #[prost(int64, tag = 3)]
    pub timestamp: i64,
}

#[derive(Message, Clone, PartialEq)]
pub struct PresenceFrame {
    #[prost(uint32, tag = 1)]
    pub status: u32,
    #[prost(int64, tag = 2)]
    pub last_seen: i64,
}

pub const PRESENCE_ONLINE: u32 = 0;
pub const PRESENCE_OFFLINE: u32 = 1;
pub const PRESENCE_IDLE: u32 = 2;

// ─── Feature flags (advertised in AuthFrame) ───────────

pub const FEATURE_PUSH: u32 = 1;
pub const FEATURE_BATCH_ACK: u32 = 2;
pub const FEATURE_SYNC_V2: u32 = 3;
pub const FEATURE_PADDING: u32 = 4;
pub const FEATURE_MEDIA_STREAMING: u32 = 5;

// ─── WS binary frame constants ─────────────────────────
// Wire format: [frame_type: u32 LE][payload_len: u32 LE][payload: bytes]

pub const FRAME_AUTH: u32 = 0;
pub const FRAME_AUTH_RESPONSE: u32 = 1;
pub const FRAME_HEARTBEAT: u32 = 2;
pub const FRAME_KEEPALIVE: u32 = 3;
pub const FRAME_ACK: u32 = 4;
pub const FRAME_RECEIPT: u32 = 5;
pub const FRAME_SYNC_REQUEST: u32 = 6;
pub const FRAME_SYNC_RESPONSE: u32 = 7;
pub const FRAME_URGENT_MESSAGE: u32 = 8;
pub const FRAME_MEDIA_CHUNK: u32 = 9;
pub const FRAME_MEDIA_CHUNK_ACK: u32 = 10;
pub const FRAME_ERROR: u32 = 11;
pub const FRAME_GOAWAY: u32 = 12;
pub const FRAME_TYPING: u32 = 13;
pub const FRAME_PRESENCE: u32 = 14;
pub const FRAME_CALL_OFFER: u32 = 15;
pub const FRAME_CALL_ANSWER: u32 = 16;
pub const FRAME_CALL_ICE: u32 = 17;
pub const FRAME_CALL_HANGUP: u32 = 18;
pub const FRAME_CALL_RING: u32 = 19;
pub const FRAME_SCREEN_SHARE: u32 = 20;
pub const FRAME_SCREEN_SHARE_STOP: u32 = 21;
pub const FRAME_E2EE_KEYS: u32 = 22;

// ─── Binary frame encoding/decoding ────────────────────

/// Write a binary frame: [frame_type: u32 LE][payload_len: u32 LE][payload]
pub fn encode_frame(frame_type: u32, payload: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(8 + payload.len());
    buf.extend_from_slice(&frame_type.to_le_bytes());
    buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    buf.extend_from_slice(payload);
    buf
}

/// Parse a binary frame header, returning (frame_type, payload_len)
/// Returns None if buffer is too short (< 8 bytes).
pub fn parse_frame_header(data: &[u8]) -> Option<(u32, u32)> {
    if data.len() < 8 {
        return None;
    }
    let frame_type = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    let payload_len = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);
    Some((frame_type, payload_len))
}
