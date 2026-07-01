pub mod envelope {
    use prost::Message;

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

    /// Pads file payload to 1MB with random data
    pub fn pad_file(data: &mut Vec<u8>) {
        let target = 1_048_576usize;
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

    #[derive(Message, Clone, PartialEq)]
    pub struct MediaMessage {
        #[prost(bytes, tag = 1)]
        pub media_key: Vec<u8>,
        #[prost(bytes, tag = 2)]
        pub media_id: Vec<u8>,
        #[prost(string, tag = 3)]
        pub mime_type: String,
        #[prost(uint32, tag = 4)]
        pub file_size: u32,
        #[prost(uint32, optional, tag = 5)]
        pub duration_sec: Option<u32>,
        #[prost(bytes, optional, tag = 6)]
        pub thumbnail_hash: Option<Vec<u8>>,
    }

    #[derive(Message, Clone, PartialEq)]
    pub struct ReactionMessage {
        #[prost(bytes, tag = 1)]
        pub target_message_id: Vec<u8>,
        #[prost(string, tag = 2)]
        pub emoji: String,
    }

    #[derive(Message, Clone, PartialEq)]
    pub struct DeleteMessage {
        #[prost(bytes, tag = 1)]
        pub target_message_id: Vec<u8>,
        #[prost(bool, tag = 2)]
        pub for_everyone: bool,
    }
}

pub mod sync_proto {
    use prost::Message;

    #[derive(Message, Clone, PartialEq)]
    pub struct SyncRequest {
        #[prost(uint32, tag = 1)]
        pub request_id: u32,
        #[prost(message, tag = 2)]
        pub last_message_id: Option<super::envelope::MessageId>,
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
        pub messages: Vec<super::envelope::Envelope>,
        #[prost(bool, tag = 3)]
        pub has_more: bool,
        #[prost(message, tag = 4)]
        pub next_cursor: Option<super::envelope::MessageId>,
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
        pub message_ids: Vec<super::envelope::MessageId>,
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

    #[derive(Message, Clone, PartialEq)]
    pub struct WtFrame {
        #[prost(uint32, tag = 1)]
        pub frame_type: u32,
        #[prost(bytes, tag = 2)]
        pub payload: Vec<u8>,
    }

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
    // Call signaling frames (§ streaming)
    pub const FRAME_CALL_OFFER: u32 = 15;
    pub const FRAME_CALL_ANSWER: u32 = 16;
    pub const FRAME_CALL_ICE: u32 = 17;
    pub const FRAME_CALL_HANGUP: u32 = 18;
    pub const FRAME_CALL_RING: u32 = 19;
    // Screen sharing frames
    pub const FRAME_SCREEN_SHARE: u32 = 20;
    pub const FRAME_SCREEN_SHARE_STOP: u32 = 21;
    // E2EE keys frame
    pub const FRAME_E2EE_KEYS: u32 = 22;

    // WT application error codes per PROTOCOL.md §6
    pub const ERROR_AUTH_FAILED: u32 = 0x0001;
    pub const ERROR_DEVICE_MISMATCH: u32 = 0x0002;
    pub const ERROR_RATE_LIMITED: u32 = 0x0003;
    pub const ERROR_SESSION_EXPIRED: u32 = 0x0004;
    pub const ERROR_PROTOCOL_VERSION: u32 = 0x0005;
    pub const ERROR_QUEUE_FULL: u32 = 0x0101;
    pub const ERROR_MESSAGE_TOO_LARGE: u32 = 0x0102;
    pub const ERROR_INVALID_RECIPIENT: u32 = 0x0103;
    pub const ERROR_FEDERATION_FAILED: u32 = 0x0201;
    pub const ERROR_FEDERATION_BLOCKED: u32 = 0x0202;

    pub const FEATURE_PUSH: u32 = 1;
    pub const FEATURE_BATCH_ACK: u32 = 2;
    pub const FEATURE_SYNC_V2: u32 = 3;
    pub const FEATURE_PADDING: u32 = 4;
    pub const FEATURE_MEDIA_STREAMING: u32 = 5;
}

pub mod phase3_proto {
    use prost::Message;

    #[derive(Message, Clone, PartialEq)]
    pub struct MentionMessage {
        #[prost(bytes, tag = 1)]
        pub user_id: Vec<u8>,
        #[prost(string, tag = 2)]
        pub display_name: String,
        #[prost(uint32, tag = 3)]
        pub start_index: u32,
        #[prost(uint32, tag = 4)]
        pub length: u32,
    }

    #[derive(Message, Clone, PartialEq)]
    pub struct ReplyMessage {
        #[prost(bytes, tag = 1)]
        pub original_message_id: Vec<u8>,
        #[prost(bytes, tag = 2)]
        pub original_sender_id: Vec<u8>,
        #[prost(string, tag = 3)]
        pub original_snippet: String,
        #[prost(uint64, tag = 4)]
        pub original_timestamp: u64,
    }

    #[derive(Message, Clone, PartialEq)]
    pub struct ForwardMessage {
        #[prost(bytes, tag = 1)]
        pub original_message_id: Vec<u8>,
        #[prost(bytes, tag = 2)]
        pub original_conversation_id: Vec<u8>,
        #[prost(bytes, tag = 3)]
        pub original_sender_id: Vec<u8>,
        #[prost(uint32, tag = 4)]
        pub forward_count: u32,
    }

    #[derive(Message, Clone, PartialEq)]
    pub struct PollMessage {
        #[prost(string, tag = 1)]
        pub question: String,
        #[prost(string, repeated, tag = 2)]
        pub options: Vec<String>,
        #[prost(uint32, tag = 3)]
        pub max_choices: u32,
        #[prost(bool, tag = 4)]
        pub is_anonymous: bool,
        #[prost(uint64, tag = 5)]
        pub expires_at: u64,
    }

    #[derive(Message, Clone, PartialEq)]
    pub struct PollVote {
        #[prost(bytes, tag = 1)]
        pub poll_message_id: Vec<u8>,
        #[prost(uint32, tag = 2)]
        pub option_index: u32,
        #[prost(bytes, tag = 3)]
        pub vote_signature: Vec<u8>,
    }

    #[derive(Message, Clone, PartialEq)]
    pub struct EditMessage {
        #[prost(bytes, tag = 1)]
        pub original_message_id: Vec<u8>,
        #[prost(bytes, tag = 2)]
        pub new_encrypted_blob: Vec<u8>,
        #[prost(uint32, tag = 3)]
        pub edit_count: u32,
        #[prost(int64, tag = 4)]
        pub edited_at: i64,
    }

    // Content type constants for Phase 3 features
    // Used in Envelope.content_type
    pub const CONTENT_TYPE_REPLY: u32 = 10;
    pub const CONTENT_TYPE_FORWARD: u32 = 11;
    pub const CONTENT_TYPE_POLL: u32 = 12;
    pub const CONTENT_TYPE_POLL_VOTE: u32 = 13;
    pub const CONTENT_TYPE_EDIT: u32 = 14;
    pub const CONTENT_TYPE_MENTION: u32 = 15;
}

pub mod call_proto {
    use prost::Message;
    use uuid::Uuid;

    #[derive(Message, Clone, PartialEq)]
    pub struct CallOffer {
        #[prost(bytes, tag = 1)]
        pub room_id: Vec<u8>,
        #[prost(bytes, tag = 2)]
        pub caller_id: Vec<u8>,
        #[prost(bytes, tag = 3)]
        pub callee_id: Vec<u8>,
        #[prost(string, tag = 4)]
        pub sdp: String,
        #[prost(string, repeated, tag = 5)]
        pub ice_candidates: Vec<String>,
        #[prost(bool, tag = 6)]
        pub is_video: bool,
        #[prost(uint32, tag = 7)]
        pub call_type: u32,
        #[prost(uint32, tag = 8)]
        pub media_profiles: u32,
    }

    impl CallOffer {
        pub fn callee_uuid(&self) -> Option<Uuid> {
            Uuid::from_slice(&self.callee_id).ok()
        }
        pub fn caller_uuid(&self) -> Option<Uuid> {
            Uuid::from_slice(&self.caller_id).ok()
        }
        pub fn room_uuid(&self) -> Option<Uuid> {
            Uuid::from_slice(&self.room_id).ok()
        }
    }

    #[derive(Message, Clone, PartialEq)]
    pub struct CallAnswer {
        #[prost(bytes, tag = 1)]
        pub room_id: Vec<u8>,
        #[prost(bytes, tag = 2)]
        pub responder_id: Vec<u8>,
        #[prost(string, tag = 3)]
        pub sdp: String,
        #[prost(string, repeated, tag = 4)]
        pub ice_candidates: Vec<String>,
        #[prost(bool, tag = 5)]
        pub accepted: bool,
        #[prost(uint32, tag = 6)]
        pub media_profiles: u32,
    }

    impl CallAnswer {
        pub fn responder_uuid(&self) -> Option<Uuid> {
            Uuid::from_slice(&self.responder_id).ok()
        }
        pub fn room_uuid(&self) -> Option<Uuid> {
            Uuid::from_slice(&self.room_id).ok()
        }
    }

    #[derive(Message, Clone, PartialEq)]
    pub struct CallIceCandidate {
        #[prost(bytes, tag = 1)]
        pub room_id: Vec<u8>,
        #[prost(bytes, tag = 2)]
        pub sender_id: Vec<u8>,
        #[prost(string, tag = 3)]
        pub candidate: String,
        #[prost(string, tag = 4)]
        pub sdp_mid: String,
        #[prost(uint32, tag = 5)]
        pub sdp_mline_index: u32,
    }

    impl CallIceCandidate {
        pub fn sender_uuid(&self) -> Option<Uuid> {
            Uuid::from_slice(&self.sender_id).ok()
        }
        pub fn room_uuid(&self) -> Option<Uuid> {
            Uuid::from_slice(&self.room_id).ok()
        }
    }

    #[derive(Message, Clone, PartialEq)]
    pub struct CallHangup {
        #[prost(bytes, tag = 1)]
        pub room_id: Vec<u8>,
        #[prost(bytes, tag = 2)]
        pub user_id: Vec<u8>,
        #[prost(uint32, tag = 3)]
        pub reason: u32,
    }

    impl CallHangup {
        pub fn user_uuid(&self) -> Option<Uuid> {
            Uuid::from_slice(&self.user_id).ok()
        }
        pub fn room_uuid(&self) -> Option<Uuid> {
            Uuid::from_slice(&self.room_id).ok()
        }
    }

    #[derive(Message, Clone, PartialEq)]
    pub struct CallRing {
        #[prost(bytes, tag = 1)]
        pub room_id: Vec<u8>,
        #[prost(bytes, tag = 2)]
        pub caller_id: Vec<u8>,
        #[prost(string, tag = 3)]
        pub caller_display_name: String,
        #[prost(bool, tag = 4)]
        pub is_video: bool,
        #[prost(uint32, tag = 5)]
        pub ring_mode: u32,
    }

    impl CallRing {
        pub fn caller_uuid(&self) -> Option<Uuid> {
            Uuid::from_slice(&self.caller_id).ok()
        }
        pub fn room_uuid(&self) -> Option<Uuid> {
            Uuid::from_slice(&self.room_id).ok()
        }
    }

    #[derive(Message, Clone, PartialEq)]
    pub struct ScreenShareFrame {
        #[prost(bytes, tag = 1)]
        pub room_id: Vec<u8>,
        #[prost(bytes, tag = 2)]
        pub user_id: Vec<u8>,
        #[prost(uint32, tag = 3)]
        pub action: u32,
        #[prost(string, tag = 4)]
        pub sdp: String,
        #[prost(string, repeated, tag = 5)]
        pub ice_candidates: Vec<String>,
    }

    impl ScreenShareFrame {
        pub fn user_uuid(&self) -> Option<Uuid> { Uuid::from_slice(&self.user_id).ok() }
        pub fn room_uuid(&self) -> Option<Uuid> { Uuid::from_slice(&self.room_id).ok() }
    }

    // Error codes for call signaling
    pub const ERROR_CALL_USER_BUSY: u32 = 0x0301;
    pub const ERROR_CALL_USER_OFFLINE: u32 = 0x0302;
    pub const ERROR_CALL_NOT_FOUND: u32 = 0x0303;
    pub const ERROR_CALL_ROOM_FULL: u32 = 0x0304;
    pub const ERROR_CALLEE_NOT_IN_ROOM: u32 = 0x0305;

    // Screen share state
    pub const SCREEN_SHARE_STARTED: u32 = 0;
    pub const SCREEN_SHARE_STOPPED: u32 = 1;
    pub const SCREEN_SHARE_PAUSED: u32 = 2;
    pub const SCREEN_SHARE_UNPAUSED: u32 = 3;

    // Media profile bitmask values
    pub const MEDIA_AUDIO: u32 = 1 << 0;
    pub const MEDIA_VIDEO: u32 = 1 << 1;
    pub const MEDIA_SCREEN: u32 = 1 << 2;
    pub const MEDIA_HIGH_QUALITY: u32 = 1 << 3;

    // Call types
    pub const CALL_TYPE_P2P: u32 = 0;
    pub const CALL_TYPE_SFU: u32 = 1;

    // Hangup reasons
    pub const HANGUP_NORMAL: u32 = 0;
    pub const HANGUP_BUSY: u32 = 1;
    pub const HANGUP_NO_ANSWER: u32 = 2;
    pub const HANGUP_LOST: u32 = 3;
    pub const HANGUP_REJECTED: u32 = 4;
}

pub mod federation_proto {
    use prost::Message;

    #[derive(Message, Clone, PartialEq)]
    pub struct FederationMessage {
        #[prost(bytes, tag = 1)]
        pub message_id: Vec<u8>,
        #[prost(string, tag = 2)]
        pub from: String,
        #[prost(string, tag = 3)]
        pub to: String,
        #[prost(bytes, tag = 4)]
        pub encrypted_blob: Vec<u8>,
        #[prost(int64, tag = 5)]
        pub timestamp: i64,
        #[prost(uint32, tag = 6)]
        pub ttl: u32,
    }

    #[derive(Message, Clone, PartialEq)]
    pub struct FederationAck {
        #[prost(string, tag = 1)]
        pub status: String,
        #[prost(bytes, tag = 2)]
        pub server_message_id: Vec<u8>,
    }

    #[derive(Message, Clone, PartialEq)]
    pub struct FederationHandshake {
        #[prost(string, tag = 1)]
        pub domain: String,
        #[prost(bytes, tag = 2)]
        pub public_key: Vec<u8>,
        #[prost(string, repeated, tag = 3)]
        pub capabilities: Vec<String>,
    }

    #[derive(Message, Clone, PartialEq)]
    pub struct FederationHandshakeResponse {
        #[prost(bool, tag = 1)]
        pub accepted: bool,
        #[prost(bytes, tag = 2)]
        pub public_key: Vec<u8>,
    }
}
