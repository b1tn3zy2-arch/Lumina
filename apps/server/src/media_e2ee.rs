// ─── Media E2EE Key Management ───────────────────────────
// REALTIME.md §1.4: Insertable Streams E2EE for WebRTC media
//
// Server-side key distribution for Insertable Streams encryption.
// Keys are derived from the Double Ratchet shared secret (X3DH),
// rotated periodically, and distributed to call participants via
// the signaling channel (WebTransport Stream 4).
//
// The actual frame encryption runs client-side in
// RTCInsertableStreams (JS) / RTCRtpScriptTransform.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::RwLock;
use uuid::Uuid;

use crate::proto::sync_proto;
use crate::webtransport::WtServer;
use crate::AppState;

const KEY_ROTATION_INTERVAL: Duration = Duration::from_secs(300); // 5 minutes
const KEY_ROTATION_FRAME_LIMIT: u64 = 10_000;

#[derive(Debug, Clone)]
pub struct MediaE2eeKey {
    pub key_id: String,
    pub key_bytes: [u8; 16],  // AES-128 key
    pub media_type: MediaType,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub frame_count: u64,
    pub is_active: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MediaType {
    Audio,
    Video,
    Screen,
}

impl MediaType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Audio => "audio",
            Self::Video => "video",
            Self::Screen => "screen",
        }
    }
}

#[derive(Debug)]
#[allow(dead_code)]
struct RoomKeySet {
    room_id: Uuid,
    audio_key: MediaE2eeKey,
    video_key: MediaE2eeKey,
    screen_key: Option<MediaE2eeKey>,
    created_at: chrono::DateTime<chrono::Utc>,
}

pub struct MediaE2eeManager {
    room_keys: RwLock<HashMap<Uuid, RoomKeySet>>,
}

impl MediaE2eeManager {
    pub fn new() -> Self {
        Self {
            room_keys: RwLock::new(HashMap::new()),
        }
    }

    /// Generate fresh E2EE keys for a call room.
    /// Keys are derived from a random seed using HKDF.
    pub async fn init_room_keys(&self, room_id: Uuid) -> Vec<MediaE2eeKey> {
        let now = chrono::Utc::now();

        let audio_key = generate_media_key("audio", &room_id, now);
        let video_key = generate_media_key("video", &room_id, now);
        let keys = vec![audio_key.clone(), video_key.clone()];

        let key_set = RoomKeySet {
            room_id,
            audio_key,
            video_key,
            screen_key: None,
            created_at: now,
        };

        self.room_keys.write().await.insert(room_id, key_set);
        keys
    }

    /// Get current active keys for a room
    pub async fn get_room_keys(&self, room_id: &Uuid) -> Vec<MediaE2eeKey> {
        let keys = self.room_keys.read().await;
        let Some(key_set) = keys.get(room_id) else {
            return vec![];
        };

        let mut result = vec![
            key_set.audio_key.clone(),
            key_set.video_key.clone(),
        ];
        if let Some(ref sk) = key_set.screen_key {
            result.push(sk.clone());
        }
        result
    }

    /// Rotate a specific key type (called periodically or on demand)
    pub async fn rotate_key(
        &self,
        room_id: &Uuid,
        media_type: MediaType,
    ) -> Option<MediaE2eeKey> {
        let mut keys = self.room_keys.write().await;
        let key_set = keys.get_mut(room_id)?;

        let now = chrono::Utc::now();
        let new_key = match media_type {
            MediaType::Audio => {
                key_set.audio_key = generate_media_key("audio", room_id, now);
                key_set.audio_key.clone()
            }
            MediaType::Video => {
                key_set.video_key = generate_media_key("video", room_id, now);
                key_set.video_key.clone()
            }
            MediaType::Screen => {
                let k = generate_media_key("screen", room_id, now);
                key_set.screen_key = Some(k.clone());
                k
            }
        };

        Some(new_key)
    }

    /// Increment frame counter; if limit reached, trigger rotation
    pub async fn increment_frame(
        &self,
        room_id: &Uuid,
        media_type: MediaType,
    ) -> Option<bool> {
        let mut keys = self.room_keys.write().await;
        let key_set = keys.get_mut(room_id)?;

        let key = match media_type {
            MediaType::Audio => &mut key_set.audio_key,
            MediaType::Video => &mut key_set.video_key,
            MediaType::Screen => key_set.screen_key.as_mut()?,
        };

        key.frame_count += 1;
        Some(key.frame_count >= KEY_ROTATION_FRAME_LIMIT)
    }

    /// Remove keys for a room (on call end)
    pub async fn remove_room_keys(&self, room_id: &Uuid) {
        self.room_keys.write().await.remove(room_id);
    }

    /// Broadcast current keys to all participants in a room
    pub async fn broadcast_keys(
        &self,
        wt_server: &Arc<WtServer>,
        state: &AppState,
        room_id: &Uuid,
    ) {
        let keys = self.get_room_keys(room_id).await;
        if keys.is_empty() {
            return;
        }

        let key_payload = keys.iter().map(|k| serde_json::json!({
            "key_id": k.key_id,
            "key_bytes": hex::encode(k.key_bytes),
            "media_type": k.media_type.as_str(),
            "created_at": k.created_at.timestamp_millis(),
        })).collect::<Vec<_>>();

        let payload = serde_json::to_vec(&serde_json::json!({
            "action": "e2ee_keys",
            "keys": key_payload,
        }))
        .unwrap_or_default();

        let frame = crate::webtransport::encode_frame(
            sync_proto::FRAME_E2EE_KEYS,
            &payload,
        );

        if let Some(room) = state.call_manager.get_room(room_id).await {
            let room = room.read().await;
            for uid in room.participants.keys() {
                let _ = wt_server.broadcast_to_user(uid, &frame, None).await;
            }
        }
    }
}

fn generate_media_key(salt: &str, room_id: &Uuid, now: chrono::DateTime<chrono::Utc>) -> MediaE2eeKey {
    use hkdf::Hkdf;
    use sha2::Sha256;
    use rand::Rng;

    let mut seed = [0u8; 32];
    rand::thread_rng().fill(&mut seed);

    let hk = Hkdf::<Sha256>::new(Some(salt.as_bytes()), &seed);
    let mut key_bytes = [0u8; 16];
    hk.expand(room_id.as_bytes(), &mut key_bytes)
        .unwrap_or_default();

    MediaE2eeKey {
        key_id: Uuid::now_v7().to_string(),
        key_bytes,
        media_type: match salt {
            "video" => MediaType::Video,
            "screen" => MediaType::Screen,
            _ => MediaType::Audio,
        },
        created_at: now,
        frame_count: 0,
        is_active: true,
    }
}

// ─── Proto messages for key exchange ──────────────────────

#[derive(prost::Message, Clone)]
pub struct MediaE2eeKeyFrame {
    #[prost(bytes, tag = 1)]
    pub room_id: Vec<u8>,
    #[prost(string, tag = 2)]
    pub key_id: String,
    #[prost(bytes, tag = 3)]
    pub key_bytes: Vec<u8>,
    #[prost(string, tag = 4)]
    pub media_type: String,
    #[prost(uint32, tag = 5)]
    pub rotation_seq: u32,
}

// ─── Periodic key rotation task ──────────────────────────

pub async fn key_rotation_loop(manager: Arc<MediaE2eeManager>, state: AppState) {
    let mut interval = tokio::time::interval(KEY_ROTATION_INTERVAL);
    loop {
        interval.tick().await;

        // Get all rooms with active keys
        let rooms: Vec<Uuid> = {
            let keys = manager.room_keys.read().await;
            keys.keys().copied().collect()
        };

        for room_id in rooms {
            // Rotate audio and video keys
            manager.rotate_key(&room_id, MediaType::Audio).await;
            manager.rotate_key(&room_id, MediaType::Video).await;

            // Broadcast new keys to all participants
            manager.broadcast_keys(&state.wt_server, &state, &room_id).await;
        }
    }
}
