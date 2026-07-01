use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::Json;
use prost::Message;
use serde::Serialize;
use tokio::sync::RwLock;
use uuid::Uuid;

use crate::proto::call_proto;
use crate::proto::sync_proto;
use crate::webtransport::WtServer;
use crate::AppState;

const MAX_PARTICIPANTS: usize = 16;
const CALL_TIMEOUT_SECS: u64 = 300;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallState {
    Ringing,
    Connecting,
    Connected,
    Ended,
}

#[derive(Debug, Clone)]
pub struct CallParticipant {
    pub user_id: Uuid,
    pub device_id: Uuid,
    pub joined_at: chrono::DateTime<chrono::Utc>,
    pub sdp: Option<String>,
    pub ice_candidates: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct CallRoom {
    pub room_id: Uuid,
    pub conversation_id: Vec<u8>,
    pub creator_id: Uuid,
    pub is_video: bool,
    pub call_type: u32,
    pub media_profiles: u32,
    pub state: CallState,
    pub participants: HashMap<Uuid, CallParticipant>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub sfu_connected: bool,
}

impl CallRoom {
    pub fn new(
        room_id: Uuid,
        conversation_id: Vec<u8>,
        creator_id: Uuid,
        creator_device_id: Uuid,
        is_video: bool,
        call_type: u32,
        media_profiles: u32,
    ) -> Self {
        let now = chrono::Utc::now();
        let mut participants = HashMap::new();
        participants.insert(
            creator_id,
            CallParticipant {
                user_id: creator_id,
                device_id: creator_device_id,
                joined_at: now,
                sdp: None,
                ice_candidates: vec![],
            },
        );
        Self {
            room_id,
            conversation_id,
            creator_id,
            is_video,
            call_type,
            media_profiles,
            state: CallState::Ringing,
            participants,
            created_at: now,
            sfu_connected: false,
        }
    }

    pub fn is_full(&self) -> bool {
        self.participants.len() >= MAX_PARTICIPANTS
    }

    pub fn is_p2p(&self) -> bool {
        self.call_type == call_proto::CALL_TYPE_P2P
    }
}

pub struct CallManager {
    rooms: RwLock<HashMap<Uuid, Arc<RwLock<CallRoom>>>>,
}

impl CallManager {
    pub fn new() -> Self {
        Self {
            rooms: RwLock::new(HashMap::new()),
        }
    }

    pub async fn create_room(
        &self,
        room_id: Uuid,
        conversation_id: Vec<u8>,
        creator_id: Uuid,
        creator_device_id: Uuid,
        is_video: bool,
        call_type: u32,
        media_profiles: u32,
    ) -> Arc<RwLock<CallRoom>> {
        let room = Arc::new(RwLock::new(CallRoom::new(
            room_id,
            conversation_id,
            creator_id,
            creator_device_id,
            is_video,
            call_type,
            media_profiles,
        )));
        self.rooms.write().await.insert(room_id, room.clone());
        room
    }

    pub async fn get_room(&self, room_id: &Uuid) -> Option<Arc<RwLock<CallRoom>>> {
        self.rooms.read().await.get(room_id).cloned()
    }

    pub async fn remove_room(&self, room_id: &Uuid) {
        self.rooms.write().await.remove(room_id);
    }

    pub async fn add_participant(
        &self,
        room_id: &Uuid,
        user_id: Uuid,
        device_id: Uuid,
    ) -> Result<(), CallError> {
        let room = self.get_room(room_id).await.ok_or(CallError::NotFound)?;
        let mut room = room.write().await;
        if room.is_full() {
            return Err(CallError::RoomFull);
        }
        room.participants.insert(
            user_id,
            CallParticipant {
                user_id,
                device_id,
                joined_at: chrono::Utc::now(),
                sdp: None,
                ice_candidates: vec![],
            },
        );
        Ok(())
    }

    pub async fn remove_participant(&self, room_id: &Uuid, user_id: &Uuid) {
        if let Some(room) = self.get_room(room_id).await {
            let mut room = room.write().await;
            room.participants.remove(user_id);
            if room.participants.is_empty() {
                room.state = CallState::Ended;
            }
        }
    }

    pub async fn get_user_rooms(&self, user_id: &Uuid) -> Vec<(Uuid, Arc<RwLock<CallRoom>>)> {
        let rooms = self.rooms.read().await;
        rooms
            .iter()
            .filter(|(_, room)| {
                let room = room.try_read();
                room.map(|r| r.participants.contains_key(user_id)).unwrap_or(false)
            })
            .map(|(id, room)| (*id, room.clone()))
            .collect()
    }

    pub async fn cleanup_stale_rooms(&self) {
        let now = chrono::Utc::now();
        let stale: Vec<Uuid> = {
            let rooms = self.rooms.read().await;
            rooms
                .iter()
                .filter(|(_, room)| {
                    let room = room.try_read();
                    room.map(|r| {
                        if r.state == CallState::Ended {
                            return true;
                        }
                        (now - r.created_at).num_seconds() > CALL_TIMEOUT_SECS as i64
                    })
                    .unwrap_or(false)
                })
                .map(|(id, _)| *id)
                .collect()
        };
        for id in stale {
            self.rooms.write().await.remove(&id);
        }
    }
}

#[derive(Debug, Serialize)]
pub enum CallError {
    NotFound,
    RoomFull,
    UserBusy,
    UserOffline,
    NotInRoom,
    Internal(String),
}

impl axum::response::IntoResponse for CallError {
    fn into_response(self) -> axum::response::Response {
        let (status, code, msg) = match &self {
            Self::NotFound => (
                axum::http::StatusCode::NOT_FOUND,
                "call_not_found",
                "Call room not found",
            ),
            Self::RoomFull => (
                axum::http::StatusCode::CONFLICT,
                "call_room_full",
                "Call room is full",
            ),
            Self::UserBusy => (
                axum::http::StatusCode::CONFLICT,
                "call_user_busy",
                "User is already in a call",
            ),
            Self::UserOffline => (
                axum::http::StatusCode::SERVICE_UNAVAILABLE,
                "call_user_offline",
                "User is offline",
            ),
            Self::NotInRoom => (
                axum::http::StatusCode::FORBIDDEN,
                "call_not_in_room",
                "User is not in this call room",
            ),
            Self::Internal(m) => (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "call_internal",
                m.as_str(),
            ),
        };
        (
            status,
            Json(crate::ApiError {
                code,
                message: msg.into(),
            }),
        )
            .into_response()
    }
}

#[derive(Serialize)]
pub struct RoomInfo {
    pub room_id: String,
    pub conversation_id: String,
    pub creator_id: String,
    pub is_video: bool,
    pub call_type: u32,
    pub state: &'static str,
    pub participant_count: usize,
    pub created_at: i64,
}

async fn authenticate_call(
    headers: &HeaderMap,
    state: &AppState,
) -> Result<crate::auth::AuthenticatedUser, CallError> {
    let token = crate::auth::extract_bearer_token(headers)
        .map_err(|_| CallError::Internal("Missing token".into()))?;
    crate::auth::resolve_token(&state.db.pool, state.cache.as_ref(), token, &state.paseto_key)
        .await
        .map_err(|_| CallError::Internal("Invalid token".into()))
}

fn room_state_str(state: &CallState) -> &'static str {
    match state {
        CallState::Ringing => "ringing",
        CallState::Connecting => "connecting",
        CallState::Connected => "connected",
        CallState::Ended => "ended",
    }
}

// ─── HTTP REST endpoints ─────────────────────────────────

pub async fn create_call_room(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>, CallError> {
    let auth = authenticate_call(&headers, &state).await?;

    let conversation_id = body
        .get("conversation_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| CallError::Internal("missing conversation_id".into()))?;
    let is_video = body.get("is_video").and_then(|v| v.as_bool()).unwrap_or(true);
    let call_type = body
        .get("call_type")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as u32;
    let media_profiles = body
        .get("media_profiles")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as u32;

    let conv_id = hex::decode(conversation_id)
        .map_err(|_| CallError::Internal("invalid hex conversation_id".into()))?;

    let room_id = Uuid::now_v7();

    state
        .call_manager
        .create_room(
            room_id,
            conv_id.clone(),
            auth.user_id,
            auth.device_id,
            is_video,
            call_type,
            media_profiles,
        )
        .await;

    Ok(Json(serde_json::json!({
        "room_id": room_id.to_string(),
        "conversation_id": conversation_id,
        "is_video": is_video,
        "call_type": call_type,
    })))
}

pub async fn join_call_room(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(room_id_hex): Path<String>,
) -> Result<Json<RoomInfo>, CallError> {
    let auth = authenticate_call(&headers, &state).await?;

    let room_id = Uuid::parse_str(&room_id_hex)
        .map_err(|_| CallError::Internal("invalid room_id".into()))?;

    state
        .call_manager
        .add_participant(&room_id, auth.user_id, auth.device_id)
        .await?;

    let room = state
        .call_manager
        .get_room(&room_id)
        .await
        .ok_or(CallError::NotFound)?;
    let room = room.read().await;

    Ok(Json(RoomInfo {
        room_id: room.room_id.to_string(),
        conversation_id: hex::encode(&room.conversation_id),
        creator_id: room.creator_id.to_string(),
        is_video: room.is_video,
        call_type: room.call_type,
        state: room_state_str(&room.state),
        participant_count: room.participants.len(),
        created_at: room.created_at.timestamp_millis(),
    }))
}

pub async fn leave_call_room(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(room_id_hex): Path<String>,
) -> Result<Json<serde_json::Value>, CallError> {
    let auth = authenticate_call(&headers, &state).await?;

    let room_id = Uuid::parse_str(&room_id_hex)
        .map_err(|_| CallError::Internal("invalid room_id".into()))?;

    state
        .call_manager
        .remove_participant(&room_id, &auth.user_id)
        .await;

    // Notify other participants about the hangup
    let room_clone = state.call_manager.get_room(&room_id).await;
    if let Some(room) = room_clone {
        let hangup = call_proto::CallHangup {
            room_id: room_id.as_bytes().to_vec(),
            user_id: auth.user_id.as_bytes().to_vec(),
            reason: call_proto::HANGUP_NORMAL,
        };
        let encoded = hangup.encode_to_vec();
        let frame = crate::webtransport::encode_frame(sync_proto::FRAME_CALL_HANGUP, &encoded);
        let room = room.read().await;
        for uid in room.participants.keys() {
            if *uid != auth.user_id {
                let _ = state.wt_server.broadcast_to_user(uid, &frame, None).await;
            }
        }
    }

    Ok(Json(serde_json::json!({"status": "left"})))
}

pub async fn get_room_info(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(room_id_hex): Path<String>,
) -> Result<Json<RoomInfo>, CallError> {
    let _auth = authenticate_call(&headers, &state).await?;

    let room_id = Uuid::parse_str(&room_id_hex)
        .map_err(|_| CallError::Internal("invalid room_id".into()))?;

    let room = state
        .call_manager
        .get_room(&room_id)
        .await
        .ok_or(CallError::NotFound)?;
    let room = room.read().await;

    Ok(Json(RoomInfo {
        room_id: room.room_id.to_string(),
        conversation_id: hex::encode(&room.conversation_id),
        creator_id: room.creator_id.to_string(),
        is_video: room.is_video,
        call_type: room.call_type,
        state: room_state_str(&room.state),
        participant_count: room.participants.len(),
        created_at: room.created_at.timestamp_millis(),
    }))
}

pub async fn list_active_rooms(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, CallError> {
    let auth = authenticate_call(&headers, &state).await?;

    let user_rooms = state.call_manager.get_user_rooms(&auth.user_id).await;
    let rooms: Vec<serde_json::Value> = user_rooms
        .iter()
        .filter_map(|(_id, room)| {
            let room = room.try_read().ok()?;
            Some(serde_json::json!({
                "room_id": room.room_id.to_string(),
                "conversation_id": hex::encode(&room.conversation_id),
                "state": room_state_str(&room.state),
                "participant_count": room.participants.len(),
                "is_video": room.is_video,
                "call_type": room.call_type,
                "created_at": room.created_at.timestamp_millis(),
            }))
        })
        .collect();

    Ok(Json(serde_json::json!({"rooms": rooms})))
}

// ─── WebTransport signalling handlers ─────────────────────

pub async fn handle_call_offer(
    wt_server: &Arc<WtServer>,
    manager: &CallManager,
    payload: &[u8],
    sender_user_id: Option<Uuid>,
) -> Option<Vec<u8>> {
    let offer = call_proto::CallOffer::decode(payload).ok()?;
    let callee_id = offer.callee_uuid()?;
    let caller_id = offer.caller_uuid()?;
    let room_id = offer.room_uuid()?;

    // Verify sender matches caller_id
    if sender_user_id != Some(caller_id) {
        return None;
    }

    // Check if callee has any active room
    let callee_rooms = manager.get_user_rooms(&callee_id).await;
    if !callee_rooms.is_empty() {
        // Callee is busy — send error back to caller
        let err = crate::webtransport::encode_frame(
            sync_proto::FRAME_ERROR,
            &call_proto::ERROR_CALL_USER_BUSY.to_le_bytes(),
        );
        return Some(err);
    }

    // Check if callee is online
    let callee_sessions = wt_server.get_user_sessions(&callee_id).await;
    if callee_sessions.is_empty() {
        let err = crate::webtransport::encode_frame(
            sync_proto::FRAME_ERROR,
            &call_proto::ERROR_CALL_USER_OFFLINE.to_le_bytes(),
        );
        return Some(err);
    }

    // Create or get room
    if manager.get_room(&room_id).await.is_none() {
        let conversation_id = offer.room_id.clone();
        manager
            .create_room(
                room_id,
                conversation_id,
                caller_id,
                *callee_sessions
                    .first()
                    .map(|s| &s.device_id)
                    .unwrap_or(&Uuid::nil()),
                offer.is_video,
                call_proto::CALL_TYPE_P2P,
                offer.media_profiles,
            )
            .await;
    }

    // Add callee to room
    for session in &callee_sessions {
        let _ = manager
            .add_participant(&room_id, callee_id, session.device_id)
            .await;
    }

    // Send ring notification to callee
    let ring_frame = call_proto::CallRing {
        room_id: room_id.as_bytes().to_vec(),
        caller_id: caller_id.as_bytes().to_vec(),
        caller_display_name: String::new(), // Could be looked up from DB
        is_video: offer.is_video,
        ring_mode: 0,
    };
    let ring_encoded = ring_frame.encode_to_vec();
    let ring_wt = crate::webtransport::encode_frame(sync_proto::FRAME_CALL_RING, &ring_encoded);
    let _ = wt_server
        .broadcast_to_user(&callee_id, &ring_wt, None)
        .await;

    // Relay the offer to callee
    let offer_wt = crate::webtransport::encode_frame(sync_proto::FRAME_CALL_OFFER, payload);
    let _ = wt_server
        .broadcast_to_user(&callee_id, &offer_wt, None)
        .await;

    None
}

pub async fn handle_call_answer(
    wt_server: &Arc<WtServer>,
    manager: &CallManager,
    payload: &[u8],
    sender_user_id: Option<Uuid>,
) -> Option<Vec<u8>> {
    let answer = call_proto::CallAnswer::decode(payload).ok()?;
    let responder_id = answer.responder_uuid()?;
    let room_id = answer.room_uuid()?;

    if sender_user_id != Some(responder_id) {
        return None;
    }

    // Update room state
    if let Some(room) = manager.get_room(&room_id).await {
        {
            let mut room = room.write().await;
            if let Some(participant) = room.participants.get_mut(&responder_id) {
                participant.sdp = Some(answer.sdp.clone());
                participant.ice_candidates = answer.ice_candidates.clone();
            }
            if answer.accepted {
                room.state = CallState::Connecting;
            }
        }

        let answer_wt = crate::webtransport::encode_frame(sync_proto::FRAME_CALL_ANSWER, payload);

        // Relay answer to all other participants
        let room = room.read().await;
        for uid in room.participants.keys() {
            if *uid != responder_id {
                let _ = wt_server
                    .broadcast_to_user(uid, &answer_wt, None)
                    .await;
            }
        }
    }

    None
}

pub async fn handle_call_ice(
    wt_server: &Arc<WtServer>,
    manager: &CallManager,
    payload: &[u8],
    sender_user_id: Option<Uuid>,
) -> Option<Vec<u8>> {
    let ice = call_proto::CallIceCandidate::decode(payload).ok()?;
    let sender_id = ice.sender_uuid()?;
    let room_id = ice.room_uuid()?;

    if sender_user_id != Some(sender_id) {
        return None;
    }

    if let Some(room) = manager.get_room(&room_id).await {
        {
            let mut room = room.write().await;
            if let Some(participant) = room.participants.get_mut(&sender_id) {
                participant.ice_candidates.push(ice.candidate.clone());
            }
        }

        let ice_wt = crate::webtransport::encode_frame(sync_proto::FRAME_CALL_ICE, payload);

        let room = room.read().await;
        for uid in room.participants.keys() {
            if *uid != sender_id {
                let _ = wt_server.broadcast_to_user(uid, &ice_wt, None).await;
            }
        }
    }

    None
}

pub async fn handle_call_hangup(
    wt_server: &Arc<WtServer>,
    manager: &CallManager,
    payload: &[u8],
    sender_user_id: Option<Uuid>,
) -> Option<Vec<u8>> {
    let hangup = call_proto::CallHangup::decode(payload).ok()?;
    let user_id = hangup.user_uuid()?;
    let room_id = hangup.room_uuid()?;

    if sender_user_id != Some(user_id) {
        return None;
    }

    manager.remove_participant(&room_id, &user_id).await;

    // Notify remaining participants
    if let Some(room) = manager.get_room(&room_id).await {
        let hangup_wt = crate::webtransport::encode_frame(sync_proto::FRAME_CALL_HANGUP, payload);
        let room = room.read().await;
        for uid in room.participants.keys() {
            if *uid != user_id {
                let _ = wt_server.broadcast_to_user(uid, &hangup_wt, None).await;
            }
        }
    }

    None
}

// ─── Screen share handlers ──────────────────────────────

pub async fn handle_screen_share(
    wt_server: &Arc<WtServer>,
    _manager: &CallManager,
    payload: &[u8],
    sender_user_id: Option<Uuid>,
) -> Option<Vec<u8>> {
    use crate::proto::call_proto;
    let frame = call_proto::ScreenShareFrame::decode(payload).ok()?;
    let user_id = frame.user_uuid()?;
    let _room_id = frame.room_uuid()?;

    if sender_user_id != Some(user_id) {
        return None;
    }

    // Relay to all other participants in the room
    let wt_payload = crate::webtransport::encode_frame(
        crate::proto::sync_proto::FRAME_SCREEN_SHARE,
        payload,
    );

    let sessions = wt_server.get_user_sessions(&user_id).await;
    for session in &sessions {
        let _ = session.tx.try_send(wt_payload.clone());
    }

    None
}

/// Called periodically to clean up stale rooms and transition states
pub async fn cleanup_loop(manager: Arc<CallManager>) {
    let mut interval = tokio::time::interval(Duration::from_secs(30));
    loop {
        interval.tick().await;
        manager.cleanup_stale_rooms().await;
    }
}
