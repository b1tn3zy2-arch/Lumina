use std::collections::HashMap;

use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        Query, State,
    },
    response::IntoResponse,
    Json,
};
use futures_util::{SinkExt, StreamExt};
use prost::Message as ProstMessage;
use serde::{Deserialize, Serialize};
use tokio::sync::{RwLock, broadcast, mpsc};
use uuid::Uuid;

use crate::auth::AuthenticatedUser;
use crate::proto::sync_proto;
use crate::ApiError;
use crate::AppState;

pub type WsSender = broadcast::Sender<WsEvent>;
pub type WsReplySender = mpsc::UnboundedSender<Vec<u8>>;

#[derive(Clone, Serialize)]
pub struct WsEvent {
    pub kind: &'static str,
    pub payload: serde_json::Value,
}

impl WsEvent {
    pub fn new_sync() -> Self {
        Self {
            kind: "new_message",
            payload: serde_json::json!({"type": "sync"}),
        }
    }
}

#[derive(Default)]
pub struct WsConnections {
    pub device_channels: RwLock<HashMap<Uuid, WsSender>>,
    pub reply_channels: RwLock<HashMap<Uuid, WsReplySender>>,
}

impl WsConnections {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn notify(&self, device_id: Uuid, event: WsEvent) {
        if let Some(tx) = self.device_channels.read().await.get(&device_id) {
            let _ = tx.send(event);
        }
    }
}

#[derive(Deserialize)]
pub struct WsQuery {
    pub token: String,
}

pub async fn ws_handler(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    Query(query): Query<WsQuery>,
) -> Result<impl IntoResponse, WsError> {
    Ok(ws.on_upgrade(move |socket| handle_socket_with_auth(socket, state, Some(query.token))))
}

/// WebSocket handler that authenticates via either query param (initial msg) or binary auth frame
async fn handle_socket_with_auth(socket: WebSocket, state: AppState, initial_token: Option<String>) {
    let (mut ws_sender, mut ws_receiver) = socket.split();

    // Attempt auth with initial token (query param)
    if let Some(ref token) = initial_token {
        if let Ok(auth) = crate::auth::resolve_token(
            &state.db.pool, state.cache.as_ref(), token, &state.paseto_key
        ).await {
            return run_authenticated_ws(ws_sender, ws_receiver, state, auth).await;
        }
    }

    // Fallback: wait for binary auth frame as first message
    tokio::select! {
        msg = ws_receiver.next() => {
            match msg {
                Some(Ok(Message::Binary(data))) => {
                    // Decode auth frame: first 4 bytes = frame_type, next 4 = len, then payload
                    if data.len() < 8 { return; }
                    let frame_type = u32::from_le_bytes(data[0..4].try_into().unwrap());
                    let _payload_len = u32::from_le_bytes(data[4..8].try_into().unwrap());
                    if frame_type == sync_proto::FRAME_AUTH && data.len() >= 8 {
                        if let Ok(token) = std::str::from_utf8(&data[8..]) {
                            if let Ok(auth) = crate::auth::resolve_token(
                                &state.db.pool, state.cache.as_ref(), token, &state.paseto_key
                            ).await {
                                let auth_frame = sync_proto::AuthResponseFrame {
                                    session_id: Uuid::now_v7().as_bytes().to_vec(),
                                    heartbeat_interval_ms: 30000,
                                    server_features: vec![sync_proto::FEATURE_PUSH],
                                    protocol_version: 1,
                                };
                                let resp = auth_frame.encode_to_vec();
                                let mut frame = Vec::with_capacity(8 + resp.len());
                                frame.extend_from_slice(&sync_proto::FRAME_AUTH_RESPONSE.to_le_bytes());
                                frame.extend_from_slice(&(resp.len() as u32).to_le_bytes());
                                frame.extend_from_slice(&resp);
                                let _ = ws_sender.send(Message::Binary(frame.into())).await;
                                return run_authenticated_ws(ws_sender, ws_receiver, state, auth).await;
                            }
                        }
                    }
                }
                Some(Ok(Message::Text(text))) => {
                    // Try parsing text as JSON with token field
                    if let Ok(val) = serde_json::from_str::<serde_json::Value>(&text) {
                        if let Some(token) = val.get("token").and_then(|t| t.as_str()) {
                            if let Ok(auth) = crate::auth::resolve_token(
                                &state.db.pool, state.cache.as_ref(), token, &state.paseto_key
                            ).await {
                                return run_authenticated_ws(ws_sender, ws_receiver, state, auth).await;
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

async fn run_authenticated_ws(
    mut ws_sender: futures_util::stream::SplitSink<WebSocket, Message>,
    mut ws_receiver: futures_util::stream::SplitStream<WebSocket>,
    state: AppState,
    auth: AuthenticatedUser,
) {
    crate::metrics::ACTIVE_CONNECTIONS.inc();

    // One-device-per-session: close existing connection for this device
    let prev_tx = state
        .ws_connections
        .device_channels
        .write()
        .await
        .insert(auth.device_id, broadcast::channel(256).0);

    if let Some(old_tx) = prev_tx {
        let _ = old_tx.send(WsEvent {
            kind: "goaway",
            payload: serde_json::json!({"reason": "replaced_by_new_session"}),
        });
        drop(old_tx);
    }

    let (tx, _rx) = broadcast::channel(256);
    let (reply_tx, mut reply_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    state
        .ws_connections
        .device_channels
        .write()
        .await
        .insert(auth.device_id, tx.clone());
    state
        .ws_connections
        .reply_channels
        .write()
        .await
        .insert(auth.device_id, reply_tx.clone());

    let mut broadcast_rx = tx.subscribe();
    let state_for_ws = state.clone();
    let send_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                event = broadcast_rx.recv() => {
                    match event {
                        Ok(event) => {
                            let msg = serde_json::to_string(&event).unwrap_or_default();
                            if ws_sender.send(Message::Text(msg.into())).await.is_err() {
                                break;
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(broadcast::error::RecvError::Closed) => break,
                    }
                }
                // H6: Reply channel for direct WS responses (sync, ack)
                Some(data) = reply_rx.recv() => {
                    if ws_sender.send(Message::Binary(data.into())).await.is_err() {
                        break;
                    }
                }
                msg = ws_receiver.next() => {
                    match msg {
                        Some(Ok(Message::Close(_))) | None => break,
                        Some(Ok(Message::Ping(p))) => {
                            let _ = ws_sender.send(Message::Pong(p)).await;
                        }
                        Some(Ok(Message::Binary(data))) => {
                            handle_ws_binary_frame(&data, &state_for_ws, Some(&reply_tx)).await;
                        }
                        _ => continue,
                    }
                }
            }
        }
    });

    let state_clone = state.clone();
    let device_id = auth.device_id;
    let cleanup = async move {
        send_task.await.ok();
        let mut dc = state_clone.ws_connections.device_channels.write().await;
        dc.remove(&device_id);
        let mut rc = state_clone.ws_connections.reply_channels.write().await;
        rc.remove(&device_id);
        crate::metrics::ACTIVE_CONNECTIONS.dec();
    };
    cleanup.await;
}

/// Handle binary frames on WebSocket (sync request, ack)
async fn handle_ws_binary_frame(
    data: &[u8],
    state: &AppState,
    reply_tx: Option<&WsReplySender>,
) {
    if data.len() < 8 {
        return;
    }
    let frame_type = u32::from_le_bytes(data[0..4].try_into().unwrap());
    let payload_len = u32::from_le_bytes(data[4..8].try_into().unwrap()) as usize;
    let payload = if data.len() >= 8 + payload_len {
        &data[8..8 + payload_len]
    } else {
        return;
    };

    match frame_type {
        sync_proto::FRAME_SYNC_REQUEST => {
            if let Ok(req) = sync_proto::SyncRequest::decode(payload) {
                let last_id = req.last_message_id
                    .and_then(|m| Uuid::from_slice(&m.uuid).ok());
                let (messages, has_more) = crate::sync::fetch_messages_since(
                    &state.db.pool, last_id, req.batch_size,
                ).await.unwrap_or_else(|_| (vec![], false));

                let envelopes: Vec<crate::proto::envelope::Envelope> = messages.into_iter()
                    .map(|m| {
                        crate::proto::envelope::Envelope {
                            message_id: Some(crate::proto::envelope::MessageId { uuid: m.message_id.as_bytes().to_vec() }),
                            conversation_id: m.conversation_id.as_ref().map(|cid| crate::proto::envelope::MessageId { uuid: cid.clone() }),
                            recipient_id: None,
                            sender_id: m.sender_id.map(|sid| crate::proto::envelope::SenderId {
                                username: String::new(),
                                domain: String::new(),
                                user_uuid: sid.as_bytes().to_vec(),
                            }),
                            device_id: None, sender_devices: vec![],
                            priority: m.priority as u32, padded_length: 0, lamport_clock: m.lamport_clock as u64,
                            created_at_rounded: 0,
                            encrypted_blob: m.encrypted_blob.unwrap_or_default(),
                            sender_signature: vec![], protocol_version: 1, content_type: m.content_type as u32,
                        }
                    })
                    .collect();

                let next_cursor = envelopes.last()
                    .and_then(|e| e.message_id.clone());
                let sync_resp = sync_proto::SyncResponse {
                    request_id: req.request_id,
                    messages: envelopes,
                    has_more,
                    next_cursor,
                    server_time: chrono::Utc::now().timestamp_millis(),
                };
                let encoded = sync_resp.encode_to_vec();
                let mut frame = Vec::with_capacity(8 + encoded.len());
                frame.extend_from_slice(&sync_proto::FRAME_SYNC_RESPONSE.to_le_bytes());
                frame.extend_from_slice(&(encoded.len() as u32).to_le_bytes());
                frame.extend_from_slice(&encoded);
                // H6: Send sync response back over the same WS connection
                if let Some(tx) = reply_tx {
                    let _ = tx.send(frame);
                }
                tracing::debug!("Sync response over WS: {} messages", sync_resp.messages.len());
            }
        }
        sync_proto::FRAME_ACK => {
            if let Ok(ack) = sync_proto::AckFrame::decode(payload) {
                let _ = crate::sync::ack_messages_internal(
                    &state.db.pool, &ack.message_ids, &crate::cache::Cache { redis: None }
                ).await;
            }
        }
        _ => {}
    }
}

#[derive(Debug)]
pub struct WsError;

impl axum::response::IntoResponse for WsError {
    fn into_response(self) -> axum::response::Response {
        (axum::http::StatusCode::UNAUTHORIZED, Json(ApiError { code: "unauthorized", message: "WebSocket auth required".to_string() })).into_response()
    }
}
