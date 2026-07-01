use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use prost::Message;
use tokio::sync::mpsc;
use tokio_tungstenite::{
    connect_async,
    tungstenite::Message as WsMessage,
};

use crate::proto;

pub type WsSender = mpsc::Sender<WsCommand>;
pub type WsReceiver = mpsc::Receiver<WsCommand>;

#[derive(Debug, Clone)]
pub enum WsCommand {
    /// Send a raw binary frame
    SendFrame {
        frame_type: u32,
        payload: Vec<u8>,
    },
    /// Send a sync request
    SyncRequest(proto::SyncRequest),
    /// Ack received message IDs
    Ack {
        message_ids: Vec<Vec<u8>>,
    },
    /// Graceful shutdown
    Disconnect,
}

#[derive(Debug, Clone)]
pub enum WsEvent {
    Connected,
    Disconnected { reason: String },
    AuthResponse(proto::AuthResponseFrame),
    SyncResponse(proto::SyncResponse),
    NewMessage(proto::Envelope),
    GoAway { reason: String },
    ReadReceipt {
        message_id: Vec<u8>,
        user_id: String,
    },
    HeartbeatResponse,
    Error { code: u32, message: String },
}

/// WebSocket client handle — cloneable, for sending commands from anywhere
#[derive(Clone)]
pub struct WsHandle {
    tx: mpsc::Sender<WsCommand>,
}

impl WsHandle {
    pub fn new(tx: mpsc::Sender<WsCommand>) -> Self {
        Self { tx }
    }

    pub async fn send_sync_request(&self, req: proto::SyncRequest) -> Result<(), String> {
        let payload = req.encode_to_vec();
        self.tx
            .send(WsCommand::SendFrame {
                frame_type: proto::FRAME_SYNC_REQUEST,
                payload,
            })
            .await
            .map_err(|_| "WS channel closed".into())
    }

    pub async fn send_ack(&self, message_ids: Vec<Vec<u8>>) -> Result<(), String> {
        self.tx
            .send(WsCommand::Ack { message_ids })
            .await
            .map_err(|_| "WS channel closed".into())
    }

    pub async fn send_typing(
        &self,
        conversation_id: Vec<u8>,
        is_typing: bool,
    ) -> Result<(), String> {
        let frame = proto::TypingFrame {
            conversation_id,
            is_typing,
            timestamp: chrono::Utc::now().timestamp_millis(),
        };
        let payload = frame.encode_to_vec();
        self.tx
            .send(WsCommand::SendFrame {
                frame_type: proto::FRAME_TYPING,
                payload,
            })
            .await
            .map_err(|_| "WS channel closed".into())
    }

    pub async fn disconnect(&self) -> Result<(), String> {
        self.tx
            .send(WsCommand::Disconnect)
            .await
            .map_err(|_| "WS channel closed".into())
    }
}

/// WebSocket client that manages the connection lifecycle
pub struct WsClient {
    server_url: String,
    event_tx: mpsc::Sender<WsEvent>,
    command_rx: Option<mpsc::Receiver<WsCommand>>,
    handle: WsHandle,
}

impl WsClient {
    pub fn new(server_url: &str) -> (Self, mpsc::Receiver<WsEvent>) {
        let (event_tx, event_rx) = mpsc::channel(256);
        let (cmd_tx, cmd_rx) = mpsc::channel(256);

        let ws_url = server_url
            .replace("http://", "ws://")
            .replace("https://", "wss://");
        let url = format!("{}/ws/sync", ws_url.trim_end_matches('/'));

        let client = Self {
            server_url: url,
            event_tx,
            command_rx: Some(cmd_rx),
            handle: WsHandle::new(cmd_tx),
        };

        (client, event_rx)
    }

    pub fn handle(&self) -> WsHandle {
        self.handle.clone()
    }

    /// Start the WS connection loop. Runs forever; spawn with tokio::spawn.
    pub async fn run(
        mut self,
        token: String,
        device_id: Vec<u8>,
    ) {
        let mut backoff = 1u64;

        loop {
            tracing::info!("WS connecting to {}", self.server_url);

            match self.connect_once(&token, &device_id).await {
                Ok(()) => {
                    tracing::info!("WS disconnected, will reconnect");
                    backoff = 1;
                }
                Err(e) => {
                    tracing::warn!("WS connection failed: {e}");
                }
            }

            // Exponential backoff: 1s, 2s, 4s, 8s, ... max 60s
            let delay = Duration::from_secs(backoff.min(60));
            tokio::time::sleep(delay).await;
            backoff = (backoff * 2).min(60);
        }
    }

    async fn connect_once(
        &mut self,
        token: &str,
        device_id: &[u8],
    ) -> Result<(), String> {
        let url = format!("{}?token={}", self.server_url, token);

        let (ws_stream, _) = connect_async(&url)
            .await
            .map_err(|e| format!("WS connect failed: {e}"))?;

        let (mut write, mut read) = ws_stream.split();

        // Send auth frame
        let auth = proto::AuthFrame {
            device_id: device_id.to_vec(),
            session_version: 1,
            supported_features: vec![
                proto::FEATURE_SYNC_V2,
                proto::FEATURE_BATCH_ACK,
                proto::FEATURE_PADDING,
            ],
        };
        let auth_payload = auth.encode_to_vec();
        let auth_frame = proto::encode_frame(proto::FRAME_AUTH, &auth_payload);
        write
            .send(WsMessage::Binary(auth_frame))
            .await
            .map_err(|e| format!("WS send auth failed: {e}"))?;

        // Read auth response
        let auth_resp = loop {
            match read.next().await {
                Some(Ok(WsMessage::Binary(data))) => break data,
                Some(Ok(WsMessage::Close(_))) => return Err("Server closed connection".into()),
                Some(Ok(_)) => continue, // skip Text, Ping, Pong during auth
                Some(Err(e)) => return Err(format!("WS read error: {e}")),
                None => return Err("WS EOF".into()),
            }
        };

        let (frame_type, payload_len) = proto::parse_frame_header(&auth_resp)
            .ok_or_else(|| "Invalid frame header".to_string())?;

        if frame_type != proto::FRAME_AUTH_RESPONSE {
            return Err(format!(
                "Expected auth response (type 1), got {frame_type}"
            ));
        }

        let payload = &auth_resp[8..8 + payload_len as usize];
        let auth_resp_frame = proto::AuthResponseFrame::decode(payload)
            .map_err(|e| format!("Auth response decode: {e}"))?;

        let heartbeat_ms = auth_resp_frame.heartbeat_interval_ms;
        self.event_tx
            .send(WsEvent::AuthResponse(auth_resp_frame))
            .await
            .ok();

        self.event_tx.send(WsEvent::Connected).await.ok();

        tracing::info!("WS authenticated, heartbeat {}ms", heartbeat_ms);

        // Channel for outgoing commands
        let mut cmd_rx = self.command_rx.take()
            .ok_or_else(|| "run() called twice".to_string())?;

        // Main read/write loop
        let heartbeat_interval = if heartbeat_ms > 0 && heartbeat_ms < 60_000 {
            Duration::from_millis(heartbeat_ms as u64)
        } else {
            Duration::from_secs(30)
        };
        let mut last_heartbeat = tokio::time::Instant::now();

        loop {
            tokio::select! {
                // ─── Read from server ─────────────────────
                msg = read.next() => {
                    match msg {
                        Some(Ok(WsMessage::Binary(data))) => {
                            self.handle_binary_frame(&data).await;
                        }
                        Some(Ok(WsMessage::Text(text))) => {
                            if self.handle_text_message(&text).await {
                                let req = proto::SyncRequest {
                                    request_id: 0,
                                    last_message_id: None,
                                    last_lamport_clock: 0,
                                    filter: 0,
                                    batch_size: 50,
                                };
                                let payload = req.encode_to_vec();
                                let frame = proto::encode_frame(proto::FRAME_SYNC_REQUEST, &payload);
                                if write.send(WsMessage::Binary(frame)).await.is_err() {
                                    break;
                                }
                            }
                        }
                        Some(Ok(WsMessage::Ping(data))) => {
                            let _ = write.send(WsMessage::Pong(data)).await;
                        }
                        Some(Ok(WsMessage::Pong(_))) => {}
                        Some(Ok(WsMessage::Close(_))) | None => {
                            break;
                        }
                        Some(Err(e)) => {
                            tracing::warn!("WS read error: {e}");
                            break;
                        }
                        _ => {}
                    }
                }

                // ─── Send from command channel ────────────
                cmd = cmd_rx.recv() => {
                    match cmd {
                        Some(WsCommand::SendFrame { frame_type, payload }) => {
                            let frame = proto::encode_frame(frame_type, &payload);
                            if write.send(WsMessage::Binary(frame)).await.is_err() {
                                break;
                            }
                        }
                        Some(WsCommand::Ack { message_ids }) => {
                            let ack = proto::AckFrame {
                                message_ids: message_ids.into_iter()
                                    .map(|id| proto::MessageId { uuid: id })
                                    .collect(),
                            };
                            let payload = ack.encode_to_vec();
                            let frame = proto::encode_frame(proto::FRAME_ACK, &payload);
                            if write.send(WsMessage::Binary(frame)).await.is_err() {
                                break;
                            }
                        }
                        Some(WsCommand::SyncRequest(req)) => {
                            let payload = req.encode_to_vec();
                            let frame = proto::encode_frame(proto::FRAME_SYNC_REQUEST, &payload);
                            if write.send(WsMessage::Binary(frame)).await.is_err() {
                                break;
                            }
                        }
                        Some(WsCommand::Disconnect) | None => {
                            let _ = write.send(WsMessage::Close(None)).await;
                            break;
                        }
                    }
                }

                // ─── Heartbeat timer ──────────────────────
                _ = tokio::time::sleep_until(last_heartbeat + heartbeat_interval) => {
                    let frame = proto::encode_frame(proto::FRAME_HEARTBEAT, &[]);
                    if write.send(WsMessage::Binary(frame)).await.is_err() {
                        break;
                    }
                    last_heartbeat = tokio::time::Instant::now();
                }
            }
        }

        // Put cmd_rx back so we can reconnect
        self.command_rx = Some(cmd_rx);

        self.event_tx
            .send(WsEvent::Disconnected {
                reason: "connection closed".into(),
            })
            .await
            .ok();

        Ok(())
    }

    async fn handle_binary_frame(&self, data: &[u8]) {
        let Some((frame_type, payload_len)) = proto::parse_frame_header(data) else {
            tracing::warn!("WS: invalid frame header");
            return;
        };

        let payload_end = 8 + payload_len as usize;
        let payload = if payload_end <= data.len() {
            &data[8..payload_end]
        } else {
            tracing::warn!("WS: frame payload truncated");
            return;
        };

        match frame_type {
            proto::FRAME_SYNC_RESPONSE => {
                match proto::SyncResponse::decode(payload) {
                    Ok(resp) => {
                        self.event_tx.send(WsEvent::SyncResponse(resp)).await.ok();
                    }
                    Err(e) => tracing::warn!("WS: sync response decode: {e}"),
                }
            }
            proto::FRAME_URGENT_MESSAGE => {
                match proto::Envelope::decode(payload) {
                    Ok(envelope) => {
                        self.event_tx.send(WsEvent::NewMessage(envelope)).await.ok();
                    }
                    Err(e) => tracing::warn!("WS: envelope decode: {e}"),
                }
            }
            proto::FRAME_KEEPALIVE => {
                self.event_tx.send(WsEvent::HeartbeatResponse).await.ok();
            }
            proto::FRAME_GOAWAY => {
                let reason = String::from_utf8_lossy(payload).to_string();
                self.event_tx
                    .send(WsEvent::GoAway { reason })
                    .await
                    .ok();
            }
            proto::FRAME_ERROR => {
                if payload.len() >= 4 {
                    let code = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
                    let msg = String::from_utf8_lossy(&payload[4..]).to_string();
                    self.event_tx
                        .send(WsEvent::Error { code, message: msg })
                        .await
                        .ok();
                }
            }
            proto::FRAME_PRESENCE => {
                // Presence updates handled elsewhere if needed
            }
            _ => {
                tracing::debug!("WS: unhandled frame type {frame_type}");
            }
        }
    }

    async fn handle_text_message(&self, text: &str) -> bool {
        match serde_json::from_str::<serde_json::Value>(text) {
            Ok(val) => {
                let kind = val["kind"].as_str().unwrap_or("");
                let payload = &val["payload"];

                match kind {
                    "new_message" => {
                        tracing::debug!("WS: new_message notification — will sync");
                        return true;
                    }
                    "goaway" => {
                        let reason = payload["reason"]
                            .as_str()
                            .unwrap_or("unknown")
                            .to_string();
                        self.event_tx
                            .send(WsEvent::GoAway { reason })
                            .await
                            .ok();
                    }
                    "read_receipt" => {
                        let message_id = payload["message_id"]
                            .as_str()
                            .unwrap_or("")
                            .as_bytes()
                            .to_vec();
                        let user_id = payload["user_id"]
                            .as_str()
                            .unwrap_or("")
                            .to_string();
                        self.event_tx
                            .send(WsEvent::ReadReceipt {
                                message_id,
                                user_id,
                            })
                            .await
                            .ok();
                    }
                    "message_expired" => {
                        tracing::debug!("WS: message expired");
                    }
                    _ => {
                        tracing::debug!("WS: unknown text message kind: {kind}");
                    }
                }
            }
            Err(e) => {
                tracing::warn!("WS: invalid JSON: {e}");
            }
        }
        false
    }
}
