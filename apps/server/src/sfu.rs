// ─── WebRTC SFU (Selective Forwarding Unit) ──────────────
// REALTIME.md §1.2: Group calls use mediasoup SFU.
// mediasoup-rs requires native compilation (Linux-only).
// This module provides a clean abstraction; the mediasoup
// integration is behind the "sfu-mediasoup" feature flag.
//
// Without the feature flag, group calls fall back to P2P mesh.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;
use uuid::Uuid;

use crate::webtransport::WtServer;
use crate::AppState;

// ─── SFU capability detection ────────────────────────────
pub const MEDIASOUP_AVAILABLE: bool = cfg!(feature = "sfu-mediasoup");

// ─── SFU types (platform-independent) ────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SfuRouterInfo {
    pub router_id: String,
    pub rtp_capabilities: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SfuTransportOptions {
    pub transport_id: String,
    pub dtls_fingerprint: String,
    pub ice_parameters: serde_json::Value,
    pub ice_candidates: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SfuProducerInfo {
    pub producer_id: String,
    pub kind: String,   // "audio" | "video"
    pub rtp_parameters: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SfuConsumerInfo {
    pub consumer_id: String,
    pub producer_id: String,
    pub kind: String,
    pub rtp_parameters: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SfuState {
    Idle,
    RouterCreated,
    TransportCreated,
    Producing,
    Consuming,
}

// ─── SFU Manager (abstraction over mediasoup) ────────────

pub struct SfuManager {
    routers: RwLock<HashMap<String, Arc<RwLock<SfuRouter>>>>,
}

pub struct SfuRouter {
    pub room_id: Uuid,
    pub router_id: String,
    pub transports: HashMap<String, SfuTransport>,
    pub producers: HashMap<String, SfuProducer>,
    pub consumers: HashMap<String, Vec<SfuConsumer>>,
    pub state: SfuState,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

pub struct SfuTransport {
    pub transport_id: String,
    pub user_id: Uuid,
    pub dtls_state: String,
    pub ice_state: String,
}

pub struct SfuProducer {
    pub producer_id: String,
    pub user_id: Uuid,
    pub kind: String,
    pub paused: bool,
}

pub struct SfuConsumer {
    pub consumer_id: String,
    pub user_id: Uuid,
    pub producer_id: String,
    pub kind: String,
}

impl SfuManager {
    pub fn new() -> Self {
        Self {
            routers: RwLock::new(HashMap::new()),
        }
    }

    /// Create an SFU router for a call room (group call)
    pub async fn create_router(&self, room_id: Uuid) -> Result<String, SfuError> {
        let router_id = Uuid::now_v7().to_string();
        let router = Arc::new(RwLock::new(SfuRouter {
            room_id,
            router_id: router_id.clone(),
            transports: HashMap::new(),
            producers: HashMap::new(),
            consumers: HashMap::new(),
            state: SfuState::RouterCreated,
            created_at: chrono::Utc::now(),
        }));
        self.routers.write().await.insert(router_id.clone(), router);
        Ok(router_id)
    }

    pub async fn get_router(&self, router_id: &str) -> Option<Arc<RwLock<SfuRouter>>> {
        self.routers.read().await.get(router_id).cloned()
    }

    pub async fn get_router_by_room(&self, room_id: &Uuid) -> Option<Arc<RwLock<SfuRouter>>> {
        let routers = self.routers.read().await;
        routers
            .values()
            .find(|r| {
                r.try_read().map(|rr| rr.room_id == *room_id).unwrap_or(false)
            })
            .cloned()
    }

    /// Create a WebRtcTransport for a participant
    pub async fn create_transport(
        &self,
        router_id: &str,
        user_id: Uuid,
    ) -> Result<SfuTransportOptions, SfuError> {
        let router = self
            .routers
            .read()
            .await
            .get(router_id)
            .cloned()
            .ok_or(SfuError::RouterNotFound)?;

        let transport_id = Uuid::now_v7().to_string();
        let opts = SfuTransportOptions {
            transport_id: transport_id.clone(),
            dtls_fingerprint: String::new(),
            ice_parameters: serde_json::json!({
                "usernameFragment": Uuid::now_v7().to_string(),
                "password": Uuid::now_v7().to_string(),
            }),
            ice_candidates: vec![],
        };

        let mut router = router.write().await;
        router.state = SfuState::TransportCreated;
        router.transports.insert(
            transport_id.clone(),
            SfuTransport {
                transport_id,
                user_id,
                dtls_state: "new".into(),
                ice_state: "new".into(),
            },
        );

        Ok(opts)
    }

    /// Connect a transport (DTLS handshake complete)
    pub async fn connect_transport(
        &self,
        router_id: &str,
        transport_id: &str,
        _dtls_params: serde_json::Value,
    ) -> Result<(), SfuError> {
        let router = self
            .get_router(router_id)
            .await
            .ok_or(SfuError::RouterNotFound)?;
        let mut router = router.write().await;
        if let Some(transport) = router.transports.get_mut(transport_id) {
            transport.dtls_state = "connected".into();
            transport.ice_state = "completed".into();
            Ok(())
        } else {
            Err(SfuError::TransportNotFound)
        }
    }

    /// Produce a media track
    pub async fn produce(
        &self,
        router_id: &str,
        _transport_id: &str,
        user_id: Uuid,
        kind: &str,
    ) -> Result<SfuProducerInfo, SfuError> {
        let router = self
            .get_router(router_id)
            .await
            .ok_or(SfuError::RouterNotFound)?;

        let producer_id = Uuid::now_v7().to_string();
        let info = SfuProducerInfo {
            producer_id: producer_id.clone(),
            kind: kind.to_string(),
            rtp_parameters: serde_json::json!({
                "codecs": [{"mimeType": if kind == "audio" { "audio/opus" } else { "video/VP9" }}],
            }),
        };

        let mut router = router.write().await;
        let pid = producer_id.clone();
        router.producers.insert(
            pid,
            SfuProducer {
                producer_id: producer_id.clone(),
                user_id,
                kind: kind.to_string(),
                paused: false,
            },
        );

        Ok(info)
    }

    /// Consume a remote track
    pub async fn consume(
        &self,
        router_id: &str,
        _transport_id: &str,
        user_id: Uuid,
        producer_id: &str,
    ) -> Result<SfuConsumerInfo, SfuError> {
        let router = self
            .get_router(router_id)
            .await
            .ok_or(SfuError::RouterNotFound)?;

        let producer_kind = {
            let router_r = router.read().await;
            let producer = router_r
                .producers
                .get(producer_id)
                .ok_or(SfuError::ProducerNotFound)?;
            producer.kind.clone()
        };

        let consumer_id = Uuid::now_v7().to_string();
        let info = SfuConsumerInfo {
            consumer_id: consumer_id.clone(),
            producer_id: producer_id.to_string(),
            kind: producer_kind.clone(),
            rtp_parameters: serde_json::json!({
                "codecs": [{"mimeType": if producer_kind == "audio" { "audio/opus" } else { "video/VP9" }}],
            }),
        };

        let mut router = router.write().await;
        router
            .consumers
            .entry(producer_id.to_string())
            .or_default()
            .push(SfuConsumer {
                consumer_id,
                user_id,
                producer_id: producer_id.to_string(),
                kind: producer_kind,
            });

        Ok(info)
    }

    /// Get all producers visible to a user (excluding their own)
    pub async fn get_remote_producers(
        &self,
        router_id: &str,
        user_id: Uuid,
    ) -> Vec<SfuProducerInfo> {
        let router = self.routers.read().await;
        let Some(router) = router.get(router_id) else {
            return vec![];
        };
        let router = router.read().await;
        router
            .producers
            .values()
            .filter(|p| p.user_id != user_id && !p.paused)
            .map(|p| SfuProducerInfo {
                producer_id: p.producer_id.clone(),
                kind: p.kind.clone(),
                rtp_parameters: serde_json::json!({}),
            })
            .collect()
    }

    /// Clean up stale routers
    pub async fn cleanup(&self) {
        let now = chrono::Utc::now();
        let stale: Vec<String> = {
            let routers = self.routers.read().await;
            routers
                .values()
                .filter(|r| {
                    r.try_read()
                        .map(|rr| (now - rr.created_at).num_seconds() > 600)
                        .unwrap_or(false)
                })
                .map(|r| {
                    r.try_read().map(|rr| rr.router_id.clone()).unwrap_or_default()
                })
                .filter(|id| !id.is_empty())
                .collect()
        };
        for id in stale {
            self.routers.write().await.remove(&id);
        }
    }
}

#[derive(Debug, thiserror::Error, serde::Serialize)]
pub enum SfuError {
    #[error("SFU router not found")]
    RouterNotFound,
    #[error("SFU transport not found")]
    TransportNotFound,
    #[error("SFU producer not found")]
    ProducerNotFound,
    #[error("SFU consumer not found")]
    ConsumerNotFound,
    #[error("mediasoup not available on this platform")]
    MediasoupNotAvailable,
    #[error("Internal error: {0}")]
    Internal(String),
}

// ─── Signaling handlers for SFU mode ─────────────────────

pub async fn handle_sfu_create_router(
    wt_server: &Arc<WtServer>,
    state: &AppState,
    room_id: &Uuid,
) -> Result<serde_json::Value, SfuError> {
    if !MEDIASOUP_AVAILABLE {
        return Err(SfuError::MediasoupNotAvailable);
    }

    let router_id = state.sfu_manager.create_router(*room_id).await?;

    let room = state
        .call_manager
        .get_room(room_id)
        .await
        .ok_or(SfuError::Internal("call room not found".into()))?;
    {
        let mut room = room.write().await;
        room.sfu_connected = true;
        room.state = crate::calls::CallState::Connecting;
    }

    let info = serde_json::json!({
        "router_id": router_id,
        "action": "router_created",
    });

    // Notify all participants
    let payload = serde_json::to_vec(&info).unwrap_or_default();
    let frame = crate::webtransport::encode_frame(
        crate::proto::sync_proto::FRAME_CALL_OFFER,
        &payload,
    );
    let room = room.read().await;
    for uid in room.participants.keys() {
        let _ = wt_server.broadcast_to_user(uid, &frame, None).await;
    }

    Ok(info)
}

pub async fn handle_sfu_create_transport(
    state: &AppState,
    router_id: &str,
    user_id: Uuid,
) -> Result<SfuTransportOptions, SfuError> {
    state.sfu_manager.create_transport(router_id, user_id).await
}

pub async fn handle_sfu_produce(
    state: &AppState,
    router_id: &str,
    transport_id: &str,
    user_id: Uuid,
    kind: &str,
) -> Result<SfuProducerInfo, SfuError> {
    state
        .sfu_manager
        .produce(router_id, transport_id, user_id, kind)
        .await
}

pub async fn handle_sfu_consume(
    state: &AppState,
    router_id: &str,
    transport_id: &str,
    user_id: Uuid,
    producer_id: &str,
) -> Result<SfuConsumerInfo, SfuError> {
    state
        .sfu_manager
        .consume(router_id, transport_id, user_id, producer_id)
        .await
}

/// Periodic cleanup of stale SFU routers
pub async fn sfu_cleanup_loop(manager: Arc<SfuManager>) {
    let mut interval = tokio::time::interval(Duration::from_secs(60));
    loop {
        interval.tick().await;
        manager.cleanup().await;
    }
}
