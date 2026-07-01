use std::collections::{HashMap, BinaryHeap};
use std::cmp::Ordering;
use std::sync::Arc;
use std::time::Duration;

use prost::Message;
use redis::AsyncCommands;
use sha2::{Digest, Sha256};
use tokio::sync::{RwLock, mpsc, oneshot};
use tokio::time::Instant;
use uuid::Uuid;

use crate::{auth, messages};
use crate::proto::envelope as proto_enc;
use crate::proto::sync_proto as proto_sync;
use crate::{sync, AppState};

// ─── Priority queue for WebTransport message delivery ──
// REALTIME.md §5.3: Urgent messages skip the queue,
// normal messages are FIFO within their priority tier.

#[derive(Debug, Clone)]
pub struct PriorityItem {
    pub priority: u8,
    pub data: Vec<u8>,
    pub target_user_id: Uuid,
    pub enqueued_at: Instant,
}

impl Eq for PriorityItem {}

impl PartialEq for PriorityItem {
    fn eq(&self, other: &Self) -> bool {
        self.priority == other.priority && self.enqueued_at == other.enqueued_at
    }
}

impl PartialOrd for PriorityItem {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for PriorityItem {
    fn cmp(&self, other: &Self) -> Ordering {
        // Higher priority first, then FIFO
        self.priority.cmp(&other.priority)
            .then_with(|| other.enqueued_at.cmp(&self.enqueued_at))
    }
}

pub struct PriorityQueue {
    inner: RwLock<BinaryHeap<PriorityItem>>,
}

impl PriorityQueue {
    pub fn new() -> Self {
        Self { inner: RwLock::new(BinaryHeap::new()) }
    }

    pub async fn push(&self, item: PriorityItem) {
        self.inner.write().await.push(item);
    }

    pub async fn pop(&self) -> Option<PriorityItem> {
        self.inner.write().await.pop()
    }

    pub async fn drain_for_user(&self, user_id: &Uuid) -> Vec<PriorityItem> {
        let mut queue = self.inner.write().await;
        let mut items = Vec::new();
        let mut remaining = BinaryHeap::new();
        while let Some(item) = queue.pop() {
            if &item.target_user_id == user_id {
                items.push(item);
            } else {
                remaining.push(item);
            }
        }
        *queue = remaining;
        items
    }

    pub async fn len(&self) -> usize {
        self.inner.read().await.len()
    }
}

pub const WT_PORT: u16 = 9443;
const WT_ALPN: &[u8] = b"lumina-wt";
const WT_PATH: &str = "/wt/sync";

pub const SERVER_FEATURES: &[u32] = &[
    proto_sync::FEATURE_PUSH,
    proto_sync::FEATURE_BATCH_ACK,
    proto_sync::FEATURE_SYNC_V2,
    proto_sync::FEATURE_PADDING,
];

pub struct WtSession {
    pub session_id: Uuid,
    pub user_id: Uuid,
    pub device_id: Uuid,
    pub heartbeat_interval: Duration,
    pub last_activity: Instant,
    pub features: Vec<u32>,
    pub tx: mpsc::Sender<Vec<u8>>,
}

pub struct WtServer {
    pub sessions: RwLock<HashMap<Uuid, Arc<WtSession>>>,
    pub user_sessions: RwLock<HashMap<Uuid, Vec<Uuid>>>,
    typing_timers: RwLock<HashMap<String, oneshot::Sender<()>>>, // H4: typing timeout cancellation
    pub priority_queue: PriorityQueue,
}

impl WtServer {
    pub fn new() -> Self {
        Self {
            sessions: RwLock::new(HashMap::new()),
            user_sessions: RwLock::new(HashMap::new()),
            typing_timers: RwLock::new(HashMap::new()),
            priority_queue: PriorityQueue::new(),
        }
    }

    pub async fn register_session(&self, session_id: Uuid, user_id: Uuid, session: Arc<WtSession>) {
        self.sessions.write().await.insert(session_id, session);
        self.user_sessions.write().await
            .entry(user_id).or_default()
            .push(session_id);
    }

    pub async fn remove_session(&self, session_id: &Uuid) {
        if let Some(session) = self.sessions.write().await.remove(session_id) {
            let mut user_map = self.user_sessions.write().await;
            if let Some(sessions) = user_map.get_mut(&session.user_id) {
                sessions.retain(|s| s != session_id);
                if sessions.is_empty() {
                    user_map.remove(&session.user_id);
                }
            }
        }
    }

    pub async fn get_user_sessions(&self, user_id: &Uuid) -> Vec<Arc<WtSession>> {
        let sessions = self.sessions.read().await;
        let user_map = self.user_sessions.read().await;
        let Some(session_ids) = user_map.get(user_id) else { return vec![] };
        session_ids.iter()
            .filter_map(|sid| sessions.get(sid).cloned())
            .collect()
    }

    pub async fn broadcast_to_user(&self, user_id: &Uuid, data: &[u8], exclude_session: Option<&Uuid>) {
        let sessions = self.get_user_sessions(user_id).await;
        for session in &sessions {
            if let Some(excl) = exclude_session {
                if &session.session_id == excl { continue; }
            }
            let _ = session.tx.try_send(data.to_vec());
        }
    }

    /// Enqueue a message with priority for a specific user.
    /// Urgent (priority >= 2) bypasses the queue and is sent immediately.
    pub async fn enqueue_priority(&self, user_id: &Uuid, data: Vec<u8>, priority: u8) {
        if priority >= 2 {
            // Urgent: send immediately
            self.broadcast_to_user(user_id, &data, None).await;
        } else {
            self.priority_queue.push(PriorityItem {
                priority,
                data,
                target_user_id: *user_id,
                enqueued_at: Instant::now(),
            }).await;
        }
    }

    /// Drain all queued items for a user and send them (ordered by priority)
    pub async fn flush_queue(&self, user_id: &Uuid) {
        let items = self.priority_queue.drain_for_user(user_id).await;
        if items.is_empty() { return; }
        // Items come out in priority order (BinaryHeap is a max-heap)
        for item in &items {
            self.broadcast_to_user(user_id, &item.data, None).await;
        }
    }
}

/// Background task: periodically flush priority queues for all online users
pub async fn priority_queue_worker(wt: Arc<WtServer>) {
    let mut interval = tokio::time::interval(Duration::from_millis(100));
    loop {
        interval.tick().await;
        // Collect online user IDs
        let user_ids: Vec<Uuid> = {
            let sessions = wt.user_sessions.read().await;
            sessions.keys().copied().collect()
        };
        for uid in &user_ids {
            wt.flush_queue(uid).await;
        }
    }
}

const STREAM_CONTROL: u8 = 0;
const STREAM_SYNC: u8 = 2;
const STREAM_MEDIA: u8 = 4;

pub async fn start_wt_listener(state: AppState, config: &crate::config::ServerConfig, wt_server: Arc<WtServer>) -> anyhow::Result<()> {
    let cert_pem = tokio::fs::read_to_string(&config.tls.cert_path).await
        .map_err(|e| anyhow::anyhow!("Failed to read cert: {e}"))?;
    let key_pem = tokio::fs::read_to_string(&config.tls.key_path).await
        .map_err(|e| anyhow::anyhow!("Failed to read key: {e}"))?;

    let tls_cfg = configure_tls(&cert_pem, &key_pem)?;
    let quic_server_cfg = quinn::crypto::rustls::QuicServerConfig::try_from(tls_cfg)?;
    let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(quic_server_cfg));
    let mut transport_config = quinn::TransportConfig::default();
    transport_config.max_idle_timeout(Some(Duration::from_secs(300).try_into().unwrap()));
    server_config.transport_config(Arc::new(transport_config));

    let bind_addr = format!("0.0.0.0:{}", config.quic_port);
    let endpoint = quinn::Endpoint::server(server_config, bind_addr.parse()?)?;

    tracing::info!(
        "WebTransport (ALPN: lumina-wt, path: {}) listening on {}",
        WT_PATH, bind_addr
    );

    loop {
        match endpoint.accept().await {
            Some(incoming) => {
                let state = state.clone();
                let wt = wt_server.clone();
                tokio::spawn(async move {
                    if let Err(e) = handle_wt_incoming(incoming, state, wt).await {
                        tracing::warn!("WebTransport session: {e}");
                    }
                });
            }
            None => {
                tracing::warn!("QUIC endpoint closed");
                break;
            }
        }
    }

    Ok(())
}

fn configure_tls(cert_pem: &str, key_pem: &str) -> anyhow::Result<rustls::ServerConfig> {
    let certs = rustls_pemfile::certs(&mut cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()?;
    let key = rustls_pemfile::private_key(&mut key_pem.as_bytes())?
        .ok_or_else(|| anyhow::anyhow!("no private key found"))?;
    // mTLS for federation uses federation_quic.rs config;
    // WebTransport uses no_client_auth (clients authenticate via PASETO tokens)
    let cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    Ok(cfg)
}

/// Handle an incoming QUIC connection:
/// 1. Verify ALPN is "lumina-wt"
/// 2. Read path from first stream
/// 3. Validate path equals "/wt/sync"
async fn handle_wt_incoming(
    incoming: quinn::Incoming,
    state: AppState,
    wt_server: Arc<WtServer>,
) -> anyhow::Result<()> {
    let connection = incoming.await?;

    // Check that ALPN matches "lumina-wt"
    if let Some(hd_any) = connection.handshake_data() {
        if let Some(hd) = hd_any.downcast_ref::<quinn::crypto::rustls::HandshakeData>() {
            match &hd.protocol {
                Some(alpn) if alpn.as_slice() == WT_ALPN => {}
                _ => {
                    tracing::warn!("WebTransport rejected: invalid ALPN");
                    connection.close(0u32.into(), b"invalid_alpn");
                    return Ok(());
                }
            }
        }
    }

    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(256);
    let session_id: Arc<RwLock<Option<Uuid>>> = Arc::new(RwLock::new(None));
    let mut last_activity = Instant::now();
    let mut keepalive_interval = tokio::time::interval(Duration::from_secs(60));
    let mut path_validated = false;

    loop {
        tokio::select! {
            stream = connection.accept_bi() => {
                match stream {
                    Ok((send, mut recv)) => {
                        last_activity = Instant::now();

                        // First stream: validate path
                        if !path_validated {
                            let mut path_buf = vec![0u8; 128];
                            match recv.read(&mut path_buf).await {
                                Ok(Some(n)) => {
                                    path_buf.truncate(n);
                                    let path_str = String::from_utf8_lossy(&path_buf);
                                    let path = path_str.trim_end_matches('\0').trim();
                                    if path != WT_PATH {
                                        tracing::warn!("WebTransport rejected: invalid path '{path}'");
                                        connection.close(0u32.into(), b"invalid_path");
                                        return Ok(());
                                    }
                                    tracing::debug!("WebTransport path validated: {path}");
                                    path_validated = true;
                                }
                                _ => {
                                    connection.close(0u32.into(), b"invalid_path");
                                    return Ok(());
                                }
                            }
                            // After path validation, the recv stream is consumed.
                            // The client must re-open a new stream for actual data.
                            continue;
                        }

                        let state = state.clone();
                        let wt = wt_server.clone();
                        let tx = tx.clone();
                        let sess_id = session_id.clone();
                        let raw_id = send.id();
                        let raw_id: u64 = raw_id.into();
                        let logical_stream = (raw_id >> 2) as u8;
                        tokio::spawn(handle_stream(logical_stream, send, recv, state, wt, tx, sess_id));
                    }
                    Err(quinn::ConnectionError::ApplicationClosed { .. }) => break,
                    Err(e) => {
                        tracing::warn!("QUIC stream error: {e}");
                        break;
                    }
                }
            }
            Some(data) = rx.recv() => {
                if let Ok(mut uni_send) = connection.open_uni().await {
                    let _ = uni_send.write_all(&data).await;
                }
            }
            _ = tokio::time::sleep(Duration::from_secs(120)) => {
                if last_activity.elapsed() > Duration::from_secs(120) {
                    tracing::info!("Session idle timeout, closing connection");
                    connection.close(proto_sync::ERROR_SESSION_EXPIRED.into(), b"idle_timeout");
                    break;
                }
            }
            _ = keepalive_interval.tick() => {
                if last_activity.elapsed() > Duration::from_secs(60) {
                    if let Ok(mut uni_send) = connection.open_uni().await {
                        let ka = encode_frame(proto_sync::FRAME_KEEPALIVE, &[]);
                        let _ = uni_send.write_all(&ka).await;
                    }
                }
            }
        }
    }

    Ok(())
}

async fn handle_stream(
    stream_id: u8,
    mut send: quinn::SendStream,
    recv: quinn::RecvStream,
    state: AppState,
    wt_server: Arc<WtServer>,
    server_tx: mpsc::Sender<Vec<u8>>,
    conn_session_id: Arc<RwLock<Option<Uuid>>>,
) {
    match stream_id {
        STREAM_CONTROL => handle_control_stream(send, recv, state, wt_server, server_tx, conn_session_id).await,
        STREAM_SYNC => handle_sync_stream(send, recv, state).await,
        STREAM_MEDIA => handle_call_stream(send, recv, state, wt_server, conn_session_id).await,
        _ => {
            let err = encode_frame(proto_sync::FRAME_ERROR, &proto_sync::ERROR_MESSAGE_TOO_LARGE.to_le_bytes());
            let _ = send.write_all(&err).await;
        }
    }
}

pub(crate) fn encode_frame(frame_type: u32, payload: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(8 + payload.len());
    buf.extend_from_slice(&frame_type.to_le_bytes());
    buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    buf.extend_from_slice(payload);
    buf
}

async fn handle_control_stream(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    state: AppState,
    wt_server: Arc<WtServer>,
    server_tx: mpsc::Sender<Vec<u8>>,
    conn_session_id: Arc<RwLock<Option<Uuid>>>,
) {
    let mut frame_type_buf = [0u8; 4];
    if recv.read_exact(&mut frame_type_buf).await.is_err() {
        return;
    }
    let frame_type = u32::from_le_bytes(frame_type_buf);

    let mut len_buf = [0u8; 4];
    if recv.read_exact(&mut len_buf).await.is_err() {
        return;
    }
    let payload_len = u32::from_le_bytes(len_buf) as usize;

    let mut payload = vec![0u8; payload_len];
    if recv.read_exact(&mut payload).await.is_err() {
        return;
    }

    match frame_type {
        proto_sync::FRAME_AUTH => {
            let sid = conn_session_id.clone();
            handle_auth_frame(send, recv, &payload, &state, &wt_server, server_tx, sid).await
        }
        proto_sync::FRAME_HEARTBEAT => {
            let (uid, did) = get_session_user_and_device(&wt_server, &conn_session_id).await;
            handle_heartbeat(&state, uid, did, &payload).await;
            let resp = encode_frame(proto_sync::FRAME_KEEPALIVE, &[]);
            let _ = send.write_all(&resp).await;
        }
        proto_sync::FRAME_TYPING => {
            let sender_user_id = get_session_user(&wt_server, &conn_session_id).await;
            handle_typing_frame(&state, &wt_server, &payload, sender_user_id).await;
        }
        proto_sync::FRAME_PRESENCE => {
            let (uid, did) = get_session_user_and_device(&wt_server, &conn_session_id).await;
            handle_presence_frame(&state, uid, did, &payload).await;
        }
        _ => {
            let err = encode_frame(proto_sync::FRAME_ERROR, &proto_sync::ERROR_MESSAGE_TOO_LARGE.to_le_bytes());
            let _ = send.write_all(&err).await;
        }
    }
}

async fn handle_sync_stream(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    state: AppState,
) {
    let mut frame_type_buf = [0u8; 4];
    if recv.read_exact(&mut frame_type_buf).await.is_err() {
        return;
    }
    let frame_type = u32::from_le_bytes(frame_type_buf);

    let mut len_buf = [0u8; 4];
    if recv.read_exact(&mut len_buf).await.is_err() {
        return;
    }
    let payload_len = u32::from_le_bytes(len_buf) as usize;

    let mut payload = vec![0u8; payload_len];
    if recv.read_exact(&mut payload).await.is_err() {
        return;
    }

    match frame_type {
        proto_sync::FRAME_SYNC_REQUEST => {
            handle_sync_request(send, recv, &payload, &state).await;
        }
        proto_sync::FRAME_ACK => {
            if let Ok(ack) = proto_sync::AckFrame::decode(&payload[..]) {
                let _ = sync::ack_messages_internal(
                    &state.db.pool, &ack.message_ids, &state.cache
                ).await;
            } else {
                let err = encode_frame(proto_sync::FRAME_ERROR, &proto_sync::ERROR_MESSAGE_TOO_LARGE.to_le_bytes());
                let _ = send.write_all(&err).await;
            }
        }
        proto_sync::FRAME_URGENT_MESSAGE => {
            if let Ok(envelope) = proto_enc::Envelope::decode(&payload[..]) {
                let res = messages::process_envelope(
                    &state.db.pool, &state.cache, &state.config, envelope
                ).await;
                if let Err(e) = res {
                    let err_code = if matches!(&e, messages::MessageError::InvalidRequest(_)) { proto_sync::ERROR_MESSAGE_TOO_LARGE }
                        else if matches!(&e, messages::MessageError::QueueFull(_)) { proto_sync::ERROR_QUEUE_FULL }
                        else { proto_sync::ERROR_INVALID_RECIPIENT };
                    let err = encode_frame(proto_sync::FRAME_ERROR, &err_code.to_le_bytes());
                    let _ = send.write_all(&err).await;
                }
            }
        }
        _ => {
            let err = encode_frame(proto_sync::FRAME_ERROR, &proto_sync::ERROR_MESSAGE_TOO_LARGE.to_le_bytes());
            let _ = send.write_all(&err).await;
        }
    }
}

async fn handle_heartbeat(state: &AppState, user_id: Option<Uuid>, device_id: Option<Uuid>, payload: &[u8]) {
    if let Some(ref redis) = state.cache.redis {
        let now = chrono::Utc::now().timestamp();
        let mut conn = redis.clone();
        // Legacy: store token-based online status
        if let Ok(token) = std::str::from_utf8(payload) {
            let hash = hex::encode(Sha256::digest(token.as_bytes()));
            let _: Result<(), _> = conn.set_ex::<_, _, ()>(format!("online:{hash}"), now, 60).await;
        }
        // H1: Per-device presence tracking
        if let Some(did) = device_id {
            let _: Result<(), _> = conn.set_ex::<_, _, ()>(
                format!("online:{did}"), now, 60,
            ).await;
        }
        if let Some(uid) = user_id {
            let _: Result<(), _> = conn.set_ex::<_, _, ()>(
                format!("user_online:{uid}"), now, 60,
            ).await;
            // Add device to user's online device set
            if let Some(did) = device_id {
                let did_str = did.to_string();
                let _: Result<(), _> = conn.sadd::<_, _, ()>(
                    format!("user_online_devices:{uid}"), &did_str,
                ).await;
                let _: Result<(), _> = conn.expire::<_, ()>(
                    format!("user_online_devices:{uid}"), 60,
                ).await;
            }
        }
    }
}

async fn handle_typing_frame(state: &AppState, wt_server: &Arc<WtServer>, payload: &[u8], sender_user_id: Option<Uuid>) {
    let Ok(typing) = proto_sync::TypingFrame::decode(&payload[..]) else { return };
    let Some(sender) = sender_user_id else { return };

    let members: Vec<(Uuid,)> = match sqlx::query_as(
        "SELECT user_id FROM conversation_members WHERE conversation_id = $1"
    )
    .bind(typing.conversation_id.as_slice())
    .fetch_all(&state.db.pool)
    .await
    {
        Ok(m) => m,
        Err(_) => return,
    };

    let timer_key = format!("{sender}:{}", hex::encode(&typing.conversation_id));

    // M2: Deduplicate — if timer already exists, we already sent is_typing:true
    let has_active_timer = wt_server.typing_timers.read().await.contains_key(&timer_key);

    if typing.is_typing {
        // Cancel previous timer (if any)
        let mut timers = wt_server.typing_timers.write().await;
        if let Some(cancel) = timers.remove(&timer_key) {
            let _ = cancel.send(());
        }
        drop(timers);

        // M2: Only broadcast is_typing:true if this is the first device for this user
        if !has_active_timer {
            let timestamp = chrono::Utc::now().timestamp_millis();
            let data = proto_sync::TypingFrame {
                conversation_id: typing.conversation_id.clone(),
                is_typing: true,
                timestamp,
            };
            let encoded = data.encode_to_vec();
            let frame = encode_frame(proto_sync::FRAME_TYPING, &encoded);

            for (member_id,) in &members {
                if *member_id == sender { continue; }
                // M3: Respect typing privacy toggle
                if crate::settings::can_relay_typing(&state.db.pool, *member_id).await.unwrap_or(true) {
                    let _ = wt_server.broadcast_to_user(member_id, &frame, None).await;
                }
            }
        }

        // Spawn new 5s timer
        let pool = state.db.pool.clone();
        let wt_clone = wt_server.clone();
        let members_clone = members.clone();
        let conv_id = typing.conversation_id.clone();
        let (cancel_tx, mut cancel_rx) = oneshot::channel::<()>();
        wt_server.typing_timers.write().await.insert(timer_key.clone(), cancel_tx);

        tokio::spawn(async move {
            tokio::select! {
                _ = &mut cancel_rx => {}
                _ = tokio::time::sleep(Duration::from_secs(5)) => {
                    let timeout_frame = proto_sync::TypingFrame {
                        conversation_id: conv_id.clone(),
                        is_typing: false,
                        timestamp: chrono::Utc::now().timestamp_millis(),
                    };
                    let timeout_encoded = timeout_frame.encode_to_vec();
                    let timeout_broadcast = encode_frame(proto_sync::FRAME_TYPING, &timeout_encoded);
                    for (member_id,) in &members_clone {
                        if *member_id == sender { continue; }
                        if crate::settings::can_relay_typing(&pool, *member_id).await.unwrap_or(true) {
                            let _ = wt_clone.broadcast_to_user(member_id, &timeout_broadcast, None).await;
                        }
                    }
                }
            }
        });
    } else {
        // M2: Don't broadcast is_typing:false from one device — another may still be typing
        // Just cancel the timer; auto-clear will fire after 5s if no new typing event
        let mut timers = wt_server.typing_timers.write().await;
        if let Some(cancel) = timers.remove(&timer_key) {
            let _ = cancel.send(());
        }
    }
}

async fn handle_presence_frame(state: &AppState, _user_id: Option<Uuid>, device_id: Option<Uuid>, payload: &[u8]) {
    if let Ok(presence) = proto_sync::PresenceFrame::decode(&payload[..]) {
        let now = chrono::Utc::now().timestamp();
        if let Some(ref redis) = state.cache.redis {
            let mut conn = redis.clone();
            // H1: Store per-device presence status in Redis
            if let Some(did) = device_id {
                let status_key = format!("device_presence:{did}");
                let _: Result<(), _> = conn.set_ex::<_, _, ()>(
                    &status_key, presence.status, 60,
                ).await;
            }
            // Legacy: store user-level presence
            let _: Result<(), _> = conn.set_ex::<_, _, ()>(
                format!("online:{:?}", presence.status), now, 60,
            ).await;
        }
    }
}

async fn handle_auth_frame(
    mut send: quinn::SendStream,
    _recv: quinn::RecvStream,
    payload: &[u8],
    state: &AppState,
    wt_server: &Arc<WtServer>,
    _server_tx: mpsc::Sender<Vec<u8>>,
    conn_session_id: Arc<RwLock<Option<Uuid>>>,
) {
    let token = std::str::from_utf8(payload).unwrap_or("");

    let auth_result = auth::resolve_token(
        &state.db.pool,
        &state.cache,
        token,
        &state.paseto_key,
    )
    .await;

    match auth_result {
        Ok(user) => {
            let session_id = Uuid::now_v7();
            let (session_tx, _session_rx) = mpsc::channel(256);

            let session = Arc::new(WtSession {
                session_id,
                user_id: user.user_id,
                device_id: user.device_id,
                heartbeat_interval: Duration::from_secs(30),
                last_activity: Instant::now(),
                features: vec![],
                tx: session_tx,
            });

            wt_server.register_session(session_id, user.user_id, session).await;
            *conn_session_id.write().await = Some(session_id);

            let resp = proto_sync::AuthResponseFrame {
                session_id: session_id.as_bytes().to_vec(),
                heartbeat_interval_ms: 30000,
                server_features: SERVER_FEATURES.to_vec(),
                protocol_version: 1,
            };
            let encoded = resp.encode_to_vec();
            let frame = encode_frame(proto_sync::FRAME_AUTH_RESPONSE, &encoded);
            let _ = send.write_all(&frame).await;
        }
        Err(_) => {
            let err_frame = encode_frame(proto_sync::FRAME_ERROR, &proto_sync::ERROR_AUTH_FAILED.to_le_bytes());
            let _ = send.write_all(&err_frame).await;
        }
    }
}

async fn get_session_user(wt_server: &Arc<WtServer>, conn_session_id: &Arc<RwLock<Option<Uuid>>>) -> Option<Uuid> {
    let sid = conn_session_id.read().await;
    let sid = sid.as_ref()?;
    let sessions = wt_server.sessions.read().await;
    sessions.get(sid).map(|s| s.user_id)
}

async fn get_session_user_and_device(wt_server: &Arc<WtServer>, conn_session_id: &Arc<RwLock<Option<Uuid>>>) -> (Option<Uuid>, Option<Uuid>) {
    let sid = conn_session_id.read().await;
    let sid = match sid.as_ref() {
        Some(s) => *s,
        None => return (None, None),
    };
    let sessions = wt_server.sessions.read().await;
    sessions.get(&sid).map(|s| (Some(s.user_id), Some(s.device_id))).unwrap_or((None, None))
}

async fn handle_sync_request(
    mut send: quinn::SendStream,
    _recv: quinn::RecvStream,
    payload: &[u8],
    state: &AppState,
) {
    if let Ok(req) = proto_sync::SyncRequest::decode(&payload[..]) {
        let last_id = req.last_message_id
            .and_then(|m| Uuid::from_slice(&m.uuid).ok());

        let (messages, has_more) = sync::fetch_messages_since(
            &state.db.pool,
            last_id,
            req.batch_size,
        )
        .await
        .unwrap_or_else(|_| (vec![], false));

        let envelopes: Vec<proto_enc::Envelope> = messages.into_iter()
            .map(|m| {
                proto_enc::Envelope {
                    message_id: Some(proto_enc::MessageId { uuid: m.message_id.as_bytes().to_vec() }),
                    conversation_id: m.conversation_id.as_ref().map(|cid| proto_enc::MessageId { uuid: cid.clone() }),
                    recipient_id: None,
                    sender_id: m.sender_id.map(|sid| proto_enc::SenderId {
                        username: String::new(),
                        domain: String::new(),
                        user_uuid: sid.as_bytes().to_vec(),
                    }),
                    device_id: None,
                    sender_devices: vec![],
                    priority: m.priority as u32,
                    padded_length: 0,
                    lamport_clock: m.lamport_clock as u64,
                    created_at_rounded: 0,
                    encrypted_blob: m.encrypted_blob.unwrap_or_default(),
                    sender_signature: vec![],
                    protocol_version: 1,
                    content_type: m.content_type as u32,
                }
            })
            .collect();

        let next_cursor = envelopes.last()
            .and_then(|e| e.message_id.clone());

        let sync_resp = proto_sync::SyncResponse {
            request_id: req.request_id,
            messages: envelopes,
            has_more,
            next_cursor,
            server_time: chrono::Utc::now().timestamp_millis(),
        };

        let encoded = sync_resp.encode_to_vec();
        let frame = encode_frame(proto_sync::FRAME_SYNC_RESPONSE, &encoded);
        let _ = send.write_all(&frame).await;
    }
}

async fn handle_call_stream(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    state: AppState,
    wt_server: Arc<WtServer>,
    conn_session_id: Arc<RwLock<Option<Uuid>>>,
) {
    let mut frame_type_buf = [0u8; 4];
    if recv.read_exact(&mut frame_type_buf).await.is_err() {
        return;
    }
    let frame_type = u32::from_le_bytes(frame_type_buf);

    let mut len_buf = [0u8; 4];
    if recv.read_exact(&mut len_buf).await.is_err() {
        return;
    }
    let payload_len = u32::from_le_bytes(len_buf) as usize;

    let mut payload = vec![0u8; payload_len];
    if recv.read_exact(&mut payload).await.is_err() {
        return;
    }

    let sender_user_id = get_session_user(&wt_server, &conn_session_id).await;

    use crate::calls;
    use crate::chunked_upload;
    use crate::proto::sync_proto;

    let response = match frame_type {
        sync_proto::FRAME_CALL_OFFER => {
            calls::handle_call_offer(&wt_server, &state.call_manager, &payload, sender_user_id).await
        }
        sync_proto::FRAME_CALL_ANSWER => {
            calls::handle_call_answer(&wt_server, &state.call_manager, &payload, sender_user_id).await
        }
        sync_proto::FRAME_CALL_ICE => {
            calls::handle_call_ice(&wt_server, &state.call_manager, &payload, sender_user_id).await
        }
        sync_proto::FRAME_CALL_HANGUP => {
            calls::handle_call_hangup(&wt_server, &state.call_manager, &payload, sender_user_id).await
        }
        sync_proto::FRAME_SCREEN_SHARE => {
            calls::handle_screen_share(&wt_server, &state.call_manager, &payload, sender_user_id).await
        }
        sync_proto::FRAME_MEDIA_CHUNK => {
            match sender_user_id {
                Some(uid) => {
                    match chunked_upload::handle_media_chunk(&state.chunk_upload, &payload, uid).await {
                        Ok(resp) => {
                            let frame = encode_frame(sync_proto::FRAME_MEDIA_CHUNK_ACK, &resp);
                            let _ = send.write_all(&frame).await;
                            None
                        }
                        Err(_e) => {
                            let err = encode_frame(sync_proto::FRAME_ERROR, &sync_proto::ERROR_MESSAGE_TOO_LARGE.to_le_bytes());
                            let _ = send.write_all(&err).await;
                            None
                        }
                    }
                }
                None => {
                    let err = encode_frame(sync_proto::FRAME_ERROR, &sync_proto::ERROR_AUTH_FAILED.to_le_bytes());
                    let _ = send.write_all(&err).await;
                    None
                }
            }
        }
        _ => Some(encode_frame(
            sync_proto::FRAME_ERROR,
            &sync_proto::ERROR_MESSAGE_TOO_LARGE.to_le_bytes(),
        )),
    };

    if let Some(resp) = response {
        let _ = send.write_all(&resp).await;
    }
}
