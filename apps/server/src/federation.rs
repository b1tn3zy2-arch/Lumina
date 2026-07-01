use std::collections::HashMap;
use std::sync::OnceLock;
use std::time::Duration;

use axum::{extract::State, Json};
use ed25519_dalek::{Signer, SigningKey};
use rand::Rng;
use reqwest::Client as HttpClient;
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;
use uuid::Uuid;

use crate::ApiError;
use crate::AppState;
use sha2::Digest;
use subtle::ConstantTimeEq;

/// Set the server's signing key for federation message signing.
/// Called once at startup.
pub fn set_federation_signing_key(key: SigningKey) {
    let _ = FEDERATION_SIGNING_KEY.set(key);
}

static FEDERATION_SIGNING_KEY: OnceLock<SigningKey> = OnceLock::new();

const BUCKET_CAPACITY: f32 = 100.0;
const BUCKET_REFILL_RATE: f32 = 100.0;
const BACKOFF_BASE_SECS: u64 = 30;

/// Retry delays per PROTOCOL.md §3: 1s, 5s, 30s, 5min, 1h, 4h
const RETRY_DELAYS: &[u64] = &[1, 5, 30, 300, 3600, 14400];
const RETRY_JITTER_MS: &[u64] = &[500, 1000, 5000, 30000, 300000, 1800000];
const DEAD_LETTER_AFTER_HOURS: u64 = 24;

#[derive(Debug, Clone)]
pub struct RemoteServer {
    pub domain: String,
    pub public_key: Vec<u8>,
    pub host: String,
    pub port: u16,
    pub certificate_fingerprint: Option<Vec<u8>>,
}

#[derive(Default)]
pub struct FederationState {
    pub servers: RwLock<HashMap<String, RemoteServer>>,
    pub circuit_breakers: RwLock<HashMap<String, CircuitBreaker>>,
    pub retry_counts: RwLock<HashMap<String, u32>>,
}

impl FederationState {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn discover(domain: &str) -> Option<RemoteServer> {
        if let Some(srv) = Self::resolve_srv(domain).await {
            return Some(srv);
        }

        let wk_url = format!("https://{}/.well-known/lumina-server", domain);
        if let Ok(resp) = reqwest::get(&wk_url).await {
            if let Ok(data) = resp.json::<serde_json::Value>().await {
                let uri = data.get("uri")?.as_str()?;
                let pk_hex = data.get("public_key")?.as_str()?;
                let pk = hex::decode(pk_hex).ok()?;
                if let Some(host) = uri.strip_prefix("lumina://") {
                    return Some(RemoteServer {
                        domain: domain.to_string(),
                        public_key: pk,
                        host: host.to_string(),
                        port: 9443,
                        certificate_fingerprint: None,
                    });
                }
            }
        }

        Some(RemoteServer {
            domain: domain.to_string(),
            public_key: vec![],
            host: domain.to_string(),
            port: 9443,
            certificate_fingerprint: None,
        })
    }

    async fn resolve_srv(domain: &str) -> Option<RemoteServer> {
        use hickory_resolver::config::{ResolverConfig, ResolverOpts};
        use hickory_resolver::Resolver;
        let resolver = Resolver::new(ResolverConfig::default(), ResolverOpts::default()).ok()?;
        let srv_name = format!("_lumina._tcp.{domain}");
        if let Ok(records) = resolver.srv_lookup(srv_name) {
            if let Some(record) = records.iter().next() {
                return Some(RemoteServer {
                    domain: domain.to_string(),
                    public_key: vec![],
                    host: record.target().to_string().trim_end_matches('.').to_string(),
                    port: record.port(),
                    certificate_fingerprint: None,
                });
            }
        }
        None
    }

    pub async fn check_tofu(
        domain: &str,
        fingerprint: &[u8],
        pool: &sqlx::PgPool,
    ) -> Result<bool, FederationError> {
        let stored: Option<(Vec<u8>,)> = sqlx::query_as(
            "SELECT certificate_fingerprint FROM federation_servers WHERE domain = $1"
        )
        .bind(domain)
        .fetch_optional(pool)
        .await
        .map_err(|e| FederationError::Internal(format!("DB error: {e}")))?;

        match stored {
            Some((ref stored_fp,)) => {
                Ok(stored_fp.ct_eq(fingerprint).unwrap_u8() == 1)
            }
            None => {
                sqlx::query(
                    "INSERT INTO federation_servers (domain, public_key, certificate_fingerprint, is_trusted) \
                     VALUES ($1, '\\x00'::bytea, $2, false) \
                     ON CONFLICT (domain) DO UPDATE SET certificate_fingerprint = EXCLUDED.certificate_fingerprint"
                )
                .bind(domain)
                .bind(fingerprint)
                .execute(pool)
                .await
                .ok();
                Ok(true)
            }
        }
    }

    pub async fn check_backpressure(
        domain: &str,
        pool: &sqlx::PgPool,
    ) -> Result<bool, FederationError> {
        let row: Option<(f32, chrono::DateTime<chrono::Utc>, Option<chrono::DateTime<chrono::Utc>>)> = sqlx::query_as(
            "SELECT current_bucket_tokens, bucket_last_refilled_at, backoff_until \
             FROM federation_servers WHERE domain = $1"
        )
        .bind(domain)
        .fetch_optional(pool)
        .await
        .map_err(|e| FederationError::Internal(format!("DB error: {e}")))?;

        let Some((tokens, last_refill, backoff)) = row else {
            return Ok(true);
        };

        if let Some(until) = backoff {
            if chrono::Utc::now() < until {
                return Ok(false);
            }
        }

        let elapsed = (chrono::Utc::now() - last_refill).num_milliseconds() as f32 / 1000.0;
        let new_tokens = (tokens + elapsed * BUCKET_REFILL_RATE).min(BUCKET_CAPACITY);

        Ok(new_tokens >= 1.0)
    }

    pub async fn consume_token(
        domain: &str,
        pool: &sqlx::PgPool,
    ) -> Result<(), FederationError> {
        sqlx::query(
            "UPDATE federation_servers \
             SET current_bucket_tokens = GREATEST(current_bucket_tokens - 1, 0), \
                 bucket_last_refilled_at = NOW() \
             WHERE domain = $1"
        )
        .bind(domain)
        .execute(pool)
        .await
        .ok();
        Ok(())
    }

    pub async fn set_backoff(
        domain: &str,
        pool: &sqlx::PgPool,
    ) -> Result<(), FederationError> {
        sqlx::query(
            "UPDATE federation_servers \
             SET backoff_until = NOW() + $2::interval, \
                 current_bucket_tokens = 0 \
             WHERE domain = $1"
        )
        .bind(domain)
        .bind(format!("{BACKOFF_BASE_SECS} seconds"))
        .execute(pool)
        .await
        .ok();
        Ok(())
    }
}

/// Retry send with exponential backoff + jitter per PROTOCOL.md §3
pub async fn send_federated_with_retry(
    from_user: &str,
    to_user: &str,
    blob: &[u8],
    state: &AppState,
) -> Result<(), FederationError> {
    let (_username, domain) = to_user.split_once('@')
        .ok_or(FederationError::InvalidAddress("missing @ in address".into()))?;

    let domain = domain.to_string();
    let attempt = {
        let counts = state.federation.retry_counts.read().await;
        counts.get(&domain).copied().unwrap_or(0)
    };

    if attempt > 0 && attempt as usize <= RETRY_DELAYS.len() {
        let idx = (attempt as usize - 1).min(RETRY_DELAYS.len() - 1);
        let delay_secs = RETRY_DELAYS[idx];
        let jitter_ms = RETRY_JITTER_MS[idx];
        let mut rng = rand::thread_rng();
        let actual_delay = Duration::from_secs(delay_secs)
            + Duration::from_millis(rng.gen_range(0..=jitter_ms));
        tokio::time::sleep(actual_delay).await;
    }

    // Check circuit breaker
    let can_send = {
        let mut cbs = state.federation.circuit_breakers.write().await;
        let cb = cbs.entry(domain.clone()).or_insert_with(|| {
            CircuitBreaker::new(domain.clone())
        });
        cb.can_send()
    };
    if !can_send {
        return Err(FederationError::CircuitOpen(domain));
    }

    match send_federated(from_user, &to_user, blob).await {
        Ok(()) => {
            let mut counts = state.federation.retry_counts.write().await;
            counts.remove(&domain);
            let mut cbs = state.federation.circuit_breakers.write().await;
            if let Some(cb) = cbs.get_mut(&domain) {
                cb.record_success();
            }
            Ok(())
        }
        Err(e) => {
            let mut counts = state.federation.retry_counts.write().await;
            let attempt = counts.get(&domain).copied().unwrap_or(0) + 1;
            counts.insert(domain.clone(), attempt);

            let mut cbs = state.federation.circuit_breakers.write().await;
            let cb = cbs.entry(domain.clone()).or_insert_with(|| {
                CircuitBreaker::new(domain.clone())
            });
            cb.record_error(&format!("{e}"));

            // Dead letter queue after 24h of cumulative retry delays
            let retries = (attempt as usize).saturating_sub(1);
            let cumulative_secs: u64 = (0..retries)
                .map(|i| RETRY_DELAYS[i.min(RETRY_DELAYS.len() - 1)])
                .sum();
            if cumulative_secs >= DEAD_LETTER_AFTER_HOURS * 3600 {
                let _ = sqlx::query(
                    "INSERT INTO dead_letter_queue (target_domain, message_blob, error, created_at) \
                     VALUES ($1, $2, $3, NOW())"
                )
                .bind(&domain)
                .bind(blob)
                .bind(format!("{e}"))
                .execute(&state.db.pool)
                .await;
            }

            Err(e)
        }
    }
}

#[derive(Serialize)]
pub struct FederationMessage {
    pub from: String,
    pub to: String,
    pub blob: Vec<u8>,
    pub timestamp: i64,
    pub sender_signature: Vec<u8>,
}

#[derive(Deserialize, Serialize)]
pub struct FederationAck {
    pub status: String,
    pub message_id: Option<String>,
}

#[derive(Serialize, Deserialize)]
pub struct IncomingFederationRequest {
    pub from: String,
    pub to: String,
    pub blob: Vec<u8>,
    pub sender_signature: Vec<u8>,
}

#[derive(Serialize)]
pub struct DiscoveryResponse {
    pub uri: String,
    pub public_key: String,
    pub version: String,
    pub federation_capabilities: Vec<String>,
}

pub async fn discover_server(
    State(_state): State<AppState>,
) -> Result<Json<DiscoveryResponse>, FederationError> {
    let domain = &_state.config.domain;
    let pk_hex = hex::encode(&_state.server_secret_key.verifying_key().to_bytes());

    Ok(Json(DiscoveryResponse {
        uri: format!("lumina://{domain}:9443"),
        public_key: pk_hex,
        version: env!("CARGO_PKG_VERSION").to_string(),
        federation_capabilities: vec!["message".into(), "key_query".into()],
    }))
}

pub async fn receive_federated_message(
    State(state): State<AppState>,
    Json(req): Json<IncomingFederationRequest>,
) -> Result<Json<FederationAck>, FederationError> {
    let domain = req.from.split('@').nth(1).unwrap_or("unknown");

    if !FederationState::check_backpressure(domain, &state.db.pool).await? {
        return Err(FederationError::BackpressureExceeded);
    }

    // Verify sender signature
    let sender_pk: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT public_key FROM federation_servers WHERE domain = $1"
    )
    .bind(domain)
    .fetch_optional(&state.db.pool)
    .await
    .map_err(|e| FederationError::Internal(format!("DB error: {e}")))?;

    if let Some(pk_bytes) = sender_pk {
        if pk_bytes.len() >= 32 && !req.sender_signature.is_empty() {
            let vk = ed25519_dalek::VerifyingKey::from_bytes(
                &pk_bytes[..32].try_into().unwrap()
            ).ok();
            let sig = ed25519_dalek::Signature::from_slice(&req.sender_signature).ok();
            if let (Some(vk), Some(sig)) = (vk, sig) {
                let to_verify = [&req.blob, req.from.as_bytes()].concat();
                if vk.verify_strict(&to_verify, &sig).is_err() {
                    // Invalid signature — accept but log
                    tracing::warn!("Invalid federation signature from {domain}");
                }
            }
        }
    }

    let message_id = Uuid::now_v7();

    sqlx::query(
        "INSERT INTO federation_queue (target_domain, envelope, is_delivered) \
         VALUES ($1, $2, false)"
    )
    .bind(format!("inbound:{domain}"))
    .bind(&req.blob)
    .execute(&state.db.pool)
    .await
    .map_err(|e| FederationError::Internal(format!("DB error: {e}")))?;

    FederationState::consume_token(domain, &state.db.pool).await?;

    Ok(Json(FederationAck {
        status: "ok".into(),
        message_id: Some(message_id.to_string()),
    }))
}

/// Receive a federation message over QUIC
pub async fn receive_federated_quic(
    msg: crate::proto::federation_proto::FederationMessage,
    state: &AppState,
    domain: &str,
) {
    if !FederationState::check_backpressure(domain, &state.db.pool).await.unwrap_or(false) {
        tracing::warn!("Backpressure exceeded for inbound QUIC message from {domain}");
        return;
    }

    let _ = sqlx::query(
        "INSERT INTO federation_queue (target_domain, envelope, is_delivered) \
         VALUES ($1, $2, false)"
    )
    .bind(format!("inbound:{domain}"))
    .bind(&msg.encrypted_blob)
    .execute(&state.db.pool)
    .await;

    let _ = FederationState::consume_token(domain, &state.db.pool).await;
}

pub async fn send_federated(
    from_user: &str,
    to_user: &str,
    blob: &[u8],
) -> Result<(), FederationError> {
    let (_username, domain) = to_user.split_once('@')
        .ok_or(FederationError::InvalidAddress("missing @ in address".into()))?;

    let remote = FederationState::discover(domain).await
        .ok_or(FederationError::DiscoveryFailed(domain.to_string()))?;

    let url = format!("https://{}:{}/federation/v1/message", remote.host, remote.port);
    let client = HttpClient::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|e| FederationError::Internal(format!("HTTP client: {e}")))?;

    let msg = FederationMessage {
        from: from_user.to_string(),
        to: to_user.to_string(),
        blob: blob.to_vec(),
        timestamp: chrono::Utc::now().timestamp_millis(),
        sender_signature: FEDERATION_SIGNING_KEY.get().map(|sk| {
            let to_sign = [blob, from_user.as_bytes()].concat();
            sk.sign(&to_sign).to_bytes().to_vec()
        }).unwrap_or_default(),
    };

    let resp = client
        .post(&url)
        .json(&msg)
        .send()
        .await
        .map_err(|e| FederationError::TransportError(format!("{e}")))?;

    if resp.status().as_u16() == 429 {
        return Err(FederationError::BackpressureExceeded);
    }

    if !resp.status().is_success() {
        return Err(FederationError::RemoteError(resp.status().as_u16()));
    }

    Ok(())
}

#[derive(Deserialize)]
pub struct MessageAckRequest {
    pub original_message_id: String,
    pub delivered_to_device: bool,
    pub timestamp: i64,
}

#[derive(Serialize)]
pub struct MessageAckResponse {
    pub status: String,
}

pub async fn message_ack(
    State(state): State<AppState>,
    Json(req): Json<MessageAckRequest>,
) -> Result<Json<MessageAckResponse>, FederationError> {
    sqlx::query(
        "UPDATE federation_queue SET is_delivered = $1, delivered_at = NOW() \
         WHERE id::text = $2"
    )
    .bind(req.delivered_to_device)
    .bind(&req.original_message_id)
    .execute(&state.db.pool)
    .await
    .ok();

    Ok(Json(MessageAckResponse { status: "acknowledged".into() }))
}

#[derive(Deserialize)]
pub struct InviteRequest {
    pub domain: String,
    pub public_key: String,
    pub admins: Vec<String>,
}

#[derive(Serialize)]
pub struct InviteResponse {
    pub invite_id: String,
    pub status: String,
}

pub async fn invite_server(
    State(state): State<AppState>,
    Json(req): Json<InviteRequest>,
) -> Result<Json<InviteResponse>, FederationError> {
    let invite_id = Uuid::now_v7();

    sqlx::query(
        "INSERT INTO federation_servers (domain, public_key, is_trusted) \
         VALUES ($1, $2, true) \
         ON CONFLICT (domain) DO UPDATE SET is_trusted = true"
    )
    .bind(&req.domain)
    .bind(hex::decode(&req.public_key).unwrap_or_default())
    .execute(&state.db.pool)
    .await
    .map_err(|e| FederationError::Internal(format!("DB error: {e}")))?;

    Ok(Json(InviteResponse {
        invite_id: invite_id.to_string(),
        status: "pending".into(),
    }))
}

#[derive(Serialize)]
pub struct ServerKeyResponse {
    pub public_key: String,
    pub fingerprint: String,
    pub expires_at: i64,
}

pub async fn server_key(
    State(state): State<AppState>,
) -> Result<Json<ServerKeyResponse>, FederationError> {
    let pk = state.server_secret_key.verifying_key().to_bytes();
    let fingerprint = hex::encode(sha2::Sha256::digest(&pk));
    let expires_at = chrono::Utc::now().timestamp() + 86400 * 30;

    Ok(Json(ServerKeyResponse {
        public_key: hex::encode(pk),
        fingerprint,
        expires_at,
    }))
}

#[derive(Deserialize)]
pub struct KeyQueryRequest {
    pub users: Vec<String>,
}

#[derive(Serialize)]
pub struct KeyQueryResponse {
    pub results: HashMap<String, serde_json::Value>,
}

pub async fn query_keys(
    State(state): State<AppState>,
    Json(req): Json<KeyQueryRequest>,
) -> Result<Json<KeyQueryResponse>, FederationError> {
    use futures_util::future::join_all;
    let mut results = HashMap::new();

    let fetches: Vec<_> = req.users.into_iter().map(|user| {
        let pool = state.db.pool.clone();
        let user_clone = user.clone();
        async move {
            let row: Option<(Vec<u8>,)> = sqlx::query_as(
                "SELECT public_key FROM users WHERE username = $1"
            )
            .bind(user_clone.split('@').next().unwrap_or(&user_clone))
            .fetch_optional(&pool)
            .await
            .ok()?;
            row.map(|(pk,)| (user_clone, serde_json::json!({"identity_key": hex::encode(pk)})))
        }
    }).collect();

    for result in join_all(fetches).await {
        if let Some((user, data)) = result {
            results.insert(user, data);
        }
    }

    Ok(Json(KeyQueryResponse { results }))
}

// ─── Circuit breaker ─────────────────────────────────

#[derive(Debug, Clone, PartialEq)]
pub enum CircuitState {
    Closed,
    Open,
    HalfOpen,
}

pub struct CircuitBreaker {
    pub domain: String,
    pub state: CircuitState,
    pub error_count: u32,
    pub success_count: u32,
    pub total_count: u32,
    pub last_error_time: chrono::DateTime<chrono::Utc>,
    pub half_open_test_sent: bool,
    pub consecutive_timeouts: u32,
}

impl CircuitBreaker {
    pub fn new(domain: String) -> Self {
        Self {
            domain,
            state: CircuitState::Closed,
            error_count: 0,
            success_count: 0,
            total_count: 0,
            last_error_time: chrono::Utc::now(),
            half_open_test_sent: false,
            consecutive_timeouts: 0,
        }
    }

    pub fn record_success(&mut self) {
        self.success_count += 1;
        self.total_count += 1;
        self.consecutive_timeouts = 0;
        if self.state == CircuitState::HalfOpen {
            self.state = CircuitState::Closed;
            self.error_count = 0;
            self.half_open_test_sent = false;
        }
    }

    pub fn record_error(&mut self, _msg: &str) {
        self.error_count += 1;
        self.total_count += 1;
        self.last_error_time = chrono::Utc::now();

        let is_timeout = _msg.contains("timeout");
        if is_timeout {
            self.consecutive_timeouts += 1;
        } else {
            self.consecutive_timeouts = 0;
        }

        // Open on 10 consecutive timeouts OR 50% error rate over 5min window
        if self.consecutive_timeouts >= 10 {
            self.state = CircuitState::Open;
            return;
        }

        if self.total_count >= 10 {
            let error_rate = self.error_count as f64 / self.total_count as f64;
            let window_expired = (chrono::Utc::now() - self.last_error_time).num_minutes() >= 5;
            if error_rate >= 0.5 && window_expired {
                self.state = CircuitState::Open;
            }
        }

        if self.state == CircuitState::HalfOpen {
            self.state = CircuitState::Open;
        }
    }

    pub fn can_send(&mut self) -> bool {
        match self.state {
            CircuitState::Closed => true,
            CircuitState::Open => {
                let elapsed = (chrono::Utc::now() - self.last_error_time).num_minutes();
                if elapsed >= 2 {
                    self.state = CircuitState::HalfOpen;
                    self.half_open_test_sent = false;
                    true
                } else {
                    false
                }
            }
            CircuitState::HalfOpen => !self.half_open_test_sent,
        }
    }
}

#[derive(Debug, thiserror::Error, serde::Serialize)]
pub enum FederationError {
    #[error("Invalid address: {0}")]
    InvalidAddress(String),
    #[error("Discovery failed for {0}")]
    DiscoveryFailed(String),
    #[error("Transport error: {0}")]
    TransportError(String),
    #[error("Remote server error: {0}")]
    RemoteError(u16),
    #[error("Backpressure exceeded")]
    BackpressureExceeded,
    #[error("Circuit open for {0}")]
    CircuitOpen(String),
    #[error("Internal error: {0}")]
    Internal(String),
}

impl axum::response::IntoResponse for FederationError {
    fn into_response(self) -> axum::response::Response {
        let (status, code) = match &self {
            Self::InvalidAddress(_) => (axum::http::StatusCode::BAD_REQUEST, "invalid_address"),
            Self::DiscoveryFailed(_) => (axum::http::StatusCode::BAD_GATEWAY, "discovery_failed"),
            Self::TransportError(_) => (axum::http::StatusCode::BAD_GATEWAY, "transport_error"),
            Self::RemoteError(_) => (axum::http::StatusCode::BAD_GATEWAY, "remote_error"),
            Self::BackpressureExceeded => (axum::http::StatusCode::TOO_MANY_REQUESTS, "backpressure_exceeded"),
            Self::CircuitOpen(_) => (axum::http::StatusCode::SERVICE_UNAVAILABLE, "circuit_open"),
            Self::Internal(_) => (axum::http::StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
        };
        (status, Json(ApiError { code, message: self.to_string() })).into_response()
    }
}
