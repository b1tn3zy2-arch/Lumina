mod auth;
mod cache;
mod calls;
mod chunked_upload;
mod config;
mod db;
mod ip_hash;
mod key_exchange;
mod keys;
mod conversations;
mod federation;
mod federation_quic;
mod media;
mod media_e2ee;
mod messages;
mod metrics;
mod phase3;
mod proto;
mod push_relay;
mod rate_limit;
mod reactions;
pub(crate) mod services;
mod settings;
mod sfu;
mod sync;
mod webtransport;
mod ws;

pub use auth::{register, login, recover_account, social_recover, upload_recovery_shares, list_recovery_shares, get_recovery_share, claim_recovery, register_device, revoke_device, list_devices, webauthn_register_challenge, webauthn_register_complete, webauthn_login_challenge, webauthn_login_complete, store_revocation_cert, get_revocation_cert, list_contacts, add_contact, remove_contact};
pub use cache::Cache;
pub use calls::{CallManager, cleanup_loop, create_call_room, join_call_room, leave_call_room, get_room_info, list_active_rooms};
pub use chunked_upload::{ChunkUploadManager, cleanup_loop as chunked_upload_cleanup_loop};
pub use config::{ServerConfig, LogConfig};
pub use db::DbPool;
pub use ip_hash::{rotate_ip_salt, ip_hashing_middleware};
pub use key_exchange::{upload_key_bundle, get_key_bundle, top_up_otpk, otpk_status, delete_device_keys};
pub use keys::load_or_generate_key;
pub use conversations::{mute_conversation, unmute_conversation, list_muted_conversations};
pub use federation::{FederationState, set_federation_signing_key, receive_federated_message, message_ack, invite_server, server_key, query_keys, discover_server};
pub use federation_quic::start_federation_quic_listener;
pub use media::{upload_media, upload_voice_message, purge_cdn_cache, get_media, delete_media, get_media_thumbnail, upload_profile_photo, get_profile_photo};
pub use media_e2ee::{MediaE2eeManager, key_rotation_loop};
pub use messages::{send_message, mark_as_read, fetch_messages};
pub use metrics::{render, http_metrics_middleware};
pub use phase3::{process_mentions, store_reply_metadata, cast_poll_vote, get_poll_results, record_edit, get_edit_history};
pub use push_relay::{push_router, register_push_token, unregister_push_token};
pub use rate_limit::{RateLimiters, rate_limit_middleware};
pub use reactions::{add_reaction, get_reactions, remove_reaction};
pub use services::AuthServiceImpl;
pub use settings::{get_privacy_settings, update_privacy_settings, get_focus_mode, update_focus_mode};
pub use sfu::{SfuManager, sfu_cleanup_loop};
pub use webtransport::{WtServer, priority_queue_worker, start_wt_listener};
pub use ws::{WsConnections, WsEvent, ws_handler};

use axum::{
    extract::State,
    http::HeaderValue,
    middleware,
    response::{IntoResponse, Json},
    routing::{delete, get, post, put},
    Router,
};
use aws_sdk_s3::Client as S3Client;
use ed25519_dalek::SigningKey;
use tower_http::set_header::SetResponseHeaderLayer;
use serde::Serialize;
use std::sync::Arc;
use std::collections::HashSet;
use std::time::Duration;
use tokio::sync::RwLock;
use tower_http::cors::CorsLayer;
use tower_http::trace::TraceLayer;
use uuid::Uuid;

use crate::services::AuthService;
use hkdf::Hkdf;
use sha2::Sha256;

/// Unified error format: {code: "...", message: "..."}
#[derive(Serialize)]
pub struct ApiError {
    pub code: &'static str,
    pub message: String,
}

impl ApiError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self { code, message: message.into() }
    }

    pub fn into_response_with_status(self, status: axum::http::StatusCode) -> axum::response::Response {
        (status, Json(self)).into_response()
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> axum::response::Response {
        self.into_response_with_status(axum::http::StatusCode::BAD_REQUEST)
    }
}

/// Helper: create {code, message} response with any status
pub fn error_response(code: &'static str, message: impl Into<String>, status: axum::http::StatusCode) -> axum::response::Response {
    (status, Json(ApiError::new(code, message))).into_response()
}

/// Checks and records a message ID for replay protection.
/// Returns false if the ID was already processed.
pub async fn check_replay(state: &AppState, message_id: &[u8; 16]) -> bool {
    let mut processed = state.processed_ids.write().await;
    if processed.contains(message_id) {
        return false;
    }
    processed.insert(*message_id);
    let processed = state.processed_ids.clone();
    let id = *message_id;
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(300)).await;
        let mut processed = processed.write().await;
        processed.remove(&id);
    });
    true
}

/// Checks replay for a UUID-based message ID.
pub async fn check_replay_uuid(state: &AppState, message_id: Uuid) -> bool {
    check_replay(state, message_id.as_bytes()).await
}

// Time window validation: messages must be within ±5 minutes
const TIME_WINDOW_MS: i64 = 300_000;

pub fn validate_timestamp(timestamp_ms: i64) -> bool {
    let now = chrono::Utc::now().timestamp_millis();
    (now - timestamp_ms).abs() <= TIME_WINDOW_MS
}

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<config::ServerConfig>,
    pub db: db::DbPool,
    pub server_secret_key: Arc<SigningKey>,
    pub paseto_key: [u8; 32],
    pub ws_connections: Arc<ws::WsConnections>,
    pub rate_limiters: rate_limit::RateLimiters,
    pub cache: Arc<cache::Cache>,
    pub s3: Option<Arc<S3Client>>,
    pub federation: Arc<federation::FederationState>,
    pub ip_salt: Arc<RwLock<String>>,
    pub redis_connected: bool,
    pub processed_ids: Arc<RwLock<HashSet<[u8; 16]>>>,
    pub federation_http_client: reqwest::Client,
    pub wt_server: Arc<webtransport::WtServer>,
    pub call_manager: Arc<calls::CallManager>,
    pub sfu_manager: Arc<sfu::SfuManager>,
    pub media_e2ee: Arc<media_e2ee::MediaE2eeManager>,
    pub chunk_upload: Arc<chunked_upload::ChunkUploadManager>,
    pub auth_service: Arc<dyn AuthService>,
}

pub fn create_app(state: AppState) -> Router {
    Router::new()
        // Health
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/metrics", get(metrics))
        // Auth (Layer 1)
        .route("/api/v1/auth/register", post(auth::register))
        .route("/api/v1/auth/login", post(auth::login))
        .route("/api/v1/auth/recover", post(auth::recover_account))
        .route("/api/v1/auth/recover/social", post(auth::social_recover))
        .route("/api/v1/auth/recover/share", post(auth::upload_recovery_shares))
        .route("/api/v1/auth/recover/share", get(auth::list_recovery_shares))
        .route("/api/v1/auth/recover/share/guardian", get(auth::get_recovery_share))
        .route("/api/v1/auth/recover/claim", post(auth::claim_recovery))
        // User lookup (resolve username → UUID + public key)
        .route("/api/v1/users/resolve/{username}", get(auth::resolve_user))
        .route("/api/v1/auth/webauthn/register/challenge", post(auth::webauthn_register_challenge))
        .route("/api/v1/auth/webauthn/register/complete", post(auth::webauthn_register_complete))
        .route("/api/v1/auth/webauthn/authenticate/challenge", post(auth::webauthn_login_challenge))
        .route("/api/v1/auth/webauthn/authenticate/complete", post(auth::webauthn_login_complete))
        .route("/api/v1/auth/device/register", post(auth::register_device))
        .route("/api/v1/auth/device/{device_id}", delete(auth::revoke_device))
        .route("/api/v1/auth/devices", get(auth::list_devices))
        .route("/api/v1/auth/revocation-cert", post(auth::store_revocation_cert))
        .route("/api/v1/auth/revocation-cert", get(auth::get_revocation_cert))
        // Contacts (STORAGE.md §1a)
        .route("/api/v1/contacts", get(auth::list_contacts))
        .route("/api/v1/contacts", post(auth::add_contact))
        .route("/api/v1/contacts/{contact_id}", delete(auth::remove_contact))
        // Key Exchange (Layer 2)
        .route("/api/v1/keys/bundle", post(key_exchange::upload_key_bundle))
        .route("/api/v1/keys/bundle/{user_id}", get(key_exchange::get_key_bundle))
        .route("/api/v1/keys/one-time", post(key_exchange::top_up_otpk))
        .route("/api/v1/keys/one-time/status", get(key_exchange::otpk_status))
        .route("/api/v1/keys/device/{device_id}", delete(key_exchange::delete_device_keys))
        // Conversations — mute (§8b)
        .route("/api/v1/conversations/{conversation_id}/mute", put(conversations::mute_conversation))
        .route("/api/v1/conversations/{conversation_id}/unmute", put(conversations::unmute_conversation))
        .route("/api/v1/conversations/muted", get(conversations::list_muted_conversations))
        // Messages
        .route("/api/v1/messages", post(messages::send_message))
        .route("/api/v1/messages/read", post(messages::mark_as_read))
        .route("/api/v1/messages/{conversation_id}", get(messages::fetch_messages))
        // Reactions (§5.1)
        .route("/api/v1/messages/{message_id}/reactions", post(reactions::add_reaction))
        .route("/api/v1/messages/{message_id}/reactions", get(reactions::get_reactions))
        .route("/api/v1/messages/{message_id}/reactions/{reaction_id}", delete(reactions::remove_reaction))
        // Media (Layer 4)
        .route("/api/v1/media/upload", post(media::upload_media))
        .route("/api/v1/media/voice", post(media::upload_voice_message))
        .route("/api/v1/media/purge-cache", post(media::purge_cdn_cache))
        .route("/api/v1/media/{media_id}", get(media::get_media))
        .route("/api/v1/media/{media_id}", delete(media::delete_media))
        .route("/api/v1/media/{media_id}/thumb", get(media::get_media_thumbnail))
        // Phase 3 features (§5)
        .route("/api/v1/mentions", post(phase3::process_mentions))
        .route("/api/v1/messages/reply", post(phase3::store_reply_metadata))
        .route("/api/v1/polls/vote", post(phase3::cast_poll_vote))
        .route("/api/v1/polls/{poll_id}/results", get(phase3::get_poll_results))
        .route("/api/v1/messages/edit", post(phase3::record_edit))
        .route("/api/v1/messages/{message_id}/history", get(phase3::get_edit_history))
        // Profile photo (§8c)
        .route("/api/v1/profile/photo", post(media::upload_profile_photo))
        .route("/api/v1/profile/photo/{user_id}", get(media::get_profile_photo))
        // Privacy settings (§8c)
        .route("/api/v1/settings/privacy", get(settings::get_privacy_settings))
        .route("/api/v1/settings/privacy", put(settings::update_privacy_settings))
        // Focus mode (§8b)
        .route("/api/v1/focus-mode", get(settings::get_focus_mode))
        .route("/api/v1/focus-mode", put(settings::update_focus_mode))
        // Push
        .route("/api/v1/push/register", post(push_relay::register_push_token))
        .route("/api/v1/push/unregister", post(push_relay::unregister_push_token))
        // Federation (Section 3)
        .route("/federation/v1/message", post(federation::receive_federated_message))
        .route("/federation/v1/message/ack", post(federation::message_ack))
        .route("/federation/v1/invite", post(federation::invite_server))
        .route("/federation/v1/keys/server", get(federation::server_key))
        .route("/federation/v1/keys/query", post(federation::query_keys))
        .route("/federation/v1/discovery", get(federation::discover_server))
        // Call rooms (§ streaming)
        .route("/api/v1/calls/create", post(calls::create_call_room))
        .route("/api/v1/calls/room/{room_id}/join", post(calls::join_call_room))
        .route("/api/v1/calls/room/{room_id}/leave", post(calls::leave_call_room))
        .route("/api/v1/calls/room/{room_id}", get(calls::get_room_info))
        .route("/api/v1/calls/rooms", get(calls::list_active_rooms))
        // Sync WebSocket fallback
        .route("/ws/sync", get(ws::ws_handler))
        // Middleware stack (bottom-up)
        .layer(middleware::from_fn(metrics::http_metrics_middleware))
        .layer(middleware::from_fn_with_state(state.clone(), ip_hash::ip_hashing_middleware))
        .layer(CorsLayer::permissive())
        .layer(TraceLayer::new_for_http())
        .layer(middleware::from_fn_with_state(state.clone(), rate_limit::rate_limit_middleware))
        // Security headers per PROTOCOL.md §8
        .layer(SetResponseHeaderLayer::overriding(
            axum::http::header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=31536000; includeSubDomains; preload"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            axum::http::header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            axum::http::HeaderName::from_static("x-frame-options"),
            HeaderValue::from_static("DENY"),
        ))
        .with_state(state)
}

#[derive(Serialize)]
pub struct HealthResponse {
    status: &'static str,
    version: &'static str,
    db: &'static str,
    redis: &'static str,
    s3: &'static str,
}

pub async fn healthz(State(state): State<AppState>) -> Json<HealthResponse> {
    let db_ok = sqlx::query("SELECT 1")
        .execute(&state.db.pool)
        .await
        .is_ok();
    let redis_ok = state.cache.is_connected().await;
    let s3_ok = match &state.s3 {
        Some(client) => client.head_bucket()
            .bucket(&state.config.s3_bucket)
            .send().await.is_ok(),
        None => false,
    };
    Json(HealthResponse {
        status: if db_ok && redis_ok { "ok" } else { "degraded" },
        version: env!("CARGO_PKG_VERSION"),
        db: if db_ok { "connected" } else { "disconnected" },
        redis: if redis_ok { "connected" } else { "disconnected" },
        s3: if s3_ok { "connected" } else { "disconnected" },
    })
}

pub async fn readyz(State(state): State<AppState>) -> Result<Json<HealthResponse>, (axum::http::StatusCode, Json<serde_json::Value>)> {
    let db_ok = sqlx::query("SELECT 1")
        .execute(&state.db.pool)
        .await
        .is_ok();

    let migrations_ok = sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM _sqlx_migrations"
    )
    .fetch_one(&state.db.pool)
        .await
        .map(|cnt| cnt > 0)
        .unwrap_or(false);

    let redis_ok = state.cache.is_connected().await;

    let s3_ok = match &state.s3 {
        Some(client) => client.head_bucket()
            .bucket(&state.config.s3_bucket)
            .send().await.is_ok(),
        None => false,
    };

    let tls_ok = state.config.tls.enabled;

    if !db_ok || !migrations_ok {
        return Err((axum::http::StatusCode::SERVICE_UNAVAILABLE, Json(serde_json::json!({
            "status": "error",
            "version": env!("CARGO_PKG_VERSION"),
            "db": if db_ok { "connected" } else { "disconnected" },
            "migrations": if migrations_ok { "applied" } else { "pending" },
            "redis": if redis_ok { "connected" } else { "disconnected" },
            "s3": if s3_ok { "connected" } else { "disconnected" },
            "tls": if tls_ok { "loaded" } else { "disabled" },
        }))));
    }

    Ok(Json(HealthResponse {
        status: "ok",
        version: env!("CARGO_PKG_VERSION"),
        db: "connected",
        redis: if redis_ok { "connected" } else { "disconnected" },
        s3: if s3_ok { "connected" } else { "disconnected" },
    }))
}

async fn metrics() -> String {
    let mut out = format!(
        "# HELP lumina_build_info Build information\n\
         # TYPE lumina_build_info gauge\n\
         lumina_build_info{{version=\"{}\"}} 1\n",
        env!("CARGO_PKG_VERSION"),
    );
    out.push_str(&crate::metrics::render());
    out
}

/// Derive a PASETO v4 symmetric key from the server signing key using HKDF-SHA256.
pub fn derive_paseto_key(server_key: &SigningKey) -> [u8; 32] {
    let mut key = [0u8; 32];
    let hk = Hkdf::<Sha256>::new(None, server_key.as_bytes());
    hk.expand(b"lumina-paseto-v4-key", &mut key)
        .expect("HKDF expand failed");
    key
}

/// Start a push-relay-only server with the given config and signing key.
/// This is the entry point for the `lumina-push-relay` binary.
pub async fn start_push_relay(
    config: config::ServerConfig,
    server_key: SigningKey,
) -> anyhow::Result<()> {
    let paseto_key = derive_paseto_key(&server_key);
    let http_port = config.http_port;

    let db = db::DbPool::connect(&config.database_url).await?;
    db.run_migrations().await?;
    let cache = Arc::new(cache::Cache::new(&config.redis_url).await);
    let rate_limiters = rate_limit::RateLimiters::new();
    let auth_service = Arc::new(services::AuthServiceImpl::new(
        db.clone(), cache.clone(), paseto_key,
    ));

    let state = AppState {
        config: Arc::new(config),
        db,
        server_secret_key: Arc::new(server_key),
        paseto_key,
        ws_connections: Arc::new(ws::WsConnections::new()),
        rate_limiters,
        cache,
        s3: None,
        federation: Arc::new(federation::FederationState::new()),
        ip_salt: Arc::new(RwLock::new(String::new())),
        redis_connected: false,
        processed_ids: Arc::new(RwLock::new(HashSet::new())),
        federation_http_client: reqwest::Client::new(),
        wt_server: Arc::new(webtransport::WtServer::new()),
        call_manager: Arc::new(calls::CallManager::new()),
        sfu_manager: Arc::new(sfu::SfuManager::new()),
        media_e2ee: Arc::new(media_e2ee::MediaE2eeManager::new()),
        chunk_upload: Arc::new(chunked_upload::ChunkUploadManager::new()),
        auth_service,
    };

    let push_app = push_relay::push_router(state.clone());
    let http_addr = format!("0.0.0.0:{}", http_port);
    tracing::info!("Push-relay HTTP starting on {}", http_addr);
    let listener = tokio::net::TcpListener::bind(&http_addr).await?;
    axum::serve(listener, push_app.into_make_service_with_connect_info::<std::net::SocketAddr>()).await?;

    Ok(())
}
