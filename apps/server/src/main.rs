use clap::Parser;
use lumina_server::{
    AppState, Cache, CallManager, create_app, DbPool, FederationState,
    load_or_generate_key, LogConfig, RateLimiters, ServerConfig, WsEvent,
    cleanup_loop, set_federation_signing_key, start_federation_quic_listener,
    priority_queue_worker, start_wt_listener, WsConnections, WtServer,
    AuthServiceImpl, push_router, SfuManager, MediaE2eeManager, ChunkUploadManager,
    rotate_ip_salt, key_rotation_loop, sfu_cleanup_loop, chunked_upload_cleanup_loop,
};
use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::RwLock;
use tracing_subscriber::EnvFilter;
use zeroize::Zeroize;

#[derive(Parser)]
#[command(name = "lumina-server", version, about = "Lumina messaging server")]
struct Cli {
    /// Path to config file
    #[arg(short = 'c', long)]
    config: Option<String>,

    /// Run in push-relay-only mode (no main API server)
    #[arg(long)]
    push_relay_only: bool,

    /// Override HTTP port
    #[arg(short = 'p', long)]
    port: Option<u16>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    // ─── Logging setup ───────────────────────────────────
    let env_filter = EnvFilter::from_default_env()
        .add_directive("lumina_server=info".parse()?)
        .add_directive("lumina_core=info".parse()?)
        .add_directive("tower_http=warn".parse()?)
        .add_directive("sqlx=warn".parse()?);

    let log_path = std::env::var("LUMINA_ACCESS_LOG").ok().map(std::path::PathBuf::from);

    if let Some(ref path) = log_path {
        let file = tracing_appender::rolling::daily(path, "access.log");
        let (non_blocking, guard) = tracing_appender::non_blocking(file);
        tracing_subscriber::fmt()
            .json()
            .with_target(true)
            .with_current_span(true)
            .with_env_filter(env_filter)
            .with_writer(non_blocking)
            .init();
        std::mem::forget(guard);
    } else {
        tracing_subscriber::fmt()
            .json()
            .with_target(true)
            .with_current_span(true)
            .with_env_filter(env_filter)
            .init();
    }

    // ─── Keys ────────────────────────────────────────────
    let server_key = load_or_generate_key("data/server_key.bin").await;
    let mut config = ServerConfig::from_env(&server_key)?;
    if let Some(port) = cli.port {
        config.http_port = port;
    }

    // ─── PASETO key ──────────────────────────────────────
    use hkdf::Hkdf;
    use sha2::Sha256;
    let mut paseto_key = {
        let mut key = [0u8; 32];
        let hk = Hkdf::<Sha256>::new(None, server_key.as_bytes());
        hk.expand(b"lumina-paseto-v4-key", &mut key)
            .expect("HKDF expand failed");
        key
    };

    if cli.push_relay_only {
        tracing::info!("Starting in push-relay-only mode");
        let db = DbPool::connect(&config.database_url).await?;
        db.run_migrations().await?;
        let cache = Arc::new(Cache::new(&config.redis_url).await);
        let rate_limiters = RateLimiters::new();
        let auth_service = Arc::new(AuthServiceImpl::new(
            db.clone(), cache.clone(), paseto_key,
        ));
        let state = AppState {
            config: Arc::new(config.clone()),
            db,
            server_secret_key: Arc::new(server_key.clone()),
            paseto_key,
            ws_connections: Arc::new(WsConnections::new()),
            rate_limiters,
            cache,
            s3: None,
            federation: Arc::new(FederationState::new()),
            ip_salt: Arc::new(RwLock::new(String::new())),
            redis_connected: false,
            processed_ids: Arc::new(RwLock::new(HashSet::new())),
            federation_http_client: reqwest::Client::new(),
            wt_server: Arc::new(WtServer::new()),
            call_manager: Arc::new(CallManager::new()),
            sfu_manager: Arc::new(SfuManager::new()),
            media_e2ee: Arc::new(MediaE2eeManager::new()),
            chunk_upload: Arc::new(ChunkUploadManager::new()),
            auth_service,
        };
        let push_app = push_router(state.clone());
        let http_addr = format!("0.0.0.0:{}", config.http_port);
        tracing::info!("Push-relay HTTP starting on {}", http_addr);
        let listener = tokio::net::TcpListener::bind(&http_addr).await?;
        axum::serve(listener, push_app.into_make_service_with_connect_info::<std::net::SocketAddr>()).await?;
        return Ok(());
    }

    // ─── Database ────────────────────────────────────────
    let db = DbPool::connect(&config.database_url).await?;
    db.run_migrations().await?;

    // ─── S3/MinIO ───────────────────────────────────────
    let s3 = {
        let creds = aws_sdk_s3::config::Credentials::new(
            &config.s3_access_key,
            &config.s3_secret_key,
            None,
            None,
            "lumina",
        );
        let s3_config = aws_sdk_s3::Config::builder()
            .region(aws_sdk_s3::config::Region::new("auto"))
            .endpoint_url(&config.s3_endpoint)
            .credentials_provider(creds)
            .force_path_style(true)
            .behavior_version_latest()
            .build();
        match aws_sdk_s3::Client::from_conf(s3_config.clone()).list_buckets().send().await {
            Ok(_) => {
                tracing::info!("S3/MinIO connected");
                Some(Arc::new(aws_sdk_s3::Client::from_conf(s3_config)))
            }
            Err(e) => {
                tracing::warn!("S3/MinIO connection failed (media upload disabled): {e}");
                None
            }
        }
    };

    // ─── Redis ───────────────────────────────────────────
    let cache = Arc::new(Cache::new(&config.redis_url).await);
    let redis_connected = cache.redis.is_some();

    // ─── Rotate IP salt on startup ──────────────────────
    let ip_salt = rotate_ip_salt(&db.pool).await;

    // ─── Federation signing key ───────────────────────────
    let fed_signing_key = server_key.clone();
    
    // ─── WebTransport + Calls + SFU ────────────────────
    let wt_server = Arc::new(WtServer::new());
    let pq_worker = wt_server.clone();
    tokio::spawn(async move {
        priority_queue_worker(pq_worker).await;
    });
    let call_manager = Arc::new(CallManager::new());
    let call_manager_cleanup = call_manager.clone();
    tokio::spawn(async move {
        cleanup_loop(call_manager_cleanup).await;
    });
    let sfu_manager = Arc::new(SfuManager::new());
    let sfu_cleanup = sfu_manager.clone();
    tokio::spawn(async move {
        sfu_cleanup_loop(sfu_cleanup).await;
    });
    let media_e2ee = Arc::new(MediaE2eeManager::new());
    let chunk_upload = Arc::new(ChunkUploadManager::new());
    let chunk_cleanup = chunk_upload.clone();
    tokio::spawn(async move {
        chunked_upload_cleanup_loop(chunk_cleanup).await;
    });

    let auth_service = Arc::new(AuthServiceImpl::new(
        db.clone(), Arc::clone(&cache), paseto_key,
    ));

    // ─── State ───────────────────────────────────────────
    let state = AppState {
        config: Arc::new(config.clone()),
        db,
        server_secret_key: Arc::new(server_key),
        paseto_key,
        ws_connections: Arc::new(WsConnections::new()),
        rate_limiters: RateLimiters::new(),
        cache: cache.clone(),
        s3,
        federation: Arc::new(FederationState::new()),
        ip_salt: Arc::new(tokio::sync::RwLock::new(ip_salt)),
        redis_connected,
        processed_ids: Arc::new(RwLock::new(HashSet::new())),
        federation_http_client: reqwest::Client::new(),
        wt_server: wt_server.clone(),
        call_manager,
        sfu_manager,
        media_e2ee: media_e2ee.clone(),
        chunk_upload: chunk_upload.clone(),
        auth_service,
    };

    let e2ee_rotate = media_e2ee.clone();
    let e2ee_state = state.clone();
    tokio::spawn(async move {
        key_rotation_loop(e2ee_rotate, e2ee_state).await;
    });

    // ─── Federation signing key ───────────────────────────
    set_federation_signing_key(fed_signing_key);

    let app = create_app(state.clone());

    // ─── HTTP (management) listener ──────────────────────
    let http_addr = format!("0.0.0.0:{}", config.http_port);
    tracing::info!("Lumina HTTP management starting on {}", http_addr);
    let http_listener = TcpListener::bind(&http_addr).await?;

    // ─── QUIC / WebTransport listener ────────────────────
    let _wt_handle = if config.tls.enabled {
        let wt_state = state.clone();
        let wt_config = config.clone();
        let wt_server_clone = wt_server.clone();
        Some(tokio::spawn(async move {
            if let Err(e) = start_wt_listener(wt_state, &wt_config, wt_server_clone).await {
                tracing::error!("WebTransport listener failed: {e}");
            }
        }))
    } else {
        tracing::warn!("TLS disabled — WebTransport/QUIC not available");
        None
    };

    // ─── Federation QUIC listener ──────────────────────────
    if config.tls.enabled {
        let fed_state = state.clone();
        tokio::spawn(async move {
            if let Err(e) = start_federation_quic_listener(fed_state).await {
                tracing::error!("Federation QUIC listener failed: {e}");
            }
        });
    }

    // ─── Start log retention task ────────────────────────
    tokio::spawn(log_retention_task(config.log.clone(), state.db.clone()));

    // ─── Start OTPK push notification task ──────────────
    tokio::spawn(otpk_push_task(state.db.clone(), state.cache.clone(), state.config.clone()));

    // ─── Start device auto-revoke task (§2c) ────────────
    tokio::spawn(device_auto_revoke_task(state.db.clone()));

    // ─── Start disappearing messages janitor ────────────
    let janitor_state = state.clone();
    tokio::spawn(async move {
        disappearing_messages_janitor(janitor_state).await;
    });

    // ─── Zeroize PASETO key after startup (§2d/§8b) ────
    // The key is only needed for token signing/verification during request handling.
    // However, paseto_key is stored in AppState and used throughout the server lifetime.
    // We zeroize the local copy; the Arc'd copy in AppState remains for runtime use.
    paseto_key.zeroize();

    // ─── WebSocket fallback on port 9444 (per CLIENT.md §5c) ───
    let ws_addr = format!("0.0.0.0:{}", config.ws_fallback_port);
    tracing::info!("WebSocket fallback listener starting on {}", ws_addr);
    let ws_listener = TcpListener::bind(&ws_addr).await?;
    let ws_app = create_app(state.clone()).into_make_service_with_connect_info::<SocketAddr>();
    tokio::spawn(async move {
        if let Err(e) = axum::serve(ws_listener, ws_app).await {
            tracing::error!("WebSocket fallback listener failed: {e}");
        }
    });

    // ─── Serve HTTP (main) ──────────────────────────────
    tracing::info!("Lumina server fully started");
    axum::serve(http_listener, app.into_make_service_with_connect_info::<SocketAddr>()).await?;

    Ok(())
}

async fn log_retention_task(log_cfg: LogConfig, db: DbPool) {
    let mut interval = tokio::time::interval(Duration::from_secs(86400));
    loop {
        interval.tick().await;
        let access_days = log_cfg.access_log_retention_days as i64;
        let error_days = log_cfg.error_log_retention_days as i64;
        let _ = sqlx::query(
            "DELETE FROM access_logs WHERE timestamp < NOW() - $1::interval"
        )
        .bind(format!("{access_days} days"))
        .execute(&db.pool).await;
        let _ = sqlx::query(
            "DELETE FROM push_log WHERE created_at < NOW() - $2::interval"
        )
        .bind(format!("{error_days} days"))
        .execute(&db.pool).await;
    }
}

/// §2c: 90-day auto-revoke — soft revocation of inactive devices
async fn device_auto_revoke_task(db: DbPool) {
    let mut interval = tokio::time::interval(Duration::from_secs(86400));
    loop {
        interval.tick().await;
        let result = sqlx::query(
            "UPDATE devices SET is_active = false, revoked_at = NOW() \
             WHERE is_active = true \
               AND last_seen_at IS NOT NULL \
               AND last_seen_at < NOW() - INTERVAL '90 days'"
        )
        .execute(&db.pool)
        .await;
        match result {
            Ok(r) => {
                if r.rows_affected() > 0 {
                    tracing::info!(
                        action = "device_auto_revoke",
                        count = r.rows_affected(),
                    );
                }
            }
            Err(e) => tracing::warn!("Auto-revoke check failed: {e}"),
        }
    }
}

async fn otpk_push_task(db: DbPool, _cache: Arc<Cache>, _config: Arc<ServerConfig>) {
    let mut interval = tokio::time::interval(Duration::from_secs(3600));
    loop {
        interval.tick().await;
        let low_devices: Vec<(uuid::Uuid,)> = match sqlx::query_as(
            "SELECT d.id FROM devices d \
             WHERE d.is_active = true \
             AND (SELECT COUNT(*) FROM one_time_pre_keys ot \
                  WHERE ot.device_id = d.id AND ot.is_used = false) < 10"
        )
        .fetch_all(&db.pool).await {
            Ok(rows) => rows,
            Err(e) => {
                tracing::warn!("OTPK push check DB error: {e}");
                continue;
            }
        };
        for (dev_id,) in &low_devices {
            // Log the low-key condition — actual push would go through push_relay
            // (push_relay needs FCM/APNs token from devices table)
            tracing::info!(
                action = "otpk_top_up_needed",
                device_id = %dev_id,
            );
        }
        if !low_devices.is_empty() {
            tracing::info!("OTPK push: {} devices need top-up", low_devices.len());
        }
    }
}

/// REALTIME.md §3.6: Periodic janitor for disappearing messages
/// Deletes expired messages and notifies participants
async fn disappearing_messages_janitor(state: AppState) {
    let mut interval = tokio::time::interval(Duration::from_secs(60));
    loop {
        interval.tick().await;

        // Find expired messages
        let expired: Vec<(Vec<u8>, Vec<u8>, String, String)> = match sqlx::query_as(
            "SELECT message_id, conversation_id, sender_id, recipient_id \
             FROM messages \
             WHERE expires_at IS NOT NULL AND expires_at <= NOW()"
        )
        .fetch_all(&state.db.pool)
        .await
        {
            Ok(rows) => rows,
            Err(e) => {
                tracing::warn!("Disappearing msg janitor DB error: {e}");
                continue;
            }
        };

        if expired.is_empty() {
            continue;
        }

        for (msg_id, conv_id, _sender_id, _recipient_id) in &expired {
            // Record expiration
            let _ = sqlx::query(
                "INSERT INTO message_expirations (message_id, conversation_id, sender_id, recipient_id) \
                 VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING"
            )
            .bind(msg_id)
            .bind(conv_id)
            .bind(_sender_id)
            .bind(_recipient_id)
            .execute(&state.db.pool)
            .await;

            // Delete from messages table
            let _ = sqlx::query("DELETE FROM messages WHERE message_id = $1")
                .bind(msg_id)
                .execute(&state.db.pool)
                .await;

            // Notify participants via WebSocket
            let payload = serde_json::json!({
                "kind": "message_expired",
                "message_id": hex::encode(msg_id),
                "conversation_id": hex::encode(conv_id),
            });

            let event = WsEvent {
                kind: "message_expired",
                payload: payload.clone(),
            };

            // Find participants in this conversation and notify them
            let participants: Vec<(uuid::Uuid,)> = match sqlx::query_as(
                "SELECT user_id FROM conversation_members WHERE conversation_id = $1"
            )
            .bind(conv_id)
            .fetch_all(&state.db.pool)
            .await
            {
                Ok(rows) => rows,
                Err(_) => continue,
            };

            for (uid,) in &participants {
                // Find user's devices
                let devices: Vec<(uuid::Uuid,)> = match sqlx::query_as(
                    "SELECT id FROM devices WHERE user_id = $1 AND is_active = true"
                )
                .bind(uid)
                .fetch_all(&state.db.pool)
                .await
                {
                    Ok(rows) => rows,
                    Err(_) => continue,
                };

                for (did,) in &devices {
                    state.ws_connections.notify(*did, event.clone()).await;
                }
            }
        }

        tracing::debug!("Disappearing messages janitor: deleted {} messages", expired.len());
    }
}
