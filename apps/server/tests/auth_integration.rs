use axum::Router;
use axum::body::Body;
use axum::http::Request;
use ed25519_dalek::{Signer, SigningKey};
use rand::rngs::OsRng;
use rand::RngCore;
use serde_json::Value;
use std::collections::HashSet;
use std::sync::Arc;
use tokio::sync::RwLock;
use tower::ServiceExt;

use lumina_server::{
    create_app,
    AuthServiceImpl, Cache, CallManager, ChunkUploadManager, DbPool,
    FederationState, MediaE2eeManager, RateLimiters, ServerConfig,
    SfuManager, WsConnections, WtServer,
};

/// Try to connect to PostgreSQL, skip test if unavailable
async fn try_connect_db() -> Option<DbPool> {
    let url = std::env::var("LUMINA_DB_URL")
        .unwrap_or_else(|_| "postgres://lumina:lumina@localhost:5432/lumina_test".to_string());
    match DbPool::connect(&url).await {
        Ok(db) => {
            db.run_migrations().await.ok();
            Some(db)
        }
        Err(_) => {
            eprintln!("PostgreSQL not available, skipping test");
            None
        }
    }
}

fn make_registration_body() -> Value {
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    let signing_key = SigningKey::from_bytes(&seed);
    let pub_key = signing_key.verifying_key().to_bytes().to_vec();

    serde_json::json!({
        "username": format!("test_user_{}", rand::random::<u32>()),
        "public_key_ed25519": pub_key,
        "seed_phrase_hash": vec![0u8; 32],
        "device_name": "test_device",
        "device_platform": "desktop"
    })
}

async fn setup_test_app(db: &DbPool) -> Router {
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    let signing_key = SigningKey::from_bytes(&seed);
    let config = ServerConfig::from_env(&signing_key).unwrap();

    let paseto_key = {
        use hkdf::Hkdf;
        use sha2::Sha256;
        let server_key_bytes = signing_key.to_bytes();
        let mut key = [0u8; 32];
        let hk = Hkdf::<Sha256>::new(None, &server_key_bytes);
        hk.expand(b"lumina-paseto-v4-key", &mut key).unwrap();
        key
    };
    let cache = Arc::new(Cache::new("redis://localhost:6379").await);
    let state = lumina_server::AppState {
        config: Arc::new(config),
        db: db.clone(),
        server_secret_key: Arc::new(signing_key),
        paseto_key,
        ws_connections: Arc::new(WsConnections::new()),
        rate_limiters: RateLimiters::new(),
        cache: Arc::clone(&cache),
        s3: None,
        federation: Arc::new(FederationState::new()),
        ip_salt: Arc::new(RwLock::new("test-salt".to_string())),
        redis_connected: false,
        processed_ids: Arc::new(RwLock::new(HashSet::new())),
        federation_http_client: reqwest::Client::new(),
        wt_server: Arc::new(WtServer::new()),
        call_manager: Arc::new(CallManager::new()),
        sfu_manager: Arc::new(SfuManager::new()),
        media_e2ee: Arc::new(MediaE2eeManager::new()),
        chunk_upload: Arc::new(ChunkUploadManager::new()),
        auth_service: Arc::new(AuthServiceImpl::new(
            db.clone(),
            Arc::clone(&cache),
            paseto_key,
        )),
    };

    create_app(state)
}

#[tokio::test]
async fn test_healthz() {
    let db = match try_connect_db().await {
        Some(db) => db,
        None => return,
    };

    let app = setup_test_app(&db).await;

    let req = Request::get("/healthz")
        .body(Body::empty())
        .unwrap();

    let res = app.oneshot(req).await.unwrap();
    assert_eq!(res.status(), 200);

    let body = axum::body::to_bytes(res.into_body(), 1024).await.unwrap();
    let json: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["status"], "ok");
}

#[tokio::test]
async fn test_register_success() {
    let db = match try_connect_db().await {
        Some(db) => db,
        None => return,
    };

    let app = setup_test_app(&db).await;
    let body = make_registration_body();

    let req = Request::post("/api/v1/auth/register")
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_string(&body).unwrap()))
        .unwrap();

    let res = app.oneshot(req).await.unwrap();
    assert_eq!(res.status(), 200, "Register should succeed");

    let response_body = axum::body::to_bytes(res.into_body(), 65536).await.unwrap();
    let json: Value = serde_json::from_slice(&response_body).unwrap();

    assert!(json["user_id"].is_string());
    assert!(json["device_id"].is_string());
    assert!(json["token"].is_string());
    assert!(json["server_public_key"].is_array());
    assert!(json["token_expires_at"].is_number());
}

#[tokio::test]
async fn test_register_duplicate_username() {
    let db = match try_connect_db().await {
        Some(db) => db,
        None => return,
    };

    let app = setup_test_app(&db).await;
    let dup_user = format!("dup_user_{}", rand::random::<u32>());
    let mut body = make_registration_body();
    body["username"] = serde_json::json!(dup_user);

    // First registration
    let req1 = Request::post("/api/v1/auth/register")
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_string(&body).unwrap()))
        .unwrap();
    let res1 = app.clone().oneshot(req1).await.unwrap();
    assert_eq!(res1.status(), 200);

    // Duplicate registration
    let req2 = Request::post("/api/v1/auth/register")
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_string(&body).unwrap()))
        .unwrap();
    let res2 = app.oneshot(req2).await.unwrap();
    assert_eq!(res2.status(), 409, "Duplicate username should return 409");
}

#[tokio::test]
async fn test_register_invalid_username() {
    let db = match try_connect_db().await {
        Some(db) => db,
        None => return,
    };

    let app = setup_test_app(&db).await;
    let mut body = make_registration_body();
    body["username"] = serde_json::json!("ab"); // too short

    let req = Request::post("/api/v1/auth/register")
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_string(&body).unwrap()))
        .unwrap();

    let res = app.oneshot(req).await.unwrap();
    assert_eq!(res.status(), 400, "Short username should return 400");
}

#[tokio::test]
async fn test_login_success() {
    let db = match try_connect_db().await {
        Some(db) => db,
        None => return,
    };

    let app = setup_test_app(&db).await;

    // Register a user with known keys
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    let signing_key = SigningKey::from_bytes(&seed);
    let pub_key = signing_key.verifying_key().to_bytes().to_vec();
    let username = format!("login_test_{}", rand::random::<u32>());

    let reg_body = serde_json::json!({
        "username": username,
        "public_key_ed25519": pub_key,
        "seed_phrase_hash": vec![0u8; 32],
        "device_name": "test_device",
        "device_platform": "desktop"
    });

    let reg_req = Request::post("/api/v1/auth/register")
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_string(&reg_body).unwrap()))
        .unwrap();
    let reg_res = app.clone().oneshot(reg_req).await.unwrap();
    assert_eq!(reg_res.status(), 200);

    // Login: sign (nonce || timestamp) with the registered key
    let nonce: [u8; 32] = rand::random();
    let timestamp = chrono::Utc::now().timestamp();
    let mut msg = nonce.to_vec();
    msg.extend_from_slice(&timestamp.to_be_bytes());
    let signature = signing_key.sign(&msg);

    let login_body = serde_json::json!({
        "username": username,
        "signature": signature.to_bytes().to_vec(),
        "nonce": nonce.to_vec(),
        "timestamp": timestamp,
        "device_name": "login_device",
        "device_platform": "desktop"
    });

    let login_req = Request::post("/api/v1/auth/login")
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_string(&login_body).unwrap()))
        .unwrap();
    let login_res = app.oneshot(login_req).await.unwrap();
    assert_eq!(login_res.status(), 200, "Login should succeed");

    let login_body_resp = axum::body::to_bytes(login_res.into_body(), 65536).await.unwrap();
    let login_json: Value = serde_json::from_slice(&login_body_resp).unwrap();
    assert!(login_json["token"].is_string());
    assert!(login_json["device_id"].is_string());
}

#[tokio::test]
async fn test_login_wrong_signature() {
    let db = match try_connect_db().await {
        Some(db) => db,
        None => return,
    };

    let app = setup_test_app(&db).await;

    let username = format!("wrong_sig_{}", rand::random::<u32>());
    let wrong_key = SigningKey::from_bytes(&[0u8; 32]);
    let pub_key = wrong_key.verifying_key().to_bytes().to_vec();

    let reg_body = serde_json::json!({
        "username": username,
        "public_key_ed25519": pub_key,
        "seed_phrase_hash": vec![0u8; 32],
        "device_name": "dev",
        "device_platform": "desktop"
    });

    let reg_req = Request::post("/api/v1/auth/register")
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_string(&reg_body).unwrap()))
        .unwrap();
    app.clone().oneshot(reg_req).await.unwrap();

    // Login with a signature signed by a DIFFERENT key
    let different_key = SigningKey::from_bytes(&{
        let mut s = [0u8; 32];
        s[0] = 1;
        s
    });
    let nonce: [u8; 32] = rand::random();
    let timestamp = chrono::Utc::now().timestamp();
    let mut msg = nonce.to_vec();
    msg.extend_from_slice(&timestamp.to_be_bytes());
    let signature = different_key.sign(&msg);

    let login_body = serde_json::json!({
        "username": username,
        "signature": signature.to_bytes().to_vec(),
        "nonce": nonce.to_vec(),
        "timestamp": timestamp,
        "device_name": "dev",
        "device_platform": "desktop"
    });

    let login_req = Request::post("/api/v1/auth/login")
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_string(&login_body).unwrap()))
        .unwrap();
    let login_res = app.oneshot(login_req).await.unwrap();
    assert_eq!(login_res.status(), 401, "Wrong signature should return 401");
}
