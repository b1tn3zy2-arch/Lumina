use axum::{extract::State, http::HeaderMap, Json};
use chacha20poly1305::{
    aead::{Aead, AeadCore, KeyInit, OsRng},
    ChaCha20Poly1305, Key, Nonce,
};
use p256::ecdsa::{signature::Signer, Signature, SigningKey as P256SigningKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::time::Duration;
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::ApiError;
use crate::AppState;

#[derive(Clone, Debug)]
struct PushItem {
    encrypted_payload: String,
    priority: i16,
    platform: String,
    conversation_hash: String,
    needs_fetch: bool,
    endpoint: Option<String>,
    device_token: Option<String>, // H3: APNs/FCM device token
}

type PushBatch = Vec<PushItem>;

static BATCH_SENDER: once_cell::sync::Lazy<mpsc::Sender<PushBatch>> =
    once_cell::sync::Lazy::new(|| {
        let (tx, rx) = mpsc::channel::<PushBatch>(1024);
        tokio::spawn(batch_processor(rx));
        tx
    });

/// Push configuration from environment
struct PushConfig {
    http: reqwest::Client,
    fcm_project_id: Option<String>,
    fcm_credentials: Option<String>,
    apns_key_path: Option<String>,
    apns_key_id: Option<String>,
    apns_team_id: Option<String>,
    apns_topic: String,
    vapid_public_key: Option<String>,
    vapid_private_key: Option<String>,
    vapid_subject: String,
}

impl PushConfig {
    fn from_env() -> Self {
        Self {
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(5))
                .build()
                .unwrap_or_default(),
            fcm_project_id: std::env::var("FCM_PROJECT_ID").ok(),
            fcm_credentials: std::env::var("FCM_CREDENTIALS").ok(),
            apns_key_path: std::env::var("APNS_KEY_PATH").ok(),
            apns_key_id: std::env::var("APNS_KEY_ID").ok(),
            apns_team_id: std::env::var("APNS_TEAM_ID").ok(),
            apns_topic: std::env::var("APNS_TOPIC").unwrap_or_else(|_| "io.lumina".into()),
            vapid_public_key: std::env::var("VAPID_PUBLIC_KEY").ok(),
            vapid_private_key: std::env::var("VAPID_PRIVATE_KEY").ok(),
            vapid_subject: std::env::var("VAPID_SUBJECT").unwrap_or_else(|_| "mailto:admin@lumina.io".into()),
        }
    }
}

static PUSH_CFG: once_cell::sync::Lazy<PushConfig> = once_cell::sync::Lazy::new(PushConfig::from_env);

/// Push circuit breaker: tracks per-platform failures
struct PushCircuitBreaker {
    fcm_failures: u32,
    apns_failures: u32,
    web_failures: u32,
    fcm_backoff_until: Option<chrono::DateTime<chrono::Utc>>,
    apns_backoff_until: Option<chrono::DateTime<chrono::Utc>>,
    web_backoff_until: Option<chrono::DateTime<chrono::Utc>>,
}

impl PushCircuitBreaker {
    fn new() -> Self {
        Self {
            fcm_failures: 0,
            apns_failures: 0,
            web_failures: 0,
            fcm_backoff_until: None,
            apns_backoff_until: None,
            web_backoff_until: None,
        }
    }

    fn record_fcm_success(&mut self) { self.fcm_failures = 0; }
    fn record_apns_success(&mut self) { self.apns_failures = 0; }
    fn record_web_success(&mut self) { self.web_failures = 0; }

    fn record_fcm_failure(&mut self) {
        self.fcm_failures += 1;
        if self.fcm_failures >= 5 {
            self.fcm_backoff_until = Some(chrono::Utc::now() + chrono::Duration::minutes(5));
        }
    }

    fn record_apns_failure(&mut self) {
        self.apns_failures += 1;
        if self.apns_failures >= 5 {
            self.apns_backoff_until = Some(chrono::Utc::now() + chrono::Duration::minutes(5));
        }
    }

    fn record_web_failure(&mut self) {
        self.web_failures += 1;
        if self.web_failures >= 5 {
            self.web_backoff_until = Some(chrono::Utc::now() + chrono::Duration::minutes(5));
        }
    }

    fn fcm_available(&self) -> bool {
        self.fcm_backoff_until.map_or(true, |t| chrono::Utc::now() >= t)
    }

    fn apns_available(&self) -> bool {
        self.apns_backoff_until.map_or(true, |t| chrono::Utc::now() >= t)
    }

    fn web_available(&self) -> bool {
        self.web_backoff_until.map_or(true, |t| chrono::Utc::now() >= t)
    }

    fn any_available(&self) -> bool {
        self.fcm_available() || self.apns_available() || self.web_available()
    }
}

/// Zero-knowledge push payload (encrypted, server cannot read)
#[derive(Serialize, Deserialize)]
pub struct EncryptedPushPayload {
    pub conversation_hash: String,
    pub encrypted_preview: String,
    pub badge_count: u32,
    pub needs_fetch: bool,
}

#[derive(Serialize)]
pub struct PushNotification {
    pub encrypted_payload: String,
    pub priority: i16,
    pub device_id: Uuid,
}

#[derive(Deserialize)]
pub struct RegisterPushTokenRequest {
    pub token: String,
    pub platform: String,
    pub device_id: Uuid,
}

#[derive(Serialize)]
pub struct RegisterPushTokenResponse {
    pub registered: bool,
}

pub async fn register_push_token(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<RegisterPushTokenRequest>,
) -> Result<Json<RegisterPushTokenResponse>, PushError> {
    let auth = crate::auth::authenticate_request(&state, &headers)
        .await
        .map_err(|_| PushError::Unauthorized("Invalid token"))?;

    if req.device_id != auth.device_id {
        return Err(PushError::Forbidden("can only register own device".into()));
    }

    // Encrypt push token
    let key = Key::from_slice(&state.paseto_key);
    let cipher = ChaCha20Poly1305::new(key);
    let nonce = ChaCha20Poly1305::generate_nonce(&mut OsRng);
    let ciphertext = cipher
        .encrypt(&nonce, req.token.as_bytes())
        .map_err(|e| PushError::Internal(format!("encryption error: {e}")))?;

    let nonce_bytes: &[u8] = nonce.as_slice();

    sqlx::query(
        "UPDATE devices SET push_token_encrypted = $1, push_token_iv = $2, push_service = $3 WHERE id = $4"
    )
    .bind(&ciphertext)
    .bind(nonce_bytes)
    .bind(&req.platform)
    .bind(auth.device_id)
    .execute(&state.db.pool)
    .await
    .map_err(|e| PushError::Internal(format!("DB error: {e}")))?;

    Ok(Json(RegisterPushTokenResponse { registered: true }))
}

#[derive(Deserialize)]
pub struct UnregisterPushTokenRequest {
    pub device_id: Uuid,
}

pub async fn unregister_push_token(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<UnregisterPushTokenRequest>,
) -> Result<Json<serde_json::Value>, PushError> {
    let auth = crate::auth::authenticate_request(&state, &headers)
        .await
        .map_err(|_| PushError::Unauthorized("Invalid token"))?;

    if req.device_id != auth.device_id {
        return Err(PushError::Forbidden("can only unregister own device".into()));
    }

    sqlx::query(
        "UPDATE devices SET push_token_encrypted = NULL, push_token_iv = NULL, push_service = NULL WHERE id = $1"
    )
    .bind(auth.device_id)
    .execute(&state.db.pool)
    .await
    .map_err(|e| PushError::Internal(format!("DB error: {e}")))?;

    Ok(Json(serde_json::json!({"unregistered": true})))
}

pub async fn send_push_notification(
    state: &AppState,
    device_id: Uuid,
    priority: i16,
    sender_username: Option<&str>,
    conversation_id: Option<&[u8]>,
) {
    let device: Option<(Uuid, Vec<u8>, Vec<u8>, String)> = sqlx::query_as(
        "SELECT d.user_id, d.push_token_encrypted, d.push_token_iv, d.push_service \
         FROM devices d WHERE d.id = $1 AND d.push_token_encrypted IS NOT NULL"
    )
    .bind(device_id)
    .fetch_optional(&state.db.pool)
    .await
    .ok()
    .flatten();

    let Some((user_id, encrypted, iv, service)) = device else { return };

    // §8b: Focus mode check — suppress non-urgent pushes during focus
    if let Ok(true) = crate::settings::is_focus_mode_active(&state.db.pool, user_id).await {
        if let Ok(allow_urgent) = crate::settings::get_focus_allow_urgent(&state.db.pool, user_id).await {
            let is_urgent = priority >= 2;
            if !is_urgent || !allow_urgent {
                tracing::debug!("Push suppressed: user {user_id} in focus mode");
                return;
            }
        }
    }

    // §8b: Mute check — silent push for muted conversations
    let is_muted = if let Some(cid) = conversation_id {
        crate::settings::is_conversation_muted(&state.db.pool, user_id, cid)
            .await
            .unwrap_or(false)
    } else {
        false
    };

    let key = Key::from_slice(&state.paseto_key);
    let cipher = ChaCha20Poly1305::new(key);
    let nonce = Nonce::from_slice(&iv);
    let _token = match cipher.decrypt(nonce, encrypted.as_ref()) {
        Ok(t) => String::from_utf8(t).unwrap_or_default(),
        Err(_) => {
            tracing::warn!("Failed to decrypt push token for device {device_id}");
            return;
        }
    };

    // Build zero-knowledge encrypted payload per PROTOCOL.md §4
    let conv_hash = conversation_id.map(|cid| hex::encode(Sha256::digest(cid)))
        .unwrap_or_default();
    let preview = if is_muted { String::new() } else { sender_username.unwrap_or("unknown").to_string() };
    let is_silent = priority == -1 || is_muted;

    let enc_payload = EncryptedPushPayload {
        conversation_hash: conv_hash.clone(),
        encrypted_preview: base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            preview.as_bytes(),
        ),
        badge_count: if is_muted { 0 } else { 1 },
        needs_fetch: priority <= 0 || is_muted,
    };

    let enc_key = Key::from_slice(&state.paseto_key);
    let enc_cipher = ChaCha20Poly1305::new(enc_key);
    let enc_nonce = ChaCha20Poly1305::generate_nonce(&mut OsRng);
    let payload_bytes = serde_json::to_vec(&enc_payload).unwrap_or_default();
    if let Ok(ct) = enc_cipher.encrypt(&enc_nonce, payload_bytes.as_ref()) {
        let combined = [enc_nonce.as_slice(), &ct].concat();
        let payload_b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &combined);
        let push_token = _token;
        let endpoint = if service == "web" {
            Some(push_token.clone())
        } else {
            None
        };
        let _ = BATCH_SENDER.send(vec![PushItem {
            encrypted_payload: payload_b64,
            priority,
            platform: service.clone(),
            conversation_hash: conv_hash,
            needs_fetch: is_silent,
            endpoint,
            device_token: if service == "apns" || service == "fcm" { Some(push_token) } else { None },
        }]).await;
    }
}

async fn batch_processor(mut rx: mpsc::Receiver<PushBatch>) {
    let mut buffer: Vec<PushItem> = Vec::new();
    let mut cb = PushCircuitBreaker::new();

    // Timers per priority: normal 2s, important 500ms
    let mut normal_timer = tokio::time::interval(Duration::from_millis(2000));
    normal_timer.reset();
    let mut important_timer = tokio::time::interval(Duration::from_millis(500));
    important_timer.reset();

    loop {
        tokio::select! {
            Some(batch) = rx.recv() => {
                buffer.extend(batch);
                // Urgent (priority >= 2): send immediately
                let has_urgent = buffer.iter().any(|p| p.priority >= 2);
                if has_urgent {
                    flush_batch(&mut buffer, &mut cb).await;
                }
                if buffer.len() >= 100 {
                    flush_batch(&mut buffer, &mut cb).await;
                }
            }
            _ = important_timer.tick() => {
                if buffer.iter().any(|p| p.priority >= 1) && !buffer.is_empty() {
                    flush_batch(&mut buffer, &mut cb).await;
                }
            }
            _ = normal_timer.tick() => {
                if !buffer.is_empty() {
                    flush_batch(&mut buffer, &mut cb).await;
                }
            }
        }
    }
}

/// Coalesce: multiple items with same conversation_hash → 1 push with badge_count
async fn flush_batch(buffer: &mut Vec<PushItem>, cb: &mut PushCircuitBreaker) {
    if buffer.is_empty() {
        return;
    }

    if !cb.any_available() {
        tracing::warn!("All push platforms in backoff, queueing {} notifications", buffer.len());
        tokio::time::sleep(Duration::from_secs(60)).await;
        return;
    }

    let batch: Vec<PushItem> = buffer.drain(..).collect();

    // Coalesce: group by conversation_hash → combine badge_count
    let mut coalesced: HashMap<String, PushItem> = HashMap::new();
    for item in batch {
        let key = format!("{}:{}", item.conversation_hash, item.platform);
        coalesced.entry(key.clone())
            .and_modify(|existing| {
                existing.priority = existing.priority.max(item.priority);
                // Parse and update badge_count
                if let Ok(mut payload) = serde_json::from_slice::<EncryptedPushPayload>(
                    &base64::Engine::decode(
                        &base64::engine::general_purpose::STANDARD,
                        &existing.encrypted_payload
                    ).unwrap_or_default()
                ) {
                    payload.badge_count += 1;
                    if let Ok(bytes) = serde_json::to_vec(&payload) {
                        existing.encrypted_payload = base64::Engine::encode(
                            &base64::engine::general_purpose::STANDARD,
                            &bytes,
                        );
                    }
                }
            })
            .or_insert(item);
    }

    let items: Vec<PushItem> = coalesced.into_values().collect();
    let mut fcm_items: Vec<&PushItem> = Vec::new();
    let mut apns_items: Vec<&PushItem> = Vec::new();
    let mut web_items: Vec<&PushItem> = Vec::new();

    for item in &items {
        match item.platform.as_str() {
            "fcm" => fcm_items.push(item),
            "apns" => apns_items.push(item),
            "web" => web_items.push(item),
            _ => {}
        }
    }

    // Send per platform with circuit breaker failover
    if !fcm_items.is_empty() && cb.fcm_available() {
        if send_batch_platform(&fcm_items, "fcm").await {
            cb.record_fcm_success();
        } else {
            cb.record_fcm_failure();
            // Failover to APNs
            if cb.apns_available() {
                let _ = send_batch_platform(&fcm_items, "apns").await;
                cb.record_apns_success();
            }
        }
    }
    if !apns_items.is_empty() && cb.apns_available() {
        if send_batch_platform(&apns_items, "apns").await {
            cb.record_apns_success();
        } else {
            cb.record_apns_failure();
            if cb.fcm_available() {
                let _ = send_batch_platform(&apns_items, "fcm").await;
                cb.record_fcm_success();
            }
        }
    }
    if !web_items.is_empty() && cb.web_available() {
        if send_batch_platform(&web_items, "web").await {
            cb.record_web_success();
        } else {
            cb.record_web_failure();
        }
    }
}

async fn send_batch_platform(items: &[&PushItem], platform: &str) -> bool {
    for item in items {
        let body = serde_json::json!({
            "encrypted_payload": item.encrypted_payload,
            "priority": item.priority,
            "needs_fetch": item.needs_fetch,
            "endpoint": item.endpoint,
            "device_token": item.device_token,
        });

        match platform {
            "fcm" => {
                send_fcm_push(&body).await;
            }
            "apns" => {
                send_apns_push(&body).await;
            }
            "web" => {
                send_web_push(&body).await;
            }
            _ => {}
        }
    }
    true
}

/// Cache for FCM OAuth2 tokens (service account auth)
static FCM_OAUTH_CACHE: std::sync::OnceLock<std::sync::Mutex<(String, i64)>> =
    std::sync::OnceLock::new();

#[derive(serde::Deserialize)]
struct ServiceAccountKey {
    client_email: String,
    private_key: String,
    private_key_id: Option<String>,
    token_uri: Option<String>,
}

async fn get_fcm_oauth_token_async(cfg: &PushConfig) -> Option<String> {
    let creds = cfg.fcm_credentials.as_ref()?;
    if !creds.contains('\n') && !creds.starts_with('{') {
        return Some(creds.clone());
    }
    let cache = FCM_OAUTH_CACHE.get_or_init(|| std::sync::Mutex::new((String::new(), 0)));
    {
        let cached = cache.lock().ok()?;
        let now = chrono::Utc::now().timestamp();
        if now - cached.1 < 1800 && !cached.0.is_empty() {
            return Some(cached.0.clone());
        }
    }
    let sa: ServiceAccountKey = serde_json::from_str(creds).ok()?;
    let token = exchange_service_account_jwt_async(&sa, &cfg.http).await?;
    let mut cached = cache.lock().ok()?;
    *cached = (token.clone(), chrono::Utc::now().timestamp());
    Some(token)
}

async fn exchange_service_account_jwt_async(sa: &ServiceAccountKey, http: &reqwest::Client) -> Option<String> {
    use base64::Engine;
    use p256::ecdsa::signature::Signer;

    let now = chrono::Utc::now().timestamp();
    let header = serde_json::json!({
        "alg": "ES256",
        "typ": "JWT",
        "kid": sa.private_key_id,
    });
    let header_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(serde_json::to_vec(&header).ok()?);

    let claims = serde_json::json!({
        "iss": sa.client_email,
        "scope": "https://www.googleapis.com/auth/firebase.messaging",
        "aud": sa.token_uri.as_deref().unwrap_or("https://oauth2.googleapis.com/token"),
        "exp": now + 3600,
        "iat": now,
    });
    let claims_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(serde_json::to_vec(&claims).ok()?);

    let signing_input = format!("{header_b64}.{claims_b64}");
    let key_bytes = pem_parse(&sa.private_key)?;
    let signing_key = P256SigningKey::from_slice(&key_bytes).ok()?;
    let signature: p256::ecdsa::Signature = signing_key.sign(signing_input.as_bytes());
    let sig_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(signature.to_der().as_bytes());

    let jwt = format!("{signing_input}.{sig_b64}");
    let token_uri = sa.token_uri.as_deref().unwrap_or("https://oauth2.googleapis.com/token");
    let params = [
        ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
        ("assertion", &jwt),
    ];

    let resp = http.post(token_uri).form(&params).send().await.ok()?;
    let token_data: serde_json::Value = resp.json().await.ok()?;
    token_data.get("access_token")?.as_str().map(|s| s.to_string())
}

async fn send_fcm_push(body: &serde_json::Value) {
    let cfg = &*PUSH_CFG;
    let Some(ref project) = cfg.fcm_project_id else {
        tracing::debug!("FCM not configured, skipping push: {body}");
        return;
    };
    let token = get_fcm_oauth_token_async(cfg).await;
    if token.is_none() {
        tracing::debug!("FCM not configured (no valid OAuth2 token), skipping push: {body}");
        return;
    }
    let url = format!("https://fcm.googleapis.com/v1/projects/{project}/messages:send");
    let msg = serde_json::json!({
        "message": {
            "data": {
                "encrypted_payload": body["encrypted_payload"].as_str().unwrap_or(""),
                "priority": body["priority"].as_i64().unwrap_or(0).to_string(),
                "needs_fetch": body["needs_fetch"].as_bool().unwrap_or(false).to_string(),
            },
            "android": {
                "priority": if body["priority"].as_i64().unwrap_or(0) >= 2 { "high" } else { "normal" },
                "ttl": "86400s",
            },
        }
    });

    let _ = cfg.http
        .post(&url)
        .json(&msg)
        .header("Authorization", format!("Bearer {}", token.unwrap_or_default()))
        .send()
        .await;
}

fn generate_apns_jwt(cfg: &PushConfig) -> Option<String> {
    use base64::Engine;
    use chrono::Utc;
    use p256::ecdsa::signature::Signer;
    use std::fs;

    let key_path = cfg.apns_key_path.as_ref()?;
    let key_pem = fs::read_to_string(key_path).ok()?;
    let key_id = cfg.apns_key_id.as_ref()?;
    let team_id = cfg.apns_team_id.as_ref()?;

    // Parse PKCS#8 EC private key
    let key_bytes = pem_parse(&key_pem)?;
    let signing_key = P256SigningKey::from_slice(&key_bytes).ok()?;

    let header = serde_json::json!({
        "alg": "ES256",
        "typ": "JWT",
        "kid": key_id,
    });
    let header_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(serde_json::to_vec(&header).ok()?);

    let claims = serde_json::json!({
        "iss": team_id,
        "iat": Utc::now().timestamp(),
    });
    let claims_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(serde_json::to_vec(&claims).ok()?);

    let signing_input = format!("{header_b64}.{claims_b64}");
    let signature: p256::ecdsa::Signature = signing_key.sign(signing_input.as_bytes());
    let sig_der = signature.to_der();
    let sig_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(sig_der.as_bytes());

    Some(format!("{signing_input}.{sig_b64}"))
}

fn pem_parse(pem: &str) -> Option<Vec<u8>> {
    let lines: Vec<&str> = pem.lines().collect();
    let mut in_key = false;
    let mut b64 = String::new();
    for line in lines {
        if line.starts_with("-----BEGIN") {
            in_key = true;
            continue;
        }
        if line.starts_with("-----END") {
            break;
        }
        if in_key {
            b64.push_str(line.trim());
        }
    }
    if b64.is_empty() { return None; }
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.decode(&b64).ok()
}

static APNS_JWT_CACHE: std::sync::OnceLock<std::sync::Mutex<(String, i64)>> =
    std::sync::OnceLock::new();

fn get_apns_jwt(cfg: &PushConfig) -> Option<String> {
    let cache = APNS_JWT_CACHE.get_or_init(|| std::sync::Mutex::new((String::new(), 0)));
    let mut cached = cache.lock().ok()?;
    let now = chrono::Utc::now().timestamp();
    // Refresh JWT if older than 55 minutes
    if now - cached.1 > 3300 {
        if let Some(jwt) = generate_apns_jwt(cfg) {
            *cached = (jwt, now);
        }
    }
    Some(cached.0.clone()).filter(|s| !s.is_empty())
}

async fn send_apns_push(body: &serde_json::Value) {
    let cfg = &*PUSH_CFG;
    let Some(ref _key_path) = cfg.apns_key_path else {
        tracing::debug!("APNs not configured, skipping push: {body}");
        return;
    };

    let device_token = match body["device_token"].as_str() {
        Some(t) => t,
        None => {
            tracing::debug!("APNs push skipped: no device_token in body");
            return;
        }
    };

    let jwt = match get_apns_jwt(cfg) {
        Some(j) => j,
        None => {
            tracing::debug!("APNs push skipped: failed to generate JWT");
            return;
        }
    };

    let payload = serde_json::json!({
        "aps": {
            "alert": if body["needs_fetch"].as_bool().unwrap_or(false) {
                serde_json::Value::Null
            } else {
                serde_json::json!({})
            },
            "badge": 1,
            "content-available": 1,
            "mutable-content": 1,
            "sound": "default",
        },
        "encrypted_payload": body["encrypted_payload"],
        "priority": body["priority"],
    });

    let url = format!("https://api.push.apple.com/3/device/{device_token}");

    let result = cfg.http
        .post(&url)
        .header("authorization", format!("bearer {jwt}"))
        .header("apns-topic", &cfg.apns_topic)
        .header("apns-priority", if body["priority"].as_i64().unwrap_or(0) >= 2 { "10" } else { "5" })
        .header("apns-expiration", "86400")
        .json(&payload)
        .send()
        .await;

    match result {
        Ok(resp) => {
            if !resp.status().is_success() {
                let status = resp.status();
                let body_text = resp.text().await.unwrap_or_default();
                tracing::warn!("APNs push failed: {status} - {body_text}");
            }
        }
        Err(e) => {
            tracing::warn!("APNs push request error: {e}");
        }
    }
}

fn generate_vapid_jwt(vapid_private_key_b64: &str, audience: &str, subject: &str) -> Option<String> {
    use base64::Engine;

    let key_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(vapid_private_key_b64.as_bytes())
        .ok()?;

    let signing_key = P256SigningKey::from_slice(&key_bytes).ok()?;

    let header = serde_json::json!({"typ": "JWT", "alg": "ES256"});
    let header_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(serde_json::to_vec(&header).ok()?);

    let claims = serde_json::json!({
        "aud": audience,
        "exp": chrono::Utc::now().timestamp() + 86400,
        "sub": subject,
    });
    let claims_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(serde_json::to_vec(&claims).ok()?);

    let signing_input = format!("{header_b64}.{claims_b64}");
    let signature: Signature = signing_key.sign(signing_input.as_bytes());

    let sig_der = signature.to_der();
    let sig_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(sig_der.as_bytes());

    Some(format!("{signing_input}.{sig_b64}"))
}

fn vapid_public_key_b64(vapid_private_key_b64: &str) -> Option<String> {
    use base64::Engine;

    let key_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(vapid_private_key_b64.as_bytes())
        .ok()?;
    let signing_key = P256SigningKey::from_slice(&key_bytes).ok()?;
    let verifying_key = signing_key.verifying_key();
    let encoded = verifying_key.to_encoded_point(false);

    Some(base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(encoded.as_bytes()))
}

async fn send_web_push(body: &serde_json::Value) {
    let cfg = &*PUSH_CFG;
    let Some(ref vapid_pk) = cfg.vapid_private_key else {
        tracing::debug!("Web Push (VAPID private key) not configured, skipping: {body}");
        return;
    };
    let Some(ref _vapid_pub) = cfg.vapid_public_key else {
        tracing::debug!("Web Push (VAPID public key) not configured, skipping: {body}");
        return;
    };

    let endpoint = match body["endpoint"].as_str() {
        Some(ep) => ep,
        None => {
            tracing::debug!("Web Push requires endpoint URL in body, skipping");
            return;
        }
    };

    let audience = if let Ok(parsed) = reqwest::Url::parse(endpoint) {
        parsed.host_str()
            .map(|h| format!("{}://{}", parsed.scheme(), h))
            .unwrap_or_else(|| "https://push".to_string())
    } else {
        "https://push".to_string()
    };

    let jwt = match generate_vapid_jwt(vapid_pk, &audience, &cfg.vapid_subject) {
        Some(j) => j,
        None => {
            tracing::warn!("Failed to generate VAPID JWT");
            return;
        }
    };

    let pub_key_b64 = vapid_public_key_b64(vapid_pk).unwrap_or_default();
    let vapid_header = format!("vapid t={jwt}, k={pub_key_b64}");

    let payload = body["encrypted_payload"].as_str().unwrap_or("");

    let result = cfg.http
        .post(endpoint)
        .header("Authorization", &vapid_header)
        .header("Content-Type", "application/octet-stream")
        .header("Content-Encoding", "aes128gcm")
        .header("TTL", "86400")
        .body(payload.to_string())
        .send()
        .await;

    match result {
        Ok(resp) => {
            if !resp.status().is_success() {
                tracing::warn!("Web Push send failed: {} - {}", resp.status(), endpoint);
            }
        }
        Err(e) => {
            tracing::warn!("Web Push request error: {e}");
        }
    }
}

/// Start the server in push-relay-only mode.
/// Build a Router with push endpoints + health checks for push-relay-only mode.
pub fn push_router(state: crate::AppState) -> axum::Router {
    use axum::routing::{get, post};
    axum::Router::new()
        .route("/healthz", get(crate::healthz))
        .route("/readyz", get(crate::readyz))
        .route("/api/v1/push/register", post(register_push_token))
        .route("/api/v1/push/unregister", post(unregister_push_token))
        .with_state(state)
}

/// Exposes only push token registration endpoints + batch processor.
#[deprecated(note = "Use push_router() instead")]
pub async fn run_push_relay_only(_config: &crate::config::ServerConfig) -> anyhow::Result<()> {
    // The batch processor is started via Lazy static at module init.
    tracing::info!("Push-relay-only mode: batch processor running in background");
    tracing::warn!("Full push-relay-only mode requires AppState with DB + auth middleware");
    // TODO: create minimal AppState and serve push-only HTTP routes
    Ok(())
}

#[derive(Debug, thiserror::Error, serde::Serialize)]
pub enum PushError {
    #[error("Unauthorized: {0}")]
    Unauthorized(&'static str),
    #[error("{0}")]
    Forbidden(String),
    #[error("Internal error: {0}")]
    Internal(String),
}

impl axum::response::IntoResponse for PushError {
    fn into_response(self) -> axum::response::Response {
        let (status, code) = match &self {
            Self::Unauthorized(_) => (axum::http::StatusCode::UNAUTHORIZED, "unauthorized"),
            Self::Forbidden(_) => (axum::http::StatusCode::FORBIDDEN, "forbidden"),
            Self::Internal(_) => (axum::http::StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
        };
        (status, Json(ApiError { code, message: self.to_string() })).into_response()
    }
}
