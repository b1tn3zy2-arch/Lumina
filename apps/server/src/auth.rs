use axum::{extract::{Path, State}, http::HeaderMap, Json, response::IntoResponse};
use ed25519_dalek::{Signature, VerifyingKey};
use pasetors::{
    claims::{Claims, ClaimsValidationRules},
    footer::Footer,
    keys::SymmetricKey,
    local,
    token::UntrustedToken,
    version4::V4,
    Local,
};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::cache::Cache;
use subtle::ConstantTimeEq;

use crate::ApiError;
use crate::AppState;
use lumina_core::crypto::shamir::{reconstruct_secret, Scalar, Share};

// ─── WebAuthn types ──────────────────────────────────
#[derive(Deserialize)]
pub struct WebAuthnChallengeRequest {
    pub user_id: Option<Uuid>,
}

#[derive(Serialize)]
pub struct WebAuthnChallengeResponse {
    pub challenge: String,
    pub rp_id: String,
    pub rp_name: String,
    pub user_id: Uuid,
    #[cfg(debug_assertions)]
    pub user_name: String,
    pub timeout: u32,
}

#[derive(Serialize)]
pub struct WebAuthnAuthChallengeResponse {
    pub challenge: String,
    pub rp_id: String,
    pub timeout: u32,
}

#[derive(Deserialize)]
pub struct WebAuthnRegisterCompleteRequest {
    pub credential_id: String,
    pub client_data_json: String,
    pub attestation_object: String,
}

#[derive(Serialize)]
pub struct WebAuthnVerifyResponse {
    pub verified: bool,
}

#[derive(Deserialize)]
pub struct WebAuthnLoginChallengeRequest {
    pub username: String,
}

#[derive(Deserialize)]
pub struct WebAuthnLoginCompleteRequest {
    pub credential_id: String,
    pub client_data_json: String,
    pub authenticator_data: String,
    pub signature: String,
}

// ─── Social Recovery types ───────────────────────────
#[derive(Deserialize, Serialize)]
pub struct RecoveryShare {
    pub guardian_id: Uuid,
    pub share_index: i32,
    pub encrypted_share: Vec<u8>,
}

#[derive(Serialize)]
pub struct RecoveryShareResponse {
    pub guardian_id: Uuid,
    pub share_index: i32,
    pub encrypted_share: Vec<u8>,
}

#[derive(Deserialize)]
pub struct ClaimRecoveryRequest {
    pub username: String,
    pub signature: Vec<u8>,
    pub nonce: Vec<u8>,
    pub seed_phrase_hash: Vec<u8>,
    pub new_public_key: Vec<u8>,
}

// ─── Standard types ──────────────────────────────────

#[derive(Deserialize)]
pub struct RegisterRequest {
    pub username: String,
    pub public_key_ed25519: Vec<u8>,
    pub seed_phrase_hash: Vec<u8>,
    pub device_name: String,
    pub device_platform: String,
}

impl RegisterRequest {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.seed_phrase_hash.len() != 32 {
            return Err("seed_phrase_hash must be 32 bytes (SHA-256)");
        }
        if self.public_key_ed25519.len() != 32 {
            return Err("public_key_ed25519 must be 32 bytes");
        }
        Ok(())
    }
}

#[derive(Serialize)]
pub struct RegisterResponse {
    pub user_id: Uuid,
    pub device_id: Uuid,
    pub token: String,
    pub token_expires_at: i64,
    pub server_public_key: Vec<u8>,
}

#[derive(Deserialize)]
pub struct LoginRequest {
    pub username: String,
    pub signature: Vec<u8>,
    pub nonce: Vec<u8>,
    pub timestamp: i64,
    pub device_name: String,
    pub device_platform: String,
}

#[derive(Serialize)]
pub struct LoginResponse {
    pub device_id: Uuid,
    pub token: String,
    pub token_expires_at: i64,
}

fn generate_paseto(
    user_id: Uuid,
    device_id: Uuid,
    public_key: &[u8],
    _expires_at: i64,
    key: &[u8; 32],
) -> Result<String, String> {
    let sk = SymmetricKey::<V4>::from(key.as_slice()).map_err(|e| format!("Key error: {e}"))?;
    let mut claims = Claims::new().map_err(|e| format!("Claims error: {e}"))?;
    claims.subject(&user_id.to_string())
        .map_err(|e| format!("set_subject: {e}"))?;
    claims.add_additional("device_id", device_id.to_string())
        .map_err(|e| format!("add device_id: {e}"))?;
    claims.add_additional("public_key_hash", hex::encode(Sha256::digest(public_key)))
        .map_err(|e| format!("add pk_hash: {e}"))?;

    let footer = Footer::new();
    local::encrypt(&sk, &claims, Some(&footer), None)
        .map_err(|e| format!("PASETO encrypt error: {e}"))
}

fn verify_paseto(token: &str, key: &[u8; 32]) -> Result<(Uuid, Uuid), &'static str> {
    use std::convert::TryFrom;

    let sk = SymmetricKey::<V4>::from(key.as_slice()).map_err(|_| "Key error")?;
    let untrusted = UntrustedToken::<Local, V4>::try_from(token)
        .map_err(|_| "Invalid token format")?;

    let validation_rules = ClaimsValidationRules::new();
    let trusted = local::decrypt(&sk, &untrusted, &validation_rules, None, None)
        .map_err(|_| "Invalid token")?;

    let payload = trusted.payload_claims().ok_or("Missing claims")?;
    let user_id_str = payload.get_claim("sub")
        .and_then(|v| v.as_str())
        .ok_or("Missing sub")?;
    let device_id_str = payload.get_claim("device_id")
        .and_then(|v| v.as_str())
        .ok_or("Missing device_id")?;

    let user_id = Uuid::parse_str(user_id_str).map_err(|_| "Invalid user_id")?;
    let device_id = Uuid::parse_str(device_id_str).map_err(|_| "Invalid device_id")?;

    Ok((user_id, device_id))
}

pub async fn register(
    State(state): State<AppState>,
    Json(req): Json<RegisterRequest>,
) -> Result<Json<RegisterResponse>, RegisterError> {
    let username = req.username.trim().to_lowercase();
    if username.len() < 3
        || username.len() > 32
        || !username.chars().all(|c| matches!(c, 'a'..='z' | '0'..='9' | '.' | '_' | '-'))
    {
        return Err(RegisterError::InvalidUsername);
    }

    req.validate().map_err(|e| RegisterError::InvalidRequest(e.to_string()))?;

    let existing: Option<(Uuid,)> = sqlx::query_as(
        "SELECT id FROM users WHERE username = $1"
    )
    .bind(&username)
    .fetch_optional(&state.db.pool)
    .await
    .map_err(|e| RegisterError::Internal(format!("DB error: {e}")))?;

    if existing.is_some() {
        return Err(RegisterError::UsernameTaken);
    }

    let mut server_salt = [0u8; 16];
    OsRng.fill_bytes(&mut server_salt);

    let user_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO users (id, username, public_key, seed_phrase_hash, server_salt) \
         VALUES ($1, $2, $3, $4, $5)"
    )
    .bind(user_id)
    .bind(&username)
    .bind(&req.public_key_ed25519)
    .bind(&req.seed_phrase_hash)
    .bind(&server_salt.to_vec())
    .execute(&state.db.pool)
    .await
    .map_err(|e| RegisterError::Internal(format!("DB insert user error: {e}")))?;

    let device_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO devices (id, user_id, name, platform, public_key_ed25519) \
         VALUES ($1, $2, $3, $4, $5)"
    )
    .bind(device_id)
    .bind(user_id)
    .bind(&req.device_name)
    .bind(&req.device_platform)
    .bind(&req.public_key_ed25519)
    .execute(&state.db.pool)
    .await
    .map_err(|e| RegisterError::Internal(format!("DB insert device error: {e}")))?;

    let expires_at = chrono::Utc::now().timestamp() + state.config.token_expiry_secs;
    let token = generate_paseto(user_id, device_id, &req.public_key_ed25519, expires_at, &state.paseto_key)
        .map_err(|e| RegisterError::Internal(e))?;

    let token_hash = Sha256::digest(token.as_bytes()).to_vec();

    sqlx::query(
        "INSERT INTO sessions (device_id, token_hash, expires_at) VALUES ($1, $2, $3)"
    )
    .bind(device_id)
    .bind(&token_hash)
    .bind(chrono::DateTime::from_timestamp(expires_at, 0).unwrap())
    .execute(&state.db.pool)
    .await
    .ok();

    state.cache.cache_session(
        &token,
        &AuthenticatedUser { user_id, device_id },
        state.config.token_expiry_secs,
    ).await;

    Ok(Json(RegisterResponse {
        user_id,
        device_id,
        token,
        token_expires_at: expires_at,
        server_public_key: state.config.server_public_key.clone(),
    }))
}

pub async fn login(
    State(state): State<AppState>,
    Json(req): Json<LoginRequest>,
) -> Result<Json<LoginResponse>, LoginError> {
    let username = req.username.trim().to_lowercase();

    let user: (Uuid, Vec<u8>) = sqlx::query_as(
        "SELECT id, public_key FROM users WHERE username = $1"
    )
    .bind(&username)
    .fetch_optional(&state.db.pool)
    .await
    .map_err(|e| LoginError::Internal(format!("DB error: {e}")))?
    .ok_or(LoginError::InvalidCredentials)?;

    let (user_id, stored_pub_key) = user;

    let verifying_key = VerifyingKey::from_bytes(
        &stored_pub_key[..32].try_into().map_err(|_| LoginError::InvalidCredentials)?
    ).map_err(|_| LoginError::InvalidCredentials)?;

    let mut msg = req.nonce.clone();
    msg.extend_from_slice(&req.timestamp.to_be_bytes());

    let signature = Signature::from_slice(&req.signature)
        .map_err(|_| LoginError::InvalidCredentials)?;

    verifying_key.verify_strict(&msg, &signature)
        .map_err(|_| LoginError::InvalidCredentials)?;

    let device_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO devices (id, user_id, name, platform, public_key_ed25519) \
         VALUES ($1, $2, $3, $4, $5) \
         ON CONFLICT DO NOTHING"
    )
    .bind(device_id)
    .bind(user_id)
    .bind(&req.device_name)
    .bind(&req.device_platform)
    .bind(&stored_pub_key)
    .execute(&state.db.pool)
    .await
    .map_err(|e| LoginError::Internal(format!("DB device error: {e}")))?;

    let expires_at = chrono::Utc::now().timestamp() + state.config.token_expiry_secs;
    let token = generate_paseto(user_id, device_id, &stored_pub_key, expires_at, &state.paseto_key)
        .map_err(|e| LoginError::Internal(e))?;

    let token_hash = Sha256::digest(token.as_bytes()).to_vec();

    sqlx::query(
        "INSERT INTO sessions (device_id, token_hash, expires_at) VALUES ($1, $2, $3)"
    )
    .bind(device_id)
    .bind(&token_hash)
    .bind(chrono::DateTime::from_timestamp(expires_at, 0).unwrap())
    .execute(&state.db.pool)
    .await
    .map_err(|e| LoginError::Internal(format!("DB session error: {e}")))?;

    state.cache.cache_session(
        &token,
        &AuthenticatedUser { user_id, device_id },
        state.config.token_expiry_secs,
    ).await;

    Ok(Json(LoginResponse {
        device_id,
        token,
        token_expires_at: expires_at,
    }))
}

#[derive(Deserialize)]
pub struct RecoverRequest {
    pub username: String,
    pub signature: Vec<u8>,
    pub nonce: Vec<u8>,
    pub new_public_key: Vec<u8>,
    pub seed_phrase_hash: Vec<u8>,
    pub device_name: Option<String>,
    pub device_platform: Option<String>,
}

#[derive(Serialize)]
pub struct RecoverResponse {
    pub device_id: Uuid,
    pub token: String,
    pub token_expires_at: i64,
    pub revoked_devices: Vec<String>,
}

pub async fn recover_account(
    State(state): State<AppState>,
    Json(req): Json<RecoverRequest>,
) -> Result<Json<RecoverResponse>, RecoveryError> {
    let username = req.username.trim().to_lowercase();

    let (user_id, stored_pk, stored_seed_hash): (Uuid, Vec<u8>, Option<Vec<u8>>) = sqlx::query_as(
        "SELECT id, public_key, seed_phrase_hash FROM users WHERE username = $1"
    )
    .bind(&username)
    .fetch_optional(&state.db.pool)
    .await
    .map_err(|e| RecoveryError::Internal(format!("DB error: {e}")))?
    .ok_or(RecoveryError::InvalidCredentials)?;

    let verifying_key = VerifyingKey::from_bytes(
        &stored_pk[..32].try_into().map_err(|_| RecoveryError::InvalidCredentials)?
    ).map_err(|_| RecoveryError::InvalidCredentials)?;

    // Constant-time compare seed_phrase_hash
    let provided_hash = &req.seed_phrase_hash;
    if provided_hash.len() != 32 || stored_seed_hash.as_ref().map_or(false, |s| s.len() != 32) {
        return Err(RecoveryError::InvalidCredentials);
    }
    if let Some(ref stored) = stored_seed_hash {
        if stored.ct_eq(provided_hash).unwrap_u8() == 0 {
            return Err(RecoveryError::InvalidCredentials);
        }
    }

    // Signed message = nonce || seed_phrase_hash
    let mut msg = req.nonce.clone();
    msg.extend_from_slice(provided_hash);

    let signature = Signature::from_slice(&req.signature)
        .map_err(|_| RecoveryError::InvalidCredentials)?;

    verifying_key.verify_strict(&msg, &signature)
        .map_err(|_| RecoveryError::InvalidCredentials)?;

    // Update public_key to new one
    sqlx::query("UPDATE users SET public_key = $1 WHERE id = $2")
        .bind(&req.new_public_key)
        .bind(user_id)
        .execute(&state.db.pool)
        .await
        .map_err(|e| RecoveryError::Internal(format!("DB update key: {e}")))?;

    sqlx::query("UPDATE devices SET is_active = false WHERE user_id = $1")
        .bind(user_id)
        .execute(&state.db.pool)
        .await
        .map_err(|e| RecoveryError::Internal(format!("DB deactivate error: {e}")))?;

    let device_id = Uuid::now_v7();
    let device_name = req.device_name.as_deref().unwrap_or("recovered");
    let device_platform = req.device_platform.as_deref().unwrap_or("unknown");
    sqlx::query(
        "INSERT INTO devices (id, user_id, name, platform, public_key_ed25519) \
         VALUES ($1, $2, $3, $4, $5)"
    )
    .bind(device_id)
    .bind(user_id)
    .bind(device_name)
    .bind(device_platform)
    .bind(&req.new_public_key)
    .execute(&state.db.pool)
    .await
    .map_err(|e| RecoveryError::Internal(format!("DB insert device: {e}")))?;

    let expires_at = chrono::Utc::now().timestamp() + state.config.token_expiry_secs;
    let token = generate_paseto(user_id, device_id, &req.new_public_key, expires_at, &state.paseto_key)
        .map_err(|e| RecoveryError::Internal(e))?;

    let token_hash = Sha256::digest(token.as_bytes()).to_vec();

    sqlx::query(
        "INSERT INTO sessions (device_id, token_hash, expires_at) VALUES ($1, $2, $3)"
    )
    .bind(device_id)
    .bind(&token_hash)
    .bind(chrono::DateTime::from_timestamp(expires_at, 0).unwrap())
    .execute(&state.db.pool)
    .await
    .map_err(|e| RecoveryError::Internal(format!("DB session error: {e}")))?;

    let revoked: Vec<String> = sqlx::query_scalar(
        "SELECT id::text FROM devices WHERE user_id = $1 AND is_active = true"
    )
    .bind(user_id)
    .fetch_all(&state.db.pool)
    .await
    .unwrap_or_default();

    state.cache.cache_session(
        &token,
        &AuthenticatedUser { user_id, device_id },
        state.config.token_expiry_secs,
    ).await;

    Ok(Json(RecoverResponse {
        device_id,
        token,
        token_expires_at: expires_at,
        revoked_devices: revoked,
    }))
}

// ─── WebAuthn handlers ───────────────────────────────

pub async fn webauthn_register_challenge(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<WebAuthnChallengeResponse>, WebAuthnError> {
    let auth = authenticate_request(&state, &headers).await
        .map_err(|_| WebAuthnError::Unauthorized("Invalid token"))?;

    let challenge = hex::encode(rand::random::<[u8; 32]>());
    let rp_id = &state.config.domain;

    Ok(Json(WebAuthnChallengeResponse {
        challenge,
        rp_id: rp_id.clone(),
        rp_name: "Lumina".to_string(),
        user_id: auth.user_id,
        #[cfg(debug_assertions)]
        user_name: auth.user_id.to_string(),
        timeout: 60000,
    }))
}

pub async fn webauthn_register_complete(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<WebAuthnRegisterCompleteRequest>,
) -> Result<Json<WebAuthnVerifyResponse>, WebAuthnError> {
    let auth = authenticate_request(&state, &headers).await
        .map_err(|_| WebAuthnError::Unauthorized("Invalid token"))?;

    let credential_id = base64::Engine::decode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        &req.credential_id,
    ).map_err(|_| WebAuthnError::Validation("invalid credential_id base64".into()))?;

    let _client_data_hash = Sha256::digest(req.client_data_json.as_bytes());
    let att_obj = base64::Engine::decode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        &req.attestation_object,
    ).map_err(|_| WebAuthnError::Validation("invalid attestation_object base64".into()))?;

    let public_key_cose = extract_cose_key(&att_obj);

    sqlx::query(
        "INSERT INTO webauthn_credentials \
         (id, user_id, credential_id, public_key_cose, rp_id) \
         VALUES ($1, $2, $3, $4, $5) \
         ON CONFLICT (id) DO NOTHING"
    )
    .bind(auth.user_id.to_string())
    .bind(auth.user_id)
    .bind(&credential_id)
    .bind(&public_key_cose)
    .bind(&state.config.domain)
    .execute(&state.db.pool)
    .await
    .map_err(|e| WebAuthnError::Internal(format!("DB error: {e}")))?;

    Ok(Json(WebAuthnVerifyResponse { verified: true }))
}

pub async fn webauthn_login_challenge(
    State(state): State<AppState>,
    Json(req): Json<WebAuthnLoginChallengeRequest>,
) -> Result<Json<WebAuthnAuthChallengeResponse>, WebAuthnError> {
    let username = req.username.trim().to_lowercase();
    let (_user_id,): (Uuid,) = sqlx::query_as(
        "SELECT id FROM users WHERE username = $1"
    )
    .bind(&username)
    .fetch_optional(&state.db.pool)
    .await
    .map_err(|e| WebAuthnError::Internal(format!("DB error: {e}")))?
    .ok_or(WebAuthnError::NotFound("user not found".into()))?;

    let challenge = hex::encode(rand::random::<[u8; 32]>());

    Ok(Json(WebAuthnAuthChallengeResponse {
        challenge,
        rp_id: state.config.domain.clone(),
        timeout: 60000,
    }))
}

pub async fn webauthn_login_complete(
    State(state): State<AppState>,
    Json(req): Json<WebAuthnLoginCompleteRequest>,
) -> Result<Json<LoginResponse>, WebAuthnError> {
    let credential_id = base64::Engine::decode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        &req.credential_id,
    ).map_err(|_| WebAuthnError::Validation("invalid credential_id".into()))?;

    let authenticator_data = base64::Engine::decode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        &req.authenticator_data,
    ).map_err(|_| WebAuthnError::Validation("invalid authenticator_data".into()))?;

    let signature = base64::Engine::decode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        &req.signature,
    ).map_err(|_| WebAuthnError::Validation("invalid signature".into()))?;

    let cred: (Uuid, Vec<u8>) = sqlx::query_as(
        "SELECT user_id, public_key_cose FROM webauthn_credentials WHERE credential_id = $1"
    )
    .bind(&credential_id)
    .fetch_optional(&state.db.pool)
    .await
    .map_err(|e| WebAuthnError::Internal(format!("DB error: {e}")))?
    .ok_or(WebAuthnError::NotFound("credential not found".into()))?;

    let (user_id, cose_key_bytes) = cred;

    // Parse and verify the assertion
    let public_key = parse_cose_ecdsa_key(&cose_key_bytes)?;
    verify_webauthn_assertion(
        &public_key,
        &authenticator_data,
        &req.client_data_json,
        &signature,
    )?;

    let device_id = Uuid::now_v7();
    let expires_at = chrono::Utc::now().timestamp() + state.config.token_expiry_secs;

    // Derive a device-specific key from the user's Ed25519 key for PASETO
    let stored_pk: (Vec<u8>,) = sqlx::query_as(
        "SELECT public_key FROM users WHERE id = $1"
    )
    .bind(user_id)
    .fetch_optional(&state.db.pool)
    .await
    .map_err(|e| WebAuthnError::Internal(format!("DB error: {e}")))?
    .ok_or(WebAuthnError::NotFound("user not found".into()))?;

    let token = generate_paseto(user_id, device_id, &stored_pk.0, expires_at, &state.paseto_key)
        .map_err(|e| WebAuthnError::Internal(e))?;

    let token_hash = Sha256::digest(token.as_bytes()).to_vec();

    sqlx::query(
        "INSERT INTO devices (id, user_id, name, platform, public_key_ed25519) \
         VALUES ($1, $2, 'webauthn', 'web', $3) \
         ON CONFLICT DO NOTHING"
    )
    .bind(device_id)
    .bind(user_id)
    .bind(&stored_pk.0)
    .execute(&state.db.pool)
    .await
    .ok();

    sqlx::query(
        "INSERT INTO sessions (device_id, token_hash, expires_at) VALUES ($1, $2, $3)"
    )
    .bind(device_id)
    .bind(&token_hash)
    .bind(chrono::DateTime::from_timestamp(expires_at, 0).unwrap())
    .execute(&state.db.pool)
    .await
    .ok();

    state.cache.cache_session(
        &token,
        &AuthenticatedUser { user_id, device_id },
        state.config.token_expiry_secs,
    ).await;

    Ok(Json(LoginResponse {
        device_id,
        token,
        token_expires_at: expires_at,
    }))
}

fn extract_cose_key(attestation_object: &[u8]) -> Vec<u8> {
    // Parse CBOR attestation object, extract credential public key (COSEE_Key) from authData
    let att_obj: ciborium::Value = match ciborium::from_reader(attestation_object) {
        Ok(v) => v,
        Err(_) => return attestation_object.to_vec(),
    };
    let fields = match &att_obj {
        ciborium::Value::Map(m) => m,
        _ => return attestation_object.to_vec(),
    };
    // Find "authData" (text key) in the map
    let auth_data = fields.iter().find_map(|(k, v)| {
        if let ciborium::Value::Text(s) = k { if s == "authData" { Some(v) } else { None } } else { None }
    });
    let auth_bytes = match auth_data {
        Some(ciborium::Value::Bytes(b)) => b,
        _ => return attestation_object.to_vec(),
    };
    // authData: RP ID hash (32) + flags (1) + counter (4) = 37 bytes header
    // Then attestedCredentialData: AAGUID (16) + credential ID length (2) + credential ID + COSE key
    if auth_bytes.len() < 37 { return attestation_object.to_vec(); }
    let aaguid_len = 16;
    let cred_id_offset = 37 + aaguid_len; // 53
    if auth_bytes.len() < cred_id_offset + 2 { return attestation_object.to_vec(); }
    let cred_id_len = u16::from_be_bytes([auth_bytes[cred_id_offset], auth_bytes[cred_id_offset + 1]]) as usize;
    let cose_key_offset = cred_id_offset + 2 + cred_id_len;
    if cose_key_offset >= auth_bytes.len() { return attestation_object.to_vec(); }
    auth_bytes[cose_key_offset..].to_vec()
}

/// Parse a COSE EC2 public key (P-256 / ES256) into a p256::PublicKey.
/// Returns Err if the COSE key is not a valid P-256 ECDSA key.
fn parse_cose_ecdsa_key(cose_key_bytes: &[u8]) -> Result<p256::PublicKey, WebAuthnError> {
    let cose: ciborium::Value = ciborium::from_reader(cose_key_bytes)
        .map_err(|_| WebAuthnError::Validation("invalid COSE key CBOR".into()))?;

    let map = match &cose {
        ciborium::Value::Map(m) => m,
        _ => return Err(WebAuthnError::Validation("COSE key not a map".into())),
    };

    let get_int = |key: i64| -> Option<i64> {
        map.iter().find_map(|(k, v)| {
            if let ciborium::Value::Integer(i) = k {
                if i == &ciborium::value::Integer::from(key) {
                    if let ciborium::Value::Integer(val) = v {
                        return Some(i128::from(*val) as i64);
                    }
                }
            }
            None
        })
    };

    let get_bytes = |key: i64| -> Option<Vec<u8>> {
        map.iter().find_map(|(k, v)| {
            if let ciborium::Value::Integer(i) = k {
                if i == &ciborium::value::Integer::from(key) {
                    if let ciborium::Value::Bytes(b) = v {
                        return Some(b.clone());
                    }
                }
            }
            None
        })
    };

    let kty = get_int(1i64).ok_or(WebAuthnError::Validation("missing kty".into()))?;
    if kty != 2 {
        return Err(WebAuthnError::Validation("key type not EC2".into()));
    }

    let alg = get_int(3i64).unwrap_or(-7);
    if alg != -7 {
        return Err(WebAuthnError::Validation("unsupported algorithm (only ES256)".into()));
    }

    let crv = get_int(-1i64).ok_or(WebAuthnError::Validation("missing crv".into()))?;
    if crv != 1 {
        return Err(WebAuthnError::Validation("curve not P-256".into()));
    }

    let x = get_bytes(-2i64).ok_or(WebAuthnError::Validation("missing x coordinate".into()))?;
    let y = get_bytes(-3i64).ok_or(WebAuthnError::Validation("missing y coordinate".into()))?;

    if x.len() != 32 || y.len() != 32 {
        return Err(WebAuthnError::Validation("invalid coordinate length".into()));
    }

    let mut encoded = Vec::with_capacity(65);
    encoded.push(0x04u8);
    encoded.extend_from_slice(&x);
    encoded.extend_from_slice(&y);

    p256::PublicKey::from_sec1_bytes(&encoded)
        .map_err(|_| WebAuthnError::Validation("invalid P-256 point".into()))
}

/// Verify a WebAuthn assertion (authentication) signature.
/// Builds `signed_data = authenticatorData + SHA256(clientDataJSON)` then
/// verifies the ECDSA P-256 signature against the stored public key.
fn verify_webauthn_assertion(
    public_key: &p256::PublicKey,
    authenticator_data: &[u8],
    client_data_json: &str,
    signature_bytes: &[u8],
) -> Result<(), WebAuthnError> {
    use p256::ecdsa::{Signature, VerifyingKey};
    use p256::ecdsa::signature::Verifier;

    let client_data_hash = Sha256::digest(client_data_json.as_bytes());
    let mut signed_data = authenticator_data.to_vec();
    signed_data.extend_from_slice(&client_data_hash);

    let verifying_key = VerifyingKey::from(public_key);
    let sig = Signature::from_slice(signature_bytes)
        .map_err(|_| WebAuthnError::Validation("invalid signature encoding".into()))?;

    verifying_key.verify(&signed_data, &sig)
        .map_err(|_| WebAuthnError::Validation("signature verification failed".into()))
}

// ─── Social Recovery handlers ────────────────────────

pub async fn upload_recovery_shares(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(shares): Json<Vec<RecoveryShare>>,
) -> Result<Json<serde_json::Value>, RecoveryError> {
    let auth = authenticate_request(&state, &headers).await
        .map_err(|_| RecoveryError::InvalidCredentials)?;

    for share in &shares {
        sqlx::query(
            "INSERT INTO recovery_shares (user_id, guardian_id, share_index, encrypted_share) \
             VALUES ($1, $2, $3, $4) \
             ON CONFLICT (user_id, guardian_id, share_index) DO UPDATE SET encrypted_share = EXCLUDED.encrypted_share"
        )
        .bind(auth.user_id)
        .bind(share.guardian_id)
        .bind(share.share_index)
        .bind(&share.encrypted_share)
        .execute(&state.db.pool)
        .await
        .map_err(|e| RecoveryError::Internal(format!("DB share insert: {e}")))?;
    }

    Ok(Json(serde_json::json!({"accepted": shares.len()})))
}

pub async fn list_recovery_shares(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<RecoveryShareResponse>>, RecoveryError> {
    let auth = authenticate_request(&state, &headers).await
        .map_err(|_| RecoveryError::InvalidCredentials)?;

    let rows = sqlx::query_as::<_, (Uuid, i32, Vec<u8>)>(
        "SELECT guardian_id, share_index, encrypted_share \
         FROM recovery_shares WHERE user_id = $1"
    )
    .bind(auth.user_id)
    .fetch_all(&state.db.pool)
    .await
    .map_err(|e| RecoveryError::Internal(format!("DB error: {e}")))?;

    Ok(Json(rows.into_iter().map(|(g, i, s)| RecoveryShareResponse {
        guardian_id: g,
        share_index: i,
        encrypted_share: s,
    }).collect()))
}

pub async fn get_recovery_share(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(guardian_id): Path<Uuid>,
) -> Result<Json<Vec<RecoveryShareResponse>>, RecoveryError> {
    let _auth = authenticate_request(&state, &headers).await
        .map_err(|_| RecoveryError::InvalidCredentials)?;

    let rows = sqlx::query_as::<_, (Uuid, i32, Vec<u8>)>(
        "SELECT user_id, share_index, encrypted_share \
         FROM recovery_shares WHERE guardian_id = $1"
    )
    .bind(guardian_id)
    .fetch_all(&state.db.pool)
    .await
    .map_err(|e| RecoveryError::Internal(format!("DB error: {e}")))?;

    Ok(Json(rows.into_iter().map(|(uid, idx, share)| RecoveryShareResponse {
        guardian_id: uid,
        share_index: idx,
        encrypted_share: share,
    }).collect()))
}

pub async fn claim_recovery(
    State(state): State<AppState>,
    Json(req): Json<ClaimRecoveryRequest>,
) -> Result<Json<LoginResponse>, RecoveryError> {
    let username = req.username.trim().to_lowercase();

    let (user_id, stored_pk, stored_seed_hash): (Uuid, Vec<u8>, Option<Vec<u8>>) = sqlx::query_as(
        "SELECT id, public_key, seed_phrase_hash FROM users WHERE username = $1"
    )
    .bind(&username)
    .fetch_optional(&state.db.pool)
    .await
    .map_err(|e| RecoveryError::Internal(format!("DB error: {e}")))?
    .ok_or(RecoveryError::InvalidCredentials)?;

    let verifying_key = VerifyingKey::from_bytes(
        &stored_pk[..32].try_into().map_err(|_| RecoveryError::InvalidCredentials)?
    ).map_err(|_| RecoveryError::InvalidCredentials)?;

    let provided_hash = &req.seed_phrase_hash;
    if provided_hash.len() != 32 || stored_seed_hash.as_ref().map_or(false, |s| s.len() != 32) {
        return Err(RecoveryError::InvalidCredentials);
    }
    if let Some(ref stored) = stored_seed_hash {
        if stored.ct_eq(provided_hash).unwrap_u8() == 0 {
            return Err(RecoveryError::InvalidCredentials);
        }
    }

    // Signed message = nonce || seed_phrase_hash
    let mut msg = req.nonce.clone();
    msg.extend_from_slice(provided_hash);

    let signature = Signature::from_slice(&req.signature)
        .map_err(|_| RecoveryError::InvalidCredentials)?;

    verifying_key.verify_strict(&msg, &signature)
        .map_err(|_| RecoveryError::InvalidCredentials)?;

    // Update public_key to new one
    sqlx::query("UPDATE users SET public_key = $1 WHERE id = $2")
        .bind(&req.new_public_key)
        .bind(user_id)
        .execute(&state.db.pool)
        .await
        .ok();

    sqlx::query("UPDATE devices SET is_active = false WHERE user_id = $1")
        .bind(user_id)
        .execute(&state.db.pool)
        .await
        .ok();

    let device_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO devices (id, user_id, name, platform, public_key_ed25519) \
         VALUES ($1, $2, 'recovered-social', 'unknown', $3)"
    )
    .bind(device_id)
    .bind(user_id)
    .bind(&req.new_public_key)
    .execute(&state.db.pool)
    .await
    .ok();

    let expires_at = chrono::Utc::now().timestamp() + state.config.token_expiry_secs;
    let token = generate_paseto(user_id, device_id, &req.new_public_key, expires_at, &state.paseto_key)
        .map_err(|e| RecoveryError::Internal(e))?;

    let token_hash = Sha256::digest(token.as_bytes()).to_vec();

    sqlx::query(
        "INSERT INTO sessions (device_id, token_hash, expires_at) VALUES ($1, $2, $3)"
    )
    .bind(device_id)
    .bind(&token_hash)
    .bind(chrono::DateTime::from_timestamp(expires_at, 0).unwrap())
    .execute(&state.db.pool)
    .await
    .ok();

    Ok(Json(LoginResponse {
        device_id,
        token,
        token_expires_at: expires_at,
    }))
}

// ─── Device listing ──────────────────────────────────

#[derive(Serialize)]
pub struct DeviceInfo {
    pub device_id: String,
    pub device_name: String,
    pub platform: String,
    pub last_active: Option<i64>,
    pub current_session: bool,
}

#[derive(Serialize)]
pub struct DeviceListResponse {
    pub devices: Vec<DeviceInfo>,
}

pub async fn list_devices(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<DeviceListResponse>, ListDevicesError> {
    let auth = authenticate_request(&state, &headers).await
        .map_err(|_| ListDevicesError::Unauthorized("Invalid token"))?;

    let rows = sqlx::query_as::<_, (Uuid, String, String, Option<chrono::DateTime<chrono::Utc>>, chrono::DateTime<chrono::Utc>)>(
        "SELECT id, name, platform, last_seen_at, created_at \
         FROM devices WHERE user_id = $1 ORDER BY created_at DESC"
    )
    .bind(auth.user_id)
    .fetch_all(&state.db.pool)
    .await
    .map_err(|e| ListDevicesError::Internal(format!("DB error: {e}")))?;

    let round_to_hour = |t: chrono::DateTime<chrono::Utc>| -> i64 {
        let ts = t.timestamp();
        (ts - (ts % 3600)) * 1000
    };

    Ok(Json(DeviceListResponse {
        devices: rows.into_iter().map(|(id, name, platform, last_seen, _created)| DeviceInfo {
            device_id: id.to_string(),
            device_name: name,
            platform,
            last_active: last_seen.map(|t| round_to_hour(t)),
            current_session: id == auth.device_id,
        }).collect(),
    }))
}

// ─── Errors ──────────────────────────────────────────

#[derive(Debug, thiserror::Error, serde::Serialize)]
pub enum RegisterError {
    #[error("Invalid username")]
    InvalidUsername,
    #[error("Username already taken")]
    UsernameTaken,
    #[error("Invalid request: {0}")]
    InvalidRequest(String),
    #[error("Internal error: {0}")]
    Internal(String),
}

impl axum::response::IntoResponse for RegisterError {
    fn into_response(self) -> axum::response::Response {
        let (status, code) = match &self {
            Self::InvalidUsername => (axum::http::StatusCode::BAD_REQUEST, "invalid_username"),
            Self::UsernameTaken => (axum::http::StatusCode::CONFLICT, "username_taken"),
            Self::InvalidRequest(_) => (axum::http::StatusCode::BAD_REQUEST, "invalid_request"),
            Self::Internal(_) => (axum::http::StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
        };
        (status, Json(ApiError { code, message: self.to_string() })).into_response()
    }
}

#[derive(Debug, thiserror::Error, serde::Serialize)]
pub enum LoginError {
    #[error("Invalid credentials")]
    InvalidCredentials,
    #[error("Internal error: {0}")]
    Internal(String),
}

impl axum::response::IntoResponse for LoginError {
    fn into_response(self) -> axum::response::Response {
        let (status, code) = match &self {
            Self::InvalidCredentials => (axum::http::StatusCode::UNAUTHORIZED, "invalid_token"),
            Self::Internal(_) => (axum::http::StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
        };
        (status, Json(ApiError { code, message: self.to_string() })).into_response()
    }
}

#[derive(Debug, thiserror::Error, serde::Serialize)]
pub enum RecoveryError {
    #[error("Invalid credentials")]
    InvalidCredentials,
    #[error("Internal error: {0}")]
    Internal(String),
}

impl axum::response::IntoResponse for RecoveryError {
    fn into_response(self) -> axum::response::Response {
        let (status, code) = match &self {
            Self::InvalidCredentials => (axum::http::StatusCode::UNAUTHORIZED, "invalid_token"),
            Self::Internal(_) => (axum::http::StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
        };
        (status, Json(ApiError { code, message: self.to_string() })).into_response()
    }
}

#[derive(Debug, thiserror::Error, serde::Serialize)]
pub enum ListDevicesError {
    #[error("Unauthorized: {0}")]
    Unauthorized(&'static str),
    #[error("Internal error: {0}")]
    Internal(String),
}

impl axum::response::IntoResponse for ListDevicesError {
    fn into_response(self) -> axum::response::Response {
        let (status, code) = match &self {
            Self::Unauthorized(_) => (axum::http::StatusCode::UNAUTHORIZED, "unauthorized"),
            Self::Internal(_) => (axum::http::StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
        };
        (status, Json(ApiError { code, message: self.to_string() })).into_response()
    }
}

#[derive(Debug, thiserror::Error, serde::Serialize)]
pub enum WebAuthnError {
    #[error("Unauthorized: {0}")]
    Unauthorized(&'static str),
    #[error("{0}")]
    Validation(String),
    #[error("Not found: {0}")]
    NotFound(String),
    #[error("Internal error: {0}")]
    Internal(String),
}

impl axum::response::IntoResponse for WebAuthnError {
    fn into_response(self) -> axum::response::Response {
        let (status, code) = match &self {
            Self::Unauthorized(_) => (axum::http::StatusCode::UNAUTHORIZED, "unauthorized"),
            Self::Validation(_) => (axum::http::StatusCode::BAD_REQUEST, "validation_error"),
            Self::NotFound(_) => (axum::http::StatusCode::NOT_FOUND, "not_found"),
            Self::Internal(_) => (axum::http::StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
        };
        (status, Json(ApiError { code, message: self.to_string() })).into_response()
    }
}

// ─── Auth helpers ────────────────────────────────────

#[derive(Debug, Clone)]
pub struct AuthenticatedUser {
    pub user_id: Uuid,
    pub device_id: Uuid,
}

pub fn extract_bearer_token<'a>(headers: &'a HeaderMap) -> Result<&'a str, Unauthorized> {
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .ok_or(Unauthorized("Missing Authorization header"))?;
    auth.strip_prefix("Bearer ")
        .ok_or(Unauthorized("Invalid Authorization format"))
}

pub async fn resolve_token(
    pool: &sqlx::PgPool,
    cache: &Cache,
    token: &str,
    paseto_key: &[u8; 32],
) -> Result<AuthenticatedUser, Unauthorized> {
    if let Some(cached) = cache.resolve_cached(token).await {
        return Ok(cached);
    }

    let (user_id, device_id) = verify_paseto(token, paseto_key)
        .map_err(|_| Unauthorized("Invalid or expired token"))?;

    let valid: Option<bool> = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM sessions WHERE device_id = $1 AND expires_at > NOW())"
    )
    .bind(device_id)
    .fetch_one(pool)
    .await
    .map_err(|_| Unauthorized("DB error"))?;
    let valid = valid.unwrap_or(false);

    if !valid {
        return Err(Unauthorized("Session expired or revoked"));
    }

    let user = AuthenticatedUser { user_id, device_id };
    cache.cache_session(token, &user, 300).await;
    Ok(user)
}

pub async fn authenticate_request(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<AuthenticatedUser, Unauthorized> {
    let token = extract_bearer_token(headers)?;
    let user = resolve_token(&state.db.pool, &state.cache, token, &state.paseto_key).await?;
    if state.rate_limiters.per_user.check_key(&user.user_id.to_string()).is_err() {
        return Err(Unauthorized("Rate limited"));
    }
    Ok(user)
}

// ─── Social Recovery ─────────────────────────────────

#[derive(Deserialize)]
pub struct SocialRecoverRequest {
    pub username: String,
    pub recovery_shares: Vec<RecoveryShareEntry>,
    pub seed_phrase_hash: Vec<u8>,
    pub new_public_key: Vec<u8>,
    pub device_name: String,
    pub device_platform: String,
}

#[derive(Deserialize)]
pub struct RecoveryShareEntry {
    pub share: String,
    pub from_contact: String,
}

pub async fn social_recover(
    State(state): State<AppState>,
    Json(req): Json<SocialRecoverRequest>,
) -> Result<Json<RecoverResponse>, RecoveryError> {
    let username = req.username.trim().to_lowercase();

    let (user_id, stored_hash): (Uuid, Option<Vec<u8>>) = sqlx::query_as(
        "SELECT id, seed_phrase_hash FROM users WHERE username = $1"
    )
    .bind(&username)
    .fetch_optional(&state.db.pool)
    .await
    .map_err(|e| RecoveryError::Internal(format!("DB error: {e}")))?
    .ok_or(RecoveryError::InvalidCredentials)?;

    let shares: Vec<Share> = req.recovery_shares.iter()
        .filter_map(|entry| {
            let bytes = hex::decode(&entry.share).ok()?;
            if bytes.len() < 64 { return None; }
            let id_bytes: [u8; 32] = bytes[..32].try_into().ok()?;
            let id = Scalar::from_bytes_le(&id_bytes);
            let value: Vec<Scalar> = bytes[32..].chunks(32)
                .filter(|c| c.len() == 32)
                .map(|c| {
                    let mut buf = [0u8; 32];
                    buf.copy_from_slice(c);
                    Scalar::from_bytes_le(&buf)
                })
                .collect();
            if value.is_empty() { return None; }
            Some(Share { id, value })
        })
        .collect();

    if shares.len() < 2 {
        return Err(RecoveryError::InvalidCredentials);
    }

    let recovered = reconstruct_secret(&shares)
        .ok_or(RecoveryError::Internal("Failed to reconstruct secret from shares".into()))?;
    let recovered_hash = Sha256::digest(&recovered).to_vec();

    let hash_match = match stored_hash {
        Some(ref stored) if stored.len() == 32 => {
            recovered_hash.ct_eq(stored).unwrap_u8() == 1
        }
        _ => false,
    };
    if !hash_match {
        return Err(RecoveryError::InvalidCredentials);
    }

    if req.seed_phrase_hash.len() == 32 {
        let _ = recovered_hash.ct_eq(&req.seed_phrase_hash);
    }

    // Verify at least 2 valid shares exist in DB for this user
    let stored_shares: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM recovery_shares WHERE user_id = $1"
    )
    .bind(user_id)
    .fetch_one(&state.db.pool)
    .await
    .map_err(|e| RecoveryError::Internal(format!("DB error: {e}")))?;
    if stored_shares < 2 {
        return Err(RecoveryError::InvalidCredentials);
    }

    let revoked: Vec<String> = sqlx::query_scalar(
        "SELECT id::text FROM devices WHERE user_id = $1 AND is_active = true"
    )
    .bind(user_id)
    .fetch_all(&state.db.pool)
    .await
    .unwrap_or_default();

    // Audit log
    tracing::info!(
        action = "social_recovery_initiated",
        user_id = %user_id,
        device_count = revoked.len(),
        provided_shares = req.recovery_shares.len(),
    );

    sqlx::query("UPDATE devices SET is_active = false WHERE user_id = $1")
        .bind(user_id)
        .execute(&state.db.pool)
        .await
        .ok();

    sqlx::query("UPDATE users SET public_key = $1 WHERE id = $2")
        .bind(&req.new_public_key)
        .bind(user_id)
        .execute(&state.db.pool)
        .await
        .ok();

    let device_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO devices (id, user_id, name, platform, public_key_ed25519) \
         VALUES ($1, $2, $3, $4, $5)"
    )
    .bind(device_id)
    .bind(user_id)
    .bind(&req.device_name)
    .bind(&req.device_platform)
    .bind(&req.new_public_key)
    .execute(&state.db.pool)
    .await
    .ok();

    let expires_at = chrono::Utc::now().timestamp() + state.config.token_expiry_secs;
    let token = generate_paseto(user_id, device_id, &req.new_public_key, expires_at, &state.paseto_key)
        .map_err(|e| RecoveryError::Internal(e))?;

    let token_hash = Sha256::digest(token.as_bytes()).to_vec();

    sqlx::query(
        "INSERT INTO sessions (device_id, token_hash, expires_at) VALUES ($1, $2, $3)"
    )
    .bind(device_id)
    .bind(&token_hash)
    .bind(chrono::DateTime::from_timestamp(expires_at, 0).unwrap())
    .execute(&state.db.pool)
    .await
    .ok();

    Ok(Json(RecoverResponse {
        device_id,
        token,
        token_expires_at: expires_at,
        revoked_devices: revoked,
    }))
}

// ─── Device Management ────────────────────────────────

#[derive(Deserialize)]
pub struct DeviceRegisterRequest {
    pub push_token: String,
    pub platform: String,
    pub app_version: String,
    // §2c: Device IK chain — device_ik signed by account_ik
    pub device_ik: Option<Vec<u8>>,
    pub device_ik_signature: Option<Vec<u8>>,
}

#[derive(Serialize)]
pub struct DeviceRegisterResponse {
    pub success: bool,
}

pub async fn register_device(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<DeviceRegisterRequest>,
) -> Result<Json<DeviceRegisterResponse>, ListDevicesError> {
    let auth = authenticate_request(&state, &headers).await
        .map_err(|_| ListDevicesError::Unauthorized("Invalid token"))?;

    // §2c: If device_ik provided, verify it's signed by account_ik
    if let (Some(ref device_ik), Some(ref signature)) = (req.device_ik, req.device_ik_signature) {
        if device_ik.len() == 32 && signature.len() == 64 {
            let account_pk: Option<Vec<u8>> = sqlx::query_scalar(
                "SELECT public_key FROM users WHERE id = $1"
            )
            .bind(auth.user_id)
            .fetch_optional(&state.db.pool)
            .await
            .map_err(|e| ListDevicesError::Internal(format!("DB error: {e}")))?;

            if let Some(ref pk_bytes) = account_pk {
                if pk_bytes.len() >= 32 {
                    let vk = ed25519_dalek::VerifyingKey::from_bytes(
                        &pk_bytes[..32].try_into().unwrap()
                    ).ok();
                    let sig = ed25519_dalek::Signature::from_slice(signature).ok();
                    let msg = [b"lumina-device-binding", device_ik.as_slice()].concat();
                    if let (Some(vk), Some(sig)) = (vk, sig) {
                        if vk.verify_strict(&msg, &sig).is_ok() {
                            sqlx::query(
                                "UPDATE devices SET push_token = $1, app_version = $2, \
                                 device_ik = $3, device_ik_signature = $4 WHERE id = $5"
                            )
                            .bind(&req.push_token)
                            .bind(&req.app_version)
                            .bind(device_ik)
                            .bind(signature)
                            .bind(auth.device_id)
                            .execute(&state.db.pool)
                            .await
                            .map_err(|e| ListDevicesError::Internal(format!("DB error: {e}")))?;

                            return Ok(Json(DeviceRegisterResponse { success: true }));
                        }
                    }
                }
            }
        }
    }

    // Fallback: store push token without device_ik chain
    sqlx::query(
        "UPDATE devices SET push_token = $1, app_version = $2 WHERE id = $3"
    )
    .bind(&req.push_token)
    .bind(&req.app_version)
    .bind(auth.device_id)
    .execute(&state.db.pool)
    .await
    .map_err(|e| ListDevicesError::Internal(format!("DB error: {e}")))?;

    Ok(Json(DeviceRegisterResponse { success: true }))
}

#[derive(Serialize)]
pub struct DeviceRevokeResponse {
    pub revoked: bool,
}

pub async fn revoke_device(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(device_id): Path<Uuid>,
) -> Result<Json<DeviceRevokeResponse>, ListDevicesError> {
    let auth = authenticate_request(&state, &headers).await
        .map_err(|_| ListDevicesError::Unauthorized("Invalid token"))?;

    sqlx::query("UPDATE devices SET is_active = false, revoked_at = NOW() WHERE id = $1 AND user_id = $2")
        .bind(device_id)
        .bind(auth.user_id)
        .execute(&state.db.pool)
        .await
        .map_err(|e| ListDevicesError::Internal(format!("DB error: {e}")))?;

    // §2c: Send push notification to revoked device and mark notified
    crate::push_relay::send_push_notification(
        &state, device_id, -1, Some("device_revoked"), None,
    ).await;

    sqlx::query("UPDATE devices SET revocation_notified = true WHERE id = $1")
        .bind(device_id)
        .execute(&state.db.pool)
        .await
        .ok();

    tracing::info!(
        action = "device_revoked",
        user_id = %auth.user_id,
        device_id = %device_id,
    );

    Ok(Json(DeviceRevokeResponse { revoked: true }))
}

// ─── Revocation Certificate (§2a) ─────────────────────────

#[derive(Deserialize)]
pub struct StoreRevocationCertRequest {
    pub old_public_key: Vec<u8>,
    pub new_public_key: Vec<u8>,
    pub certificate: Vec<u8>,
}

#[derive(Serialize)]
pub struct StoreRevocationCertResponse {
    pub stored: bool,
}

pub async fn store_revocation_cert(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<StoreRevocationCertRequest>,
) -> Result<Json<StoreRevocationCertResponse>, ListDevicesError> {
    let auth = authenticate_request(&state, &headers).await
        .map_err(|_| ListDevicesError::Unauthorized("Invalid token"))?;

    sqlx::query(
        "INSERT INTO revocation_certificates (user_id, old_public_key, new_public_key, certificate) \
         VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING"
    )
    .bind(auth.user_id)
    .bind(&req.old_public_key)
    .bind(&req.new_public_key)
    .bind(&req.certificate)
    .execute(&state.db.pool)
    .await
    .map_err(|e| ListDevicesError::Internal(format!("DB error: {e}")))?;

    tracing::info!(
        action = "revocation_cert_stored",
        user_id = %auth.user_id,
    );

    Ok(Json(StoreRevocationCertResponse { stored: true }))
}

#[derive(Serialize)]
pub struct RevocationCertInfo {
    pub old_public_key: Vec<u8>,
    pub new_public_key: Vec<u8>,
    pub certificate: Vec<u8>,
    pub created_at: i64,
}

pub async fn get_revocation_cert(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Option<RevocationCertInfo>>, ListDevicesError> {
    let auth = authenticate_request(&state, &headers).await
        .map_err(|_| ListDevicesError::Unauthorized("Invalid token"))?;

    let row: Option<(Vec<u8>, Vec<u8>, Vec<u8>, chrono::DateTime<chrono::Utc>)> = sqlx::query_as(
        "SELECT old_public_key, new_public_key, certificate, created_at \
         FROM revocation_certificates WHERE user_id = $1 ORDER BY created_at DESC LIMIT 1"
    )
    .bind(auth.user_id)
    .fetch_optional(&state.db.pool)
    .await
    .map_err(|e| ListDevicesError::Internal(format!("DB error: {e}")))?;

    Ok(Json(row.map(|(old, new, cert, ts)| RevocationCertInfo {
        old_public_key: old,
        new_public_key: new,
        certificate: cert,
        created_at: ts.timestamp_millis(),
    })))
}

// ─── User Lookup ─────────────────────────────────────────

#[derive(Serialize)]
pub struct ResolveUserResponse {
    pub user_id: Uuid,
    pub public_key: Vec<u8>,
    pub username: String,
    pub created_at: i64,
}

pub async fn resolve_user(
    State(state): State<crate::AppState>,
    Path(username): Path<String>,
) -> axum::response::Response {
    let row = sqlx::query_as::<_, (Uuid, Vec<u8>, chrono::DateTime<chrono::Utc>)>(
        "SELECT id, public_key, created_at FROM users WHERE username = $1"
    )
    .bind(&username)
    .fetch_optional(&state.db.pool)
    .await;

    match row {
        Ok(Some((user_id, public_key, created_at))) => {
            let resp = ResolveUserResponse {
                user_id,
                public_key,
                username,
                created_at: created_at.timestamp_millis(),
            };
            axum::Json(resp).into_response()
        }
        Ok(None) => crate::error_response(
            "USER_NOT_FOUND",
            format!("User '{username}' not found"),
            axum::http::StatusCode::NOT_FOUND,
        ),
        Err(e) => crate::error_response(
            "INTERNAL",
            format!("DB error: {e}"),
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
        ),
    }
}

// ─── User Contacts (§1a) ─────────────────────────────────

#[derive(Deserialize)]
pub struct AddContactRequest {
    pub contact_user_id: Uuid,
    pub display_name: Option<String>,
}

#[derive(Serialize)]
pub struct AddContactResponse {
    pub added: bool,
}

pub async fn add_contact(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AddContactRequest>,
) -> Result<Json<AddContactResponse>, ContactError> {
    let auth = authenticate_request(&state, &headers).await
        .map_err(|_| ContactError::Unauthorized("Invalid token"))?;

    if auth.user_id == req.contact_user_id {
        return Err(ContactError::Validation("cannot add self as contact".into()));
    }

    sqlx::query(
        "INSERT INTO user_contacts (user_id, contact_user_id, display_name) \
         VALUES ($1, $2, $3) ON CONFLICT (user_id, contact_user_id) DO UPDATE SET display_name = EXCLUDED.display_name"
    )
    .bind(auth.user_id)
    .bind(req.contact_user_id)
    .bind(&req.display_name)
    .execute(&state.db.pool)
    .await
    .map_err(|e| ContactError::Internal(format!("DB error: {e}")))?;

    Ok(Json(AddContactResponse { added: true }))
}

#[derive(Serialize)]
pub struct ContactInfo {
    pub user_id: Uuid,
    pub display_name: Option<String>,
    pub added_at: i64,
    pub is_favorite: bool,
    public_key: Option<Vec<u8>>,
}

pub async fn list_contacts(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<ContactInfo>>, ListDevicesError> {
    let auth = authenticate_request(&state, &headers).await
        .map_err(|_| ListDevicesError::Unauthorized("Invalid token"))?;

    let rows = sqlx::query_as::<_, (Uuid, Option<String>, chrono::DateTime<chrono::Utc>, bool, Option<Vec<u8>>)>(
        "SELECT uc.contact_user_id, uc.display_name, uc.added_at, uc.is_favorite, u.public_key \
         FROM user_contacts uc \
         LEFT JOIN users u ON u.id = uc.contact_user_id \
         WHERE uc.user_id = $1 ORDER BY uc.added_at DESC"
    )
    .bind(auth.user_id)
    .fetch_all(&state.db.pool)
    .await
    .map_err(|e| ListDevicesError::Internal(format!("DB error: {e}")))?;

    Ok(Json(rows.into_iter().map(|(uid, name, added, fav, pk)| ContactInfo {
        user_id: uid,
        display_name: name,
        added_at: added.timestamp_millis(),
        is_favorite: fav,
        public_key: pk,
    }).collect()))
}

pub async fn remove_contact(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(contact_id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ListDevicesError> {
    let auth = authenticate_request(&state, &headers).await
        .map_err(|_| ListDevicesError::Unauthorized("Invalid token"))?;

    sqlx::query("DELETE FROM user_contacts WHERE user_id = $1 AND contact_user_id = $2")
        .bind(auth.user_id)
        .bind(contact_id)
        .execute(&state.db.pool)
        .await
        .ok();

    Ok(Json(serde_json::json!({"removed": true})))
}

#[derive(Debug, thiserror::Error, serde::Serialize)]
pub enum ContactError {
    #[error("Unauthorized: {0}")]
    Unauthorized(&'static str),
    #[error("{0}")]
    Validation(String),
    #[error("Internal error: {0}")]
    Internal(String),
}

impl axum::response::IntoResponse for ContactError {
    fn into_response(self) -> axum::response::Response {
        let (status, code) = match &self {
            Self::Unauthorized(_) => (axum::http::StatusCode::UNAUTHORIZED, "unauthorized"),
            Self::Validation(_) => (axum::http::StatusCode::BAD_REQUEST, "validation_error"),
            Self::Internal(_) => (axum::http::StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
        };
        (status, Json(ApiError { code, message: self.to_string() })).into_response()
    }
}

#[derive(Debug)]
pub struct Unauthorized(pub &'static str);

impl axum::response::IntoResponse for Unauthorized {
    fn into_response(self) -> axum::response::Response {
        (axum::http::StatusCode::UNAUTHORIZED, Json(ApiError { code: "unauthorized", message: self.0.into() })).into_response()
    }
}
