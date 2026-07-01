use axum::{
    extract::{Path, State},
    Json,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::auth::Unauthorized;
use crate::ApiError;
use crate::AppState;

#[derive(Deserialize)]
pub struct UploadKeyBundleRequest {
    pub identity_key: Vec<u8>,
    pub signed_pre_key: SignedPreKeyData,
    pub one_time_pre_keys: Vec<OneTimePreKeyData>,
}

#[derive(Serialize, Deserialize)]
pub struct SignedPreKeyData {
    pub public_key: Vec<u8>,
    pub signature: Vec<u8>,
    pub key_id: u32,
    pub created_at: i64,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct OneTimePreKeyData {
    pub public_key: Vec<u8>,
    pub key_id: u32,
}

#[derive(Serialize)]
pub struct UploadKeyBundleResponse {
    pub accepted: u32,
    pub remaining_otpk_slots: u32,
}

#[derive(Serialize)]
pub struct KeyBundleResponse {
    pub identity_key: Vec<u8>,
    pub signed_pre_key: SignedPreKeyData,
    pub one_time_pre_key: Option<OneTimePreKeyData>,
    pub key_id: u32,
}

#[derive(Serialize)]
pub struct OtpkStatusResponse {
    pub total: i64,
    pub threshold: i64,
    pub needs_top_up: bool,
}

#[derive(Deserialize)]
pub struct TopUpOtpkRequest {
    pub one_time_pre_keys: Vec<OneTimePreKeyData>,
}

#[derive(Serialize)]
pub struct TopUpOtpkResponse {
    pub total: i64,
    pub threshold: i64,
    pub needs_top_up: bool,
}

pub async fn upload_key_bundle(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(req): Json<UploadKeyBundleRequest>,
) -> Result<Json<UploadKeyBundleResponse>, KeyError> {
    let token = crate::auth::extract_bearer_token(&headers)?;
    let user = crate::auth::resolve_token(&state.db.pool, state.cache.as_ref(), token, &state.paseto_key).await?;

    if req.identity_key.len() != 32 {
        return Err(KeyError::Validation("identity_key must be 32 bytes".into()));
    }
    if req.signed_pre_key.public_key.len() != 32 {
        return Err(KeyError::Validation("signed_pre_key public_key must be 32 bytes".into()));
    }
    if req.signed_pre_key.signature.len() != 64 {
        return Err(KeyError::Validation("signed_pre_key signature must be 64 bytes".into()));
    }

    // §2c: Verify SPK signature chain — SPK signed by device_ik (or account_ik)
    let device_key: Vec<u8> = sqlx::query_scalar(
        "SELECT COALESCE(device_ik, public_key_ed25519) FROM devices WHERE id = $1"
    )
    .bind(user.device_id)
    .fetch_optional(&state.db.pool)
    .await
    .map_err(|e| KeyError::Internal(format!("DB error: {e}")))?
    .ok_or(KeyError::Validation("device not found".into()))?;

    if device_key.len() == 32 {
        let vk = ed25519_dalek::VerifyingKey::from_bytes(
            &device_key[..32].try_into().unwrap()
        ).map_err(|_| KeyError::Validation("invalid device key".into()))?;

        let sig = ed25519_dalek::Signature::from_slice(&req.signed_pre_key.signature)
            .map_err(|_| KeyError::Validation("invalid SPK signature format".into()))?;

        let spk_msg = [b"lumina-spk-v1", req.signed_pre_key.public_key.as_slice(),
                       &req.signed_pre_key.key_id.to_be_bytes(),
                       &req.signed_pre_key.created_at.to_be_bytes()].concat();

        if vk.verify_strict(&spk_msg, &sig).is_err() {
            return Err(KeyError::Validation("SPK signature not valid for device identity key".into()));
        }
    }

    // §2d: Track key upload time
    let _ = sqlx::query("UPDATE devices SET last_key_upload_at = NOW() WHERE id = $1")
        .bind(user.device_id)
        .execute(&state.db.pool).await;

    let expires_at = chrono::Utc::now() + chrono::Duration::days(7);

    // Deactivate old signed pre-key, but keep 1 previous for in-flight messages
    sqlx::query(
        "UPDATE signed_pre_keys SET status = 'previous' \
         WHERE user_id = $1 AND device_id = $2 AND status = 'current' \
         AND id NOT IN ( \
             SELECT id FROM signed_pre_keys \
             WHERE user_id = $1 AND device_id = $2 \
             ORDER BY created_at DESC LIMIT 1 \
         )"
    )
    .bind(user.user_id)
    .bind(user.device_id)
    .execute(&state.db.pool)
    .await
    .map_err(|e| KeyError::Internal(format!("Failed to deactivate old SPKs: {e}")))?;

    // Insert new signed pre-key
    sqlx::query(
        "INSERT INTO signed_pre_keys (user_id, device_id, public_key, signature, key_type, expires_at, status) \
         VALUES ($1, $2, $3, $4, 'curve25519', $5, 'current')"
    )
    .bind(user.user_id)
    .bind(user.device_id)
    .bind(&req.signed_pre_key.public_key)
    .bind(&req.signed_pre_key.signature)
    .bind(expires_at)
    .execute(&state.db.pool)
    .await
    .map_err(|e| KeyError::Internal(format!("Failed to insert SPK: {e}")))?;

    // Insert one-time pre-keys
    let mut accepted = 0u32;
    for otpk in &req.one_time_pre_keys {
        if otpk.public_key.len() != 32 {
            continue;
        }
        match sqlx::query(
            "INSERT INTO one_time_pre_keys (user_id, device_id, key_id, public_key, key_type, expires_at) \
             VALUES ($1, $2, $3, $4, 'curve25519', $5) \
             ON CONFLICT (user_id, device_id, key_id) DO NOTHING"
        )
        .bind(user.user_id)
        .bind(user.device_id)
        .bind(otpk.key_id as i32)
        .bind(&otpk.public_key)
        .bind(expires_at)
        .execute(&state.db.pool)
        .await
        {
            Ok(r) => accepted += r.rows_affected() as u32,
            Err(e) => {
                tracing::warn!("Failed to insert OTPK {}: {e}", otpk.key_id);
            }
        }
    }

    let remaining: i64 = 100i64.saturating_sub(
        sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM one_time_pre_keys \
             WHERE user_id = $1 AND device_id = $2 AND is_used = false"
        )
        .bind(user.user_id)
        .bind(user.device_id)
        .fetch_one(&state.db.pool)
        .await
        .unwrap_or(0)
    );

    Ok(Json(UploadKeyBundleResponse {
        accepted,
        remaining_otpk_slots: remaining as u32,
    }))
}

pub async fn get_key_bundle(
    State(state): State<AppState>,
    Path(user_id): Path<Uuid>,
) -> Result<Json<KeyBundleResponse>, KeyError> {
    // Fetch identity key
    let user: (Vec<u8>,) = sqlx::query_as(
        "SELECT public_key FROM users WHERE id = $1"
    )
    .bind(user_id)
    .fetch_optional(&state.db.pool)
    .await
    .map_err(|e| KeyError::Internal(format!("DB error: {e}")))?
    .ok_or(KeyError::NotFound("User not found".into()))?;

    let identity_key = user.0;

    // Fetch current signed pre-key (any device)
    let spk: (Vec<u8>, Vec<u8>, Option<Uuid>) = sqlx::query_as(
        "SELECT public_key, signature, device_id \
         FROM signed_pre_keys \
         WHERE user_id = $1 AND status = 'current' \
         ORDER BY created_at DESC LIMIT 1"
    )
    .bind(user_id)
    .fetch_optional(&state.db.pool)
    .await
    .map_err(|e| KeyError::Internal(format!("DB error: {e}")))?
    .ok_or(KeyError::NotFound("No signed pre-key found".into()))?;

    let (spk_pub, spk_sig, _spk_device_id) = spk;

    // Atomically fetch and consume one unused OTPK
    let otpk: Option<(i32, Vec<u8>, Uuid)> = sqlx::query_as(
        "UPDATE one_time_pre_keys \
         SET is_used = true \
         WHERE id = ( \
             SELECT id FROM one_time_pre_keys \
             WHERE user_id = $1 AND is_used = false \
             ORDER BY created_at ASC LIMIT 1 \
             FOR UPDATE SKIP LOCKED \
         ) \
         RETURNING key_id, public_key, device_id"
    )
    .bind(user_id)
    .fetch_optional(&state.db.pool)
    .await
    .map_err(|e| KeyError::Internal(format!("Failed to consume OTPK: {e}")))?;

    let bundle = KeyBundleResponse {
        identity_key,
        signed_pre_key: SignedPreKeyData {
            public_key: spk_pub,
            signature: spk_sig,
            key_id: 1,
            created_at: chrono::Utc::now().timestamp(),
        },
        one_time_pre_key: otpk.as_ref().map(|(kid, pk, _)| OneTimePreKeyData {
            public_key: pk.clone(),
            key_id: *kid as u32,
        }),
        key_id: otpk.as_ref().map(|(kid, _, _)| *kid as u32).unwrap_or(0),
    };

    Ok(Json(bundle))
}

pub async fn otpk_status(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
) -> Result<Json<OtpkStatusResponse>, KeyError> {
    let token = crate::auth::extract_bearer_token(&headers)?;
    let user = crate::auth::resolve_token(&state.db.pool, state.cache.as_ref(), token, &state.paseto_key).await?;

    let total: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM one_time_pre_keys \
         WHERE user_id = $1 AND device_id = $2 AND is_used = false"
    )
    .bind(user.user_id)
    .bind(user.device_id)
    .fetch_one(&state.db.pool)
    .await
    .map_err(|e| KeyError::Internal(format!("DB error: {e}")))?;

    let threshold: i64 = 10;
    Ok(Json(OtpkStatusResponse {
        total,
        threshold,
        needs_top_up: total < threshold,
    }))
}

pub async fn top_up_otpk(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(req): Json<TopUpOtpkRequest>,
) -> Result<Json<TopUpOtpkResponse>, KeyError> {
    let token = crate::auth::extract_bearer_token(&headers)?;
    let user = crate::auth::resolve_token(&state.db.pool, state.cache.as_ref(), token, &state.paseto_key).await?;

    let expires_at = chrono::Utc::now() + chrono::Duration::days(30);

    for otpk in &req.one_time_pre_keys {
        if otpk.public_key.len() != 32 {
            continue;
        }
        sqlx::query(
            "INSERT INTO one_time_pre_keys (user_id, device_id, key_id, public_key, key_type, expires_at) \
             VALUES ($1, $2, $3, $4, 'curve25519', $5) \
             ON CONFLICT (user_id, device_id, key_id) DO NOTHING"
        )
        .bind(user.user_id)
        .bind(user.device_id)
        .bind(otpk.key_id as i32)
        .bind(&otpk.public_key)
        .bind(expires_at)
        .execute(&state.db.pool)
        .await
        .ok();
    }

    let total: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM one_time_pre_keys \
         WHERE user_id = $1 AND device_id = $2 AND is_used = false"
    )
    .bind(user.user_id)
    .bind(user.device_id)
    .fetch_one(&state.db.pool)
    .await
    .map_err(|e| KeyError::Internal(format!("DB error: {e}")))?;

    let threshold: i64 = 10;
    Ok(Json(TopUpOtpkResponse {
        total,
        threshold,
        needs_top_up: total < threshold,
    }))
}

// ─── Errors ─────────────────────────────────────────────

#[derive(Debug, thiserror::Error, serde::Serialize)]
pub enum KeyError {
    #[error("Unauthorized: {0}")]
    Unauthorized(String),
    #[error("Validation error: {0}")]
    Validation(String),
    #[error("Not found: {0}")]
    NotFound(String),
    #[error("Internal error: {0}")]
    Internal(String),
}

impl axum::response::IntoResponse for KeyError {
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

impl From<Unauthorized> for KeyError {
    fn from(e: Unauthorized) -> Self {
        Self::Unauthorized(e.0.to_string())
    }
}

/// Delete all pre-keys for a device (PROTOCOL.md §2.3).
pub async fn delete_device_keys(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Path(device_id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, KeyError> {
    let auth = crate::auth::authenticate_request(&state, &headers)
        .await
        .map_err(|_| KeyError::Unauthorized("invalid_token".into()))?;

    // Verify the device belongs to the authenticated user
    sqlx::query_scalar::<_, Uuid>(
        "SELECT id FROM devices WHERE id = $1 AND user_id = $2 AND is_active = true"
    )
    .bind(device_id)
    .bind(auth.user_id)
    .fetch_optional(&state.db.pool)
    .await
    .map_err(|e| KeyError::Internal(format!("DB error: {e}")))?
    .ok_or(KeyError::NotFound("device not found".into()))?;

    sqlx::query("DELETE FROM signed_pre_keys WHERE device_id = $1")
        .bind(device_id)
        .execute(&state.db.pool)
        .await
        .map_err(|e| KeyError::Internal(format!("DB error: {e}")))?;

    sqlx::query("UPDATE one_time_pre_keys SET is_used = true WHERE device_id = $1")
        .bind(device_id)
        .execute(&state.db.pool)
        .await
        .map_err(|e| KeyError::Internal(format!("DB error: {e}")))?;

    Ok(Json(serde_json::json!({"deleted": true})))
}
