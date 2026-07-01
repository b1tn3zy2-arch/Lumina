use axum::{extract::{Path, State}, http::HeaderMap, Json};
use redis::AsyncCommands;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::ApiError;
use crate::AppState;

// ─── Privacy Settings (§8c) ──────────────────────────────

#[derive(Serialize, Deserialize, Clone)]
#[serde(rename_all = "snake_case")]
pub enum Visibility {
    Everybody,
    MyContacts,
    Nobody,
}

impl Visibility {
    fn from_str(s: &str) -> Option<Self> {
        match s {
            "everybody" => Some(Visibility::Everybody),
            "my_contacts" => Some(Visibility::MyContacts),
            "nobody" => Some(Visibility::Nobody),
            _ => None,
        }
    }
}

#[derive(Serialize, Deserialize)]
pub struct PrivacySettings {
    pub online_status_visibility: String,
    pub read_receipts: bool,
    pub typing_indicator: bool,
    pub profile_photo_visibility: String,
}

#[derive(Deserialize)]
pub struct UpdatePrivacyRequest {
    #[serde(default)]
    pub online_status_visibility: Option<String>,
    #[serde(default)]
    pub read_receipts: Option<bool>,
    #[serde(default)]
    pub typing_indicator: Option<bool>,
    #[serde(default)]
    pub profile_photo_visibility: Option<String>,
}

#[derive(Serialize)]
pub struct PrivacyResponse {
    pub settings: PrivacySettings,
}

pub async fn get_privacy_settings(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<PrivacyResponse>, SettingsError> {
    let auth = crate::auth::authenticate_request(&state, &headers)
        .await
        .map_err(|_| SettingsError::Unauthorized("Invalid token"))?;

    let row: Option<(String, bool, bool, String)> = sqlx::query_as(
        "SELECT online_status_visibility, read_receipts, typing_indicator, profile_photo_visibility \
         FROM user_privacy_settings WHERE user_id = $1"
    )
    .bind(auth.user_id)
    .fetch_optional(&state.db.pool)
    .await
    .map_err(|e| SettingsError::Internal(format!("DB error: {e}")))?;

    let settings = match row {
        Some((osv, rr, ti, ppv)) => PrivacySettings {
            online_status_visibility: osv,
            read_receipts: rr,
            typing_indicator: ti,
            profile_photo_visibility: ppv,
        },
        None => PrivacySettings {
            online_status_visibility: "everybody".into(),
            read_receipts: true,
            typing_indicator: true,
            profile_photo_visibility: "everybody".into(),
        },
    };

    Ok(Json(PrivacyResponse { settings }))
}

pub async fn update_privacy_settings(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<UpdatePrivacyRequest>,
) -> Result<Json<PrivacyResponse>, SettingsError> {
    let auth = crate::auth::authenticate_request(&state, &headers)
        .await
        .map_err(|_| SettingsError::Unauthorized("Invalid token"))?;

    // Validate visibility values
    if let Some(ref v) = req.online_status_visibility {
        if Visibility::from_str(v).is_none() {
            return Err(SettingsError::Validation(format!(
                "invalid online_status_visibility: {v}"
            )));
        }
    }
    if let Some(ref v) = req.profile_photo_visibility {
        if Visibility::from_str(v).is_none() {
            return Err(SettingsError::Validation(format!(
                "invalid profile_photo_visibility: {v}"
            )));
        }
    }

    let current: Option<(String, bool, bool, String)> = sqlx::query_as(
        "SELECT online_status_visibility, read_receipts, typing_indicator, profile_photo_visibility \
         FROM user_privacy_settings WHERE user_id = $1"
    )
    .bind(auth.user_id)
    .fetch_optional(&state.db.pool)
    .await
    .map_err(|e| SettingsError::Internal(format!("DB error: {e}")))?;

    let (osv, rr, ti, ppv) = current.unwrap_or_default();

    let new_osv = req.online_status_visibility.unwrap_or(osv);
    let new_rr = req.read_receipts.unwrap_or(rr);
    let new_ti = req.typing_indicator.unwrap_or(ti);
    let new_ppv = req.profile_photo_visibility.unwrap_or(ppv);

    sqlx::query(
        "INSERT INTO user_privacy_settings (user_id, online_status_visibility, read_receipts, \
         typing_indicator, profile_photo_visibility, updated_at) \
         VALUES ($1, $2, $3, $4, $5, NOW()) \
         ON CONFLICT (user_id) DO UPDATE SET \
         online_status_visibility = EXCLUDED.online_status_visibility, \
         read_receipts = EXCLUDED.read_receipts, \
         typing_indicator = EXCLUDED.typing_indicator, \
         profile_photo_visibility = EXCLUDED.profile_photo_visibility, \
         updated_at = NOW()"
    )
    .bind(auth.user_id)
    .bind(&new_osv)
    .bind(new_rr)
    .bind(new_ti)
    .bind(&new_ppv)
    .execute(&state.db.pool)
    .await
    .map_err(|e| SettingsError::Internal(format!("DB upsert error: {e}")))?;

    Ok(Json(PrivacyResponse {
        settings: PrivacySettings {
            online_status_visibility: new_osv,
            read_receipts: new_rr,
            typing_indicator: new_ti,
            profile_photo_visibility: new_ppv,
        },
    }))
}

// ─── Focus Mode (§8b) ────────────────────────────────────

#[derive(Serialize, Deserialize)]
pub struct FocusModeStatus {
    pub is_active: bool,
    pub started_at: Option<i64>,
    pub duration_minutes: i32,
    pub allow_urgent: bool,
    pub expires_at: Option<i64>,
}

#[derive(Deserialize)]
pub struct UpdateFocusModeRequest {
    pub is_active: bool,
    #[serde(default)]
    pub duration_minutes: i32,
    #[serde(default = "default_allow_urgent")]
    pub allow_urgent: bool,
}

fn default_allow_urgent() -> bool { true }

#[derive(Serialize)]
pub struct FocusModeResponse {
    pub focus_mode: FocusModeStatus,
}

pub async fn get_focus_mode(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<FocusModeResponse>, SettingsError> {
    let auth = crate::auth::authenticate_request(&state, &headers)
        .await
        .map_err(|_| SettingsError::Unauthorized("Invalid token"))?;

    let row: Option<(bool, Option<chrono::DateTime<chrono::Utc>>, i32, bool, Option<chrono::DateTime<chrono::Utc>>)> =
        sqlx::query_as(
            "SELECT is_active, started_at, duration_minutes, allow_urgent, expires_at \
             FROM user_focus_mode WHERE user_id = $1"
        )
        .bind(auth.user_id)
        .fetch_optional(&state.db.pool)
        .await
        .map_err(|e| SettingsError::Internal(format!("DB error: {e}")))?;

    let status = match row {
        Some((active, started, dur, urgent, expires)) => {
            // Auto-expire check
            let active = if active {
                if let Some(exp) = expires {
                    if chrono::Utc::now() >= exp {
                        false
                    } else {
                        active
                    }
                } else {
                    active
                }
            } else {
                false
            };
            FocusModeStatus {
                is_active: active,
                started_at: started.map(|t| t.timestamp_millis()),
                duration_minutes: dur,
                allow_urgent: urgent,
                expires_at: expires.map(|t| t.timestamp_millis()),
            }
        }
        None => FocusModeStatus {
            is_active: false,
            started_at: None,
            duration_minutes: 0,
            allow_urgent: true,
            expires_at: None,
        },
    };

    Ok(Json(FocusModeResponse { focus_mode: status }))
}

pub async fn update_focus_mode(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<UpdateFocusModeRequest>,
) -> Result<Json<FocusModeResponse>, SettingsError> {
    let auth = crate::auth::authenticate_request(&state, &headers)
        .await
        .map_err(|_| SettingsError::Unauthorized("Invalid token"))?;

    let now = chrono::Utc::now();
    let (started_at, expires_at) = if req.is_active {
        let started = now;
        let expires = if req.duration_minutes > 0 {
            Some(started + chrono::Duration::minutes(req.duration_minutes as i64))
        } else {
            None
        };
        (Some(started), expires)
    } else {
        (None, None)
    };

    sqlx::query(
        "INSERT INTO user_focus_mode (user_id, is_active, started_at, duration_minutes, allow_urgent, expires_at, updated_at) \
         VALUES ($1, $2, $3, $4, $5, $6, NOW()) \
         ON CONFLICT (user_id) DO UPDATE SET \
         is_active = EXCLUDED.is_active, \
         started_at = EXCLUDED.started_at, \
         duration_minutes = EXCLUDED.duration_minutes, \
         allow_urgent = EXCLUDED.allow_urgent, \
         expires_at = EXCLUDED.expires_at, \
         updated_at = NOW()"
    )
    .bind(auth.user_id)
    .bind(req.is_active)
    .bind(started_at)
    .bind(req.duration_minutes)
    .bind(req.allow_urgent)
    .bind(expires_at)
    .execute(&state.db.pool)
    .await
    .map_err(|e| SettingsError::Internal(format!("DB upsert error: {e}")))?;

    Ok(Json(FocusModeResponse {
        focus_mode: FocusModeStatus {
            is_active: req.is_active,
            started_at: started_at.map(|t| t.timestamp_millis()),
            duration_minutes: req.duration_minutes,
            allow_urgent: req.allow_urgent,
            expires_at: expires_at.map(|t| t.timestamp_millis()),
        },
    }))
}

// ─── Focus mode check (used by push_relay) ────────────────

pub async fn is_focus_mode_active(pool: &sqlx::PgPool, user_id: Uuid) -> Result<bool, String> {
    let row: Option<(bool, Option<chrono::DateTime<chrono::Utc>>)> = sqlx::query_as(
        "SELECT is_active, expires_at FROM user_focus_mode WHERE user_id = $1"
    )
    .bind(user_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| format!("DB error: {e}"))?;

    match row {
        Some((true, Some(exp))) if chrono::Utc::now() >= exp => {
            // Auto-expire
            let _ = sqlx::query("UPDATE user_focus_mode SET is_active = false WHERE user_id = $1")
                .bind(user_id)
                .execute(pool).await;
            Ok(false)
        }
        Some((true, _)) => Ok(true),
        _ => Ok(false),
    }
}

pub async fn get_focus_allow_urgent(pool: &sqlx::PgPool, user_id: Uuid) -> Result<bool, String> {
    let allow: Option<bool> = sqlx::query_scalar(
        "SELECT allow_urgent FROM user_focus_mode WHERE user_id = $1 AND is_active = true"
    )
    .bind(user_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| format!("DB error: {e}"))?;

    Ok(allow.unwrap_or(true))
}

// ─── Privacy check helpers ──────────────────────────────

pub async fn can_see_online_status(
    pool: &sqlx::PgPool,
    viewer_id: Uuid,
    target_id: Uuid,
) -> Result<bool, String> {
    let visibility: Option<String> = sqlx::query_scalar(
        "SELECT online_status_visibility FROM user_privacy_settings WHERE user_id = $1"
    )
    .bind(target_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| format!("DB error: {e}"))?;

    match visibility.as_deref() {
        None | Some("everybody") => Ok(true),
        Some("my_contacts") => {
            let is_contact: Option<bool> = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM user_contacts \
                 WHERE user_id = $1 AND contact_user_id = $2)"
            )
            .bind(target_id)
            .bind(viewer_id)
            .fetch_optional(pool)
            .await
            .map_err(|e| format!("DB error: {e}"))?;
            Ok(is_contact.unwrap_or(false))
        }
        Some("nobody") => Ok(false),
        _ => Ok(true),
    }
}

pub async fn can_see_profile_photo(
    pool: &sqlx::PgPool,
    viewer_id: Uuid,
    target_id: Uuid,
) -> Result<bool, String> {
    let visibility: Option<String> = sqlx::query_scalar(
        "SELECT profile_photo_visibility FROM user_privacy_settings WHERE user_id = $1"
    )
    .bind(target_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| format!("DB error: {e}"))?;

    match visibility.as_deref() {
        None | Some("everybody") => Ok(true),
        Some("my_contacts") => {
            let is_contact: Option<bool> = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM user_contacts \
                 WHERE user_id = $1 AND contact_user_id = $2)"
            )
            .bind(target_id)
            .bind(viewer_id)
            .fetch_optional(pool)
            .await
            .map_err(|e| format!("DB error: {e}"))?;
            Ok(is_contact.unwrap_or(false))
        }
        Some("nobody") => Ok(false),
        _ => Ok(true),
    }
}

pub async fn can_relay_typing(
    pool: &sqlx::PgPool,
    target_id: Uuid,
) -> Result<bool, String> {
    let enabled: Option<bool> = sqlx::query_scalar(
        "SELECT typing_indicator FROM user_privacy_settings WHERE user_id = $1"
    )
    .bind(target_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| format!("DB error: {e}"))?;

    Ok(enabled.unwrap_or(true))
}

pub async fn can_relay_read_receipts(
    pool: &sqlx::PgPool,
    target_id: Uuid,
) -> Result<bool, String> {
    let enabled: Option<bool> = sqlx::query_scalar(
        "SELECT read_receipts FROM user_privacy_settings WHERE user_id = $1"
    )
    .bind(target_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| format!("DB error: {e}"))?;

    Ok(enabled.unwrap_or(true))
}

// ─── Mute chat check (used by push_relay) ─────────────────

pub async fn is_conversation_muted(
    pool: &sqlx::PgPool,
    user_id: Uuid,
    conversation_id: &[u8],
) -> Result<bool, String> {
    let row: Option<(Option<chrono::DateTime<chrono::Utc>>,)> = sqlx::query_as(
        "SELECT muted_until FROM conversation_mutes \
         WHERE user_id = $1 AND conversation_id = $2"
    )
    .bind(user_id)
    .bind(conversation_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| format!("DB error: {e}"))?;

    match row {
        Some((Some(until),)) if chrono::Utc::now() < until => Ok(true),
        Some((None,)) => Ok(true), // forever
        _ => Ok(false),
    }
}

// ─── H2: Badge count (§5d, §8b) ───────────────────────────

#[derive(Serialize)]
pub struct BadgeResponse {
    pub badge_count: u32,
}

#[derive(Deserialize)]
pub struct ClearBadgeRequest {
    pub device_id: Option<Uuid>,
}

pub async fn get_badge(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<BadgeResponse>, SettingsError> {
    let auth = crate::auth::authenticate_request(&state, &headers)
        .await
        .map_err(|_| SettingsError::Unauthorized("Invalid token"))?;

    let badge = get_badge_count(&state, auth.user_id).await;
    Ok(Json(BadgeResponse { badge_count: badge }))
}

pub async fn clear_badge(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ClearBadgeRequest>,
) -> Result<Json<BadgeResponse>, SettingsError> {
    let auth = crate::auth::authenticate_request(&state, &headers)
        .await
        .map_err(|_| SettingsError::Unauthorized("Invalid token"))?;

    let target_device = req.device_id.unwrap_or(auth.device_id);
    if let Some(ref redis) = state.cache.redis {
        let mut conn = redis.clone();
        let _: Result<(), _> = conn.del::<_, ()>(format!("badge_count:{target_device}")).await;
    }
    Ok(Json(BadgeResponse { badge_count: 0 }))
}

pub async fn get_badge_count(state: &AppState, user_id: Uuid) -> u32 {
    if let Some(ref redis) = state.cache.redis {
        let mut conn = redis.clone();
        if let Ok(device_ids) = conn.smembers::<_, Vec<String>>(
            format!("user_online_devices:{user_id}")
        ).await {
            let mut total = 0u32;
            for did_str in &device_ids {
                if let Ok(Some(count)) = conn.get::<_, Option<u32>>(
                    format!("badge_count:{did_str}")
                ).await {
                    total += count;
                }
            }
            return total;
        }
    }
    0
}

pub async fn increment_badge(conn: &redis::aio::ConnectionManager, device_id: Uuid) {
    let mut conn = conn.clone();
    let _: Result<(), _> = conn.incr::<_, i64, ()>(format!("badge_count:{device_id}"), 1).await;
    let _: Result<(), _> = conn.expire::<_, ()>(format!("badge_count:{device_id}"), 86400).await;
}

// ─── H1: Device presence helpers (§7c) ──────────────────

#[derive(Serialize)]
pub struct OnlineDeviceInfo {
    pub device_id: Uuid,
    pub platform: String,
    pub last_seen: i64,
    pub presence_status: u32,
}

#[derive(Serialize)]
pub struct UserPresenceResponse {
    pub is_online: bool,
    pub last_seen: Option<i64>,
    pub devices: Vec<OnlineDeviceInfo>,
}

pub async fn get_user_presence(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(user_id): Path<Uuid>,
) -> Result<Json<UserPresenceResponse>, SettingsError> {
    let auth = crate::auth::authenticate_request(&state, &headers)
        .await
        .map_err(|_| SettingsError::Unauthorized("Invalid token"))?;

    // Privacy check
    let visible = can_see_online_status(&state.db.pool, auth.user_id, user_id)
        .await
        .map_err(|e| SettingsError::Internal(e))?;
    if !visible {
        return Ok(Json(UserPresenceResponse {
            is_online: false,
            last_seen: None,
            devices: vec![],
        }));
    }

    let mut devices = Vec::new();
    if let Some(ref redis) = state.cache.redis {
        let mut conn = redis.clone();
        if let Ok(device_ids) = conn.smembers::<_, Vec<String>>(
            format!("user_online_devices:{user_id}")
        ).await {
            for did_str in &device_ids {
                if let Ok(uid) = Uuid::parse_str(did_str) {
                    let last_seen: Option<i64> = conn.get(
                        format!("online:{uid}")
                    ).await.unwrap_or(None);
                    let presence_status: Option<u32> = conn.get(
                        format!("device_presence:{uid}")
                    ).await.unwrap_or(Some(0));

                    let platform: String = sqlx::query_scalar(
                        "SELECT platform FROM devices WHERE id = $1"
                    )
                    .bind(uid)
                    .fetch_optional(&state.db.pool)
                    .await
                    .unwrap_or(None)
                    .unwrap_or_else(|| "unknown".into());

                    if let Some(ts) = last_seen {
                        devices.push(OnlineDeviceInfo {
                            device_id: uid,
                            platform,
                            last_seen: ts,
                            presence_status: presence_status.unwrap_or(0),
                        });
                    }
                }
            }
        }
    }

    // Sort: most recent first
    devices.sort_by(|a, b| b.last_seen.cmp(&a.last_seen));

    let is_online = !devices.is_empty();
    let last_seen = devices.first().map(|d| d.last_seen);

    Ok(Json(UserPresenceResponse { is_online, last_seen, devices }))
}

// ─── Errors ──────────────────────────────────────────────

#[derive(Debug, thiserror::Error, serde::Serialize)]
pub enum SettingsError {
    #[error("Unauthorized: {0}")]
    Unauthorized(&'static str),
    #[error("{0}")]
    Validation(String),
    #[error("Internal error: {0}")]
    Internal(String),
}

impl axum::response::IntoResponse for SettingsError {
    fn into_response(self) -> axum::response::Response {
        let (status, code) = match &self {
            Self::Unauthorized(_) => (axum::http::StatusCode::UNAUTHORIZED, "unauthorized"),
            Self::Validation(_) => (axum::http::StatusCode::BAD_REQUEST, "validation_error"),
            Self::Internal(_) => (axum::http::StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
        };
        (status, Json(ApiError { code, message: self.to_string() })).into_response()
    }
}
