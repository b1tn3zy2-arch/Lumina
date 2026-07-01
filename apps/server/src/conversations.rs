use axum::{
    extract::{Path, State},
    http::HeaderMap,
    Json,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::ApiError;
use crate::AppState;
use hex;

#[derive(Deserialize)]
pub struct CreateConversationRequest {
    pub conversation_id: Vec<u8>,
    pub title: String,
    pub is_group: bool,
    pub member_ids: Vec<String>,
}

#[derive(Serialize)]
pub struct ConversationResponse {
    pub id: Vec<u8>,
    pub creator_id: String,
    pub title: String,
    pub is_group: bool,
    pub created_at: i64,
    pub members: Vec<MemberResponse>,
}

#[derive(Serialize)]
pub struct MemberResponse {
    pub user_id: String,
    pub username: String,
    pub role: String,
    pub joined_at: i64,
}

#[derive(Serialize)]
pub struct ConversationListItem {
    pub id: Vec<u8>,
    pub title: String,
    pub is_group: bool,
    pub unread_count: i64,
    pub last_message_at: Option<i64>,
    pub created_at: i64,
}

pub async fn create_conversation(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateConversationRequest>,
) -> Result<Json<ConversationResponse>, ConversationError> {
    let token = crate::auth::extract_bearer_token(&headers)
        .map_err(|_| ConversationError::Unauthorized("Missing or invalid token"))?;
    let auth = crate::auth::resolve_token(&state.db.pool, state.cache.as_ref(), token, &state.paseto_key)
        .await
        .map_err(|_| ConversationError::Unauthorized("Invalid token"))?;

    if req.conversation_id.is_empty() {
        return Err(ConversationError::Validation("conversation_id is required".into()));
    }
    if req.member_ids.is_empty() && req.is_group {
        return Err(ConversationError::Validation("group must have at least one member".into()));
    }

    let now = chrono::Utc::now();

    sqlx::query(
        "INSERT INTO conversations (id, creator_id, title, is_group, created_at, updated_at) \
         VALUES ($1, $2, $3, $4, $5, $6) \
         ON CONFLICT (id) DO NOTHING"
    )
    .bind(&req.conversation_id)
    .bind(auth.user_id)
    .bind(&req.title)
    .bind(req.is_group)
    .bind(now)
    .bind(now)
    .execute(&state.db.pool)
    .await
    .map_err(|e| ConversationError::Internal(format!("DB insert conversation: {e}")))?;

    let mut member_ids = vec![auth.user_id.to_string()];
    member_ids.extend(req.member_ids.iter().filter(|m| *m != &auth.user_id.to_string()).cloned());

    for mid in &member_ids {
        let uid = match Uuid::parse_str(mid) {
            Ok(u) => u,
            Err(_) => continue,
        };
        let role = if *mid == auth.user_id.to_string() { "owner" } else { "member" };
        sqlx::query(
            "INSERT INTO conversation_members (conversation_id, user_id, role, joined_at) \
             VALUES ($1, $2, $3, $4) \
             ON CONFLICT (conversation_id, user_id) DO NOTHING"
        )
        .bind(&req.conversation_id)
        .bind(uid)
        .bind(role)
        .bind(now)
        .execute(&state.db.pool)
        .await
        .ok();
    }

    let members = sqlx::query_as::<_, (String, String, String, chrono::DateTime<chrono::Utc>)>(
        "SELECT cm.user_id::text, COALESCE(u.username, ''), cm.role, cm.joined_at \
         FROM conversation_members cm \
         LEFT JOIN users u ON u.id = cm.user_id \
         WHERE cm.conversation_id = $1"
    )
    .bind(&req.conversation_id)
    .fetch_all(&state.db.pool)
    .await
    .map_err(|e| ConversationError::Internal(format!("DB fetch members: {e}")))?;

    Ok(Json(ConversationResponse {
        id: req.conversation_id,
        creator_id: auth.user_id.to_string(),
        title: req.title,
        is_group: req.is_group,
        created_at: now.timestamp_millis(),
        members: members.into_iter().map(|(uid, uname, role, joined)| MemberResponse {
            user_id: uid,
            username: uname,
            role,
            joined_at: joined.timestamp_millis(),
        }).collect(),
    }))
}

pub async fn list_conversations(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<ConversationListItem>>, ConversationError> {
    let token = crate::auth::extract_bearer_token(&headers)
        .map_err(|_| ConversationError::Unauthorized("Missing or invalid token"))?;
    let auth = crate::auth::resolve_token(&state.db.pool, state.cache.as_ref(), token, &state.paseto_key)
        .await
        .map_err(|_| ConversationError::Unauthorized("Invalid token"))?;

    let rows = sqlx::query_as::<_, (
        Vec<u8>, String, bool, i64, Option<chrono::DateTime<chrono::Utc>>,
        chrono::DateTime<chrono::Utc>,
    )>(
        "SELECT c.id, c.title, c.is_group, \
                COALESCE(mq.count, 0) AS unread_count, \
                mq2.last_msg_at, \
                c.created_at \
         FROM conversations c \
         JOIN conversation_members cm ON cm.conversation_id = c.id \
         LEFT JOIN LATERAL ( \
             SELECT COUNT(*) AS count FROM message_queue \
              WHERE device_id = $1 AND status = 'pending' \
         ) mq ON true \
         LEFT JOIN LATERAL ( \
             SELECT MAX(created_at) AS last_msg_at FROM messages \
             WHERE conversation_id = c.id \
         ) mq2 ON true \
         WHERE cm.user_id = $2 \
         ORDER BY mq2.last_msg_at DESC NULLS LAST"
    )
    .bind(auth.device_id)
    .bind(auth.user_id)
    .fetch_all(&state.db.pool)
    .await
    .map_err(|e| ConversationError::Internal(format!("DB list conversations: {e}")))?;

    Ok(Json(rows.into_iter().map(|r| ConversationListItem {
        id: r.0,
        title: r.1,
        is_group: r.2,
        unread_count: r.3,
        last_message_at: r.4.map(|t| t.timestamp_millis()),
        created_at: r.5.timestamp_millis(),
    }).collect()))
}

pub async fn get_conversation(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(conv_id_hex): Path<String>,
) -> Result<Json<ConversationResponse>, ConversationError> {
    let token = crate::auth::extract_bearer_token(&headers)
        .map_err(|_| ConversationError::Unauthorized("Missing or invalid token"))?;
    let auth = crate::auth::resolve_token(&state.db.pool, state.cache.as_ref(), token, &state.paseto_key)
        .await
        .map_err(|_| ConversationError::Unauthorized("Invalid token"))?;

    let conv_id = hex::decode(&conv_id_hex)
        .map_err(|_| ConversationError::Validation("invalid hex conversation_id".into()))?;

    let conv: (Vec<u8>, Uuid, String, bool, chrono::DateTime<chrono::Utc>) = sqlx::query_as(
        "SELECT id, creator_id, title, is_group, created_at \
         FROM conversations WHERE id = $1"
    )
    .bind(&conv_id)
    .fetch_optional(&state.db.pool)
    .await
    .map_err(|e| ConversationError::Internal(format!("DB error: {e}")))?
    .ok_or(ConversationError::NotFound("conversation not found".into()))?;

    let is_member: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM conversation_members \
         WHERE conversation_id = $1 AND user_id = $2)"
    )
    .bind(&conv_id)
    .bind(auth.user_id)
    .fetch_one(&state.db.pool)
    .await
    .unwrap_or(false);

    if !is_member {
        return Err(ConversationError::Forbidden("not a member".into()));
    }

    let members = sqlx::query_as::<_, (String, String, String, chrono::DateTime<chrono::Utc>)>(
        "SELECT cm.user_id::text, COALESCE(u.username, ''), cm.role, cm.joined_at \
         FROM conversation_members cm \
         LEFT JOIN users u ON u.id = cm.user_id \
         WHERE cm.conversation_id = $1"
    )
    .bind(&conv_id)
    .fetch_all(&state.db.pool)
    .await
    .map_err(|e| ConversationError::Internal(format!("DB fetch members: {e}")))?;

    Ok(Json(ConversationResponse {
        id: conv.0,
        creator_id: conv.1.to_string(),
        title: conv.2,
        is_group: conv.3,
        created_at: conv.4.timestamp_millis(),
        members: members.into_iter().map(|(uid, uname, role, joined)| MemberResponse {
            user_id: uid,
            username: uname,
            role,
            joined_at: joined.timestamp_millis(),
        }).collect(),
    }))
}

pub async fn delete_conversation(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(conv_id_hex): Path<String>,
) -> Result<Json<serde_json::Value>, ConversationError> {
    let token = crate::auth::extract_bearer_token(&headers)
        .map_err(|_| ConversationError::Unauthorized("Missing or invalid token"))?;
    let auth = crate::auth::resolve_token(&state.db.pool, state.cache.as_ref(), token, &state.paseto_key)
        .await
        .map_err(|_| ConversationError::Unauthorized("Invalid token"))?;

    let conv_id = hex::decode(&conv_id_hex)
        .map_err(|_| ConversationError::Validation("invalid hex conversation_id".into()))?;

    let creator: (Uuid,) = sqlx::query_as(
        "SELECT creator_id FROM conversations WHERE id = $1"
    )
    .bind(&conv_id)
    .fetch_optional(&state.db.pool)
    .await
    .map_err(|e| ConversationError::Internal(format!("DB error: {e}")))?
    .ok_or(ConversationError::NotFound("conversation not found".into()))?;

    if creator.0 != auth.user_id {
        return Err(ConversationError::Forbidden("only creator can delete".into()));
    }

    sqlx::query("DELETE FROM conversations WHERE id = $1")
        .bind(&conv_id)
        .execute(&state.db.pool)
        .await
        .map_err(|e| ConversationError::Internal(format!("DB delete error: {e}")))?;

    Ok(Json(serde_json::json!({"deleted": true})))
}

pub async fn add_member(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(conv_id_hex): Path<String>,
    Json(req): Json<AddMemberRequest>,
) -> Result<Json<serde_json::Value>, ConversationError> {
    let token = crate::auth::extract_bearer_token(&headers)
        .map_err(|_| ConversationError::Unauthorized("Missing or invalid token"))?;
    let auth = crate::auth::resolve_token(&state.db.pool, state.cache.as_ref(), token, &state.paseto_key)
        .await
        .map_err(|_| ConversationError::Unauthorized("Invalid token"))?;

    let conv_id = hex::decode(&conv_id_hex)
        .map_err(|_| ConversationError::Validation("invalid hex conversation_id".into()))?;

    let member_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM conversation_members \
         WHERE conversation_id = $1 AND user_id = $2)"
    )
    .bind(&conv_id)
    .bind(auth.user_id)
    .fetch_one(&state.db.pool)
    .await
    .unwrap_or(false);

    if !member_exists {
        return Err(ConversationError::Forbidden("not a member".into()));
    }

    let uid = Uuid::parse_str(&req.user_id)
        .map_err(|_| ConversationError::Validation("invalid user_id UUID".into()))?;

    sqlx::query(
        "INSERT INTO conversation_members (conversation_id, user_id, role, joined_at) \
         VALUES ($1, $2, 'member', NOW()) \
         ON CONFLICT DO NOTHING"
    )
    .bind(&conv_id)
    .bind(uid)
    .execute(&state.db.pool)
    .await
    .map_err(|e| ConversationError::Internal(format!("DB add member: {e}")))?;

    Ok(Json(serde_json::json!({"added": true})))
}

pub async fn remove_member(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((conv_id_hex, user_id_str)): Path<(String, String)>,
) -> Result<Json<serde_json::Value>, ConversationError> {
    let token = crate::auth::extract_bearer_token(&headers)
        .map_err(|_| ConversationError::Unauthorized("Missing or invalid token"))?;
    let auth = crate::auth::resolve_token(&state.db.pool, state.cache.as_ref(), token, &state.paseto_key)
        .await
        .map_err(|_| ConversationError::Unauthorized("Invalid token"))?;

    let conv_id = hex::decode(&conv_id_hex)
        .map_err(|_| ConversationError::Validation("invalid hex conversation_id".into()))?;
    let target_uid = Uuid::parse_str(&user_id_str)
        .map_err(|_| ConversationError::Validation("invalid user_id UUID".into()))?;

    let conv: (Uuid,) = sqlx::query_as(
        "SELECT creator_id FROM conversations WHERE id = $1"
    )
    .bind(&conv_id)
    .fetch_optional(&state.db.pool)
    .await
    .map_err(|e| ConversationError::Internal(format!("DB error: {e}")))?
    .ok_or(ConversationError::NotFound("conversation not found".into()))?;

    if conv.0 != auth.user_id && auth.user_id != target_uid {
        return Err(ConversationError::Forbidden("only creator can remove others".into()));
    }
    if target_uid == conv.0 {
        return Err(ConversationError::Validation("cannot remove creator".into()));
    }

    sqlx::query(
        "DELETE FROM conversation_members \
         WHERE conversation_id = $1 AND user_id = $2"
    )
    .bind(&conv_id)
    .bind(target_uid)
    .execute(&state.db.pool)
    .await
    .map_err(|e| ConversationError::Internal(format!("DB remove member: {e}")))?;

    Ok(Json(serde_json::json!({"removed": true})))
}

#[derive(Deserialize)]
pub struct AddMemberRequest {
    pub user_id: String,
}

// ─── Mute/Quiet Chats (§8b) ───────────────────────────

#[derive(Deserialize)]
pub struct MuteConversationRequest {
    pub duration: String, // "8h" | "1d" | "forever"
}

#[derive(Serialize)]
pub struct MuteResponse {
    pub muted: bool,
    pub muted_until: Option<i64>,
}

#[derive(Serialize)]
pub struct MutedConversation {
    pub conversation_id: String,
    pub muted_until: Option<i64>,
    pub created_at: i64,
}

#[derive(Serialize)]
pub struct MutedConversationsResponse {
    pub muted: Vec<MutedConversation>,
}

pub async fn mute_conversation(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(conv_id_hex): Path<String>,
    Json(req): Json<MuteConversationRequest>,
) -> Result<Json<MuteResponse>, ConversationError> {
    let token = crate::auth::extract_bearer_token(&headers)
        .map_err(|_| ConversationError::Unauthorized("Missing or invalid token"))?;
    let auth = crate::auth::resolve_token(&state.db.pool, state.cache.as_ref(), token, &state.paseto_key)
        .await
        .map_err(|_| ConversationError::Unauthorized("Invalid token"))?;

    let conv_id = hex::decode(&conv_id_hex)
        .map_err(|_| ConversationError::Validation("invalid hex conversation_id".into()))?;

    let muted_until = match req.duration.as_str() {
        "8h" => Some(chrono::Utc::now() + chrono::Duration::hours(8)),
        "1d" => Some(chrono::Utc::now() + chrono::Duration::days(1)),
        "forever" => None,
        _ => return Err(ConversationError::Validation("invalid duration: use 8h, 1d, or forever".into())),
    };

    sqlx::query(
        "INSERT INTO conversation_mutes (user_id, conversation_id, muted_until, created_at) \
         VALUES ($1, $2, $3, NOW()) \
         ON CONFLICT (user_id, conversation_id) DO UPDATE SET muted_until = EXCLUDED.muted_until"
    )
    .bind(auth.user_id)
    .bind(&conv_id)
    .bind(muted_until)
    .execute(&state.db.pool)
    .await
    .map_err(|e| ConversationError::Internal(format!("DB mute error: {e}")))?;

    Ok(Json(MuteResponse {
        muted: true,
        muted_until: muted_until.map(|t| t.timestamp_millis()),
    }))
}

pub async fn unmute_conversation(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(conv_id_hex): Path<String>,
) -> Result<Json<serde_json::Value>, ConversationError> {
    let token = crate::auth::extract_bearer_token(&headers)
        .map_err(|_| ConversationError::Unauthorized("Missing or invalid token"))?;
    let auth = crate::auth::resolve_token(&state.db.pool, state.cache.as_ref(), token, &state.paseto_key)
        .await
        .map_err(|_| ConversationError::Unauthorized("Invalid token"))?;

    let conv_id = hex::decode(&conv_id_hex)
        .map_err(|_| ConversationError::Validation("invalid hex conversation_id".into()))?;

    sqlx::query(
        "DELETE FROM conversation_mutes WHERE user_id = $1 AND conversation_id = $2"
    )
    .bind(auth.user_id)
    .bind(&conv_id)
    .execute(&state.db.pool)
    .await
    .map_err(|e| ConversationError::Internal(format!("DB unmute error: {e}")))?;

    Ok(Json(serde_json::json!({"unmuted": true})))
}

pub async fn list_muted_conversations(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<MutedConversationsResponse>, ConversationError> {
    let token = crate::auth::extract_bearer_token(&headers)
        .map_err(|_| ConversationError::Unauthorized("Missing or invalid token"))?;
    let auth = crate::auth::resolve_token(&state.db.pool, state.cache.as_ref(), token, &state.paseto_key)
        .await
        .map_err(|_| ConversationError::Unauthorized("Invalid token"))?;

    let rows = sqlx::query_as::<_, (Vec<u8>, Option<chrono::DateTime<chrono::Utc>>, chrono::DateTime<chrono::Utc>)>(
        "SELECT conversation_id, muted_until, created_at \
         FROM conversation_mutes WHERE user_id = $1 \
         ORDER BY created_at DESC"
    )
    .bind(auth.user_id)
    .fetch_all(&state.db.pool)
    .await
    .map_err(|e| ConversationError::Internal(format!("DB list muted: {e}")))?;

    Ok(Json(MutedConversationsResponse {
        muted: rows.into_iter().map(|(cid, until, created)| MutedConversation {
            conversation_id: hex::encode(&cid),
            muted_until: until.map(|t| t.timestamp_millis()),
            created_at: created.timestamp_millis(),
        }).collect(),
    }))
}

// ─── Errors ─────────────────────────────────────────────

#[derive(Debug, thiserror::Error, serde::Serialize)]
pub enum ConversationError {
    #[error("Unauthorized: {0}")]
    Unauthorized(&'static str),
    #[error("{0}")]
    Validation(String),
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    Forbidden(String),
    #[error("Internal error: {0}")]
    Internal(String),
}

impl axum::response::IntoResponse for ConversationError {
    fn into_response(self) -> axum::response::Response {
        let (status, code) = match &self {
            Self::Unauthorized(_) => (axum::http::StatusCode::UNAUTHORIZED, "unauthorized"),
            Self::Validation(_) => (axum::http::StatusCode::BAD_REQUEST, "validation_error"),
            Self::NotFound(_) => (axum::http::StatusCode::NOT_FOUND, "not_found"),
            Self::Forbidden(_) => (axum::http::StatusCode::FORBIDDEN, "forbidden"),
            Self::Internal(_) => (axum::http::StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
        };
        (status, Json(ApiError { code, message: self.to_string() })).into_response()
    }
}
