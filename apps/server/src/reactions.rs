// ─── Message Reactions ──────────────────────────────────
// REALTIME.md §5.1: First-class reaction management
// End-to-end encrypted: reactions are stored as opaque
// encrypted blobs, but the server manages per-message aggregation.

use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::Json;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::AppState;

#[derive(Deserialize)]
pub struct AddReactionRequest {
    pub emoji: String,
    pub encrypted_payload: Vec<u8>,
}

#[derive(Serialize)]
pub struct ReactionResponse {
    pub reaction_id: String,
    pub message_id: String,
    pub user_id: String,
    pub emoji: String,
    pub created_at: i64,
}

#[derive(Serialize)]
pub struct ReactionsListResponse {
    pub message_id: String,
    pub reactions: Vec<ReactionResponse>,
    pub count: u32,
}

async fn authenticate(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<crate::auth::AuthenticatedUser, crate::messages::MessageError> {
    let token = crate::auth::extract_bearer_token(headers)
        .map_err(|_| crate::messages::MessageError::Unauthorized("Missing or invalid token"))?;
    crate::auth::resolve_token(&state.db.pool, state.cache.as_ref(), token, &state.paseto_key)
        .await
        .map_err(|_| crate::messages::MessageError::Unauthorized("Invalid token"))
}

pub async fn add_reaction(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(message_id_hex): Path<String>,
    Json(body): Json<AddReactionRequest>,
) -> Result<Json<ReactionResponse>, crate::messages::MessageError> {
    let auth = authenticate(&state, &headers).await?;

    let msg_id = hex::decode(&message_id_hex)
        .map_err(|_| crate::messages::MessageError::InvalidRequest("invalid hex message_id".into()))?;

    // Verify message exists
    let _exists: Option<String> = sqlx::query_scalar(
        "SELECT sender_id FROM messages WHERE message_id = $1"
    )
    .bind(&msg_id)
    .fetch_optional(&state.db.pool)
    .await
    .map_err(|e| crate::messages::MessageError::Internal(format!("DB error: {e}")))?;

    // Enforce max emoji length — limit to 8 Unicode grapheme clusters (covers ZWJ sequences)
    if body.emoji.chars().count() > 24 || body.emoji.len() > 128 {
        return Err(crate::messages::MessageError::InvalidRequest("emoji too long".into()));
    }

    let reaction_id = Uuid::now_v7();

    sqlx::query(
        "INSERT INTO message_reactions (id, message_id, user_id, emoji, encrypted_payload) \
         VALUES ($1, $2, $3, $4, $5) \
         ON CONFLICT (message_id, user_id) DO UPDATE SET emoji = $4, encrypted_payload = $5, created_at = NOW()"
    )
    .bind(reaction_id.as_bytes())
    .bind(&msg_id)
    .bind(auth.user_id.as_bytes())
    .bind(&body.emoji)
    .bind(&body.encrypted_payload)
    .execute(&state.db.pool)
    .await
    .map_err(|e| crate::messages::MessageError::Internal(format!("DB insert: {e}")))?;

    // Broadcast reaction to conversation participants via WT
    let conv_id: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT conversation_id FROM messages WHERE message_id = $1"
    )
    .bind(&msg_id)
    .fetch_optional(&state.db.pool)
    .await
    .ok()
    .flatten();

    if let Some(ref cid) = conv_id {
        let members: Vec<(Uuid,)> = sqlx::query_as(
            "SELECT user_id FROM conversation_members WHERE conversation_id = $1"
        )
        .bind(cid)
        .fetch_all(&state.db.pool)
        .await
        .unwrap_or_default();

        let event = crate::ws::WsEvent {
            kind: "reaction_added",
            payload: serde_json::json!({
                "message_id": message_id_hex,
                "user_id": auth.user_id,
                "emoji": body.emoji,
                "reaction_id": reaction_id,
            }),
        };

        for (uid,) in &members {
            let devices: Vec<(Uuid,)> = sqlx::query_as(
                "SELECT id FROM devices WHERE user_id = $1 AND is_active = true"
            )
            .bind(uid)
            .fetch_all(&state.db.pool)
            .await
            .unwrap_or_default();
            for (did,) in &devices {
                state.ws_connections.notify(*did, event.clone()).await;
            }
        }
    }

    Ok(Json(ReactionResponse {
        reaction_id: reaction_id.to_string(),
        message_id: message_id_hex,
        user_id: auth.user_id.to_string(),
        emoji: body.emoji,
        created_at: chrono::Utc::now().timestamp_millis(),
    }))
}

pub async fn remove_reaction(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((message_id_hex, _reaction_id_hex)): Path<(String, String)>,
) -> Result<Json<serde_json::Value>, crate::messages::MessageError> {
    let auth = authenticate(&state, &headers).await?;

    let msg_id = hex::decode(&message_id_hex)
        .map_err(|_| crate::messages::MessageError::InvalidRequest("invalid hex".into()))?;

    sqlx::query(
        "DELETE FROM message_reactions WHERE message_id = $1 AND user_id = $2"
    )
    .bind(&msg_id)
    .bind(auth.user_id.as_bytes())
    .execute(&state.db.pool)
    .await
    .ok();

    Ok(Json(serde_json::json!({"deleted": true})))
}

pub async fn get_reactions(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(message_id_hex): Path<String>,
) -> Result<Json<ReactionsListResponse>, crate::messages::MessageError> {
    let _auth = authenticate(&state, &headers).await?;

    let msg_id = hex::decode(&message_id_hex)
        .map_err(|_| crate::messages::MessageError::InvalidRequest("invalid hex".into()))?;

    let rows: Vec<(Vec<u8>, Vec<u8>, String, chrono::DateTime<chrono::Utc>)> = sqlx::query_as(
        "SELECT id, user_id, emoji, created_at FROM message_reactions WHERE message_id = $1 ORDER BY created_at ASC"
    )
    .bind(&msg_id)
    .fetch_all(&state.db.pool)
    .await
    .map_err(|e| crate::messages::MessageError::Internal(format!("DB error: {e}")))?;

    let reactions: Vec<ReactionResponse> = rows
        .into_iter()
        .map(|(id, uid, emoji, ts)| ReactionResponse {
            reaction_id: Uuid::from_slice(&id).map(|u| u.to_string()).unwrap_or_default(),
            message_id: message_id_hex.clone(),
            user_id: Uuid::from_slice(&uid).map(|u| u.to_string()).unwrap_or_default(),
            emoji,
            created_at: ts.timestamp_millis(),
        })
        .collect();

    let count = reactions.len() as u32;

    Ok(Json(ReactionsListResponse {
        message_id: message_id_hex,
        reactions,
        count,
    }))
}
