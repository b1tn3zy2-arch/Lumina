// ─── Phase 3 Features: Mentions, Replies, Polls, Edit ──
// REALTIME.md §5: These features use E2EE opaque blobs;
// the server stores metadata for push notifications and UI hints.

use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::Json;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::AppState;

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

// ─── Mentions ──────────────────────────────────────────

#[derive(Deserialize)]
pub struct MentionRequest {
    pub message_id: String,
    pub conversation_id: String,
    pub mentioned_user_ids: Vec<String>,
    pub encrypted_blob: Vec<u8>,
}

#[derive(Serialize)]
pub struct MentionResponse {
    pub mentioned: u32,
    pub notified: u32,
}

pub async fn process_mentions(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<MentionRequest>,
) -> Result<Json<MentionResponse>, crate::messages::MessageError> {
    let auth = authenticate(&state, &headers).await?;

    let msg_id = hex::decode(&body.message_id)
        .map_err(|_| crate::messages::MessageError::InvalidRequest("invalid message_id".into()))?;
    let conv_id = hex::decode(&body.conversation_id)
        .map_err(|_| crate::messages::MessageError::InvalidRequest("invalid conversation_id".into()))?;

    let mut mentioned = 0u32;
    let mut notified = 0u32;

    for uid_str in &body.mentioned_user_ids {
        let target_id = match Uuid::parse_str(uid_str) {
            Ok(id) => id,
            Err(_) => continue,
        };
        mentioned += 1;

        // Store mention in DB
        let _ = sqlx::query(
            "INSERT INTO message_mentions (message_id, conversation_id, mentioned_user_id, mentioned_by_user_id) \
             VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING"
        )
        .bind(&msg_id)
        .bind(&conv_id)
        .bind(target_id.as_bytes())
        .bind(auth.user_id.as_bytes())
        .execute(&state.db.pool)
        .await;

        // Send push notification to mentioned user
        let devices: Vec<(Uuid,)> = sqlx::query_as(
            "SELECT id FROM devices WHERE user_id = $1 AND is_active = true"
        )
        .bind(target_id)
        .fetch_all(&state.db.pool)
        .await
        .unwrap_or_default();

        for (did,) in &devices {
            let event = crate::ws::WsEvent {
                kind: "mention",
                payload: serde_json::json!({
                    "message_id": body.message_id,
                    "conversation_id": body.conversation_id,
                    "mentioned_by": auth.user_id,
                }),
            };
            state.ws_connections.notify(*did, event).await;
            notified += 1;
        }
    }

    Ok(Json(MentionResponse { mentioned, notified }))
}

// ─── Replies ───────────────────────────────────────────

#[derive(Deserialize)]
pub struct ReplyMetadata {
    pub message_id: String,
    pub reply_to_message_id: String,
    pub reply_to_sender_id: String,
    pub snippet: String,
}

pub async fn store_reply_metadata(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<ReplyMetadata>,
) -> Result<Json<serde_json::Value>, crate::messages::MessageError> {
    let _auth = authenticate(&state, &headers).await?;

    let msg_id = hex::decode(&body.message_id)
        .map_err(|_| crate::messages::MessageError::InvalidRequest("invalid message_id".into()))?;
    let reply_to = hex::decode(&body.reply_to_message_id)
        .map_err(|_| crate::messages::MessageError::InvalidRequest("invalid reply_to".into()))?;

    let _ = sqlx::query(
        "UPDATE messages SET reply_to_message_id = $2 WHERE message_id = $1"
    )
    .bind(&msg_id)
    .bind(&reply_to)
    .execute(&state.db.pool)
    .await;

    // Also store in reply metadata table
    let _ = sqlx::query(
        "INSERT INTO message_replies (message_id, reply_to_message_id, reply_to_user_id, snippet) \
         VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING"
    )
    .bind(&msg_id)
    .bind(&reply_to)
    .bind(&body.reply_to_sender_id)
    .bind(&body.snippet)
    .execute(&state.db.pool)
    .await;

    Ok(Json(serde_json::json!({"stored": true})))
}

// ─── Polls ─────────────────────────────────────────────

#[derive(Deserialize)]
pub struct PollVoteRequest {
    pub poll_message_id: String,
    pub option_index: u32,
    pub encrypted_vote: Vec<u8>,
    pub vote_signature: Vec<u8>,
}

#[derive(Serialize)]
pub struct PollVoteResponse {
    pub total_votes: u32,
    pub your_vote: u32,
}

pub async fn cast_poll_vote(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<PollVoteRequest>,
) -> Result<Json<PollVoteResponse>, crate::messages::MessageError> {
    let auth = authenticate(&state, &headers).await?;

    let poll_id = hex::decode(&body.poll_message_id)
        .map_err(|_| crate::messages::MessageError::InvalidRequest("invalid poll_id".into()))?;

    let _ = sqlx::query(
        "INSERT INTO poll_votes (poll_message_id, user_id, option_index, encrypted_vote, vote_signature) \
         VALUES ($1, $2, $3, $4, $5) \
         ON CONFLICT (poll_message_id, user_id) DO UPDATE SET option_index = $3, encrypted_vote = $4, vote_signature = $5"
    )
    .bind(&poll_id)
    .bind(auth.user_id.as_bytes())
    .bind(body.option_index as i32)
    .bind(&body.encrypted_vote)
    .bind(&body.vote_signature)
    .execute(&state.db.pool)
    .await
    .map_err(|e| crate::messages::MessageError::Internal(format!("DB vote: {e}")))?;

    let total: Option<(i64,)> = sqlx::query_as(
        "SELECT COUNT(*) FROM poll_votes WHERE poll_message_id = $1"
    )
    .bind(&poll_id)
    .fetch_optional(&state.db.pool)
    .await
    .map_err(|e| crate::messages::MessageError::Internal(format!("DB count: {e}")))?;

    let total_votes = total.map(|(c,)| c as u32).unwrap_or(0);

    Ok(Json(PollVoteResponse {
        total_votes,
        your_vote: body.option_index,
    }))
}

pub async fn get_poll_results(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(poll_id_hex): Path<String>,
) -> Result<Json<serde_json::Value>, crate::messages::MessageError> {
    let _auth = authenticate(&state, &headers).await?;

    let poll_id = hex::decode(&poll_id_hex)
        .map_err(|_| crate::messages::MessageError::InvalidRequest("invalid poll_id".into()))?;

    let votes: Vec<(i32, i64)> = sqlx::query_as(
        "SELECT option_index, COUNT(*) as count FROM poll_votes \
         WHERE poll_message_id = $1 GROUP BY option_index ORDER BY option_index"
    )
    .bind(&poll_id)
    .fetch_all(&state.db.pool)
    .await
    .map_err(|e| crate::messages::MessageError::Internal(format!("DB: {e}")))?;

    let results: Vec<serde_json::Value> = votes
        .into_iter()
        .map(|(idx, count)| serde_json::json!({"option": idx, "count": count}))
        .collect();

    Ok(Json(serde_json::json!({
        "poll_id": poll_id_hex,
        "results": results,
    })))
}

// ─── Edit History ──────────────────────────────────────

#[derive(Deserialize)]
pub struct EditHistoryRequest {
    pub message_id: String,
    pub previous_encrypted_blob: Vec<u8>,
    pub new_encrypted_blob: Vec<u8>,
    pub edit_count: u32,
}

#[derive(Serialize)]
pub struct EditHistoryResponse {
    pub message_id: String,
    pub edit_count: u32,
    pub edited_at: i64,
}

pub async fn record_edit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<EditHistoryRequest>,
) -> Result<Json<EditHistoryResponse>, crate::messages::MessageError> {
    let _auth = authenticate(&state, &headers).await?;

    let msg_id = hex::decode(&body.message_id)
        .map_err(|_| crate::messages::MessageError::InvalidRequest("invalid message_id".into()))?;

    let now = chrono::Utc::now();

    // Update the message's encrypted blob
    let _ = sqlx::query(
        "UPDATE messages SET encrypted_blob = $2, updated_at = $3 WHERE message_id = $1"
    )
    .bind(&msg_id)
    .bind(&body.new_encrypted_blob)
    .bind(now)
    .execute(&state.db.pool)
    .await;

    // Store edit in history
    let _ = sqlx::query(
        "INSERT INTO message_edit_history (message_id, previous_encrypted_blob, edit_count, edited_at) \
         VALUES ($1, $2, $3, $4)"
    )
    .bind(&msg_id)
    .bind(&body.previous_encrypted_blob)
    .bind(body.edit_count as i32)
    .bind(now)
    .execute(&state.db.pool)
    .await;

    Ok(Json(EditHistoryResponse {
        message_id: body.message_id,
        edit_count: body.edit_count,
        edited_at: now.timestamp_millis(),
    }))
}

pub async fn get_edit_history(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(message_id_hex): Path<String>,
) -> Result<Json<serde_json::Value>, crate::messages::MessageError> {
    let _auth = authenticate(&state, &headers).await?;

    let msg_id = hex::decode(&message_id_hex)
        .map_err(|_| crate::messages::MessageError::InvalidRequest("invalid message_id".into()))?;

    let edits: Vec<(i32, Vec<u8>, chrono::DateTime<chrono::Utc>)> = sqlx::query_as(
        "SELECT edit_count, previous_encrypted_blob, edited_at FROM message_edit_history \
         WHERE message_id = $1 ORDER BY edited_at ASC"
    )
    .bind(&msg_id)
    .fetch_all(&state.db.pool)
    .await
    .map_err(|e| crate::messages::MessageError::Internal(format!("DB: {e}")))?;

    let history: Vec<serde_json::Value> = edits
        .into_iter()
        .map(|(count, _blob, ts)| serde_json::json!({
            "edit_count": count,
            "edited_at": ts.timestamp_millis(),
        }))
        .collect();

    Ok(Json(serde_json::json!({
        "message_id": message_id_hex,
        "edit_count": history.len(),
        "history": history,
    })))
}
