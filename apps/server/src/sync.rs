use axum::{extract::{Query, State}, http::HeaderMap, Json};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use tokio::time::timeout;
use uuid::Uuid;

use crate::proto::envelope as proto_enc;
use crate::ApiError;
use crate::AppState;

#[derive(Debug, Clone)]
pub struct MessageRow {
    pub message_id: Uuid,
    pub encrypted_blob: Option<Vec<u8>>,
    pub lamport_clock: i64,
    pub conversation_id: Option<Vec<u8>>,
    pub sender_id: Option<Uuid>,
    pub content_type: i32,
    pub priority: i32,
    pub delivery_mode: i16,
}

#[derive(Serialize)]
pub struct SyncItem {
    pub queue_id: i64,
    pub message_id: String,
    pub recipient_id: String,
    pub sender_id: Option<String>,
    pub sender_device_key: Vec<u8>,
    pub ciphertext: Vec<u8>,
    pub content_type: i16,
    pub envelope_nonce: i64,
    pub sender_timestamp_ms: i64,
    pub server_timestamp: i64,
    pub conversation_id: Option<Vec<u8>>,
    pub delivery_mode: i16,
    pub lamport_clock: i64,
}

#[derive(Serialize)]
pub struct SyncResponse {
    pub messages: Vec<SyncItem>,
    pub has_more: bool,
}

#[derive(Deserialize)]
pub struct SyncQuery {
    pub limit: Option<i64>,
    pub last_known_message_id: Option<i64>,
}

pub async fn sync_messages(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<SyncQuery>,
) -> Result<Json<SyncResponse>, SyncError> {
    let auth = state.auth_service.authenticate_request(&headers)
        .await
        .map_err(|_| SyncError::Unauthorized("Authentication failed"))?;

    let limit = query.limit.unwrap_or(50).max(1).min(200);
    let last_id = query.last_known_message_id.unwrap_or(0);

    let rows = sqlx::query_as::<_, (
        i64, Option<Uuid>, Option<Uuid>, Vec<u8>, Vec<u8>, i16,
        i64, i64, chrono::DateTime<chrono::Utc>, Option<Vec<u8>>, i64, i64,
    )>(
        "SELECT id, message_id, sender_id, sender_device_key, \
                encrypted_blob, content_type, \
                delivery_mode::bigint, lamport_clock, \
                created_at, NULL::bytea, 0::bigint, 0::bigint \
         FROM message_queue \
         WHERE device_id = $1 \
           AND status = 'pending' \
           AND id > $3 \
         ORDER BY created_at ASC \
         LIMIT $2"
    )
    .bind(auth.device_id)
    .bind(limit)
    .bind(last_id)
    .fetch_all(&state.db.pool)
    .await
    .map_err(|e| SyncError::Internal(format!("DB sync error: {e}")))?;

    let user_id_str = auth.user_id.to_string();
    let messages: Vec<SyncItem> = rows.into_iter().map(|r| SyncItem {
        queue_id: r.0,
        message_id: r.1.map(|u| u.to_string()).unwrap_or_default(),
        recipient_id: user_id_str.clone(),
        sender_id: r.2.map(|u| u.to_string()),
        sender_device_key: r.3,
        ciphertext: r.4,
        content_type: r.5,
        envelope_nonce: r.6,
        sender_timestamp_ms: r.7,
        server_timestamp: r.8.timestamp_millis(),
        conversation_id: r.9,
        delivery_mode: r.10 as i16,
        lamport_clock: r.11,
    }).collect();

    Ok(Json(SyncResponse {
        has_more: messages.len() as i64 >= limit,
        messages,
    }))
}

pub async fn long_poll_sync(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<SyncQuery>,
) -> Result<Json<SyncResponse>, SyncError> {
    let auth = state.auth_service.authenticate_request(&headers)
        .await
        .map_err(|_| SyncError::Unauthorized("Authentication failed"))?;

    let limit = query.limit.unwrap_or(50).max(1).min(200);
    let last_id = query.last_known_message_id.unwrap_or(0);

    // Wait up to 30 seconds for new messages
    let poll_future = async {
        loop {
            let rows = sqlx::query_as::<_, (
                i64, Option<Uuid>, Option<Uuid>, Vec<u8>, Vec<u8>, i16,
                i64, i64, chrono::DateTime<chrono::Utc>, Option<Vec<u8>>, i64, i64,
            )>(
                "SELECT id, message_id, sender_id, sender_device_key, \
                        encrypted_blob, content_type, \
                        delivery_mode::bigint, lamport_clock, \
                        created_at, NULL::bytea, 0::bigint, 0::bigint \
                 FROM message_queue \
                 WHERE device_id = $1 \
                   AND status = 'pending' \
                   AND id > $3 \
                 ORDER BY created_at ASC \
                 LIMIT $2"
            )
            .bind(auth.device_id)
            .bind(limit)
            .bind(last_id)
            .fetch_all(&state.db.pool)
            .await
            .map_err(|e| SyncError::Internal(format!("DB sync error: {e}")))?;

            if !rows.is_empty() {
                let user_id_str = auth.user_id.to_string();
                let messages = rows.into_iter().map(|r| SyncItem {
                    queue_id: r.0,
                    message_id: r.1.map(|u| u.to_string()).unwrap_or_default(),
                    recipient_id: user_id_str.clone(),
                    sender_id: r.2.map(|u| u.to_string()),
                    sender_device_key: r.3,
                    ciphertext: r.4,
                    content_type: r.5,
                    envelope_nonce: r.6,
                    sender_timestamp_ms: r.7,
                    server_timestamp: r.8.timestamp_millis(),
                    conversation_id: r.9,
                    delivery_mode: r.10 as i16,
                    lamport_clock: r.11,
                }).collect();
                return Ok::<_, SyncError>(Json(SyncResponse { messages, has_more: false }));
            }

            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    };

    match timeout(Duration::from_secs(30), poll_future).await {
        Ok(result) => result,
        Err(_) => Ok(Json(SyncResponse { messages: vec![], has_more: false })),
    }
}

#[derive(Deserialize)]
pub struct AckRequest {
    pub message_ids: Vec<i64>,
}

#[derive(Serialize)]
pub struct AckResponse {
    pub acked: u32,
}

pub async fn ack_messages(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AckRequest>,
) -> Result<Json<AckResponse>, SyncError> {
    let auth = state.auth_service.authenticate_request(&headers)
        .await
        .map_err(|_| SyncError::Unauthorized("Authentication failed"))?;

    for msg_id in &req.message_ids {
        sqlx::query(
            "UPDATE message_queue \
             SET status = 'delivered' \
             WHERE device_id = $1 AND id = $2 \
               AND status = 'pending'"
        )
        .bind(auth.device_id)
        .bind(msg_id)
        .execute(&state.db.pool)
        .await
        .ok();
    }

    crate::metrics::MESSAGES_DELIVERED.inc_by(req.message_ids.len() as u64);
    Ok(Json(AckResponse { acked: req.message_ids.len() as u32 }))
}

pub async fn ack_messages_internal(
    pool: &sqlx::PgPool,
    message_ids: &[proto_enc::MessageId],
    _cache: &crate::cache::Cache,
) -> Result<(), SyncError> {
    for msg in message_ids {
        if let Ok(u) = Uuid::from_slice(&msg.uuid) {
            sqlx::query(
                "UPDATE message_queue SET is_delivered = true, delivered_at = NOW() \
                 WHERE message_id = $1 AND is_delivered = false"
            )
            .bind(u)
            .execute(pool)
            .await
            .ok();
        }
    }
    Ok(())
}

pub async fn fetch_messages_since(
    pool: &sqlx::PgPool,
    last_id: Option<Uuid>,
    _batch_size: u32,
) -> Result<(Vec<MessageRow>, bool), SyncError> {
    let limit = 100;
    let rows = sqlx::query_as::<_, (Option<Vec<u8>>, Option<Vec<u8>>, i64, Option<Vec<u8>>, Option<Uuid>, i32, i32, i16)>(
        "SELECT message_id, ciphertext, lamport_clock, \
                conversation_id, sender_id, content_type, 0::int4, delivery_mode \
         FROM message_queue \
         WHERE ($1::uuid IS NULL OR message_id > $1) \
           AND is_delivered = false \
         ORDER BY lamport_clock ASC \
         LIMIT $2"
    )
    .bind(last_id)
    .bind((limit + 1) as i64)
    .fetch_all(pool)
    .await
    .map_err(|e| SyncError::Internal(format!("DB error: {e}")))?;

    let total = rows.len();
    let has_more = total > limit;
    let take_count = if has_more { limit } else { total };
    let rows: Vec<_> = rows.into_iter()
        .take(take_count)
        .collect();

    let messages = rows.into_iter().map(|(mid, blob, clock, conv_id, sender, ct, pri, dm)| MessageRow {
        message_id: mid.and_then(|b| Uuid::from_slice(&b).ok()).unwrap_or_default(),
        encrypted_blob: blob,
        lamport_clock: clock,
        conversation_id: conv_id,
        sender_id: sender,
        content_type: ct,
        priority: pri,
        delivery_mode: dm,
    }).collect();

    Ok((messages, has_more))
}

#[derive(Debug, thiserror::Error, serde::Serialize)]
pub enum SyncError {
    #[error("Unauthorized: {0}")]
    Unauthorized(&'static str),
    #[error("Internal error: {0}")]
    Internal(String),
}

impl axum::response::IntoResponse for SyncError {
    fn into_response(self) -> axum::response::Response {
        let (status, code) = match &self {
            Self::Unauthorized(_) => (axum::http::StatusCode::UNAUTHORIZED, "unauthorized"),
            Self::Internal(_) => (axum::http::StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
        };
        (status, Json(ApiError { code, message: self.to_string() })).into_response()
    }
}
