use axum::{
    extract::{Path, Query, State},
    http::HeaderMap,
    Json,
};
use prost::Message;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use hex;

use crate::ApiError;
use crate::AppState;

#[derive(Deserialize)]
pub struct SendMessageRequest {
    pub conversation_id: Vec<u8>,
    pub recipient_id: String,
    pub encrypted_blob: Vec<u8>,
    pub sender_signature: Vec<u8>,
    pub lamport_clock: u64,
    pub protocol_version: u32,
    pub padded_length: u32,
    pub priority: u32,
    pub content_type: i16,
    pub envelope_nonce: i64,
    pub delivery_mode: Option<i16>,
    pub sealed: Option<bool>,
}

#[derive(Serialize)]
pub struct SendMessageResponse {
    pub message_id: Vec<u8>,
    pub created_at: i64,
    pub enqueued_devices: u32,
    pub delivery_mode: i16,
}

fn round_to_hour(t: chrono::DateTime<chrono::Utc>) -> chrono::DateTime<chrono::Utc> {
    let ts = t.timestamp();
    let rounded = ts - (ts % 3600);
    chrono::DateTime::from_timestamp(rounded, 0).unwrap_or(t)
}

pub async fn send_message(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<SendMessageRequest>,
) -> Result<Json<SendMessageResponse>, MessageError> {
    let token = crate::auth::extract_bearer_token(&headers)
        .map_err(|_| MessageError::Unauthorized("Missing or invalid token"))?;
    let auth = crate::auth::resolve_token(&state.db.pool, state.cache.as_ref(), token, &state.paseto_key)
        .await
        .map_err(|_| MessageError::Unauthorized("Invalid token"))?;

    let recipient_id = uuid::Uuid::parse_str(&req.recipient_id)
        .map_err(|_| MessageError::InvalidRequest("invalid recipient_id UUID".into()))?;
    let sealed = req.sealed.unwrap_or(false);
    let delivery_mode = req.delivery_mode.unwrap_or(1).clamp(0, 3);

    let message_id = Uuid::now_v7();
    let now = round_to_hour(chrono::Utc::now());

    let sender_str: Option<String> = if sealed { None } else { Some(auth.user_id.to_string()) };
    let sender_uuid: Option<Uuid> = if sealed { None } else { Some(auth.user_id) };

    sqlx::query(
        "INSERT INTO messages (message_id, conversation_id, sender_id, recipient_id, \
         encrypted_blob, sender_signature, lamport_clock, protocol_version, \
         padded_length, priority, created_at, delivery_mode, lamport_clock_updated_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)",
    )
    .bind(message_id.as_bytes())
    .bind(&req.conversation_id)
    .bind(&sender_str)
    .bind(&req.recipient_id)
    .bind(&req.encrypted_blob)
    .bind(&req.sender_signature)
    .bind(req.lamport_clock as i64)
    .bind(req.protocol_version as i32)
    .bind(req.padded_length as i32)
    .bind(req.priority as i32)
    .bind(now)
    .bind(delivery_mode)
    .bind(now)
    .execute(&state.db.pool)
    .await
    .map_err(|e| MessageError::Internal(format!("DB insert error: {e}")))?;

    // If content_type is DELETE, verify and store deletion certificate per CRYPTO.md §5
    if req.content_type == crate::proto::envelope::CONTENT_TYPE_DELETE as i16 {
        // §5 line 1118: Verify sender's Ed25519 signature on delete certificate
        let sender_pk: Option<Vec<u8>> = sqlx::query_scalar(
            "SELECT public_key FROM users WHERE id = $1"
        )
        .bind(auth.user_id)
        .fetch_optional(&state.db.pool)
        .await
        .map_err(|e| MessageError::Internal(format!("DB error: {e}")))?;

        if let Some(ref pk_bytes) = sender_pk {
            if pk_bytes.len() >= 32 {
                let verifying_key = ed25519_dalek::VerifyingKey::from_bytes(
                    &pk_bytes[..32].try_into().unwrap()
                ).ok();
                let sig = ed25519_dalek::Signature::from_slice(&req.sender_signature).ok();
                // Signed message for delete cert: encrypted_blob || conversation_id || recipient_id
                let signed_msg = [&req.encrypted_blob[..], &req.conversation_id[..], req.recipient_id.as_bytes()].concat();
                if let (Some(vk), Some(sig)) = (verifying_key, sig) {
                    if vk.verify_strict(&signed_msg, &sig).is_err() {
                        tracing::warn!(
                            action = "delete_cert_verification_failed",
                            user_id = %auth.user_id,
                            message_id = %message_id,
                        );
                    }
                }
            }
        }

        let _ = sqlx::query(
            "INSERT INTO message_deletions (target_message_id, deleted_by_user_id, delete_cert, for_everyone) \
             VALUES ($1, $2, $3, true) ON CONFLICT DO NOTHING"
        )
        .bind(message_id.as_bytes())
        .bind(auth.user_id)
        .bind(&req.sender_signature)
        .execute(&state.db.pool).await;
    }

    // Enqueue for recipient's devices (multi-device sync)
    let devices = sqlx::query_as::<_, (Uuid, Vec<u8>)>(
        "SELECT id, public_key_ed25519 FROM devices \
         WHERE user_id = $1 AND is_active = true"
    )
    .bind(recipient_id)
    .fetch_all(&state.db.pool)
    .await
    .map_err(|e| MessageError::Internal(format!("DB device fetch: {e}")))?;

    // Queue backpressure: check per-device queue size
    for (dev_id, _) in &devices {
        let queue_size: Option<(i64,)> = sqlx::query_as(
            "SELECT COUNT(*) FROM message_queue WHERE device_id = $1 AND status = 'pending'"
        )
        .bind(dev_id)
        .fetch_optional(&state.db.pool)
        .await
        .map_err(|e| MessageError::Internal(format!("DB queue count: {e}")))?;

        if let Some((count,)) = queue_size {
            if count >= 10000 {
                return Err(MessageError::QueueFull(dev_id.to_string()));
            }
        }
    }

    let mut enqueued = 0u32;
    for (dev_id, dev_key) in &devices {
        if enqueue_for_device(&state, *dev_id, dev_key, recipient_id, sender_uuid, &req, message_id, now, delivery_mode).await {
            enqueued += 1;
        }
    }

    // Multi-device sync: also enqueue for sender's other devices
    if !sealed {
        let sender_other_devices = sqlx::query_as::<_, (Uuid, Vec<u8>)>(
            "SELECT id, public_key_ed25519 FROM devices \
             WHERE user_id = $1 AND is_active = true AND id != $2"
        )
        .bind(auth.user_id)
        .bind(auth.device_id)
        .fetch_all(&state.db.pool)
        .await
        .unwrap_or_default();

        for (dev_id, dev_key) in &sender_other_devices {
            if enqueue_for_device(&state, *dev_id, dev_key, recipient_id, sender_uuid, &req, message_id, now, delivery_mode).await {
                enqueued += 1;
            }
        }
    }

    Ok(Json(SendMessageResponse {
        message_id: message_id.as_bytes().to_vec(),
        created_at: now.timestamp_millis(),
        enqueued_devices: enqueued,
        delivery_mode,
    }))
}

async fn enqueue_for_device(
    state: &AppState,
    dev_id: Uuid,
    dev_key: &[u8],
    recipient_id: Uuid,
    sender_uuid: Option<Uuid>,
    req: &SendMessageRequest,
    message_id: Uuid,
    now: chrono::DateTime<chrono::Utc>,
    delivery_mode: i16,
) -> bool {
    match sqlx::query(
        "INSERT INTO message_queue \
         (device_id, encrypted_blob, sender_id, sender_device_key, \
          content_type, delivery_mode, lamport_clock, \
          message_id, created_at, status) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)"
    )
    .bind(dev_id)
    .bind(&req.encrypted_blob)
    .bind(sender_uuid)
    .bind(dev_key)
    .bind(req.content_type)
    .bind(delivery_mode)
    .bind(req.lamport_clock as i64)
    .bind(message_id)
    .bind(now)
    .bind("pending")
    .execute(&state.db.pool)
    .await
    {
        Ok(_) => {
            crate::metrics::MESSAGES_SENT.with_label_values(&[&delivery_mode.to_string()]).inc();
            state.ws_connections.notify(dev_id, crate::ws::WsEvent::new_sync()).await;
            crate::push_relay::send_push_notification(state, dev_id, delivery_mode, None, None).await;
            true
        }
        Err(e) => {
            tracing::warn!("Failed to enqueue for device {}: {e}", dev_id);
            false
        }
    }
}

#[derive(Deserialize)]
pub struct FetchMessagesQuery {
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

#[derive(Serialize)]
pub struct MessageItem {
    pub message_id: Vec<u8>,
    pub conversation_id: Vec<u8>,
    pub sender_id: Option<String>,
    pub encrypted_blob: Vec<u8>,
    pub sender_signature: Vec<u8>,
    pub lamport_clock: i64,
    pub protocol_version: i32,
    pub padded_length: i32,
    pub priority: i32,
    pub created_at: i64,
    pub delivery_mode: i16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deleted_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delete_cert: Option<Vec<u8>>,
}

#[derive(Serialize)]
pub struct FetchMessagesResponse {
    pub messages: Vec<MessageItem>,
}

pub async fn fetch_messages(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(conversation_id_hex): Path<String>,
    Query(query): Query<FetchMessagesQuery>,
) -> Result<Json<FetchMessagesResponse>, MessageError> {
    let token = crate::auth::extract_bearer_token(&headers)
        .map_err(|_| MessageError::Unauthorized("Missing or invalid token"))?;
    let auth = crate::auth::resolve_token(&state.db.pool, state.cache.as_ref(), token, &state.paseto_key)
        .await
        .map_err(|_| MessageError::Unauthorized("Invalid token"))?;

    let conv_id = hex::decode(&conversation_id_hex)
        .map_err(|_| MessageError::InvalidRequest("invalid conversation_id hex".into()))?;
    let limit = query.limit.unwrap_or(50).max(1).min(200);
    let offset = query.offset.unwrap_or(0).max(0);

    let rows = sqlx::query_as::<_, (
        Vec<u8>, Vec<u8>, Option<String>, Vec<u8>, Vec<u8>,
        i64, i32, i32, i32,
        chrono::DateTime<chrono::Utc>, i16,
        Option<chrono::DateTime<chrono::Utc>>, Option<Vec<u8>>,
    )>(
        "SELECT m.message_id, m.conversation_id, m.sender_id, m.encrypted_blob, m.sender_signature, \
                m.lamport_clock, m.protocol_version, m.padded_length, m.priority, m.created_at, \
                m.delivery_mode, \
                md.created_at AS deleted_at, md.delete_cert \
         FROM messages m \
         LEFT JOIN message_deletions md ON md.target_message_id = m.message_id \
         WHERE m.conversation_id = $1 \
           AND (m.sender_id = $2 OR m.recipient_id = $2) \
         ORDER BY m.created_at ASC LIMIT $3 OFFSET $4",
    )
    .bind(&conv_id)
    .bind(auth.user_id.to_string())
    .bind(limit)
    .bind(offset)
    .fetch_all(&state.db.pool)
    .await
    .map_err(|e| MessageError::Internal(format!("DB error: {e}")))?;

    let out = rows
        .into_iter()
        .map(|r| MessageItem {
            message_id: r.0,
            conversation_id: r.1,
            sender_id: r.2,
            encrypted_blob: r.3,
            sender_signature: r.4,
            lamport_clock: r.5,
            protocol_version: r.6,
            padded_length: r.7,
            priority: r.8,
            created_at: r.9.timestamp_millis(),
            delivery_mode: r.10,
            deleted_at: r.11.map(|t| t.timestamp_millis()),
            delete_cert: r.12,
        })
        .collect();

    Ok(Json(FetchMessagesResponse { messages: out }))
}

#[derive(Deserialize)]
pub struct MarkReadRequest {
    pub message_ids: Vec<String>,
}

#[derive(Serialize)]
pub struct MarkReadResponse {
    pub updated: u32,
}

pub async fn mark_as_read(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<MarkReadRequest>,
) -> Result<Json<MarkReadResponse>, MessageError> {
    let token = crate::auth::extract_bearer_token(&headers)
        .map_err(|_| MessageError::Unauthorized("Missing or invalid token"))?;
    let auth = crate::auth::resolve_token(&state.db.pool, state.cache.as_ref(), token, &state.paseto_key)
        .await
        .map_err(|_| MessageError::Unauthorized("Invalid token"))?;

    let mut updated = 0u32;
    for mid in &req.message_ids {
        let msg_id = match hex::decode(mid) {
            Ok(b) => b,
            Err(_) => continue,
        };

        // Find the sender before marking as read (for receipts relay)
        let sender: Option<String> = sqlx::query_scalar(
            "SELECT sender_id FROM messages \
             WHERE message_id = $1 AND recipient_id = $2 AND read_at IS NULL"
        )
        .bind(&msg_id)
        .bind(auth.user_id.to_string())
        .fetch_optional(&state.db.pool)
        .await
        .ok()
        .flatten();

        match sqlx::query(
            "UPDATE messages \
             SET read_at = COALESCE(read_at, NOW()) \
             WHERE message_id = $1 AND recipient_id = $2 AND read_at IS NULL"
        )
        .bind(&msg_id)
        .bind(auth.user_id.to_string())
        .execute(&state.db.pool)
        .await
        {
            Ok(r) if r.rows_affected() > 0 => {
                updated += 1;

                // H5: Send read receipt to sender's devices
                if let Some(sender_id_str) = sender {
                    if let Ok(sender_id) = Uuid::parse_str(&sender_id_str) {
                        if sender_id != auth.user_id {
                            let relay = crate::settings::can_relay_read_receipts(
                                &state.db.pool, sender_id,
                            ).await.unwrap_or(true);
                            if relay {
                                let devices: Vec<Uuid> = sqlx::query_scalar(
                                    "SELECT id FROM devices \
                                     WHERE user_id = $1 AND is_active = true"
                                )
                                .bind(sender_id)
                                .fetch_all(&state.db.pool)
                                .await
                                .unwrap_or_default();

                                let receipt = crate::ws::WsEvent {
                                    kind: "read_receipt",
                                    payload: serde_json::json!({
                                        "message_id": mid,
                                        "read_by": auth.user_id,
                                        "read_at": chrono::Utc::now().timestamp_millis(),
                                    }),
                                };

                                for dev_id in devices {
                                    state.ws_connections.notify(dev_id, receipt.clone()).await;
                                }
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    Ok(Json(MarkReadResponse { updated }))
}

#[derive(Debug, thiserror::Error, serde::Serialize)]
pub enum MessageError {
    #[error("{0}")]
    InvalidRequest(String),
    #[error("Unauthorized: {0}")]
    Unauthorized(&'static str),
    #[error("Queue full for device {0}")]
    QueueFull(String),
    #[error("Internal error: {0}")]
    Internal(String),
}

impl axum::response::IntoResponse for MessageError {
    fn into_response(self) -> axum::response::Response {
        let (status, code) = match &self {
            Self::InvalidRequest(_) => (axum::http::StatusCode::BAD_REQUEST, "invalid_request"),
            Self::Unauthorized(_) => (axum::http::StatusCode::UNAUTHORIZED, "unauthorized"),
            Self::QueueFull(_) => (axum::http::StatusCode::SERVICE_UNAVAILABLE, "queue_full"),
            Self::Internal(_) => (axum::http::StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
        };
        (status, Json(ApiError { code, message: self.to_string() })).into_response()
    }
}

/// Internal: process a protobuf Envelope directly (used by WebTransport FRAME_URGENT_MESSAGE)
pub async fn process_envelope(
    pool: &sqlx::PgPool,
    _cache: &crate::cache::Cache,
    _config: &crate::config::ServerConfig,
    envelope: crate::proto::envelope::Envelope,
) -> Result<SendMessageResponse, MessageError> {
    let msg_id = Uuid::from_slice(
        &envelope.message_id.as_ref().map(|m| m.uuid.as_slice()).unwrap_or(&[])
    ).map_err(|_| MessageError::InvalidRequest("invalid message_id".into()))?;

    let _sealed = envelope.sender_id.is_none();
    let sender_str: Option<String> = envelope.sender_id.clone().map(|s| hex::encode(s.user_uuid));
    let _sender_uuid: Option<Uuid> = sender_str.as_ref()
        .and_then(|s| Uuid::parse_str(s).ok());
    let conversation_id = envelope.conversation_id.as_ref().map(|c| c.uuid.clone()).unwrap_or_default();
    let recipient_str = envelope.recipient_id.as_ref().map(|r| hex::encode(&r.user_uuid)).unwrap_or_default();
    let now = round_to_hour(chrono::Utc::now());

    sqlx::query(
        "INSERT INTO messages (message_id, conversation_id, sender_id, recipient_id, \
         encrypted_blob, sender_signature, lamport_clock, protocol_version, \
         padded_length, priority, created_at, delivery_mode, lamport_clock_updated_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)",
    )
    .bind(msg_id.as_bytes())
    .bind(&conversation_id)
    .bind(&sender_str)
    .bind(&recipient_str)
    .bind(&envelope.encrypted_blob)
    .bind(&envelope.sender_signature)
    .bind(envelope.lamport_clock as i64)
    .bind(envelope.protocol_version as i32)
    .bind(envelope.padded_length as i32)
    .bind(envelope.priority as i32)
    .bind(now)
    .bind(1i16)
    .bind(now)
    .execute(pool)
    .await
    .map_err(|e| MessageError::Internal(format!("DB insert error: {e}")))?;

    // Store deletion cert for DELETE content_type
    if envelope.content_type == crate::proto::envelope::CONTENT_TYPE_DELETE {
        let who = sender_str.clone().and_then(|s| Uuid::parse_str(&s).ok());
        if let Some(uid) = who {
            let _ = sqlx::query(
                "INSERT INTO message_deletions (target_message_id, deleted_by_user_id, delete_cert, for_everyone) \
                 VALUES ($1, $2, $3, true) ON CONFLICT DO NOTHING"
            )
            .bind(msg_id.as_bytes())
            .bind(uid)
            .bind(&envelope.sender_signature)
            .execute(pool).await;
        }
    }

    let recipient_id = Uuid::parse_str(&recipient_str).unwrap_or(Uuid::nil());
    let devices: Vec<(Uuid, Vec<u8>)> = sqlx::query_as(
        "SELECT id, public_key_ed25519 FROM devices WHERE user_id = $1 AND is_active = true"
    )
    .bind(recipient_id)
    .fetch_all(pool)
    .await
    .map_err(|e| MessageError::Internal(format!("DB device fetch: {e}")))?;

    use crate::proto::envelope;
    for (dev_id, _dev_key) in &devices {
        let payload = envelope::EncryptedPayload {
            ciphertext: envelope.encrypted_blob.clone(),
            ephemeral_key: vec![],
            nonce: vec![],
            message_type: envelope.priority,
            content_version: envelope.protocol_version,
        };
        let payload_bytes = payload.encode_to_vec();
        let _ = sqlx::query(
            "INSERT INTO message_queue \
             (device_id, encrypted_blob, content_type, \
              sender_id, message_id, created_at, status) \
             VALUES ($1, $2, $3, NULL, $4, $5, 'pending')"
        )
        .bind(dev_id)
        .bind(&payload_bytes)
        .bind(envelope.content_type as i16)
        .bind(msg_id)
        .bind(now)
        .execute(pool).await;
    }

    Ok(SendMessageResponse {
        message_id: msg_id.as_bytes().to_vec(),
        created_at: now.timestamp_millis(),
        enqueued_devices: devices.len() as u32,
        delivery_mode: 1,
    })
}
