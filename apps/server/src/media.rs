use std::time::Duration;

use axum::{
    extract::{Multipart, Path, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Redirect},
    Json,
};
use serde::Serialize;
use sha2::{Digest, Sha256};

/// Allowed MIME type prefixes per PROTOCOL.md §5
const ALLOWED_MIME_PREFIXES: &[&str] = &[
    "image/",
    "audio/",
    "video/",
    "text/plain",
    "application/pdf",
];

const VOICE_MIME_TYPES: &[&str] = &[
    "audio/ogg",
    "audio/opus",
    "audio/webm",
    "audio/mp4",
    "audio/aac",
    "audio/mp3",
];

const MAX_VOICE_DURATION_SECS: u32 = 600; // 10 minutes
const MAX_VOICE_FILE_SIZE: usize = 10 * 1024 * 1024; // 10MB
use uuid::Uuid;

use crate::ApiError;
use crate::AppState;

fn pad_file_to_1mb(data: &mut Vec<u8>) {
    let target = 1_048_576usize;
    if data.len() < target {
        let pad_len = target - data.len();
        let mut rng = rand::thread_rng();
        use rand::Rng;
        data.extend(std::iter::repeat_with(|| rng.r#gen::<u8>()).take(pad_len));
    }
}

#[derive(Serialize)]
pub struct UploadResponse {
    pub media_id: String,
    pub size: u64,
    pub thumbnail_media_id: Option<String>,
    pub upload_url: String,
}

/// Voice message upload endpoint
/// Accepts encrypted OGG/Opus audio with duration_sec metadata.
/// Audio is expected to be pre-encrypted client-side with XChaCha20-Poly1305.
#[derive(serde::Deserialize)]
pub struct VoiceUploadRequest {
    pub encrypted_blob: Vec<u8>,
    pub encrypted_key: Vec<u8>,
    pub mime_type: String,
    pub duration_sec: u32,
    pub file_size: u32,
    pub message_id: String,
    pub conversation_id: String,
}

#[derive(serde::Serialize)]
pub struct VoiceUploadResponse {
    pub media_id: String,
    pub duration_sec: u32,
    pub size: u64,
    pub upload_url: String,
}

pub async fn upload_voice_message(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<VoiceUploadRequest>,
) -> Result<Json<VoiceUploadResponse>, MediaError> {
    let auth = crate::auth::authenticate_request(&state, &headers)
        .await
        .map_err(|_| MediaError::Unauthorized("Invalid token"))?;

    let s3 = state.s3.as_ref()
        .ok_or(MediaError::Internal("S3 not configured".into()))?;

    // Validate MIME type
    let mime_lower = body.mime_type.to_lowercase();
    let allowed = VOICE_MIME_TYPES.iter().any(|m| mime_lower == *m)
        || mime_lower.starts_with("audio/");
    if !allowed {
        return Err(MediaError::Validation(format!("unsupported voice mime: {}", body.mime_type)));
    }

    // Validate duration
    if body.duration_sec == 0 || body.duration_sec > MAX_VOICE_DURATION_SECS {
        return Err(MediaError::Validation(format!(
            "invalid voice duration: {} (max {})", body.duration_sec, MAX_VOICE_DURATION_SECS
        )));
    }

    // Validate size
    if body.encrypted_blob.len() > MAX_VOICE_FILE_SIZE || body.file_size as usize > MAX_VOICE_FILE_SIZE {
        return Err(MediaError::Validation(format!(
            "voice message too large: {} (max {})", body.file_size, MAX_VOICE_FILE_SIZE
        )));
    }

    use sha2::Digest;
    let hash = sha2::Sha256::digest(&body.encrypted_blob);
    let media_id = hex::encode(hash);

    // Pad to 1MB
    let mut file_data = body.encrypted_blob.clone();
    pad_file_to_1mb(&mut file_data);

    let object_key = format!("voice/{media_id}");

    // Check dedup
    let existing: Option<(String,)> = sqlx::query_as(
        "SELECT object_key FROM media_metadata WHERE media_id = $1 LIMIT 1"
    )
    .bind(&media_id)
    .fetch_optional(&state.db.pool)
    .await
    .map_err(|e| MediaError::Internal(format!("DB error: {e}")))?;

    if existing.is_none() {
        s3.put_object()
            .bucket(&state.config.s3_bucket)
            .key(&object_key)
            .body(file_data.into())
            .content_type(&body.mime_type)
            .send()
            .await
            .map_err(|e| MediaError::Internal(format!("S3 upload: {e}")))?;
    }

    sqlx::query(
        "INSERT INTO media_metadata (id, user_id, media_id, object_key, mime_type, file_size, encrypted_key) \
         VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT (media_id) DO NOTHING"
    )
    .bind(Uuid::now_v7())
    .bind(auth.user_id)
    .bind(&media_id)
    .bind(&object_key)
    .bind(&body.mime_type)
    .bind(body.file_size as i64)
    .bind(&body.encrypted_key)
    .execute(&state.db.pool)
    .await
    .ok();

    let upload_url = format!("https://{}/api/v1/media/{}", state.config.domain, media_id);
    Ok(Json(VoiceUploadResponse {
        media_id,
        duration_sec: body.duration_sec,
        size: body.file_size as u64,
        upload_url,
    }))
}

pub async fn upload_media(
    State(state): State<AppState>,
    headers: HeaderMap,
    mut multipart: Multipart,
) -> Result<Json<UploadResponse>, MediaError> {
    let auth = crate::auth::authenticate_request(&state, &headers)
        .await
        .map_err(|_| MediaError::Unauthorized("Invalid token"))?;

    let s3 = state.s3.as_ref()
        .ok_or(MediaError::Internal("S3 not configured".into()))?;

    let mut file_data = Vec::new();
    let mut encrypted_key = Vec::new();
    let mut thumbnail_data: Option<Vec<u8>> = None;
    let mut content_type = "application/octet-stream".to_string();

    while let Ok(Some(field)) = multipart.next_field().await {
        let name = field.name().unwrap_or("").to_string();
        match name.as_str() {
            "file" => {
                content_type = field.content_type().unwrap_or("application/octet-stream").to_string().to_lowercase();
                file_data = field.bytes().await.map_err(|_| MediaError::Validation("file read error".into()))?.to_vec();
            }
            "encrypted_key" => {
                encrypted_key = field.bytes().await.map_err(|_| MediaError::Validation("key read error".into()))?.to_vec();
            }
            "thumbnail" => {
                thumbnail_data = Some(field.bytes().await.map_err(|_| MediaError::Validation("thumb read error".into()))?.to_vec());
            }
            _ => {}
        }
    }

    if file_data.is_empty() {
        return Err(MediaError::Validation("no file provided".into()));
    }

    // Validate MIME type per PROTOCOL.md §5
    let allowed = ALLOWED_MIME_PREFIXES.iter().any(|p| content_type.starts_with(p));
    if !allowed {
        return Err(MediaError::Validation(format!("unsupported content type: {content_type}")));
    }

    if file_data.len() > 50 * 1024 * 1024 {
        return Err(MediaError::Validation("file too large (max 50MB)".into()));
    }

    // Bandwidth tracking per DEVOPS.md: 100 MB/h/user
    let user_bw_key = format!("bw:{}", auth.user_id);
    let max_bw: u64 = 100 * 1024 * 1024;
    if !state.cache.check_bandwidth(&user_bw_key, file_data.len() as u64, max_bw).await {
        return Err(MediaError::Validation("upload bandwidth limit exceeded (100 MB/h)".into()));
    }

    // Pad file to 1MB multiple per PROTOCOL.md §5
    let _original_size = file_data.len();
    pad_file_to_1mb(&mut file_data);

    let hash = Sha256::digest(&file_data);
    let media_id = hex::encode(hash);
    let object_key = format!("media/{media_id}");
    let file_len = file_data.len() as u64;

    // Server-side dedup: check if already uploaded
    let existing: Option<(String,)> = sqlx::query_as(
        "SELECT object_key FROM media_metadata WHERE media_id = $1 LIMIT 1"
    )
    .bind(&media_id)
    .fetch_optional(&state.db.pool)
    .await
    .map_err(|e| MediaError::Internal(format!("DB error: {e}")))?;

    if existing.is_none() {
        s3.put_object()
            .bucket(&state.config.s3_bucket)
            .key(&object_key)
            .body(file_data.into())
            .content_type(&content_type)
            .send()
            .await
            .map_err(|e| MediaError::Internal(format!("S3 upload: {e}")))?;
    }

    sqlx::query(
        "INSERT INTO media_metadata (id, user_id, media_id, object_key, mime_type, file_size, encrypted_key) \
         VALUES ($1, $2, $3, $4, $5, $6, $7) \
         ON CONFLICT (media_id) DO NOTHING"
    )
    .bind(Uuid::now_v7())
    .bind(auth.user_id)
    .bind(&media_id)
    .bind(&object_key)
    .bind(&content_type)
    .bind(file_len as i64)
    .bind(&encrypted_key)
    .execute(&state.db.pool)
    .await
    .ok();

    // Upload thumbnail if provided
    let thumbnail_media_id = if let Some(thumb) = thumbnail_data {
        let thumb_hash = Sha256::digest(&thumb);
        let thumb_id = format!("{}.thumb", hex::encode(thumb_hash));
        let thumb_key = format!("media/{media_id}/thumb");

        let thumb_exists: Option<(String,)> = sqlx::query_as(
            "SELECT object_key FROM media_metadata WHERE media_id = $1 LIMIT 1"
        )
        .bind(&thumb_id)
        .fetch_optional(&state.db.pool)
        .await
        .ok()
        .flatten();

        if thumb_exists.is_none() {
            let _ = s3.put_object()
                .bucket(&state.config.s3_bucket)
                .key(&thumb_key)
                .body(thumb.into())
                .content_type("image/jpeg")
                .send()
                .await;
        }

        sqlx::query(
            "INSERT INTO media_metadata (id, user_id, media_id, object_key, mime_type, file_size, encrypted_key) \
             VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT (media_id) DO NOTHING"
        )
        .bind(Uuid::now_v7())
        .bind(auth.user_id)
        .bind(&thumb_id)
        .bind(&thumb_key)
        .bind("image/jpeg")
        .bind(0i64)
        .bind(Vec::<u8>::new())
        .execute(&state.db.pool)
        .await
        .ok();

        Some(thumb_id)
    } else {
        None
    };

    let upload_url = format!("https://{}/api/v1/media/{}", state.config.domain, media_id);
    Ok(Json(UploadResponse {
        media_id,
        size: file_len,
        thumbnail_media_id,
        upload_url,
    }))
}

pub async fn get_media(
    State(state): State<AppState>,
    Path(media_id): Path<String>,
    headers: HeaderMap,
) -> Result<axum::response::Response, MediaError> {
    let _auth = crate::auth::authenticate_request(&state, &headers)
        .await
        .map_err(|_| MediaError::Unauthorized("Invalid token"))?;

    let s3 = state.s3.as_ref()
        .ok_or(MediaError::Internal("S3 not configured".into()))?;

    let object_key = format!("media/{media_id}");

    let cache_ttl = if state.config.cdn_enabled {
        state.config.cdn_cache_ttl_secs
    } else {
        3600
    };

    match s3.get_object()
        .bucket(&state.config.s3_bucket)
        .key(&object_key)
        .presigned(aws_sdk_s3::presigning::PresigningConfig::expires_in(Duration::from_secs(cache_ttl as u64)).unwrap())
        .await
    {
        Ok(presigned) => Ok((
            StatusCode::FOUND,
            [
                (header::LOCATION, presigned.uri().to_string()),
                (header::CACHE_CONTROL, format!("public, max-age={cache_ttl}, immutable").parse().unwrap()),
            ],
        ).into_response()),
        Err(_) => {
            let resp = s3.get_object()
                .bucket(&state.config.s3_bucket)
                .key(&object_key)
                .send()
                .await
                .map_err(|_| MediaError::NotFound("media not found".into()))?;

            let body = resp.body.collect().await
                .map_err(|e| MediaError::Internal(format!("S3 stream: {e}")))?;
            let ct = resp.content_type.unwrap_or_else(|| "application/octet-stream".to_string());

            Ok((StatusCode::OK, [(axum::http::header::CONTENT_TYPE, ct)], body.into_bytes()).into_response())
        }
    }
}

pub async fn get_media_thumbnail(
    State(state): State<AppState>,
    Path(media_id): Path<String>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, MediaError> {
    let _auth = crate::auth::authenticate_request(&state, &headers)
        .await
        .map_err(|_| MediaError::Unauthorized("Invalid token"))?;

    let s3 = state.s3.as_ref()
        .ok_or(MediaError::Internal("S3 not configured".into()))?;

    let object_key = format!("media/{media_id}/thumb");

    match s3.get_object()
        .bucket(&state.config.s3_bucket)
        .key(&object_key)
        .presigned(aws_sdk_s3::presigning::PresigningConfig::expires_in(Duration::from_secs(3600)).unwrap())
        .await
    {
        Ok(presigned) => Ok(Redirect::temporary(&presigned.uri().to_string())),
        Err(_) => Err(MediaError::NotFound("thumbnail not found".into())),
    }
}

// ─── Profile Photo (§8c) ─────────────────────────────────

#[derive(Serialize)]
pub struct ProfilePhotoResponse {
    pub media_id: String,
}

pub async fn upload_profile_photo(
    State(state): State<AppState>,
    headers: HeaderMap,
    mut multipart: Multipart,
) -> Result<Json<ProfilePhotoResponse>, MediaError> {
    let auth = crate::auth::authenticate_request(&state, &headers)
        .await
        .map_err(|_| MediaError::Unauthorized("Invalid token"))?;

    let s3 = state.s3.as_ref()
        .ok_or(MediaError::Internal("S3 not configured".into()))?;

    let mut file_data = Vec::new();
    let mut content_type = "application/octet-stream".to_string();

    while let Ok(Some(field)) = multipart.next_field().await {
        let name = field.name().unwrap_or("").to_string();
        if name == "photo" {
            let mime = field.content_type().unwrap_or("image/jpeg").to_string();
            if !mime.starts_with("image/") {
                return Err(MediaError::Validation("Only image files allowed".into()));
            }
            content_type = mime;
            file_data = field.bytes().await.map_err(|e| MediaError::Internal(format!("Multipart read: {e}")))?.to_vec();
        }
    }

    if file_data.is_empty() {
        return Err(MediaError::Validation("No photo file provided".into()));
    }

    let object_key = format!("profile/{}", auth.user_id);
    let media_id = format!("profile_{}", auth.user_id);

    let _ = s3.put_object()
        .bucket(&state.config.s3_bucket)
        .key(&object_key)
        .body(file_data.clone().into())
        .content_type(&content_type)
        .send()
        .await
        .map_err(|e| MediaError::Internal(format!("S3 upload: {e}")))?;

    sqlx::query(
        "INSERT INTO media_metadata (id, user_id, media_id, object_key, mime_type, file_size, encrypted_key) \
         VALUES ($1, $2, $3, $4, $5, $6, $7) \
         ON CONFLICT (media_id) DO UPDATE SET mime_type = $5, file_size = $6"
    )
    .bind(Uuid::now_v7())
    .bind(auth.user_id)
    .bind(&media_id)
    .bind(&object_key)
    .bind(&content_type)
    .bind(file_data.len() as i64)
    .bind(Vec::<u8>::new())
    .execute(&state.db.pool)
    .await
    .map_err(|e| MediaError::Internal(format!("DB insert: {e}")))?;

    sqlx::query("UPDATE users SET avatar_url = $1, updated_at = NOW() WHERE id = $2")
        .bind(&media_id)
        .bind(auth.user_id)
        .execute(&state.db.pool)
        .await
        .map_err(|e| MediaError::Internal(format!("DB update: {e}")))?;

    Ok(Json(ProfilePhotoResponse { media_id }))
}

pub async fn get_profile_photo(
    State(state): State<AppState>,
    Path(user_id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<axum::response::Response, MediaError> {
    let auth = crate::auth::authenticate_request(&state, &headers)
        .await
        .map_err(|_| MediaError::Unauthorized("Invalid token"))?;

    // Privacy check: can viewer see target's profile photo?
    let visible = crate::settings::can_see_profile_photo(&state.db.pool, auth.user_id, user_id)
        .await
        .unwrap_or(true);
    if !visible {
        return Err(MediaError::Forbidden("Profile photo hidden".into()));
    }

    let s3 = state.s3.as_ref()
        .ok_or(MediaError::Internal("S3 not configured".into()))?;

    let object_key = format!("profile/{user_id}");

    match s3.get_object()
        .bucket(&state.config.s3_bucket)
        .key(&object_key)
        .presigned(aws_sdk_s3::presigning::PresigningConfig::expires_in(Duration::from_secs(3600)).unwrap())
        .await
    {
        Ok(presigned) => Ok((
            axum::http::StatusCode::FOUND,
            [(axum::http::header::LOCATION, presigned.uri().to_string())],
        ).into_response()),
        Err(_) => {
            let resp = s3.get_object()
                .bucket(&state.config.s3_bucket)
                .key(&object_key)
                .send()
                .await
                .map_err(|_| MediaError::NotFound("profile photo not found".into()))?;

            let body = resp.body.collect().await
                .map_err(|e| MediaError::Internal(format!("S3 stream: {e}")))?;
            let ct = resp.content_type.unwrap_or_else(|| "image/jpeg".to_string());

            Ok((
                axum::http::StatusCode::OK,
                [(axum::http::header::CONTENT_TYPE, ct)],
                body.into_bytes(),
            ).into_response())
        }
    }
}

/// CDN cache purge via Cloudflare API (REALTIME.md §6)
pub async fn purge_cdn_cache(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>, MediaError> {
    let _auth = crate::auth::authenticate_request(&state, &headers)
        .await
        .map_err(|_| MediaError::Unauthorized("Invalid token"))?;

    if !state.config.cdn_enabled {
        return Err(MediaError::Internal("CDN not configured".into()));
    }

    let files = body.get("files").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    let zone_id = state.config.cdn_zone_id.as_deref().unwrap_or("");
    let api_token = state.config.cdn_api_token.as_deref().unwrap_or("");

    if zone_id.is_empty() || api_token.is_empty() {
        return Err(MediaError::Internal("CDN zone/token not configured".into()));
    }

    let urls: Vec<String> = files
        .iter()
        .filter_map(|v| v.as_str().map(|s| s.to_string()))
        .collect();

    if urls.is_empty() {
        return Ok(Json(serde_json::json!({"purged": false, "reason": "no files specified"})));
    }

    let client = reqwest::Client::new();
    let response = client
        .post(format!(
            "https://api.cloudflare.com/client/v4/zones/{}/purge_cache",
            zone_id
        ))
        .header("Authorization", format!("Bearer {}", api_token))
        .header("Content-Type", "application/json")
        .json(&serde_json::json!({
            "files": urls,
        }))
        .send()
        .await
        .map_err(|e| MediaError::Internal(format!("Cloudflare API error: {e}")))?;

    let status = response.status();
    let body: serde_json::Value = response
        .json()
        .await
        .unwrap_or(serde_json::json!({"error": "parse failed"}));

    Ok(Json(serde_json::json!({
        "purged": status.is_success(),
        "status": status.as_u16(),
        "response": body,
        "files_count": urls.len(),
    })))
}

pub async fn delete_media(
    State(state): State<AppState>,
    Path(media_id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, MediaError> {
    let auth = crate::auth::authenticate_request(&state, &headers)
        .await
        .map_err(|_| MediaError::Unauthorized("Invalid token"))?;

    let s3 = state.s3.as_ref()
        .ok_or(MediaError::Internal("S3 not configured".into()))?;

    let object_key = format!("media/{media_id}");

    s3.delete_object()
        .bucket(&state.config.s3_bucket)
        .key(&object_key)
        .send()
        .await
        .ok();

    sqlx::query("DELETE FROM media_metadata WHERE media_id = $1 AND user_id = $2")
        .bind(&media_id)
        .bind(auth.user_id)
        .execute(&state.db.pool)
        .await
        .ok();

    Ok(Json(serde_json::json!({"deleted": true})))
}

#[derive(Debug, thiserror::Error, serde::Serialize)]
pub enum MediaError {
    #[error("Unauthorized: {0}")]
    Unauthorized(&'static str),
    #[error("{0}")]
    Validation(String),
    #[error("{0}")]
    Forbidden(String),
    #[error("Not found: {0}")]
    NotFound(String),
    #[error("Internal error: {0}")]
    Internal(String),
}

impl axum::response::IntoResponse for MediaError {
    fn into_response(self) -> axum::response::Response {
        let (status, code) = match &self {
            Self::Unauthorized(_) => (StatusCode::UNAUTHORIZED, "unauthorized"),
            Self::Validation(_) => (StatusCode::BAD_REQUEST, "validation_error"),
            Self::Forbidden(_) => (StatusCode::FORBIDDEN, "forbidden"),
            Self::NotFound(_) => (StatusCode::NOT_FOUND, "not_found"),
            Self::Internal(_) => (StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
        };
        (status, Json(ApiError { code, message: self.to_string() })).into_response()
    }
}
