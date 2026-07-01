use axum::{
    extract::{Request, State},
    middleware::Next,
    response::Response,
};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::AppState;

fn current_day_salt(ip_salt: &str) -> String {
    let day_epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs()
        / 86400;
    format!("{ip_salt}_{day_epoch}")
}

pub fn hash_ip(ip: &str, ip_salt: &str) -> String {
    let salt = current_day_salt(ip_salt);
    let mut hasher = Sha256::new();
    hasher.update(salt.as_bytes());
    hasher.update(ip.as_bytes());
    hex::encode(hasher.finalize())
}

pub async fn rotate_ip_salt(pool: &PgPool) -> String {
    let salt: Option<String> = sqlx::query_scalar(
        "SELECT value FROM server_state WHERE key = 'ip_salt'"
    )
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();

    if let Some(s) = salt {
        return s;
    }

    let salt = hex::encode(rand::random::<[u8; 16]>());
    let _ = sqlx::query(
        "INSERT INTO server_state (key, value) VALUES ('ip_salt', $1) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value"
    )
    .bind(&salt)
    .execute(pool)
    .await;
    salt
}

pub async fn ip_hashing_middleware(
    State(state): State<AppState>,
    mut request: Request,
    next: Next,
) -> Response {
    let ip = request
        .headers()
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("unknown");

    let ip_salt = state.ip_salt.read().await.clone();
    let ip_hash = hash_ip(ip, &ip_salt);

    request.extensions_mut().insert(IpHash(ip_hash.clone()));

    let response = next.run(request).await;
    response
}

#[derive(Clone, Debug)]
pub struct IpHash(pub String);
