use std::collections::HashMap;
use std::num::NonZeroU32;
use std::sync::Arc;

use axum::{
    extract::{ConnectInfo, Request, State},
    http::StatusCode,
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};
use governor::{
    clock::DefaultClock,
    middleware::NoOpMiddleware,
    state::keyed::{DefaultKeyedStateStore},
    Quota, RateLimiter,
};
use serde::Serialize;
use std::net::SocketAddr;

use crate::AppState;

type IpRateLimiter = RateLimiter<String, DefaultKeyedStateStore<String>, DefaultClock, NoOpMiddleware>;
type UserRateLimiter = RateLimiter<String, DefaultKeyedStateStore<String>, DefaultClock, NoOpMiddleware>;

/// Soft ban: track violations per IP per endpoint, ban configurable duration
#[derive(Clone, Default)]
pub struct BanTracker {
    pub violations: HashMap<String, (u32, chrono::DateTime<chrono::Utc>)>,
}

impl BanTracker {
    pub fn check_and_increment(&mut self, client_ip: &str, ban_secs: i64) -> bool {
        let now = chrono::Utc::now();
        let key = format!("{}:{}", client_ip, ban_secs);
        if let Some((count, since)) = self.violations.get(&key) {
            if *count >= 10 && now.signed_duration_since(*since).num_hours() < 1 {
                return false;
            }
            if now.signed_duration_since(*since).num_seconds() >= ban_secs {
                self.violations.insert(key, (1, now));
                return true;
            }
            self.violations.insert(key, (count + 1, *since));
        } else {
            self.violations.insert(key, (1, now));
        }
        true
    }
}

fn client_ip(request: &Request) -> String {
    request
        .headers()
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(',').next())
        .map(|s| s.trim().to_string())
        .or_else(|| {
            request
                .extensions()
                .get::<ConnectInfo<SocketAddr>>()
                .map(|ci| ci.0.ip().to_string())
        })
        .unwrap_or_else(|| "unknown".to_string())
}

#[derive(Clone)]
pub struct RateLimiters {
    pub global: Arc<IpRateLimiter>,
    pub register: Arc<IpRateLimiter>,
    pub login: Arc<IpRateLimiter>,
    pub recover: Arc<IpRateLimiter>,
    pub webauthn: Arc<IpRateLimiter>,
    pub sync: Arc<IpRateLimiter>,
    pub messages: Arc<IpRateLimiter>,
    pub key_bundle_upload: Arc<IpRateLimiter>,
    pub key_bundle_query: Arc<IpRateLimiter>,
    pub key_one_time: Arc<IpRateLimiter>,
    pub device_delete: Arc<IpRateLimiter>,
    pub device_list: Arc<IpRateLimiter>,
    pub media_upload: Arc<IpRateLimiter>,
    pub media_download: Arc<IpRateLimiter>,
    pub media_delete: Arc<IpRateLimiter>,
    pub push: Arc<IpRateLimiter>,
    pub federation_inbound: Arc<IpRateLimiter>,
    pub federation_outbound: Arc<IpRateLimiter>,
    pub ban_tracker: Arc<tokio::sync::Mutex<BanTracker>>,
    pub per_user: Arc<UserRateLimiter>,
}

impl RateLimiters {
    pub fn new() -> Self {
        Self {
            global: Arc::new(RateLimiter::keyed(
                Quota::per_second(NonZeroU32::new(1000).unwrap())
                    .allow_burst(NonZeroU32::new(2000).unwrap()),
            )),
            register: Arc::new(RateLimiter::keyed(
                Quota::per_minute(NonZeroU32::new(5).unwrap()),
            )),
            login: Arc::new(RateLimiter::keyed(
                Quota::per_minute(NonZeroU32::new(5).unwrap()),
            )),
            recover: Arc::new(RateLimiter::keyed(
                Quota::with_period(std::time::Duration::from_secs(86400)).unwrap()
                    .allow_burst(NonZeroU32::new(3).unwrap()),
            )),
            webauthn: Arc::new(RateLimiter::keyed(
                Quota::per_minute(NonZeroU32::new(10).unwrap()),
            )),
            sync: Arc::new(RateLimiter::keyed(
                Quota::per_minute(NonZeroU32::new(60).unwrap()),
            )),
            messages: Arc::new(RateLimiter::keyed(
                Quota::per_minute(NonZeroU32::new(30).unwrap()),
            )),
            key_bundle_upload: Arc::new(RateLimiter::keyed(
                Quota::per_hour(NonZeroU32::new(10).unwrap()),
            )),
            key_bundle_query: Arc::new(RateLimiter::keyed(
                Quota::per_hour(NonZeroU32::new(1000).unwrap()),
            )),
            key_one_time: Arc::new(RateLimiter::keyed(
                Quota::per_hour(NonZeroU32::new(60).unwrap()),
            )),
            device_delete: Arc::new(RateLimiter::keyed(
                Quota::per_hour(NonZeroU32::new(5).unwrap()),
            )),
            device_list: Arc::new(RateLimiter::keyed(
                Quota::per_hour(NonZeroU32::new(60).unwrap()),
            )),
            media_upload: Arc::new(RateLimiter::keyed(
                Quota::per_minute(NonZeroU32::new(10).unwrap()),
            )),
            media_download: Arc::new(RateLimiter::keyed(
                Quota::per_hour(NonZeroU32::new(1000).unwrap()),
            )),
            media_delete: Arc::new(RateLimiter::keyed(
                Quota::per_hour(NonZeroU32::new(60).unwrap()),
            )),
            push: Arc::new(RateLimiter::keyed(
                Quota::per_minute(NonZeroU32::new(30).unwrap()),
            )),
            federation_inbound: Arc::new(RateLimiter::keyed(
                Quota::per_second(NonZeroU32::new(10000).unwrap()),
            )),
            federation_outbound: Arc::new(RateLimiter::keyed(
                Quota::per_second(NonZeroU32::new(50).unwrap()),
            )),
            ban_tracker: Arc::new(tokio::sync::Mutex::new(BanTracker::default())),
            per_user: Arc::new(RateLimiter::keyed(
                Quota::per_second(NonZeroU32::new(100).unwrap())
                    .allow_burst(NonZeroU32::new(200).unwrap()),
            )),
        }
    }
}

#[derive(Serialize)]
struct RateLimitBody {
    code: &'static str,
    retry_after: u32,
}

pub async fn rate_limit_middleware(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    let path = request.uri().path().to_string();
    let method = request.method().clone();
    let limiters = &state.rate_limiters;
    let ip = client_ip(&request);

    let limiter: &Arc<IpRateLimiter>;
    let ban_secs: i64;

    if path.starts_with("/api/v1/auth/register") {
        limiter = &limiters.register;
        ban_secs = 86400; // 24h
    } else if path.starts_with("/api/v1/auth/login") {
        limiter = &limiters.login;
        ban_secs = 3600; // 1h
    } else if path.starts_with("/api/v1/auth/recover") {
        limiter = &limiters.recover;
        ban_secs = 604800; // 7d
    } else if path.starts_with("/api/v1/auth/webauthn") {
        limiter = &limiters.webauthn;
        ban_secs = 3600;
    } else if path.starts_with("/api/v1/messages") {
        limiter = &limiters.messages;
        ban_secs = 3600;
    } else if path.starts_with("/api/v1/sync") {
        limiter = &limiters.sync;
        ban_secs = 3600;
    } else if method == axum::http::Method::POST && path.starts_with("/api/v1/keys/bundle") {
        limiter = &limiters.key_bundle_upload;
        ban_secs = 3600;
    } else if method == axum::http::Method::GET && path.starts_with("/api/v1/keys/bundle") {
        limiter = &limiters.key_bundle_query;
        ban_secs = 3600;
    } else if path.starts_with("/api/v1/keys/one-time") {
        limiter = &limiters.key_one_time;
        ban_secs = 3600;
    } else if method == axum::http::Method::DELETE && path.starts_with("/api/v1/devices/") {
        limiter = &limiters.device_delete;
        ban_secs = 3600;
    } else if method == axum::http::Method::GET && path.starts_with("/api/v1/devices") {
        limiter = &limiters.device_list;
        ban_secs = 3600;
    } else if path.starts_with("/api/v1/media/upload") {
        limiter = &limiters.media_upload;
        ban_secs = 3600;
    } else if method == axum::http::Method::DELETE && path.starts_with("/api/v1/media/") {
        limiter = &limiters.media_delete;
        ban_secs = 3600;
    } else if path.starts_with("/api/v1/media/") {
        limiter = &limiters.media_download;
        ban_secs = 3600;
    } else if path.starts_with("/api/v1/push/") {
        limiter = &limiters.push;
        ban_secs = 3600;
    } else if path.starts_with("/federation/v1/") {
        limiter = &limiters.federation_inbound;
        ban_secs = 3600;
    } else {
        limiter = &limiters.global;
        ban_secs = 3600;
    };

    match limiter.check_key(&ip) {
        Ok(_) => next.run(request).await,
        Err(_) => {
            let mut bans = state.rate_limiters.ban_tracker.lock().await;
            let allowed = bans.check_and_increment(&ip, ban_secs);

            let (retry_after, code) = if allowed {
                (30u32, "rate_limited")
            } else {
                (ban_secs as u32, "soft_banned")
            };

            (StatusCode::TOO_MANY_REQUESTS, [
                ("Retry-After", &retry_after.to_string()),
            ], Json(RateLimitBody { code, retry_after })).into_response()
        }
    }
}
