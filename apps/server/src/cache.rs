use redis::aio::ConnectionManager;
use redis::AsyncCommands;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::auth::AuthenticatedUser;

pub struct Cache {
    pub redis: Option<ConnectionManager>,
}

impl Cache {
    pub async fn new(redis_url: &str) -> Self {
        match redis::Client::open(redis_url) {
            Ok(client) => match ConnectionManager::new(client).await {
                Ok(conn) => {
                    tracing::info!("Redis connected");
                    Self { redis: Some(conn) }
                }
                Err(e) => {
                    tracing::warn!("Redis connection failed (running without cache): {e}");
                    Self { redis: None }
                }
            },
            Err(e) => {
                tracing::warn!("Redis URL invalid (running without cache): {e}");
                Self { redis: None }
            }
        }
    }

    fn token_hash(token: &str) -> String {
        hex::encode(Sha256::digest(token.as_bytes()))
    }

    fn session_key(token_hash: &str) -> String {
        format!("session:{token_hash}")
    }

    pub async fn cache_session(&self, token: &str, user: &AuthenticatedUser, ttl_secs: i64) {
        let Some(ref conn) = self.redis else { return };

        let hash = Self::token_hash(token);
        let key = Self::session_key(&hash);
        let val = format!("{}:{}", user.user_id, user.device_id);

        let mut conn = conn.clone();
        let _: Result<(), _> = conn.set_ex(&key, &val, ttl_secs as u64).await;
    }

    pub async fn resolve_cached(&self, token: &str) -> Option<AuthenticatedUser> {
        let Some(ref conn) = self.redis else { return None };

        let hash = Self::token_hash(token);
        let key = Self::session_key(&hash);
        let mut conn = conn.clone();
        let val: Option<String> = conn.get(&key).await.ok().flatten()?;
        let s = val?;
        let (user_id, device_id) = s.split_once(':')?;
        Some(AuthenticatedUser {
            user_id: Uuid::parse_str(user_id).ok()?,
            device_id: Uuid::parse_str(device_id).ok()?,
        })
    }

    pub async fn invalidate_session(&self, token: &str) {
        let Some(ref conn) = self.redis else { return };

        let hash = Self::token_hash(token);
        let key = Self::session_key(&hash);
        let mut conn = conn.clone();
        let _: Result<(), _> = conn.del(&key).await;
    }

    /// Store a revoked token hash in Redis with the given TTL.
    pub async fn revoke_token(&self, token: &str, ttl_secs: i64) {
        let Some(ref conn) = self.redis else { return };

        let hash = Self::token_hash(token);
        let key = format!("revoked:{hash}");
        let mut conn = conn.clone();
        let _: Result<(), _> = conn.set_ex(&key, "1", ttl_secs as u64).await;
    }

    /// Check if a token has been revoked.
    pub async fn is_token_revoked(&self, token: &str) -> bool {
        let Some(ref conn) = self.redis else { return false };

        let hash = Self::token_hash(token);
        let key = format!("revoked:{hash}");
        let mut conn = conn.clone();
        conn.exists(&key).await.unwrap_or(false)
    }

    pub async fn is_connected(&self) -> bool {
        let Some(ref conn) = self.redis else { return false };
        let mut conn = conn.clone();
        redis::cmd("PING").query_async::<String>(&mut conn).await
            .map(|r| r == "PONG")
            .unwrap_or(false)
    }

    /// Set queue depth for a device.
    pub async fn set_queue_depth(&self, device_id: Uuid, depth: u32) {
        let Some(ref conn) = self.redis else { return };
        let mut conn = conn.clone();
        let _: Result<(), _> = conn.set_ex(
            format!("queue_depth:{device_id}"),
            depth.to_string(),
            300,
        ).await;
    }

    /// Get queue depth for a device.
    pub async fn get_queue_depth(&self, device_id: Uuid) -> Option<u32> {
        let Some(ref conn) = self.redis else { return None };
        let mut conn = conn.clone();
        conn.get(format!("queue_depth:{device_id}")).await.ok().flatten()
    }

    /// Store last sync cursor for a device.
    pub async fn set_last_cursor(&self, device_id: Uuid, cursor: &str) {
        let Some(ref conn) = self.redis else { return };
        let mut conn = conn.clone();
        let _: Result<(), _> = conn.set_ex(
            format!("last_cursor:{device_id}"),
            cursor,
            86400,
        ).await;
    }

    /// Get last sync cursor for a device.
    pub async fn get_last_cursor(&self, device_id: Uuid) -> Option<String> {
        let Some(ref conn) = self.redis else { return None };
        let mut conn = conn.clone();
        conn.get(format!("last_cursor:{device_id}")).await.ok().flatten()
    }

    /// Update circuit breaker state in Redis HASH.
    pub async fn set_circuit_breaker(&self, domain: &str, state: &str, failure_count: u32, reset_at: i64) {
        let Some(ref conn) = self.redis else { return };
        let key = format!("cb:{domain}");
        let mut conn = conn.clone();
        let _: Result<(), _> = redis::pipe()
            .hset(&key, "state", state)
            .ignore()
            .hset(&key, "failure_count", failure_count)
            .ignore()
            .hset(&key, "reset_at", reset_at)
            .ignore()
            .expire(&key, 86400)
            .ignore()
            .query_async(&mut conn)
            .await;
    }

    /// Get circuit breaker state from Redis.
    pub async fn get_circuit_breaker(&self, domain: &str) -> Option<(String, u32, i64)> {
        let Some(ref conn) = self.redis else { return None };
        let mut conn = conn.clone();
        let key = format!("cb:{domain}");
        let vals: Option<Vec<String>> = conn.hget(&key, &["state", "failure_count", "reset_at"]).await.ok()?;
        let vals = vals?;
        if vals.len() < 3 { return None; }
        let state = vals[0].clone();
        let failure_count: u32 = vals[1].parse().ok()?;
        let reset_at: i64 = vals[2].parse().ok()?;
        Some((state, failure_count, reset_at))
    }

    /// Push a message onto the federation retry queue (ZSET sorted by retry_at).
    pub async fn retry_queue_push(&self, message_id: &str, retry_at: i64) {
        let Some(ref conn) = self.redis else { return };
        let mut conn = conn.clone();
        let _: Result<(), _> = conn.zadd("federation:retry_queue", message_id, retry_at as f64).await;
    }

    /// Pop messages from the retry queue that are due for retry.
    pub async fn retry_queue_pop_due(&self, now: i64) -> Vec<String> {
        let Some(ref conn) = self.redis else { return vec![] };
        let mut conn = conn.clone();
        let due: Vec<String> = conn.zrangebyscore("federation:retry_queue", 0, now as f64).await.unwrap_or_default();
        if !due.is_empty() {
            let _: Result<(), _> = conn.zrem("federation:retry_queue", &due).await;
        }
        due
    }

    /// Push a push notification batch (LIST, left-push).
    pub async fn push_batch_enqueue(&self, platform: &str, payload: &str) {
        let Some(ref conn) = self.redis else { return };
        let mut conn = conn.clone();
        let key = format!("push_batch:{platform}");
        let _: Result<(), _> = conn.lpush(&key, payload).await;
    }

    /// Pop a batch item from the push queue (right-pop, blocking).
    pub async fn push_batch_dequeue(&self, platform: &str) -> Option<String> {
        let Some(ref conn) = self.redis else { return None };
        let mut conn = conn.clone();
        let key = format!("push_batch:{platform}");
        conn.rpop(&key, None).await.ok().flatten()
    }

    /// Sliding window rate limiter using Redis sorted sets.
    /// Returns true if the request is allowed, false if rate limited.
    /// `window_secs` — sliding window duration in seconds
    /// `max_requests` — max requests allowed in the window
    pub async fn check_sliding_window(&self, key: &str, window_secs: i64, max_requests: u32) -> bool {
        let Some(ref conn) = self.redis else { return true };
        let mut conn = conn.clone();
        let now = chrono::Utc::now().timestamp_millis();
        let window_start = now - (window_secs * 1000);
        let rl_key = format!("rl:{key}");
        let _: Result<(), _> = redis::pipe()
            .zrembyscore(&rl_key, 0, window_start)
            .ignore()
            .zadd(&rl_key, now as f64, now as f64)
            .ignore()
            .zcard(&rl_key)
            .query_async(&mut conn)
            .await;
        let count: u32 = conn.zcard(&rl_key).await.unwrap_or(0);
        let _: Result<(), _> = conn.expire(&rl_key, window_secs).await;
        count <= max_requests
    }

    /// Track bandwidth usage for a user (e.g. media upload).
    /// Stores total bytes uploaded in a sliding window (default 1 hour).
    /// Returns true if under the limit, false if exceeded.
    pub async fn check_bandwidth(&self, user_id: &str, added_bytes: u64, max_bytes: u64) -> bool {
        let Some(ref conn) = self.redis else { return true };
        let mut conn = conn.clone();
        let now = chrono::Utc::now().timestamp_millis();
        let window_start = now - 3600000;
        let bw_key = format!("bw:{user_id}");
        let _: Result<(), _> = redis::pipe()
            .zrembyscore(&bw_key, 0, window_start)
            .ignore()
            .zadd(&bw_key, added_bytes as f64, now as f64)
            .ignore()
            .query_async(&mut conn)
            .await;
        let total: Vec<f64> = conn.zrangebyscore(&bw_key, window_start, now).await.unwrap_or_default();
        let sum: u64 = total.iter().map(|v| *v as u64).sum();
        let _: Result<(), _> = conn.expire(&bw_key, 3600).await;
        sum + added_bytes <= max_bytes
    }
}
