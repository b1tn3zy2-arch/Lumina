use async_trait::async_trait;
use axum::http::HeaderMap;
use std::sync::Arc;

use crate::auth::{self, AuthenticatedUser};
use crate::cache::Cache;
use crate::db::DbPool;

// ─── Auth Service ─────────────────────────────────────────────

#[async_trait]
pub trait AuthService: Send + Sync {
    async fn resolve_token(&self, token: &str) -> Result<AuthenticatedUser, auth::Unauthorized>;

    fn extract_bearer_token<'a>(
        &self,
        headers: &'a HeaderMap,
    ) -> Result<&'a str, auth::Unauthorized>;

    async fn authenticate_request(
        &self,
        headers: &HeaderMap,
    ) -> Result<AuthenticatedUser, auth::Unauthorized>;
}

pub struct AuthServiceImpl {
    db: DbPool,
    cache: Arc<Cache>,
    paseto_key: [u8; 32],
}

impl AuthServiceImpl {
    pub fn new(db: DbPool, cache: Arc<Cache>, paseto_key: [u8; 32]) -> Self {
        Self { db, cache, paseto_key }
    }
}

#[async_trait]
impl AuthService for AuthServiceImpl {
    async fn resolve_token(&self, token: &str) -> Result<AuthenticatedUser, auth::Unauthorized> {
        auth::resolve_token(&self.db.pool, self.cache.as_ref(), token, &self.paseto_key).await
    }

    fn extract_bearer_token<'a>(
        &self,
        headers: &'a HeaderMap,
    ) -> Result<&'a str, auth::Unauthorized> {
        auth::extract_bearer_token(headers)
    }

    async fn authenticate_request(
        &self,
        headers: &HeaderMap,
    ) -> Result<AuthenticatedUser, auth::Unauthorized> {
        let token = self.extract_bearer_token(headers)?;
        self.resolve_token(token).await
    }
}

// ─── Push Notification Service ───────────────────────────────

#[async_trait]
pub trait PushService: Send + Sync {
    async fn send_push_notification(
        &self,
        device_id: Vec<u8>,
        delivery_mode: u8,
        encrypted_content: Option<Vec<u8>>,
        collapse_id: Option<String>,
    );
}

// ─── Settings Service ────────────────────────────────────────

#[async_trait]
pub trait SettingsService: Send + Sync {
    async fn is_focus_mode_active(&self, user_id: &[u8]) -> Result<bool, String>;
    async fn can_relay_typing(&self, user_id: &[u8]) -> Result<bool, String>;
    async fn is_conversation_muted(
        &self,
        user_id: &[u8],
        conversation_id: &[u8],
    ) -> Result<bool, String>;
    async fn can_see_profile_photo(&self, viewer_id: &[u8], target_id: &[u8]) -> Result<bool, String>;
}

// ─── WebTransport Service ────────────────────────────────────

#[async_trait]
pub trait WebTransportService: Send + Sync {
    fn encode_frame(&self, frame_type: u8, payload: &[u8]) -> Vec<u8>;
}

// ─── Service Context ─────────────────────────────────────────

pub struct ServiceContext {
    pub auth: Arc<dyn AuthService>,
    pub push: Arc<dyn PushService>,
    pub settings: Arc<dyn SettingsService>,
    pub wt: Arc<dyn WebTransportService>,
}
