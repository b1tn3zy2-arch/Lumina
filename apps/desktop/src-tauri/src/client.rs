use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterRequest {
    pub username: String,
    pub public_key_ed25519: Vec<u8>,
    pub seed_phrase_hash: Vec<u8>,
    pub device_name: String,
    pub device_platform: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterResponse {
    pub user_id: uuid::Uuid,
    pub device_id: uuid::Uuid,
    pub token: String,
    pub token_expires_at: i64,
    pub server_public_key: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginRequest {
    pub username: String,
    pub signature: Vec<u8>,
    pub nonce: Vec<u8>,
    pub timestamp: i64,
    pub device_name: String,
    pub device_platform: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginResponse {
    pub device_id: uuid::Uuid,
    pub token: String,
    pub token_expires_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthResponse {
    pub status: String,
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SendMessageRequest {
    pub conversation_id: Vec<u8>,
    pub recipient_id: String,
    pub encrypted_blob: Vec<u8>,
    pub sender_signature: Vec<u8>,
    pub lamport_clock: u64,
    pub protocol_version: u32,
    pub padded_length: u32,
    pub priority: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SendMessageResponse {
    pub message_id: Vec<u8>,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FetchMessagesResponse {
    pub messages: Vec<MessageItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessageItem {
    pub message_id: Vec<u8>,
    pub conversation_id: Vec<u8>,
    pub sender_id: String,
    pub encrypted_blob: Vec<u8>,
    pub sender_signature: Vec<u8>,
    pub lamport_clock: i64,
    pub protocol_version: i32,
    pub padded_length: i32,
    pub priority: i32,
    pub created_at: i64,
}

pub struct LuminaClient {
    client: reqwest::Client,
    base_url: String,
}

impl LuminaClient {
    pub fn new(base_url: &str) -> Self {
        Self {
            client: reqwest::Client::new(),
            base_url: base_url.trim_end_matches('/').to_string(),
        }
    }

    pub async fn health(&self) -> Result<HealthResponse, String> {
        let url = format!("{}/healthz", self.base_url);
        self.client
            .get(&url)
            .send()
            .await
            .map_err(|e| format!("Connection failed: {e}"))?
            .json::<HealthResponse>()
            .await
            .map_err(|e| format!("Invalid response: {e}"))
    }

    pub async fn register(&self, req: &RegisterRequest) -> Result<RegisterResponse, String> {
        let url = format!("{}/api/v1/auth/register", self.base_url);
        let resp = self
            .client
            .post(&url)
            .json(req)
            .send()
            .await
            .map_err(|e| format!("Connection failed: {e}"))?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(format!("Registration failed ({status}): {body}"));
        }
        resp.json::<RegisterResponse>()
            .await
            .map_err(|e| format!("Invalid response: {e}"))
    }

    pub async fn login(&self, req: &LoginRequest) -> Result<LoginResponse, String> {
        let url = format!("{}/api/v1/auth/login", self.base_url);
        let resp = self
            .client
            .post(&url)
            .json(req)
            .send()
            .await
            .map_err(|e| format!("Connection failed: {e}"))?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(format!("Login failed ({status}): {body}"));
        }
        resp.json::<LoginResponse>()
            .await
            .map_err(|e| format!("Invalid response: {e}"))
    }

    pub async fn send_message(
        &self,
        token: &str,
        req: &SendMessageRequest,
    ) -> Result<SendMessageResponse, String> {
        let url = format!("{}/api/v1/messages", self.base_url);
        let resp = self
            .client
            .post(&url)
            .header("authorization", format!("Bearer {token}"))
            .json(req)
            .send()
            .await
            .map_err(|e| format!("Connection failed: {e}"))?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(format!("Send failed ({status}): {body}"));
        }
        resp.json::<SendMessageResponse>()
            .await
            .map_err(|e| format!("Invalid response: {e}"))
    }

    pub async fn fetch_messages(
        &self,
        token: &str,
        conversation_id_hex: &str,
        limit: i64,
        offset: i64,
    ) -> Result<FetchMessagesResponse, String> {
        let url = format!(
            "{}/api/v1/messages/{}?limit={}&offset={}",
            self.base_url, conversation_id_hex, limit, offset
        );
        let resp = self
            .client
            .get(&url)
            .header("authorization", format!("Bearer {token}"))
            .send()
            .await
            .map_err(|e| format!("Connection failed: {e}"))?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(format!("Fetch failed ({status}): {body}"));
        }
        resp.json::<FetchMessagesResponse>()
            .await
            .map_err(|e| format!("Invalid response: {e}"))
    }

    // ─── Key bundle API ─────────────────────────────────

    pub async fn upload_key_bundle(
        &self,
        token: &str,
        identity_key: &[u8],
        signed_pre_key: &crate::ratchet::SignedPreKey,
        one_time_pre_keys: &[crate::ratchet::OneTimePreKey],
    ) -> Result<(), String> {
        #[derive(serde::Serialize)]
        struct Bundle {
            identity_key: Vec<u8>,
            signed_pre_key: crate::ratchet::SignedPreKey,
            one_time_pre_keys: Vec<crate::ratchet::OneTimePreKey>,
        }
        let body = Bundle {
            identity_key: identity_key.to_vec(),
            signed_pre_key: signed_pre_key.clone(),
            one_time_pre_keys: one_time_pre_keys.to_vec(),
        };
        let url = format!("{}/api/v1/keys/bundle", self.base_url);
        let resp = self
            .client
            .post(&url)
            .header("authorization", format!("Bearer {token}"))
            .json(&body)
            .send()
            .await
            .map_err(|e| format!("Connection failed: {e}"))?;
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(format!("Key bundle upload failed ({status}): {text}"));
        }
        Ok(())
    }

    pub async fn fetch_key_bundle(
        &self,
        token: &str,
        user_id: &str,
    ) -> Result<crate::ratchet::FetchBundleResponse, String> {
        let url = format!("{}/api/v1/keys/bundle/{}", self.base_url, user_id);
        let resp = self
            .client
            .get(&url)
            .header("authorization", format!("Bearer {token}"))
            .send()
            .await
            .map_err(|e| format!("Connection failed: {e}"))?;
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(format!("Fetch bundle failed ({status}): {text}"));
        }
        resp.json::<crate::ratchet::FetchBundleResponse>()
            .await
            .map_err(|e| format!("Invalid bundle response: {e}"))
    }

    pub async fn check_otpk_status(
        &self,
        token: &str,
    ) -> Result<u32, String> {
        let url = format!("{}/api/v1/keys/one-time/status", self.base_url);
        let resp = self
            .client
            .get(&url)
            .header("authorization", format!("Bearer {token}"))
            .send()
            .await
            .map_err(|e| format!("Connection failed: {e}"))?;
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(format!("OTPK status failed ({status}): {text}"));
        }
        #[derive(serde::Deserialize)]
        struct Count {
            count: u32,
        }
        let c = resp.json::<Count>().await.map_err(|e| format!("Invalid status: {e}"))?;
        Ok(c.count)
    }

    pub async fn top_up_otpk(
        &self,
        token: &str,
        keys: &[crate::ratchet::OneTimePreKey],
    ) -> Result<(), String> {
        let url = format!("{}/api/v1/keys/one-time", self.base_url);
        let resp = self
            .client
            .post(&url)
            .header("authorization", format!("Bearer {token}"))
            .json(&keys)
            .send()
            .await
            .map_err(|e| format!("Connection failed: {e}"))?;
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(format!("OTPK top-up failed ({status}): {text}"));
        }
        Ok(())
    }

    // ─── User Resolve ──────────────────────────────────

    pub async fn resolve_user(
        &self,
        token: &str,
        username: &str,
    ) -> Result<ResolveUserResponse, String> {
        let url = format!("{}/api/v1/users/resolve/{username}", self.base_url);
        let resp = self
            .client
            .get(&url)
            .header("authorization", format!("Bearer {token}"))
            .send()
            .await
            .map_err(|e| format!("Connection failed: {e}"))?;
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(format!("Resolve user failed ({status}): {text}"));
        }
        resp.json::<ResolveUserResponse>()
            .await
            .map_err(|e| format!("Invalid response: {e}"))
    }

    // ─── Contact API ────────────────────────────────────

    pub async fn add_contact(
        &self,
        token: &str,
        contact_user_id: &uuid::Uuid,
    ) -> Result<(), String> {
        #[derive(serde::Serialize)]
        struct AddReq {
            contact_user_id: uuid::Uuid,
        }
        let url = format!("{}/api/v1/contacts", self.base_url);
        let resp = self
            .client
            .post(&url)
            .header("authorization", format!("Bearer {token}"))
            .json(&AddReq { contact_user_id: *contact_user_id })
            .send()
            .await
            .map_err(|e| format!("Connection failed: {e}"))?;
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(format!("Add contact failed ({status}): {text}"));
        }
        Ok(())
    }

    // ─── Device Management ───────────────────────────────

    pub async fn list_devices(
        &self,
        token: &str,
    ) -> Result<DeviceListResponse, String> {
        let url = format!("{}/api/v1/auth/devices", self.base_url);
        let resp = self
            .client
            .get(&url)
            .header("authorization", format!("Bearer {token}"))
            .send()
            .await
            .map_err(|e| format!("Connection failed: {e}"))?;
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(format!("List devices failed ({status}): {text}"));
        }
        resp.json::<DeviceListResponse>()
            .await
            .map_err(|e| format!("Invalid response: {e}"))
    }

    pub async fn revoke_device(
        &self,
        token: &str,
        device_id: &uuid::Uuid,
    ) -> Result<(), String> {
        let url = format!("{}/api/v1/auth/device/{device_id}", self.base_url);
        let resp = self
            .client
            .delete(&url)
            .header("authorization", format!("Bearer {token}"))
            .send()
            .await
            .map_err(|e| format!("Connection failed: {e}"))?;
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(format!("Revoke device failed ({status}): {text}"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceInfo {
    pub device_id: String,
    pub device_name: String,
    pub platform: String,
    pub last_active: Option<i64>,
    pub current_session: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceListResponse {
    pub devices: Vec<DeviceInfo>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ResolveUserResponse {
    pub user_id: uuid::Uuid,
    pub public_key: Vec<u8>,
    pub username: String,
    pub created_at: i64,
}
