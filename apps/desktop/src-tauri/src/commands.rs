use serde::{Deserialize, Serialize};
use tauri::State;
use uuid::Uuid;
use zeroize::Zeroize;

use crate::crypto::IdentityKeyBundle;
use crate::db::{ConversationRow, MessageRow};
use crate::messages;
use crate::proto;
use crate::state::SharedState;
use crate::ws;

#[derive(Serialize)]
pub struct IdentityInfo {
    pub public_key: Vec<u8>,
    pub public_key_hex: String,
    pub has_identity: bool,
}

#[derive(Serialize)]
pub struct AuthStatus {
    pub logged_in: bool,
    pub user_id: Option<String>,
    pub server_connected: bool,
}

#[derive(Serialize)]
pub struct RegisterResult {
    pub user_id: Uuid,
    pub device_id: Uuid,
    pub token: String,
}

#[derive(Serialize)]
pub struct LoginResult {
    pub device_id: Uuid,
    pub token: String,
}

#[derive(Serialize)]
pub struct SendMessageResult {
    pub message_id: Vec<u8>,
    pub created_at: i64,
}

#[derive(Serialize)]
pub struct ServerMessage {
    pub message_id: Vec<u8>,
    pub conversation_id: Vec<u8>,
    pub sender_id: String,
    pub encrypted_blob: Vec<u8>,
    pub created_at: i64,
}

#[derive(Deserialize)]
pub struct InitIdentityParams {
    pub seed_phrase: String,
}

#[derive(Deserialize)]
pub struct RegisterParams {
    pub username: String,
    pub seed_phrase: String,
    pub device_name: String,
}

#[derive(Deserialize)]
pub struct LoginParams {
    pub username: String,
    pub device_name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SendMessageParams {
    pub conversation_id: Vec<u8>,
    pub recipient_username: String,
    pub plaintext: String,
}

#[derive(Deserialize)]
pub struct AddContactParams {
    pub username: String,
}

#[derive(Serialize)]
pub struct AddContactResult {
    pub conversation_id: Vec<u8>,
    pub peer_user_id: String,
}

#[derive(Deserialize)]
pub struct AddContactByUsernameParams {
    pub username: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FetchMessagesParams {
    pub conversation_id: Vec<u8>,
    pub limit: i64,
    pub offset: i64,
}

#[tauri::command]
pub async fn check_server(state: State<'_, SharedState>) -> Result<String, String> {
    let inner = state.lock().await;
    inner.client.health().await.map(|h| h.status)
}

#[tauri::command]
pub async fn get_identity(state: State<'_, SharedState>) -> Result<IdentityInfo, String> {
    let inner = state.lock().await;
    match &inner.identity_key {
        Some(key) => {
            let pub_key = key.public_key_bytes();
            let hex_str = hex::encode(&pub_key);
            Ok(IdentityInfo {
                public_key: pub_key,
                public_key_hex: hex_str,
                has_identity: true,
            })
        }
        None => Ok(IdentityInfo {
            public_key: vec![],
            public_key_hex: String::new(),
            has_identity: false,
        }),
    }
}

#[tauri::command]
pub async fn init_identity(
    state: State<'_, SharedState>,
    mut params: InitIdentityParams,
) -> Result<IdentityInfo, String> {
    let seed_hash = crate::crypto::hash_seed_phrase(&params.seed_phrase);
    params.seed_phrase.zeroize();

    let mut inner = state.lock().await;
    if let Some((stored_hash, stored_secret)) = inner.db.get_identity_key()? {
        if stored_hash == seed_hash {
            let mut key_bytes = [0u8; 32];
            key_bytes.copy_from_slice(&stored_secret);
            let bundle = IdentityKeyBundle::from_bytes(&key_bytes);
            key_bytes.zeroize();
            let pub_key = bundle.public_key_bytes();
            inner.identity_key = Some(bundle);
            return Ok(IdentityInfo {
                public_key: pub_key.clone(),
                public_key_hex: hex::encode(&pub_key),
                has_identity: true,
            });
        }
        return Err("Different seed phrase already registered on this device".into());
    }

    let bundle = IdentityKeyBundle::generate();
    let pub_key = bundle.public_key_bytes();
    let mut key_bytes = bundle.to_bytes();
    inner
        .db
        .save_identity_key(&seed_hash, &key_bytes)?;
    key_bytes.zeroize();
    inner.identity_key = Some(bundle);

    Ok(IdentityInfo {
        public_key: pub_key.clone(),
        public_key_hex: hex::encode(&pub_key),
        has_identity: true,
    })
}

#[tauri::command]
pub async fn register_user(
    state: State<'_, SharedState>,
    mut params: RegisterParams,
) -> Result<RegisterResult, String> {
    let mut inner = state.lock().await;
    let key = inner
        .identity_key
        .as_ref()
        .ok_or_else(|| "Identity not initialized".to_string())?;

    let seed_hash = crate::crypto::hash_seed_phrase(&params.seed_phrase);
    params.seed_phrase.zeroize();

    let req = crate::client::RegisterRequest {
        username: params.username.clone(),
        public_key_ed25519: key.public_key_bytes(),
        seed_phrase_hash: seed_hash,
        device_name: params.device_name,
        device_platform: "desktop".into(),
    };

    let resp = inner.client.register(&req).await?;
    inner.auth_token = Some(resp.token.clone());
    inner.user_id = Some(params.username);

    // Upload E2EE key bundle
    if let Some(ik) = &inner.identity_key {
        messages::upload_initial_bundle(&inner.client, &inner.db, &resp.token, &ik.signing_key).await?;
    }

    // Start WebSocket connection
    start_ws(&mut inner, &resp.token, resp.device_id).await;

    Ok(RegisterResult {
        user_id: resp.user_id,
        device_id: resp.device_id,
        token: resp.token,
    })
}

async fn start_ws(inner: &mut crate::state::AppInner, token: &str, device_id: uuid::Uuid) {
    let server_url = inner.server_url.clone();
    let device_bytes = device_id.as_bytes().to_vec();
    let token_owned = token.to_string();

    let (ws_client, mut event_rx) = ws::WsClient::new(&server_url);
    let ws_handle = ws_client.handle();

    // Disconnect previous WS if any
    if let Some(old) = inner.ws_handle.take() {
        let _ = old.disconnect().await;
    }

    tokio::spawn(async move {
        ws_client.run(token_owned, device_bytes).await;
    });

    tokio::spawn(async move {
        while let Some(event) = event_rx.recv().await {
            match event {
                ws::WsEvent::Connected => tracing::info!("WS connected"),
                ws::WsEvent::Disconnected { reason } => tracing::info!("WS disconnected: {reason}"),
                ws::WsEvent::NewMessage(envelope) => {
                    tracing::info!("WS: new message {:?}", envelope.message_id);
                }
                _ => {}
            }
        }
    });

    inner.ws_handle = Some(ws_handle);
}

#[tauri::command]
pub async fn login_user(
    state: State<'_, SharedState>,
    params: LoginParams,
) -> Result<LoginResult, String> {
    let mut inner = state.lock().await;
    let key = inner
        .identity_key
        .as_ref()
        .ok_or_else(|| "Identity not initialized".to_string())?;

    let nonce: [u8; 32] = rand::random();
    let timestamp = chrono::Utc::now().timestamp();
    let mut msg = nonce.to_vec();
    msg.extend_from_slice(&timestamp.to_be_bytes());
    let signature = key.sign(&msg);

    let req = crate::client::LoginRequest {
        username: params.username.clone(),
        signature: signature.to_bytes().to_vec(),
        nonce: nonce.to_vec(),
        timestamp,
        device_name: params.device_name,
        device_platform: "desktop".into(),
    };

    let resp = inner.client.login(&req).await?;
    inner.auth_token = Some(resp.token.clone());
    inner.user_id = Some(params.username);

    // Upload E2EE key bundle
    if let Some(ik) = &inner.identity_key {
        messages::upload_initial_bundle(&inner.client, &inner.db, &resp.token, &ik.signing_key).await?;
    }

    // Start WebSocket connection
    start_ws(&mut inner, &resp.token, resp.device_id).await;

    Ok(LoginResult {
        device_id: resp.device_id,
        token: resp.token,
    })
}

#[tauri::command]
pub async fn logout_user(state: State<'_, SharedState>) -> Result<(), String> {
    let mut inner = state.lock().await;
    if let Some(handle) = inner.ws_handle.take() {
        handle.disconnect().await.ok();
    }
    inner.auth_token = None;
    inner.user_id = None;
    Ok(())
}

#[tauri::command]
pub async fn list_devices(
    state: State<'_, SharedState>,
) -> Result<Vec<crate::client::DeviceInfo>, String> {
    let inner = state.lock().await;
    let token = inner.auth_token.as_ref().ok_or_else(|| "Not logged in".to_string())?;
    let resp = inner.client.list_devices(token).await?;
    Ok(resp.devices)
}

#[tauri::command]
pub async fn revoke_device(
    state: State<'_, SharedState>,
    device_id: String,
) -> Result<(), String> {
    let inner = state.lock().await;
    let token = inner.auth_token.as_ref().ok_or_else(|| "Not logged in".to_string())?;
    let id = uuid::Uuid::parse_str(&device_id)
        .map_err(|e| format!("Invalid device ID: {e}"))?;
    inner.client.revoke_device(token, &id).await
}

#[tauri::command]
pub async fn retry_pending_messages(
    state: State<'_, SharedState>,
) -> Result<u32, String> {
    let inner = state.lock().await;
    let token = inner.auth_token.as_ref().ok_or_else(|| "Not logged in".to_string())?.clone();
    let identity = inner.identity_key.as_ref()
        .ok_or_else(|| "Identity not initialized".to_string())?
        .signing_key.clone();

    let pendings = inner.db.get_pending_outgoing()?;

    let mut sent = 0u32;
    for p in &pendings {
        if p.retry_count > 10 {
            continue;
        }
        let res = messages::send_e2ee_message(
            &inner.client, &inner.db, &token,
            &identity, &p.peer_user_id,
            &p.conversation_id, &p.plaintext,
        ).await;
        match res {
            Ok(_msg_id) => {
                let _ = inner.db.delete_pending_outgoing(p.id);
                sent += 1;
            }
            Err(e) => {
                tracing::warn!("retry pending msg {} failed: {e}", p.id);
                let _ = inner.db.increment_pending_retry(p.id);
            }
        }
    }
    Ok(sent)
}

#[tauri::command]
pub async fn add_contact(
    state: State<'_, SharedState>,
    params: AddContactParams,
) -> Result<AddContactResult, String> {
    let inner = state.lock().await;
    let token = inner.auth_token.as_ref().ok_or_else(|| "Not logged in".to_string())?;
    let identity = inner.identity_key.as_ref().ok_or_else(|| "Identity not initialized".to_string())?;

    // 1. Resolve username → UUID
    let user_info = inner.client.resolve_user(token, &params.username).await?;

    // 2. Add contact by UUID
    inner.client.add_contact(token, &user_info.user_id).await?;

    // 3. Fetch their key bundle to derive conversation_id
    let user_id_str = user_info.user_id.to_string();
    let bundle = inner.client.fetch_key_bundle(token, &user_id_str).await?;
    let our_ik = identity.public_key_bytes();
    let conv_id = messages::derive_conversation_id(&our_ik, &bundle.identity_key);

    // 4. Upsert local conversation
    inner.db.upsert_conversation(&conv_id, &params.username, Some(&params.username))?;

    Ok(AddContactResult {
        conversation_id: conv_id,
        peer_user_id: params.username,
    })
}

#[tauri::command]
pub async fn send_message(
    state: State<'_, SharedState>,
    params: SendMessageParams,
) -> Result<SendMessageResult, String> {
    let inner = state.lock().await;
    let token = inner
        .auth_token
        .as_ref()
        .ok_or_else(|| "Not logged in".to_string())?;
    let identity = inner
        .identity_key
        .as_ref()
        .ok_or_else(|| "Identity not initialized".to_string())?;
    let user_id = inner
        .user_id
        .as_ref()
        .ok_or_else(|| "User ID not set".to_string())?;

    let plaintext_bytes = params.plaintext.as_bytes().to_vec();

    // Save to pending outgoing before encrypting (offline queue)
    inner.db.insert_pending_outgoing(
        &params.conversation_id,
        &params.recipient_username,
        &plaintext_bytes,
    )?;

    // Encrypt with E2EE and send
    let message_id = messages::send_e2ee_message(
        &inner.client,
        &inner.db,
        token,
        &identity.signing_key,
        &params.recipient_username,
        &params.conversation_id,
        &plaintext_bytes,
    )
    .await?;

    // Store plaintext locally
    let now = chrono::Utc::now().timestamp();
    let msg_row = MessageRow {
        message_id: message_id.clone(),
        conversation_id: params.conversation_id,
        sender_user_id: user_id.clone(),
        plaintext: Some(plaintext_bytes.clone()),
        status: 1,
        lamport_clock: 0,
        created_at: now,
    };
    inner.db.insert_message(&msg_row)?;

    // Remove from pending on success
    let pendings = inner.db.get_pending_outgoing()?;
    for p in &pendings {
        if p.peer_user_id == params.recipient_username && p.plaintext == plaintext_bytes {
            inner.db.delete_pending_outgoing(p.id)?;
            break;
        }
    }

    Ok(SendMessageResult {
        message_id,
        created_at: now,
    })
}

#[tauri::command]
pub async fn fetch_messages(
    state: State<'_, SharedState>,
    params: FetchMessagesParams,
) -> Result<Vec<ServerMessage>, String> {
    let inner = state.lock().await;
    let token = inner
        .auth_token
        .as_ref()
        .ok_or_else(|| "Not logged in".to_string())?;

    let conv_hex = hex::encode(&params.conversation_id);
    let resp = inner
        .client
        .fetch_messages(token, &conv_hex, params.limit, params.offset)
        .await?;

    // Build envelope from wire format — decrypt with session if available
    use prost::Message;

    let mut decrypted = Vec::new();
    for msg in resp.messages {
        let envelope = proto::Envelope::decode(msg.encrypted_blob.as_slice())
            .map_err(|e| format!("envelope decode: {e}"))?;
        let plaintext = messages::decrypt_incoming(
            &inner.db,
            &envelope,
            &params.conversation_id,
        )?;
        let _ = inner.db.insert_message(&MessageRow {
            message_id: msg.message_id.clone(),
            conversation_id: params.conversation_id.clone(),
            sender_user_id: msg.sender_id.clone(),
            plaintext: plaintext.clone(),
            status: 2,
            lamport_clock: msg.lamport_clock,
            created_at: msg.created_at,
        });
        decrypted.push(ServerMessage {
            message_id: msg.message_id,
            conversation_id: params.conversation_id.clone(),
            sender_id: msg.sender_id,
            encrypted_blob: plaintext.unwrap_or_default(),
            created_at: msg.created_at,
        });
    }

    Ok(decrypted)
}

#[tauri::command]
pub async fn get_conversations(
    state: State<'_, SharedState>,
) -> Result<Vec<ConversationRow>, String> {
    let inner = state.lock().await;
    inner.db.get_conversations()
}

#[tauri::command]
pub async fn get_messages(
    state: State<'_, SharedState>,
    conversation_id: Vec<u8>,
    limit: i64,
    offset: i64,
) -> Result<Vec<MessageRow>, String> {
    let inner = state.lock().await;
    inner.db.get_messages(&conversation_id, limit, offset)
}

#[tauri::command]
pub async fn get_auth_status(state: State<'_, SharedState>) -> Result<AuthStatus, String> {
    let server_connected = {
        let inner = state.lock().await;
        inner.client.health().await.is_ok()
    };
    let inner = state.lock().await;
    Ok(AuthStatus {
        logged_in: inner.auth_token.is_some(),
        user_id: inner.user_id.clone(),
        server_connected,
    })
}
