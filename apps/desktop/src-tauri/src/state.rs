use std::sync::Arc;
use tokio::sync::Mutex;

use crate::client::LuminaClient;
use crate::db::LocalStore;
use crate::crypto::IdentityKeyBundle;
use crate::ws::WsHandle;

pub struct AppInner {
    pub client: LuminaClient,
    pub db: LocalStore,
    pub identity_key: Option<IdentityKeyBundle>,
    pub auth_token: Option<String>,
    pub user_id: Option<String>,
    pub server_url: String,
    pub ws_handle: Option<WsHandle>,
}

pub type SharedState = Arc<Mutex<AppInner>>;

pub fn new_shared_state(server_url: &str, db: LocalStore) -> SharedState {
    Arc::new(Mutex::new(AppInner {
        client: LuminaClient::new(server_url),
        db,
        identity_key: None,
        auth_token: None,
        user_id: None,
        server_url: server_url.to_string(),
        ws_handle: None,
    }))
}
