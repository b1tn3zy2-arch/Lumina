mod client;
mod commands;
mod crypto;
mod db;
mod messages;
mod proto;
mod ratchet;
mod state;
mod ws;

use tauri::Manager;

pub fn run() {
    tauri::Builder::default()
        .setup(|app| {
            let app_dir = app.path().app_data_dir().map_err(|e| format!("{e}"))?;
            std::fs::create_dir_all(&app_dir).map_err(|e| format!("{e}"))?;
            let db_path = app_dir.join("lumina.db");

            let db = db::LocalStore::open(&db_path)?;

            let identity_key = load_identity(&db)?;

            let shared = state::new_shared_state("http://localhost:8080", db);
            {
                let mut inner = shared.blocking_lock();
                inner.identity_key = identity_key;
            }
            app.manage(shared);

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::add_contact,
            commands::check_server,
            commands::fetch_messages,
            commands::get_auth_status,
            commands::get_conversations,
            commands::get_identity,
            commands::get_messages,
            commands::init_identity,
            commands::list_devices,
            commands::login_user,
            commands::logout_user,
            commands::register_user,
            commands::retry_pending_messages,
            commands::revoke_device,
            commands::send_message,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}

fn load_identity(db: &db::LocalStore) -> Result<Option<crypto::IdentityKeyBundle>, String> {
    if let Some((_hash, secret)) = db.get_identity_key()? {
        let mut key_bytes = [0u8; 32];
        if secret.len() != 32 {
            return Err("Invalid identity key length".into());
        }
        key_bytes.copy_from_slice(&secret);
        Ok(Some(crypto::IdentityKeyBundle::from_bytes(&key_bytes)))
    } else {
        Ok(None)
    }
}
