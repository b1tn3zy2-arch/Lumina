use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;
use rand::RngCore;
use std::path::Path;
use tokio::io::AsyncWriteExt;

/// Load or generate the server Ed25519 signing key.
pub async fn load_or_generate_key(key_path: &str) -> SigningKey {
    let path = Path::new(key_path);
    if path.exists() {
        let bytes = tokio::fs::read(path).await.expect("Failed to read server key");
        let arr: [u8; 32] = bytes[..32].try_into().expect("Invalid key file length");
        return SigningKey::from_bytes(&arr);
    }

    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    let signing_key = SigningKey::from_bytes(&seed);

    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent).await.ok();
    }
    let mut file = tokio::fs::File::create(path)
        .await
        .expect("Failed to create server key file");
    file.write_all(&seed).await.ok();

    signing_key
}
