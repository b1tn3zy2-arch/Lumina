use thiserror::Error;

#[derive(Error, Debug)]
pub enum CoreError {
    #[error("Crypto error: {0}")]
    Crypto(String),
    #[error("Protocol error: {0}")]
    Protocol(String),
    #[error("Storage error: {0}")]
    Storage(String),
    #[error("Invalid key: {0}")]
    InvalidKey(String),
    #[error("Encryption failed")]
    EncryptionFailed,
    #[error("Decryption failed")]
    DecryptionFailed,
    #[error("Session not found")]
    SessionNotFound,
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
}

impl From<CoreError> for String {
    fn from(e: CoreError) -> String {
        e.to_string()
    }
}
