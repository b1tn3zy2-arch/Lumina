pub mod crypto;
pub mod protocol;
pub mod storage;
pub mod error;

pub use error::CoreError;

pub type Result<T> = std::result::Result<T, CoreError>;
