pub mod cli;
pub mod crypto;
pub mod storage;

#[cfg(feature = "server")]
pub mod server;

pub use crypto::{Crypto, VaultItem};
pub use storage::VaultConfig;
pub use thiserror::Error;

#[derive(Error, Debug)]
pub enum VaultError {
    #[error("Crypto error: {0}")]
    Crypto(String),
    #[error("Storage error: {0}")]
    Storage(String),
    #[error("Invalid password")]
    InvalidPassword,
    #[error("Item not found")]
    NotFound,
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, VaultError>;