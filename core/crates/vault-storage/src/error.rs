use thiserror::Error;
use vault_crypto::CryptoError;

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("vault is locked")]
    VaultLocked,

    #[error("vault already exists at this location")]
    VaultAlreadyExists,

    #[error("vault not found or uninitialized")]
    VaultNotFound,

    #[error("vault item not found")]
    ItemNotFound,

    #[error("too many failed unlock attempts; retry in {remaining_seconds} seconds")]
    BackoffActive { remaining_seconds: i64 },

    #[error("master password verification required before biometric unlock")]
    MasterPasswordRequired,

    #[error("vault wiped due to exceeding maximum failed unlock attempts")]
    VaultWipedDueToBruteForce,

    #[error("cryptographic error: {0}")]
    Crypto(#[from] CryptoError),

    #[error("database error: {0}")]
    Database(String),

    #[error("serialization error: {0}")]
    Serialization(String),
}
