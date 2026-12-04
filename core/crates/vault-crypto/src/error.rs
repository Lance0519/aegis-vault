use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("invalid KDF parameters: {0}")]
    InvalidKdfParams(&'static str),

    #[error("key derivation failed")]
    KeyDerivationFailed,

    #[error("encryption operation failed")]
    EncryptionFailed,

    #[error("authentication failed: invalid password, key, or tampered ciphertext")]
    AuthenticationFailed,

    #[error("invalid key length: expected {expected} bytes, got {actual}")]
    InvalidKeyLength { expected: usize, actual: usize },

    #[error("invalid recovery key format")]
    InvalidRecoveryKey,

    #[error("invalid account secret key format")]
    InvalidAccountSecretKey,

    #[error("invalid password generator configuration: {0}")]
    InvalidGeneratorConfig(&'static str),

    #[error("master password is too weak: {0}")]
    WeakMasterPassword(String),
}
