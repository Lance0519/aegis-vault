use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use unicode_normalization::UnicodeNormalization;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::CryptoError;

/// OWASP-recommended minimum Argon2id memory floor (19 MiB) for production vaults.
pub const MIN_MEMORY_KIB: u32 = 19_456;
/// Default cross-platform Argon2id memory (64 MiB — strong while safe on mobile RAM).
pub const DEFAULT_MEMORY_KIB: u32 = 65_536;
/// Maximum permitted memory (1 GiB) to prevent DoS from malicious vault headers.
pub const MAX_MEMORY_KIB: u32 = 1_048_576;
pub const MIN_ITERATIONS: u32 = 2;
pub const DEFAULT_ITERATIONS: u32 = 3;
pub const MAX_ITERATIONS: u32 = 20;
pub const MIN_PARALLELISM: u32 = 1;
pub const DEFAULT_PARALLELISM: u32 = 2;
pub const MAX_PARALLELISM: u32 = 16;

const INFO_KEK: &[u8] = b"aegis-vault:v1:kek";
const INFO_SYNC_AUTH: &[u8] = b"aegis-vault:v1:sync-auth";
const INFO_RECOVERY_KEK: &[u8] = b"aegis-vault:v1:recovery-kek";
const INFO_ITEM_PREFIX: &[u8] = b"aegis-vault:v1:item:";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self {
            memory_kib: DEFAULT_MEMORY_KIB,
            iterations: DEFAULT_ITERATIONS,
            parallelism: DEFAULT_PARALLELISM,
        }
    }
}

impl KdfParams {
    /// Validates parameters against security floor and DoS ceiling.
    pub fn validate(&self) -> Result<(), CryptoError> {
        #[cfg(not(test))]
        let min_mem = MIN_MEMORY_KIB;
        #[cfg(test)]
        let min_mem = 64; // Allow fast test profiles inside unit tests while enforcing bounds.

        if self.memory_kib < min_mem {
            return Err(CryptoError::InvalidKdfParams(
                "memory_kib below security floor",
            ));
        }
        if self.memory_kib > MAX_MEMORY_KIB {
            return Err(CryptoError::InvalidKdfParams(
                "memory_kib exceeds safe ceiling",
            ));
        }
        if self.iterations < MIN_ITERATIONS || self.iterations > MAX_ITERATIONS {
            return Err(CryptoError::InvalidKdfParams("iterations out of range"));
        }
        if self.parallelism < MIN_PARALLELISM || self.parallelism > MAX_PARALLELISM {
            return Err(CryptoError::InvalidKdfParams("parallelism out of range"));
        }
        Ok(())
    }

    /// Canonical big-endian encoding bound into VMK AAD so KDF params cannot be downgraded.
    pub fn to_canonical_bytes(&self) -> [u8; 12] {
        let mut out = [0u8; 12];
        out[0..4].copy_from_slice(&self.memory_kib.to_be_bytes());
        out[4..8].copy_from_slice(&self.iterations.to_be_bytes());
        out[8..12].copy_from_slice(&self.parallelism.to_be_bytes());
        out
    }

    /// Strict production validation even when called from test code.
    pub fn validate_production(&self) -> Result<(), CryptoError> {
        if self.memory_kib < MIN_MEMORY_KIB {
            return Err(CryptoError::InvalidKdfParams(
                "memory_kib below OWASP production minimum (19 MiB)",
            ));
        }
        self.validate()
    }

    #[cfg(test)]
    pub const fn test_fast() -> Self {
        Self {
            memory_kib: 1024,
            iterations: 2,
            parallelism: 1,
        }
    }
}

/// Domain-separated keys derived from the Master Password (+ optional Account Secret Key).
/// Automatically scrubbed from RAM on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct DerivedMasterKeys {
    kek: [u8; 32],
    sync_auth_key: [u8; 32],
}

impl DerivedMasterKeys {
    pub fn kek(&self) -> &[u8; 32] {
        &self.kek
    }

    pub fn sync_auth_key(&self) -> &[u8; 32] {
        &self.sync_auth_key
    }
}

/// Derives domain-separated KEK and Sync Auth Key using Argon2id + HKDF-SHA-256.
pub fn derive_master_keys(
    master_password: &str,
    vault_salt: &[u8; 32],
    account_secret_key: Option<&[u8; 16]>,
    params: &KdfParams,
) -> Result<DerivedMasterKeys, CryptoError> {
    params.validate()?;

    let normalized_password: Zeroizing<String> = Zeroizing::new(master_password.nfc().collect());
    let argon2_params = Params::new(
        params.memory_kib,
        params.iterations,
        params.parallelism,
        Some(32),
    )
    .map_err(|_| CryptoError::InvalidKdfParams("argon2 parameter construction failed"))?;

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon2_params);
    let mut kdf_output = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(normalized_password.as_bytes(), vault_salt, &mut *kdf_output)
        .map_err(|_| CryptoError::KeyDerivationFailed)?;

    let mut ikm = Zeroizing::new(Vec::with_capacity(48));
    ikm.extend_from_slice(&*kdf_output);
    if let Some(sk) = account_secret_key {
        ikm.extend_from_slice(sk);
    }

    let hkdf = Hkdf::<Sha256>::new(Some(vault_salt), &ikm);

    let mut kek = [0u8; 32];
    let mut sync_auth_key = [0u8; 32];
    hkdf.expand(INFO_KEK, &mut kek)
        .map_err(|_| CryptoError::KeyDerivationFailed)?;
    hkdf.expand(INFO_SYNC_AUTH, &mut sync_auth_key)
        .map_err(|_| CryptoError::KeyDerivationFailed)?;

    Ok(DerivedMasterKeys { kek, sync_auth_key })
}

/// Derives a unique 256-bit subkey for a specific vault record and revision.
pub fn derive_item_key(
    vmk: &[u8; 32],
    item_id: &Uuid,
    revision: u64,
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let hkdf = Hkdf::<Sha256>::new(Some(item_id.as_bytes()), vmk);
    let mut info = Vec::with_capacity(INFO_ITEM_PREFIX.len() + 8);
    info.extend_from_slice(INFO_ITEM_PREFIX);
    info.extend_from_slice(&revision.to_be_bytes());

    let mut subkey = Zeroizing::new([0u8; 32]);
    hkdf.expand(&info, &mut *subkey)
        .map_err(|_| CryptoError::KeyDerivationFailed)?;
    Ok(subkey)
}

/// Derives the key encryption key used exclusively for the Emergency Recovery Key wrap.
pub fn derive_recovery_kek(
    recovery_key: &[u8; 32],
    vault_salt: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let hkdf = Hkdf::<Sha256>::new(Some(vault_salt), recovery_key);
    let mut recovery_kek = Zeroizing::new([0u8; 32]);
    hkdf.expand(INFO_RECOVERY_KEK, &mut *recovery_kek)
        .map_err(|_| CryptoError::KeyDerivationFailed)?;
    Ok(recovery_kek)
}
