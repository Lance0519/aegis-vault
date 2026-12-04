use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    aead::{
        build_record_aad, build_recovery_vmk_aad, build_vmk_aad, decrypt_xchacha20,
        encrypt_xchacha20, EncryptedBlob,
    },
    error::CryptoError,
    kdf::{derive_item_key, derive_master_keys, derive_recovery_kek, KdfParams},
};

pub const CURRENT_SCHEMA_VERSION: u16 = 1;
pub const VMK_LEN: usize = 32;
pub const SALT_LEN: usize = 32;
pub const ACCOUNT_SECRET_KEY_LEN: usize = 16;
pub const RECOVERY_KEY_LEN: usize = 32;

/// Random 256-bit Vault Master Key kept only in zeroized RAM while unlocked.
/// Deliberately does NOT implement Debug/Display of raw bytes to prevent accidental log leaks.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct VaultMasterKey([u8; VMK_LEN]);

impl VaultMasterKey {
    pub fn generate() -> Self {
        let mut bytes = [0u8; VMK_LEN];
        OsRng.fill_bytes(&mut bytes);
        Self(bytes)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let arr: [u8; VMK_LEN] = bytes
            .try_into()
            .map_err(|_| CryptoError::InvalidKeyLength {
                expected: VMK_LEN,
                actual: bytes.len(),
            })?;
        Ok(Self(arr))
    }

    pub fn as_bytes(&self) -> &[u8; VMK_LEN] {
        &self.0
    }

    /// Constant-time equality comparison for tests and verification.
    pub fn ct_eq(&self, other: &Self) -> bool {
        self.0.ct_eq(&other.0).into()
    }
}

/// Optional 128-bit Account Secret Key stored only on trusted devices (never sent to sync server).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct AccountSecretKey([u8; ACCOUNT_SECRET_KEY_LEN]);

impl AccountSecretKey {
    pub fn generate() -> Self {
        let mut bytes = [0u8; ACCOUNT_SECRET_KEY_LEN];
        OsRng.fill_bytes(&mut bytes);
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; ACCOUNT_SECRET_KEY_LEN] {
        &self.0
    }

    /// Human-readable grouped hex format: `A3-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX`
    pub fn to_formatted_string(&self) -> Zeroizing<String> {
        Zeroizing::new(format!("A3-{}", format_hex_groups(&self.0, 2)))
    }

    pub fn parse(formatted: &str) -> Result<Self, CryptoError> {
        let stripped = formatted
            .trim()
            .strip_prefix("A3-")
            .unwrap_or(formatted.trim());
        let bytes = parse_hex_groups(stripped, ACCOUNT_SECRET_KEY_LEN)
            .map_err(|_| CryptoError::InvalidAccountSecretKey)?;
        let arr: [u8; ACCOUNT_SECRET_KEY_LEN] = bytes
            .try_into()
            .map_err(|_| CryptoError::InvalidAccountSecretKey)?;
        Ok(Self(arr))
    }
}

/// 256-bit Emergency Recovery Key printed/saved offline by the user.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct RecoveryKey([u8; RECOVERY_KEY_LEN]);

impl RecoveryKey {
    pub fn generate() -> Self {
        let mut bytes = [0u8; RECOVERY_KEY_LEN];
        OsRng.fill_bytes(&mut bytes);
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; RECOVERY_KEY_LEN] {
        &self.0
    }

    pub fn to_formatted_string(&self) -> Zeroizing<String> {
        Zeroizing::new(format!("RK1-{}", format_hex_groups(&self.0, 4)))
    }

    pub fn parse(formatted: &str) -> Result<Self, CryptoError> {
        let stripped = formatted
            .trim()
            .strip_prefix("RK1-")
            .unwrap_or(formatted.trim());
        let bytes = parse_hex_groups(stripped, RECOVERY_KEY_LEN)
            .map_err(|_| CryptoError::InvalidRecoveryKey)?;
        let arr: [u8; RECOVERY_KEY_LEN] = bytes
            .try_into()
            .map_err(|_| CryptoError::InvalidRecoveryKey)?;
        Ok(Self(arr))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultHeader {
    pub schema_version: u16,
    pub vault_id: Uuid,
    #[serde(
        serialize_with = "serialize_salt_b64",
        deserialize_with = "deserialize_salt_b64"
    )]
    pub salt: [u8; SALT_LEN],
    pub kdf_params: KdfParams,
    pub encrypted_vmk: EncryptedBlob,
    pub encrypted_vmk_recovery: Option<EncryptedBlob>,
    pub has_account_secret_key: bool,
}

fn serialize_salt_b64<S: Serializer>(salt: &[u8; SALT_LEN], s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&BASE64.encode(salt))
}

fn deserialize_salt_b64<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; SALT_LEN], D::Error> {
    let encoded = String::deserialize(d)?;
    let decoded = BASE64.decode(encoded).map_err(serde::de::Error::custom)?;
    decoded
        .try_into()
        .map_err(|_| serde::de::Error::custom("invalid vault salt length"))
}

pub struct CreatedVault {
    pub header: VaultHeader,
    pub vmk: VaultMasterKey,
    pub recovery_key: RecoveryKey,
    pub sync_auth_key: Zeroizing<[u8; 32]>,
}

pub struct UnlockedVaultKeys {
    pub vmk: VaultMasterKey,
    pub sync_auth_key: Zeroizing<[u8; 32]>,
}

/// Initializes a new vault header, generating fresh salt, VMK, and Emergency Recovery Key.
pub fn create_vault_header(
    master_password: &str,
    account_secret_key: Option<&AccountSecretKey>,
    kdf_params: KdfParams,
) -> Result<CreatedVault, CryptoError> {
    kdf_params.validate()?;

    let vault_id = Uuid::new_v4();
    let mut salt = [0u8; SALT_LEN];
    OsRng.fill_bytes(&mut salt);

    let derived = derive_master_keys(
        master_password,
        &salt,
        account_secret_key.map(AccountSecretKey::as_bytes),
        &kdf_params,
    )?;

    let vmk = VaultMasterKey::generate();
    let vmk_aad = build_vmk_aad(&vault_id, &kdf_params);
    let encrypted_vmk = encrypt_xchacha20(derived.kek(), vmk.as_bytes(), &vmk_aad)?;

    let recovery_key = RecoveryKey::generate();
    let recovery_kek = derive_recovery_kek(recovery_key.as_bytes(), &salt)?;
    let recovery_aad = build_recovery_vmk_aad(&vault_id);
    let encrypted_vmk_recovery = encrypt_xchacha20(&recovery_kek, vmk.as_bytes(), &recovery_aad)?;

    let header = VaultHeader {
        schema_version: CURRENT_SCHEMA_VERSION,
        vault_id,
        salt,
        kdf_params,
        encrypted_vmk,
        encrypted_vmk_recovery: Some(encrypted_vmk_recovery),
        has_account_secret_key: account_secret_key.is_some(),
    };

    Ok(CreatedVault {
        header,
        vmk,
        recovery_key,
        sync_auth_key: Zeroizing::new(*derived.sync_auth_key()),
    })
}

/// Unlocks a vault header with the Master Password (+ Account Secret Key if enabled).
pub fn unlock_vault_header(
    header: &VaultHeader,
    master_password: &str,
    account_secret_key: Option<&AccountSecretKey>,
) -> Result<UnlockedVaultKeys, CryptoError> {
    if header.has_account_secret_key && account_secret_key.is_none() {
        return Err(CryptoError::AuthenticationFailed);
    }

    let derived = derive_master_keys(
        master_password,
        &header.salt,
        account_secret_key.map(AccountSecretKey::as_bytes),
        &header.kdf_params,
    )?;

    let vmk_aad = build_vmk_aad(&header.vault_id, &header.kdf_params);
    let vmk_bytes = decrypt_xchacha20(derived.kek(), &header.encrypted_vmk, &vmk_aad)?;
    let vmk = VaultMasterKey::from_bytes(&vmk_bytes)?;

    Ok(UnlockedVaultKeys {
        vmk,
        sync_auth_key: Zeroizing::new(*derived.sync_auth_key()),
    })
}

/// Recovers the VMK using the offline Emergency Recovery Key.
pub fn recover_vault_master_key(
    header: &VaultHeader,
    recovery_key: &RecoveryKey,
) -> Result<VaultMasterKey, CryptoError> {
    let encrypted_recovery = header
        .encrypted_vmk_recovery
        .as_ref()
        .ok_or(CryptoError::AuthenticationFailed)?;

    let recovery_kek = derive_recovery_kek(recovery_key.as_bytes(), &header.salt)?;
    let recovery_aad = build_recovery_vmk_aad(&header.vault_id);
    let vmk_bytes = decrypt_xchacha20(&recovery_kek, encrypted_recovery, &recovery_aad)?;
    VaultMasterKey::from_bytes(&vmk_bytes)
}

/// Rotates the Master Password (and salt/KDF params) by re-wrapping the existing VMK.
/// Returns a brand-new immutable `VaultHeader` and fresh `RecoveryKey` without touching stored items.
pub fn rotate_master_password(
    current_header: &VaultHeader,
    vmk: &VaultMasterKey,
    new_master_password: &str,
    new_account_secret_key: Option<&AccountSecretKey>,
    new_kdf_params: KdfParams,
) -> Result<(VaultHeader, RecoveryKey, Zeroizing<[u8; 32]>), CryptoError> {
    new_kdf_params.validate()?;

    let mut new_salt = [0u8; SALT_LEN];
    OsRng.fill_bytes(&mut new_salt);

    let derived = derive_master_keys(
        new_master_password,
        &new_salt,
        new_account_secret_key.map(AccountSecretKey::as_bytes),
        &new_kdf_params,
    )?;

    let vmk_aad = build_vmk_aad(&current_header.vault_id, &new_kdf_params);
    let encrypted_vmk = encrypt_xchacha20(derived.kek(), vmk.as_bytes(), &vmk_aad)?;

    let new_recovery_key = RecoveryKey::generate();
    let recovery_kek = derive_recovery_kek(new_recovery_key.as_bytes(), &new_salt)?;
    let recovery_aad = build_recovery_vmk_aad(&current_header.vault_id);
    let encrypted_vmk_recovery = encrypt_xchacha20(&recovery_kek, vmk.as_bytes(), &recovery_aad)?;

    let next_header = VaultHeader {
        schema_version: current_header.schema_version,
        vault_id: current_header.vault_id,
        salt: new_salt,
        kdf_params: new_kdf_params,
        encrypted_vmk,
        encrypted_vmk_recovery: Some(encrypted_vmk_recovery),
        has_account_secret_key: new_account_secret_key.is_some(),
    };

    Ok((
        next_header,
        new_recovery_key,
        Zeroizing::new(*derived.sync_auth_key()),
    ))
}

/// Encrypts a single vault record payload under a per-item/per-revision HKDF subkey + AAD.
pub fn encrypt_record(
    vmk: &VaultMasterKey,
    vault_id: &Uuid,
    item_id: &Uuid,
    revision: u64,
    schema_version: u16,
    plaintext: &[u8],
) -> Result<EncryptedBlob, CryptoError> {
    let item_key = derive_item_key(vmk.as_bytes(), item_id, revision)?;
    let aad = build_record_aad(vault_id, item_id, revision, schema_version);
    encrypt_xchacha20(&item_key, plaintext, &aad)
}

/// Decrypts and authenticates a single vault record payload.
pub fn decrypt_record(
    vmk: &VaultMasterKey,
    vault_id: &Uuid,
    item_id: &Uuid,
    revision: u64,
    schema_version: u16,
    blob: &EncryptedBlob,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let item_key = derive_item_key(vmk.as_bytes(), item_id, revision)?;
    let aad = build_record_aad(vault_id, item_id, revision, schema_version);
    decrypt_xchacha20(&item_key, blob, &aad)
}

fn format_hex_groups(bytes: &[u8], bytes_per_group: usize) -> String {
    bytes
        .chunks(bytes_per_group)
        .map(|chunk| {
            let mut group = String::with_capacity(chunk.len() * 2);
            for b in chunk {
                group.push_str(&format!("{b:02X}"));
            }
            group
        })
        .collect::<Vec<_>>()
        .join("-")
}

fn parse_hex_groups(input: &str, expected_len: usize) -> Result<Vec<u8>, ()> {
    let clean: String = input
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect();
    if clean.len() != expected_len * 2 {
        return Err(());
    }
    let mut out = Vec::with_capacity(expected_len);
    for i in (0..clean.len()).step_by(2) {
        let byte = u8::from_str_radix(&clean[i..i + 2], 16).map_err(|_| ())?;
        out.push(byte);
    }
    Ok(out)
}
