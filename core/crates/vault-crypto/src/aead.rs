use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{error::CryptoError, kdf::KdfParams};

pub const XNONCE_LEN: usize = 24;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedBlob {
    #[serde(
        serialize_with = "serialize_nonce_b64",
        deserialize_with = "deserialize_nonce_b64"
    )]
    pub nonce: [u8; XNONCE_LEN],
    #[serde(
        serialize_with = "serialize_bytes_b64",
        deserialize_with = "deserialize_bytes_b64"
    )]
    pub ciphertext: Vec<u8>,
}

fn serialize_nonce_b64<S: Serializer>(nonce: &[u8; XNONCE_LEN], s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&BASE64.encode(nonce))
}

fn deserialize_nonce_b64<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; XNONCE_LEN], D::Error> {
    let encoded = String::deserialize(d)?;
    let decoded = BASE64.decode(encoded).map_err(serde::de::Error::custom)?;
    decoded
        .try_into()
        .map_err(|_| serde::de::Error::custom("invalid XChaCha20 nonce length"))
}

fn serialize_bytes_b64<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&BASE64.encode(bytes))
}

fn deserialize_bytes_b64<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
    let encoded = String::deserialize(d)?;
    BASE64.decode(encoded).map_err(serde::de::Error::custom)
}

/// Encrypts plaintext using XChaCha20-Poly1305 with a fresh 192-bit OS CSPRNG nonce and AAD.
pub fn encrypt_xchacha20(
    key: &[u8; 32],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<EncryptedBlob, CryptoError> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let mut nonce = [0u8; XNONCE_LEN];
    OsRng.fill_bytes(&mut nonce);

    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::EncryptionFailed)?;

    Ok(EncryptedBlob { nonce, ciphertext })
}

/// Decrypts an XChaCha20-Poly1305 blob, verifying the Poly1305 tag against the exact AAD.
pub fn decrypt_xchacha20(
    key: &[u8; 32],
    blob: &EncryptedBlob,
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let plaintext = cipher
        .decrypt(
            XNonce::from_slice(&blob.nonce),
            Payload {
                msg: &blob.ciphertext,
                aad,
            },
        )
        .map_err(|_| CryptoError::AuthenticationFailed)?;

    Ok(Zeroizing::new(plaintext))
}

pub fn build_vmk_aad(vault_id: &Uuid, params: &KdfParams) -> Vec<u8> {
    let prefix = b"aegis-vault:v1:vmk:";
    let mut aad = Vec::with_capacity(prefix.len() + 16 + 1 + 12);
    aad.extend_from_slice(prefix);
    aad.extend_from_slice(vault_id.as_bytes());
    aad.push(b':');
    aad.extend_from_slice(&params.to_canonical_bytes());
    aad
}

pub fn build_recovery_vmk_aad(vault_id: &Uuid) -> Vec<u8> {
    let prefix = b"aegis-vault:v1:recovery-vmk:";
    let mut aad = Vec::with_capacity(prefix.len() + 16);
    aad.extend_from_slice(prefix);
    aad.extend_from_slice(vault_id.as_bytes());
    aad
}

pub fn build_record_aad(
    vault_id: &Uuid,
    item_id: &Uuid,
    revision: u64,
    schema_version: u16,
) -> Vec<u8> {
    let prefix = b"aegis-vault:v1:record:";
    let mut aad = Vec::with_capacity(prefix.len() + 16 + 16 + 8 + 2);
    aad.extend_from_slice(prefix);
    aad.extend_from_slice(vault_id.as_bytes());
    aad.extend_from_slice(item_id.as_bytes());
    aad.extend_from_slice(&revision.to_be_bytes());
    aad.extend_from_slice(&schema_version.to_be_bytes());
    aad
}
