# Aegis Vault — Cryptographic Specification (v1)

## 1. Design Principles

1. **Zero Custom Primitives**: Compose only standardized, peer-reviewed cryptographic primitives (`Argon2id`, `HKDF-SHA-256`, `XChaCha20-Poly1305`).
2. **Envelope Encryption**: Vault records are encrypted under a random 256-bit Vault Master Key (`VMK`). The Master Password only wraps the `VMK`, allowing password rotation, recovery keys, and biometric unlock without re-encrypting every record.
3. **Authenticated Encryption with Strict AAD Binding**: Every ciphertext binds its structural context (`vault_id`, `item_id`, `revision`, `schema_version`, `purpose`) into Poly1305 Additional Authenticated Data (AAD), defeating ciphertext swapping, replay, and downgrade attacks.
4. **Domain Separation**: Independent subkeys are derived via `HKDF-SHA-256` with distinct info labels so sync authentication keys can never decrypt vault records.
5. **Memory Hygiene**: All secrets and key material are wrapped in `zeroize::Zeroizing` buffers that overwrite memory immediately on drop or vault lock. Secret comparisons run in constant time (`subtle::ConstantTimeEq`).

---

## 2. Primitives & Parameters

| Role | Algorithm | Specification / Parameters |
|---|---|---|
| Password KDF | **Argon2id** | RFC 9106. Default cross-platform floor: `m = 65536 KiB` (64 MiB), `t = 3`, `p = 2`, 32-byte output. Salt: 32 bytes CSPRNG. Stored in vault header for future upgrades. |
| Key Derivation | **HKDF-SHA-256** | RFC 5869. Domain-separated `info` strings (`"aegis-vault:v1:..."`). |
| Symmetric AEAD | **XChaCha20-Poly1305** | 256-bit key, 192-bit random CSPRNG nonce per encryption, 128-bit Poly1305 tag. |
| CSPRNG | OS Entropy | `OsRng` (`BCryptGenRandom` on Windows, `getrandom` on Android, `SecRandomCopyBytes` on iOS). |

---

## 3. Key Hierarchy

### 3.1 Master Key Derivation

Inputs:
- `master_password`: UTF-8 bytes (normalized via NFC before KDF).
- `vault_salt`: 32 random bytes stored in the vault header.
- `account_secret_key` (optional, 16 random bytes for cloud sync): never transmitted to the sync server.

Derivation:
1. `kdf_output = Argon2id(password = NFC(master_password), salt = vault_salt, m, t, p, len = 32)`
2. `ikm = kdf_output || account_secret_key` (if present; otherwise `kdf_output`)
3. `master_prk = HKDF-Extract(salt = vault_salt, ikm = ikm)`
4. Domain-separated keys:
   - `KEK = HKDF-Expand(master_prk, info = "aegis-vault:v1:kek", len = 32)`
   - `SYNC_AUTH_KEY = HKDF-Expand(master_prk, info = "aegis-vault:v1:sync-auth", len = 32)`

### 3.2 Vault Master Key (`VMK`) Wrapping

When creating a vault:
1. Generate random 32-byte `VMK` from OS CSPRNG.
2. Wrap `VMK` under `KEK`:
   - `aad = "aegis-vault:v1:vmk:" || vault_id || ":" || kdf_params_canonical_bytes`
   - `encrypted_vmk = XChaCha20-Poly1305-Encrypt(key = KEK, nonce = rand(24), plaintext = VMK, aad = aad)`
3. Unlocking verifies the Master Password by attempting to decrypt `encrypted_vmk` with the derived `KEK` and exact header `aad`. A wrong password or modified header fails Poly1305 tag verification with zero key leakage.

### 3.3 Emergency Recovery Key Wrapping

1. Generate random 32-byte `recovery_key` (formatted as human-readable grouped Base32/hex for offline print).
2. Derive `RECOVERY_KEK = HKDF-SHA-256(ikm = recovery_key, salt = vault_salt, info = "aegis-vault:v1:recovery-kek", len = 32)`.
3. Wrap `VMK` with `RECOVERY_KEK` and `aad = "aegis-vault:v1:recovery-vmk:" || vault_id`.
4. Store `encrypted_vmk_recovery` in the vault header. Losing the Master Password allows recovery of `VMK` and re-wrapping under a new Master Password.

### 3.4 Per-Item Envelope Encryption

For every vault item (`item_id`, `revision`):
1. Derive `item_key = HKDF-SHA-256(ikm = VMK, salt = item_id_bytes, info = "aegis-vault:v1:item:" || revision_be_u64, len = 32)`.
2. Serialize plaintext item payload to JSON bytes (`Zeroizing<Vec<u8>>`).
3. Compute `aad = "aegis-vault:v1:record:" || vault_id || ":" || item_id || ":" || revision || ":" || schema_version`.
4. Generate fresh 24-byte random nonce from OS CSPRNG.
5. `ciphertext = XChaCha20-Poly1305-Encrypt(key = item_key, nonce = nonce, plaintext = payload, aad = aad)`.

---

## 4. Biometric Hardware Unlock Contract

The Rust core NEVER persists the plaintext `VMK`. Instead:
- **Windows**: Native layer wraps `VMK` using Windows Hello (`UserConsentVerifier`) + DPAPI/CNG hardware key.
- **Android**: Native layer creates an AES-256-GCM key in Android Keystore (`StrongBox` preferred, TEE fallback) with `setUserAuthenticationRequired(true)` and `setInvalidatedByBiometricEnrollment(true)`, encrypting `VMK`.
- **iOS**: Native layer stores `VMK` wrapped by Secure Enclave in Keychain with `kSecAccessControlBiometryCurrentSet` and `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`.

If any biometric enrollment changes on the OS, the hardware key is invalidated and the app falls back to the Master Password.

---

## 5. Verification Requirements

- Unit tests + Known-Answer Tests (KATs) for Argon2id, HKDF, and XChaCha20-Poly1305.
- Tamper tests: flipping any single bit in ciphertext, nonce, tag, `vault_id`, `item_id`, or `revision` MUST return `CryptoError::AuthenticationFailed`.
- Nonce uniqueness check across repeated encryptions of identical plaintext.
- Zero plaintext leakage check on serialized vault storage files.
