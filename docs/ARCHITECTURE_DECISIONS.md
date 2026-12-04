# Architectural Decision Records (ADRs)

## ADR-001: Rust Cryptographic Core + Flutter UI
- **Context**: The vault targets Windows, Android, and iOS with sensitive credential material.
- **Decision**: Implement all cryptography, key derivation, envelope encryption, brute-force lockout, and local encrypted storage in a single Rust workspace (`core/`), exposed via a handle-based C-ABI FFI bridge (`vault-ffi`) to a Flutter UI (`app/`).
- **Consequences**: Memory-safe cryptographic code with deterministic RAM scrubbing (`zeroize`) shared identically across all 3 platforms, while maintaining a single UI codebase.

## ADR-002: Argon2id + HKDF-SHA-256 + XChaCha20-Poly1305 Envelope Encryption
- **Context**: Need resistance against offline GPU/ASIC brute force, nonce reuse across offline devices, and ciphertext swapping/downgrade attacks.
- **Decision**:
  - Derive master key material with **Argon2id** (`64 MiB`, `t=3`, `p=2`, 256-bit salt, Unicode NFC normalization) + optional 128-bit `AccountSecretKey`.
  - Domain-separate `KEK` and `SYNC_AUTH_KEY` via **HKDF-SHA-256**.
  - Wrap a random 256-bit `VMK` (Vault Master Key) using **XChaCha20-Poly1305** with AAD binding `vault_id` and canonical KDF parameters.
  - Encrypt every vault record with a per-item/per-revision HKDF subkey and 192-bit random CSPRNG nonce + AAD binding `(vault_id, item_id, revision, schema_version)`.
- **Consequences**: Master Password rotation, Emergency Recovery Key, and hardware biometric unlock re-wrap only the 32-byte `VMK` without touching stored items.

## ADR-003: Pure-Rust Transactional Embedded Storage (`redb`)
- **Context**: Local-first storage must be ACID-compliant, crash-safe, and portable across Windows, Android, and iOS without fragile C-compiler SQLite linkage issues.
- **Decision**: Use `redb` (pure-Rust copy-on-write B-tree embedded database) storing exclusively AEAD-encrypted envelopes and non-secret sync/lockout metadata.
- **Consequences**: Zero plaintext strings ever hit disk; verified by automated byte-scan tests.
