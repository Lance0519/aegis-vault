# Aegis Vault — Zero-Knowledge Cloud Sync Protocol (Phase 4)

## 1. Zero-Knowledge Guarantees
The optional sync server NEVER receives or stores:
- The Master Password or Argon2id output
- The optional 128-bit Account Secret Key
- The Key Encryption Key (`KEK`) or Vault Master Key (`VMK`)
- Any plaintext account titles, usernames, passwords, URLs, notes, or tags

## 2. Authentication Flow
- Transport: Strict **TLS 1.3** with HSTS and optional certificate pinning.
- Login/Registration: **OPAQUE (RFC 9807)** asymmetric PAKE using `SYNC_AUTH_KEY` (derived via HKDF domain separation `"aegis-vault:v1:sync-auth"`), plus per-request challenge verification (`vault_sync::compute_sync_challenge_mac`).
- Rate Limiting: Per-IP and per-account token bucket rate limits + exponential lockout on failed auth attempts.

## 3. Delta Sync Endpoints

| Endpoint | Purpose |
|---|---|
| `POST /v1/vault/header` | Upload initial `VaultHeader` (salt, KDF params, AEAD-wrapped `VMK`, recovery wrap). |
| `GET /v1/vault/header` | Fetch `VaultHeader` on a new device before local Argon2id unlock. |
| `POST /v1/vault/sync/pull?cursor=<u64>` | Fetch `SyncPullResponse` containing opaque `StoredEncryptedRecord` envelopes changed since `cursor`. |
| `POST /v1/vault/sync/push` | Push `SyncPushRequest` batch with optimistic concurrency check (`incoming.revision == stored.revision + 1`). |

## 4. Offline Conflict Resolution
Handled locally by `vault_sync::reconcile_encrypted_records`:
- Higher `revision` wins when edits are sequential.
- Equal `revision` with differing ciphertext or deletion state flags a `SyncConflict` — once unlocked locally, the client preserves both versions (creating a conflict copy) rather than silently discarding credentials.
