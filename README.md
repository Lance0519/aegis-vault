# Aegis Vault — Cross-Platform Secure Password & Account Manager

Local-first, zero-knowledge password & account vault for **Windows, Android, and iOS**, built with a **Rust cryptographic core** and a **Flutter cross-platform UI**.

## Security Architecture

- **Key Derivation**: Argon2id (RFC 9106, `64 MiB` memory, `t = 3`, `p = 2`, 256-bit random salt) + Unicode NFC normalization + optional 128-bit `Account Secret Key`.
- **Key Hierarchy**: Domain-separated `HKDF-SHA-256` deriving independent `KEK`, `SYNC_AUTH_KEY`, and per-item/per-revision encryption subkeys from a random 256-bit Vault Master Key (`VMK`).
- **Authenticated Encryption**: `XChaCha20-Poly1305` (192-bit OS CSPRNG nonces) with strict AAD binding (`vault_id`, `item_id`, `revision`, `schema_version`) preventing record swapping, replay, and header downgrade attacks.
- **Anti-Intrusion Defenses**:
  - Hardware-backed biometric unlock bound to current OS biometric enrollment (`Windows Hello + DPAPI`, `Android StrongBox/TEE + BiometricPrompt`, `iOS Secure Enclave + biometryCurrentSet`).
  - Exponential brute-force lockout + optional auto-wipe after N failed attempts.
  - Idle auto-lock + immediate lock on app backgrounding.
  - Screen-capture protection (`WDA_EXCLUDEFROMCAPTURE`, `FLAG_SECURE`, iOS privacy blur).
  - Sensitive clipboard exclusion & 25-second auto-clear.
  - Automatic RAM scrubbing (`zeroize`) on lock and FFI buffer free.

## Repository Layout

- `docs/USER_MANUAL.md` — End-user guide with Windows & Mobile UI snapshots.
- `docs/CRYPTO_SPEC.md` — Cryptographic primitives, key hierarchy, and AAD contracts.
- `docs/THREAT_MODEL.md` — Intrusion scenarios and layered mitigations.
- `core/` — Rust workspace (`vault-crypto`, `vault-storage`, `vault-sync`, `vault-ffi`).
- `app/` — Flutter client (`lib/` + native security bridges in `windows/`, `android/`, `ios/`).

## Build & Test

### Rust Core
```powershell
cd core
cargo test --workspace
cargo build --release -p vault-ffi
```

### Flutter Client
```powershell
cd app
flutter pub get
flutter analyze --no-fatal-infos
flutter test
```

## Releases (GitHub Actions)

Repository: `https://github.com/Lance0519/aegis-vault`

Pushing a version tag (e.g., `v0.1.0`) automatically builds and publishes:
- `aegis-vault-windows-x64.zip` (Windows desktop release bundled with `vault_ffi.dll`)
- `aegis-vault-android.apk` (Android release with `arm64-v8a`, `armeabi-v7a`, and `x86_64` `libvault_ffi.so`)
- `SHA256SUMS.txt` (release integrity checksums)

```powershell
git tag v0.1.0
git push origin v0.1.0
```
