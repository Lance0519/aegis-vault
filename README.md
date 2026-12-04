# Aegis Vault — Cross-Platform Secure Password & Account Manager

Local-first, zero-knowledge password & account vault for **Windows, Android, and iOS**, built with a **Rust cryptographic core** and a **Flutter cross-platform UI**.

> **New here?** Read the full **[User Manual (Windows & Mobile Guide)](docs/USER_MANUAL.md)** — covering setup, Diceware passphrases, biometric unlock, themes, AES-256 password-protected CSV/XLSX export, and emergency recovery.

---

## UI Snapshots (Windows & Mobile)

| Windows Desktop (Obsidian Shield + Clipboard Countdown) | Mobile (Daylight Vault Theme) |
|---|---|
| ![Vault Home Desktop](docs/manual/snapshots/04_vault_home_desktop.png?raw=true&v=2) | ![Vault Home Mobile Light](docs/manual/snapshots/04_vault_home_mobile_light.png?raw=true&v=2) |

| 4 Built-In Themes (High-Contrast Tactical Preview) | Password-Protected CSV / XLSX Export (AES-256) |
|---|---|
| ![Themes and Appearance](docs/manual/snapshots/10_theme_appearance_desktop.png?raw=true&v=2) | ![Protected Export](docs/manual/snapshots/11_protected_export_desktop.png?raw=true&v=2) |

See all 9 desktop & mobile walkthrough screenshots in **[docs/USER_MANUAL.md](docs/USER_MANUAL.md)**.

---

## Security Architecture

- **Key Derivation**: Argon2id (RFC 9106, `64 MiB` memory, `t = 3`, `p = 2`, 256-bit random salt) + Unicode NFC normalization + optional 128-bit `Account Secret Key`.
- **Key Hierarchy**: Domain-separated `HKDF-SHA-256` deriving independent `KEK`, `SYNC_AUTH_KEY`, and per-item/per-revision encryption subkeys from a random 256-bit Vault Master Key (`VMK`).
- **Authenticated Encryption**: `XChaCha20-Poly1305` (192-bit OS CSPRNG nonces) with strict AAD binding (`vault_id`, `item_id`, `revision`, `schema_version`) preventing record swapping, replay, and header downgrade attacks.
- **Password-Protected Exports**: Export saved accounts to **Excel (`.xlsx.zip`)** or **CSV (`.csv.zip`)** encrypted in RAM with **WinZip AES-256**, gated by Master Password re-authentication and strong Export Password enforcement. Zero plaintext files touch disk.
- **Anti-Intrusion Defenses**:
  - Hardware-backed biometric unlock bound to current OS biometric enrollment (`Windows Hello + DPAPI`, `Android StrongBox/TEE + BiometricPrompt`, `iOS Secure Enclave + biometryCurrentSet`).
  - Exponential brute-force lockout + optional auto-wipe after N failed attempts.
  - Idle auto-lock + immediate lock on app backgrounding.
  - Screen-capture protection (`WDA_EXCLUDEFROMCAPTURE`, `FLAG_SECURE`, iOS privacy blur).
  - Sensitive clipboard exclusion & 25-second auto-clear.
  - Automatic RAM scrubbing (`zeroize`) on lock and FFI buffer free.

## Documentation & Repository Layout

- **[User Manual](docs/USER_MANUAL.md)** — Complete end-user guide with Windows & Mobile UI snapshots.
- **[Cryptographic Specification](docs/CRYPTO_SPEC.md)** — Primitives, key hierarchy, and AAD contracts.
- **[Threat Model](docs/THREAT_MODEL.md)** — Intrusion scenarios and layered mitigations.
- **[Sync Protocol](docs/SYNC_PROTOCOL.md)** — Optional zero-knowledge delta sync design.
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

Repository: https://github.com/Lance0519/aegis-vault

Pushing a version tag (e.g., `v0.2.0`) automatically builds and publishes:
- `aegis-vault-windows-x64.zip` (Windows desktop release bundled with `vault_ffi.dll`)
- `aegis-vault-android.apk` (Universal Android APK)
- `aegis-vault-android-arm64-v8a.apk` (Smaller ARM64 Android APK)
- `SHA256SUMS.txt` (release integrity checksums)

```powershell
git tag v0.2.0
git push origin v0.2.0
```
