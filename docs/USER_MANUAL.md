# Aegis Vault — User Manual

Welcome to **Aegis Vault**, a local-first, zero-knowledge password and account manager for **Windows, Android, and iOS**.

All accounts are encrypted locally by a memory-safe **Rust cryptographic core** (`Argon2id` + `HKDF-SHA-256` + `XChaCha20-Poly1305`) before touching disk.

---

## 1. Installation & Integrity Verification

Download the latest release from **GitHub Releases**:
`https://github.com/Lance0519/aegis-vault/releases`

- **Windows**: Extract `aegis-vault-windows-x64.zip` and run `aegis_vault.exe` (keep `vault_ffi.dll` in the same folder).
- **Android**: Install `aegis-vault-android.apk` (or the smaller per-ABI APK matching your device, e.g., `arm64-v8a`).
- **Verify Checksum (`SHA256SUMS.txt`)**:
  ```powershell
  Get-FileHash aegis-vault-windows-x64.zip -Algorithm SHA256
  ```
  Compare the output against `SHA256SUMS.txt` published with the release.

---

## 2. First-Time Vault Setup

When you open Aegis Vault for the first time, create a strong **Master Password** (12+ characters).

- Click **Generate Diceware Passphrase** to create a memorable 5-word random passphrase (e.g., `glacier-lantern-cobalt-harbor-quartz`) generated with your OS cryptographic RNG.
- Optionally enable the **128-bit Account Secret Key (`A3-...`)** for extra offline protection when using cloud sync.
- Immediately after setup, save your **Emergency Recovery Key (`RK1-...`)** offline (printed or stored in a physical safe). Because Aegis Vault is zero-knowledge, this key is the **only** way to reset a forgotten Master Password without losing your accounts.

| Windows Desktop | Mobile (Android / iOS) |
|---|---|
| ![Setup Vault Desktop](manual/snapshots/01_setup_vault_desktop.png?raw=true&v=2) | ![Setup Vault Mobile](manual/snapshots/01_setup_vault_mobile.png?raw=true&v=2) |

---

## 3. Locking & Unlocking Your Vault

Aegis Vault automatically locks after **2 minutes of inactivity** or immediately when minimized/backgrounded on mobile. Locking wipes the Vault Master Key (`VMK`) and all decrypted summaries from RAM.

- **Master Password**: Enter your Master Password (and `A3-...` Account Secret Key if enabled).
- **Hardware Biometrics**: Unlock with Windows Hello, Android Fingerprint/Face (StrongBox/TEE), or iOS Face ID/Touch ID (Secure Enclave). If a stranger adds their fingerprint/face to your OS, the hardware key is automatically invalidated and the Master Password is required.
- **Brute-Force Protection**: Repeated wrong guesses trigger exponential lockout delays (5s → 30s → 2m → 10m → 30m) and optional local vault auto-wipe.

| Windows Desktop (Obsidian Shield) | Mobile (Stealth OLED) |
|---|---|
| ![Lock Screen Desktop](manual/snapshots/03_lock_screen_desktop.png?raw=true&v=2) | ![Lock Screen Mobile](manual/snapshots/03_lock_screen_mobile.png?raw=true&v=2) |

---

## 4. Managing Accounts (Windows & Mobile)

- **Just-in-Time Decryption**: Only the account you select is decrypted in memory.
- **Color-Coded Passwords**: When revealed, letters, digits, and symbols are tinted distinctly so characters like `I / l / 1` and `O / 0` are unmistakable.
- **Auto-Clearing Clipboard**: Copying a username or password marks it sensitive (excluded from Windows Clipboard History and Android 13+ clipboard preview) and clears it automatically after **25 seconds**.
- **Desktop Keyboard Shortcuts**:
  - `Ctrl+L` — Lock vault immediately
  - `Ctrl+F` — Focus in-memory search
  - `Ctrl+N` — Add new encrypted account
  - `Ctrl+G` — Open CSPRNG Password Generator

| Windows Split-Pane & Clipboard Countdown | Mobile Daylight Vault Theme |
|---|---|
| ![Vault Home Desktop](manual/snapshots/04_vault_home_desktop.png?raw=true&v=2) | ![Vault Home Mobile Light](manual/snapshots/04_vault_home_mobile_light.png?raw=true&v=2) |

---

## 5. CSPRNG Password Generator

Use the built-in generator (toolbar key icon or `Ctrl+G`) to create unique 20–64 character passwords for every website. It uses unbiased OS CSPRNG rejection sampling and lets you exclude ambiguous characters (`I`, `l`, `1`, `O`, `0`).

![Password Generator Mobile](manual/snapshots/07_password_generator_mobile.png?raw=true&v=2)

---

## 6. Themes & Appearance

Click the **Palette** icon in the toolbar to switch themes at any time. Your theme preference is saved locally so even the Lock Screen uses your chosen look:

1. **Obsidian Shield** *(Default Dark)* — Deep navy low-glare dark mode.
2. **Stealth OLED** — Pure `#000000` canvas for AMOLED battery savings.
3. **Daylight Vault** — Crisp high-contrast light theme for bright environments.
4. **High-Contrast Tactical** — WCAG AAA contrast with bold 2px focus borders.
5. **Follow System Light / Dark Mode** — Automatically adapts to your OS theme.

![Appearance and Themes](manual/snapshots/10_theme_appearance_desktop.png?raw=true&v=2)

---

## 7. Password-Protected Export (CSV & XLSX)

Click the **Download** icon in the toolbar to export your accounts for backup or spreadsheet review. **Aegis Vault never writes an unencrypted CSV or Excel file to disk.**

1. Choose **Excel (`.xlsx`)** *(recommended — native Microsoft Office ECMA-376 Agile AES-256 password encryption; opens directly in Excel & LibreOffice with a password prompt and preserves all special characters verbatim)* or **CSV (`.csv.zip`)** *(WinZip AES-256 encrypted archive with UTF-8 BOM and formula-injection sanitization; open with 7-Zip, WinRAR, or macOS Archive Utility)*.
2. **Re-enter your Master Password** to authorize the export.
3. Set a strong **Export Archive Password** (12+ characters; click the sparkle icon to generate a Diceware passphrase).
4. Click **Encrypt & Export** — exports are saved directly to your **Downloads/AegisVault** folder with zero plaintext temp files ever written to disk.

![Password-Protected Export Dialog](manual/snapshots/11_protected_export_desktop.png?raw=true&v=2)

> [!TIP]
> Open the exported `.zip` file with **7-Zip**, **Windows 11 Explorer**, or **macOS/mobile archive tools** using your Export Archive Password. After reviewing or importing the file, securely delete any extracted copy.

---

## 8. Forgot Your Master Password?

Because Aegis Vault is zero-knowledge, there is no server backdoor. On the Lock Screen you have two recovery options:

1. **Keep All Accounts (Using your `RK1-...` Emergency Recovery Key)**:
   - Click **Forgot Password? Use Recovery Key**, enter your `RK1-...` key, and set a new Master Password.
   - Your accounts remain intact, old biometric wraps are cleared, and a **new `RK1-...` Recovery Key** is generated.
2. **Start Over Completely (Lost Both Password & Recovery Key)**:
   - Click **Erase & Start Fresh** and type `ERASE` to permanently delete the local encrypted vault and initialize a new one.

---

## 9. Regenerating Manual Snapshots (For Developers)

Because Aegis Vault enforces OS screenshot blocking (`WDA_EXCLUDEFROMCAPTURE` / `FLAG_SECURE`) in production, manual snapshots are generated headlessly using synthetic demo data:

```powershell
cd app
$env:AEGIS_GENERATE_SNAPSHOTS = "1"
flutter test test/manual_snapshots_test.dart
```
