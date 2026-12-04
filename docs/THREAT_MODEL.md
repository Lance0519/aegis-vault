# Aegis Vault — Threat Model & Security Controls

## 1. Assets Protected
- Stored account credentials (passwords, usernames, URLs, notes, TOTP seeds, payment cards, API keys).
- Master Password, Vault Master Key (`VMK`), and Emergency Recovery Key.
- Local vault database and optional cloud-synced encrypted blobs.

## 2. Adversary Scenarios & Mitigations

### A. Physical Intruder / Unlocked Device Theft
- **Threat**: A stranger picks up an unlocked Windows laptop or phone while the app is open or recently used.
- **Mitigations**:
  - Configurable idle auto-lock timer (default: 120 seconds).
  - Mandatory lock on OS sleep, screen lock, or mobile app backgrounding.
  - Just-in-time decryption: only decrypt full secret payload when explicitly opened/copied.
  - Zeroize `VMK` and cached item headers immediately on lock.

### B. Biometric Enrollment Tampering
- **Threat**: An attacker who knows the device PIN adds their own fingerprint or face to the OS.
- **Mitigations**:
  - Hardware keys strictly enforce `BiometryCurrentSet` (iOS) and `InvalidatedByBiometricEnrollment` (Android).
  - Adding a new OS biometric invalidates the wrapped `VMK`, requiring the Master Password.
  - Periodic Master Password re-verification (default: every 7 days) + mandatory after device reboot.

### C. Brute-Force Lock Screen Attack
- **Threat**: Attacker repeatedly guesses the Master Password locally or via API.
- **Mitigations**:
  - Argon2id (`64 MiB`, `t=3`, `p=2`) enforces memory-hard latency per guess.
  - Persistent monotonic failed-attempt counter with exponential backoff:
    - Attempts 1–3: no extra delay beyond Argon2id.
    - Attempt 4: 5s lockout.
    - Attempt 5: 30s lockout.
    - Attempt 6: 2m lockout.
    - Attempt 7: 10m lockout.
    - Attempt 8+: 30m lockout (and optional configurable local vault wipe after 10 failures).

### D. Screen Capture, Shoulder Surfing & Clipboard Sniffing
- **Threat**: Malware or an onlooker captures screen contents or reads clipboard history.
- **Mitigations**:
  - Windows: `SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE)`.
  - Android: `WindowManager.LayoutParams.FLAG_SECURE`.
  - iOS: Privacy blur/shield overlay in `applicationWillResignActive`.
  - Clipboard: Secrets marked sensitive (`ExcludeClipboardContentFromMonitorProcessing` on Windows, `EXTRA_IS_SENSITIVE` on Android 13+, `localOnly` + expiration on iOS) and auto-cleared after 25 seconds.

### E. Storage Theft or Cloud Sync Server Compromise
- **Threat**: Attacker exfiltrates local vault file or compromises the cloud sync server.
- **Mitigations**:
  - Zero-knowledge E2EE: server only sees opaque ciphertexts + random UUIDs + revision counters.
  - Per-item HKDF subkeys + `XChaCha20-Poly1305` with AAD binding prevents cross-item tampering or replay.
  - Optional 128-bit `Account Secret Key` stored only on trusted user devices prevents offline dictionary attacks on breached cloud dumps.

### F. Memory Scraping & Crash Dumps
- **Threat**: Crash logs or process memory inspection capture plaintext keys/passwords.
- **Mitigations**:
  - All secret buffers in `vault-core` use `zeroize::Zeroizing` / `ZeroizeOnDrop`.
  - No logging of passwords, keys, tokens, or decrypted payloads at any log level.
