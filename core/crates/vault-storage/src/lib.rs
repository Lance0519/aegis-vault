pub mod error;
pub mod export;
pub mod models;
pub mod store;

pub use error::StorageError;
pub use export::ExportFormat;
pub use models::{
    ApiKeyFields, CardFields, EncryptedVaultBackup, IdentityFields, ItemSummary, LockoutState,
    LoginFields, PasswordHealthReport, PasswordHistoryEntry, SecurityPolicy, StoredEncryptedRecord,
    VaultItemKind, VaultItemPayload,
};
pub use store::VaultSession;

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;
    use vault_crypto::KdfParams;

    fn test_kdf() -> KdfParams {
        // Production-minimum Argon2id memory (19 MiB) with 2 iterations so tests validate real KDF bounds.
        KdfParams {
            memory_kib: 19_456,
            iterations: 2,
            parallelism: 1,
        }
    }

    fn sample_login(title: &str, username: &str, password: &str) -> VaultItemPayload {
        VaultItemPayload {
            title: title.to_string(),
            kind: VaultItemKind::Login,
            folder: Some("Personal".to_string()),
            tags: vec!["email".to_string()],
            favorite: true,
            notes: "Important account".to_string(),
            login: Some(LoginFields {
                username: username.to_string(),
                password: password.to_string(),
                urls: vec!["https://example.com".to_string()],
                totp_secret: None,
            }),
            card: None,
            identity: None,
            api_key: None,
            password_history: Vec::new(),
        }
    }

    #[test]
    fn vault_stores_zero_plaintext_on_disk_and_decrypts_just_in_time() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("aegis.redb");
        let now = 1_700_000_000_000i64;

        let (mut session, _rk) =
            VaultSession::create_new(&db_path, "Cobalt-Falcon-Quartz-99!", None, test_kdf(), now)
                .unwrap();

        let id = session
            .upsert_item(
                None,
                sample_login("SuperSecretBank", "alice@bank.org", "UltraHiddenPass!42"),
                now + 1000,
            )
            .unwrap();

        // Lock and verify database bytes on disk contain ZERO plaintext strings!
        session.lock();
        assert!(!session.is_unlocked());
        drop(session);

        let raw_db_bytes = std::fs::read(&db_path).unwrap();
        let raw_lossy = String::from_utf8_lossy(&raw_db_bytes);
        assert!(!raw_lossy.contains("SuperSecretBank"));
        assert!(!raw_lossy.contains("alice@bank.org"));
        assert!(!raw_lossy.contains("UltraHiddenPass!42"));

        // Re-open locked, verify reads fail while locked, then unlock and decrypt.
        let mut reopened = VaultSession::open_locked(&db_path).unwrap();
        assert!(matches!(
            reopened.get_item_decrypted(id, now + 2000),
            Err(StorageError::VaultLocked)
        ));

        reopened
            .unlock_with_password("Cobalt-Falcon-Quartz-99!", None, now + 2000)
            .unwrap();
        let decrypted = reopened.get_item_decrypted(id, now + 2500).unwrap();
        assert_eq!(decrypted.title, "SuperSecretBank");
        assert_eq!(decrypted.login.unwrap().password, "UltraHiddenPass!42");
    }

    #[test]
    fn brute_force_backoff_and_auto_wipe_protect_against_intruder() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("intruder.redb");
        let t0 = 1_700_000_000_000i64;

        let (mut session, _rk) =
            VaultSession::create_new(&db_path, "Timber-Solstice-Ember-77!", None, test_kdf(), t0)
                .unwrap();

        session
            .update_security_policy(SecurityPolicy {
                max_failed_attempts_before_wipe: Some(5),
                ..Default::default()
            })
            .unwrap();
        session.lock();

        // 3 failures: no extra delay
        for i in 0..3 {
            assert!(matches!(
                session.unlock_with_password("Wrong-Guess-000!", None, t0 + i * 100),
                Err(StorageError::Crypto(_))
            ));
        }

        // 4th failure triggers 5-second backoff
        assert!(matches!(
            session.unlock_with_password("Wrong-Guess-000!", None, t0 + 500),
            Err(StorageError::Crypto(_))
        ));

        // Immediate retry during backoff is blocked BEFORE Argon2id runs
        assert!(matches!(
            session.unlock_with_password("Timber-Solstice-Ember-77!", None, t0 + 1000),
            Err(StorageError::BackoffActive { .. })
        ));

        // 5th failure after backoff expires triggers brute-force wipe!
        assert!(matches!(
            session.unlock_with_password("Wrong-Guess-000!", None, t0 + 6000),
            Err(StorageError::VaultWipedDueToBruteForce)
        ));

        // Release exclusive DB file handle before reopening to confirm wipe persisted on disk.
        drop(session);

        // Vault header is gone from disk
        assert!(matches!(
            VaultSession::open_locked(&db_path),
            Err(StorageError::VaultNotFound)
        ));
    }

    #[test]
    fn biometric_unlock_enforces_periodic_master_password_check_and_idle_timeout() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("bio.redb");
        let t0 = 1_700_000_000_000i64;

        let (mut session, _rk) =
            VaultSession::create_new(&db_path, "Marble-Horizon-Lantern-88!", None, test_kdf(), t0)
                .unwrap();

        let wrapped_vmk = session.export_vmk_for_biometric_wrap().unwrap();
        session.lock();

        // Biometric unlock within 7 days succeeds
        session
            .unlock_with_biometric_vmk(&*wrapped_vmk, t0 + 3_600_000)
            .unwrap();
        assert!(session.is_unlocked());

        // Idle timeout (default 120s) locks automatically
        let locked = session
            .enforce_idle_timeout(t0 + 3_600_000 + 130_000)
            .unwrap();
        assert!(locked);
        assert!(!session.is_unlocked());

        // After 8 days without Master Password, biometric unlock requires Master Password
        let eight_days_ms = 8 * 24 * 60 * 60 * 1000i64;
        assert!(matches!(
            session.unlock_with_biometric_vmk(&*wrapped_vmk, t0 + eight_days_ms),
            Err(StorageError::MasterPasswordRequired)
        ));
    }

    #[test]
    fn password_health_detects_weak_and_reused_passwords() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("health.redb");
        let now = 1_700_000_000_000i64;

        let (mut session, _rk) =
            VaultSession::create_new(&db_path, "Onyx-Glacier-Compass-55!", None, test_kdf(), now)
                .unwrap();

        let id1 = session
            .upsert_item(
                None,
                sample_login("Site A", "u1", "ReusedStrong!99#Xz"),
                now,
            )
            .unwrap();
        let id2 = session
            .upsert_item(
                None,
                sample_login("Site B", "u2", "ReusedStrong!99#Xz"),
                now,
            )
            .unwrap();
        let id3 = session
            .upsert_item(None, sample_login("Site C", "u3", "123456"), now)
            .unwrap();

        let report = session.analyze_password_health(now + 100).unwrap();
        assert_eq!(report.total_logins, 3);
        assert_eq!(report.weak_item_ids, vec![id3]);
        assert_eq!(report.reused_groups.len(), 1);
        assert!(report.reused_groups[0].contains(&id1));
        assert!(report.reused_groups[0].contains(&id2));
    }

    #[test]
    fn password_protected_csv_and_xlsx_exports_require_reauth_and_encrypt_with_aes256() {
        use std::io::Read;

        let dir = tempdir().unwrap();
        let db_path = dir.path().join("export.redb");
        let csv_zip = dir.path().join("accounts.csv.zip");
        let xlsx_path = dir.path().join("accounts.xlsx");
        let now = 1_700_000_000_000i64;
        let master = "Glacier-Lantern-Cobalt-99!";
        let export_pw = "Quartz-Harbor-Falcon-77!";

        let (mut session, _rk) =
            VaultSession::create_new(&db_path, master, None, test_kdf(), now).unwrap();

        session
            .upsert_item(
                None,
                sample_login("=FormulaBank", "alice@bank.org", "SuperSecret!99"),
                now + 100,
            )
            .unwrap();

        // 1. Wrong Master Password rejected on re-auth
        assert!(matches!(
            session.export_protected_archive(
                "Wrong-Master-Pass-00!",
                None,
                export_pw,
                ExportFormat::CsvZip,
                &csv_zip,
                now + 200
            ),
            Err(StorageError::Crypto(_))
        ));

        // 2. Weak Export Password rejected
        assert!(matches!(
            session.export_protected_archive(
                master,
                None,
                "123456",
                ExportFormat::CsvZip,
                &csv_zip,
                now + 250
            ),
            Err(StorageError::Crypto(_))
        ));

        // 3. Valid CSV AES-256 ZIP export: zero plaintext on disk, decrypts cleanly with export_pw
        let count_csv = session
            .export_protected_archive(
                master,
                None,
                export_pw,
                ExportFormat::CsvZip,
                &csv_zip,
                now + 300,
            )
            .unwrap();
        assert_eq!(count_csv, 1);

        let raw_csv_zip = std::fs::read(&csv_zip).unwrap();
        let raw_lossy = String::from_utf8_lossy(&raw_csv_zip);
        assert!(!raw_lossy.contains("SuperSecret!99"));
        assert!(!raw_lossy.contains("alice@bank.org"));

        let mut archive = zip::ZipArchive::new(std::fs::File::open(&csv_zip).unwrap()).unwrap();
        let mut entry = archive.by_index_decrypt(0, export_pw.as_bytes()).unwrap();
        let mut csv_text = String::new();
        entry.read_to_string(&mut csv_text).unwrap();
        assert!(csv_text.contains("'=FormulaBank")); // CSV formula injection neutralized!
        assert!(csv_text.contains("SuperSecret!99"));

        // 4. Native ECMA-376 Agile Encrypted XLSX export: zero plaintext on disk,
        //    decrypts with Microsoft Office crypto and contains real worksheet XML + credentials!
        let count_xlsx = session
            .export_protected_archive(
                master,
                None,
                export_pw,
                ExportFormat::Xlsx,
                &xlsx_path,
                now + 400,
            )
            .unwrap();
        assert_eq!(count_xlsx, 1);

        let raw_xlsx_encrypted = std::fs::read(&xlsx_path).unwrap();
        assert!(!String::from_utf8_lossy(&raw_xlsx_encrypted).contains("SuperSecret!99"));
        assert!(!String::from_utf8_lossy(&raw_xlsx_encrypted).contains("alice@bank.org"));

        // Wrong password must fail decryption or yield unreadable ciphertext (never valid OOXML/plaintext)
        if let Ok(wrong_bytes) =
            office_crypto::decrypt_from_bytes(raw_xlsx_encrypted.clone(), "Wrong-Pass-999!")
        {
            assert!(!wrong_bytes.starts_with(b"PK\x03\x04"));
            assert!(!String::from_utf8_lossy(&wrong_bytes).contains("SuperSecret!99"));
        }

        // Correct password decrypts to a valid OOXML workbook containing our exact account rows
        let decrypted_xlsx = office_crypto::decrypt_from_bytes(raw_xlsx_encrypted, export_pw)
            .expect("ECMA-376 Agile decryption must succeed with export_pw");
        assert!(decrypted_xlsx.starts_with(b"PK\x03\x04"));

        let mut ooxml = zip::ZipArchive::new(std::io::Cursor::new(decrypted_xlsx)).unwrap();
        let mut combined_xml = String::new();
        for i in 0..ooxml.len() {
            let mut entry = ooxml.by_index(i).unwrap();
            if entry.name().ends_with(".xml") {
                let mut part = String::new();
                entry.read_to_string(&mut part).unwrap();
                combined_xml.push_str(&part);
            }
        }
        assert!(combined_xml.contains("Aegis Vault Accounts"));
        assert!(combined_xml.contains("=FormulaBank"));
        assert!(combined_xml.contains("alice@bank.org"));
        assert!(combined_xml.contains("SuperSecret!99"));
    }
}
