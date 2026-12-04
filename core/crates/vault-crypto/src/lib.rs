pub mod aead;
pub mod envelope;
pub mod error;
pub mod kdf;
pub mod password;

pub use aead::EncryptedBlob;
pub use envelope::{
    create_vault_header, decrypt_record, encrypt_record, recover_vault_master_key,
    rotate_master_password, unlock_vault_header, AccountSecretKey, CreatedVault, RecoveryKey,
    UnlockedVaultKeys, VaultHeader, VaultMasterKey, CURRENT_SCHEMA_VERSION,
};
pub use error::CryptoError;
pub use kdf::{derive_item_key, derive_master_keys, derive_recovery_kek, KdfParams};
pub use password::{
    enforce_master_password_policy, evaluate_password_strength, generate_passphrase,
    generate_password, PasswordGeneratorConfig, PasswordStrength,
};

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn kdf_derives_deterministic_domain_separated_keys() {
        let salt = [0x42u8; 32];
        let params = KdfParams::test_fast();

        let keys_a = derive_master_keys("correct-horse-battery-staple", &salt, None, &params)
            .expect("derivation succeeds");
        let keys_b = derive_master_keys("correct-horse-battery-staple", &salt, None, &params)
            .expect("derivation succeeds");

        assert_eq!(keys_a.kek(), keys_b.kek());
        assert_eq!(keys_a.sync_auth_key(), keys_b.sync_auth_key());
        // Domain separation: KEK and sync auth key must never match.
        assert_ne!(keys_a.kek(), keys_b.sync_auth_key());
    }

    #[test]
    fn kdf_normalizes_unicode_nfc_equivalently() {
        let salt = [0x11u8; 32];
        let params = KdfParams::test_fast();
        // "café" in NFC vs NFD decomposition
        let nfc = "caf\u{00E9}-vault-passphrase";
        let nfd = "cafe\u{0301}-vault-passphrase";

        let keys_nfc = derive_master_keys(nfc, &salt, None, &params).unwrap();
        let keys_nfd = derive_master_keys(nfd, &salt, None, &params).unwrap();

        assert_eq!(keys_nfc.kek(), keys_nfd.kek());
    }

    #[test]
    fn kdf_production_validation_enforces_owasp_memory_floor() {
        let weak = KdfParams {
            memory_kib: 4096,
            iterations: 3,
            parallelism: 2,
        };
        assert!(matches!(
            weak.validate_production(),
            Err(CryptoError::InvalidKdfParams(_))
        ));

        let prod = KdfParams::default();
        assert!(prod.validate_production().is_ok());
    }

    #[test]
    fn vault_create_unlock_and_wrong_password_rejection() {
        let params = KdfParams::test_fast();
        let created = create_vault_header("Glacier-Quartz-Lantern-94!", None, params).unwrap();

        let unlocked =
            unlock_vault_header(&created.header, "Glacier-Quartz-Lantern-94!", None).unwrap();
        assert!(unlocked.vmk.ct_eq(&created.vmk));
        assert_eq!(*unlocked.sync_auth_key, *created.sync_auth_key);

        let wrong = unlock_vault_header(&created.header, "Wrong-Password-123!", None);
        assert!(matches!(wrong, Err(CryptoError::AuthenticationFailed)));
    }

    #[test]
    fn account_secret_key_prevents_unlock_with_password_alone() {
        let params = KdfParams::test_fast();
        let secret_key = AccountSecretKey::generate();
        let formatted = secret_key.to_formatted_string();
        let parsed = AccountSecretKey::parse(&formatted).expect("parse secret key");
        assert_eq!(secret_key.as_bytes(), parsed.as_bytes());

        let created =
            create_vault_header("Saffron-Anchor-Nebula-77", Some(&secret_key), params).unwrap();

        // Missing secret key must fail even with right Master Password.
        assert!(matches!(
            unlock_vault_header(&created.header, "Saffron-Anchor-Nebula-77", None),
            Err(CryptoError::AuthenticationFailed)
        ));

        // Wrong secret key must fail.
        let wrong_sk = AccountSecretKey::generate();
        assert!(matches!(
            unlock_vault_header(&created.header, "Saffron-Anchor-Nebula-77", Some(&wrong_sk)),
            Err(CryptoError::AuthenticationFailed)
        ));

        // Right password + right secret key succeeds.
        let ok = unlock_vault_header(&created.header, "Saffron-Anchor-Nebula-77", Some(&parsed))
            .unwrap();
        assert!(ok.vmk.ct_eq(&created.vmk));
    }

    #[test]
    fn emergency_recovery_and_master_password_rotation_preserve_vmk() {
        let params = KdfParams::test_fast();
        let created = create_vault_header("Initial-Master-Pass-99!", None, params).unwrap();

        let rk_formatted = created.recovery_key.to_formatted_string();
        let rk_parsed = RecoveryKey::parse(&rk_formatted).unwrap();

        let recovered_vmk = recover_vault_master_key(&created.header, &rk_parsed).unwrap();
        assert!(recovered_vmk.ct_eq(&created.vmk));

        // Encrypt a record before rotation.
        let item_id = Uuid::new_v4();
        let blob = encrypt_record(
            &created.vmk,
            &created.header.vault_id,
            &item_id,
            1,
            CURRENT_SCHEMA_VERSION,
            br#"{"username":"alice","password":"super-secret-value"}"#,
        )
        .unwrap();

        // Rotate master password without touching the encrypted item.
        let (rotated_header, _new_rk, _new_sync_key) = rotate_master_password(
            &created.header,
            &recovered_vmk,
            "Brand-New-Strong-Pass-42!",
            None,
            params,
        )
        .unwrap();

        // Old password no longer works.
        assert!(matches!(
            unlock_vault_header(&rotated_header, "Initial-Master-Pass-99!", None),
            Err(CryptoError::AuthenticationFailed)
        ));

        // New password unlocks same VMK and decrypts existing item!
        let unlocked =
            unlock_vault_header(&rotated_header, "Brand-New-Strong-Pass-42!", None).unwrap();
        let plaintext = decrypt_record(
            &unlocked.vmk,
            &rotated_header.vault_id,
            &item_id,
            1,
            CURRENT_SCHEMA_VERSION,
            &blob,
        )
        .unwrap();
        assert_eq!(
            &*plaintext,
            br#"{"username":"alice","password":"super-secret-value"}"#
        );
    }

    #[test]
    fn tamper_detection_rejects_ciphertext_nonce_and_aad_modifications() {
        let vmk = VaultMasterKey::generate();
        let vault_id = Uuid::new_v4();
        let item_id = Uuid::new_v4();
        let plaintext = b"sensitive-banking-credentials";

        let blob = encrypt_record(&vmk, &vault_id, &item_id, 1, 1, plaintext).unwrap();

        // 1. Flip one bit in ciphertext
        let mut tampered_ct = blob.clone();
        tampered_ct.ciphertext[0] ^= 0x01;
        assert!(matches!(
            decrypt_record(&vmk, &vault_id, &item_id, 1, 1, &tampered_ct),
            Err(CryptoError::AuthenticationFailed)
        ));

        // 2. Flip one bit in nonce
        let mut tampered_nonce = blob.clone();
        tampered_nonce.nonce[0] ^= 0x80;
        assert!(matches!(
            decrypt_record(&vmk, &vault_id, &item_id, 1, 1, &tampered_nonce),
            Err(CryptoError::AuthenticationFailed)
        ));

        // 3. Record swapping (different item_id) must fail
        let other_item_id = Uuid::new_v4();
        assert!(matches!(
            decrypt_record(&vmk, &vault_id, &other_item_id, 1, 1, &blob),
            Err(CryptoError::AuthenticationFailed)
        ));

        // 4. Revision downgrade / replay (revision 2 instead of 1) must fail
        assert!(matches!(
            decrypt_record(&vmk, &vault_id, &item_id, 2, 1, &blob),
            Err(CryptoError::AuthenticationFailed)
        ));

        // 5. Cross-vault replay must fail
        let other_vault_id = Uuid::new_v4();
        assert!(matches!(
            decrypt_record(&vmk, &other_vault_id, &item_id, 1, 1, &blob),
            Err(CryptoError::AuthenticationFailed)
        ));
    }

    #[test]
    fn repeated_encryptions_produce_unique_nonces_and_ciphertexts() {
        let vmk = VaultMasterKey::generate();
        let vault_id = Uuid::new_v4();
        let item_id = Uuid::new_v4();
        let plaintext = b"identical-secret";

        let blob1 = encrypt_record(&vmk, &vault_id, &item_id, 1, 1, plaintext).unwrap();
        let blob2 = encrypt_record(&vmk, &vault_id, &item_id, 1, 1, plaintext).unwrap();

        assert_ne!(blob1.nonce, blob2.nonce);
        assert_ne!(blob1.ciphertext, blob2.ciphertext);
    }

    #[test]
    fn kdf_header_downgrade_fails_vmk_aad_authentication() {
        let params = KdfParams::test_fast();
        let created = create_vault_header("Vanguard-Cobalt-River-88", None, params).unwrap();

        // Attacker tampers with stored KDF params in header.
        let mut tampered_header = created.header.clone();
        tampered_header.kdf_params.iterations = 3;

        assert!(matches!(
            unlock_vault_header(&tampered_header, "Vanguard-Cobalt-River-88", None),
            Err(CryptoError::AuthenticationFailed)
        ));
    }

    #[test]
    fn password_policy_and_generators_work_correctly() {
        assert!(enforce_master_password_policy("password123", &[]).is_err());
        assert!(enforce_master_password_policy("short1!A", &[]).is_err());

        let passphrase = generate_passphrase(5, "-").unwrap();
        assert_eq!(passphrase.split('-').count(), 5);
        assert!(enforce_master_password_policy(&passphrase, &[]).is_ok());

        let cfg = PasswordGeneratorConfig {
            length: 24,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
            exclude_ambiguous: true,
        };
        let generated = generate_password(&cfg).unwrap();
        assert_eq!(generated.len(), 24);
        assert!(generated.chars().any(|c| c.is_ascii_lowercase()));
        assert!(generated.chars().any(|c| c.is_ascii_uppercase()));
        assert!(generated.chars().any(|c| c.is_ascii_digit()));
        assert!(!generated.chars().any(|c| "Il1O0o".contains(c)));
    }
}
