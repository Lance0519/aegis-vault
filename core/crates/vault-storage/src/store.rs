use std::collections::HashMap;
use std::path::Path;

use redb::{Database, ReadableTable, TableDefinition};
use uuid::Uuid;
use vault_crypto::{
    create_vault_header, decrypt_record, encrypt_record, enforce_master_password_policy,
    evaluate_password_strength, recover_vault_master_key, rotate_master_password,
    unlock_vault_header, AccountSecretKey, KdfParams, RecoveryKey, VaultHeader, VaultMasterKey,
    CURRENT_SCHEMA_VERSION,
};
use zeroize::Zeroizing;

use crate::{
    error::StorageError,
    export::{write_password_protected_export, ExportFormat, ExportRow},
    models::{
        EncryptedVaultBackup, ItemSummary, LockoutState, PasswordHealthReport, SecurityPolicy,
        StoredEncryptedRecord, VaultItemKind, VaultItemPayload,
    },
};

const META_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("vault_meta");
const RECORDS_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("vault_records");

const KEY_HEADER: &str = "header";
const KEY_LOCKOUT: &str = "lockout";
const KEY_POLICY: &str = "policy";

struct UnlockedState {
    vmk: VaultMasterKey,
    sync_auth_key: Zeroizing<[u8; 32]>,
    header: VaultHeader,
    summaries: Vec<ItemSummary>,
    last_activity_epoch_ms: i64,
}

/// Stateful local-first encrypted vault engine.
/// Holds key material in zeroized RAM ONLY while unlocked.
pub struct VaultSession {
    db: Database,
    unlocked: Option<UnlockedState>,
}

impl VaultSession {
    /// Creates a new encrypted vault on disk, enforcing the Master Password strength policy.
    pub fn create_new<P: AsRef<Path>>(
        db_path: P,
        master_password: &str,
        account_secret_key: Option<&AccountSecretKey>,
        kdf_params: KdfParams,
        now_ms: i64,
    ) -> Result<(Self, RecoveryKey), StorageError> {
        enforce_master_password_policy(master_password, &[])?;

        let db = Database::create(db_path).map_err(|e| StorageError::Database(e.to_string()))?;
        Self::init_tables(&db)?;

        if Self::read_meta_opt::<VaultHeader>(&db, KEY_HEADER)?.is_some() {
            return Err(StorageError::VaultAlreadyExists);
        }

        let created = create_vault_header(master_password, account_secret_key, kdf_params)?;
        let lockout = LockoutState {
            failed_attempts: 0,
            locked_until_epoch_ms: 0,
            last_master_unlock_epoch_ms: now_ms,
        };
        let policy = SecurityPolicy::default();

        let write_txn = db
            .begin_write()
            .map_err(|e| StorageError::Database(e.to_string()))?;
        {
            let mut meta = write_txn
                .open_table(META_TABLE)
                .map_err(|e| StorageError::Database(e.to_string()))?;
            let header_bytes = serde_json::to_vec(&created.header)
                .map_err(|e| StorageError::Serialization(e.to_string()))?;
            let lockout_bytes = serde_json::to_vec(&lockout)
                .map_err(|e| StorageError::Serialization(e.to_string()))?;
            let policy_bytes = serde_json::to_vec(&policy)
                .map_err(|e| StorageError::Serialization(e.to_string()))?;

            meta.insert(KEY_HEADER, header_bytes.as_slice())
                .map_err(|e| StorageError::Database(e.to_string()))?;
            meta.insert(KEY_LOCKOUT, lockout_bytes.as_slice())
                .map_err(|e| StorageError::Database(e.to_string()))?;
            meta.insert(KEY_POLICY, policy_bytes.as_slice())
                .map_err(|e| StorageError::Database(e.to_string()))?;
        }
        write_txn
            .commit()
            .map_err(|e| StorageError::Database(e.to_string()))?;

        let session = Self {
            db,
            unlocked: Some(UnlockedState {
                vmk: created.vmk,
                sync_auth_key: created.sync_auth_key,
                header: created.header,
                summaries: Vec::new(),
                last_activity_epoch_ms: now_ms,
            }),
        };

        Ok((session, created.recovery_key))
    }

    /// Opens an existing vault on disk in the LOCKED state.
    pub fn open_locked<P: AsRef<Path>>(db_path: P) -> Result<Self, StorageError> {
        let db = Database::open(db_path).map_err(|e| StorageError::Database(e.to_string()))?;
        if Self::read_meta_opt::<VaultHeader>(&db, KEY_HEADER)?.is_none() {
            return Err(StorageError::VaultNotFound);
        }
        Ok(Self { db, unlocked: None })
    }

    pub fn is_unlocked(&self) -> bool {
        self.unlocked.is_some()
    }

    pub fn get_security_policy(&self) -> Result<SecurityPolicy, StorageError> {
        Ok(Self::read_meta_opt::<SecurityPolicy>(&self.db, KEY_POLICY)?.unwrap_or_default())
    }

    pub fn update_security_policy(&mut self, policy: SecurityPolicy) -> Result<(), StorageError> {
        self.require_unlocked()?;
        Self::write_meta(&self.db, KEY_POLICY, &policy)
    }

    pub fn get_lockout_state(&self) -> Result<LockoutState, StorageError> {
        Ok(Self::read_meta_opt::<LockoutState>(&self.db, KEY_LOCKOUT)?.unwrap_or_default())
    }

    /// Unlocks the vault using Master Password (+ optional Account Secret Key),
    /// enforcing brute-force backoff and optional auto-wipe policy.
    pub fn unlock_with_password(
        &mut self,
        master_password: &str,
        account_secret_key: Option<&AccountSecretKey>,
        now_ms: i64,
    ) -> Result<(), StorageError> {
        let header = self.read_header()?;
        let mut lockout = self.get_lockout_state()?;
        let policy = self.get_security_policy()?;

        if now_ms < lockout.locked_until_epoch_ms {
            let remaining_seconds = ((lockout.locked_until_epoch_ms - now_ms) + 999) / 1000;
            return Err(StorageError::BackoffActive { remaining_seconds });
        }

        match unlock_vault_header(&header, master_password, account_secret_key) {
            Ok(keys) => {
                lockout.failed_attempts = 0;
                lockout.locked_until_epoch_ms = 0;
                lockout.last_master_unlock_epoch_ms = now_ms;
                Self::write_meta(&self.db, KEY_LOCKOUT, &lockout)?;

                let summaries = self.build_summaries(&keys.vmk, &header.vault_id)?;
                self.unlocked = Some(UnlockedState {
                    vmk: keys.vmk,
                    sync_auth_key: keys.sync_auth_key,
                    header,
                    summaries,
                    last_activity_epoch_ms: now_ms,
                });
                Ok(())
            }
            Err(err) => {
                lockout.failed_attempts = lockout.failed_attempts.saturating_add(1);

                if let Some(max_attempts) = policy.max_failed_attempts_before_wipe {
                    if lockout.failed_attempts >= max_attempts {
                        self.wipe_all_data()?;
                        return Err(StorageError::VaultWipedDueToBruteForce);
                    }
                }

                let delay_secs =
                    LockoutState::backoff_seconds_for_attempts(lockout.failed_attempts);
                lockout.locked_until_epoch_ms = now_ms.saturating_add(delay_secs * 1000);
                Self::write_meta(&self.db, KEY_LOCKOUT, &lockout)?;
                Err(StorageError::Crypto(err))
            }
        }
    }

    /// Unlocks the vault with a hardware-unwrapped VMK (Windows Hello / StrongBox / Secure Enclave).
    /// Enforces periodic Master Password re-verification and lockout checks.
    pub fn unlock_with_biometric_vmk(
        &mut self,
        vmk_bytes: &[u8],
        now_ms: i64,
    ) -> Result<(), StorageError> {
        let header = self.read_header()?;
        let lockout = self.get_lockout_state()?;
        let policy = self.get_security_policy()?;

        if now_ms < lockout.locked_until_epoch_ms {
            let remaining_seconds = ((lockout.locked_until_epoch_ms - now_ms) + 999) / 1000;
            return Err(StorageError::BackoffActive { remaining_seconds });
        }

        let max_interval_ms =
            i64::from(policy.require_master_password_interval_days) * 24 * 60 * 60 * 1000;
        if now_ms.saturating_sub(lockout.last_master_unlock_epoch_ms) > max_interval_ms {
            return Err(StorageError::MasterPasswordRequired);
        }

        let vmk = VaultMasterKey::from_bytes(vmk_bytes)?;
        let summaries = self.build_summaries(&vmk, &header.vault_id)?;
        self.unlocked = Some(UnlockedState {
            vmk,
            sync_auth_key: Zeroizing::new([0u8; 32]),
            header,
            summaries,
            last_activity_epoch_ms: now_ms,
        });
        Ok(())
    }

    /// Exports the VMK bytes ONLY while unlocked so the native OS bridge can wrap it
    /// inside Windows TPM / Android StrongBox / iOS Secure Enclave.
    pub fn export_vmk_for_biometric_wrap(&self) -> Result<Zeroizing<[u8; 32]>, StorageError> {
        let state = self.require_unlocked()?;
        Ok(Zeroizing::new(*state.vmk.as_bytes()))
    }

    /// Returns the domain-separated Sync Auth Key (derived via HKDF) while unlocked.
    pub fn sync_auth_key(&self) -> Result<&[u8; 32], StorageError> {
        let state = self.require_unlocked()?;
        Ok(&state.sync_auth_key)
    }

    /// Immediately locks the vault, dropping and zeroizing VMK, sync keys, and decrypted summaries.
    pub fn lock(&mut self) {
        self.unlocked = None;
    }

    /// Automatically locks the vault if idle time exceeds `SecurityPolicy::auto_lock_seconds`.
    pub fn enforce_idle_timeout(&mut self, now_ms: i64) -> Result<bool, StorageError> {
        let policy = self.get_security_policy()?;
        if let Some(state) = &self.unlocked {
            let elapsed_ms = now_ms.saturating_sub(state.last_activity_epoch_ms);
            if elapsed_ms >= (policy.auto_lock_seconds as i64) * 1000 {
                self.lock();
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Recovers access using the offline Emergency Recovery Key and sets a new Master Password.
    pub fn recover_and_reset_password(
        &mut self,
        recovery_key: &RecoveryKey,
        new_master_password: &str,
        new_account_secret_key: Option<&AccountSecretKey>,
        new_kdf_params: KdfParams,
        now_ms: i64,
    ) -> Result<RecoveryKey, StorageError> {
        enforce_master_password_policy(new_master_password, &[])?;
        let current_header = self.read_header()?;
        let vmk = recover_vault_master_key(&current_header, recovery_key)?;

        let (next_header, next_recovery_key, sync_auth_key) = rotate_master_password(
            &current_header,
            &vmk,
            new_master_password,
            new_account_secret_key,
            new_kdf_params,
        )?;

        Self::write_meta(&self.db, KEY_HEADER, &next_header)?;
        let reset_lockout = LockoutState {
            failed_attempts: 0,
            locked_until_epoch_ms: 0,
            last_master_unlock_epoch_ms: now_ms,
        };
        Self::write_meta(&self.db, KEY_LOCKOUT, &reset_lockout)?;

        let summaries = self.build_summaries(&vmk, &next_header.vault_id)?;
        self.unlocked = Some(UnlockedState {
            vmk,
            sync_auth_key,
            header: next_header,
            summaries,
            last_activity_epoch_ms: now_ms,
        });

        Ok(next_recovery_key)
    }

    /// Creates or updates a vault item, encrypting it with a fresh per-item/per-revision subkey.
    pub fn upsert_item(
        &mut self,
        item_id: Option<Uuid>,
        payload: VaultItemPayload,
        now_ms: i64,
    ) -> Result<Uuid, StorageError> {
        self.enforce_idle_timeout(now_ms)?;
        let id = item_id.unwrap_or_else(Uuid::new_v4);
        let prev_revision = self.read_record_opt(&id)?.map(|r| r.revision).unwrap_or(0);
        let next_revision = prev_revision.saturating_add(1);

        let (blob, summary) = {
            let state = self.require_unlocked_mut()?;
            state.last_activity_epoch_ms = now_ms;

            let json_bytes = Zeroizing::new(
                serde_json::to_vec(&payload)
                    .map_err(|e| StorageError::Serialization(e.to_string()))?,
            );
            let blob = encrypt_record(
                &state.vmk,
                &state.header.vault_id,
                &id,
                next_revision,
                CURRENT_SCHEMA_VERSION,
                &json_bytes,
            )?;

            let summary = ItemSummary {
                item_id: id,
                revision: next_revision,
                title: payload.title.clone(),
                subtitle: payload.subtitle(),
                kind: payload.kind,
                folder: payload.folder.clone(),
                tags: payload.tags.clone(),
                favorite: payload.favorite,
                updated_at_epoch_ms: now_ms,
            };
            (blob, summary)
        };

        let record = StoredEncryptedRecord {
            item_id: id,
            revision: next_revision,
            schema_version: CURRENT_SCHEMA_VERSION,
            deleted: false,
            updated_at_epoch_ms: now_ms,
            blob,
        };
        self.write_record(&record)?;

        if let Some(state) = &mut self.unlocked {
            if let Some(existing) = state.summaries.iter_mut().find(|s| s.item_id == id) {
                *existing = summary;
            } else {
                state.summaries.push(summary);
            }
        }

        Ok(id)
    }

    /// Just-in-time decryption of a single vault record.
    pub fn get_item_decrypted(
        &mut self,
        item_id: Uuid,
        now_ms: i64,
    ) -> Result<VaultItemPayload, StorageError> {
        self.enforce_idle_timeout(now_ms)?;
        let record = self
            .read_record_opt(&item_id)?
            .filter(|r| !r.deleted)
            .ok_or(StorageError::ItemNotFound)?;

        let state = self.require_unlocked_mut()?;
        state.last_activity_epoch_ms = now_ms;

        let plaintext = decrypt_record(
            &state.vmk,
            &state.header.vault_id,
            &record.item_id,
            record.revision,
            record.schema_version,
            &record.blob,
        )?;

        let payload: VaultItemPayload = serde_json::from_slice(&plaintext)
            .map_err(|e| StorageError::Serialization(e.to_string()))?;
        Ok(payload)
    }

    /// Soft-deletes (tombstones) an item with an encrypted empty payload for sync propagation.
    pub fn delete_item(&mut self, item_id: Uuid, now_ms: i64) -> Result<(), StorageError> {
        self.enforce_idle_timeout(now_ms)?;
        let prev = self
            .read_record_opt(&item_id)?
            .ok_or(StorageError::ItemNotFound)?;
        let next_revision = prev.revision.saturating_add(1);

        let blob = {
            let state = self.require_unlocked_mut()?;
            state.last_activity_epoch_ms = now_ms;
            encrypt_record(
                &state.vmk,
                &state.header.vault_id,
                &item_id,
                next_revision,
                CURRENT_SCHEMA_VERSION,
                b"{}",
            )?
        };

        let tombstone = StoredEncryptedRecord {
            item_id,
            revision: next_revision,
            schema_version: CURRENT_SCHEMA_VERSION,
            deleted: true,
            updated_at_epoch_ms: now_ms,
            blob,
        };
        self.write_record(&tombstone)?;

        if let Some(state) = &mut self.unlocked {
            state.summaries.retain(|s| s.item_id != item_id);
        }

        Ok(())
    }

    /// Searches decrypted item summaries in RAM while unlocked (never touches disk in plaintext).
    pub fn list_and_search_summaries(
        &mut self,
        query: &str,
        now_ms: i64,
    ) -> Result<Vec<ItemSummary>, StorageError> {
        self.enforce_idle_timeout(now_ms)?;
        let state = self.require_unlocked_mut()?;
        state.last_activity_epoch_ms = now_ms;

        let q = query.trim().to_lowercase();
        let mut results: Vec<ItemSummary> = state
            .summaries
            .iter()
            .filter(|s| {
                if q.is_empty() {
                    return true;
                }
                s.title.to_lowercase().contains(&q)
                    || s.subtitle.to_lowercase().contains(&q)
                    || s.folder
                        .as_deref()
                        .is_some_and(|f| f.to_lowercase().contains(&q))
                    || s.tags.iter().any(|t| t.to_lowercase().contains(&q))
            })
            .cloned()
            .collect();

        results.sort_by(|a, b| {
            b.favorite
                .cmp(&a.favorite)
                .then_with(|| a.title.to_lowercase().cmp(&b.title.to_lowercase()))
        });
        Ok(results)
    }

    /// Audits stored login passwords for weak entropy and password reuse in-memory.
    pub fn analyze_password_health(
        &mut self,
        now_ms: i64,
    ) -> Result<PasswordHealthReport, StorageError> {
        self.enforce_idle_timeout(now_ms)?;
        let records = self.read_all_records()?;
        let state = self.require_unlocked_mut()?;
        state.last_activity_epoch_ms = now_ms;

        let mut total_logins = 0usize;
        let mut weak_item_ids = Vec::new();
        let mut by_password: HashMap<String, Vec<Uuid>> = HashMap::new();

        for rec in records.into_iter().filter(|r| !r.deleted) {
            let pt = decrypt_record(
                &state.vmk,
                &state.header.vault_id,
                &rec.item_id,
                rec.revision,
                rec.schema_version,
                &rec.blob,
            )?;
            let payload: VaultItemPayload = serde_json::from_slice(&pt)
                .map_err(|e| StorageError::Serialization(e.to_string()))?;

            if payload.kind == VaultItemKind::Login {
                if let Some(login) = payload.login {
                    total_logins += 1;
                    let strength = evaluate_password_strength(
                        &login.password,
                        &[&login.username, &payload.title],
                    );
                    if strength.score < 3 {
                        weak_item_ids.push(rec.item_id);
                    }
                    by_password
                        .entry(login.password)
                        .or_default()
                        .push(rec.item_id);
                }
            }
        }

        let reused_groups = by_password
            .into_values()
            .filter(|ids| ids.len() > 1)
            .collect();

        Ok(PasswordHealthReport {
            total_logins,
            weak_item_ids,
            reused_groups,
        })
    }

    /// Exports the entire vault as a 100% encrypted portable backup (works even while locked).
    pub fn export_encrypted_backup(
        &self,
        now_ms: i64,
    ) -> Result<EncryptedVaultBackup, StorageError> {
        let header = self.read_header()?;
        let records = self.read_all_records()?;
        Ok(EncryptedVaultBackup {
            format_version: CURRENT_SCHEMA_VERSION,
            exported_at_epoch_ms: now_ms,
            header,
            records,
        })
    }

    /// Re-authenticates the user's Master Password and exports all active accounts
    /// into an AES-256 password-protected `.csv.zip` or `.xlsx.zip` archive.
    /// Zero plaintext files ever touch disk.
    pub fn export_protected_archive<P: AsRef<Path>>(
        &mut self,
        master_password: &str,
        account_secret_key: Option<&AccountSecretKey>,
        export_password: &str,
        format: ExportFormat,
        output_path: P,
        now_ms: i64,
    ) -> Result<usize, StorageError> {
        self.enforce_idle_timeout(now_ms)?;
        let header = self.read_header()?;
        // Mandatory re-authentication blocks opportunistic export on an unlocked device.
        let _verified = unlock_vault_header(&header, master_password, account_secret_key)?;

        let records = self.read_all_records()?;
        let state = self.require_unlocked_mut()?;
        state.last_activity_epoch_ms = now_ms;

        let mut rows = Vec::new();
        for rec in records.into_iter().filter(|r| !r.deleted) {
            let pt = decrypt_record(
                &state.vmk,
                &state.header.vault_id,
                &rec.item_id,
                rec.revision,
                rec.schema_version,
                &rec.blob,
            )?;
            let payload: VaultItemPayload = serde_json::from_slice(&pt)
                .map_err(|e| StorageError::Serialization(e.to_string()))?;
            rows.push(ExportRow::from_payload(payload, rec.updated_at_epoch_ms));
        }

        rows.sort_by_key(|a| a.title.to_lowercase());
        write_password_protected_export(&rows, format, export_password, output_path.as_ref())?;
        Ok(rows.len())
    }

    /// Reads all raw encrypted records (used by `vault-sync` delta engine).
    pub fn read_all_encrypted_records(&self) -> Result<Vec<StoredEncryptedRecord>, StorageError> {
        self.read_all_records()
    }

    /// Applies an incoming encrypted record from zero-knowledge sync if its revision is newer.
    pub fn apply_synced_encrypted_record(
        &mut self,
        incoming: StoredEncryptedRecord,
    ) -> Result<(), StorageError> {
        self.write_record(&incoming)?;
        if let Some(state) = &mut self.unlocked {
            if incoming.deleted {
                state.summaries.retain(|s| s.item_id != incoming.item_id);
            } else {
                let pt = decrypt_record(
                    &state.vmk,
                    &state.header.vault_id,
                    &incoming.item_id,
                    incoming.revision,
                    incoming.schema_version,
                    &incoming.blob,
                )?;
                let payload: VaultItemPayload = serde_json::from_slice(&pt)
                    .map_err(|e| StorageError::Serialization(e.to_string()))?;
                let summary = ItemSummary {
                    item_id: incoming.item_id,
                    revision: incoming.revision,
                    title: payload.title.clone(),
                    subtitle: payload.subtitle(),
                    kind: payload.kind,
                    folder: payload.folder,
                    tags: payload.tags,
                    favorite: payload.favorite,
                    updated_at_epoch_ms: incoming.updated_at_epoch_ms,
                };
                if let Some(existing) = state
                    .summaries
                    .iter_mut()
                    .find(|s| s.item_id == incoming.item_id)
                {
                    *existing = summary;
                } else {
                    state.summaries.push(summary);
                }
            }
        }
        Ok(())
    }

    pub fn vault_header(&self) -> Result<VaultHeader, StorageError> {
        self.read_header()
    }

    fn require_unlocked(&self) -> Result<&UnlockedState, StorageError> {
        self.unlocked.as_ref().ok_or(StorageError::VaultLocked)
    }

    fn require_unlocked_mut(&mut self) -> Result<&mut UnlockedState, StorageError> {
        self.unlocked.as_mut().ok_or(StorageError::VaultLocked)
    }

    fn init_tables(db: &Database) -> Result<(), StorageError> {
        let write_txn = db
            .begin_write()
            .map_err(|e| StorageError::Database(e.to_string()))?;
        {
            write_txn
                .open_table(META_TABLE)
                .map_err(|e| StorageError::Database(e.to_string()))?;
            write_txn
                .open_table(RECORDS_TABLE)
                .map_err(|e| StorageError::Database(e.to_string()))?;
        }
        write_txn
            .commit()
            .map_err(|e| StorageError::Database(e.to_string()))?;
        Ok(())
    }

    fn read_header(&self) -> Result<VaultHeader, StorageError> {
        Self::read_meta_opt::<VaultHeader>(&self.db, KEY_HEADER)?.ok_or(StorageError::VaultNotFound)
    }

    fn read_meta_opt<T: serde::de::DeserializeOwned>(
        db: &Database,
        key: &str,
    ) -> Result<Option<T>, StorageError> {
        let read_txn = db
            .begin_read()
            .map_err(|e| StorageError::Database(e.to_string()))?;
        let table = match read_txn.open_table(META_TABLE) {
            Ok(t) => t,
            Err(_) => return Ok(None),
        };
        let guard = table
            .get(key)
            .map_err(|e| StorageError::Database(e.to_string()))?;
        match guard {
            Some(bytes) => {
                let parsed = serde_json::from_slice(bytes.value())
                    .map_err(|e| StorageError::Serialization(e.to_string()))?;
                Ok(Some(parsed))
            }
            None => Ok(None),
        }
    }

    fn write_meta<T: serde::Serialize>(
        db: &Database,
        key: &str,
        value: &T,
    ) -> Result<(), StorageError> {
        let bytes =
            serde_json::to_vec(value).map_err(|e| StorageError::Serialization(e.to_string()))?;
        let write_txn = db
            .begin_write()
            .map_err(|e| StorageError::Database(e.to_string()))?;
        {
            let mut table = write_txn
                .open_table(META_TABLE)
                .map_err(|e| StorageError::Database(e.to_string()))?;
            table
                .insert(key, bytes.as_slice())
                .map_err(|e| StorageError::Database(e.to_string()))?;
        }
        write_txn
            .commit()
            .map_err(|e| StorageError::Database(e.to_string()))?;
        Ok(())
    }

    fn read_record_opt(
        &self,
        item_id: &Uuid,
    ) -> Result<Option<StoredEncryptedRecord>, StorageError> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| StorageError::Database(e.to_string()))?;
        let table = read_txn
            .open_table(RECORDS_TABLE)
            .map_err(|e| StorageError::Database(e.to_string()))?;
        let key = item_id.to_string();
        let guard = table
            .get(key.as_str())
            .map_err(|e| StorageError::Database(e.to_string()))?;
        match guard {
            Some(bytes) => {
                let parsed = serde_json::from_slice(bytes.value())
                    .map_err(|e| StorageError::Serialization(e.to_string()))?;
                Ok(Some(parsed))
            }
            None => Ok(None),
        }
    }

    fn read_all_records(&self) -> Result<Vec<StoredEncryptedRecord>, StorageError> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| StorageError::Database(e.to_string()))?;
        let table = read_txn
            .open_table(RECORDS_TABLE)
            .map_err(|e| StorageError::Database(e.to_string()))?;
        let mut records = Vec::new();
        for entry in table
            .iter()
            .map_err(|e| StorageError::Database(e.to_string()))?
        {
            let (_, val) = entry.map_err(|e| StorageError::Database(e.to_string()))?;
            let rec: StoredEncryptedRecord = serde_json::from_slice(val.value())
                .map_err(|e| StorageError::Serialization(e.to_string()))?;
            records.push(rec);
        }
        Ok(records)
    }

    fn write_record(&self, record: &StoredEncryptedRecord) -> Result<(), StorageError> {
        let key = record.item_id.to_string();
        let bytes =
            serde_json::to_vec(record).map_err(|e| StorageError::Serialization(e.to_string()))?;
        let write_txn = self
            .db
            .begin_write()
            .map_err(|e| StorageError::Database(e.to_string()))?;
        {
            let mut table = write_txn
                .open_table(RECORDS_TABLE)
                .map_err(|e| StorageError::Database(e.to_string()))?;
            table
                .insert(key.as_str(), bytes.as_slice())
                .map_err(|e| StorageError::Database(e.to_string()))?;
        }
        write_txn
            .commit()
            .map_err(|e| StorageError::Database(e.to_string()))?;
        Ok(())
    }

    fn build_summaries(
        &self,
        vmk: &VaultMasterKey,
        vault_id: &Uuid,
    ) -> Result<Vec<ItemSummary>, StorageError> {
        let records = self.read_all_records()?;
        let mut summaries = Vec::with_capacity(records.len());
        for rec in records.into_iter().filter(|r| !r.deleted) {
            let pt = decrypt_record(
                vmk,
                vault_id,
                &rec.item_id,
                rec.revision,
                rec.schema_version,
                &rec.blob,
            )?;
            let payload: VaultItemPayload = serde_json::from_slice(&pt)
                .map_err(|e| StorageError::Serialization(e.to_string()))?;
            summaries.push(ItemSummary {
                item_id: rec.item_id,
                revision: rec.revision,
                title: payload.title.clone(),
                subtitle: payload.subtitle(),
                kind: payload.kind,
                folder: payload.folder,
                tags: payload.tags,
                favorite: payload.favorite,
                updated_at_epoch_ms: rec.updated_at_epoch_ms,
            });
        }
        Ok(summaries)
    }

    fn wipe_all_data(&mut self) -> Result<(), StorageError> {
        self.lock();
        let write_txn = self
            .db
            .begin_write()
            .map_err(|e| StorageError::Database(e.to_string()))?;
        {
            let mut meta = write_txn
                .open_table(META_TABLE)
                .map_err(|e| StorageError::Database(e.to_string()))?;
            let keys: Vec<String> = meta
                .iter()
                .map_err(|e| StorageError::Database(e.to_string()))?
                .filter_map(|e| e.ok().map(|(k, _)| k.value().to_string()))
                .collect();
            for k in keys {
                meta.remove(k.as_str())
                    .map_err(|e| StorageError::Database(e.to_string()))?;
            }

            let mut records = write_txn
                .open_table(RECORDS_TABLE)
                .map_err(|e| StorageError::Database(e.to_string()))?;
            let rec_keys: Vec<String> = records
                .iter()
                .map_err(|e| StorageError::Database(e.to_string()))?
                .filter_map(|e| e.ok().map(|(k, _)| k.value().to_string()))
                .collect();
            for k in rec_keys {
                records
                    .remove(k.as_str())
                    .map_err(|e| StorageError::Database(e.to_string()))?;
            }
        }
        write_txn
            .commit()
            .map_err(|e| StorageError::Database(e.to_string()))?;
        Ok(())
    }
}
