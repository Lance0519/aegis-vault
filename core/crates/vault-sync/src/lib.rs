use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;
use vault_storage::StoredEncryptedRecord;

#[derive(Debug, Error)]
pub enum SyncError {
    #[error("vault mismatch: local vault {local} cannot sync with remote vault {remote}")]
    VaultMismatch { local: Uuid, remote: Uuid },

    #[error("invalid revision transition for item {item_id}")]
    InvalidRevision { item_id: Uuid },
}

/// Zero-knowledge sync envelope sent to / received from the sync server.
/// Contains ZERO plaintext credentials, titles, or keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncPushRequest {
    pub vault_id: Uuid,
    pub device_id: Uuid,
    pub records: Vec<StoredEncryptedRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncPullResponse {
    pub vault_id: Uuid,
    pub server_cursor: u64,
    pub records: Vec<StoredEncryptedRecord>,
}

/// Outcome of reconciling local encrypted records against remote encrypted records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncPlan {
    /// Local encrypted records that are strictly newer and must be pushed to the server.
    pub to_push: Vec<StoredEncryptedRecord>,
    /// Remote encrypted records that are strictly newer and must be applied locally.
    pub to_apply_locally: Vec<StoredEncryptedRecord>,
    /// Concurrent offline edits at the same revision with different ciphertexts.
    /// Never silently overwritten — surfaced for conflict-copy creation once unlocked.
    pub conflicts: Vec<SyncConflict>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncConflict {
    pub item_id: Uuid,
    pub local: StoredEncryptedRecord,
    pub remote: StoredEncryptedRecord,
}

/// Computes a deterministic zero-knowledge authentication verifier tag from `sync_auth_key`
/// and a server-issued one-time challenge nonce (used over TLS 1.3 alongside OPAQUE/PAKE).
pub fn compute_sync_challenge_mac(sync_auth_key: &[u8; 32], challenge: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"aegis-vault:v1:sync-challenge:");
    hasher.update(sync_auth_key);
    hasher.update(challenge);
    hasher.finalize().into()
}

/// Reconciles local and remote encrypted records strictly by `(item_id, revision, ciphertext)`
/// without ever needing to decrypt any payload.
pub fn reconcile_encrypted_records(
    local_vault_id: Uuid,
    remote_vault_id: Uuid,
    local_records: &[StoredEncryptedRecord],
    remote_records: &[StoredEncryptedRecord],
) -> Result<SyncPlan, SyncError> {
    if local_vault_id != remote_vault_id {
        return Err(SyncError::VaultMismatch {
            local: local_vault_id,
            remote: remote_vault_id,
        });
    }

    let local_map: HashMap<Uuid, &StoredEncryptedRecord> =
        local_records.iter().map(|r| (r.item_id, r)).collect();
    let remote_map: HashMap<Uuid, &StoredEncryptedRecord> =
        remote_records.iter().map(|r| (r.item_id, r)).collect();

    let mut to_push = Vec::new();
    let mut to_apply_locally = Vec::new();
    let mut conflicts = Vec::new();

    for (id, local) in &local_map {
        match remote_map.get(id) {
            None => to_push.push((*local).clone()),
            Some(remote) => {
                if local.revision > remote.revision {
                    to_push.push((*local).clone());
                } else if remote.revision > local.revision {
                    to_apply_locally.push((*remote).clone());
                } else if local.blob != remote.blob || local.deleted != remote.deleted {
                    // Same revision edited independently offline on two devices!
                    conflicts.push(SyncConflict {
                        item_id: *id,
                        local: (*local).clone(),
                        remote: (*remote).clone(),
                    });
                }
            }
        }
    }

    for (id, remote) in &remote_map {
        if !local_map.contains_key(id) {
            to_apply_locally.push((*remote).clone());
        }
    }

    Ok(SyncPlan {
        to_push,
        to_apply_locally,
        conflicts,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use vault_crypto::EncryptedBlob;

    fn dummy_record(item_id: Uuid, revision: u64, byte: u8) -> StoredEncryptedRecord {
        StoredEncryptedRecord {
            item_id,
            revision,
            schema_version: 1,
            deleted: false,
            updated_at_epoch_ms: 1_700_000_000_000,
            blob: EncryptedBlob {
                nonce: [byte; 24],
                ciphertext: vec![byte; 32],
            },
        }
    }

    #[test]
    fn reconciles_pushes_pulls_and_offline_conflicts_without_decrypting() {
        let vault_id = Uuid::new_v4();
        let id_local_only = Uuid::new_v4();
        let id_remote_newer = Uuid::new_v4();
        let id_conflict = Uuid::new_v4();
        let id_in_sync = Uuid::new_v4();

        let local = vec![
            dummy_record(id_local_only, 1, 1),
            dummy_record(id_remote_newer, 2, 2),
            dummy_record(id_conflict, 3, 0xAA),
            dummy_record(id_in_sync, 4, 0x10),
        ];
        let remote = vec![
            dummy_record(id_remote_newer, 3, 9),
            dummy_record(id_conflict, 3, 0xBB),
            dummy_record(id_in_sync, 4, 0x10),
        ];

        let plan = reconcile_encrypted_records(vault_id, vault_id, &local, &remote).unwrap();

        assert_eq!(plan.to_push.len(), 1);
        assert_eq!(plan.to_push[0].item_id, id_local_only);

        assert_eq!(plan.to_apply_locally.len(), 1);
        assert_eq!(plan.to_apply_locally[0].item_id, id_remote_newer);
        assert_eq!(plan.to_apply_locally[0].revision, 3);

        assert_eq!(plan.conflicts.len(), 1);
        assert_eq!(plan.conflicts[0].item_id, id_conflict);
    }

    #[test]
    fn rejects_cross_vault_sync() {
        let err =
            reconcile_encrypted_records(Uuid::new_v4(), Uuid::new_v4(), &[], &[]).unwrap_err();
        assert!(matches!(err, SyncError::VaultMismatch { .. }));
    }
}
