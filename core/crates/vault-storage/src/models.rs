use serde::{Deserialize, Serialize};
use uuid::Uuid;
use vault_crypto::{EncryptedBlob, VaultHeader};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultItemKind {
    Login,
    SecureNote,
    PaymentCard,
    Identity,
    ApiKey,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordHistoryEntry {
    pub password: String,
    pub changed_at_epoch_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginFields {
    pub username: String,
    pub password: String,
    #[serde(default)]
    pub urls: Vec<String>,
    #[serde(default)]
    pub totp_secret: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CardFields {
    pub cardholder_name: String,
    pub number: String,
    pub exp_month: u8,
    pub exp_year: u16,
    pub cvv: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityFields {
    pub full_name: String,
    pub email: String,
    pub phone: String,
    pub address: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiKeyFields {
    pub service: String,
    pub key: String,
    #[serde(default)]
    pub secret: Option<String>,
    #[serde(default)]
    pub endpoint: Option<String>,
}

/// Inner secret payload — ALWAYS encrypted with XChaCha20-Poly1305 before storage or sync.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultItemPayload {
    pub title: String,
    pub kind: VaultItemKind,
    #[serde(default)]
    pub folder: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub favorite: bool,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub login: Option<LoginFields>,
    #[serde(default)]
    pub card: Option<CardFields>,
    #[serde(default)]
    pub identity: Option<IdentityFields>,
    #[serde(default)]
    pub api_key: Option<ApiKeyFields>,
    #[serde(default)]
    pub password_history: Vec<PasswordHistoryEntry>,
}

impl VaultItemPayload {
    pub fn subtitle(&self) -> String {
        match self.kind {
            VaultItemKind::Login => self
                .login
                .as_ref()
                .map(|l| l.username.clone())
                .unwrap_or_default(),
            VaultItemKind::PaymentCard => self
                .card
                .as_ref()
                .map(|c| {
                    let digits: String =
                        c.number.chars().filter(|ch| ch.is_ascii_digit()).collect();
                    let last4 = if digits.len() >= 4 {
                        &digits[digits.len() - 4..]
                    } else {
                        &digits
                    };
                    format!("•••• {last4}")
                })
                .unwrap_or_default(),
            VaultItemKind::Identity => self
                .identity
                .as_ref()
                .map(|i| i.email.clone())
                .unwrap_or_default(),
            VaultItemKind::ApiKey => self
                .api_key
                .as_ref()
                .map(|a| a.service.clone())
                .unwrap_or_default(),
            VaultItemKind::SecureNote => "Secure Note".to_string(),
        }
    }
}

/// Encrypted envelope persisted in local database and transmitted to zero-knowledge sync servers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredEncryptedRecord {
    pub item_id: Uuid,
    pub revision: u64,
    pub schema_version: u16,
    pub deleted: bool,
    pub updated_at_epoch_ms: i64,
    pub blob: EncryptedBlob,
}

/// Lightweight decrypted summary kept in RAM ONLY while unlocked for fast list/search UX.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemSummary {
    pub item_id: Uuid,
    pub revision: u64,
    pub title: String,
    pub subtitle: String,
    pub kind: VaultItemKind,
    pub folder: Option<String>,
    pub tags: Vec<String>,
    pub favorite: bool,
    pub updated_at_epoch_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityPolicy {
    pub auto_lock_seconds: u64,
    pub clipboard_clear_seconds: u64,
    pub max_failed_attempts_before_wipe: Option<u32>,
    pub require_master_password_interval_days: u32,
}

impl Default for SecurityPolicy {
    fn default() -> Self {
        Self {
            auto_lock_seconds: 120,
            clipboard_clear_seconds: 25,
            max_failed_attempts_before_wipe: None,
            require_master_password_interval_days: 7,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockoutState {
    pub failed_attempts: u32,
    pub locked_until_epoch_ms: i64,
    pub last_master_unlock_epoch_ms: i64,
}

impl LockoutState {
    /// Exponential brute-force lockout delay in seconds after `failed_attempts` failures.
    pub fn backoff_seconds_for_attempts(failed_attempts: u32) -> i64 {
        match failed_attempts {
            0..=3 => 0,
            4 => 5,
            5 => 30,
            6 => 120,
            7 => 600,
            _ => 1800,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordHealthReport {
    pub total_logins: usize,
    pub weak_item_ids: Vec<Uuid>,
    pub reused_groups: Vec<Vec<Uuid>>,
}

/// Portable encrypted `.aegisvault` backup archive (100% ciphertext).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedVaultBackup {
    pub format_version: u16,
    pub exported_at_epoch_ms: i64,
    pub header: VaultHeader,
    pub records: Vec<StoredEncryptedRecord>,
}
