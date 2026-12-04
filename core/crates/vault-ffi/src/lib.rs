use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

use serde::Serialize;
use uuid::Uuid;
use vault_crypto::{
    evaluate_password_strength, generate_passphrase, generate_password, AccountSecretKey,
    KdfParams, PasswordGeneratorConfig, RecoveryKey,
};
use vault_storage::{ExportFormat, SecurityPolicy, VaultItemPayload, VaultSession};
use zeroize::Zeroize;

static NEXT_HANDLE: AtomicU64 = AtomicU64::new(1);

fn sessions() -> &'static Mutex<HashMap<u64, VaultSession>> {
    static MAP: OnceLock<Mutex<HashMap<u64, VaultSession>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

#[derive(Serialize)]
struct FfiResponse<T: Serialize> {
    ok: bool,
    data: Option<T>,
    error: Option<String>,
}

fn ok_json<T: Serialize>(data: T) -> *mut c_char {
    let payload = FfiResponse {
        ok: true,
        data: Some(data),
        error: None,
    };
    to_c_string(
        &serde_json::to_string(&payload)
            .unwrap_or_else(|_| r#"{"ok":false,"error":"serialize"}"#.to_string()),
    )
}

fn err_json(msg: impl Into<String>) -> *mut c_char {
    let payload: FfiResponse<()> = FfiResponse {
        ok: false,
        data: None,
        error: Some(msg.into()),
    };
    to_c_string(
        &serde_json::to_string(&payload)
            .unwrap_or_else(|_| r#"{"ok":false,"error":"serialize"}"#.to_string()),
    )
}

fn to_c_string(s: &str) -> *mut c_char {
    CString::new(s)
        .unwrap_or_else(|_| {
            CString::new(r#"{"ok":false,"error":"nul byte in response"}"#).expect("static valid")
        })
        .into_raw()
}

unsafe fn read_c_str<'a>(ptr: *const c_char) -> Result<&'a str, String> {
    if ptr.is_null() {
        return Err("null string pointer".to_string());
    }
    CStr::from_ptr(ptr)
        .to_str()
        .map_err(|_| "invalid utf-8 string".to_string())
}

unsafe fn read_opt_c_str<'a>(ptr: *const c_char) -> Result<Option<&'a str>, String> {
    if ptr.is_null() {
        return Ok(None);
    }
    let s = read_c_str(ptr)?;
    if s.is_empty() {
        Ok(None)
    } else {
        Ok(Some(s))
    }
}

/// Scrubs and frees a string previously returned by any `aegis_*` FFI function.
///
/// # Safety
/// `ptr` must be either null or a pointer previously returned by an `aegis_*` function in this crate,
/// and must not be freed more than once.
#[no_mangle]
pub unsafe extern "C" fn aegis_free_string(ptr: *mut c_char) {
    if ptr.is_null() {
        return;
    }
    let cstring = CString::from_raw(ptr);
    let mut bytes = cstring.into_bytes_with_nul();
    bytes.zeroize();
}

#[derive(Serialize)]
struct CreatedVaultDto {
    handle: u64,
    recovery_key: String,
    account_secret_key: Option<String>,
}

/// Creates a new encrypted vault on disk and returns `{ handle, recovery_key, account_secret_key }`.
///
/// # Safety
/// `db_path` and `master_password` must be valid, non-null, NUL-terminated UTF-8 C strings.
#[no_mangle]
pub unsafe extern "C" fn aegis_vault_create(
    db_path: *const c_char,
    master_password: *const c_char,
    enable_account_secret_key: bool,
    now_ms: i64,
) -> *mut c_char {
    let path = match read_c_str(db_path) {
        Ok(p) => p,
        Err(e) => return err_json(e),
    };
    let password = match read_c_str(master_password) {
        Ok(p) => p,
        Err(e) => return err_json(e),
    };

    let secret_key = if enable_account_secret_key {
        Some(AccountSecretKey::generate())
    } else {
        None
    };

    match VaultSession::create_new(
        path,
        password,
        secret_key.as_ref(),
        KdfParams::default(),
        now_ms,
    ) {
        Ok((session, recovery_key)) => {
            let handle = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
            if let Ok(mut map) = sessions().lock() {
                map.insert(handle, session);
            } else {
                return err_json("session lock poisoned");
            }
            let rk_str = recovery_key.to_formatted_string();
            let sk_str = secret_key
                .as_ref()
                .map(|sk| sk.to_formatted_string().to_string());
            ok_json(CreatedVaultDto {
                handle,
                recovery_key: rk_str.to_string(),
                account_secret_key: sk_str,
            })
        }
        Err(e) => err_json(e.to_string()),
    }
}

/// Opens an existing vault in the LOCKED state and returns `{ handle }`.
///
/// # Safety
/// `db_path` must be a valid, non-null, NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn aegis_vault_open(db_path: *const c_char) -> *mut c_char {
    let path = match read_c_str(db_path) {
        Ok(p) => p,
        Err(e) => return err_json(e),
    };
    match VaultSession::open_locked(path) {
        Ok(session) => {
            let handle = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
            if let Ok(mut map) = sessions().lock() {
                map.insert(handle, session);
            } else {
                return err_json("session lock poisoned");
            }
            ok_json(serde_json::json!({ "handle": handle }))
        }
        Err(e) => err_json(e.to_string()),
    }
}

/// # Safety
/// `master_password` must be a valid NUL-terminated UTF-8 C string; `account_secret_key` may be null or a valid UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn aegis_vault_unlock_password(
    handle: u64,
    master_password: *const c_char,
    account_secret_key: *const c_char,
    now_ms: i64,
) -> *mut c_char {
    let password = match read_c_str(master_password) {
        Ok(p) => p,
        Err(e) => return err_json(e),
    };
    let parsed_sk = match read_opt_c_str(account_secret_key) {
        Ok(Some(sk_str)) => match AccountSecretKey::parse(sk_str) {
            Ok(sk) => Some(sk),
            Err(e) => return err_json(e.to_string()),
        },
        Ok(None) => None,
        Err(e) => return err_json(e),
    };

    let mut map = match sessions().lock() {
        Ok(m) => m,
        Err(_) => return err_json("session lock poisoned"),
    };
    let session = match map.get_mut(&handle) {
        Some(s) => s,
        None => return err_json("invalid vault handle"),
    };

    match session.unlock_with_password(password, parsed_sk.as_ref(), now_ms) {
        Ok(()) => ok_json(serde_json::json!({ "unlocked": true })),
        Err(e) => err_json(e.to_string()),
    }
}

/// # Safety
/// `vmk_hex` must be a valid, non-null, NUL-terminated UTF-8 C string containing 64 hex characters.
#[no_mangle]
pub unsafe extern "C" fn aegis_vault_unlock_biometric(
    handle: u64,
    vmk_hex: *const c_char,
    now_ms: i64,
) -> *mut c_char {
    let hex_str = match read_c_str(vmk_hex) {
        Ok(s) => s,
        Err(e) => return err_json(e),
    };
    let mut vmk_bytes = match decode_hex_32(hex_str) {
        Ok(b) => b,
        Err(e) => return err_json(e),
    };

    let mut map = match sessions().lock() {
        Ok(m) => m,
        Err(_) => {
            vmk_bytes.zeroize();
            return err_json("session lock poisoned");
        }
    };
    let session = match map.get_mut(&handle) {
        Some(s) => s,
        None => {
            vmk_bytes.zeroize();
            return err_json("invalid vault handle");
        }
    };

    let res = session.unlock_with_biometric_vmk(&vmk_bytes, now_ms);
    vmk_bytes.zeroize();
    match res {
        Ok(()) => ok_json(serde_json::json!({ "unlocked": true })),
        Err(e) => err_json(e.to_string()),
    }
}

#[no_mangle]
pub extern "C" fn aegis_vault_export_vmk_hex(handle: u64) -> *mut c_char {
    let map = match sessions().lock() {
        Ok(m) => m,
        Err(_) => return err_json("session lock poisoned"),
    };
    let session = match map.get(&handle) {
        Some(s) => s,
        None => return err_json("invalid vault handle"),
    };
    match session.export_vmk_for_biometric_wrap() {
        Ok(vmk) => {
            let mut hex = String::with_capacity(64);
            for b in vmk.iter() {
                hex.push_str(&format!("{b:02x}"));
            }
            let ptr = ok_json(serde_json::json!({ "vmk_hex": hex }));
            hex.zeroize();
            ptr
        }
        Err(e) => err_json(e.to_string()),
    }
}

#[no_mangle]
pub extern "C" fn aegis_vault_lock(handle: u64) -> *mut c_char {
    let mut map = match sessions().lock() {
        Ok(m) => m,
        Err(_) => return err_json("session lock poisoned"),
    };
    let session = match map.get_mut(&handle) {
        Some(s) => s,
        None => return err_json("invalid vault handle"),
    };
    session.lock();
    ok_json(serde_json::json!({ "unlocked": false }))
}

/// # Safety
/// `payload_json` must be a valid NUL-terminated UTF-8 C string; `item_id_opt` may be null or a valid UUID C string.
#[no_mangle]
pub unsafe extern "C" fn aegis_vault_upsert_item(
    handle: u64,
    item_id_opt: *const c_char,
    payload_json: *const c_char,
    now_ms: i64,
) -> *mut c_char {
    let id_opt = match read_opt_c_str(item_id_opt) {
        Ok(Some(s)) => match Uuid::parse_str(s) {
            Ok(id) => Some(id),
            Err(_) => return err_json("invalid item_id uuid"),
        },
        Ok(None) => None,
        Err(e) => return err_json(e),
    };
    let raw_payload = match read_c_str(payload_json) {
        Ok(s) => s,
        Err(e) => return err_json(e),
    };
    let payload: VaultItemPayload = match serde_json::from_str(raw_payload) {
        Ok(p) => p,
        Err(e) => return err_json(format!("invalid item payload json: {e}")),
    };

    let mut map = match sessions().lock() {
        Ok(m) => m,
        Err(_) => return err_json("session lock poisoned"),
    };
    let session = match map.get_mut(&handle) {
        Some(s) => s,
        None => return err_json("invalid vault handle"),
    };

    match session.upsert_item(id_opt, payload, now_ms) {
        Ok(id) => ok_json(serde_json::json!({ "item_id": id.to_string() })),
        Err(e) => err_json(e.to_string()),
    }
}

/// # Safety
/// `item_id` must be a valid, non-null, NUL-terminated UTF-8 UUID C string.
#[no_mangle]
pub unsafe extern "C" fn aegis_vault_get_item(
    handle: u64,
    item_id: *const c_char,
    now_ms: i64,
) -> *mut c_char {
    let id_str = match read_c_str(item_id) {
        Ok(s) => s,
        Err(e) => return err_json(e),
    };
    let id = match Uuid::parse_str(id_str) {
        Ok(id) => id,
        Err(_) => return err_json("invalid item_id uuid"),
    };

    let mut map = match sessions().lock() {
        Ok(m) => m,
        Err(_) => return err_json("session lock poisoned"),
    };
    let session = match map.get_mut(&handle) {
        Some(s) => s,
        None => return err_json("invalid vault handle"),
    };

    match session.get_item_decrypted(id, now_ms) {
        Ok(payload) => ok_json(payload),
        Err(e) => err_json(e.to_string()),
    }
}

/// # Safety
/// `item_id` must be a valid, non-null, NUL-terminated UTF-8 UUID C string.
#[no_mangle]
pub unsafe extern "C" fn aegis_vault_delete_item(
    handle: u64,
    item_id: *const c_char,
    now_ms: i64,
) -> *mut c_char {
    let id_str = match read_c_str(item_id) {
        Ok(s) => s,
        Err(e) => return err_json(e),
    };
    let id = match Uuid::parse_str(id_str) {
        Ok(id) => id,
        Err(_) => return err_json("invalid item_id uuid"),
    };

    let mut map = match sessions().lock() {
        Ok(m) => m,
        Err(_) => return err_json("session lock poisoned"),
    };
    let session = match map.get_mut(&handle) {
        Some(s) => s,
        None => return err_json("invalid vault handle"),
    };

    match session.delete_item(id, now_ms) {
        Ok(()) => ok_json(serde_json::json!({ "deleted": true })),
        Err(e) => err_json(e.to_string()),
    }
}

/// # Safety
/// `query` may be null or a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn aegis_vault_search(
    handle: u64,
    query: *const c_char,
    now_ms: i64,
) -> *mut c_char {
    let q = match read_opt_c_str(query) {
        Ok(Some(s)) => s,
        Ok(None) => "",
        Err(e) => return err_json(e),
    };

    let mut map = match sessions().lock() {
        Ok(m) => m,
        Err(_) => return err_json("session lock poisoned"),
    };
    let session = match map.get_mut(&handle) {
        Some(s) => s,
        None => return err_json("invalid vault handle"),
    };

    match session.list_and_search_summaries(q, now_ms) {
        Ok(items) => ok_json(items),
        Err(e) => err_json(e.to_string()),
    }
}

#[no_mangle]
pub extern "C" fn aegis_vault_health(handle: u64, now_ms: i64) -> *mut c_char {
    let mut map = match sessions().lock() {
        Ok(m) => m,
        Err(_) => return err_json("session lock poisoned"),
    };
    let session = match map.get_mut(&handle) {
        Some(s) => s,
        None => return err_json("invalid vault handle"),
    };

    match session.analyze_password_health(now_ms) {
        Ok(report) => ok_json(report),
        Err(e) => err_json(e.to_string()),
    }
}

/// # Safety
/// `policy_json` must be a valid, non-null, NUL-terminated UTF-8 JSON C string.
#[no_mangle]
pub unsafe extern "C" fn aegis_vault_update_policy(
    handle: u64,
    policy_json: *const c_char,
) -> *mut c_char {
    let raw = match read_c_str(policy_json) {
        Ok(s) => s,
        Err(e) => return err_json(e),
    };
    let policy: SecurityPolicy = match serde_json::from_str(raw) {
        Ok(p) => p,
        Err(e) => return err_json(format!("invalid policy json: {e}")),
    };
    let mut map = match sessions().lock() {
        Ok(m) => m,
        Err(_) => return err_json("session lock poisoned"),
    };
    let session = match map.get_mut(&handle) {
        Some(s) => s,
        None => return err_json("invalid vault handle"),
    };
    match session.update_security_policy(policy) {
        Ok(()) => ok_json(serde_json::json!({ "updated": true })),
        Err(e) => err_json(e.to_string()),
    }
}

/// # Safety
/// `recovery_key` and `new_master_password` must be valid, non-null, NUL-terminated UTF-8 C strings.
#[no_mangle]
pub unsafe extern "C" fn aegis_vault_recover(
    handle: u64,
    recovery_key: *const c_char,
    new_master_password: *const c_char,
    now_ms: i64,
) -> *mut c_char {
    let rk_str = match read_c_str(recovery_key) {
        Ok(s) => s,
        Err(e) => return err_json(e),
    };
    let new_pw = match read_c_str(new_master_password) {
        Ok(s) => s,
        Err(e) => return err_json(e),
    };
    let rk = match RecoveryKey::parse(rk_str) {
        Ok(r) => r,
        Err(e) => return err_json(e.to_string()),
    };
    let mut map = match sessions().lock() {
        Ok(m) => m,
        Err(_) => return err_json("session lock poisoned"),
    };
    let session = match map.get_mut(&handle) {
        Some(s) => s,
        None => return err_json("invalid vault handle"),
    };
    match session.recover_and_reset_password(&rk, new_pw, None, KdfParams::default(), now_ms) {
        Ok(next_rk) => ok_json(serde_json::json!({
            "recovery_key": next_rk.to_formatted_string().to_string()
        })),
        Err(e) => err_json(e.to_string()),
    }
}

#[no_mangle]
pub extern "C" fn aegis_vault_export_backup(handle: u64, now_ms: i64) -> *mut c_char {
    let map = match sessions().lock() {
        Ok(m) => m,
        Err(_) => return err_json("session lock poisoned"),
    };
    let session = match map.get(&handle) {
        Some(s) => s,
        None => return err_json("invalid vault handle"),
    };
    match session.export_encrypted_backup(now_ms) {
        Ok(backup) => ok_json(backup),
        Err(e) => err_json(e.to_string()),
    }
}

/// Re-authenticates the Master Password and exports all active accounts to an
/// AES-256 password-protected `.csv.zip` or `.xlsx.zip` archive.
///
/// # Safety
/// `master_password`, `export_password`, `format`, and `output_path` must be valid, non-null,
/// NUL-terminated UTF-8 C strings; `account_secret_key` may be null or a valid UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn aegis_vault_export_protected(
    handle: u64,
    master_password: *const c_char,
    account_secret_key: *const c_char,
    export_password: *const c_char,
    format: *const c_char,
    output_path: *const c_char,
    now_ms: i64,
) -> *mut c_char {
    let master = match read_c_str(master_password) {
        Ok(s) => s,
        Err(e) => return err_json(e),
    };
    let parsed_sk = match read_opt_c_str(account_secret_key) {
        Ok(Some(sk_str)) => match AccountSecretKey::parse(sk_str) {
            Ok(sk) => Some(sk),
            Err(e) => return err_json(e.to_string()),
        },
        Ok(None) => None,
        Err(e) => return err_json(e),
    };
    let exp_pw = match read_c_str(export_password) {
        Ok(s) => s,
        Err(e) => return err_json(e),
    };
    let fmt_str = match read_c_str(format) {
        Ok(s) => s,
        Err(e) => return err_json(e),
    };
    let fmt = match ExportFormat::parse(fmt_str) {
        Ok(f) => f,
        Err(e) => return err_json(e.to_string()),
    };
    let out_path = match read_c_str(output_path) {
        Ok(s) => s,
        Err(e) => return err_json(e),
    };

    let mut map = match sessions().lock() {
        Ok(m) => m,
        Err(_) => return err_json("session lock poisoned"),
    };
    let session = match map.get_mut(&handle) {
        Some(s) => s,
        None => return err_json("invalid vault handle"),
    };

    match session.export_protected_archive(
        master,
        parsed_sk.as_ref(),
        exp_pw,
        fmt,
        out_path,
        now_ms,
    ) {
        Ok(count) => ok_json(serde_json::json!({
            "exported_count": count,
            "output_path": out_path,
            "format": fmt_str
        })),
        Err(e) => err_json(e.to_string()),
    }
}

/// # Safety
/// `config_json` may be null or a valid NUL-terminated UTF-8 JSON C string.
#[no_mangle]
pub unsafe extern "C" fn aegis_generate_password(config_json: *const c_char) -> *mut c_char {
    let cfg: PasswordGeneratorConfig = match read_opt_c_str(config_json) {
        Ok(Some(raw)) => match serde_json::from_str(raw) {
            Ok(c) => c,
            Err(e) => return err_json(format!("invalid generator config: {e}")),
        },
        Ok(None) => PasswordGeneratorConfig::default(),
        Err(e) => return err_json(e),
    };
    match generate_password(&cfg) {
        Ok(pw) => ok_json(serde_json::json!({ "password": pw.as_str() })),
        Err(e) => err_json(e.to_string()),
    }
}

/// # Safety
/// `separator` may be null or a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn aegis_generate_passphrase(
    word_count: usize,
    separator: *const c_char,
) -> *mut c_char {
    let sep = match read_opt_c_str(separator) {
        Ok(Some(s)) => s,
        Ok(None) => "-",
        Err(e) => return err_json(e),
    };
    match generate_passphrase(word_count, sep) {
        Ok(pp) => ok_json(serde_json::json!({ "passphrase": pp.as_str() })),
        Err(e) => err_json(e.to_string()),
    }
}

/// # Safety
/// `password` must be a valid, non-null, NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn aegis_evaluate_password(password: *const c_char) -> *mut c_char {
    let pw = match read_c_str(password) {
        Ok(s) => s,
        Err(e) => return err_json(e),
    };
    ok_json(evaluate_password_strength(pw, &[]))
}

#[no_mangle]
pub extern "C" fn aegis_vault_close(handle: u64) {
    if let Ok(mut map) = sessions().lock() {
        if let Some(mut session) = map.remove(&handle) {
            session.lock();
        }
    }
}

fn decode_hex_32(input: &str) -> Result<[u8; 32], String> {
    let clean = input.trim();
    if clean.len() != 64 {
        return Err("expected 64 hex chars for 32-byte VMK".to_string());
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&clean[i * 2..i * 2 + 2], 16)
            .map_err(|_| "invalid hex character".to_string())?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;
    use tempfile::tempdir;

    unsafe fn take_json(ptr: *mut c_char) -> Value {
        let s = CStr::from_ptr(ptr).to_str().unwrap().to_string();
        aegis_free_string(ptr);
        serde_json::from_str(&s).unwrap()
    }

    #[test]
    fn ffi_end_to_end_create_upsert_lock_unlock_and_generator() {
        let dir = tempdir().unwrap();
        let db_path = CString::new(dir.path().join("ffi.redb").to_str().unwrap()).unwrap();
        let master = CString::new("Quartz-Compass-Glacier-88!").unwrap();
        let now = 1_700_000_000_000i64;

        unsafe {
            let gen = take_json(aegis_generate_password(std::ptr::null()));
            assert_eq!(gen["ok"], true);
            assert_eq!(gen["data"]["password"].as_str().unwrap().len(), 20);

            let created = take_json(aegis_vault_create(
                db_path.as_ptr(),
                master.as_ptr(),
                false,
                now,
            ));
            assert_eq!(created["ok"], true);
            let handle = created["data"]["handle"].as_u64().unwrap();
            assert!(created["data"]["recovery_key"]
                .as_str()
                .unwrap()
                .starts_with("RK1-"));

            let payload = CString::new(
                r#"{"title":"GitHub","kind":"login","favorite":true,"notes":"","login":{"username":"dev@example.com","password":"Strong!Password99","urls":["https://github.com"]}}"#,
            )
            .unwrap();
            let upserted = take_json(aegis_vault_upsert_item(
                handle,
                std::ptr::null(),
                payload.as_ptr(),
                now + 100,
            ));
            assert_eq!(upserted["ok"], true);
            let item_id = CString::new(upserted["data"]["item_id"].as_str().unwrap()).unwrap();

            let locked = take_json(aegis_vault_lock(handle));
            assert_eq!(locked["ok"], true);

            let denied = take_json(aegis_vault_get_item(handle, item_id.as_ptr(), now + 200));
            assert_eq!(denied["ok"], false);

            let unlocked = take_json(aegis_vault_unlock_password(
                handle,
                master.as_ptr(),
                std::ptr::null(),
                now + 300,
            ));
            assert_eq!(unlocked["ok"], true);

            let fetched = take_json(aegis_vault_get_item(handle, item_id.as_ptr(), now + 400));
            assert_eq!(fetched["ok"], true);
            assert_eq!(fetched["data"]["title"], "GitHub");

            aegis_vault_close(handle);
        }
    }
}
