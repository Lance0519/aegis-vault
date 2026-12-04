use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;

use chrono::{DateTime, Utc};
use ms_offcrypto_writer::Ecma376AgileWriter;
use rust_xlsxwriter::{Color, Format, FormatPattern, Workbook};
use vault_crypto::enforce_master_password_policy;
use zeroize::Zeroizing;
use zip::{write::SimpleFileOptions, AesMode, CompressionMethod, ZipWriter};

use crate::{
    error::StorageError,
    models::{VaultItemKind, VaultItemPayload},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportFormat {
    /// AES-256 password-protected `.csv.zip` archive (UTF-8 with BOM for Excel compatibility).
    CsvZip,
    /// Native Microsoft Office ECMA-376 Agile Encrypted `.xlsx` workbook (AES-256-CBC + SHA-512).
    /// Opens directly in Microsoft Excel / LibreOffice with a native password prompt.
    Xlsx,
}

impl ExportFormat {
    pub fn parse(raw: &str) -> Result<Self, StorageError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "csv" | "csv_zip" => Ok(Self::CsvZip),
            "xlsx" | "xlsx_zip" | "excel" => Ok(Self::Xlsx),
            _ => Err(StorageError::Serialization(
                "unsupported export format; expected 'csv' or 'xlsx'".to_string(),
            )),
        }
    }
}

pub(crate) struct ExportRow {
    pub title: String,
    pub kind: &'static str,
    pub username: String,
    pub password: String,
    pub urls: String,
    pub folder: String,
    pub tags: String,
    pub favorite: &'static str,
    pub notes: String,
    pub updated_at: String,
}

impl ExportRow {
    pub fn from_payload(payload: VaultItemPayload, updated_at_epoch_ms: i64) -> Self {
        let kind = match payload.kind {
            VaultItemKind::Login => "Login",
            VaultItemKind::SecureNote => "Secure Note",
            VaultItemKind::PaymentCard => "Payment Card",
            VaultItemKind::Identity => "Identity",
            VaultItemKind::ApiKey => "API Key",
        };

        let (username, password, urls) = match payload.kind {
            VaultItemKind::Login => payload
                .login
                .map(|l| (l.username, l.password, l.urls.join(" | ")))
                .unwrap_or_default(),
            VaultItemKind::PaymentCard => payload
                .card
                .map(|c| {
                    (
                        c.cardholder_name,
                        format!(
                            "{} (Exp {:02}/{}, CVV {})",
                            c.number, c.exp_month, c.exp_year, c.cvv
                        ),
                        String::new(),
                    )
                })
                .unwrap_or_default(),
            VaultItemKind::Identity => payload
                .identity
                .map(|i| (i.email, i.phone, i.address))
                .unwrap_or_default(),
            VaultItemKind::ApiKey => payload
                .api_key
                .map(|a| (a.service, a.key, a.endpoint.unwrap_or_default()))
                .unwrap_or_default(),
            VaultItemKind::SecureNote => (String::new(), String::new(), String::new()),
        };

        let updated_at = DateTime::<Utc>::from_timestamp_millis(updated_at_epoch_ms)
            .map(|dt| dt.to_rfc3339())
            .unwrap_or_default();

        Self {
            title: payload.title,
            kind,
            username,
            password,
            urls,
            folder: payload.folder.unwrap_or_default(),
            tags: payload.tags.join(", "),
            favorite: if payload.favorite { "Yes" } else { "No" },
            notes: payload.notes,
            updated_at,
        }
    }
}

/// Neutralizes CSV formula injection for metadata cells starting with spreadsheet triggers.
fn sanitize_csv_metadata(value: &str) -> String {
    if value.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{value}")
    } else {
        value.to_string()
    }
}

fn build_csv_bytes(rows: &[ExportRow]) -> Result<Zeroizing<Vec<u8>>, StorageError> {
    // Prefix UTF-8 BOM so Excel displays international characters properly.
    let mut buf = vec![0xEF, 0xBB, 0xBF];
    {
        let mut wtr = csv::Writer::from_writer(&mut buf);
        wtr.write_record([
            "Title",
            "Kind",
            "Username",
            "Password",
            "URLs",
            "Folder",
            "Tags",
            "Favorite",
            "Notes",
            "Updated At (UTC)",
        ])
        .map_err(|e| StorageError::Serialization(e.to_string()))?;

        for row in rows {
            wtr.write_record([
                sanitize_csv_metadata(&row.title),
                row.kind.to_string(),
                sanitize_csv_metadata(&row.username),
                row.password.clone(),
                sanitize_csv_metadata(&row.urls),
                sanitize_csv_metadata(&row.folder),
                sanitize_csv_metadata(&row.tags),
                row.favorite.to_string(),
                sanitize_csv_metadata(&row.notes),
                row.updated_at.clone(),
            ])
            .map_err(|e| StorageError::Serialization(e.to_string()))?;
        }
        wtr.flush()
            .map_err(|e| StorageError::Serialization(e.to_string()))?;
    }
    Ok(Zeroizing::new(buf))
}

fn build_xlsx_bytes(rows: &[ExportRow]) -> Result<Zeroizing<Vec<u8>>, StorageError> {
    let mut workbook = Workbook::new();
    let sheet = workbook.add_worksheet();
    sheet
        .set_name("Aegis Vault Accounts")
        .map_err(|e| StorageError::Serialization(e.to_string()))?;

    let header_format = Format::new()
        .set_bold()
        .set_font_color(Color::White)
        .set_pattern(FormatPattern::Solid)
        .set_background_color(Color::RGB(0x1E293B));

    let headers = [
        "Title",
        "Kind",
        "Username",
        "Password",
        "URLs",
        "Folder",
        "Tags",
        "Favorite",
        "Notes",
        "Updated At (UTC)",
    ];

    for (col, title) in headers.iter().enumerate() {
        sheet
            .write_string_with_format(0, col as u16, *title, &header_format)
            .map_err(|e| StorageError::Serialization(e.to_string()))?;
    }

    sheet
        .set_freeze_panes(1, 0)
        .map_err(|e| StorageError::Serialization(e.to_string()))?;

    for (idx, row) in rows.iter().enumerate() {
        let r = (idx + 1) as u32;
        // `write_string` stores literal strings so Excel never evaluates cells as formulas.
        let values = [
            row.title.as_str(),
            row.kind,
            row.username.as_str(),
            row.password.as_str(),
            row.urls.as_str(),
            row.folder.as_str(),
            row.tags.as_str(),
            row.favorite,
            row.notes.as_str(),
            row.updated_at.as_str(),
        ];
        for (col, val) in values.iter().enumerate() {
            sheet
                .write_string(r, col as u16, *val)
                .map_err(|e| StorageError::Serialization(e.to_string()))?;
        }
    }

    sheet.autofit();

    let bytes = workbook
        .save_to_buffer()
        .map_err(|e| StorageError::Serialization(e.to_string()))?;
    Ok(Zeroizing::new(bytes))
}

/// Builds CSV or XLSX strictly in zeroized RAM and writes it encrypted directly to `output_path`.
/// - `ExportFormat::Xlsx`: Native MS-OFFCRYPTO ECMA-376 Agile Encrypted `.xlsx` (AES-256-CBC + SHA-512).
/// - `ExportFormat::CsvZip`: WinZip AES-256 encrypted `.csv.zip`.
pub(crate) fn write_password_protected_export(
    rows: &[ExportRow],
    format: ExportFormat,
    export_password: &str,
    output_path: &Path,
) -> Result<(), StorageError> {
    enforce_master_password_policy(export_password, &[])?;

    match format {
        ExportFormat::Xlsx => {
            let xlsx_bytes = build_xlsx_bytes(rows)?;
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(output_path)
                .map_err(|e| StorageError::Database(e.to_string()))?;

            let mut rng = rand09::rng();
            let mut writer = Ecma376AgileWriter::create(&mut rng, export_password, file)
                .map_err(|e| StorageError::Serialization(e.to_string()))?;
            writer
                .write_all(&xlsx_bytes)
                .map_err(|e| StorageError::Serialization(e.to_string()))?;
            writer
                .finalize()
                .map_err(|e| StorageError::Serialization(e.to_string()))?;
        }
        ExportFormat::CsvZip => {
            let csv_bytes = build_csv_bytes(rows)?;
            let file =
                File::create(output_path).map_err(|e| StorageError::Database(e.to_string()))?;
            let mut zip = ZipWriter::new(file);
            let options = SimpleFileOptions::default()
                .compression_method(CompressionMethod::Deflated)
                .with_aes_encryption(AesMode::Aes256, export_password);

            zip.start_file("aegis_vault_accounts.csv", options)
                .map_err(|e| StorageError::Serialization(e.to_string()))?;
            zip.write_all(&csv_bytes)
                .map_err(|e| StorageError::Serialization(e.to_string()))?;
            zip.finish()
                .map_err(|e| StorageError::Serialization(e.to_string()))?;
        }
    }

    Ok(())
}
