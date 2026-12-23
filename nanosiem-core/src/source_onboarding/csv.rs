// SPDX-License-Identifier: AGPL-3.0-or-later

//! Spreadsheet-safe CSV export and reversible import parsing for the Source
//! Onboarding Tracker (preserving `NAN-3793` / `49f8f08021` formula-injection
//! neutralization via `crate::csv_safe`).

use std::collections::BTreeSet;

use chrono::NaiveDate;
use serde::{Deserialize, Serialize};

use super::{slugify_source_key, SourceOnboardingItem};

/// Maximum CSV import body size accepted by [`parse_import_csv`] (1 MiB).
pub const MAX_CSV_BYTES: usize = 1024 * 1024;

/// Maximum rows accepted by [`parse_import_csv`].
pub const MAX_CSV_ROWS: usize = 5000;

/// Parsed row from an onboarding plan CSV upload/paste.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CsvImportRow {
    pub source_key: String,
    pub display_name: String,
    pub vendor: String,
    pub category: String,
    pub wave: String,
    pub priority: i16,
    pub owner: String,
    pub target_date: Option<NaiveDate>,
    pub notes: String,
    pub required_ocsf_classes: Vec<u32>,
    pub duplicate: bool,
}

/// Export onboarding items as RFC 4180 CSV with every cell neutralized against
/// Excel / Sheets / LibreOffice formula injection (`=`, `+`, `-`, `@`, `\t`,
/// `\r`, `\n`).
pub fn export_csv(items: &[SourceOnboardingItem]) -> Result<String, String> {
    let mut writer = ::csv::Writer::from_writer(Vec::new());
    writer
        .write_record([
            "source_key",
            "display_name",
            "vendor",
            "category",
            "status",
            "telemetry_state",
            "owner",
            "target_date",
            "priority",
            "wave",
            "live_source",
            "parse_success_pct",
            "live_rule_count",
            "migrated_rule_count",
            "required_ocsf_classes",
            "stage",
            "notes",
        ])
        .map_err(|e| e.to_string())?;

    for item in items {
        let ocsf_classes = item
            .required_ocsf_classes
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(";");
        let parse_pct = item
            .telemetry
            .parse_success_pct
            .map(|p| format!("{p:.2}"))
            .unwrap_or_default();
        let cells = [
            item.source_key.clone(),
            item.display_name.clone(),
            item.vendor.clone(),
            item.category.clone(),
            item.status.as_str().to_string(),
            item.telemetry.state.as_str().to_string(),
            item.owner.clone(),
            item.target_date.map(|d| d.to_string()).unwrap_or_default(),
            item.priority.to_string(),
            item.wave.clone(),
            item.linked_log_source_name.clone().unwrap_or_default(),
            parse_pct,
            item.live_rule_count.to_string(),
            item.migrated_rule_count.to_string(),
            ocsf_classes,
            item.progress.stage.clone(),
            item.notes.clone(),
        ];

        writer
            .write_record(
                cells
                    .iter()
                    .map(|c| crate::csv_safe::neutralize_formula(c).into_owned()),
            )
            .map_err(|e| e.to_string())?;
    }

    let bytes = writer.into_inner().map_err(|e| e.to_string())?;
    String::from_utf8(bytes).map_err(|e| e.to_string())
}

/// Parse an onboarding CSV, restoring the single `'` formula guard added by
/// [`export_csv`] so export → import → export round-trips cleanly without
/// accumulating leading apostrophes (`NAN-3793`).
pub fn parse_import_csv(
    input: &str,
    existing_keys: &[String],
) -> Result<Vec<CsvImportRow>, String> {
    if input.len() > MAX_CSV_BYTES {
        return Err("CSV exceeds 1 MiB".into());
    }

    let mut reader = ::csv::ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .trim(::csv::Trim::All)
        .from_reader(input.as_bytes());

    let mut records = reader.records();
    let Some(first) = records.next() else {
        return Ok(Vec::new());
    };
    let first = first.map_err(|e| e.to_string())?;
    let has_header = first.iter().any(|v| {
        let cleaned = v.trim_start_matches('\u{feff}');
        cleaned.eq_ignore_ascii_case("source_key")
            || cleaned.eq_ignore_ascii_case("display_name")
            || cleaned.eq_ignore_ascii_case("name")
    });

    let headers: Vec<String> = if has_header {
        first
            .iter()
            .map(|s| s.trim_start_matches('\u{feff}').to_ascii_lowercase())
            .collect()
    } else {
        vec![
            "display_name",
            "vendor",
            "wave",
            "priority",
            "owner",
            "target_date",
        ]
        .into_iter()
        .map(String::from)
        .collect()
    };

    let mut rows = Vec::new();
    if !has_header {
        rows.push(first);
    }
    for rec in records {
        rows.push(rec.map_err(|e| e.to_string())?);
        if rows.len() > MAX_CSV_ROWS {
            return Err(format!("CSV exceeds {MAX_CSV_ROWS} rows"));
        }
    }

    let mut seen: BTreeSet<String> = existing_keys
        .iter()
        .map(|k| k.to_ascii_lowercase())
        .collect();

    Ok(rows
        .iter()
        .filter_map(|r| {
            let get = |aliases: &[&str]| -> String {
                for alias in aliases {
                    if let Some(idx) = headers.iter().position(|h| h == alias) {
                        if let Some(raw) = r.get(idx) {
                            let stripped = raw.trim().trim_start_matches('\u{feff}');
                            return crate::csv_safe::restore_formula(stripped).trim().to_string();
                        }
                    }
                }
                String::new()
            };

            let display_name = get(&["display_name", "name"]);
            let explicit_key = get(&["source_key"]);
            if display_name.is_empty() && explicit_key.is_empty() {
                return None;
            }
            let source_key = if explicit_key.is_empty() {
                slugify_source_key(&display_name)
            } else {
                slugify_source_key(&explicit_key)
            };
            let display_name = if display_name.is_empty() {
                source_key.clone()
            } else {
                display_name
            };
            let target_raw = get(&["target_date", "target"]);
            let target_date = if target_raw.len() == 10 {
                NaiveDate::parse_from_str(&target_raw, "%Y-%m-%d")
                    .ok()
                    .filter(|d| d.to_string() == target_raw)
            } else {
                None
            };
            let required_ocsf_classes = get(&["required_ocsf_classes"])
                .split([';', ','])
                .filter_map(|s| s.trim().parse::<u32>().ok())
                .collect();
            let priority = get(&["priority"])
                .parse::<i16>()
                .ok()
                .filter(|p| (1..=3).contains(p))
                .unwrap_or(2);
            let category = {
                let c = get(&["category"]);
                if c.is_empty() {
                    "other".to_string()
                } else {
                    c
                }
            };
            let duplicate = !seen.insert(source_key.clone());

            Some(CsvImportRow {
                source_key,
                display_name,
                vendor: get(&["vendor"]),
                category,
                wave: get(&["wave"]),
                priority,
                owner: get(&["owner"]),
                target_date,
                notes: get(&["notes"]),
                required_ocsf_classes,
                duplicate,
            })
        })
        .collect())
}
