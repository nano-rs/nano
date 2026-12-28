// SPDX-License-Identifier: AGPL-3.0-or-later

//! Report artifact rendering (NAN-1793).
//!
//! Produces self-contained, offline-safe artifacts — CSV plus rendered HTML —
//! with NO external assets (no CDN, no remote fonts/images): every byte is
//! inline so the HTML renders in an air-gapped browser. No headless browser or
//! external renderer is used; HTML/CSV/SVG are hand-built strings.
//!
//! Everything is bounded: the caller passes a hard byte cap; row emission stops
//! before the cap is exceeded and the artifact is flagged truncated (never
//! silently cut). A separate display cap keeps the HTML table small regardless.

use chrono::{DateTime, Utc};
use serde_json::Value;
use crate::csv_safe::escape_field;

/// Max rows rendered into an HTML table (cosmetic — CSV carries the full,
/// byte-capped set). Keeps the HTML artifact small and the browser responsive.
pub const HTML_DISPLAY_ROW_CAP: usize = 500;

/// Max data points charted in an inline SVG. Beyond this we fall back to a table
/// (a dense SVG with thousands of points is unreadable and large).
const SVG_MAX_POINTS: usize = 200;

/// A single panel's executed result, handed to the dashboard renderer.
#[derive(Debug, Clone)]
pub struct PanelOutput {
    pub title: String,
    /// Frontend `visualizationType` (e.g. "line", "bar", "table", "single_value").
    pub viz_type: String,
    /// Column order (from the search response) when known.
    pub columns: Vec<String>,
    pub rows: Vec<Value>,
    /// Per-panel execution error (rendered inline instead of the data).
    pub error: Option<String>,
    /// Panel was skipped as unsupported in v1 (e.g. obs_metric widgets).
    pub unsupported: Option<String>,
}

/// HTML-escape text for safe embedding in element content / attributes.
pub fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

/// 2000-01-01T00:00:00Z in epoch milliseconds: numeric values below this are
/// not formatted as timestamps (prevents formatting e.g. port 443 in a `latest`
/// alias as a 1970 date). Matches `nanosiem-web/.../result-cell-format.ts`.
const MIN_PLAUSIBLE_EPOCH_MS: i64 = 946_684_800_000;
const MAX_PLAUSIBLE_EPOCH_MS: i64 = 4_102_444_800_000;
const EPOCH_SECONDS_THRESHOLD: i64 = 100_000_000_000;

/// True when `column_name` ends in `_time` for a duration/latency metric rather
/// than a point-in-time timestamp (matches `DURATION_TIME_RE` in `result-cell-format.ts`).
fn is_duration_time_column(lower: &str) -> bool {
    let Some(stem) = lower.strip_suffix("_time") else {
        return false;
    };
    if stem == "round_trip"
        || stem.ends_with(".round_trip")
        || stem.ends_with("_round_trip")
    {
        return true;
    }
    let segment = match stem.rfind(['.', '_']) {
        Some(idx) => &stem[idx + 1..],
        None => stem,
    };
    if matches!(
        segment,
        "response"
            | "elapsed"
            | "execution"
            | "query"
            | "cpu"
            | "wait"
            | "dwell"
            | "processing"
            | "rtt"
            | "connect"
            | "dns"
            | "tls"
            | "idle"
            | "run"
            | "hold"
            | "session"
            | "total"
            | "avg"
            | "min"
            | "max"
            | "median"
    ) {
        return true;
    }
    segment
        .strip_prefix('p')
        .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
}

/// True when `column_name` holds point-in-time values (epoch ms/s or timestamps).
/// Aligned with `isTimeColumn` in `nanosiem-web/.../result-cell-format.ts`.
pub fn is_time_column(column_name: &str) -> bool {
    let n = column_name.trim().to_ascii_lowercase();
    if matches!(
        n.as_str(),
        "first_seen"
            | "last_seen"
            | "earliest"
            | "latest"
            | "_time"
            | "time"
            | "event_time_ms"
            | "timestamp"
            | "created_at"
            | "updated_at"
    ) {
        return true;
    }
    if n.ends_with("_first_seen") || n.ends_with("_last_seen") || n.ends_with("_at") {
        return true;
    }
    n.ends_with("_time") && !is_duration_time_column(&n)
}

/// Raw log/message/query columns whose string values must never be JSON-unboxed
/// as scalar arrays (matches `RAW_TEXT_COLUMNS` in `result-cell-format.ts`).
fn is_raw_text_column(column_name: &str) -> bool {
    matches!(
        column_name.trim().to_ascii_lowercase().as_str(),
        "_raw" | "raw_data" | "raw" | "message" | "msg" | "log" | "body" | "payload" | "query"
    )
}

fn is_hidden_result_column(name: &str) -> bool {
    name == "_time_bucket_ms"
}

fn is_scalar_json(v: &Value) -> bool {
    matches!(
        v,
        Value::Null | Value::String(_) | Value::Bool(_) | Value::Number(_)
    )
}

fn format_epoch_time_value(v: &Value) -> Option<String> {
    let raw: i64 = match v {
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                i
            } else if let Some(u) = n.as_u64() {
                i64::try_from(u).ok()?
            } else {
                let f = n.as_f64()?;
                if !f.is_finite() {
                    return None;
                }
                f.trunc() as i64
            }
        }
        Value::String(s) => {
            let t = s.trim();
            if t.is_empty() {
                return None;
            }
            if let Ok(i) = t.parse::<i64>() {
                i
            } else {
                let f = t.parse::<f64>().ok()?;
                if !f.is_finite() {
                    return None;
                }
                f.trunc() as i64
            }
        }
        _ => return None,
    };

    if raw <= 0 {
        return None;
    }
    let ms = if raw < EPOCH_SECONDS_THRESHOLD {
        raw.checked_mul(1000)?
    } else {
        raw
    };
    if !(MIN_PLAUSIBLE_EPOCH_MS..=MAX_PLAUSIBLE_EPOCH_MS).contains(&ms) {
        return None;
    }
    DateTime::<Utc>::from_timestamp_millis(ms)
        .map(|dt| dt.format("%Y-%m-%d %H:%M:%S UTC").to_string())
}

fn format_scalar_array(arr: &[Value]) -> Option<String> {
    if !arr.iter().all(is_scalar_json) {
        return None;
    }
    Some(
        arr.iter()
            .filter_map(|item| match item {
                Value::Null => None,
                Value::String(s) if s.is_empty() => None,
                Value::String(s) => Some(s.clone()),
                Value::Bool(b) => Some(b.to_string()),
                Value::Number(n) => Some(n.to_string()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join(", "),
    )
}

/// Render a JSON cell value as a flat display string. Scalar JSON arrays
/// (`["a", "b"]`) are comma-joined matching Search & Dashboards; objects and
/// non-scalar arrays stay compact JSON.
pub fn cell_to_string(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::Array(arr) => format_scalar_array(arr).unwrap_or_else(|| v.to_string()),
        other => other.to_string(),
    }
}

/// Column-aware cell formatter matching Search & Dashboards (`result-cell-format.ts`):
/// formats plausible epoch-ms/s values in time columns as `YYYY-MM-DD HH:MM:SS UTC`
/// and joins scalar JSON arrays cleanly (including stringified JSON scalar arrays
/// emitted by `nano/spool` on non-raw-text columns).
pub fn format_cell(v: &Value, column_name: &str) -> String {
    if is_time_column(column_name) {
        if let Some(formatted) = format_epoch_time_value(v) {
            return formatted;
        }
    }
    if let Value::String(s) = v {
        if !is_raw_text_column(column_name) {
            let trimmed = s.trim();
            if trimmed.starts_with('[') && trimmed.ends_with(']') {
                if let Ok(Value::Array(arr)) = serde_json::from_str::<Value>(trimmed) {
                    if let Some(joined) = format_scalar_array(&arr) {
                        return joined;
                    }
                }
            }
        }
    }
    cell_to_string(v)
}

/// Best-effort numeric parse of a JSON cell (Number, or a numeric String).
fn cell_to_f64(v: &Value) -> Option<f64> {
    match v {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().parse::<f64>().ok(),
        _ => None,
    }
}

/// Determine column order: prefer the provided order, else the union of keys in
/// first-seen order across the (bounded sample of) rows. Engine-internal helper
/// columns like `_time_bucket_ms` are omitted.
pub fn resolve_columns(columns: &[String], rows: &[Value]) -> Vec<String> {
    if !columns.is_empty() {
        return columns
            .iter()
            .filter(|c| !is_hidden_result_column(c))
            .cloned()
            .collect();
    }
    let mut seen: Vec<String> = Vec::new();
    for row in rows.iter().take(HTML_DISPLAY_ROW_CAP.max(1000)) {
        if let Some(obj) = row.as_object() {
            for k in obj.keys() {
                if !is_hidden_result_column(k) && !seen.iter().any(|c| c == k) {
                    seen.push(k.clone());
                }
            }
        }
    }
    seen
}

/// Render rows to CSV, bounded by `byte_cap`. Returns the bytes and whether the
/// output was truncated (cap reached before all rows were written).
pub fn render_csv(rows: &[Value], columns: &[String], byte_cap: usize) -> (Vec<u8>, bool) {
    let cols = resolve_columns(columns, rows);
    let mut out = String::new();

    // Header.
    let header = cols
        .iter()
        .map(|c| escape_field(c))
        .collect::<Vec<_>>()
        .join(",");
    out.push_str(&header);
    out.push_str("\r\n");

    let mut truncated = false;
    for row in rows {
        let obj = row.as_object();
        let line = cols
            .iter()
            .map(|c| {
                let cell = obj
                    .and_then(|o| o.get(c))
                    .map(|v| format_cell(v, c))
                    .unwrap_or_default();
                escape_field(&cell)
            })
            .collect::<Vec<_>>()
            .join(",");
        // +2 for CRLF. Stop before exceeding the cap so the file stays valid.
        if out.len() + line.len() + 2 > byte_cap {
            truncated = true;
            break;
        }
        out.push_str(&line);
        out.push_str("\r\n");
    }

    (out.into_bytes(), truncated)
}

/// Shared inline stylesheet — dense, mono for IDs/counts/timestamps, 1px borders,
/// no shadows (matches the app's UI conventions). Theme-aware light/dark.
fn base_style() -> &'static str {
    r#"<style>
:root{color-scheme:light dark;--bg:#ffffff;--fg:#1a1a1a;--muted:#6b7280;--border:#e4e4e7;--head:#f4f4f5;--accent:#2563eb;--warn-bg:#fef3c7;--warn-fg:#92400e;--warn-border:#fcd34d;}
@media (prefers-color-scheme:dark){:root{--bg:#0b0b0d;--fg:#e5e5e7;--muted:#9ca3af;--border:#27272a;--head:#18181b;--accent:#60a5fa;--warn-bg:#3f2d0a;--warn-fg:#fcd34d;--warn-border:#78560f;}}
*{box-sizing:border-box;}
body{margin:0;padding:24px;background:var(--bg);color:var(--fg);font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;font-size:13px;line-height:1.45;}
.mono{font-family:ui-monospace,SFMono-Regular,'SF Mono',Menlo,Consolas,monospace;}
h1{font-size:18px;margin:0 0 4px;}
h2{font-size:14px;margin:28px 0 8px;border-bottom:1px solid var(--border);padding-bottom:4px;}
.meta{color:var(--muted);font-size:11px;margin:2px 0;}
.meta .mono{font-size:10.5px;}
.qbox{background:var(--head);border:1px solid var(--border);border-radius:4px;padding:8px 10px;margin:10px 0;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px;white-space:pre-wrap;word-break:break-word;}
table{border-collapse:collapse;width:100%;margin:6px 0 4px;font-size:12px;}
th,td{border:1px solid var(--border);padding:4px 8px;text-align:left;vertical-align:top;}
th{background:var(--head);font-weight:600;font-size:10.5px;text-transform:uppercase;letter-spacing:0.04em;color:var(--muted);}
td{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:11px;}
.tablewrap{overflow-x:auto;}
.warn{background:var(--warn-bg);color:var(--warn-fg);border:1px solid var(--warn-border);border-radius:4px;padding:8px 10px;margin:10px 0;font-size:12px;}
.err{color:#b91c1c;font-size:12px;margin:6px 0;}
.empty{color:var(--muted);font-size:12px;margin:6px 0;}
.count{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;}
.footer{color:var(--muted);font-size:10.5px;margin-top:32px;border-top:1px solid var(--border);padding-top:8px;}
svg{max-width:100%;height:auto;border:1px solid var(--border);border-radius:4px;background:var(--bg);}
.single{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:28px;font-weight:600;margin:6px 0;}
</style>"#
}

/// Append an HTML `<table>` for `rows`, bounded by `byte_cap` (stops adding rows
/// before the cap). Returns whether it truncated. Adds a "showing N of M" note
/// when rows exceed the display cap.
fn push_html_table(
    out: &mut String,
    rows: &[Value],
    columns: &[String],
    byte_cap: usize,
) -> bool {
    let cols = resolve_columns(columns, rows);
    if cols.is_empty() {
        out.push_str("<p class=\"empty\">No columns.</p>");
        return false;
    }

    out.push_str("<div class=\"tablewrap\"><table><thead><tr>");
    for c in &cols {
        out.push_str("<th>");
        out.push_str(&html_escape(c));
        out.push_str("</th>");
    }
    out.push_str("</tr></thead><tbody>");

    let display_total = rows.len();
    let mut rendered = 0usize;
    let mut truncated = false;
    for row in rows.iter().take(HTML_DISPLAY_ROW_CAP) {
        let obj = row.as_object();
        let mut line = String::from("<tr>");
        for c in &cols {
            let cell = obj
                .and_then(|o| o.get(c))
                .map(|v| format_cell(v, c))
                .unwrap_or_default();
            line.push_str("<td>");
            line.push_str(&html_escape(&cell));
            line.push_str("</td>");
        }
        line.push_str("</tr>");
        if out.len() + line.len() + 64 > byte_cap {
            truncated = true;
            break;
        }
        out.push_str(&line);
        rendered += 1;
    }
    out.push_str("</tbody></table></div>");

    if display_total > rendered {
        out.push_str(&format!(
            "<p class=\"meta\">Showing first <span class=\"mono\">{}</span> of <span class=\"mono\">{}</span> rows.</p>",
            rendered, display_total
        ));
    }
    truncated
}

/// Build an inline SVG line/bar chart when `rows` has a simple (label, single
/// numeric) shape — the common `timechart count` / `stats count by x` output.
/// Returns `None` when the shape isn't chartable (caller falls back to a table).
fn try_svg_chart(rows: &[Value], columns: &[String], viz_type: &str) -> Option<String> {
    if rows.is_empty() {
        return None;
    }
    let cols = resolve_columns(columns, rows);
    if cols.len() < 2 {
        return None;
    }

    // Pick the FIRST purely-numeric non-time column as the value column (falling
    // back to any numeric column if none) and the first column as the label.
    let sample = rows.first().and_then(|r| r.as_object())?;
    let label_col = cols[0].clone();
    let is_numeric_col = |c: &&String| {
        rows.iter()
            .filter_map(|r| r.as_object())
            .filter_map(|o| o.get(*c))
            .all(|v| cell_to_f64(v).is_some())
            && sample.contains_key(*c)
    };
    let value_col = cols
        .iter()
        .skip(1)
        .find(|c| !is_time_column(c) && is_numeric_col(c))
        .or_else(|| cols.iter().skip(1).find(is_numeric_col))?;

    let mut labels: Vec<String> = Vec::new();
    let mut values: Vec<f64> = Vec::new();
    for row in rows.iter().take(SVG_MAX_POINTS) {
        let obj = row.as_object()?;
        let label = obj
            .get(&label_col)
            .map(|v| format_cell(v, &label_col))
            .unwrap_or_default();
        let value = obj.get(value_col).and_then(cell_to_f64)?;
        labels.push(label);
        values.push(value);
    }
    if values.len() < 2 {
        return None;
    }

    let as_bar = matches!(viz_type, "bar" | "ranked_bar");
    Some(render_svg(&labels, &values, &label_col, value_col, as_bar))
}

/// Render a compact single-series SVG chart (line by default, bars when
/// `as_bar`). Axis-free but with min/max labels and a baseline — enough to read
/// the trend offline. All coordinates are computed here; nothing external.
fn render_svg(
    labels: &[String],
    values: &[f64],
    label_col: &str,
    value_col: &str,
    as_bar: bool,
) -> String {
    let width = 720.0f64;
    let height = 220.0f64;
    let pad_l = 8.0;
    let pad_r = 8.0;
    let pad_t = 24.0;
    let pad_b = 28.0;
    let plot_w = width - pad_l - pad_r;
    let plot_h = height - pad_t - pad_b;

    let max_v = values.iter().cloned().fold(f64::MIN, f64::max);
    let min_v = values.iter().cloned().fold(f64::MAX, f64::min).min(0.0);
    let span = (max_v - min_v).abs().max(f64::EPSILON);
    let n = values.len();

    let x_at = |i: usize| -> f64 {
        if n <= 1 {
            pad_l + plot_w / 2.0
        } else {
            pad_l + (i as f64 / (n as f64 - 1.0)) * plot_w
        }
    };
    let y_at = |v: f64| -> f64 { pad_t + plot_h - ((v - min_v) / span) * plot_h };

    // No `xmlns` attribute: this SVG is INLINE in an HTML document, where the
    // HTML5 parser assigns the SVG namespace automatically. Omitting it keeps the
    // artifact free of ANY absolute URL (even a non-fetched namespace URI), so the
    // "zero external references" air-gap guarantee is trivially verifiable.
    let mut svg = format!(
        "<svg viewBox=\"0 0 {w:.0} {h:.0}\" width=\"{w:.0}\" height=\"{h:.0}\" role=\"img\" aria-label=\"{alt}\">",
        w = width,
        h = height,
        alt = html_escape(&format!("{} by {}", value_col, label_col))
    );

    // Baseline.
    let base_y = y_at(min_v);
    svg.push_str(&format!(
        "<line x1=\"{x1:.1}\" y1=\"{y:.1}\" x2=\"{x2:.1}\" y2=\"{y:.1}\" stroke=\"currentColor\" stroke-opacity=\"0.2\" stroke-width=\"1\"/>",
        x1 = pad_l, x2 = pad_l + plot_w, y = base_y
    ));

    if as_bar {
        let bar_w = (plot_w / n as f64) * 0.7;
        for (i, v) in values.iter().enumerate() {
            let cx = x_at(i);
            let top = y_at(*v);
            let bh = (base_y - top).max(0.0);
            svg.push_str(&format!(
                "<rect x=\"{x:.1}\" y=\"{y:.1}\" width=\"{bw:.1}\" height=\"{bh:.1}\" fill=\"#2563eb\" fill-opacity=\"0.75\"/>",
                x = cx - bar_w / 2.0, y = top, bw = bar_w, bh = bh
            ));
        }
    } else {
        // Area fill + line.
        let mut path = String::new();
        for (i, v) in values.iter().enumerate() {
            path.push_str(if i == 0 { "M" } else { "L" });
            path.push_str(&format!("{:.1} {:.1} ", x_at(i), y_at(*v)));
        }
        let mut area = path.clone();
        area.push_str(&format!(
            "L{:.1} {:.1} L{:.1} {:.1} Z",
            x_at(n - 1),
            base_y,
            x_at(0),
            base_y
        ));
        svg.push_str(&format!(
            "<path d=\"{}\" fill=\"#2563eb\" fill-opacity=\"0.12\" stroke=\"none\"/>",
            area
        ));
        svg.push_str(&format!(
            "<path d=\"{}\" fill=\"none\" stroke=\"#2563eb\" stroke-width=\"1.5\"/>",
            path.trim()
        ));
    }

    // Min/max value labels (top-left) and first/last x labels.
    svg.push_str(&format!(
        "<text x=\"{x:.1}\" y=\"14\" font-size=\"10\" font-family=\"ui-monospace,monospace\" fill=\"currentColor\" fill-opacity=\"0.7\">{vc}: max {mx}</text>",
        x = pad_l, vc = html_escape(value_col), mx = fmt_num(max_v)
    ));
    if let (Some(first), Some(last)) = (labels.first(), labels.last()) {
        svg.push_str(&format!(
            "<text x=\"{x:.1}\" y=\"{y:.1}\" font-size=\"9\" font-family=\"ui-monospace,monospace\" fill=\"currentColor\" fill-opacity=\"0.6\">{f}</text>",
            x = pad_l, y = height - 8.0, f = html_escape(&truncate_label(first))
        ));
        svg.push_str(&format!(
            "<text x=\"{x:.1}\" y=\"{y:.1}\" font-size=\"9\" text-anchor=\"end\" font-family=\"ui-monospace,monospace\" fill=\"currentColor\" fill-opacity=\"0.6\">{l}</text>",
            x = pad_l + plot_w, y = height - 8.0, l = html_escape(&truncate_label(last))
        ));
    }

    svg.push_str("</svg>");
    svg
}

fn truncate_label(s: &str) -> String {
    if s.chars().count() > 24 {
        let t: String = s.chars().take(23).collect();
        format!("{t}…")
    } else {
        s.to_string()
    }
}

fn fmt_num(v: f64) -> String {
    if v.fract() == 0.0 && v.abs() < 1e15 {
        format!("{}", v as i64)
    } else {
        format!("{v:.2}")
    }
}

/// Render the self-contained HTML summary for a SEARCH report.
#[allow(clippy::too_many_arguments)]
pub fn render_search_html(
    report_name: &str,
    query: &str,
    range_start: DateTime<Utc>,
    range_end: DateTime<Utc>,
    generated_at: DateTime<Utc>,
    rows: &[Value],
    columns: &[String],
    total_count: u64,
    result_truncated: bool,
    byte_cap: usize,
) -> (Vec<u8>, bool) {
    let mut out = String::new();
    out.push_str(&base_style());
    out.push_str(&format!("<h1>{}</h1>", html_escape(report_name)));
    out.push_str(&format!(
        "<p class=\"meta\">Search report · generated <span class=\"mono\">{}</span></p>",
        generated_at.format("%Y-%m-%d %H:%M:%S UTC")
    ));
    out.push_str(&format!(
        "<p class=\"meta\">Window <span class=\"mono\">{}</span> → <span class=\"mono\">{}</span></p>",
        range_start.format("%Y-%m-%d %H:%M:%S UTC"),
        range_end.format("%Y-%m-%d %H:%M:%S UTC")
    ));
    out.push_str(&format!(
        "<p class=\"meta\">Matches <span class=\"count\">{}</span> · rows in report <span class=\"count\">{}</span></p>",
        total_count,
        rows.len()
    ));
    out.push_str("<div class=\"qbox\">");
    out.push_str(&html_escape(query));
    out.push_str("</div>");

    if result_truncated {
        out.push_str(&format!(
            "<div class=\"warn\">Results were truncated to the row cap — more than <span class=\"mono\">{}</span> rows matched. The CSV and this table show a bounded subset.</div>",
            rows.len()
        ));
    }

    let mut artifact_truncated = false;
    if rows.is_empty() {
        out.push_str("<p class=\"empty\">No matching events in the window.</p>");
    } else {
        out.push_str("<h2>Results</h2>");
        artifact_truncated = push_html_table(&mut out, rows, columns, byte_cap);
        if artifact_truncated {
            out.push_str("<div class=\"warn\">This HTML artifact hit its size cap and was truncated. Download the CSV for the full (row-capped) result set.</div>");
        }
    }

    out.push_str(&format!(
        "<p class=\"footer\">Generated by nano · scheduled report · {}</p>",
        generated_at.format("%Y-%m-%dT%H:%M:%SZ")
    ));
    (out.into_bytes(), artifact_truncated)
}

/// Render the self-contained HTML report for a DASHBOARD (one section per panel).
pub fn render_dashboard_html(
    report_name: &str,
    dashboard_name: &str,
    range_start: DateTime<Utc>,
    range_end: DateTime<Utc>,
    generated_at: DateTime<Utc>,
    panels: &[PanelOutput],
    byte_cap: usize,
) -> (Vec<u8>, bool) {
    let mut out = String::new();
    out.push_str(&base_style());
    out.push_str(&format!("<h1>{}</h1>", html_escape(report_name)));
    out.push_str(&format!(
        "<p class=\"meta\">Dashboard report · <span class=\"mono\">{}</span> · generated <span class=\"mono\">{}</span></p>",
        html_escape(dashboard_name),
        generated_at.format("%Y-%m-%d %H:%M:%S UTC")
    ));
    out.push_str(&format!(
        "<p class=\"meta\">Window <span class=\"mono\">{}</span> → <span class=\"mono\">{}</span> · <span class=\"count\">{}</span> panels</p>",
        range_start.format("%Y-%m-%d %H:%M:%S UTC"),
        range_end.format("%Y-%m-%d %H:%M:%S UTC"),
        panels.len()
    ));

    let mut artifact_truncated = false;
    for panel in panels {
        // Stop adding panels once the cap is hit; flag truncation.
        if out.len() + 512 > byte_cap {
            artifact_truncated = true;
            break;
        }
        out.push_str(&format!("<h2>{}</h2>", html_escape(&panel.title)));

        if let Some(reason) = &panel.unsupported {
            out.push_str(&format!(
                "<p class=\"empty\">{}</p>",
                html_escape(reason)
            ));
            continue;
        }
        if let Some(err) = &panel.error {
            out.push_str(&format!("<p class=\"err\">Panel failed: {}</p>", html_escape(err)));
            continue;
        }
        if panel.rows.is_empty() {
            out.push_str("<p class=\"empty\">No data in the window.</p>");
            continue;
        }

        // single_value: show the first visible cell prominently, honoring
        // hidden-column filtering (`_time_bucket_ms`) and column-aware formatting.
        if panel.viz_type == "single_value" {
            let visible_cols = resolve_columns(&panel.columns, &panel.rows);
            let value = panel
                .rows
                .first()
                .and_then(|r| r.as_object())
                .and_then(|o| {
                    visible_cols
                        .first()
                        .and_then(|col| o.get(col).map(|v| (col.as_str(), v)))
                        .or_else(|| {
                            o.iter()
                                .find(|(k, _)| !is_hidden_result_column(k))
                                .map(|(k, v)| (k.as_str(), v))
                        })
                })
                .map(|(col, v)| format_cell(v, col))
                .unwrap_or_default();
            out.push_str(&format!("<div class=\"single\">{}</div>", html_escape(&value)));
            continue;
        }

        // Chartable line/area/bar shapes → inline SVG; else a table.
        let charted = if matches!(panel.viz_type.as_str(), "line" | "area" | "bar" | "ranked_bar") {
            try_svg_chart(&panel.rows, &panel.columns, &panel.viz_type)
        } else {
            None
        };
        match charted {
            Some(svg) => out.push_str(&svg),
            None => {
                if push_html_table(&mut out, &panel.rows, &panel.columns, byte_cap) {
                    artifact_truncated = true;
                    out.push_str("<div class=\"warn\">Truncated to the artifact size cap.</div>");
                    break;
                }
            }
        }
    }

    out.push_str(&format!(
        "<p class=\"footer\">Generated by nano · scheduled report · {}</p>",
        generated_at.format("%Y-%m-%dT%H:%M:%SZ")
    ));
    (out.into_bytes(), artifact_truncated)
}
