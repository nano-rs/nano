// SPDX-License-Identifier: AGPL-3.0-or-later

//! Deterministic Vendor-to-nPL (OCSF 1.10) Fast-Path Translators (All 9 Formats).
//!
//! Covers:
//! 1. Sigma YAML (`|contains|all`, `|endswith`, `|startswith`, `|re`, `|cidr`, `1 of filter*`, `| count()`)
//! 2. Splunk / Splunk ES SPL (`| tstats ... from datamodel=...`, `stats`, `dc()`, `eval`, `rex`, `bin`, `mvexpand`, `rename`, `dedup`, `lookup`, `[| inputlookup ...]`, `where match/like`)
//! 3. Microsoft Sentinel KQL (`let` scalars & `dynamic([...])`, `has_any`, `in~`, `matches regex`, `summarize`, `dcount`, `make_set`, `bin`, `extend`/`parse_json`, `join`)
//! 4. Google SecOps / Chronicle YARA-L 2.0 (`events:`, `match:`, `outcome: count_distinct`, `condition:`, escaped `/...\/.../` regexes, multi-event primary correlation)
//! 5. Elastic Security (KQL, Lucene `+/-`/`OR`, EQL single-event + `sequence`, Threshold + `cardinality`, ES|QL `FROM ... | WHERE ... | STATS ... BY ... | WHERE ...`, New Terms)
//! 6. Wazuh XML & Manager JSON (direct XML `<rule>` attribute & child-tag parser including `frequency`, `<if_sid>`, `<if_group>`, `<same_source_ip/>`, `<match>`, `<regex>`, `<field negate="yes">`)
//! 7. Datadog Cloud SIEM (`@field:(A OR B)`, `-@field:val`, `cardinality`, `distinctFields`, `impossible_travel`, `new_value`, threshold cases)
//! 8. Sumo Logic Cloud SIEM (Match, Threshold, Aggregation `count_distinct`, Chain, `LIKE`, `success`)
//! 9. IBM QRadar AQL (`SELECT ... FROM events WHERE ... IN (...) ILIKE ... GROUP BY ... HAVING COUNT/UNIQUECOUNT`)

use std::collections::{BTreeMap, HashMap};
use std::sync::LazyLock;

use regex::Regex;
use serde_json::{json, Value};

use nanosiem_core::schema::ocsf_registry;

use crate::skill::NanoDetectionSkill;
use crate::{RuleFormat, VendorKind, VendorRule};

/// Output of a deterministic vendor-to-nPL translation.
#[derive(Debug, Clone)]
pub(crate) struct TranslatedRule {
    pub npl: String,
    pub severity: String,
    pub adaptation_notes: Vec<String>,
    pub degraded_fidelity: bool,
}

pub(crate) fn deterministic_translate(rule: &VendorRule, skill: &NanoDetectionSkill) -> TranslatedRule {
    let severity = normalize_severity(rule.severity.as_deref());
    let (npl, adaptation_notes, degraded_fidelity) = match rule.format {
        RuleFormat::SigmaYaml => translate_sigma(rule, skill),
        RuleFormat::Spl => translate_spl(rule, skill),
        RuleFormat::Kql => translate_kql(rule, skill),
        RuleFormat::Yaral => translate_yaral(rule, skill),
        RuleFormat::ElasticJson => translate_elastic(rule, skill),
        RuleFormat::WazuhXml => translate_wazuh(rule, skill),
        RuleFormat::DatadogJson => translate_datadog(rule, skill),
        RuleFormat::SumoJson => translate_sumo(rule, skill),
        RuleFormat::QradarAql => translate_qradar_aql(rule, skill),
    };
    TranslatedRule {
        npl,
        severity,
        adaptation_notes,
        degraded_fidelity,
    }
}

pub(crate) fn normalize_severity(raw: Option<&str>) -> String {
    match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("critical" | "crit" | "4" | "5") => "critical".into(),
        Some("high" | "3") => "high".into(),
        Some("medium" | "med" | "moderate" | "2") => "medium".into(),
        Some("low" | "1") => "low".into(),
        Some("informational" | "info" | "0") => "informational".into(),
        _ => "medium".into(),
    }
}

pub(crate) fn quote_npl(v: &str) -> String {
    let safe = nanosiem_core::query::sanitize_npl_quoted_value(v);
    format!("\"{safe}\"")
}

/// True when the target OCSF 1.10 leaf type is numeric (and NOT string-typed
/// event/status codes like `metadata.event_code` or `status_code`).
fn is_numeric_ocsf_field(field: &str) -> bool {
    if field.eq_ignore_ascii_case("metadata.event_code")
        || field.eq_ignore_ascii_case("status_code")
    {
        return false;
    }
    ocsf_registry::known(field).is_some_and(|info| {
        matches!(
            info.leaf,
            ocsf_registry::OcsfLeafType::Integer
                | ocsf_registry::OcsfLeafType::Long
                | ocsf_registry::OcsfLeafType::Float
        )
    })
}

fn format_in_list_item(field: &str, raw: &str) -> String {
    if is_numeric_ocsf_field(field) && raw.parse::<i64>().is_ok() {
        raw.to_string()
    } else {
        quote_npl(raw)
    }
}

/// Split a piped query by `|` ONLY outside `"..."`, `'...'`, `` `...` ``,
/// `(...)`, and `[...]` so regex alternations like `"(a|b|c)"` stay intact.
fn split_pipes_outside_quotes(input: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut in_double = false;
    let mut in_single = false;
    let mut in_backtick = false;
    let mut paren_depth: usize = 0;
    let mut bracket_depth: usize = 0;
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let ch = bytes[i] as char;
        if in_double {
            cur.push(ch);
            if ch == '\\' && i + 1 < bytes.len() {
                i += 1;
                cur.push(bytes[i] as char);
            } else if ch == '"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        if in_single {
            cur.push(ch);
            if ch == '\\' && i + 1 < bytes.len() {
                i += 1;
                cur.push(bytes[i] as char);
            } else if ch == '\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_backtick {
            cur.push(ch);
            if ch == '`' {
                in_backtick = false;
            }
            i += 1;
            continue;
        }
        match ch {
            '"' => {
                in_double = true;
                cur.push(ch);
            }
            '\'' => {
                in_single = true;
                cur.push(ch);
            }
            '`' => {
                in_backtick = true;
                cur.push(ch);
            }
            '(' => {
                paren_depth += 1;
                cur.push(ch);
            }
            ')' => {
                paren_depth = paren_depth.saturating_sub(1);
                cur.push(ch);
            }
            '[' => {
                bracket_depth += 1;
                cur.push(ch);
            }
            ']' => {
                bracket_depth = bracket_depth.saturating_sub(1);
                cur.push(ch);
            }
            '|' if paren_depth == 0 && bracket_depth == 0 => {
                let t = cur.trim();
                if !t.is_empty() {
                    parts.push(t.to_string());
                }
                cur.clear();
            }
            _ => cur.push(ch),
        }
        i += 1;
    }
    let t = cur.trim();
    if !t.is_empty() {
        parts.push(t.to_string());
    }
    parts
}

/// Split by `,` only at top-level parentheses and outside quotes.
fn split_top_level_commas(input: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut in_double = false;
    let mut in_single = false;
    let mut paren_depth: usize = 0;
    for ch in input.chars() {
        if in_double {
            cur.push(ch);
            if ch == '"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            cur.push(ch);
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        match ch {
            '"' => {
                in_double = true;
                cur.push(ch);
            }
            '\'' => {
                in_single = true;
                cur.push(ch);
            }
            '(' => {
                paren_depth += 1;
                cur.push(ch);
            }
            ')' => {
                paren_depth = paren_depth.saturating_sub(1);
                cur.push(ch);
            }
            ',' if paren_depth == 0 => {
                let t = cur.trim();
                if !t.is_empty() {
                    parts.push(t.to_string());
                }
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    let t = cur.trim();
    if !t.is_empty() {
        parts.push(t.to_string());
    }
    parts
}

/// Split a string by top-level case-insensitive ` OR ` (outside quotes/parens).
fn split_top_level_or(input: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut in_double = false;
    let mut in_single = false;
    let mut paren_depth: usize = 0;
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let ch = bytes[i] as char;
        if in_double {
            cur.push(ch);
            if ch == '"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        if in_single {
            cur.push(ch);
            if ch == '\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        if ch == '"' {
            in_double = true;
            cur.push(ch);
            i += 1;
            continue;
        }
        if ch == '\'' {
            in_single = true;
            cur.push(ch);
            i += 1;
            continue;
        }
        if ch == '(' {
            paren_depth += 1;
            cur.push(ch);
            i += 1;
            continue;
        }
        if ch == ')' {
            paren_depth = paren_depth.saturating_sub(1);
            cur.push(ch);
            i += 1;
            continue;
        }
        if paren_depth == 0 && i + 4 <= bytes.len() {
            let slice = &input[i..i + 4];
            if slice.eq_ignore_ascii_case(" or ") {
                let t = cur.trim();
                if !t.is_empty() {
                    parts.push(t.to_string());
                }
                cur.clear();
                i += 4;
                continue;
            }
        }
        cur.push(ch);
        i += 1;
    }
    let t = cur.trim();
    if !t.is_empty() {
        parts.push(t.to_string());
    }
    parts
}

/// Split a wildcard-aware list of values on a single field:
/// - If any item contains `*`, emit `(field CONTAINS/STARTSWITH/ENDSWITH/LIKE ... OR ...)`
/// - Otherwise emit `field [NOT] IN (...)`
fn build_list_clause(field: &str, values: &[String], negated: bool) -> String {
    if values.is_empty() {
        return String::new();
    }
    let has_wild = values.iter().any(|v| v.contains('*'));
    if has_wild {
        let branches: Vec<String> = values
            .iter()
            .map(|v| build_comparison_clause(field, "=", v, false))
            .collect();
        let joined = format!("({})", branches.join(" OR "));
        if negated {
            format!("NOT {joined}")
        } else {
            joined
        }
    } else {
        let lits: Vec<String> = values
            .iter()
            .map(|v| format_in_list_item(field, v))
            .collect();
        let kw = if negated { "NOT IN" } else { "IN" };
        format!("{field} {kw} ({})", lits.join(", "))
    }
}

/// Replace each whole-word use of `old_field` (any case) outside double quotes.
pub(crate) fn replace_field_token(query: &str, old_field: &str, new_field: &str) -> String {
    if old_field.is_empty() {
        return query.to_string();
    }
    let mut out = String::with_capacity(query.len());
    let mut in_quotes = false;
    let bytes = query.as_bytes();
    let mut i = 0usize;
    while let Some(c) = query[i..].chars().next() {
        if c == '"' {
            in_quotes = !in_quotes;
        } else if !in_quotes {
            let after_idx = i + old_field.len();
            // `get` is None when the end falls inside a multibyte character.
            if query.get(i..after_idx).is_some_and(|word| word.eq_ignore_ascii_case(old_field))
                && (i == 0 || !is_ident_byte(bytes[i - 1]))
                && (old_field.ends_with('.')
                    || after_idx >= bytes.len()
                    || !is_ident_byte(bytes[after_idx]))
            {
                out.push_str(new_field);
                i = after_idx;
                continue;
            }
        }
        out.push(c);
        i += c.len_utf8();
    }
    out
}

/// How much text one rule's named parts (Sigma blocks, KQL `let` values) may
/// add to its translation (NAN-6307). A few hundred bytes of parts that name
/// each other can otherwise expand to gigabytes.
struct ExpansionBudget {
    left: usize,
}

impl ExpansionBudget {
    /// Room for every part of an ordinary rule to be used several times, and
    /// never more than the longest query nPL accepts.
    fn for_rule(raw_rule: &str) -> Self {
        Self { left: raw_rule.len().saturating_mul(4).saturating_add(64 * 1024).min(1024 * 1024) }
    }

    /// Append `text` to `out`, or fail when the rule's budget is used up.
    fn push(&mut self, out: &mut String, text: &str) -> Result<(), RuleTooLarge> {
        self.left = self.left.checked_sub(text.len()).ok_or(RuleTooLarge)?;
        out.push_str(text);
        Ok(())
    }
}

/// The rule's named parts expand past its [`ExpansionBudget`].
#[derive(Debug, PartialEq)]
struct RuleTooLarge;

impl RuleTooLarge {
    /// The translation of a refused rule: no query (a partial one would match
    /// the wrong events), so the proof gates fail it, and a note saying why.
    fn refuse(self, mut notes: Vec<String>) -> (String, Vec<String>, bool) {
        notes.push(
            "Not converted: this rule's named parts refer to each other and expand to too much text. Shorten or split the rule, then convert it again"
                .into(),
        );
        (String::new(), notes, true)
    }
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'.'
}

// ===========================================================================
// 1. Sigma YAML -> OCSF 1.10 nPL
// ===========================================================================

fn translate_sigma(rule: &VendorRule, skill: &NanoDetectionSkill) -> (String, Vec<String>, bool) {
    let mut notes = Vec::new();
    let parsed: Value = if crate::pullers::contains_yaml_anchor_or_alias(&rule.raw_rule) {
        notes.push("Rejected Sigma YAML anchors/aliases (`&`/`*`) for safety; using metadata fallback".into());
        rule.metadata.clone()
    } else {
        serde_yaml::from_str(&rule.raw_rule).unwrap_or_else(|_| rule.metadata.clone())
    };
    let logsource = parsed
        .get("logsource")
        .or_else(|| rule.metadata.get("logsource"))
        .cloned()
        .unwrap_or(json!({}));
    let detection = parsed
        .get("detection")
        .or_else(|| rule.metadata.get("detection"))
        .cloned()
        .unwrap_or(json!({}));

    let class_uid = sigma_logsource_to_class_uid(&logsource);
    let Some(det_map) = detection.as_object() else {
        notes.push("Sigma rule missing detection block; requires manual authoring".into());
        return (format!("class_uid={class_uid}"), notes, true);
    };

    let condition = det_map
        .get("condition")
        .and_then(Value::as_str)
        .unwrap_or("selection");

    let mut named_blocks: BTreeMap<String, String> = BTreeMap::new();
    for (key, val) in det_map {
        if key == "condition" || key == "timeframe" {
            continue;
        }
        if let Some(expr) = sigma_block_to_npl(val, class_uid, skill, &mut notes) {
            named_blocks.insert(key.clone(), expr);
        }
    }

    let (cond_head, agg_pipe) = match condition.split_once('|') {
        Some((head, tail)) => (head.trim(), parse_sigma_aggregation(tail.trim(), class_uid, skill)),
        None => (condition.trim(), None),
    };

    let body = match resolve_sigma_condition(cond_head, &named_blocks, &mut ExpansionBudget::for_rule(&rule.raw_rule)) {
        Ok(body) => body,
        Err(too_large) => return too_large.refuse(notes),
    };
    let mut full = if body.is_empty() {
        format!("class_uid={class_uid}")
    } else {
        format!("class_uid={class_uid} AND ({body})")
    };
    if let Some(pipe) = agg_pipe {
        full.push(' ');
        full.push_str(&pipe);
    }

    let degraded = !notes.is_empty();
    (full, notes, degraded)
}

fn sigma_logsource_to_class_uid(ls: &Value) -> u32 {
    let cat = ls.get("category").and_then(Value::as_str).unwrap_or("").to_ascii_lowercase();
    let prod = ls.get("product").and_then(Value::as_str).unwrap_or("").to_ascii_lowercase();
    let svc = ls.get("service").and_then(Value::as_str).unwrap_or("").to_ascii_lowercase();

    match cat.as_str() {
        "process_creation" | "process_access" => return 1007,
        "file_event" | "file_change" | "file_delete" | "file_rename" => return 1001,
        "image_load" | "driver_load" => return 1005,
        "network_connection" | "firewall" => return 4001,
        "webserver" | "proxy" => return 4002,
        "dns" | "dns_query" => return 4003,
        "registry_event" | "registry_set" | "registry_add" | "registry_delete" => return 201001,
        _ => {}
    }
    if svc == "security" || svc == "sshd" || svc == "signinlogs" || prod == "okta" {
        return 3002;
    }
    if svc == "cloudtrail" || prod == "aws" || prod == "gcp" || prod == "azure" {
        return 6003;
    }
    if svc == "sysmon" {
        return 1007;
    }
    1007
}

fn sigma_block_to_npl(
    val: &Value,
    class_uid: u32,
    skill: &NanoDetectionSkill,
    notes: &mut Vec<String>,
) -> Option<String> {
    if let Some(obj) = val.as_object() {
        let mut clauses = Vec::new();
        for (raw_key, field_val) in obj {
            let mut parts = raw_key.split('|');
            let base_field = parts.next().unwrap_or("");
            let mods: Vec<String> = parts.map(|m| m.to_ascii_lowercase()).collect();
            let ocsf_field = skill
                .map_vendor_field(VendorKind::Sigma, base_field, Some(class_uid))
                .unwrap_or_else(|| {
                    notes.push(format!(
                        "Unmapped Sigma field `{base_field}` routed to `unmapped.{base_field}`"
                    ));
                    format!("unmapped.{base_field}")
                });
            let op = if mods.iter().any(|m| m == "contains") {
                "CONTAINS"
            } else if mods.iter().any(|m| m == "startswith") {
                "STARTSWITH"
            } else if mods.iter().any(|m| m == "endswith") {
                "ENDSWITH"
            } else if mods.iter().any(|m| m == "re") {
                "REGEX"
            } else {
                "="
            };
            let require_all = mods.iter().any(|m| m == "all");
            if let Some(clause) = sigma_value_clause(&ocsf_field, op, field_val, require_all) {
                clauses.push(clause);
            }
        }
        if clauses.is_empty() {
            None
        } else {
            Some(clauses.join(" AND "))
        }
    } else if let Some(arr) = val.as_array() {
        let parts: Vec<String> = arr
            .iter()
            .filter_map(|item| {
                if item.is_object() {
                    sigma_block_to_npl(item, class_uid, skill, notes).map(|s| format!("({s})"))
                } else {
                    item.as_str()
                        .map(|s| format!("message CONTAINS {}", quote_npl(s)))
                }
            })
            .collect();
        if parts.is_empty() {
            None
        } else {
            Some(parts.join(" OR "))
        }
    } else {
        None
    }
}

fn sigma_value_clause(field: &str, op: &str, val: &Value, require_all: bool) -> Option<String> {
    let single = |v: &Value| -> Option<String> {
        match v {
            Value::Number(n) => {
                if is_numeric_ocsf_field(field) {
                    Some(format!("{field}={n}"))
                } else {
                    Some(format!("{field}={}", quote_npl(&n.to_string())))
                }
            }
            Value::Bool(b) => Some(format!("{field}={b}")),
            Value::String(s) => {
                if op == "REGEX" {
                    let clean = s.replace('/', "\\/");
                    Some(format!("{field}=/{clean}/"))
                } else if op == "=" {
                    Some(build_comparison_clause(field, "=", s, false))
                } else {
                    Some(format!("{field} {op} {}", quote_npl(s)))
                }
            }
            _ => None,
        }
    };

    if let Some(arr) = val.as_array() {
        if !require_all && op == "=" && arr.iter().all(|v| v.as_str().is_some_and(|s| !s.contains('*'))) {
            let lits: Vec<String> = arr
                .iter()
                .filter_map(|v| v.as_str().map(|s| format_in_list_item(field, s)))
                .collect();
            if !lits.is_empty() {
                return Some(format!("{field} IN ({})", lits.join(", ")));
            }
        }
        let items: Vec<String> = arr.iter().filter_map(single).collect();
        if items.is_empty() {
            None
        } else if items.len() == 1 {
            Some(items[0].clone())
        } else {
            let joiner = if require_all { " AND " } else { " OR " };
            Some(format!("({})", items.join(joiner)))
        }
    } else {
        single(val)
    }
}

/// Put each block's nPL in place of its name in a Sigma condition.
///
/// One pass over the condition as written: inserted text is never searched for
/// names again, so a block whose value spells another block's name stays as it
/// is and the result cannot grow exponentially.
fn resolve_sigma_condition(
    cond: &str,
    blocks: &BTreeMap<String, String>,
    budget: &mut ExpansionBudget,
) -> Result<String, RuleTooLarge> {
    static QUANT_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)^(1|all)\s+of\s+([A-Za-z0-9_]+)\*").expect("static quant regex"));
    let is_word = |c: char| c.is_alphanumeric() || c == '_';

    // Names are looked up by length, longest first, so `selection_a` is never
    // read as `selection`.
    let mut lengths: Vec<usize> = blocks.keys().map(String::len).filter(|len| *len > 0).collect();
    lengths.sort_unstable_by(|a, b| b.cmp(a));
    lengths.dedup();

    let mut out = String::with_capacity(cond.len());
    let mut i = 0usize;
    let mut previous: Option<char> = None;
    while let Some(c) = cond[i..].chars().next() {
        let rest = &cond[i..];
        if !is_word(c) || previous.is_some_and(is_word) {
            budget.push(&mut out, &rest[..c.len_utf8()])?;
            previous = Some(c);
            i += c.len_utf8();
            continue;
        }
        let taken = if let Some(caps) = QUANT_RE.captures(rest) {
            let joiner = if caps[1].eq_ignore_ascii_case("all") { " AND " } else { " OR " };
            let mut matched = blocks.iter().filter(|(k, _)| k.starts_with(&caps[2])).map(|(_, v)| v).peekable();
            if matched.peek().is_none() {
                budget.push(&mut out, "true")?;
            } else {
                budget.push(&mut out, "(")?;
                for (n, block) in matched.enumerate() {
                    if n > 0 {
                        budget.push(&mut out, joiner)?;
                    }
                    budget.push(&mut out, "(")?;
                    budget.push(&mut out, block)?;
                    budget.push(&mut out, ")")?;
                }
                budget.push(&mut out, ")")?;
            }
            caps[0].len()
        } else {
            let ends_word = |len: usize| {
                !(rest[..len].ends_with(is_word) && rest[len..].starts_with(is_word))
            };
            let named = lengths
                .iter()
                .filter_map(|len| rest.get(..*len))
                .find_map(|name| blocks.get(name).filter(|_| ends_word(name.len())).map(|b| (name.len(), b)));
            if let Some((len, block)) = named {
                budget.push(&mut out, "(")?;
                budget.push(&mut out, block)?;
                budget.push(&mut out, ")")?;
                len
            } else {
                let word = &rest[..rest.find(|c| !is_word(c)).unwrap_or(rest.len())];
                let operator = ["AND", "OR", "NOT"].into_iter().find(|op| word.eq_ignore_ascii_case(op));
                budget.push(&mut out, operator.unwrap_or(word))?;
                word.len()
            }
        };
        i += taken;
        previous = cond[..i].chars().next_back();
    }
    Ok(out)
}

fn parse_sigma_aggregation(tail: &str, class_uid: u32, skill: &NanoDetectionSkill) -> Option<String> {
    static SIGMA_AGG_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"(?i)count\s*\(([^)]*)\)\s*(?:by\s+([A-Za-z0-9_.,\s]+))?\s*(>=|<=|>|<|==|=)\s*(\d+)",
        )
        .unwrap()
    });
    let caps = SIGMA_AGG_RE.captures(tail)?;
    let arg = caps.get(1).map(|m| m.as_str().trim()).unwrap_or("");
    let by_raw = caps.get(2).map(|m| m.as_str().trim()).unwrap_or("");
    let op = match &caps[3] {
        "==" => "=",
        other => other,
    };
    let threshold = &caps[4];
    let agg = if arg.is_empty() {
        "count".to_string()
    } else {
        let mapped = skill
            .map_vendor_field(VendorKind::Sigma, arg, Some(class_uid))
            .unwrap_or_else(|| arg.to_string());
        format!("dc({mapped}) as count")
    };
    let by_clause = if by_raw.is_empty() {
        String::new()
    } else {
        let cols: Vec<String> = by_raw
            .split(',')
            .map(|c| {
                let t = c.trim();
                skill
                    .map_vendor_field(VendorKind::Sigma, t, Some(class_uid))
                    .unwrap_or_else(|| t.to_string())
            })
            .collect();
        format!(" by {}", cols.join(", "))
    };
    Some(format!("| stats {agg}{by_clause} | where count {op} {threshold}"))
}

// ===========================================================================
// 2. Splunk / Splunk ES SPL -> OCSF 1.10 nPL
// ===========================================================================

fn translate_spl(rule: &VendorRule, skill: &NanoDetectionSkill) -> (String, Vec<String>, bool) {
    let mut notes = Vec::new();
    let mut degraded = false;
    let raw = rule.raw_rule.trim();
    let stages = split_pipes_outside_quotes(raw);

    let mut class_uid = infer_spl_class_uid(raw);
    let mut search_clauses: Vec<String> = Vec::new();
    let mut pipes: Vec<String> = Vec::new();

    for (idx, stage) in stages.iter().enumerate() {
        let sl = stage.to_ascii_lowercase();
        if idx == 0 && sl.starts_with("tstats ") {
            notes.push("Splunk `tstats` datamodel query rewritten to direct OCSF 1.10 nPL; verify field parity against your ingested parsers".into());
            degraded = true;
            let (dm_class, tstats_clauses, tstats_pipes) = translate_spl_tstats(stage, class_uid, skill, &mut notes);
            if let Some(c) = dm_class {
                class_uid = c;
            }
            search_clauses.extend(tstats_clauses);
            pipes.extend(tstats_pipes);
        } else if idx == 0
            && !sl.starts_with("stats ")
            && !sl.starts_with("where ")
            && !sl.starts_with("eval ")
            && !sl.starts_with("rex ")
        {
            let head = stage
                .strip_prefix("search ")
                .or_else(|| stage.strip_prefix("SEARCH "))
                .unwrap_or(stage);
            // Strip inline `[| inputlookup ...]` subsearches and record a clean adaptation note.
            static SUBSEARCH_RE: LazyLock<Regex> =
                LazyLock::new(|| Regex::new(r"\[\s*\|\s*inputlookup[^\]]+\]").unwrap());
            let cleaned_head = if SUBSEARCH_RE.is_match(head) {
                notes.push("Splunk `[| inputlookup ...]` subsearch stripped; wire a nano lookup table for threat-intel filtering before promoting to Alerting".into());
                degraded = true;
                SUBSEARCH_RE.replace_all(head, " ").into_owned()
            } else {
                head.to_string()
            };
            extract_spl_predicates(&cleaned_head, class_uid, skill, &mut search_clauses, &mut notes);
        } else if sl.starts_with("search ") {
            extract_spl_predicates(&stage[7..], class_uid, skill, &mut search_clauses, &mut notes);
        } else if sl.starts_with("stats ") {
            pipes.push(translate_spl_stats(stage, class_uid, skill));
        } else if sl.starts_with("where ") {
            pipes.push(translate_spl_where(stage, class_uid, skill));
        } else if sl.starts_with("bin ") {
            pipes.push(format!("| {}", translate_spl_bin(stage)));
        } else if sl.starts_with("sort ") || sl.starts_with("head ") || sl.starts_with("tail ") {
            pipes.push(format!("| {stage}"));
        } else if sl.starts_with("lookup ") || sl.starts_with("inputlookup ") {
            notes.push(format!(
                "Preserved lookup stage `{stage}`; create the corresponding lookup table in nano before promoting to Alerting"
            ));
            degraded = true;
            pipes.push(format!("| {stage}"));
        } else if sl.starts_with("eval ") {
            pipes.push(format!("| {}", rewrite_fields_in_clause(stage, VendorKind::Splunk, class_uid, skill)));
        } else if sl.starts_with("rex ") {
            pipes.push(format!("| {}", translate_spl_rex(stage, class_uid, skill)));
        } else if sl.starts_with("rename ") {
            pipes.push(format!("| {}", translate_spl_rename(stage, class_uid, skill)));
        } else if sl.starts_with("dedup ") {
            pipes.push(format!("| {}", rewrite_fields_in_clause(stage, VendorKind::Splunk, class_uid, skill)));
        } else if sl.starts_with("mvexpand ") {
            notes.push(format!(
                "Omitted Splunk `{stage}` stage (OCSF fields are normalized prior to aggregation)"
            ));
            degraded = true;
        }
    }

    let mut all_clauses = vec![format!("class_uid={class_uid}")];
    all_clauses.extend(search_clauses);
    let mut query = all_clauses.join(" AND ");
    for p in pipes {
        query.push(' ');
        query.push_str(&p);
    }
    (query, notes, degraded)
}

fn infer_spl_class_uid(raw: &str) -> u32 {
    let lower = raw.to_ascii_lowercase();
    if lower.contains("datamodel=authentication") || lower.contains("datamodel=\"authentication\"") {
        return 3002;
    }
    if lower.contains("datamodel=endpoint.processes") || lower.contains("datamodel=\"endpoint.processes\"") {
        return 1007;
    }
    if lower.contains("datamodel=endpoint.filesystem") {
        return 1001;
    }
    if lower.contains("datamodel=endpoint.registry") {
        return 201001;
    }
    if lower.contains("datamodel=network_traffic") {
        return 4001;
    }
    if lower.contains("datamodel=network_resolution") {
        return 4003;
    }
    if lower.contains("datamodel=web") {
        return 4002;
    }
    if lower.contains("datamodel=change") {
        return 3001;
    }
    infer_class_from_text(raw)
}

fn translate_spl_tstats(
    stage: &str,
    fallback_class: u32,
    skill: &NanoDetectionSkill,
    notes: &mut Vec<String>,
) -> (Option<u32>, Vec<String>, Vec<String>) {
    // Syntax:
    // tstats [summariesonly=true] <aggs> from datamodel=<DM> [where <preds>] [by <fields>]
    static TSTATS_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"(?is)^tstats\s+(?:[a-z_]+=\S+\s+)*(.+?)\s+from\s+datamodel\s*=\s*([A-Za-z0-9_.\x22]+)(?:\s+where\s+(.+?))?(?:\s+by\s+(.+))?$",
        )
        .unwrap()
    });
    let Some(caps) = TSTATS_RE.captures(stage.trim()) else {
        let mut clauses = Vec::new();
        extract_spl_predicates(stage, fallback_class, skill, &mut clauses, notes);
        return (None, clauses, Vec::new());
    };

    let aggs_raw = caps[1].trim();
    let dm_raw = caps[2].trim().trim_matches('"').to_ascii_lowercase();
    let where_raw = caps.get(3).map(|m| m.as_str().trim()).unwrap_or("");
    let by_raw = caps.get(4).map(|m| m.as_str().trim()).unwrap_or("");

    let dm_class = if dm_raw.starts_with("authentication") {
        Some(3002)
    } else if dm_raw.starts_with("endpoint.processes") {
        Some(1007)
    } else if dm_raw.starts_with("endpoint.filesystem") {
        Some(1001)
    } else if dm_raw.starts_with("endpoint.registry") {
        Some(201001)
    } else if dm_raw.starts_with("network_traffic") {
        Some(4001)
    } else if dm_raw.starts_with("network_resolution") {
        Some(4003)
    } else if dm_raw.starts_with("web") {
        Some(4002)
    } else if dm_raw.starts_with("change") {
        Some(3001)
    } else {
        None
    };
    let class_uid = dm_class.unwrap_or(fallback_class);

    let mut clauses = Vec::new();
    if !where_raw.is_empty() {
        extract_spl_predicates(where_raw, class_uid, skill, &mut clauses, notes);
    }

    // Rewrite `tstats` aggregation terms (e.g. `count dc(Authentication.user) as distinct_users`).
    let mut agg_parts: Vec<String> = Vec::new();
    static DC_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)\b(dc|values|sum|avg|min|max|count)\s*\(\s*([A-Za-z0-9_.-]+)\s*\)(?:\s+as\s+([A-Za-z0-9_]+))?").unwrap());
    let mut agg_rem = aggs_raw.to_string();
    for cap in DC_RE.captures_iter(aggs_raw) {
        let func = cap[1].to_ascii_lowercase();
        let raw_f = &cap[2];
        let clean_f = strip_spl_dm_prefix(raw_f);
        let mapped = skill
            .map_vendor_field(VendorKind::Splunk, clean_f, Some(class_uid))
            .unwrap_or_else(|| clean_f.to_string());
        let alias = cap.get(3).map(|m| format!(" as {}", &m.as_str())).unwrap_or_default();
        agg_parts.push(format!("{func}({mapped}){alias}"));
    }
    agg_rem = DC_RE.replace_all(&agg_rem, " ").into_owned();
    if agg_rem.split_whitespace().any(|t| t.eq_ignore_ascii_case("count")) {
        agg_parts.insert(0, "count".to_string());
    }
    if agg_parts.is_empty() {
        agg_parts.push("count".to_string());
    }

    // Rewrite `by` fields (including optional `_time span=10m`).
    let mut pipes = Vec::new();
    let mut by_cols: Vec<String> = Vec::new();
    if !by_raw.is_empty() {
        static SPAN_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)_time\s+span\s*=\s*([0-9]+[smhd])").unwrap());
        let cleaned_by = if let Some(sp) = SPAN_RE.captures(by_raw) {
            pipes.push(format!("| bin span={}", &sp[1]));
            by_cols.push("time_bucket".into());
            SPAN_RE.replace_all(by_raw, " ").into_owned()
        } else {
            by_raw.to_string()
        };
        for tok in cleaned_by.split([',', ' ']).map(str::trim).filter(|s| !s.is_empty()) {
            if tok.eq_ignore_ascii_case("_time") || tok.contains('=') {
                continue;
            }
            let clean_f = strip_spl_dm_prefix(tok);
            let mapped = skill
                .map_vendor_field(VendorKind::Splunk, clean_f, Some(class_uid))
                .unwrap_or_else(|| clean_f.to_string());
            if !by_cols.contains(&mapped) {
                by_cols.push(mapped);
            }
        }
    }

    let stats_pipe = if by_cols.is_empty() {
        format!("| stats {}", agg_parts.join(", "))
    } else {
        format!("| stats {} by {}", agg_parts.join(", "), by_cols.join(", "))
    };
    pipes.push(stats_pipe);

    (dm_class, clauses, pipes)
}

fn strip_spl_dm_prefix(field: &str) -> &str {
    // Strip known Splunk CIM datamodel prefixes (`Authentication.user`, `Processes.process`,
    // `All_Traffic.dest_port`, `DNS.query`, `Web.url`, `Filesystem.file_path`, `Registry.registry_path`).
    if let Some((head, tail)) = field.split_once('.') {
        if matches!(
            head.to_ascii_lowercase().as_str(),
            "authentication"
                | "processes"
                | "filesystem"
                | "registry"
                | "all_traffic"
                | "dns"
                | "web"
                | "change"
                | "all_changes"
                | "malware_attacks"
                | "all_email"
                | "ids_attacks"
        ) {
            return tail;
        }
    }
    field
}

fn extract_spl_predicates(
    head: &str,
    class_uid: u32,
    skill: &NanoDetectionSkill,
    out: &mut Vec<String>,
    notes: &mut Vec<String>,
) {
    static IN_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"(?i)(NOT\s+)?\b([A-Za-z0-9_.-]+)\s+IN\s*\(([^)]+)\)"#).unwrap());
    let mut rest = head.to_string();
    for cap in IN_RE.captures_iter(head) {
        let neg = cap.get(1).is_some();
        let raw_f = &cap[2];
        let clean_f = strip_spl_dm_prefix(raw_f);
        let lower_f = clean_f.to_ascii_lowercase();
        if matches!(lower_f.as_str(), "index" | "sourcetype" | "source" | "earliest" | "latest") {
            continue;
        }
        let mapped = map_or_unmapped(VendorKind::Splunk, clean_f, class_uid, skill, notes);
        let items: Vec<String> = cap[3]
            .split(',')
            .map(|s| s.trim().trim_matches('"').trim_matches('\''))
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
        if !items.is_empty() {
            out.push(build_list_clause(&mapped, &items, neg));
        }
    }
    rest = IN_RE.replace_all(&rest, " ").into_owned();

    static KV_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r#"(?i)(NOT\s+)?([A-Za-z0-9_.-]+)\s*(!=|>=|<=|>|<|=)\s*(?:"([^"]*)"|'([^']*)'|([^\s()]+))"#,
        )
        .unwrap()
    });
    for cap in KV_RE.captures_iter(&rest) {
        let neg = cap.get(1).is_some();
        let raw_f = &cap[2];
        let op = &cap[3];
        let val = cap
            .get(4)
            .or_else(|| cap.get(5))
            .or_else(|| cap.get(6))
            .map(|m| m.as_str())
            .unwrap_or("");
        let clean_f = strip_spl_dm_prefix(raw_f);
        let lower_f = clean_f.to_ascii_lowercase();
        if matches!(
            lower_f.as_str(),
            "index" | "sourcetype" | "source" | "earliest" | "latest" | "from" | "datamodel" | "summariesonly" | "span"
        ) {
            continue;
        }
        // Special Splunk CIM auth status translation (`action=failure` / `Authentication.action=failure`).
        if (lower_f == "action" || lower_f == "status") && class_uid == 3002 {
            let vl = val.to_ascii_lowercase();
            if vl == "failure" || vl == "failed" {
                out.push(if op == "!=" || neg { "status_id!=2".into() } else { "status_id=2".into() });
                continue;
            } else if vl == "success" || vl == "succeeded" {
                out.push(if op == "!=" || neg { "status_id!=1".into() } else { "status_id=1".into() });
                continue;
            }
        }
        let mapped = map_or_unmapped(VendorKind::Splunk, clean_f, class_uid, skill, notes);
        out.push(build_comparison_clause(&mapped, op, val, neg));
    }
}

fn translate_spl_stats(stage: &str, class_uid: u32, skill: &NanoDetectionSkill) -> String {
    let mut rewritten = rewrite_fields_in_clause(stage, VendorKind::Splunk, class_uid, skill);
    // Also map bare `host` in `by host` or `stats ... host` to `device.hostname`.
    rewritten = replace_field_token(&rewritten, "host", "device.hostname");
    // Normalize `count values(x)` (space-separated aggs) -> `count, values(x)` for nPL parser.
    static AGG_SPACE_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)\bcount\s+(dc|values|sum|avg|min|max|earliest|latest)\s*\(").unwrap());
    rewritten = AGG_SPACE_RE.replace_all(&rewritten, "count, $1(").into_owned();
    format!("| {rewritten}")
}

fn translate_spl_where(stage: &str, class_uid: u32, skill: &NanoDetectionSkill) -> String {
    let body = stage[6..].trim();
    // Handle Splunk `| where match(field, "regex")` -> `| where <ocsf_field>=/<regex>/`.
    static MATCH_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?i)^match\s*\(\s*([A-Za-z0-9_.]+)\s*,\s*"([^"]+)"\s*\)$"#).unwrap()
    });
    if let Some(cap) = MATCH_RE.captures(body) {
        let f = skill
            .map_vendor_field(VendorKind::Splunk, &cap[1], Some(class_uid))
            .unwrap_or_else(|| cap[1].to_string());
        let pat = cap[2].replace('/', "\\/");
        return format!("| where {f}=/{pat}/");
    }
    // Handle Splunk `| where like(field, "%pat%")` -> `| where <ocsf_field> LIKE "%pat%"`.
    static LIKE_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?i)^like\s*\(\s*([A-Za-z0-9_.]+)\s*,\s*"([^"]+)"\s*\)$"#).unwrap()
    });
    if let Some(cap) = LIKE_RE.captures(body) {
        let f = skill
            .map_vendor_field(VendorKind::Splunk, &cap[1], Some(class_uid))
            .unwrap_or_else(|| cap[1].to_string());
        return format!("| where {f} LIKE {}", quote_npl(&cap[2]));
    }
    let rewritten = rewrite_fields_in_clause(stage, VendorKind::Splunk, class_uid, skill);
    format!("| {rewritten}")
}

fn translate_spl_rex(stage: &str, class_uid: u32, skill: &NanoDetectionSkill) -> String {
    static REX_FIELD_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)\bfield\s*=\s*([A-Za-z0-9_.]+)").unwrap());
    REX_FIELD_RE
        .replace(stage, |caps: &regex::Captures| {
            let mapped = skill
                .map_vendor_field(VendorKind::Splunk, &caps[1], Some(class_uid))
                .unwrap_or_else(|| caps[1].to_string());
            format!("field={mapped}")
        })
        .into_owned()
}

fn translate_spl_rename(stage: &str, class_uid: u32, skill: &NanoDetectionSkill) -> String {
    static RENAME_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)^rename\s+([A-Za-z0-9_.]+)\s+as\s+([A-Za-z0-9_.]+)").unwrap());
    if let Some(cap) = RENAME_RE.captures(stage.trim()) {
        let src = if cap[1].eq_ignore_ascii_case("host") {
            "device.hostname".to_string()
        } else {
            skill
                .map_vendor_field(VendorKind::Splunk, &cap[1], Some(class_uid))
                .unwrap_or_else(|| cap[1].to_string())
        };
        format!("rename {src} as {}", &cap[2])
    } else {
        stage.to_string()
    }
}

fn translate_spl_bin(stage: &str) -> String {
    static SPAN_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)span\s*=\s*([0-9]+[smhd])").unwrap());
    if let Some(cap) = SPAN_RE.captures(stage) {
        format!("bin span={}", &cap[1])
    } else {
        "bin span=10m".into()
    }
}

// ===========================================================================
// 3. Microsoft Sentinel KQL -> OCSF 1.10 nPL
// ===========================================================================

fn translate_kql(rule: &VendorRule, skill: &NanoDetectionSkill) -> (String, Vec<String>, bool) {
    let mut notes = Vec::new();
    let mut degraded = false;
    let raw = rule.raw_rule.trim();

    // 1. Parse and substitute top-level `let name = value;` declarations (scalars + dynamic([...])).
    let mut budget = ExpansionBudget::for_rule(raw);
    let Ok((lets, body_kql)) = parse_kql_let_bindings(raw, &mut budget) else {
        return RuleTooLarge.refuse(notes);
    };
    let class_uid = infer_kql_class_uid(&body_kql);

    let segments = split_pipes_outside_quotes(&body_kql);
    let mut search_clauses = vec![format!("class_uid={class_uid}")];
    let mut pipes: Vec<String> = Vec::new();
    let mut summarize_aliases: Vec<String> = Vec::new();

    for segment in segments.iter().skip(1) {
        let s = segment.trim();
        let sl = s.to_ascii_lowercase();
        if sl.starts_with("join ") {
            notes.push("Sentinel KQL `join` stage simplified to primary table filter; consider a scheduled correlation or lookup in nano".into());
            degraded = true;
            break;
        } else if sl.starts_with("extend ") {
            if sl.contains("parse_json") {
                notes.push("Omitted Sentinel `extend parse_json(...)` helper; OCSF 1.10 fields are pre-parsed".into());
                degraded = true;
            }
            continue;
        } else if sl.starts_with("project ") || sl.starts_with("project-away ") {
            continue;
        } else if sl.starts_with("where ") {
            let Ok(cond) = substitute_kql_lets(s[6..].trim(), &lets, &mut budget) else {
                return RuleTooLarge.refuse(notes);
            };
            let cond_l = cond.to_ascii_lowercase();
            if cond_l.contains("timegenerated") && !cond_l.contains(" and ") {
                continue;
            }
            let references_agg = !summarize_aliases.is_empty()
                && summarize_aliases
                    .iter()
                    .any(|a| cond_l.contains(&a.to_ascii_lowercase()));
            if references_agg || cond_l.contains("count_") || cond_l.contains("count >") || cond_l.contains("count >=") {
                let norm = cond.replace("count_", "count").replace("==", "=");
                pipes.push(format!("| where {norm}"));
            } else {
                extract_kql_where_predicates(&cond, class_uid, skill, &mut search_clauses, &mut notes);
            }
        } else if sl.starts_with("summarize ") {
            let (stats_pipe, aliases) = translate_kql_summarize(&s[10..], class_uid, skill);
            if let Some(p) = stats_pipe {
                pipes.push(p);
                summarize_aliases.extend(aliases);
            }
        }
    }

    if !pipes.iter().any(|p| p.contains("| where")) {
        if let Some(thresh) = rule.metadata.get("triggerThreshold").and_then(Value::as_i64) {
            if thresh > 0 && pipes.iter().any(|p| p.contains("| stats")) {
                pipes.push(format!("| where count > {thresh}"));
            }
        }
    }

    let mut query = search_clauses.join(" AND ");
    for p in pipes {
        query.push(' ');
        query.push_str(&p);
    }
    let has_degraded = degraded || !notes.is_empty();
    (query, notes, has_degraded)
}

/// The `let` values of a KQL rule, by lowercased name, each with the earlier
/// `let`s it uses already put in.
#[derive(Default)]
struct KqlLets {
    scalars: HashMap<String, String>,
    lists: HashMap<String, String>,
}

fn parse_kql_let_bindings(raw: &str, budget: &mut ExpansionBudget) -> Result<(KqlLets, String), RuleTooLarge> {
    let mut lets = KqlLets::default();
    static LET_DYN_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"(?i)^let\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*dynamic\s*\(\s*\[([^\]]*)\]\s*\)\s*;?$"#).unwrap());
    static LET_SCALAR_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"(?i)^let\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([^;]+?)\s*;?$"#).unwrap());

    let mut body_lines = Vec::new();
    for line in raw.lines() {
        let t = line.trim();
        // KQL lets only see the ones above them.
        if let Some(cap) = LET_DYN_RE.captures(t) {
            let value = substitute_kql_lets(cap[2].trim(), &lets, budget)?;
            lets.lists.insert(cap[1].to_ascii_lowercase(), value);
        } else if let Some(cap) = LET_SCALAR_RE.captures(t) {
            let value = substitute_kql_lets(cap[2].trim(), &lets, budget)?;
            lets.scalars.insert(cap[1].to_ascii_lowercase(), value);
        } else if !t.is_empty() {
            body_lines.push(t);
        }
    }
    Ok((lets, body_lines.join("\n")))
}

/// Put `let` values in place of their names, outside double quotes, in one
/// pass (inserted text is not searched again). A list name is replaced only
/// alone in parentheses: `x in (names)`.
fn substitute_kql_lets(cond: &str, lets: &KqlLets, budget: &mut ExpansionBudget) -> Result<String, RuleTooLarge> {
    let mut out = String::with_capacity(cond.len());
    let mut in_quotes = false;
    let mut i = 0usize;
    while let Some(c) = cond[i..].chars().next() {
        let rest = &cond[i..];
        let word_len = if in_quotes { 0 } else { rest.bytes().take_while(|b| is_ident_byte(*b)).count() };
        if word_len == 0 {
            in_quotes ^= c == '"';
            budget.push(&mut out, &rest[..c.len_utf8()])?;
            i += c.len_utf8();
            continue;
        }
        let word = &rest[..word_len];
        let name = word.to_ascii_lowercase();
        let alone_in_parens =
            || cond[..i].trim_end().ends_with('(') && rest[word_len..].trim_start().starts_with(')');
        let value = lets
            .lists
            .get(&name)
            .filter(|_| alone_in_parens())
            .or_else(|| lets.scalars.get(&name));
        budget.push(&mut out, value.map_or(word, String::as_str))?;
        i += word_len;
    }
    Ok(out)
}

fn infer_kql_class_uid(kql: &str) -> u32 {
    let first = kql.split('|').next().unwrap_or("").trim().to_ascii_lowercase();
    if first.contains("deviceprocessevents") || kql.contains("4688") {
        1007
    } else if first.contains("devicefileevents") {
        1001
    } else if first.contains("devicenetworkevents") || first.contains("commonsecuritylog") {
        4001
    } else if first.contains("dnsevents") {
        4003
    } else if first.contains("deviceregistryevents") {
        201001
    } else if first.contains("securityevent") {
        // Account management / audit log clearing events live in OCSF 3001.
        if ["4720", "4722", "4726", "4728", "4732", "4738", "4756", "1102"]
            .iter()
            .any(|id| kql.contains(id))
        {
            3001
        } else {
            3002
        }
    } else if first.contains("signinlogs") {
        3002
    } else if first.contains("awscloudtrail") || first.contains("azureactivity") || first.contains("auditlogs") {
        6003
    } else {
        infer_class_from_text(kql)
    }
}

fn extract_kql_where_predicates(
    cond: &str,
    class_uid: u32,
    skill: &NanoDetectionSkill,
    out: &mut Vec<String>,
    notes: &mut Vec<String>,
) {
    // Handle top-level `A or B` disjunctions cleanly (`FileName endswith ".aspx" or FileName endswith ".ashx"`).
    let or_branches = split_top_level_or(cond);
    if or_branches.len() > 1 {
        let mut rendered = Vec::new();
        for branch in &or_branches {
            let mut sub = Vec::new();
            extract_kql_single_where_branch(branch, class_uid, skill, &mut sub, notes);
            if !sub.is_empty() {
                rendered.push(if sub.len() == 1 {
                    sub[0].clone()
                } else {
                    format!("({})", sub.join(" AND "))
                });
            }
        }
        if !rendered.is_empty() {
            out.push(format!("({})", rendered.join(" OR ")));
        }
        return;
    }
    extract_kql_single_where_branch(cond, class_uid, skill, out, notes);
}

fn extract_kql_single_where_branch(
    cond: &str,
    class_uid: u32,
    skill: &NanoDetectionSkill,
    out: &mut Vec<String>,
    notes: &mut Vec<String>,
) {
    // 1. Handle `Field [!][has_any|contains_any|startswith_any|endswith_any] ("a", "b")`
    static ANY_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r#"(?i)\b([A-Za-z0-9_.]+)\s+(!?(?:has_any|contains_any|startswith_any|endswith_any))\s*\(([^)]+)\)"#,
        )
        .unwrap()
    });
    for cap in ANY_RE.captures_iter(cond) {
        let raw_f = &cap[1];
        if raw_f.eq_ignore_ascii_case("TimeGenerated") {
            continue;
        }
        let op_raw = cap[2].to_ascii_lowercase();
        let neg = op_raw.starts_with('!');
        let base_op = op_raw.trim_start_matches('!');
        let npl_op = match base_op {
            "startswith_any" => "STARTSWITH",
            "endswith_any" => "ENDSWITH",
            _ => "CONTAINS",
        };
        let mapped = map_or_unmapped(VendorKind::Sentinel, raw_f, class_uid, skill, notes);
        let parts: Vec<String> = split_top_level_commas(&cap[3])
            .into_iter()
            .map(|s| s.trim().trim_matches('"').trim_matches('\'').to_string())
            .filter(|s| !s.is_empty())
            .map(|s| format!("{mapped} {npl_op} {}", quote_npl(&s)))
            .collect();
        if !parts.is_empty() {
            let group = format!("({})", parts.join(" OR "));
            out.push(if neg { format!("NOT {group}") } else { group });
        }
    }
    let rest = ANY_RE.replace_all(cond, " ");

    // 2. Handle `Field [!][in|in~] ("a", "b")`
    static IN_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"(?i)\b([A-Za-z0-9_.]+)\s+(!?in~?)\s*\(([^)]+)\)"#).unwrap());
    for cap in IN_RE.captures_iter(&rest) {
        let raw_f = &cap[1];
        if raw_f.eq_ignore_ascii_case("TimeGenerated") {
            continue;
        }
        let neg = cap[2].starts_with('!');
        let mapped = map_or_unmapped(VendorKind::Sentinel, raw_f, class_uid, skill, notes);
        let vals: Vec<String> = split_top_level_commas(&cap[3])
            .into_iter()
            .map(|s| s.trim().trim_matches('"').trim_matches('\'').to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if !vals.is_empty() {
            out.push(build_list_clause(&mapped, &vals, neg));
        }
    }
    let rest = IN_RE.replace_all(&rest, " ");

    // 3. Handle binary KQL operators: ==, !=, =~, !~, has, contains, startswith, endswith, matches regex
    static PRED_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r#"(?i)\b([A-Za-z0-9_.]+)\s*(==|!=|=~|!~|>=|<=|>|<|!contains|contains|!has|has|!startswith|startswith|!endswith|endswith|matches\s+regex)\s*(?:@"([^"]*)"|"([^"]*)"|'([^']*)'|([0-9]+(?:\.[0-9]+)?))"#,
        )
        .unwrap()
    });
    for cap in PRED_RE.captures_iter(&rest) {
        let raw_f = &cap[1];
        if raw_f.eq_ignore_ascii_case("TimeGenerated") {
            continue;
        }
        let op = cap[2].to_ascii_lowercase();
        let val = cap
            .get(3)
            .or_else(|| cap.get(4))
            .or_else(|| cap.get(5))
            .or_else(|| cap.get(6))
            .map(|m| m.as_str())
            .unwrap_or("");
        if raw_f.eq_ignore_ascii_case("EventID") && val == "4625" && class_uid == 3002 {
            out.push("metadata.event_code=\"4625\"".into());
            out.push("status_id=2".into());
            continue;
        }
        let mapped = map_or_unmapped(VendorKind::Sentinel, raw_f, class_uid, skill, notes);
        let clause = match op.as_str() {
            "==" | "=~" => build_comparison_clause(&mapped, "=", val, false),
            "!=" | "!~" => build_comparison_clause(&mapped, "!=", val, false),
            "has" | "contains" => format!("{mapped} CONTAINS {}", quote_npl(val)),
            "!has" | "!contains" => format!("{mapped} NOT CONTAINS {}", quote_npl(val)),
            "startswith" => format!("{mapped} STARTSWITH {}", quote_npl(val)),
            "!startswith" => format!("{mapped} NOT STARTSWITH {}", quote_npl(val)),
            "endswith" => format!("{mapped} ENDSWITH {}", quote_npl(val)),
            "!endswith" => format!("{mapped} NOT ENDSWITH {}", quote_npl(val)),
            s if s.starts_with("matches") => format!("{mapped}=/{}/", val.replace('/', "\\/")),
            other => build_comparison_clause(&mapped, other, val, false),
        };
        out.push(clause);
    }
}

fn translate_kql_summarize(
    body: &str,
    class_uid: u32,
    skill: &NanoDetectionSkill,
) -> (Option<String>, Vec<String>) {
    static BY_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?is)^(.*?)\bby\s+(.+)$").unwrap());
    let (agg_part, by_part) = match BY_RE.captures(body) {
        Some(c) => (
            c.get(1).map(|m| m.as_str().trim()).unwrap_or(""),
            c.get(2).map(|m| m.as_str().trim()),
        ),
        None => (body.trim(), None),
    };

    let mut by_fields = Vec::new();
    let mut bin_pipe: Option<String> = None;
    if let Some(bp) = by_part {
        static KQL_BIN_RE: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"(?i)^bin\s*\(\s*[^,]+,\s*([0-9]+[smhd])\s*\)$").unwrap());
        for part in split_top_level_commas(bp) {
            let t = part.trim();
            if let Some(bcap) = KQL_BIN_RE.captures(t) {
                bin_pipe = Some(format!("| bin span={}", &bcap[1]));
                by_fields.push("time_bucket".to_string());
                continue;
            }
            if t.to_ascii_lowercase().starts_with("bin(") {
                continue;
            }
            let mapped = skill
                .map_vendor_field(VendorKind::Sentinel, t, Some(class_uid))
                .unwrap_or_else(|| t.to_string());
            by_fields.push(mapped);
        }
    }

    // Parse comma-separated KQL summarize aggregations preserving aliases:
    // `FailCount = count()`, `DistinctUsers = dcount(TargetUserName)`, `Hosts = make_set(Computer)`
    let mut agg_exprs = Vec::new();
    let mut aliases = Vec::new();
    static ALIAS_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)^(?:([A-Za-z_][A-Za-z0-9_]*)\s*=\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)$").unwrap());

    for item in split_top_level_commas(agg_part) {
        if let Some(cap) = ALIAS_RE.captures(item.trim()) {
            let alias = cap.get(1).map(|m| m.as_str().to_string());
            let func = cap[2].to_ascii_lowercase();
            let arg = cap[3].trim();
            let mapped_arg = if arg.is_empty() {
                None
            } else {
                Some(
                    skill
                        .map_vendor_field(VendorKind::Sentinel, arg, Some(class_uid))
                        .unwrap_or_else(|| arg.to_string()),
                )
            };
            let npl_agg = match func.as_str() {
                "count" => {
                    if let Some(ref a) = alias {
                        aliases.push(a.clone());
                        format!("count as {a}")
                    } else {
                        aliases.push("count".into());
                        "count".into()
                    }
                }
                "dcount" | "dcountif" => {
                    let f = mapped_arg.unwrap_or_else(|| "user.name".into());
                    let a = alias.unwrap_or_else(|| "count".into());
                    aliases.push(a.clone());
                    format!("dc({f}) as {a}")
                }
                "make_set" | "make_list" => {
                    let f = mapped_arg.unwrap_or_else(|| "device.hostname".into());
                    let a = alias.unwrap_or_else(|| "values_set".into());
                    aliases.push(a.clone());
                    format!("values({f}) as {a}")
                }
                "sum" | "avg" | "min" | "max" => {
                    let f = mapped_arg.unwrap_or_else(|| "count".into());
                    let a = alias.unwrap_or_else(|| format!("{func}_val"));
                    aliases.push(a.clone());
                    format!("{func}({f}) as {a}")
                }
                _ => continue,
            };
            agg_exprs.push(npl_agg);
        }
    }
    if agg_exprs.is_empty() {
        agg_exprs.push("count".into());
        aliases.push("count".into());
    }

    let stats_str = if by_fields.is_empty() {
        format!("| stats {}", agg_exprs.join(", "))
    } else {
        format!("| stats {} by {}", agg_exprs.join(", "), by_fields.join(", "))
    };
    let combined = match bin_pipe {
        Some(bp) => format!("{bp} {stats_str}"),
        None => stats_str,
    };
    (Some(combined), aliases)
}

// ===========================================================================
// 4. Google SecOps / Chronicle YARA-L 2.0 -> OCSF 1.10 nPL
// ===========================================================================

fn translate_yaral(rule: &VendorRule, skill: &NanoDetectionSkill) -> (String, Vec<String>, bool) {
    let mut notes = Vec::new();
    let mut degraded = false;
    let raw = &rule.raw_rule;

    // Extract section slices so `outcome:` assignments never pollute `events:` predicates!
    let events_section = extract_yaral_section(raw, "events").unwrap_or_else(|| raw.to_string());
    let outcome_section = extract_yaral_section(raw, "outcome").unwrap_or_default();
    let condition_section = extract_yaral_section(raw, "condition").unwrap_or_default();

    // Detect multi-event rules (distinct `$var.` prefixes in `events:`) and select
    // the primary event variable so multi-event `$fail` + `$succ` or `$proc` + `$net`
    // rules never emit impossible self-contradictory AND predicates.
    let event_vars = discover_yaral_event_vars(&events_section);
    let primary_var = select_primary_yaral_var(&event_vars, &condition_section);
    if event_vars.len() > 1 {
        notes.push(format!(
            "Multi-event YARA-L correlation ({}) focused on primary event `${}`; review secondary event correlation in nano",
            event_vars.iter().map(|v| format!("${v}")).collect::<Vec<_>>().join(", "),
            primary_var.as_deref().unwrap_or("e")
        ));
        degraded = true;
    }

    // Scope class_uid inference to the primary event's lines when multi-event.
    let primary_events_text = match primary_var.as_deref() {
        Some(pv) if event_vars.len() > 1 => events_section
            .lines()
            .filter(|l| l.contains(&format!("${pv}.")))
            .collect::<Vec<_>>()
            .join("\n"),
        _ => events_section.clone(),
    };
    let class_uid = infer_yaral_class_uid(&primary_events_text);
    let mut clauses = vec![format!("class_uid={class_uid}")];

    // 1. `re.regex($e.path, `pat`)`
    static REGEX_FN_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r#"(?i)re\.regex\s*\(\s*\$([A-Za-z0-9_]+)\.([A-Za-z0-9_.]+)\s*,\s*(?:`([^`]+)`|"([^"]+)")\s*\)"#,
        )
        .unwrap()
    });
    for cap in REGEX_FN_RE.captures_iter(&events_section) {
        if primary_var.as_deref().is_some_and(|pv| pv != &cap[1]) {
            continue;
        }
        let udm = &cap[2];
        let pat = cap.get(3).or_else(|| cap.get(4)).map(|m| m.as_str()).unwrap_or("");
        let mapped = map_or_unmapped(VendorKind::Chronicle, udm, class_uid, skill, &mut notes);
        clauses.push(format!("{mapped}=/{}/", escape_npl_regex_slashes(pat)));
    }

    // 2. `$e.path = /regex/` (properly handles escaped `\/` inside regex!)
    static SLASH_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?i)\$([A-Za-z0-9_]+)\.([A-Za-z0-9_.]+)\s*(=|!=)\s*/((?:[^/\\\n]|\\.)+)/"#)
            .unwrap()
    });
    for cap in SLASH_RE.captures_iter(&events_section) {
        if primary_var.as_deref().is_some_and(|pv| pv != &cap[1]) {
            continue;
        }
        let udm = &cap[2];
        let op = &cap[3];
        let pat = &cap[4];
        let mapped = map_or_unmapped(VendorKind::Chronicle, udm, class_uid, skill, &mut notes);
        let cmp = if op == "!=" { "!=" } else { "=" };
        clauses.push(format!("{mapped}{cmp}/{pat}/"));
    }

    // 3. `$e.path = "val" | 123 | ENUM`
    static EQ_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r#"(?i)\$([A-Za-z0-9_]+)\.([A-Za-z0-9_.]+)\s*(=|!=|>=|<=|>|<)\s*(?:"([^"]*)"|([0-9]+)|([A-Z][A-Z0-9_]+))"#,
        )
        .unwrap()
    });
    for cap in EQ_RE.captures_iter(&events_section) {
        if primary_var.as_deref().is_some_and(|pv| pv != &cap[1]) {
            continue;
        }
        let udm = &cap[2];
        let op = &cap[3];
        if udm.eq_ignore_ascii_case("metadata.event_type") {
            continue;
        }
        let val = cap
            .get(4)
            .or_else(|| cap.get(5))
            .or_else(|| cap.get(6))
            .map(|m| m.as_str())
            .unwrap_or("");
        if udm.eq_ignore_ascii_case("security_result.action") {
            let vl = val.to_ascii_uppercase();
            if vl == "BLOCK" || vl == "FAIL" || vl == "QUARANTINE" {
                clauses.push(if op == "!=" { "disposition_id!=2".into() } else { "disposition_id=2".into() });
                continue;
            } else if vl == "ALLOW" {
                clauses.push(if op == "!=" { "disposition_id!=1".into() } else { "disposition_id=1".into() });
                continue;
            }
        }
        let mapped = map_or_unmapped(VendorKind::Chronicle, udm, class_uid, skill, &mut notes);
        clauses.push(build_comparison_clause(&mapped, op, val, false));
    }

    // 4. Match group-by field (supports both `$ip = $e.principal.ip` and `$e.principal.ip = $ip`)
    let group_field = extract_yaral_match_group_field(&events_section, primary_var.as_deref(), class_uid, skill);

    // 5. Check `outcome: $var = count_distinct($e.field)` + `condition: $var >= N`
    let mut pipe = String::new();
    static OUTCOME_DC_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)\$([A-Za-z0-9_]+)\s*=\s*count_distinct\s*\(\s*\$[A-Za-z0-9_]+\.([A-Za-z0-9_.]+)\s*\)")
            .unwrap()
    });
    if let Some(ocap) = OUTCOME_DC_RE.captures(&outcome_section) {
        let out_var = &ocap[1];
        let dc_udm = &ocap[2];
        let cond_pat = format!(r"(?i)\${}\s*(>=|>)\s*(\d+)", regex::escape(out_var));
        if let Ok(re) = Regex::new(&cond_pat) {
            if let Some(ccap) = re.captures(&condition_section) {
                let dc_field = skill
                    .map_vendor_field(VendorKind::Chronicle, dc_udm, Some(class_uid))
                    .unwrap_or_else(|| "user.name".into());
                pipe = format!(
                    " | stats dc({dc_field}) as {out_var} by {group_field} | where {out_var} {} {}",
                    &ccap[1], &ccap[2]
                );
            }
        }
    }

    // 6. Otherwise check `condition: #e >= N`
    if pipe.is_empty() {
        static COND_CNT_RE: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"(?i)#([A-Za-z0-9_]+)\s*(>=|>)\s*(\d+)").unwrap());
        if let Some(cap) = COND_CNT_RE.captures(&condition_section) {
            pipe = format!(
                " | stats count by {group_field} | where count {} {}",
                &cap[2], &cap[3]
            );
        }
    }

    let query = format!("{}{pipe}", clauses.join(" AND "));
    let has_degraded = degraded || !notes.is_empty();
    (query, notes, has_degraded)
}

fn escape_npl_regex_slashes(pat: &str) -> String {
    // Escape unescaped `/` without double-escaping existing `\/`.
    let mut out = String::with_capacity(pat.len());
    let chars: Vec<char> = pat.chars().collect();
    for (i, &c) in chars.iter().enumerate() {
        if c == '/' && (i == 0 || chars[i - 1] != '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

fn extract_yaral_section(raw: &str, name: &str) -> Option<String> {
    let re = Regex::new(&format!(
        r"(?is)\b{}\s*:\s*(.*?)(?:\b(?:meta|events|match|outcome|condition)\s*:|\}}\s*$|$)",
        regex::escape(name)
    ))
    .ok()?;
    re.captures(raw).map(|c| c[1].trim().to_string())
}

fn discover_yaral_event_vars(events_section: &str) -> Vec<String> {
    static VAR_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\$([A-Za-z_][A-Za-z0-9_]*)\.").unwrap());
    let mut vars = Vec::new();
    for cap in VAR_RE.captures_iter(events_section) {
        let v = cap[1].to_string();
        if !vars.contains(&v) {
            vars.push(v);
        }
    }
    vars
}

fn select_primary_yaral_var(vars: &[String], condition_section: &str) -> Option<String> {
    static COUNT_VAR_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"#([A-Za-z_][A-Za-z0-9_]*)").unwrap());
    if let Some(cap) = COUNT_VAR_RE.captures(condition_section) {
        let v = cap[1].to_string();
        if vars.contains(&v) {
            return Some(v);
        }
    }
    vars.first().cloned()
}

fn extract_yaral_match_group_field(
    events_section: &str,
    primary_var: Option<&str>,
    class_uid: u32,
    skill: &NanoDetectionSkill,
) -> String {
    // Pattern 1: `$ip = $e.principal.ip`
    static BIND_LHS: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\$([A-Za-z0-9_]+)\s*=\s*\$([A-Za-z0-9_]+)\.([A-Za-z0-9_.]+)").unwrap());
    for cap in BIND_LHS.captures_iter(events_section) {
        if primary_var.is_none_or(|pv| pv == &cap[2]) {
            if let Some(f) = skill.map_vendor_field(VendorKind::Chronicle, &cap[3], Some(class_uid)) {
                return f;
            }
        }
    }
    // Pattern 2: `$fail.principal.ip = $ip`
    static BIND_RHS: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\$([A-Za-z0-9_]+)\.([A-Za-z0-9_.]+)\s*=\s*\$([A-Za-z0-9_]+)\b").unwrap());
    for cap in BIND_RHS.captures_iter(events_section) {
        if primary_var.is_none_or(|pv| pv == &cap[1]) {
            if let Some(f) = skill.map_vendor_field(VendorKind::Chronicle, &cap[2], Some(class_uid)) {
                return f;
            }
        }
    }
    if class_uid == 3002 {
        "user.name".into()
    } else {
        "device.hostname".into()
    }
}

fn infer_yaral_class_uid(raw: &str) -> u32 {
    let upper = raw.to_ascii_uppercase();
    if upper.contains("PROCESS_LAUNCH") || upper.contains("PROCESS_OPEN") {
        1007
    } else if upper.contains("USER_CHANGE_PERMISSIONS")
        || upper.contains("USER_CREATION")
        || upper.contains("USER_DELETION")
        || upper.contains("GROUP_MODIFICATION")
    {
        3001
    } else if upper.contains("USER_LOGIN") || upper.contains("USER_LOGOUT") {
        3002
    } else if upper.contains("NETWORK_DNS") {
        4003
    } else if upper.contains("NETWORK_HTTP") {
        4002
    } else if upper.contains("NETWORK_CONNECTION") {
        4001
    } else if upper.contains("FILE_CREATION") || upper.contains("FILE_MODIFICATION") {
        1001
    } else if upper.contains("REGISTRY_") {
        201001
    } else if upper.contains("USER_RESOURCE_") || upper.contains("SERVICE_") {
        6003
    } else {
        infer_class_from_text(raw)
    }
}

// ===========================================================================
// 5. Elastic Security (KQL / Lucene / EQL / ES|QL / Threshold / New Terms)
// ===========================================================================

fn translate_elastic(rule: &VendorRule, skill: &NanoDetectionSkill) -> (String, Vec<String>, bool) {
    let mut notes = Vec::new();
    let mut degraded = false;
    let raw = rule.raw_rule.trim();
    let lang = rule
        .metadata
        .get("language")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    let rule_type = rule
        .metadata
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();

    if rule_type == "new_terms" {
        notes.push("Elastic `new_terms` baseline history window adapted to real-time detection; attach a baseline/allowlist in nano for first-seen suppression".into());
        degraded = true;
    }

    // 5a. ES|QL (`FROM logs-* | WHERE ... | STATS ... BY ... | WHERE ...`)
    if lang == "esql" || rule_type == "esql" || raw.to_ascii_uppercase().starts_with("FROM ") {
        let (q, esql_notes, esql_deg) = translate_elastic_esql(raw, skill);
        notes.extend(esql_notes);
        let has_deg = degraded || esql_deg || !notes.is_empty();
        return (q, notes, has_deg);
    }

    // 5b. EQL (single-event `process where ...` or `sequence by ... [step1] [step2]`)
    static EQL_START_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)^(?:process|file|registry|network|dns|authentication|any)\s+where\b")
            .unwrap()
    });
    if lang == "eql"
        || rule_type == "eql"
        || raw.to_ascii_lowercase().starts_with("sequence ")
        || EQL_START_RE.is_match(raw)
    {
        let (q, eql_notes, eql_deg) = translate_elastic_eql(raw, skill);
        notes.extend(eql_notes);
        let has_deg = degraded || eql_deg || !notes.is_empty();
        return (q, notes, has_deg);
    }

    // 5c. KQL (kuery) or Lucene (+field:val -field:val OR)
    let class_uid = infer_elastic_class_uid(raw);
    let mut clauses = vec![format!("class_uid={class_uid}")];

    // Top-level OR disjunction (e.g. Lucene `dns.question.name:*.onion OR dns.question.name:*.bit`)
    let or_branches = split_top_level_or(raw);
    if or_branches.len() > 1 {
        let mut rendered = Vec::new();
        for branch in &or_branches {
            let mut sub = Vec::new();
            extract_elastic_kql_lucene_predicates(branch, class_uid, skill, &mut sub, &mut notes);
            if !sub.is_empty() {
                rendered.push(if sub.len() == 1 {
                    sub[0].clone()
                } else {
                    format!("({})", sub.join(" AND "))
                });
            }
        }
        if !rendered.is_empty() {
            clauses.push(format!("({})", rendered.join(" OR ")));
        }
    } else {
        extract_elastic_kql_lucene_predicates(raw, class_uid, skill, &mut clauses, &mut notes);
    }

    let mut query = clauses.join(" AND ");

    // 5d. Threshold & Cardinality metadata
    if let Some(thresh) = rule.metadata.get("threshold").and_then(Value::as_object) {
        let gb = thresh
            .get("field")
            .and_then(|f| {
                f.as_array()
                    .and_then(|a| a.first().and_then(Value::as_str))
                    .or_else(|| f.as_str())
            })
            .and_then(|f| skill.map_vendor_field(VendorKind::Elastic, f, Some(class_uid)))
            .unwrap_or_else(|| "src_endpoint.ip".into());

        if let Some(card) = thresh
            .get("cardinality")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .and_then(Value::as_object)
        {
            let card_field = card
                .get("field")
                .and_then(Value::as_str)
                .and_then(|f| skill.map_vendor_field(VendorKind::Elastic, f, Some(class_uid)))
                .unwrap_or_else(|| "user.name".into());
            let card_val = card.get("value").and_then(Value::as_i64).unwrap_or(5);
            query.push_str(&format!(
                " | stats dc({card_field}) as cardinality_count by {gb} | where cardinality_count >= {card_val}"
            ));
        } else if let Some(val) = thresh.get("value").and_then(Value::as_i64) {
            query.push_str(&format!(" | stats count by {gb} | where count >= {val}"));
        }
    }

    let has_degraded = degraded || !notes.is_empty();
    (query, notes, has_degraded)
}

fn infer_elastic_class_uid(raw: &str) -> u32 {
    let lower = raw.to_ascii_lowercase();
    if lower.contains("event.category: \"file\"") || lower.contains("event.category:\"file\"") {
        return 1001;
    }
    if lower.contains("okta.system") || lower.contains("user.mfa") || lower.contains("user.session") {
        return 3002;
    }
    if lower.contains("aws.cloudtrail") {
        return 6003;
    }
    infer_class_from_text(raw)
}

fn extract_elastic_kql_lucene_predicates(
    raw: &str,
    class_uid: u32,
    skill: &NanoDetectionSkill,
    clauses: &mut Vec<String>,
    notes: &mut Vec<String>,
) {
    // 1. Parenthesized list: `[not |-|+]field : ("a" or "b")`
    static KQL_LIST_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?i)(not\s+|-|\+)?([A-Za-z0-9_.]+)\s*:\s*\(([^)]+)\)"#).unwrap()
    });
    for cap in KQL_LIST_RE.captures_iter(raw) {
        let prefix = cap.get(1).map(|m| m.as_str().trim().to_ascii_lowercase()).unwrap_or_default();
        let neg = prefix == "not" || prefix == "-";
        let raw_f = &cap[2];
        if is_elastic_routing_field(raw_f) {
            continue;
        }
        let mapped = map_or_unmapped(VendorKind::Elastic, raw_f, class_uid, skill, notes);
        static OR_SPLIT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\s+or\s+").unwrap());
        let vals: Vec<String> = OR_SPLIT
            .split(&cap[3])
            .map(|s| s.trim().trim_matches('"').trim_matches('\'').to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if !vals.is_empty() {
            clauses.push(build_list_clause(&mapped, &vals, neg));
        }
    }
    let rest = KQL_LIST_RE.replace_all(raw, " ");

    // 2. Single key:value (supports Lucene `+field:val` and `-field:val` and KQL `not field: "val"`)
    static KV_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r#"(?i)(not\s+|-|\+)?([A-Za-z0-9_.]+)\s*:\s*(?:"([^"]*)"|'([^']*)'|([^\s()]+))"#,
        )
        .unwrap()
    });
    for cap in KV_RE.captures_iter(&rest) {
        let prefix = cap.get(1).map(|m| m.as_str().trim().to_ascii_lowercase()).unwrap_or_default();
        let neg = prefix == "not" || prefix == "-";
        let raw_f = &cap[2];
        if is_elastic_routing_field(raw_f) {
            continue;
        }
        let val = cap
            .get(3)
            .or_else(|| cap.get(4))
            .or_else(|| cap.get(5))
            .map(|m| m.as_str())
            .unwrap_or("");
        if raw_f.eq_ignore_ascii_case("event.outcome") && class_uid == 3002 {
            if val.eq_ignore_ascii_case("failure") {
                clauses.push(if neg { "status_id!=2".into() } else { "status_id=2".into() });
                continue;
            } else if val.eq_ignore_ascii_case("success") {
                clauses.push(if neg { "status_id!=1".into() } else { "status_id=1".into() });
                continue;
            }
        }
        let mapped = map_or_unmapped(VendorKind::Elastic, raw_f, class_uid, skill, notes);
        clauses.push(build_comparison_clause(&mapped, "=", val, neg));
    }
}

fn is_elastic_routing_field(field: &str) -> bool {
    matches!(
        field.to_ascii_lowercase().as_str(),
        "event.category" | "event.type" | "event.dataset" | "event.module" | "host.os.type"
    )
}

fn translate_elastic_eql(raw: &str, skill: &NanoDetectionSkill) -> (String, Vec<String>, bool) {
    let mut notes = Vec::new();
    let mut degraded = false;

    // For EQL `sequence by ... [step1] [step2]`, extract the terminal highest-signal
    // step so we never emit self-contradictory predicates from two sequential events.
    let target_clause = if raw.to_ascii_lowercase().trim_start().starts_with("sequence ") {
        notes.push("Elastic EQL multi-step `sequence` focused on terminal high-signal stage; review temporal join window in nano".into());
        degraded = true;
        static STEP_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\[([^\]]+)\]").unwrap());
        let steps: Vec<String> = STEP_RE
            .captures_iter(raw)
            .map(|c| c[1].trim().to_string())
            .collect();
        steps.last().cloned().unwrap_or_else(|| raw.to_string())
    } else {
        raw.to_string()
    };

    let lower_target = target_clause.trim().to_ascii_lowercase();
    let class_uid = if lower_target.starts_with("process ") {
        1007
    } else if lower_target.starts_with("file ") {
        1001
    } else if lower_target.starts_with("registry ") {
        201001
    } else if lower_target.starts_with("network ") {
        4001
    } else if lower_target.starts_with("dns ") {
        4003
    } else if lower_target.starts_with("authentication ") {
        3002
    } else {
        infer_class_from_text(&target_clause)
    };

    let body = target_clause
        .split_once(" where ")
        .or_else(|| target_clause.split_once(" WHERE "))
        .map(|(_, b)| b)
        .unwrap_or(&target_clause);

    let mut clauses = vec![format!("class_uid={class_uid}")];

    // 1. EQL `in (...)` and `: (...)` lists
    static EQL_LIST_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?i)(not\s+)?([A-Za-z0-9_.]+)\s+(?:in\s*|:\s*)\(([^)]+)\)"#).unwrap()
    });
    for cap in EQL_LIST_RE.captures_iter(body) {
        let neg = cap.get(1).is_some();
        let raw_f = &cap[2];
        if is_elastic_routing_field(raw_f) {
            continue;
        }
        let mapped = map_or_unmapped(VendorKind::Elastic, raw_f, class_uid, skill, &mut notes);
        let vals: Vec<String> = split_top_level_commas(&cap[3])
            .into_iter()
            .map(|s| s.trim().trim_matches('"').trim_matches('\'').to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if !vals.is_empty() {
            clauses.push(build_list_clause(&mapped, &vals, neg));
        }
    }
    let rest = EQL_LIST_RE.replace_all(body, " ");

    // 2. Binary EQL comparisons: `==`, `!=`, `:`, `>=`, `<=`, `>`, `<`
    static EQL_KV_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r#"(?i)(not\s+)?([A-Za-z0-9_.]+)\s*(==|!=|>=|<=|>|<|:)\s*(?:"([^"]*)"|'([^']*)'|([0-9]+))"#,
        )
        .unwrap()
    });
    for cap in EQL_KV_RE.captures_iter(&rest) {
        let neg = cap.get(1).is_some();
        let raw_f = &cap[2];
        if is_elastic_routing_field(raw_f) {
            continue;
        }
        let op = match &cap[3] {
            "==" | ":" => "=",
            other => other,
        };
        let val = cap
            .get(4)
            .or_else(|| cap.get(5))
            .or_else(|| cap.get(6))
            .map(|m| m.as_str())
            .unwrap_or("");
        if raw_f.eq_ignore_ascii_case("event.outcome") && class_uid == 3002 {
            if val.eq_ignore_ascii_case("failure") {
                clauses.push(if neg || op == "!=" { "status_id!=2".into() } else { "status_id=2".into() });
                continue;
            } else if val.eq_ignore_ascii_case("success") {
                clauses.push(if neg || op == "!=" { "status_id!=1".into() } else { "status_id=1".into() });
                continue;
            }
        }
        let mapped = map_or_unmapped(VendorKind::Elastic, raw_f, class_uid, skill, &mut notes);
        clauses.push(build_comparison_clause(&mapped, op, val, neg));
    }

    let has_degraded = degraded || !notes.is_empty();
    (clauses.join(" AND "), notes, has_degraded)
}

fn translate_elastic_esql(raw: &str, skill: &NanoDetectionSkill) -> (String, Vec<String>, bool) {
    let mut notes = Vec::new();
    let stages = split_pipes_outside_quotes(raw);
    let class_uid = infer_class_from_text(raw);
    let mut clauses = vec![format!("class_uid={class_uid}")];
    let mut pipes = Vec::new();
    let mut stats_aliases: Vec<String> = Vec::new();

    for stage in stages.iter().skip(1) {
        let sl = stage.to_ascii_lowercase();
        if sl.starts_with("where ") {
            let cond = stage[6..].trim();
            let cl = cond.to_ascii_lowercase();
            let is_post_stats = !stats_aliases.is_empty()
                && stats_aliases.iter().any(|a| cl.contains(&a.to_ascii_lowercase()));
            if is_post_stats {
                pipes.push(format!("| where {}", cond.replace("==", "=")));
                continue;
            }
            // Parse ES|QL WHERE predicates (`==`, `!=`, `>=`, `<=`, `>`, `<`, `LIKE`).
            static ESQL_PRED_RE: LazyLock<Regex> = LazyLock::new(|| {
                Regex::new(
                    r#"(?i)(not\s+)?([A-Za-z0-9_.]+)\s*(==|!=|>=|<=|>|<|LIKE)\s*(?:"([^"]*)"|'([^']*)'|([0-9]+(?:\.[0-9]+)?))"#,
                )
                .unwrap()
            });
            for cap in ESQL_PRED_RE.captures_iter(cond) {
                let neg = cap.get(1).is_some();
                let raw_f = &cap[2];
                let op_raw = cap[3].to_ascii_uppercase();
                let val = cap
                    .get(4)
                    .or_else(|| cap.get(5))
                    .or_else(|| cap.get(6))
                    .map(|m| m.as_str())
                    .unwrap_or("");
                if raw_f.eq_ignore_ascii_case("event.outcome") && class_uid == 3002 {
                    if val.eq_ignore_ascii_case("failure") {
                        clauses.push(if neg || op_raw == "!=" { "status_id!=2".into() } else { "status_id=2".into() });
                        continue;
                    } else if val.eq_ignore_ascii_case("success") {
                        clauses.push(if neg || op_raw == "!=" { "status_id!=1".into() } else { "status_id=1".into() });
                        continue;
                    }
                }
                let mapped = map_or_unmapped(VendorKind::Elastic, raw_f, class_uid, skill, &mut notes);
                if op_raw == "LIKE" {
                    clauses.push(build_comparison_clause(&mapped, "=", val, neg));
                } else {
                    let op = if op_raw == "==" { "=" } else { op_raw.as_str() };
                    clauses.push(build_comparison_clause(&mapped, op, val, neg));
                }
            }
        } else if sl.starts_with("stats ") {
            // `STATS fail_cnt = COUNT(*) BY source.ip`
            static ESQL_STATS_RE: LazyLock<Regex> = LazyLock::new(|| {
                Regex::new(
                    r"(?i)^stats\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(COUNT|COUNT_DISTINCT)\s*\(([^)]*)\)(?:\s+by\s+(.+))?$",
                )
                .unwrap()
            });
            if let Some(cap) = ESQL_STATS_RE.captures(stage.trim()) {
                let alias = cap[1].to_string();
                let func = cap[2].to_ascii_uppercase();
                let arg = cap[3].trim();
                let agg = if func == "COUNT_DISTINCT" {
                    let f = skill
                        .map_vendor_field(VendorKind::Elastic, arg, Some(class_uid))
                        .unwrap_or_else(|| arg.to_string());
                    format!("dc({f}) as {alias}")
                } else {
                    format!("count as {alias}")
                };
                stats_aliases.push(alias);
                let by_clause = cap
                    .get(4)
                    .map(|m| {
                        let cols: Vec<String> = split_top_level_commas(m.as_str())
                            .into_iter()
                            .map(|c| {
                                skill
                                    .map_vendor_field(VendorKind::Elastic, c.trim(), Some(class_uid))
                                    .unwrap_or_else(|| c.trim().to_string())
                            })
                            .collect();
                        format!(" by {}", cols.join(", "))
                    })
                    .unwrap_or_default();
                pipes.push(format!("| stats {agg}{by_clause}"));
            }
        }
    }

    let mut q = clauses.join(" AND ");
    for p in pipes {
        q.push(' ');
        q.push_str(&p);
    }
    let degraded = !notes.is_empty();
    (q, notes, degraded)
}

// ===========================================================================
// 6. Wazuh XML / Manager JSON -> OCSF 1.10 nPL
// ===========================================================================

fn translate_wazuh(rule: &VendorRule, skill: &NanoDetectionSkill) -> (String, Vec<String>, bool) {
    let mut notes = Vec::new();
    let mut degraded = false;
    let raw = &rule.raw_rule;
    let class_uid = infer_wazuh_class_uid(&rule.name, raw);
    let mut clauses = vec![format!("class_uid={class_uid}")];

    // Check `<if_sid>` in metadata OR directly in raw XML.
    static IF_SID_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?is)<if_sid>([^<]+)</if_sid>").unwrap());
    let if_sid = rule
        .metadata
        .get("if_sid")
        .and_then(Value::as_str)
        .map(String::from)
        .or_else(|| IF_SID_RE.captures(raw).map(|c| c[1].trim().to_string()));
    if let Some(sid) = if_sid {
        notes.push(format!(
            "Wazuh parent rule dependency `<if_sid>{sid}</if_sid>` flattened into standalone OCSF 1.10 predicates"
        ));
        degraded = true;
    }

    // Extract `<field name="..." [negate="yes"]>pat</field>` from metadata OR raw XML.
    let mut extracted_fields: Vec<(String, String, bool)> = Vec::new();
    if let Some(fields) = rule.metadata.get("fields").and_then(Value::as_array) {
        for f in fields {
            if let (Some(name), Some(pat)) = (
                f.get("name").and_then(Value::as_str),
                f.get("pattern").and_then(Value::as_str),
            ) {
                let neg = f.get("negate").and_then(Value::as_bool).unwrap_or(false);
                extracted_fields.push((name.to_string(), pat.to_string(), neg));
            }
        }
    }
    if extracted_fields.is_empty() {
        static XML_FIELD_RE: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r#"(?is)<field\s+([^>]+)>([^<]+)</field>"#).unwrap()
        });
        static ATTR_NAME_RE: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r#"(?i)name\s*=\s*"([^"]+)""#).unwrap());
        static ATTR_NEG_RE: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r#"(?i)negate\s*=\s*"yes""#).unwrap());
        for cap in XML_FIELD_RE.captures_iter(raw) {
            let attrs = &cap[1];
            let pat = cap[2].trim();
            if let Some(ncap) = ATTR_NAME_RE.captures(attrs) {
                let neg = ATTR_NEG_RE.is_match(attrs);
                extracted_fields.push((ncap[1].to_string(), pat.to_string(), neg));
            }
        }
    }

    for (name, pat, neg) in extracted_fields {
        let mapped = map_or_unmapped(VendorKind::Wazuh, &name, class_uid, skill, &mut notes);
        // Unwrap exact-anchor numeric/string patterns like `^4625$` or `^10$`!
        if let Some(exact) = pat.strip_prefix('^').and_then(|s| s.strip_suffix('$')) {
            if !exact.chars().any(|c| matches!(c, '.' | '*' | '+' | '?' | '[' | '(' | '|' | '\\')) {
                clauses.push(build_comparison_clause(&mapped, "=", exact, neg));
                continue;
            }
        }
        if looks_like_regex(&pat) {
            let cmp = if neg { "!=" } else { "=" };
            clauses.push(format!("{mapped}{cmp}/{}/", escape_npl_regex_slashes(&pat)));
        } else {
            let cmp = if neg { "NOT CONTAINS" } else { "CONTAINS" };
            clauses.push(format!("{mapped} {cmp} {}", quote_npl(&pat)));
        }
    }

    // Extract `<match>` from metadata OR raw XML.
    let mut matches_list: Vec<String> = rule
        .metadata
        .get("matches")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect())
        .unwrap_or_default();
    if matches_list.is_empty() {
        static XML_MATCH_RE: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"(?is)<match[^>]*>([^<]+)</match>").unwrap());
        for cap in XML_MATCH_RE.captures_iter(raw) {
            let m = cap[1].trim();
            if !m.is_empty() {
                matches_list.push(m.to_string());
            }
        }
    }
    for m in matches_list {
        clauses.push(format!("message CONTAINS {}", quote_npl(&m)));
    }

    // Extract `<regex>` from metadata OR raw XML.
    let mut regex_list: Vec<String> = rule
        .metadata
        .get("regexes")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect())
        .unwrap_or_default();
    if regex_list.is_empty() {
        static XML_REGEX_RE: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"(?is)<regex[^>]*>([^<]+)</regex>").unwrap());
        for cap in XML_REGEX_RE.captures_iter(raw) {
            let r = cap[1].trim();
            if !r.is_empty() {
                regex_list.push(r.to_string());
            }
        }
    }
    for r in regex_list {
        clauses.push(format!("message=/{}/", escape_npl_regex_slashes(&r)));
    }

    // Fallback for Wazuh Manager JSON rules with `details`.
    if clauses.len() == 1 {
        if let Some(details) = rule.metadata.get("details").and_then(Value::as_object) {
            for (k, v) in details {
                if let Some(s) = v.as_str().filter(|s| !s.is_empty()) {
                    if k == "match" || k == "regex" {
                        clauses.push(format!("message CONTAINS {}", quote_npl(s)));
                    } else if let Some(mapped) = skill.map_vendor_field(VendorKind::Wazuh, k, Some(class_uid)) {
                        clauses.push(format!("{mapped} CONTAINS {}", quote_npl(s)));
                    }
                }
            }
        }
    }
    if clauses.len() == 1 {
        clauses.push(format!("metadata.event_code={}", quote_npl(&rule.vendor_rule_id)));
    }

    let mut query = clauses.join(" AND ");

    // Extract `frequency="N"` and `<same_source_ip/>` from metadata OR raw XML.
    static XML_FREQ_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"(?i)\bfrequency\s*=\s*"(\d+)""#).unwrap());
    let freq = rule
        .metadata
        .get("frequency")
        .and_then(Value::as_u64)
        .or_else(|| XML_FREQ_RE.captures(raw).and_then(|c| c[1].parse::<u64>().ok()));
    if let Some(f) = freq.filter(|&f| f > 1) {
        let same_src_ip = rule
            .metadata
            .get("same_source_ip")
            .and_then(Value::as_bool)
            .unwrap_or_else(|| raw.to_ascii_lowercase().contains("<same_source_ip"));
        let group = if same_src_ip {
            "src_endpoint.ip"
        } else {
            "device.hostname"
        };
        query.push_str(&format!(" | stats count by {group} | where count >= {f}"));
    }

    let has_degraded = degraded || !notes.is_empty();
    (query, notes, has_degraded)
}

fn infer_wazuh_class_uid(name: &str, raw: &str) -> u32 {
    let combined = format!("{name} {raw}");
    let lower = combined.to_ascii_lowercase();
    if lower.contains("sysmon_event1") || lower.contains("win.eventdata.commandline") || lower.contains("win.eventdata.image") {
        return 1007;
    }
    if lower.contains("syscheck") {
        return 1001;
    }
    if lower.contains("<if_group>web</if_group>") || lower.contains("name=\"url\"") {
        return 4002;
    }
    if lower.contains("<if_group>dns</if_group>") {
        return 4003;
    }
    infer_class_from_text(&combined)
}

// ===========================================================================
// 7. Datadog Cloud SIEM -> OCSF 1.10 nPL
// ===========================================================================

fn translate_datadog(rule: &VendorRule, skill: &NanoDetectionSkill) -> (String, Vec<String>, bool) {
    let mut notes = Vec::new();
    let mut degraded = false;
    let raw = rule.raw_rule.trim();
    let class_uid = infer_class_from_text(raw);
    let mut clauses = vec![format!("class_uid={class_uid}")];

    if let Some(dm) = rule.metadata.pointer("/options/detectionMethod").and_then(Value::as_str) {
        if dm == "impossible_travel" || dm == "new_value" {
            notes.push(format!(
                "Datadog `{dm}` detection method adapted to OCSF 1.10 threshold/distinct-IP analytics; attach GeoIP/baseline enrichment as needed"
            ));
            degraded = true;
        }
    }

    // 1. `@field:(A OR B)` list syntax
    static DD_LIST_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)(-?)([@A-Za-z0-9_.]+):\(([^)]+)\)").unwrap());
    for cap in DD_LIST_RE.captures_iter(raw) {
        let neg = &cap[1] == "-";
        let raw_f = &cap[2];
        if raw_f.eq_ignore_ascii_case("source") || raw_f.eq_ignore_ascii_case("env") {
            continue;
        }
        let mapped = map_or_unmapped(VendorKind::Datadog, raw_f, class_uid, skill, &mut notes);
        static OR_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\s+or\s+").unwrap());
        let vals: Vec<String> = OR_RE
            .split(&cap[3])
            .map(|s| s.trim().trim_matches('"').trim_matches('\'').to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if !vals.is_empty() {
            clauses.push(build_list_clause(&mapped, &vals, neg));
        }
    }
    let rest = DD_LIST_RE.replace_all(raw, " ");

    // 2. Single `@field:val` / `-@field:val`
    static KV_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"(?i)(-?)([@A-Za-z0-9_.]+):(?:"([^"]*)"|([^\s()]+))"#).unwrap());
    for cap in KV_RE.captures_iter(&rest) {
        let neg = &cap[1] == "-";
        let raw_f = &cap[2];
        let val = cap.get(3).or_else(|| cap.get(4)).map(|m| m.as_str()).unwrap_or("");
        if raw_f.eq_ignore_ascii_case("source") || raw_f.eq_ignore_ascii_case("env") {
            continue;
        }
        if raw_f.eq_ignore_ascii_case("@evt.outcome") && class_uid == 3002 {
            if val.eq_ignore_ascii_case("failure") {
                clauses.push(if neg { "status_id!=2".into() } else { "status_id=2".into() });
                continue;
            } else if val.eq_ignore_ascii_case("success") {
                clauses.push(if neg { "status_id!=1".into() } else { "status_id=1".into() });
                continue;
            }
        }
        let mapped = map_or_unmapped(VendorKind::Datadog, raw_f, class_uid, skill, &mut notes);
        clauses.push(build_comparison_clause(&mapped, "=", val, neg));
    }

    let mut query = clauses.join(" AND ");

    // 3. Datadog threshold / cardinality from `cases[0].condition` (`a > 3`, `a >= 5`)
    if let Some(cond) = rule.metadata.pointer("/cases/0/condition").and_then(Value::as_str) {
        static COND_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)[a-z]\s*(>=|>)\s*(\d+)").unwrap());
        if let Some(cap) = COND_RE.captures(cond) {
            let op = &cap[1];
            let thresh: i64 = cap[2].parse().unwrap_or(0);
            let is_nontrivial_thresh = (op == ">" && thresh >= 1) || (op == ">=" && thresh >= 2);
            if is_nontrivial_thresh {
                let gb = rule
                    .metadata
                    .pointer("/queries/0/groupByFields/0")
                    .and_then(Value::as_str)
                    .and_then(|f| skill.map_vendor_field(VendorKind::Datadog, f, Some(class_uid)))
                    .unwrap_or_else(|| "src_endpoint.ip".into());
                let distinct_f = rule
                    .metadata
                    .pointer("/queries/0/distinctFields/0")
                    .and_then(Value::as_str)
                    .and_then(|f| skill.map_vendor_field(VendorKind::Datadog, f, Some(class_uid)));
                if let Some(df) = distinct_f {
                    query.push_str(&format!(
                        " | stats dc({df}) as distinct_count by {gb} | where distinct_count {op} {thresh}"
                    ));
                } else {
                    query.push_str(&format!(" | stats count by {gb} | where count {op} {thresh}"));
                }
            }
        }
    }

    let has_degraded = degraded || !notes.is_empty();
    (query, notes, has_degraded)
}

// ===========================================================================
// 8. Sumo Logic Cloud SIEM -> OCSF 1.10 nPL
// ===========================================================================

fn translate_sumo(rule: &VendorRule, skill: &NanoDetectionSkill) -> (String, Vec<String>, bool) {
    let mut notes = Vec::new();
    let mut degraded = false;
    let raw = rule.raw_rule.trim();
    let class_uid = infer_class_from_text(raw);
    let mut clauses = vec![format!("class_uid={class_uid}")];

    if rule
        .metadata
        .get("ruleType")
        .and_then(Value::as_str)
        .is_some_and(|t| t.eq_ignore_ascii_case("chain"))
    {
        notes.push("Sumo Logic CSE `chain` rule adapted to OCSF 1.10 predicates; review multi-stage chain ordering in nano".into());
        degraded = true;
    }

    static KV_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r#"(?i)(not\s+)?([A-Za-z0-9_.]+)\s*(=|!=|>=|<=|>|<|ILIKE|LIKE)\s*(?:"([^"]*)"|'([^']*)'|([0-9]+|true|false))"#,
        )
        .unwrap()
    });
    for cap in KV_RE.captures_iter(raw) {
        let neg = cap.get(1).is_some();
        let raw_f = &cap[2];
        let op = cap[3].to_ascii_uppercase();
        let val = cap
            .get(4)
            .or_else(|| cap.get(5))
            .or_else(|| cap.get(6))
            .map(|m| m.as_str())
            .unwrap_or("");
        if raw_f.eq_ignore_ascii_case("success") && class_uid == 3002 {
            let is_true = val.eq_ignore_ascii_case("true");
            let fail = !is_true ^ neg ^ (op == "!=");
            clauses.push(if fail { "status_id=2".into() } else { "status_id=1".into() });
            continue;
        }
        let mapped = map_or_unmapped(VendorKind::SumoLogic, raw_f, class_uid, skill, &mut notes);
        if op == "LIKE" || op == "ILIKE" {
            clauses.push(build_sql_like_clause(&mapped, val, neg));
        } else {
            clauses.push(build_comparison_clause(&mapped, &op, val, neg));
        }
    }

    let mut query = clauses.join(" AND ");
    let gb = rule
        .metadata
        .pointer("/groupByFields/0")
        .and_then(Value::as_str)
        .and_then(|f| skill.map_vendor_field(VendorKind::SumoLogic, f, Some(class_uid)))
        .unwrap_or_else(|| "src_endpoint.ip".into());

    // Handle Sumo CSE `aggregationFunctions` (`count_distinct`) + `triggerCondition`
    if let Some(agg_fn) = rule
        .metadata
        .pointer("/aggregationFunctions/0")
        .and_then(Value::as_object)
    {
        let alias = agg_fn
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("agg_count");
        let func = agg_fn
            .get("function")
            .and_then(Value::as_str)
            .unwrap_or("count")
            .to_ascii_lowercase();
        let arg = agg_fn
            .get("arguments")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .and_then(Value::as_str)
            .and_then(|f| skill.map_vendor_field(VendorKind::SumoLogic, f, Some(class_uid)));
        let trigger = rule
            .metadata
            .get("triggerCondition")
            .and_then(Value::as_str)
            .unwrap_or("");
        let agg_expr = if func == "count_distinct" {
            format!("dc({}) as {alias}", arg.unwrap_or_else(|| "user.name".into()))
        } else {
            format!("count as {alias}")
        };
        let where_tail = if trigger.is_empty() {
            format!("{alias} >= 2")
        } else {
            trigger.replace("==", "=")
        };
        query.push_str(&format!(" | stats {agg_expr} by {gb} | where {where_tail}"));
    } else if let Some(limit) = rule.metadata.get("limit").and_then(Value::as_i64) {
        if limit > 1 {
            query.push_str(&format!(" | stats count by {gb} | where count >= {limit}"));
        }
    }

    let has_degraded = degraded || !notes.is_empty();
    (query, notes, has_degraded)
}

// ===========================================================================
// 9. IBM QRadar AQL -> OCSF 1.10 nPL
// ===========================================================================

fn translate_qradar_aql(rule: &VendorRule, skill: &NanoDetectionSkill) -> (String, Vec<String>, bool) {
    let mut notes = Vec::new();
    let raw = rule.raw_rule.trim();
    let class_uid = infer_class_from_text(raw);
    let mut clauses = vec![format!("class_uid={class_uid}")];

    static WHERE_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?is)\bWHERE\s+(.+?)(?:\bGROUP\s+BY\b|\bORDER\s+BY\b|\bLAST\b|$)").unwrap()
    });
    let where_part = WHERE_RE
        .captures(raw)
        .map(|c| c[1].to_string())
        .unwrap_or_else(|| raw.to_string());

    // 1. AQL `IN (...)` / `NOT IN (...)`
    static AQL_IN_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?i)(NOT\s+)?(?:"([^"]+)"|([A-Za-z0-9_.]+))\s+(NOT\s+)?IN\s*\(([^)]+)\)"#)
            .unwrap()
    });
    for cap in AQL_IN_RE.captures_iter(&where_part) {
        let neg = cap.get(1).is_some() || cap.get(4).is_some();
        let raw_f = cap.get(2).or_else(|| cap.get(3)).map(|m| m.as_str()).unwrap_or("");
        let mapped = map_or_unmapped(VendorKind::Qradar, raw_f, class_uid, skill, &mut notes);
        let vals: Vec<String> = split_top_level_commas(&cap[5])
            .into_iter()
            .map(|s| s.trim().trim_matches('\'').trim_matches('"').to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if !vals.is_empty() {
            clauses.push(build_list_clause(&mapped, &vals, neg));
        }
    }
    let rest = AQL_IN_RE.replace_all(&where_part, " ");

    // 2. AQL binary comparisons (`=`, `!=`, `ILIKE`, `LIKE`, `>=`, `<=`, `>`, `<`)
    static KV_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r#"(?i)(NOT\s+)?(?:"([^"]+)"|([A-Za-z0-9_.]+))\s*(=|!=|ILIKE|LIKE|>=|<=|>|<)\s*(?:'([^']*)'|"([^"]*)"|([0-9]+))"#,
        )
        .unwrap()
    });
    for cap in KV_RE.captures_iter(&rest) {
        let neg = cap.get(1).is_some();
        let raw_f = cap.get(2).or_else(|| cap.get(3)).map(|m| m.as_str()).unwrap_or("");
        let op = cap[4].to_ascii_uppercase();
        let val = cap
            .get(5)
            .or_else(|| cap.get(6))
            .or_else(|| cap.get(7))
            .map(|m| m.as_str())
            .unwrap_or("");
        let mapped = map_or_unmapped(VendorKind::Qradar, raw_f, class_uid, skill, &mut notes);
        if op == "ILIKE" || op == "LIKE" {
            clauses.push(build_sql_like_clause(&mapped, val, neg));
        } else {
            clauses.push(build_comparison_clause(&mapped, &op, val, neg));
        }
    }

    let mut query = clauses.join(" AND ");
    static GROUP_BY_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"(?i)GROUP\s+BY\s+(?:"([^"]+)"|([A-Za-z0-9_.]+))"#).unwrap());
    let gb = GROUP_BY_RE
        .captures(raw)
        .and_then(|c| {
            let col = c.get(1).or_else(|| c.get(2)).map(|m| m.as_str()).unwrap_or("");
            skill.map_vendor_field(VendorKind::Qradar, col, Some(class_uid))
        })
        .unwrap_or_else(|| "src_endpoint.ip".into());

    // Handle `HAVING UNIQUECOUNT(col) >= N` OR `HAVING COUNT(*) >= N`
    static HAVING_UNIQ_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?i)HAVING\s+UNIQUECOUNT\s*\(\s*(?:"([^"]+)"|([A-Za-z0-9_.]+))\s*\)\s*(>=|>)\s*(\d+)"#).unwrap()
    });
    static HAVING_CNT_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)HAVING\s+COUNT\s*\([^)]*\)\s*(>=|>)\s*(\d+)").unwrap());
    if let Some(ucap) = HAVING_UNIQ_RE.captures(raw) {
        let raw_col = ucap.get(1).or_else(|| ucap.get(2)).map(|m| m.as_str()).unwrap_or("");
        let dc_col = skill
            .map_vendor_field(VendorKind::Qradar, raw_col, Some(class_uid))
            .unwrap_or_else(|| "user.name".into());
        query.push_str(&format!(
            " | stats dc({dc_col}) as uniq_count by {gb} | where uniq_count {} {}",
            &ucap[3], &ucap[4]
        ));
    } else if let Some(having) = HAVING_CNT_RE.captures(raw) {
        query.push_str(&format!(
            " | stats count by {gb} | where count {} {}",
            &having[1], &having[2]
        ));
    }

    let degraded = !notes.is_empty();
    (query, notes, degraded)
}

// ===========================================================================
// Shared OCSF Class Inference & Clause Formatting Helpers
// ===========================================================================

pub(crate) fn infer_class_from_text(text: &str) -> u32 {
    let lower = text.to_ascii_lowercase();

    // 1. High-specificity Registry (201001) — must precede generic `sysmon`.
    if lower.contains("targetobject")
        || lower.contains("registry.path")
        || lower.contains("registrykey")
        || lower.contains("deviceregistryevents")
        || lower.contains("eventcode=13")
        || lower.contains("eventcode=12")
        || lower.contains("eventcode=14")
    {
        return 201001;
    }

    // 2. High-specificity File Activity (1001) — must precede generic `sysmon`.
    if lower.contains("targetfilename")
        || lower.contains("syscheck")
        || lower.contains("file.path")
        || lower.contains("file_path")
        || lower.contains("devicefileevents")
        || lower.contains("eventcode=11")
    {
        return 1001;
    }

    // 3. High-specificity Account Change / Audit Log Clear (3001).
    if ["4720", "4722", "4723", "4724", "4725", "4726", "4728", "4732", "4738", "4756", "1102"]
        .iter()
        .any(|id| lower.contains(id))
    {
        return 3001;
    }

    // 4. High-specificity Cloud / API Activity (6003).
    if lower.contains("cloudtrail")
        || lower.contains("eventname")
        || lower.contains("api.operation")
        || lower.contains("deletetrail")
        || lower.contains("stoplogging")
        || lower.contains("createaccesskey")
        || lower.contains("attachuserpolicy")
        || lower.contains("attachrolepolicy")
        || lower.contains("metadata_vendor = \"aws\"")
        || lower.contains("azureactivity")
        || lower.contains("auditlogs")
    {
        return 6003;
    }

    // 5. High-specificity Process Execution (1007) — check before `logon` so
    //    `sekurlsa::logonpasswords` stays Process (1007), not Auth (3002)!
    if lower.contains("powershell")
        || lower.contains("cmd.exe")
        || lower.contains("commandline")
        || lower.contains("command_line")
        || lower.contains("process_name")
        || lower.contains("process.name")
        || lower.contains("parentimage")
        || lower.contains("baseimage")
        || lower.contains("sekurlsa")
        || lower.contains("4688")
        || lower.contains("7045")
        || lower.contains("sysmon")
        || lower.contains("@process.")
    {
        return 1007;
    }

    // 6. High-specificity Authentication (3002).
    if lower.contains("4625")
        || lower.contains("4624")
        || lower.contains("4768")
        || lower.contains("4769")
        || lower.contains("4771")
        || lower.contains("logon")
        || lower.contains("authentication")
        || lower.contains("signin")
        || lower.contains("brute")
        || lower.contains("sshd")
        || lower.contains("failed password")
        || lower.contains("linux_secure")
        || lower.contains("okta")
        || lower.contains("user.session.")
        || lower.contains("user.mfa.")
        || lower.contains("active directory")
        || lower.contains("success = false")
    {
        return 3002;
    }

    // 7. DNS (4003), HTTP/Web (4002), Network (4001).
    if lower.contains("dns")
        || lower.contains("queryname")
        || lower.contains("query.hostname")
        || lower.contains("dns domain name")
    {
        4003
    } else if lower.contains("http")
        || lower.contains("user_agent")
        || lower.contains("url")
        || lower.contains("uri_path")
    {
        4002
    } else if lower.contains("dest_port")
        || lower.contains("destination.port")
        || lower.contains("destinationport")
        || lower.contains("sourcebytes")
        || lower.contains("destinationbytes")
        || lower.contains("firewall")
        || lower.contains("network_traffic")
    {
        4001
    } else {
        1007
    }
}

pub(crate) fn infer_classes_from_fields(fields: &[String], rule: &VendorRule) -> Vec<u32> {
    let joined = fields.join(" ").to_ascii_lowercase();
    if joined.contains("process.") {
        vec![1007]
    } else if joined.contains("logon_type_id") || joined.contains("user.name") {
        vec![3002]
    } else if joined.contains("query.hostname") {
        vec![4003]
    } else if joined.contains("http_request.") {
        vec![4002]
    } else if joined.contains("api.operation") {
        vec![6003]
    } else if joined.contains("file.") {
        vec![1001]
    } else if joined.contains("reg_key.") || joined.contains("reg_value.") {
        vec![201001]
    } else {
        vec![infer_class_from_text(&rule.raw_rule)]
    }
}

fn map_or_unmapped(
    vendor: VendorKind,
    raw_field: &str,
    class_uid: u32,
    skill: &NanoDetectionSkill,
    notes: &mut Vec<String>,
) -> String {
    if let Some(mapped) = skill.map_vendor_field(vendor, raw_field, Some(class_uid)) {
        return mapped;
    }
    let clean: String = raw_field
        .trim()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-') { c } else { '_' })
        .collect();
    notes.push(format!(
        "Vendor field `{raw_field}` has no direct OCSF 1.10 slot; mapped to `unmapped.{clean}`"
    ));
    format!("unmapped.{clean}")
}

fn build_sql_like_clause(field: &str, pattern: &str, negated: bool) -> String {
    // If `%` only wraps the outside (`%foo%`, `%foo`, `foo%`) with NO internal `%` or `_`,
    // emit clean CONTAINS / ENDSWITH / STARTSWITH; otherwise keep nPL `LIKE` verbatim!
    let inner = pattern.trim_matches('%');
    if !inner.contains('%') && !inner.contains('_') && !inner.is_empty() {
        if pattern.starts_with('%') && pattern.ends_with('%') {
            let kw = if negated { "NOT CONTAINS" } else { "CONTAINS" };
            return format!("{field} {kw} {}", quote_npl(inner));
        } else if pattern.starts_with('%') {
            let kw = if negated { "NOT ENDSWITH" } else { "ENDSWITH" };
            return format!("{field} {kw} {}", quote_npl(inner));
        } else if pattern.ends_with('%') {
            let kw = if negated { "NOT STARTSWITH" } else { "STARTSWITH" };
            return format!("{field} {kw} {}", quote_npl(inner));
        }
    }
    let kw = if negated { "NOT LIKE" } else { "LIKE" };
    format!("{field} {kw} {}", quote_npl(pattern))
}

fn build_comparison_clause(field: &str, op: &str, val: &str, negated: bool) -> String {
    let eff_op = if negated {
        match op {
            "=" => "!=",
            "!=" => "=",
            other => other,
        }
    } else {
        op
    };
    if val == "*" {
        return format!("{field}{eff_op}\"*\"");
    }
    if matches!(eff_op, "=" | "!=") && val.contains('*') {
        let trimmed = val.trim_matches('*');
        if trimmed.contains('*') {
            // Internal wildcard like `*union*select*` or `*Services\*\ImagePath`.
            // When the pattern contains Windows backslashes `\`, nPL double-quoted
            // literals collapse even `\\` runs while SQL `LIKE` treats `\` as an
            // escape character; emit an exact RE2 regex instead for 100% parity
            // across ClickHouse, nano/spool, and in-process evaluation.
            if val.contains('\\') {
                let mut re_pat = String::new();
                if !val.starts_with('*') {
                    re_pat.push('^');
                }
                let segments: Vec<String> = trimmed
                    .split('*')
                    .map(|seg| escape_npl_regex_slashes(&regex::escape(seg)))
                    .collect();
                re_pat.push_str(&segments.join(".*"));
                if !val.ends_with('*') {
                    re_pat.push('$');
                }
                return format!("{field}{eff_op}/{re_pat}/");
            }
            let like_pat = val
                .replace('%', "\\%")
                .replace('_', "\\_")
                .replace('*', "%");
            let kw = if eff_op == "!=" { "NOT LIKE" } else { "LIKE" };
            return format!("{field} {kw} {}", quote_npl(&like_pat));
        }
        if val.starts_with('*') && val.ends_with('*') && val.len() > 2 {
            let kw = if eff_op == "!=" { "NOT CONTAINS" } else { "CONTAINS" };
            return format!("{field} {kw} {}", quote_npl(trimmed));
        }
        if let Some(rest) = val.strip_prefix('*') {
            let kw = if eff_op == "!=" { "NOT ENDSWITH" } else { "ENDSWITH" };
            return format!("{field} {kw} {}", quote_npl(rest));
        }
        if let Some(rest) = val.strip_suffix('*') {
            let kw = if eff_op == "!=" { "NOT STARTSWITH" } else { "STARTSWITH" };
            return format!("{field} {kw} {}", quote_npl(rest));
        }
    }
    if val.parse::<i64>().is_ok() && is_numeric_ocsf_field(field) {
        return format!("{field}{eff_op}{val}");
    }
    format!("{field}{eff_op}{}", quote_npl(val))
}

fn rewrite_fields_in_clause(
    clause: &str,
    vendor: VendorKind,
    class_uid: u32,
    skill: &NanoDetectionSkill,
) -> String {
    let mut out = clause.to_string();
    if let Some(cw) = skill.field_crosswalks.get(vendor.as_str()) {
        let mut pairs: Vec<(&String, &String)> = cw.iter().collect();
        pairs.sort_by(|a, b| b.0.len().cmp(&a.0.len()));
        for (src, dst) in pairs {
            if matches!(
                src.as_str(),
                "action" | "status" | "query" | "host" | "source" | "app" | "process"
            ) {
                continue;
            }
            let adjusted = skill
                .map_vendor_field(vendor, src, Some(class_uid))
                .unwrap_or_else(|| dst.clone());
            out = replace_field_token(&out, src, &adjusted);
        }
    }
    out
}

fn looks_like_regex(pat: &str) -> bool {
    pat.contains(".*")
        || pat.contains("\\d")
        || pat.contains("\\s")
        || pat.contains("\\.")
        || pat.contains('|')
        || pat.starts_with('^')
        || pat.ends_with('$')
}
