// SPDX-License-Identifier: AGPL-3.0-or-later

//! CrowdStrike Falcon Data Replicator source configs (NAN-5005) on the nano
//! Vector fork's native `crowdstrike_fdr` source (`0.61.0-nano.6`+).
//!
//! FDR's SQS queue carries one batch manifest per message (not an S3 event
//! notification); the fork's source downloads every gzipped NDJSON object a
//! manifest lists and emits one event per line, with end-to-end
//! acknowledgements: a message is deleted only after every event of its batch
//! is accepted downstream (the ClickHouse sink's disk buffer).
//!
//! Credentials come from a bound `aws_s3`-provider credential, exactly as for
//! `aws_sqs` ([`SourceConfigService::aws_auth_table`]): static keys (what
//! CrowdStrike issues for FDR), a role to assume (`assume_role_arn` +
//! `external_id`, alone or chained from the keys), or nothing (the
//! deployment's ambient AWS identity). The keys are also presented to S3 in
//! the queue's region, for the bucket (access-point alias) each manifest names.
//!
//! Lookup snapshots (`fdrv2-*`: aidmaster, managedassets, ...) leave the
//! source on its separate `lookups` output, which nothing consumes, so they
//! are dropped by design: they are host inventory, not events, and the
//! CrowdStrike Falcon parser would turn them into junk OCSF records. Their
//! messages are still acknowledged and deleted. See [`LOOKUPS_POLICY`].

use super::service::{SourceConfigService, SourceConfigServiceError, MAX_SQS_VISIBILITY_SECS};

/// The `.source_type` an FDR source routes to by default: the match value of
/// the CrowdStrike Falcon parser (`parsers-ocsf/crowdstrike_falcon`, OCSF;
/// `parsers/crowdstrike_falcon`, UDM). FDR events are flat JSON dispatched on
/// `event_simpleName`, which that parser handles.
pub(crate) const FDR_DEFAULT_SOURCE_TYPE: &str = "crowdstrike_falcon";

/// Documented in the generated TOML next to the source.
pub(crate) const LOOKUPS_POLICY: &str =
    "fdrv2-* identity lookup snapshots (aidmaster, managedassets, userinfo) leave on the \
     source's `lookups` output and flow through a non-blocking remap + HTTP sink into the \
     Entity Directory; non-identity lookup tables are dropped by design";

/// Marker separating the prep transform from the platform-owned non-blocking lookups HTTP
/// sink (still recognized by `isolation::isolation_files` if a combined file is validated).
pub(crate) const FDR_LOOKUPS_SINK_MARKER: &str = "# nano-platform-fdr-lookups-sink: begin";

/// Filename prefix for the separate platform-owned FDR lookups pipeline TOML file written
/// alongside `<safe>.toml` in `sources/configs/` (NO `[sources.*]` table, so Vector's
/// `env -i` cold-start guard never validates or quarantines it).
pub(crate) const FDR_LOOKUPS_FILE_PREFIX: &str = "_fdr_lookups_";

/// Line-1 header identifying platform-owned FDR lookups pipeline files so
/// `vector-entrypoint.sh` leaves their live `${NANO_FDR_LOOKUPS_TOKEN:-}` / `${NANO_TENANT_ID:-default}`
/// interpolations intact (mirroring `_pipeline.toml`).
pub(crate) const FDR_LOOKUPS_PLATFORM_HEADER: &str = "# nano-platform-fdr-lookups: v1";

/// Dot-file sentinel written by `vector-entrypoint.sh` into `sources/configs/` when
/// Vector starts without a non-blank `NANO_FDR_LOOKUPS_TOKEN` (P2-6 / R3-6).
/// Vector ignores dot-files without a config extension, while `sync_fdr_lookups_files`
/// checks this sentinel so dynamic router updates never re-create quarantined
/// `_fdr_lookups_*.toml` files while Vector has no token.
pub(crate) const FDR_LOOKUPS_DISABLED_SENTINEL: &str = ".nano-fdr-lookups-disabled";

/// Suffix for the platform-owned FDR lookups identity projection remap transform.
pub(crate) const FDR_LOOKUPS_PREP_SUFFIX: &str = "_fdr_lookups_prep";
/// Suffix for the platform-owned non-blocking FDR lookups HTTP sink.
pub(crate) const FDR_LOOKUPS_SINK_SUFFIX: &str = "_fdr_lookups";

/// Filename in `sources/configs/` for a CrowdStrike FDR source's platform-owned lookups pipeline.
pub(crate) fn lookups_file_name(safe_name: &str) -> String {
    format!("{FDR_LOOKUPS_FILE_PREFIX}{safe_name}.toml")
}

/// Normalize a candidate NanoStore base URL from environment variables, stripping any
/// known ingest/lookup path suffix and rejecting non-http(s) or malformed URLs.
fn normalize_lookups_base_url(raw: &str) -> Option<String> {
    for entry in raw
        .split(',')
        .map(|s| s.trim().trim_end_matches('/'))
        .filter(|s| s.starts_with("http://") || s.starts_with("https://"))
    {
        let stripped = entry
            .strip_suffix("/internal/entity-directory/fdr-lookups")
            .or_else(|| entry.strip_suffix("/services/collector/event/1.0"))
            .or_else(|| entry.strip_suffix("/services/collector/event"))
            .or_else(|| entry.strip_suffix("/ingest"))
            .unwrap_or(entry)
            .trim_end_matches('/');
        if stripped.is_empty() {
            continue;
        }
        let Ok(parsed) = url::Url::parse(stripped) else {
            continue;
        };
        if matches!(parsed.scheme(), "http" | "https") && parsed.host_str().is_some() {
            return Some(stripped.to_string());
        }
    }
    None
}

/// Resolve the explicit NanoStore base URL for the Vector FDR lookups HTTP sink.
///
/// Mirrors `nano-connector/src/service/ingest.rs` precedence (`NANO_OCSF_INGEST_URLS`,
/// `NANO_OCSF_INGEST_URL`, `NANO_OCSF_URL`, plus optional `NANO_FDR_LOOKUPS_URL` override)
/// and NEVER defaults to a dead port. Returns `None` when no explicit endpoint is configured,
/// in which case no lookups pipeline file is emitted.
pub(crate) fn resolve_lookups_base_url_from(
    env: &dyn Fn(&str) -> Option<String>,
) -> Option<String> {
    for var in [
        "NANO_FDR_LOOKUPS_URL",
        "NANO_OCSF_INGEST_URLS",
        "NANO_OCSF_INGEST_URL",
        "NANO_OCSF_URL",
    ] {
        if let Some(raw) = env(var) {
            if let Some(base) = normalize_lookups_base_url(&raw) {
                return Some(base);
            }
        }
    }
    None
}

/// Process-environment wrapper around [`resolve_lookups_base_url_from`].
pub(crate) fn resolve_lookups_base_url() -> Option<String> {
    resolve_lookups_base_url_from(&|k| std::env::var(k).ok())
}

/// `start_from` values the fork accepts besides an RFC 3339 timestamp.
const START_FROM_KEYWORDS: &[&str] = &["beginning", "now", "cursor"];
const DEFAULT_START_FROM: &str = "beginning";
const CHECKSUM_MODES: &[&str] = &["verify", "warn", "off"];
const MAX_FILE_CONCURRENCY: u32 = 64;
const MAX_INFLIGHT_MANIFESTS: u32 = 1_024;
/// The fork's own ceiling: SQS keeps a received message invisible 12 h at most.
const MAX_HOLD_SECS: u32 = 43_200;
const DEFAULT_REGION: &str = "us-west-2";

fn invalid(msg: impl std::fmt::Display) -> SourceConfigServiceError {
    SourceConfigServiceError::InvalidConfig(format!("crowdstrike_fdr: {msg}"))
}

fn str_field<'a>(conn: &'a serde_json::Value, key: &str) -> Option<&'a str> {
    conn.get(key)
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

/// A positive integer `<= max`, or absent / null. Anything else is an error
/// naming the field (NAN-2188: never silently fall back to a default).
fn bounded_u32(
    conn: &serde_json::Value,
    key: &str,
    max: u32,
) -> Result<Option<u32>, SourceConfigServiceError> {
    match conn.get(key) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(v) => v
            .as_i64()
            .and_then(|n| u32::try_from(n).ok())
            .filter(|n| *n > 0 && *n <= max)
            .map(Some)
            .ok_or_else(|| invalid(format!("connection_config.{key} must be an integer between 1 and {max}"))),
    }
}

/// The region in an SQS queue URL (`https://sqs.<region>.amazonaws.com/...`).
pub(crate) fn region_from_queue_url(queue_url: &str) -> Option<String> {
    let url = url::Url::parse(queue_url).ok()?;
    let host = url.host_str()?.to_ascii_lowercase();
    let rest = host.strip_prefix("sqs.")?;
    let (region, suffix) = rest.split_once('.')?;
    (suffix.starts_with("amazonaws.com") && !region.is_empty()).then(|| region.to_string())
}

fn check_queue_url(queue_url: &str) -> Result<(), SourceConfigServiceError> {
    let url = url::Url::parse(queue_url)
        .map_err(|_| invalid("connection_config.queue_url must be an absolute SQS queue URL"))?;
    if !matches!(url.scheme(), "https" | "http") || url.host_str().is_none() {
        return Err(invalid("connection_config.queue_url must be an http(s) SQS queue URL"));
    }
    if url.path().trim_matches('/').is_empty() {
        return Err(invalid("connection_config.queue_url must name a queue (…/<account>/<queue>)"));
    }
    Ok(())
}

fn check_start_from(value: &str) -> Result<(), SourceConfigServiceError> {
    if START_FROM_KEYWORDS.contains(&value) || chrono::DateTime::parse_from_rfc3339(value).is_ok() {
        return Ok(());
    }
    Err(invalid(format!(
        "connection_config.start_from must be one of {START_FROM_KEYWORDS:?} or an RFC 3339 timestamp, not {value:?}"
    )))
}

/// Write-time checks. An empty config is accepted (the UI creates a pull
/// source unconfigured, then configures it); [`source_table`] requires the
/// queue URL at render.
pub(crate) fn validate_conn(conn: &serde_json::Value) -> Result<(), SourceConfigServiceError> {
    for key in ["queue_url", "region", "endpoint", "start_from", "checksum"] {
        if let Some(v) = conn.get(key) {
            if !v.is_string() && !v.is_null() {
                return Err(invalid(format!("connection_config.{key} must be a string")));
            }
        }
    }
    if let Some(queue_url) = str_field(conn, "queue_url") {
        check_queue_url(queue_url)?;
    }
    if let Some(endpoint) = str_field(conn, "endpoint") {
        check_queue_url_like_endpoint(endpoint)?;
    }
    if let Some(start_from) = str_field(conn, "start_from") {
        check_start_from(start_from)?;
    }
    if let Some(checksum) = str_field(conn, "checksum") {
        if !CHECKSUM_MODES.contains(&checksum) {
            return Err(invalid(format!(
                "connection_config.checksum must be one of {CHECKSUM_MODES:?}, not {checksum:?}"
            )));
        }
    }
    bounded_u32(conn, "file_concurrency", MAX_FILE_CONCURRENCY)?;
    bounded_u32(conn, "max_inflight_manifests", MAX_INFLIGHT_MANIFESTS)?;
    bounded_u32(conn, "visibility_timeout_secs", MAX_SQS_VISIBILITY_SECS)?;
    bounded_u32(conn, "max_hold_secs", MAX_HOLD_SECS)?;
    match conn.get("max_inflight_bytes") {
        None | Some(serde_json::Value::Null) => {}
        Some(v) if v.as_u64().is_some_and(|n| n > 0) => {}
        Some(_) => return Err(invalid("connection_config.max_inflight_bytes must be a positive integer")),
    }
    Ok(())
}

fn check_queue_url_like_endpoint(endpoint: &str) -> Result<(), SourceConfigServiceError> {
    let url = url::Url::parse(endpoint)
        .map_err(|_| invalid("connection_config.endpoint must be an absolute http(s) URL"))?;
    if !matches!(url.scheme(), "https" | "http") || url.host_str().is_none() {
        return Err(invalid("connection_config.endpoint must be an absolute http(s) URL"));
    }
    Ok(())
}

/// The `[sources.<name>]` table of an FDR source.
pub(crate) fn source_table(
    source_name: &str,
    conn: &serde_json::Value,
    creds: Option<&serde_json::Value>,
) -> Result<toml::Table, SourceConfigServiceError> {
    // Re-checked at render: rows can predate validation.
    validate_conn(conn)?;
    let queue_url = str_field(conn, "queue_url")
        .ok_or_else(|| invalid("connection_config.queue_url is required"))?;
    let region = str_field(conn, "region")
        .map(str::to_string)
        .or_else(|| region_from_queue_url(queue_url))
        .unwrap_or_else(|| DEFAULT_REGION.to_string());

    let mut source = toml::Table::new();
    source.insert("type".into(), "crowdstrike_fdr".into());
    source.insert("region".into(), region.clone().into());
    source.insert("queue_url".into(), queue_url.into());
    if let Some(endpoint) = str_field(conn, "endpoint") {
        source.insert("endpoint".into(), endpoint.into());
        // S3-compatible test endpoints (LocalStack) need path-style; real AWS
        // serves access-point aliases virtual-hosted (the fork's default).
        source.insert("force_path_style".into(), true.into());
    }
    source.insert(
        "start_from".into(),
        str_field(conn, "start_from").unwrap_or(DEFAULT_START_FROM).into(),
    );
    source.insert(
        "checksum".into(),
        str_field(conn, "checksum").unwrap_or("verify").into(),
    );
    let int = |v: u32| toml::Value::Integer(i64::from(v));
    for (key, max) in [
        ("file_concurrency", MAX_FILE_CONCURRENCY),
        ("max_inflight_manifests", MAX_INFLIGHT_MANIFESTS),
        ("visibility_timeout_secs", MAX_SQS_VISIBILITY_SECS),
        ("max_hold_secs", MAX_HOLD_SECS),
    ] {
        if let Some(v) = bounded_u32(conn, key, max)? {
            source.insert(key.into(), int(v));
        }
    }
    if let Some(bytes) = conn.get("max_inflight_bytes").and_then(serde_json::Value::as_u64) {
        let bytes = i64::try_from(bytes).map_err(|_| invalid("max_inflight_bytes is too large"))?;
        source.insert("max_inflight_bytes".into(), toml::Value::Integer(bytes));
    }
    // Lookups leave on the `lookups` output (not consumed; see LOOKUPS_POLICY).
    source.insert("route_lookups".into(), true.into());

    // Hold every message until its batch is delivered (the fork warns and
    // deletes on dispatch without this).
    let mut acknowledgements = toml::Table::new();
    acknowledgements.insert("enabled".into(), true.into());
    source.insert("acknowledgements".into(), toml::Value::Table(acknowledgements));
    // The raw line in `.message`: the Falcon parser parses it itself.
    let mut decoding = toml::Table::new();
    decoding.insert("codec".into(), "bytes".into());
    source.insert("decoding".into(), toml::Value::Table(decoding));

    if let Some(auth) = SourceConfigService::aws_auth_table(creds, &region, source_name) {
        source.insert("auth".into(), toml::Value::Table(auth));
    }
    Ok(source)
}

/// Render the separate platform-owned FDR lookups pipeline file (`_fdr_lookups_<safe>.toml`,
/// containing NO `[sources.*]` table so Vector's `env -i` cold-start guard never validates it):
/// - `[transforms.<safe>_fdr_lookups_prep]` (`remap`): consumes `<safe>_source.lookups`, keeps
///   only `aidmaster`, `managedassets`, and `userinfo` records, projects strictly the identity
///   columns required by `EntityDirectorySnapshot` (excluding public egress `aip`), preserves
///   record-level `Time`/`FirstSeen`/`LastSeen` timestamps, and drops everything else
///   (`drop_on_abort`).
/// - `[sinks.<safe>_fdr_lookups]` (`http`): posts gzipped JSON batches (`2000` events / `1 MiB` /
///   `5s`) to `{base_url}/internal/entity-directory/fdr-lookups` using the narrow-scope
///   `${NANO_FDR_LOOKUPS_TOKEN:-}` header, with `buffer.max_events = 100000`,
///   `buffer.when_full = "drop_newest"`, and `acknowledgements.enabled = false` so lookup
///   delivery passes `deploy.rs` backpressure audits and can NEVER stall FDR telemetry ingest.
pub(crate) fn render_lookups_pipeline(safe_name: &str, source_name: &str, base_url: &str) -> String {
    let prep_name = format!("{safe_name}{FDR_LOOKUPS_PREP_SUFFIX}");
    let sink_name = format!("{safe_name}{FDR_LOOKUPS_SINK_SUFFIX}");
    let trimmed_base = base_url.trim().trim_end_matches('/');
    let endpoint = format!("{trimmed_base}/internal/entity-directory/fdr-lookups");
    let escaped_endpoint = endpoint.replace('\\', "\\\\").replace('"', "\\\"");
    format!(
        "{FDR_LOOKUPS_PLATFORM_HEADER}\n\
         # Platform-owned CrowdStrike FDR identity lookup projection (aidmaster/managedassets/userinfo)\n\
         # Emitted as a separate file with no [sources.*] table so Vector's env -i cold-start guard\n\
         # skips it while live Vector interpolates NANO_FDR_LOOKUPS_TOKEN / NANO_TENANT_ID.\n\
         [transforms.{prep_name}]\n\
         type = \"remap\"\n\
         inputs = [\"{source_name}.lookups\"]\n\
         drop_on_abort = true\n\
         source = '''\n\
         raw = if exists(.message) {{ string(.message) ?? \"\" }} else {{ \"\" }}\n\
         rec = if raw != \"\" {{ parse_json(raw) ?? {{}} }} else {{ . }}\n\
         if !is_object(rec) {{ abort }}\n\
         tbl_hint = downcase(string(.fdr_table) ?? string(.table) ?? string(.path_prefix) ?? string(.s3_key) ?? string(rec.table) ?? \"\")\n\
         table = if contains(tbl_hint, \"managedassets\") {{\n\
           \"managedassets\"\n\
         }} else if contains(tbl_hint, \"aidmaster\") {{\n\
           \"aidmaster\"\n\
         }} else if contains(tbl_hint, \"userinfo\") {{\n\
           \"userinfo\"\n\
         }} else if exists(rec.UserSid_readable) && (exists(rec.UserName) || exists(rec.UserPrincipal)) {{\n\
           \"userinfo\"\n\
         }} else if exists(rec.aid) && (exists(rec.ComputerName) || exists(rec.LocalAddressIP4) || exists(rec.LocalAddressIP6)) {{\n\
           \"aidmaster\"\n\
         }} else {{\n\
           abort\n\
         }}\n\
         obs_ts = rec.observed_at_ms\n\
         if obs_ts == null {{ obs_ts = rec.Timestamp }}\n\
         if obs_ts == null {{ obs_ts = rec.timestamp }}\n\
         if obs_ts == null {{ obs_ts = rec.Time }}\n\
         if obs_ts == null {{ obs_ts = rec.time }}\n\
         if obs_ts == null {{ obs_ts = rec.LastSeen }}\n\
         if obs_ts == null {{ obs_ts = rec.LastSeenTimestamp }}\n\
         if obs_ts == null {{ obs_ts = rec.FirstSeen }}\n\
         if obs_ts == null && exists(.timestamp) {{\n\
           ts, err = timestamp(.timestamp)\n\
           if err != null {{\n\
             ts, err = parse_timestamp(string(.timestamp) ?? \"\", \"%+\")\n\
           }}\n\
           if err == null {{\n\
             obs_ts = to_unix_timestamp(ts, unit: \"milliseconds\")\n\
           }}\n\
         }}\n\
         if table == \"userinfo\" {{\n\
           . = {{\n\
             \"table\": \"userinfo\",\n\
             \"UserSid_readable\": rec.UserSid_readable,\n\
             \"UserName\": rec.UserName,\n\
             \"UserPrincipal\": rec.UserPrincipal,\n\
             \"Email\": rec.Email,\n\
             \"observed_at_ms\": obs_ts\n\
           }}\n\
         }} else {{\n\
           . = {{\n\
             \"table\": table,\n\
             \"aid\": rec.aid,\n\
             \"ComputerName\": rec.ComputerName,\n\
             \"MachineDomain\": rec.MachineDomain,\n\
             \"OU\": rec.OU,\n\
             \"Version\": rec.Version,\n\
             \"ProductTypeDesc\": rec.ProductTypeDesc,\n\
             \"OSVersion\": rec.OSVersion,\n\
             \"LocalAddressIP4\": rec.LocalAddressIP4,\n\
             \"LocalAddressIP6\": rec.LocalAddressIP6,\n\
             \"UserName\": rec.UserName,\n\
             \"observed_at_ms\": obs_ts\n\
           }}\n\
         }}\n\
         '''\n\
         \n\
         {FDR_LOOKUPS_SINK_MARKER}\n\
         [sinks.{sink_name}]\n\
         type = \"http\"\n\
         inputs = [\"{prep_name}\"]\n\
         uri = \"{escaped_endpoint}\"\n\
         method = \"post\"\n\
         compression = \"gzip\"\n\
         \n\
         [sinks.{sink_name}.encoding]\n\
         codec = \"json\"\n\
         \n\
         [sinks.{sink_name}.batch]\n\
         max_events = 2000\n\
         max_bytes = 1048576\n\
         timeout_secs = 5\n\
         \n\
         [sinks.{sink_name}.request.headers]\n\
         X-Nano-Internal-Token = \"${{NANO_FDR_LOOKUPS_TOKEN:-}}\"\n\
         X-Tenant-Id = \"${{NANO_TENANT_ID:-default}}\"\n\
         \n\
         [sinks.{sink_name}.buffer]\n\
         type = \"memory\"\n\
         max_events = 100000\n\
         when_full = \"drop_newest\"\n\
         \n\
         [sinks.{sink_name}.acknowledgements]\n\
         enabled = false\n"
    )
}

#[cfg(test)]
#[path = "crowdstrike_fdr_tests.rs"]
mod tests;
