// SPDX-License-Identifier: AGPL-3.0-or-later

//! Versioned `nano` Detection Engineering Skill & OCSF 1.10 Field-Mapping Catalog.
//!
//! Embedded compiled-in baseline that can be overlaid at runtime from a signed
//! `migrations.main` content channel bundle (`nano-rs/migrations` via
//! `app.nano.rs`), mirroring the `models.main` (`nano-rs/models`) pattern.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, OnceLock, RwLock};

use serde::{Deserialize, Serialize};

use super::{RuleFormat, VendorCatalogEntry, VendorKind};

/// Embedded baseline skill version.
pub const EMBEDDED_SKILL_VERSION: &str = "2026.12.1";

/// Content channel ID for signed migration skill + connector catalog updates.
pub const MIGRATIONS_CHANNEL_ID: &str = "migrations.main";

/// Relative file path inside a signed `migrations.main` `.nancontent` bundle.
pub const BUNDLE_SKILL_PATH: &str = "skill/nano_detection_skill.json";

/// Canonical source metadata used to link converted rules into Source Onboarding.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CanonicalLogSourceDef {
    pub source_key: String,
    pub display_name: String,
    pub vendor: String,
    pub category: String,
    pub ocsf_classes: Vec<u32>,
}

/// One OCSF 1.10 event class definition carried by the detection engineering skill.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OcsfClassGuide {
    pub class_uid: u32,
    pub name: String,
    pub identity_field: String,
    pub key_fields: Vec<String>,
    pub default_sources: Vec<String>,
}

/// Complete versioned `nano` Detection Engineering Skill.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NanoDetectionSkill {
    pub version: String,
    pub ocsf_version: String,
    pub source_channel: String,
    pub npl_grammar_rules: Vec<String>,
    pub supported_pipe_stages: Vec<String>,
    pub tier0_streaming_rules: Vec<String>,
    pub ocsf_classes: Vec<OcsfClassGuide>,
    /// Legacy UDM names strictly forbidden in migrated OCSF 1.10 rules.
    pub forbidden_udm_fields: Vec<String>,
    /// Vendor schema -> (vendor_field_lower -> ocsf_1_10_field) crosswalks.
    pub field_crosswalks: BTreeMap<String, BTreeMap<String, String>>,
    /// Canonical onboarding sources indexed by `source_key`.
    pub log_source_catalog: BTreeMap<String, CanonicalLogSourceDef>,
}

static ACTIVE_SKILL: OnceLock<RwLock<Arc<NanoDetectionSkill>>> = OnceLock::new();

fn skill_lock() -> &'static RwLock<Arc<NanoDetectionSkill>> {
    ACTIVE_SKILL.get_or_init(|| RwLock::new(Arc::new(NanoDetectionSkill::embedded())))
}

/// Return the currently active Detection Engineering Skill (embedded baseline
/// or verified `migrations.main` bundle overlay).
pub fn current_skill() -> Arc<NanoDetectionSkill> {
    skill_lock()
        .read()
        .unwrap_or_else(|p| p.into_inner())
        .clone()
}

/// Atomically install a verified `migrations.main` skill overlay (validates
/// required fields and falls back safely on error).
pub fn install_skill_overlay(bundle_files: &BTreeMap<String, Vec<u8>>) -> Result<String, String> {
    let parsed = NanoDetectionSkill::from_bundle_files(bundle_files)?;
    let version = parsed.version.clone();
    let mut guard = skill_lock().write().unwrap_or_else(|p| p.into_inner());
    *guard = Arc::new(parsed);
    Ok(version)
}

/// Reset the active skill back to the embedded baseline (used by tests).
#[cfg(test)]
pub fn reset_skill_to_embedded() {
    let mut guard = skill_lock().write().unwrap_or_else(|p| p.into_inner());
    *guard = Arc::new(NanoDetectionSkill::embedded());
}

impl NanoDetectionSkill {
    /// Parse and merge a verified `migrations.main` bundle overlay onto the
    /// compiled-in baseline so partial bundle updates never drop core rules.
    pub fn from_bundle_files(files: &BTreeMap<String, Vec<u8>>) -> Result<Self, String> {
        let raw = files
            .get(BUNDLE_SKILL_PATH)
            .ok_or_else(|| format!("bundle missing {BUNDLE_SKILL_PATH}"))?;
        let mut overlay: NanoDetectionSkill = serde_json::from_slice(raw)
            .map_err(|e| format!("invalid {BUNDLE_SKILL_PATH}: {e}"))?;
        if overlay.version.trim().is_empty() {
            return Err("skill overlay version must not be empty".into());
        }
        let base = Self::embedded();
        if overlay.ocsf_version.trim().is_empty() {
            overlay.ocsf_version = base.ocsf_version;
        }
        if overlay.source_channel.trim().is_empty() {
            overlay.source_channel = MIGRATIONS_CHANNEL_ID.to_string();
        }
        // Merge crosswalks & source catalog onto embedded baseline so partial overlays stay complete.
        for (vendor, map) in base.field_crosswalks {
            let entry = overlay.field_crosswalks.entry(vendor).or_default();
            for (k, v) in map {
                entry.entry(k).or_insert(v);
            }
        }
        for (k, v) in base.log_source_catalog {
            overlay.log_source_catalog.entry(k).or_insert(v);
        }
        if overlay.forbidden_udm_fields.is_empty() {
            overlay.forbidden_udm_fields = base.forbidden_udm_fields;
        }
        Ok(overlay)
    }

    /// Compiled-in authoritative `nano` Detection Engineering Skill (OCSF 1.10).
    pub fn embedded() -> Self {
        let mut crosswalks: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();

        // 1. Splunk CIM + Windows/Sysmon -> OCSF 1.10
        crosswalks.insert(
            "splunk".into(),
            map(&[
                ("src", "src_endpoint.ip"),
                ("src_ip", "src_endpoint.ip"),
                ("src_port", "src_endpoint.port"),
                ("src_host", "src_endpoint.hostname"),
                ("dest", "dst_endpoint.ip"),
                ("dest_ip", "dst_endpoint.ip"),
                ("dst_ip", "dst_endpoint.ip"),
                ("dest_port", "dst_endpoint.port"),
                ("dest_host", "dst_endpoint.hostname"),
                ("dvc", "device.hostname"),
                ("host", "device.hostname"),
                ("computer", "device.hostname"),
                ("computername", "device.hostname"),
                ("user", "actor.user.name"),
                ("src_user", "actor.user.name"),
                ("dest_user", "user.name"),
                ("targetusername", "user.name"),
                ("subjectusername", "actor.user.name"),
                ("account_name", "user.name"),
                ("process", "process.cmd_line"),
                ("process_name", "process.name"),
                ("process_path", "process.file.path"),
                ("command_line", "process.cmd_line"),
                ("commandline", "process.cmd_line"),
                ("image", "process.file.path"),
                ("originalfilename", "process.file.name"),
                ("parent_process", "process.parent_process.cmd_line"),
                ("parent_process_name", "process.parent_process.name"),
                ("parent_process_path", "process.parent_process.file.path"),
                ("parentimage", "process.parent_process.file.path"),
                ("parentcommandline", "process.parent_process.cmd_line"),
                ("eventcode", "metadata.event_code"),
                ("event_id", "metadata.event_code"),
                ("signature_id", "metadata.event_code"),
                ("logon_type", "logon_type_id"),
                ("logontype", "logon_type_id"),
                ("status", "status"),
                ("action", "activity_name"),
                ("file_path", "file.path"),
                ("file_name", "file.name"),
                ("file_hash", "file.hashes.value"),
                ("targetfilename", "file.path"),
                ("targetobject", "reg_key.path"),
                ("url", "http_request.url.url_string"),
                ("uri_path", "http_request.url.path"),
                ("http_method", "http_request.http_method"),
                ("http_user_agent", "http_request.user_agent"),
                ("http_status", "http_response.code"),
                ("query", "query.hostname"),
                ("query_name", "query.hostname"),
                ("bytes_in", "traffic.bytes_in"),
                ("bytes_out", "traffic.bytes_out"),
                ("transport", "connection_info.protocol_name"),
                ("app", "app_name"),
                ("aws_account_id", "cloud.account.uid"),
                ("eventname", "api.operation"),
                ("eventsource", "api.service.name"),
                ("sourceipaddress", "src_endpoint.ip"),
                ("sourcetype", "metadata.log_source"),
            ]),
        );

        // 2. Microsoft Sentinel (ASIM / SecurityEvent / Defender / Entra) -> OCSF 1.10
        crosswalks.insert(
            "sentinel".into(),
            map(&[
                ("eventid", "metadata.event_code"),
                ("computer", "device.hostname"),
                ("devicename", "device.hostname"),
                ("account", "user.name"),
                ("targetusername", "user.name"),
                ("targetaccount", "user.name"),
                ("userprincipalname", "user.name"),
                ("accountname", "actor.user.name"),
                ("initiatingprocessaccountname", "actor.user.name"),
                ("subjectusername", "actor.user.name"),
                ("ipaddress", "src_endpoint.ip"),
                ("sourceip", "src_endpoint.ip"),
                ("srcipaddr", "src_endpoint.ip"),
                ("remoteip", "dst_endpoint.ip"),
                ("destinationip", "dst_endpoint.ip"),
                ("dstipaddr", "dst_endpoint.ip"),
                ("remoteport", "dst_endpoint.port"),
                ("destinationport", "dst_endpoint.port"),
                ("dstportnumber", "dst_endpoint.port"),
                ("sourceport", "src_endpoint.port"),
                ("remoteurl", "http_request.url.url_string"),
                ("requesturl", "http_request.url.url_string"),
                ("useragent", "http_request.user_agent"),
                ("filename", "process.name"),
                ("process", "process.name"),
                ("processname", "process.name"),
                ("newprocessname", "process.file.path"),
                ("folderpath", "process.file.path"),
                ("commandline", "process.cmd_line"),
                ("processcommandline", "process.cmd_line"),
                ("initiatingprocessfilename", "process.parent_process.name"),
                ("initiatingprocesscommandline", "process.parent_process.cmd_line"),
                ("initiatingprocessfolderpath", "process.parent_process.file.path"),
                ("parentprocessname", "process.parent_process.name"),
                ("sha256", "process.file.hashes.value"),
                ("filehash", "file.hashes.value"),
                ("logontype", "logon_type_id"),
                ("resulttype", "status_code"),
                ("resultdescription", "status_detail"),
                ("operationname", "api.operation"),
                ("operationnamevalue", "api.operation"),
                ("caller", "actor.user.name"),
                ("calleripaddress", "src_endpoint.ip"),
                ("actiontype", "activity_name"),
                ("query", "query.hostname"),
                ("name", "query.hostname"),
                ("dnsquery", "query.hostname"),
                ("registrykey", "reg_key.path"),
                ("registryvaluename", "reg_value.name"),
                ("registryvaluedata", "reg_value.data"),
            ]),
        );

        // 3. Google SecOps / Chronicle UDM -> OCSF 1.10
        crosswalks.insert(
            "chronicle".into(),
            map(&[
                ("metadata.product_event_type", "metadata.event_code"),
                ("metadata.log_type", "metadata.log_source"),
                ("metadata.vendor_name", "metadata.product.vendor_name"),
                ("metadata.product_name", "metadata.product.name"),
                ("principal.ip", "src_endpoint.ip"),
                ("principal.port", "src_endpoint.port"),
                ("principal.hostname", "device.hostname"),
                ("principal.asset.hostname", "device.hostname"),
                ("principal.user.userid", "actor.user.name"),
                ("principal.user.user_display_name", "actor.user.name"),
                ("principal.user.email_addresses", "actor.user.email_addr"),
                ("principal.process.file.full_path", "process.parent_process.file.path"),
                ("principal.process.command_line", "process.parent_process.cmd_line"),
                ("target.ip", "dst_endpoint.ip"),
                ("target.port", "dst_endpoint.port"),
                ("target.hostname", "dst_endpoint.hostname"),
                ("target.user.userid", "user.name"),
                ("target.user.email_addresses", "user.email_addr"),
                ("target.process.file.full_path", "process.file.path"),
                ("target.process.command_line", "process.cmd_line"),
                ("target.process.file.sha256", "process.file.hashes.value"),
                ("target.file.full_path", "file.path"),
                ("target.file.sha256", "file.hashes.value"),
                ("target.url", "http_request.url.url_string"),
                ("target.registry.registry_key", "reg_key.path"),
                ("target.registry.registry_value_name", "reg_value.name"),
                ("target.registry.registry_value_data", "reg_value.data"),
                ("target.resource.name", "resources.name"),
                ("network.dns.questions.name", "query.hostname"),
                ("network.http.method", "http_request.http_method"),
                ("network.http.user_agent", "http_request.user_agent"),
                ("network.http.response_code", "http_response.code"),
                ("network.sent_bytes", "traffic.bytes_out"),
                ("network.received_bytes", "traffic.bytes_in"),
                ("network.application_protocol", "connection_info.protocol_name"),
                ("security_result.action", "disposition"),
                ("security_result.summary", "status_detail"),
                ("security_result.rule_name", "finding_info.title"),
            ]),
        );

        // 4. Elastic ECS -> OCSF 1.10
        crosswalks.insert(
            "elastic".into(),
            map(&[
                ("event.code", "metadata.event_code"),
                ("event.action", "activity_name"),
                ("event.outcome", "status"),
                ("source.ip", "src_endpoint.ip"),
                ("source.port", "src_endpoint.port"),
                ("source.domain", "src_endpoint.domain"),
                ("destination.ip", "dst_endpoint.ip"),
                ("destination.port", "dst_endpoint.port"),
                ("destination.domain", "dst_endpoint.domain"),
                ("host.name", "device.hostname"),
                ("host.hostname", "device.hostname"),
                ("host.ip", "device.ip"),
                ("user.name", "actor.user.name"),
                ("user.domain", "actor.user.domain"),
                ("user.id", "actor.user.uid"),
                ("user.target.name", "user.name"),
                ("process.name", "process.name"),
                ("process.executable", "process.file.path"),
                ("process.command_line", "process.cmd_line"),
                ("process.args", "process.cmd_line"),
                ("process.pe.original_file_name", "process.file.name"),
                ("process.parent.name", "process.parent_process.name"),
                ("process.parent.executable", "process.parent_process.file.path"),
                ("process.parent.command_line", "process.parent_process.cmd_line"),
                ("process.hash.sha256", "process.file.hashes.value"),
                ("file.path", "file.path"),
                ("file.name", "file.name"),
                ("file.hash.sha256", "file.hashes.value"),
                ("dns.question.name", "query.hostname"),
                ("url.full", "http_request.url.url_string"),
                ("url.original", "http_request.url.url_string"),
                ("url.path", "http_request.url.path"),
                ("url.domain", "http_request.url.hostname"),
                ("http.request.method", "http_request.http_method"),
                ("http.response.status_code", "http_response.code"),
                ("user_agent.original", "http_request.user_agent"),
                ("registry.path", "reg_key.path"),
                ("registry.value", "reg_value.name"),
                ("registry.data.strings", "reg_value.data"),
                ("cloud.account.id", "cloud.account.uid"),
                ("cloud.region", "cloud.region"),
                ("winlog.event_id", "metadata.event_code"),
                ("winlog.event_data.logontype", "logon_type_id"),
                ("winlog.event_data.targetusername", "user.name"),
            ]),
        );

        // 5. Wazuh -> OCSF 1.10
        crosswalks.insert(
            "wazuh".into(),
            map(&[
                ("rule.id", "metadata.event_code"),
                ("agent.name", "device.hostname"),
                ("agent.ip", "device.ip"),
                ("data.srcip", "src_endpoint.ip"),
                ("srcip", "src_endpoint.ip"),
                ("data.dstip", "dst_endpoint.ip"),
                ("dstip", "dst_endpoint.ip"),
                ("data.srcport", "src_endpoint.port"),
                ("data.dstport", "dst_endpoint.port"),
                ("data.srcuser", "actor.user.name"),
                ("srcuser", "actor.user.name"),
                ("data.dstuser", "user.name"),
                ("dstuser", "user.name"),
                ("data.win.system.eventid", "metadata.event_code"),
                ("win.system.eventid", "metadata.event_code"),
                ("data.win.eventdata.image", "process.file.path"),
                ("win.eventdata.image", "process.file.path"),
                ("data.win.eventdata.commandline", "process.cmd_line"),
                ("win.eventdata.commandline", "process.cmd_line"),
                ("data.win.eventdata.parentimage", "process.parent_process.file.path"),
                ("data.win.eventdata.targetusername", "user.name"),
                ("data.win.eventdata.logontype", "logon_type_id"),
                ("win.eventdata.logontype", "logon_type_id"),
                ("syscheck.path", "file.path"),
                ("syscheck.sha256_after", "file.hashes.value"),
                ("data.url", "http_request.url.url_string"),
                ("url", "http_request.url.url_string"),
                ("data.protocol", "connection_info.protocol_name"),
            ]),
        );

        // 6. Datadog Cloud SIEM -> OCSF 1.10
        crosswalks.insert(
            "datadog".into(),
            map(&[
                ("@usr.name", "user.name"),
                ("@usr.email", "user.email_addr"),
                ("@usr.id", "user.uid"),
                ("@network.client.ip", "src_endpoint.ip"),
                ("@network.client.port", "src_endpoint.port"),
                ("@network.destination.ip", "dst_endpoint.ip"),
                ("@network.destination.port", "dst_endpoint.port"),
                ("@http.method", "http_request.http_method"),
                ("@http.status_code", "http_response.code"),
                ("@http.url", "http_request.url.url_string"),
                ("@http.useragent", "http_request.user_agent"),
                ("@evt.name", "api.operation"),
                ("@evt.outcome", "status"),
                ("@process.name", "process.name"),
                ("@process.args", "process.cmd_line"),
                ("@process.comm", "process.name"),
                ("@dns.question.name", "query.hostname"),
                ("@file.path", "file.path"),
                ("host", "device.hostname"),
                ("source", "metadata.log_source"),
                ("service", "api.service.name"),
            ]),
        );

        // 7. Sumo Logic Cloud SIEM -> OCSF 1.10
        crosswalks.insert(
            "sumo_logic".into(),
            map(&[
                ("srcdevice_ip", "src_endpoint.ip"),
                ("dstdevice_ip", "dst_endpoint.ip"),
                ("srcport", "src_endpoint.port"),
                ("dstport", "dst_endpoint.port"),
                ("device_hostname", "device.hostname"),
                ("user_username", "user.name"),
                ("actor_username", "actor.user.name"),
                ("commandline", "process.cmd_line"),
                ("baseimage", "process.file.path"),
                ("parentbaseimage", "process.parent_process.file.path"),
                ("file_path", "file.path"),
                ("file_hash_sha256", "file.hashes.value"),
                ("http_url", "http_request.url.url_string"),
                ("http_method", "http_request.http_method"),
                ("http_useragent", "http_request.user_agent"),
                ("http_response_statuscode", "http_response.code"),
                ("dns_query", "query.hostname"),
                ("action", "api.operation"),
                ("objecttype", "metadata.product.feature.name"),
                ("metadata_vendor", "metadata.product.vendor_name"),
                ("metadata_product", "metadata.product.name"),
                ("metadata_deviceeventid", "metadata.event_code"),
            ]),
        );

        // 8. IBM QRadar AQL -> OCSF 1.10
        crosswalks.insert(
            "qradar".into(),
            map(&[
                ("sourceip", "src_endpoint.ip"),
                ("destinationip", "dst_endpoint.ip"),
                ("sourceport", "src_endpoint.port"),
                ("destinationport", "dst_endpoint.port"),
                ("username", "user.name"),
                ("eventid", "metadata.event_code"),
                ("qid", "metadata.event_code"),
                ("commandline", "process.cmd_line"),
                ("process name", "process.name"),
                ("parent process", "process.parent_process.name"),
                ("url", "http_request.url.url_string"),
                ("hostname", "device.hostname"),
                ("filename", "file.name"),
                ("sha256", "file.hashes.value"),
                ("dns domain name", "query.hostname"),
                ("sourcebytes", "traffic.bytes_out"),
                ("destinationbytes", "traffic.bytes_in"),
            ]),
        );

        // 9. Sigma -> OCSF 1.10
        crosswalks.insert(
            "sigma".into(),
            map(&[
                ("image", "process.file.path"),
                ("originalfilename", "process.file.name"),
                ("commandline", "process.cmd_line"),
                ("parentimage", "process.parent_process.file.path"),
                ("parentcommandline", "process.parent_process.cmd_line"),
                ("currentdirectory", "process.working_directory"),
                ("user", "actor.user.name"),
                ("targetusername", "user.name"),
                ("subjectusername", "actor.user.name"),
                ("eventid", "metadata.event_code"),
                ("logontype", "logon_type_id"),
                ("status", "status_code"),
                ("substatus", "status_detail"),
                ("sourceip", "src_endpoint.ip"),
                ("ipaddress", "src_endpoint.ip"),
                ("sourceport", "src_endpoint.port"),
                ("destinationip", "dst_endpoint.ip"),
                ("destinationport", "dst_endpoint.port"),
                ("destinationhostname", "dst_endpoint.hostname"),
                ("initiated", "connection_info.direction"),
                ("queryname", "query.hostname"),
                ("queryresults", "answers.rdata"),
                ("targetfilename", "file.path"),
                ("targetobject", "reg_key.path"),
                ("details", "reg_value.data"),
                ("hashes", "process.file.hashes.value"),
                ("sha256", "process.file.hashes.value"),
                ("c-uri", "http_request.url.url_string"),
                ("cs-uri-stem", "http_request.url.path"),
                ("cs-method", "http_request.http_method"),
                ("cs-user-agent", "http_request.user_agent"),
                ("sc-status", "http_response.code"),
                ("c-ip", "src_endpoint.ip"),
                ("cs-host", "http_request.url.hostname"),
                ("eventname", "api.operation"),
                ("eventsource", "api.service.name"),
                ("useridentity.type", "actor.user.type"),
                ("useridentity.arn", "actor.user.uid"),
                ("sourceipaddress", "src_endpoint.ip"),
                ("computername", "device.hostname"),
                ("hostname", "device.hostname"),
                ("workstationname", "src_endpoint.hostname"),
                ("servicename", "service.name"),
                ("imagepath", "process.file.path"),
            ]),
        );

        let log_source_catalog = default_log_source_catalog();

        Self {
            version: EMBEDDED_SKILL_VERSION.to_string(),
            ocsf_version: "1.10.0".to_string(),
            source_channel: "embedded".to_string(),
            npl_grammar_rules: vec![
                "Piped syntax: `<search_filter> | <command1> | <command2>`.".into(),
                "Search filters use `field=\"literal\"`, `field=123`, `field CONTAINS \"sub\"`, `field STARTSWITH \"pre\"`, `field ENDSWITH \"suf\"`, `field LIKE \"%pat%\"`, `field=/regex/`, `field IN (\"a\", \"b\")`, `AND`, `OR`, `NOT`, and parentheses.".into(),
                "Backslashes inside double-quoted literals are literal characters (no escaping needed for Windows paths like `\"C:\\Windows\\System32\\cmd.exe\"`).".into(),
                "String comparisons are ASCII case-insensitive; always compare OCSF enums by integer code (`class_uid=3002`, `status_id=2`, `logon_type_id=10`, `disposition_id=2`).".into(),
                "CRITICAL: Identity placement is class-dependent! Authentication (`class_uid=3002`) and Authorize Session (`class_uid=3003`) use `user.name` (`actor.user.name` is EMPTY on 3002). Process (`1007`), File (`1001`), Network (`4001`), and API (`6003`) use `actor.user.name`.".into(),
                "NEVER emit legacy UDM names (`src_ip`, `dest_ip`, `user`, `process_name`, `command_line`, `event_type`, `auth_result`, `ext.*`). Emit pure OCSF 1.10 paths or `unmapped.*`.".into(),
            ],
            supported_pipe_stages: vec![
                "| stats count, dc(field), sum(field), avg(field), min(field), max(field), values(field) by group_field".into(),
                "| eval field = expr (lower, upper, len, coalesce, if, case, cidrmatch, is_private_ip, extract_domain, base64_decode, md5, sha256)".into(),
                "| where <boolean_predicate> (applied post-stats for thresholds like `| where count >= 5`)".into(),
                "| bin span=10m (time bucketing into `time_bucket` before `| stats ... by time_bucket, ...`)".into(),
                "| lookup <table> <event_field> [AS <key_field>] OUTPUT <fields>".into(),
                "| inputlookup <table>".into(),
                "| sort -count | head 100 | tail 50 | dedup field | rename a as b | table f1, f2 | rex field=f \"(?<k>...)\"".into(),
                "| risk score=60 entity=actor.user.name factor=\"reason\" (Risk-Based Alerting accumulation)".into(),
            ],
            tier0_streaming_rules: vec![
                "Tier-0 Real-Time (`detection_mode: real-time`, <50ms in-flight on nano/spool): single-event filter queries with NO pipe stages (`class_uid=... AND ...`).".into(),
                "Tier-1 Scheduled (`detection_mode: scheduled`, cron + lookback_minutes): required for ANY piped stage (`| stats`, `| bin`, `| where`, `| eval`, `| lookup`, `| join`, `| transaction`, `| risk`, thresholds/windows).".into(),
            ],
            ocsf_classes: vec![
                OcsfClassGuide {
                    class_uid: 1001,
                    name: "file_activity".into(),
                    identity_field: "actor.user.name".into(),
                    key_fields: vec!["file.path".into(), "file.name".into(), "file.hashes.value".into(), "actor.process.name".into(), "device.hostname".into()],
                    default_sources: vec!["windows_sysmon".into(), "linux_auditd".into()],
                },
                OcsfClassGuide {
                    class_uid: 1005,
                    name: "module_activity".into(),
                    identity_field: "actor.user.name".into(),
                    key_fields: vec!["module.file.path".into(), "module.file.hashes.value".into(), "actor.process.name".into(), "device.hostname".into()],
                    default_sources: vec!["windows_sysmon".into()],
                },
                OcsfClassGuide {
                    class_uid: 1007,
                    name: "process_activity".into(),
                    identity_field: "actor.user.name".into(),
                    key_fields: vec!["process.name".into(), "process.cmd_line".into(), "process.file.path".into(), "process.parent_process.name".into(), "process.parent_process.cmd_line".into(), "actor.user.name".into(), "device.hostname".into()],
                    default_sources: vec!["windows_sysmon".into(), "edr_endpoint".into()],
                },
                OcsfClassGuide {
                    class_uid: 3001,
                    name: "account_change".into(),
                    identity_field: "user.name".into(),
                    key_fields: vec!["user.name".into(), "actor.user.name".into(), "activity_id".into(), "status_id".into(), "metadata.event_code".into()],
                    default_sources: vec!["windows_security".into(), "identity_provider".into()],
                },
                OcsfClassGuide {
                    class_uid: 3002,
                    name: "authentication".into(),
                    identity_field: "user.name".into(),
                    key_fields: vec!["user.name".into(), "src_endpoint.ip".into(), "device.hostname".into(), "status_id".into(), "activity_id".into(), "logon_type_id".into(), "metadata.event_code".into()],
                    default_sources: vec!["windows_security".into(), "identity_provider".into()],
                },
                OcsfClassGuide {
                    class_uid: 3003,
                    name: "authorize_session".into(),
                    identity_field: "user.name".into(),
                    key_fields: vec!["user.name".into(), "privileges".into(), "status_id".into(), "device.hostname".into()],
                    default_sources: vec!["windows_security".into(), "identity_provider".into()],
                },
                OcsfClassGuide {
                    class_uid: 4001,
                    name: "network_activity".into(),
                    identity_field: "actor.user.name".into(),
                    key_fields: vec!["src_endpoint.ip".into(), "src_endpoint.port".into(), "dst_endpoint.ip".into(), "dst_endpoint.port".into(), "connection_info.protocol_name".into(), "traffic.bytes_out".into(), "disposition_id".into()],
                    default_sources: vec!["firewall_network".into()],
                },
                OcsfClassGuide {
                    class_uid: 4002,
                    name: "http_activity".into(),
                    identity_field: "actor.user.name".into(),
                    key_fields: vec!["src_endpoint.ip".into(), "dst_endpoint.ip".into(), "http_request.http_method".into(), "http_request.url.url_string".into(), "http_request.url.hostname".into(), "http_request.user_agent".into(), "http_response.code".into()],
                    default_sources: vec!["web_proxy".into()],
                },
                OcsfClassGuide {
                    class_uid: 4003,
                    name: "dns_activity".into(),
                    identity_field: "actor.user.name".into(),
                    key_fields: vec!["query.hostname".into(), "query.type".into(), "answers.rdata".into(), "src_endpoint.ip".into(), "rcode_id".into()],
                    default_sources: vec!["dns_logs".into()],
                },
                OcsfClassGuide {
                    class_uid: 6003,
                    name: "api_activity".into(),
                    identity_field: "actor.user.name".into(),
                    key_fields: vec!["api.operation".into(), "api.service.name".into(), "actor.user.name".into(), "src_endpoint.ip".into(), "cloud.account.uid".into(), "cloud.provider".into(), "status_id".into()],
                    default_sources: vec!["aws_cloudtrail".into()],
                },
                OcsfClassGuide {
                    class_uid: 201001,
                    name: "win_registry_key_activity".into(),
                    identity_field: "actor.user.name".into(),
                    key_fields: vec!["reg_key.path".into(), "actor.process.name".into(), "device.hostname".into()],
                    default_sources: vec!["windows_sysmon".into()],
                },
                OcsfClassGuide {
                    class_uid: 201002,
                    name: "win_registry_value_activity".into(),
                    identity_field: "actor.user.name".into(),
                    key_fields: vec!["reg_value.name".into(), "reg_value.data".into(), "actor.process.name".into(), "device.hostname".into()],
                    default_sources: vec!["windows_sysmon".into()],
                },
            ],
            forbidden_udm_fields: vec![
                "src_ip".into(),
                "dest_ip".into(),
                "dst_ip".into(),
                "src_host".into(),
                "dest_host".into(),
                "user".into(),
                "process_name".into(),
                "command_line".into(),
                "parent_command_line".into(),
                "event_type".into(),
                "auth_result".into(),
                "action".into(),
                "ext".into(),
            ],
            field_crosswalks: crosswalks,
            log_source_catalog,
        }
    }

    /// Map a vendor-specific field name to its canonical OCSF 1.10 field path,
    /// adjusting identity field placement when `class_uid` is Authentication (`3002`)
    /// or Authorize Session (`3003`).
    pub fn map_vendor_field(
        &self,
        vendor: VendorKind,
        raw_field: &str,
        class_uid: Option<u32>,
    ) -> Option<String> {
        let trimmed = raw_field.trim().trim_matches('"').trim_matches('\'');
        if trimmed.is_empty() {
            return None;
        }
        let lower = trimmed.to_ascii_lowercase();
        let is_forbidden = self.forbidden_udm_fields.iter().any(|f| f == &lower);

        // Class-contextual overrides for vendor fields that mean different OCSF
        // targets depending on event class (e.g. Sentinel DeviceFileEvents
        // `FileName`/`FolderPath`, Elastic CloudTrail `event.action`, Datadog
        // Okta `@evt.name`).
        if let Some(ctx) = contextual_vendor_override(vendor, &lower, class_uid) {
            return Some(adjust_identity_for_class(ctx, class_uid));
        }

        // Check target vendor's own crosswalk BEFORE generic OCSF passthrough so
        // ECS `user.name` on process/file/cloud rules maps to `actor.user.name`
        // and `url.path` maps to `http_request.url.path`.
        if let Some(table) = self.field_crosswalks.get(vendor.as_str()) {
            if let Some(mapped) = table.get(&lower) {
                return Some(adjust_identity_for_class(mapped, class_uid));
            }
        }

        // Already an OCSF 1.10 attribute (except ambiguous bare `user` / `action`).
        if !is_forbidden && lower.contains('.') && nanosiem_core::schema::ocsf_registry::is_known(&lower) {
            return Some(adjust_identity_for_class(&lower, class_uid));
        }

        // Fallback across Sigma / Splunk common naming when vendors wrap Windows/Sysmon fields.
        for fallback in ["sigma", "splunk", "elastic", "sentinel", "chronicle"] {
            if let Some(table) = self.field_crosswalks.get(fallback) {
                if let Some(mapped) = table.get(&lower) {
                    return Some(adjust_identity_for_class(mapped, class_uid));
                }
            }
        }
        None
    }

    /// Infer canonical required log source keys from OCSF class UIDs and vendor
    /// hints (logsource product/service, table names, indexes).
    pub fn infer_required_sources(
        &self,
        class_uids: &[u32],
        hints_text: &str,
    ) -> Vec<CanonicalLogSourceDef> {
        let lower = hints_text.to_ascii_lowercase();
        let mut keys: BTreeSet<String> = BTreeSet::new();

        // Explicit vendor/product hints first.
        let hint_rules: &[(&[&str], &str)] = &[
            (&["sysmon", "deviceprocessevents", "process_creation", "windows_sysmon"], "windows_sysmon"),
            (&["securityevent", "winlog", "windows/security", "eventid == 4625", "eventid=4625", "eventcode=4625", "eventcode=4624", "4688", "4720", "4768", "4769", "windows_security"], "windows_security"),
            (&["signinlogs", "auditlogs", "entra", "azuread", "okta", "identity_provider"], "identity_provider"),
            (&["cloudtrail", "aws", "iam:", "sts:assumerole", "s3:"], "aws_cloudtrail"),
            (&["auditd", "linux", "sshd", "syslog", "/var/log/auth"], "linux_auditd"),
            (&["dnsevents", "dns_query", "query.hostname", "class_uid=4003"], "dns_logs"),
            (&["proxy", "web_proxy", "http_request", "squid", "zscaler", "paloalto_url", "class_uid=4002"], "web_proxy"),
            (&["firewall", "commonsecuritylog", "paloalto", "fortinet", "netflow", "vpcflow", "class_uid=4001"], "firewall_network"),
            (&["crowdstrike", "sentinelone", "defender", "edr", "carbonblack"], "edr_endpoint"),
            (&["o365", "office365", "microsoft365", "exchange"], "microsoft_365"),
            (&["gcp", "google_cloud", "cloudaudit"], "gcp_audit"),
            (&["wazuh", "ossec"], "wazuh_agent"),
        ];
        for (patterns, key) in hint_rules {
            if patterns.iter().any(|p| lower.contains(p)) {
                keys.insert((*key).to_string());
            }
        }

        // Fall back to OCSF class defaults when hints didn't pick a source.
        if keys.is_empty() {
            for &uid in class_uids {
                if let Some(guide) = self.ocsf_classes.iter().find(|c| c.class_uid == uid) {
                    if let Some(first) = guide.default_sources.first() {
                        keys.insert(first.clone());
                    }
                }
            }
        }
        if keys.is_empty() {
            keys.insert("generic_ocsf_telemetry".to_string());
        }

        keys.into_iter()
            .map(|k| {
                self.log_source_catalog
                    .get(&k)
                    .cloned()
                    .unwrap_or_else(|| CanonicalLogSourceDef {
                        source_key: k.clone(),
                        display_name: k.replace('_', " "),
                        vendor: String::new(),
                        category: "other".into(),
                        ocsf_classes: class_uids.to_vec(),
                    })
            })
            .collect()
    }

    /// Render the concise, authoritative system prompt grounded in this skill
    /// and the target vendor's crosswalk table.
    pub fn render_system_prompt(&self, vendor: VendorKind) -> String {
        let mut out = String::with_capacity(4096);
        out.push_str(&format!(
            "You are the `nano` Detection Engineering Specialist (Skill v{}, OCSF {}).\n\
             Translate the provided {} detection rule into idiomatic, exact `nano` Pipe Language (nPL) over OCSF 1.10.\n\n\
             ### Authoritative nPL & OCSF 1.10 Rules\n",
            self.version,
            self.ocsf_version,
            vendor.display_name()
        ));
        for rule in &self.npl_grammar_rules {
            out.push_str("- ");
            out.push_str(rule);
            out.push('\n');
        }
        out.push_str("\n### Pipe Stages & Execution Tiers\n");
        for stage in &self.supported_pipe_stages {
            out.push_str("- ");
            out.push_str(stage);
            out.push('\n');
        }
        for tier in &self.tier0_streaming_rules {
            out.push_str("- ");
            out.push_str(tier);
            out.push('\n');
        }
        out.push_str("\n### OCSF 1.10 Classes & Identity Placement\n");
        for cls in &self.ocsf_classes {
            out.push_str(&format!(
                "- class_uid={} ({}) | user field: `{}` | key fields: {}\n",
                cls.class_uid,
                cls.name,
                cls.identity_field,
                cls.key_fields.join(", ")
            ));
        }
        if let Some(cw) = self.field_crosswalks.get(vendor.as_str()) {
            out.push_str(&format!("\n### {} -> OCSF 1.10 Field Crosswalk\n", vendor.display_name()));
            for (src, dst) in cw {
                out.push_str(&format!("- `{src}` -> `{dst}`\n"));
            }
        }
        out.push_str(
            "\n### Output Format (Strict JSON ONLY, no prose)\n\
             Return a single JSON object:\n\
             {\n  \
               \"converted_npl\": \"<valid nPL query over OCSF 1.10>\",\n  \
               \"title\": \"<rule title>\",\n  \
               \"description\": \"<concise description>\",\n  \
               \"severity\": \"critical|high|medium|low|informational\",\n  \
               \"detection_mode\": \"real-time|scheduled\",\n  \
               \"schedule_cron\": \"*/5 * * * *\" or null,\n  \
               \"lookback_minutes\": 15 or null,\n  \
               \"mitre_tactics\": [\"...\"],\n  \
               \"mitre_techniques\": [\"T1059.001\"],\n  \
               \"adaptation_notes\": [\"any honest caveats, empty if exact\"],\n  \
               \"positive_events\": [ { \"class_uid\": 1007, ... } ],\n  \
               \"negative_events\": [ { \"class_uid\": 1007, ... } ]\n\
             }\n\
             Include 2-3 realistic OCSF 1.10 positive attack events (or threshold+1 events for `| stats` rules) and 2-3 near-miss benign negative events.",
        );
        out
    }
}

fn contextual_vendor_override(
    vendor: VendorKind,
    lower_field: &str,
    class_uid: Option<u32>,
) -> Option<&'static str> {
    match (vendor, lower_field, class_uid) {
        // Sentinel DeviceFileEvents (1001): FileName/FolderPath refer to `file.*`, not `process.*`.
        (VendorKind::Sentinel, "filename", Some(1001)) => Some("file.name"),
        (VendorKind::Sentinel, "folderpath", Some(1001)) => Some("file.path"),
        // Elastic CloudTrail / API activity (6003): `event.action` is the API operation.
        (VendorKind::Elastic, "event.action", Some(6003)) => Some("api.operation"),
        // Datadog Okta / Authentication (3002): `@evt.name` is `activity_name`, not `api.operation`.
        (VendorKind::Datadog, "@evt.name", Some(3002 | 3003)) => Some("activity_name"),
        _ => None,
    }
}

fn adjust_identity_for_class(ocsf_field: &str, class_uid: Option<u32>) -> String {
    match class_uid {
        Some(3002 | 3003) => match ocsf_field {
            "actor.user.name" => "user.name".to_string(),
            "actor.user.uid" => "user.uid".to_string(),
            "actor.user.email_addr" => "user.email_addr".to_string(),
            other => other.to_string(),
        },
        Some(1001 | 1005 | 1007 | 4001 | 4002 | 4003 | 6003 | 201001 | 201002) => {
            match ocsf_field {
                "user.name" => "actor.user.name".to_string(),
                "user.uid" => "actor.user.uid".to_string(),
                "user.email_addr" => "actor.user.email_addr".to_string(),
                other => other.to_string(),
            }
        }
        _ => ocsf_field.to_string(),
    }
}

fn map(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

fn default_log_source_catalog() -> BTreeMap<String, CanonicalLogSourceDef> {
    let entries = [
        ("windows_security", "Windows Security Event Log", "Microsoft", "endpoint", vec![3001, 3002, 3003, 3006]),
        ("windows_sysmon", "Microsoft Sysmon", "Microsoft", "endpoint", vec![1001, 1005, 1007, 4001, 4003, 201001, 201002]),
        ("edr_endpoint", "Endpoint Detection & Response (EDR)", "Multi-Vendor", "endpoint", vec![1001, 1005, 1007, 2004]),
        ("identity_provider", "Identity Provider (Entra ID / Okta)", "Identity", "identity", vec![3001, 3002, 3003, 3005, 3006]),
        ("aws_cloudtrail", "AWS CloudTrail", "Amazon Web Services", "cloud", vec![6003, 3002]),
        ("gcp_audit", "Google Cloud Audit Logs", "Google Cloud", "cloud", vec![6003, 3002]),
        ("microsoft_365", "Microsoft 365 Audit Logs", "Microsoft", "cloud", vec![6003, 3002, 4009]),
        ("linux_auditd", "Linux Auditd / Syslog", "Linux", "endpoint", vec![1001, 1007, 3002]),
        ("firewall_network", "Network Firewall / Flow Logs", "Network", "network", vec![4001]),
        ("web_proxy", "Web Proxy / HTTP Gateway", "Network", "network", vec![4002]),
        ("dns_logs", "DNS Query Logs", "Network", "network", vec![4003]),
        ("wazuh_agent", "Wazuh Manager / Agent Alerts", "Wazuh", "security", vec![1001, 1007, 2004, 3002]),
        ("generic_ocsf_telemetry", "OCSF Telemetry Source", "Generic", "other", vec![]),
    ];
    entries
        .into_iter()
        .map(|(k, name, vendor, cat, classes)| {
            (
                k.to_string(),
                CanonicalLogSourceDef {
                    source_key: k.to_string(),
                    display_name: name.to_string(),
                    vendor: vendor.to_string(),
                    category: cat.to_string(),
                    ocsf_classes: classes,
                },
            )
        })
        .collect()
}

/// Verified 2026 read-only vendor catalog exposed by `GET /api/siem-migration/vendors`.
pub fn vendor_catalog() -> Vec<VendorCatalogEntry> {
    vec![
        VendorCatalogEntry {
            vendor: VendorKind::Splunk,
            display_name: VendorKind::Splunk.display_name().into(),
            supports_api_pull: true,
            read_only_endpoint: Some("GET /services/saved/searches?output_mode=json&count={N}&offset={M}".into()),
            auth_modes: vec!["bearer_token".into(), "splunk_session_key".into(), "basic".into()],
            pagination_mode: "offset_count".into(),
            supported_formats: vec![RuleFormat::Spl],
            default_format: RuleFormat::Spl,
            rule_languages: vec!["SPL".into(), "Splunk ES Correlation Search".into()],
            required_fields: vec!["endpoint_url".into(), "token or username+password".into()],
            docs_notes: "Pulls saved/correlation search definitions only (never dispatches search jobs or pulls logs). Optional `app` namespace and `correlation_only` filter.".into(),
        },
        VendorCatalogEntry {
            vendor: VendorKind::Sentinel,
            display_name: VendorKind::Sentinel.display_name().into(),
            supports_api_pull: true,
            read_only_endpoint: Some("GET https://management.azure.com/subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.OperationalInsights/workspaces/{ws}/providers/Microsoft.SecurityInsights/alertRules?api-version=2025-09-01".into()),
            auth_modes: vec!["azure_bearer_token".into(), "azure_client_credentials".into()],
            pagination_mode: "nextLink".into(),
            supported_formats: vec![RuleFormat::Kql],
            default_format: RuleFormat::Kql,
            rule_languages: vec!["KQL (Scheduled)".into(), "KQL (NRT)".into()],
            required_fields: vec!["subscription_id".into(), "resource_group".into(), "workspace_name".into(), "token or tenant_id+client_id+client_secret".into()],
            docs_notes: "Uses Azure ARM read-only alertRules list API (2025-09-01). Extracts Scheduled & NRT KQL analytics rules.".into(),
        },
        VendorCatalogEntry {
            vendor: VendorKind::Chronicle,
            display_name: VendorKind::Chronicle.display_name().into(),
            supports_api_pull: true,
            read_only_endpoint: Some("GET https://{location}-chronicle.googleapis.com/v1alpha/projects/{project}/locations/{location}/instances/{instance}/rules?view=FULL".into()),
            auth_modes: vec!["gcp_oauth2_bearer".into()],
            pagination_mode: "pageToken".into(),
            supported_formats: vec![RuleFormat::Yaral],
            default_format: RuleFormat::Yaral,
            rule_languages: vec!["YARA-L 2.0".into()],
            required_fields: vec!["project_id".into(), "location".into(), "instance_id".into(), "token".into()],
            docs_notes: "Pulls custom YARA-L 2.0 rules with `view=FULL` from Google SecOps REST API (`v1alpha` or `v1`).".into(),
        },
        VendorCatalogEntry {
            vendor: VendorKind::Elastic,
            display_name: VendorKind::Elastic.display_name().into(),
            supports_api_pull: true,
            read_only_endpoint: Some("GET [/s/{space_id}]/api/detection_engine/rules/_find?page={P}&per_page={N}".into()),
            auth_modes: vec!["api_key".into(), "basic".into()],
            pagination_mode: "page_per_page".into(),
            supported_formats: vec![RuleFormat::ElasticJson],
            default_format: RuleFormat::ElasticJson,
            rule_languages: vec!["KQL".into(), "Lucene".into(), "EQL".into(), "ES|QL".into(), "Threshold".into()],
            required_fields: vec!["endpoint_url".into(), "api_key or username+password".into()],
            docs_notes: "Sends mandatory `kbn-xsrf: true` header and optional Kibana Space path `/s/{space_id}`.".into(),
        },
        VendorCatalogEntry {
            vendor: VendorKind::Wazuh,
            display_name: VendorKind::Wazuh.display_name().into(),
            supports_api_pull: true,
            read_only_endpoint: Some("POST /security/user/authenticate?raw=true -> GET /rules?offset={N}&limit={M}".into()),
            auth_modes: vec!["wazuh_jwt".into(), "basic_to_jwt".into()],
            pagination_mode: "offset_limit".into(),
            supported_formats: vec![RuleFormat::WazuhXml],
            default_format: RuleFormat::WazuhXml,
            rule_languages: vec!["Wazuh Manager JSON".into(), "Wazuh Custom XML".into()],
            required_fields: vec!["endpoint_url".into(), "token or username+password".into()],
            docs_notes: "Supports Wazuh Manager API read-only `/rules` pagination plus offline custom XML (`<group><rule>`) paste/upload.".into(),
        },
        VendorCatalogEntry {
            vendor: VendorKind::Datadog,
            display_name: VendorKind::Datadog.display_name().into(),
            supports_api_pull: true,
            read_only_endpoint: Some("GET https://api.{site}/api/v2/security_monitoring/rules?page[size]=100&page[number]={P}".into()),
            auth_modes: vec!["dd_api_and_app_key".into()],
            pagination_mode: "page_number_size".into(),
            supported_formats: vec![RuleFormat::DatadogJson],
            default_format: RuleFormat::DatadogJson,
            rule_languages: vec!["Datadog Log Detection".into(), "Datadog Threshold".into()],
            required_fields: vec!["api_key".into(), "app_key".into()],
            docs_notes: "Authenticates with `DD-API-KEY` and `DD-APPLICATION-KEY` headers against regional Datadog site (default `datadoghq.com`).".into(),
        },
        VendorCatalogEntry {
            vendor: VendorKind::SumoLogic,
            display_name: VendorKind::SumoLogic.display_name().into(),
            supports_api_pull: true,
            read_only_endpoint: Some("GET https://api.{region}.sumologic.com/api/sec/v1/rules?limit=100&offset={N}".into()),
            auth_modes: vec!["basic_access_key".into()],
            pagination_mode: "offset_limit".into(),
            supported_formats: vec![RuleFormat::SumoJson],
            default_format: RuleFormat::SumoJson,
            rule_languages: vec!["Sumo CSE Match".into(), "Sumo CSE Threshold".into(), "Sumo CSE Aggregation".into()],
            required_fields: vec!["endpoint_url or region".into(), "username (Access ID)".into(), "password (Access Key)".into()],
            docs_notes: "Reads Cloud SIEM (CSE) rule definitions via HTTP Basic Access ID/Key.".into(),
        },
        VendorCatalogEntry {
            vendor: VendorKind::Qradar,
            display_name: VendorKind::Qradar.display_name().into(),
            supports_api_pull: true,
            read_only_endpoint: Some("GET https://{console}/api/analytics/rules (Range: items=0-49)".into()),
            auth_modes: vec!["sec_token".into()],
            pagination_mode: "http_range_items".into(),
            supported_formats: vec![RuleFormat::QradarAql],
            default_format: RuleFormat::QradarAql,
            rule_languages: vec!["QRadar Analytics Rules".into(), "AQL".into()],
            required_fields: vec!["endpoint_url".into(), "sec_token".into()],
            docs_notes: "Uses `SEC` header, explicit `Version` header (default `20.0`), and `Range: items=start-end` pagination.".into(),
        },
        VendorCatalogEntry {
            vendor: VendorKind::Sigma,
            display_name: VendorKind::Sigma.display_name().into(),
            supports_api_pull: false,
            read_only_endpoint: None,
            auth_modes: vec!["none".into()],
            pagination_mode: "offline_document".into(),
            supported_formats: vec![RuleFormat::SigmaYaml],
            default_format: RuleFormat::SigmaYaml,
            rule_languages: vec!["Sigma YAML v1/v2".into()],
            required_fields: vec!["content".into()],
            docs_notes: "Offline paste or file upload supporting single or multi-document (`---`) Sigma YAML rules.".into(),
        },
    ]
}
