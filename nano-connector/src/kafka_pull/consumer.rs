// SPDX-License-Identifier: AGPL-3.0-or-later

//! Production Kafka and Azure Event Hubs pull consumer driver.
//!
//! Direct zero-Vector replacement for both `kafka` and `azure_event_hubs`
//! `source_configurations`, persisting durable offsets into PostgreSQL
//! (`cloud_pull_checkpoints`) ONLY after downstream `BatchSink::emit_batch`
//! confirms WAL durability (`Ok(())`).

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::Value;
use tokio::sync::watch;
use tokio::time::{sleep, timeout};
use tracing::{debug, error, info, warn};
use uuid::Uuid;

use nanosiem_core::system_health::{
    HealthCategory, HealthSeverity, PoisonPillTracker, PoisonVerdict, PublishHealthEvent,
    SystemHealthRepository,
};

use super::checkpoint::{CheckpointStore, sanitize_error_message};
use super::sasl::{
    AzureEntraTokenProvider, SaslConfig, SaslError, SaslMechanism, StaticBearerTokenProvider,
};
use crate::cloud_pull::aws::cloud_pull_poison_max_attempts;
use crate::cloud_pull::router::{ExpandedRecords, expand_json_records};

use super::wire::{
    DEFAULT_IO_TIMEOUT, DecodeFailure, DecodeFailureKind, ERR_NONE, ERR_NOT_LEADER_OR_FOLLOWER, ERR_OFFSET_OUT_OF_RANGE,
    ERR_UNKNOWN_TOPIC_OR_PARTITION, FetchPartitionRequest, FetchPartitionResponse, KafkaBrokerClient, KafkaRecord,
    MAX_FRAME_SIZE, OFFSET_EARLIEST, OFFSET_LATEST, WireError, build_tls_config,
};

/// Maximum records one Azure Event Hubs message fans out into (matches
/// `nanosiem-parsers/src/source_configs/azure_event_hubs.rs`).
pub const AZURE_RECORDS_CAP: usize = 10_000;

/// Public-cloud Event Hubs namespace DNS suffix.
pub const AZURE_EVENT_HUBS_DEFAULT_SUFFIX: &str = "servicebus.windows.net";

/// Recognized Azure Event Hubs DNS suffixes across public & sovereign clouds.
pub const EVENT_HUBS_SUFFIXES: &[&str] = &[
    "servicebus.windows.net",
    "servicebus.chinacloudapi.cn",
    "servicebus.usgovcloudapi.net",
    "servicebus.cloudapi.de",
];

/// Admin environment allowlist for non-public Event Hubs hosts (Azure Stack Hub,
/// custom private DNS, local Event Hubs emulator / integration tests).
pub const AZURE_ENDPOINT_ALLOWLIST_ENV: &str = "NANO_AZURE_ENDPOINT_ALLOWLIST";

/// Explicit environment opt-in permitting loopback (`127.0.0.0/8`, `::1`) Kafka
/// broker targets for local development / E2E tests (Pull P0-6).
pub const KAFKA_ALLOW_LOOPBACK_ENV: &str = "NANO_KAFKA_ALLOW_LOOPBACK";

/// Default Azure Event Hubs Kafka TLS port.
pub const AZURE_EVENT_HUBS_KAFKA_PORT: u16 = 9093;

/// Default Azure Event Hubs consumer group.
pub const AZURE_DEFAULT_CONSUMER_GROUP: &str = "$Default";

/// Partition initial offset policy when no durable checkpoint exists yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutoOffsetReset {
    Latest,
    Earliest,
}

impl AutoOffsetReset {
    pub fn from_str_value(raw: &str) -> Result<Self, KafkaPullError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "latest" => Ok(Self::Latest),
            "earliest" => Ok(Self::Earliest),
            other => Err(KafkaPullError::InvalidConfig(format!(
                "invalid auto_offset_reset `{other}` (expected `latest` or `earliest`)"
            ))),
        }
    }

    pub const fn list_offsets_timestamp(self) -> i64 {
        match self {
            Self::Latest => OFFSET_LATEST,
            Self::Earliest => OFFSET_EARLIEST,
        }
    }
}

/// Host + port of a Kafka broker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrokerAddr {
    pub host: String,
    pub port: u16,
}

impl BrokerAddr {
    pub fn parse(raw: &str, default_port: u16) -> Result<Self, KafkaPullError> {
        let s = raw.trim();
        if s.is_empty() {
            return Err(KafkaPullError::InvalidConfig(
                "empty broker address in bootstrap_servers".into(),
            ));
        }
        // Handle bracketed IPv6 `[::1]:9092` or `[::1]`
        if let Some(rest) = s.strip_prefix('[') {
            let Some((host, after)) = rest.split_once(']') else {
                return Err(KafkaPullError::InvalidConfig(format!(
                    "malformed IPv6 broker address `{s}`"
                )));
            };
            let port = if after.is_empty() {
                default_port
            } else if let Some(p) = after.strip_prefix(':') {
                p.parse::<u16>().map_err(|_| {
                    KafkaPullError::InvalidConfig(format!("invalid broker port in `{s}`"))
                })?
            } else {
                return Err(KafkaPullError::InvalidConfig(format!(
                    "malformed IPv6 broker address `{s}`"
                )));
            };
            return Ok(Self {
                host: host.to_string(),
                port,
            });
        }
        if let Some((host, port_str)) = s.rsplit_once(':') {
            if host.is_empty() {
                return Err(KafkaPullError::InvalidConfig(format!(
                    "missing broker host in `{s}`"
                )));
            }
            let port = port_str.parse::<u16>().map_err(|_| {
                KafkaPullError::InvalidConfig(format!("invalid broker port in `{s}`"))
            })?;
            Ok(Self {
                host: host.to_string(),
                port,
            })
        } else {
            Ok(Self {
                host: s.to_string(),
                port: default_port,
            })
        }
    }
}

/// Errors produced during configuration parsing or driver execution.
#[derive(Debug, thiserror::Error)]
pub enum KafkaPullError {
    #[error("invalid Kafka/Event Hubs pull configuration: {0}")]
    InvalidConfig(String),
    #[error("SASL error: {0}")]
    Sasl(#[from] SaslError),
    #[error("broker wire error: {0}")]
    Wire(#[from] WireError),
    #[error("checkpoint store error: {0}")]
    Checkpoint(String),
    #[error("downstream sink error: {0}")]
    Sink(#[from] SinkError),
    #[error("no reachable bootstrap brokers")]
    NoReachableBrokers,
}

/// Event delivered to [`BatchSink`] after decoding (and Azure `records` fan-out
/// when enabled).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KafkaBatchEvent {
    pub topic: String,
    pub partition: i32,
    pub offset: i64,
    pub timestamp_ms: i64,
    pub key: Option<Vec<u8>>,
    pub message: String,
    pub headers: Vec<(String, Vec<u8>)>,
    pub event_hub_name: Option<String>,
    pub is_truncation_marker: bool,
}

/// Typed sink delivery error driving exact at-least-once checkpoint behavior.
#[derive(Debug, Clone, thiserror::Error)]
pub enum SinkError {
    /// Downstream returned 429 / 503 backpressure: MUST NOT advance checkpoint.
    #[error("downstream backpressure (retry_after={retry_after:?})")]
    Backpressure { retry_after: Option<Duration> },
    /// Downstream returned 401 / 403 auth failure: MUST NOT advance checkpoint.
    #[error("downstream authentication error: {0}")]
    Auth(String),
    /// Transient network / 5xx error: MUST NOT advance checkpoint; retry same offset.
    #[error("downstream transient error: {0}")]
    Transient(String),
    /// Non-retryable sink error: MUST NOT advance checkpoint.
    #[error("downstream fatal error: {0}")]
    Fatal(String),
}

/// Downstream durable sink (in production, posts batches to `nanostore` HEC
/// `/services/collector/event` and returns `Ok(())` only on HTTP `200 OK`).
#[async_trait::async_trait]
pub trait BatchSink: Send + Sync {
    async fn emit_batch(&self, events: Vec<KafkaBatchEvent>) -> Result<(), SinkError>;
}

/// Configuration for [`KafkaPullDriver`] (both standard Kafka and Azure Event Hubs).
/// Custom `Debug` redacts all SASL credentials and custom CA certs.
#[derive(Clone)]
pub struct KafkaPullConfig {
    pub source_id: Uuid,
    pub bootstrap_servers: Vec<BrokerAddr>,
    pub topics: Vec<String>,
    pub group_id: String,
    pub auto_offset_reset: AutoOffsetReset,
    pub sasl: SaslConfig,
    pub tls_enabled: bool,
    pub tls_ca_cert: Option<String>,
    pub split_azure_records: bool,
    pub persist_initial_checkpoint: bool,
    pub is_azure_event_hubs: bool,
    pub event_hub_name: Option<String>,
    /// Allowlist active for Azure Event Hubs SSRF validation (also enforced on
    /// `Metadata`-advertised broker hosts to prevent Metadata-redirect SSRF).
    pub azure_allowlist: Option<String>,
    /// Explicit test-only opt-in permitting loopback (`127.0.0.0/8`, `::1`)
    /// brokers. Cloud metadata (`169.254.0.0/16`, `fd00:ec2::254`,
    /// `metadata.google.internal`) and unspecified (`0.0.0.0/8`, `::`) remain
    /// blocked unless explicitly overridden; defaults to `false`.
    pub allow_loopback_for_tests: bool,
    pub fetch_max_wait_ms: i32,
    pub fetch_min_bytes: i32,
    pub fetch_max_bytes: i32,
    pub partition_max_bytes: i32,
    pub io_timeout: Duration,
    pub poll_idle_sleep: Duration,
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
    pub metadata_refresh_interval: Duration,
}

impl fmt::Debug for KafkaPullConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KafkaPullConfig")
            .field("source_id", &self.source_id)
            .field("bootstrap_servers", &self.bootstrap_servers)
            .field("topics", &self.topics)
            .field("group_id", &self.group_id)
            .field("auto_offset_reset", &self.auto_offset_reset)
            .field("sasl", &self.sasl)
            .field("tls_enabled", &self.tls_enabled)
            .field("has_tls_ca_cert", &self.tls_ca_cert.is_some())
            .field("split_azure_records", &self.split_azure_records)
            .field("persist_initial_checkpoint", &self.persist_initial_checkpoint)
            .field("is_azure_event_hubs", &self.is_azure_event_hubs)
            .field("event_hub_name", &self.event_hub_name)
            .finish()
    }
}

impl KafkaPullConfig {
    /// Parse a standard `kafka` source configuration matching
    /// `nanosiem-parsers/src/source_configs/service.rs::generate_kafka_source`.
    pub fn from_kafka_source(
        source_id: Uuid,
        conn: &Value,
        creds: Option<&Value>,
    ) -> Result<Self, KafkaPullError> {
        let raw_servers = str_field(Some(conn), "bootstrap_servers").unwrap_or("localhost:9092");
        let mut bootstrap_servers = Vec::new();
        for part in raw_servers.split(',').map(str::trim).filter(|p| !p.is_empty()) {
            let addr = BrokerAddr::parse(part, 9092)?;
            validate_broker_host_static(&addr.host)?;
            bootstrap_servers.push(addr);
        }
        if bootstrap_servers.is_empty() {
            return Err(KafkaPullError::InvalidConfig(
                "kafka connection_config.bootstrap_servers must specify at least one broker".into(),
            ));
        }

        let topics: Vec<String> = match conn.get("topics") {
            Some(Value::Array(arr)) => {
                let mut out = Vec::with_capacity(arr.len());
                for item in arr {
                    let s = item
                        .as_str()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            KafkaPullError::InvalidConfig(
                                "kafka connection_config.topics entries must be non-empty strings"
                                    .into(),
                            )
                        })?;
                    out.push(s.to_string());
                }
                out
            }
            Some(Value::Null) | None => vec!["logs".to_string()],
            Some(_) => {
                return Err(KafkaPullError::InvalidConfig(
                    "kafka connection_config.topics must be an array of strings".into(),
                ));
            }
        };
        if topics.is_empty() {
            return Err(KafkaPullError::InvalidConfig(
                "kafka connection_config.topics must contain at least one topic".into(),
            ));
        }

        let group_id = match str_field(Some(conn), "group_id") {
            Some(explicit) => explicit.to_string(),
            None => format!("nanosiem-{}", nanosiem_core::typeid::encode_suffix(&source_id)),
        };

        let auto_offset_reset = match str_field(Some(conn), "auto_offset_reset") {
            Some(v) => AutoOffsetReset::from_str_value(v)?,
            None => AutoOffsetReset::Latest,
        };

        let tls_enabled = creds
            .and_then(|c| c.get("tls_enabled"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let tls_ca_cert = str_field(creds, "tls_ca_cert").map(String::from);

        let sasl = match str_field(creds, "sasl_mechanism") {
            None => SaslConfig::None,
            Some(mech_str) => {
                let mech = SaslMechanism::from_name(mech_str)?;
                let username = str_field(creds, "sasl_username").unwrap_or("").to_string();
                let password = creds
                    .and_then(|c| c.get("sasl_password"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                match mech {
                    SaslMechanism::Plain => SaslConfig::Plain { username, password },
                    SaslMechanism::ScramSha256 => SaslConfig::ScramSha256 { username, password },
                    SaslMechanism::ScramSha512 => SaslConfig::ScramSha512 { username, password },
                    SaslMechanism::OAuthBearer => {
                        if let Some(token) = str_field(creds, "oauth_token") {
                            SaslConfig::OAuthBearer {
                                provider: Arc::new(StaticBearerTokenProvider::new(
                                    token.to_string(),
                                )),
                                extensions: Vec::new(),
                            }
                        } else if let (Some(tenant), Some(client_id), Some(client_secret)) = (
                            str_field(creds, "azure_tenant_id"),
                            str_field(creds, "azure_client_id"),
                            creds
                                .and_then(|c| c.get("azure_client_secret"))
                                .and_then(Value::as_str)
                                .filter(|s| !s.is_empty()),
                        ) {
                            let host = bootstrap_servers[0].host.clone();
                            let provider = AzureEntraTokenProvider::client_credentials(
                                tenant,
                                client_id,
                                client_secret,
                                host,
                            )?;
                            SaslConfig::OAuthBearer {
                                provider: Arc::new(provider),
                                extensions: Vec::new(),
                            }
                        } else {
                            return Err(KafkaPullError::InvalidConfig(
                                "OAUTHBEARER requires oauth_token or Entra credentials".into(),
                            ));
                        }
                    }
                }
            }
        };

        Ok(Self {
            source_id,
            bootstrap_servers,
            topics,
            group_id,
            auto_offset_reset,
            sasl,
            tls_enabled,
            tls_ca_cert,
            split_azure_records: false,
            persist_initial_checkpoint: false,
            is_azure_event_hubs: false,
            event_hub_name: None,
            azure_allowlist: None,
            allow_loopback_for_tests: false,
            fetch_max_wait_ms: 1_000,
            fetch_min_bytes: 1,
            fetch_max_bytes: 4 * 1024 * 1024,
            partition_max_bytes: 1024 * 1024,
            io_timeout: DEFAULT_IO_TIMEOUT,
            poll_idle_sleep: Duration::from_millis(250),
            initial_backoff: Duration::from_millis(500),
            max_backoff: Duration::from_secs(30),
            metadata_refresh_interval: Duration::from_secs(60),
        })
    }

    /// Parse an `azure_event_hubs` source configuration matching
    /// `nanosiem-parsers/src/source_configs/azure_event_hubs.rs`, enforcing SSRF
    /// host validation against Azure Event Hubs suffixes + `NANO_AZURE_ENDPOINT_ALLOWLIST`.
    pub fn from_azure_event_hubs_source(
        source_id: Uuid,
        conn: &Value,
        creds: Option<&Value>,
    ) -> Result<Self, KafkaPullError> {
        let allowlist = std::env::var(AZURE_ENDPOINT_ALLOWLIST_ENV).ok();
        Self::from_azure_event_hubs_source_with_allowlist(
            source_id,
            conn,
            creds,
            allowlist.as_deref(),
        )
    }

    /// Same as [`Self::from_azure_event_hubs_source`] with an explicit allowlist
    /// parameter (for deterministic, race-free unit/integration tests).
    pub fn from_azure_event_hubs_source_with_allowlist(
        source_id: Uuid,
        conn: &Value,
        creds: Option<&Value>,
        allowlist: Option<&str>,
    ) -> Result<Self, KafkaPullError> {
        let event_hub_name = str_field(Some(conn), "event_hub_name").ok_or_else(|| {
            KafkaPullError::InvalidConfig(
                "azure_event_hubs connection_config.event_hub_name is required".into(),
            )
        })?;
        if !is_valid_azure_entity_name(event_hub_name, 256) {
            return Err(KafkaPullError::InvalidConfig(
                "azure_event_hubs connection_config.event_hub_name is invalid".into(),
            ));
        }

        // Strictly point-forward: reject any start_position other than "latest".
        if let Some(start_pos) = str_field(Some(conn), "start_position") {
            if start_pos != "latest" {
                return Err(KafkaPullError::InvalidConfig(
                    "azure_event_hubs start_position must be \"latest\" (point-forward only)"
                        .into(),
                ));
            }
        }

        let consumer_group = str_field(Some(conn), "consumer_group")
            .unwrap_or(AZURE_DEFAULT_CONSUMER_GROUP)
            .to_string();
        if consumer_group != AZURE_DEFAULT_CONSUMER_GROUP
            && !is_valid_azure_entity_name(&consumer_group, 50)
        {
            return Err(KafkaPullError::InvalidConfig(
                "azure_event_hubs connection_config.consumer_group is invalid".into(),
            ));
        }

        let tls_ca_cert = str_field(creds, "tls_ca_cert").map(String::from);

        let (host, port, sasl) = if let Some(conn_str) = creds
            .and_then(|c| c.get("connection_string"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let (host, port) = parse_and_validate_eh_connection_string(conn_str, allowlist)?;
            let sasl = SaslConfig::Plain {
                username: "$ConnectionString".to_string(),
                password: conn_str.to_string(),
            };
            (host, port, sasl)
        } else {
            let raw_ns = str_field(Some(conn), "namespace").ok_or_else(|| {
                KafkaPullError::InvalidConfig(
                    "azure_event_hubs connection_config.namespace is required unless credential has connection_string"
                        .into(),
                )
            })?;
            let host = normalize_azure_namespace_host(raw_ns).ok_or_else(|| {
                KafkaPullError::InvalidConfig(
                    "azure_event_hubs connection_config.namespace is not a valid DNS name".into(),
                )
            })?;
            if !azure_event_hubs_host_allowed(&host, allowlist) {
                return Err(KafkaPullError::InvalidConfig(format!(
                    "azure_event_hubs namespace `{host}` is not under an Azure Event Hubs suffix ({}); set {AZURE_ENDPOINT_ALLOWLIST_ENV} to allow custom endpoints",
                    EVENT_HUBS_SUFFIXES.join(", ")
                )));
            }

            let tenant = str_field(creds, "azure_tenant_id");
            let client_id = str_field(creds, "azure_client_id");
            let client_secret = creds
                .and_then(|c| c.get("azure_client_secret"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty());

            let provider: Arc<dyn super::sasl::BearerTokenProvider> =
                match (tenant, client_id, client_secret) {
                    (Some(t), Some(c), Some(s)) => {
                        Arc::new(AzureEntraTokenProvider::client_credentials(t, c, s, &host)?)
                    }
                    (None, None, None) => Arc::new(AzureEntraTokenProvider::managed_identity(
                        &host,
                        str_field(creds, "managed_identity_client_id").map(String::from),
                    )?),
                    (None, Some(mi_client_id), None) => {
                        // User-assigned managed identity client_id without tenant/secret.
                        Arc::new(AzureEntraTokenProvider::managed_identity(
                            &host,
                            Some(mi_client_id.to_string()),
                        )?)
                    }
                    _ => {
                        return Err(KafkaPullError::InvalidConfig(
                            "partial Azure Entra credentials: azure_tenant_id, azure_client_id, and azure_client_secret must all be set together"
                                .into(),
                        ));
                    }
                };
            (
                host,
                AZURE_EVENT_HUBS_KAFKA_PORT,
                SaslConfig::OAuthBearer {
                    provider,
                    extensions: Vec::new(),
                },
            )
        };

        Ok(Self {
            source_id,
            bootstrap_servers: vec![BrokerAddr { host, port }],
            topics: vec![event_hub_name.to_string()],
            group_id: consumer_group,
            auto_offset_reset: AutoOffsetReset::Latest,
            sasl,
            tls_enabled: true,
            tls_ca_cert,
            split_azure_records: true,
            persist_initial_checkpoint: true,
            is_azure_event_hubs: true,
            event_hub_name: Some(event_hub_name.to_string()),
            azure_allowlist: allowlist.map(String::from),
            allow_loopback_for_tests: false,
            fetch_max_wait_ms: 1_000,
            fetch_min_bytes: 1,
            fetch_max_bytes: 4 * 1024 * 1024,
            partition_max_bytes: 1024 * 1024,
            io_timeout: DEFAULT_IO_TIMEOUT,
            poll_idle_sleep: Duration::from_millis(250),
            initial_backoff: Duration::from_millis(500),
            max_backoff: Duration::from_secs(30),
            metadata_refresh_interval: Duration::from_secs(60),
        })
    }
}

// ============================================================================
// Azure Event Hubs SSRF Validation & Records Batch Splitting
// ============================================================================

fn str_field<'a>(value: Option<&'a Value>, key: &str) -> Option<&'a str> {
    value
        .and_then(|v| v.get(key))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn is_valid_azure_entity_name(value: &str, max: usize) -> bool {
    let b = value.as_bytes();
    !b.is_empty()
        && b.len() <= max
        && b[0].is_ascii_alphanumeric()
        && b[b.len() - 1].is_ascii_alphanumeric()
        && b.iter()
            .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

/// Normalize a bare namespace name (`acme-logs`) to `acme-logs.servicebus.windows.net`
/// or clean up a full host (stripping `sb://` and trailing `/`).
pub fn normalize_azure_namespace_host(raw: &str) -> Option<String> {
    let host = raw
        .trim()
        .trim_start_matches("sb://")
        .trim_end_matches('/')
        .to_ascii_lowercase();
    let label_ok = |l: &str| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
    };
    if host.is_empty() || host.len() > 253 || !host.split('.').all(label_ok) {
        return None;
    }
    if host.contains('.') {
        Some(host)
    } else {
        Some(format!("{host}.{AZURE_EVENT_HUBS_DEFAULT_SUFFIX}"))
    }
}

/// SSRF boundary matching `nanosiem-parsers/src/source_configs/azure_event_hubs.rs`.
/// Only Azure Event Hubs cloud DNS suffixes or explicitly allowlisted hosts are permitted.
pub fn azure_event_hubs_host_allowed(host: &str, allowlist: Option<&str>) -> bool {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return false;
    }
    if host_matches_allowlist(&host, allowlist) {
        return true;
    }
    if host.parse::<IpAddr>().is_ok() || host.starts_with('[') {
        return false;
    }
    let label_ok = |l: &str| {
        !l.is_empty()
            && l.len() <= 63
            && l.bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
    };
    EVENT_HUBS_SUFFIXES.iter().any(|sfx| {
        host.strip_suffix(sfx)
            .and_then(|rest| rest.strip_suffix('.'))
            .is_some_and(|account| account.split('.').all(label_ok))
    })
}

fn host_matches_allowlist(host: &str, allowlist: Option<&str>) -> bool {
    allowlist
        .unwrap_or_default()
        .split(',')
        .map(|e| e.trim().to_ascii_lowercase())
        .filter(|e| !e.is_empty())
        .any(|entry| match entry.strip_prefix('.') {
            Some(sfx) => host.ends_with(&format!(".{sfx}")),
            None => host == entry,
        })
}

fn kafka_allow_loopback_env() -> bool {
    matches!(
        std::env::var(KAFKA_ALLOW_LOOPBACK_ENV)
            .map(|v| v.trim().to_ascii_lowercase())
            .as_deref(),
        Ok("1" | "true" | "yes" | "on")
    )
}

fn is_blocked_metadata_hostname(host: &str) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    matches!(
        h.as_str(),
        "metadata.google.internal"
            | "metadata.goog"
            | "169.254.169.254.nip.io"
            | "instance-data"
            | "kubernetes.default.svc"
    ) || h.ends_with(".kubernetes.default.svc")
}

/// Returns `true` for cloud metadata, link-local, unspecified, broadcast, and
/// multicast addresses that must NEVER be dialed as a Kafka broker (Pull P0-6).
fn is_always_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            // 169.254.0.0/16 (AWS/GCP/Azure IMDS + link-local)
            (o[0] == 169 && o[1] == 254)
                // 0.0.0.0/8 (unspecified / "this network", routes to localhost on Linux)
                || o[0] == 0
                // Azure WireServer host-only metadata service
                || o == [168, 63, 129, 16]
                || v4.is_broadcast()
                || v4.is_multicast()
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_always_blocked_ip(IpAddr::V4(v4));
            }
            let segs = v6.segments();
            v6.is_unspecified()
                // AWS EC2 IPv6 IMDS (fd00:ec2::254)
                || v6 == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)
                // Link-local fe80::/10
                || (segs[0] & 0xffc0) == 0xfe80
                || v6.is_multicast()
        }
    }
}

fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                v4.is_loopback()
            } else {
                v6.is_loopback()
            }
        }
    }
}

fn is_public_ip(ip: IpAddr) -> bool {
    crate::policy::check_ip(ip).is_ok()
}

/// Synchronous config-time SSRF guard blocking metadata hostnames and
/// cloud-metadata / unspecified IP literals before any socket is created.
fn validate_broker_host_static(host: &str) -> Result<(), KafkaPullError> {
    let trimmed = host.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b.is_ascii_control() || b == b' ') {
        return Err(KafkaPullError::InvalidConfig(
            "invalid Kafka broker host".into(),
        ));
    }
    if is_blocked_metadata_hostname(trimmed) {
        return Err(KafkaPullError::InvalidConfig(format!(
            "Kafka broker host `{trimmed}` is blocked (cloud metadata / internal control plane)"
        )));
    }
    let bare = trimmed.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = bare.parse::<IpAddr>() {
        if is_always_blocked_ip(ip) {
            return Err(KafkaPullError::InvalidConfig(format!(
                "Kafka broker IP `{ip}` is blocked (cloud metadata / link-local / unspecified)"
            )));
        }
    }
    Ok(())
}

/// Validate every resolved IP address for a Kafka broker (both bootstrap and
/// `Metadata`-advertised brokers) against Pull P0-6 SSRF rules:
/// - Always blocks cloud metadata (`169.254.0.0/16`, `fd00:ec2::254`,
///   `metadata.google.internal`, `168.63.129.16`) and unspecified (`0.0.0.0/8`, `::`).
/// - Blocks loopback (`127.0.0.0/8`, `::1`) unless `allow_loopback` is true.
/// - Prevents Metadata-redirect SSRF: when `is_metadata_redirect && bootstrap_all_public`,
///   refuses any non-public (RFC1918 / CGNAT / ULA / loopback / link-local) IP!
pub(crate) fn validate_resolved_broker_ips(
    host: &str,
    ips: &[IpAddr],
    is_metadata_redirect: bool,
    bootstrap_all_public: bool,
    allow_loopback: bool,
) -> Result<(), KafkaPullError> {
    validate_broker_host_static(host)?;
    if ips.is_empty() {
        return Err(KafkaPullError::InvalidConfig(format!(
            "Kafka broker `{host}` resolved to no IP addresses"
        )));
    }
    for &ip in ips {
        if is_always_blocked_ip(ip) {
            return Err(KafkaPullError::InvalidConfig(format!(
                "Kafka broker `{host}` resolved to blocked address `{ip}` (cloud metadata / link-local / unspecified)"
            )));
        }
        if is_loopback_ip(ip) && !allow_loopback {
            return Err(KafkaPullError::InvalidConfig(format!(
                "Kafka broker `{host}` resolved to loopback address `{ip}` (blocked by SSRF policy; set {KAFKA_ALLOW_LOOPBACK_ENV}=1 for local dev)"
            )));
        }
        if is_metadata_redirect && bootstrap_all_public && !is_public_ip(ip) {
            return Err(KafkaPullError::InvalidConfig(format!(
                "Metadata-redirect SSRF blocked: public bootstrap broker redirected to non-public address `{ip}` for host `{host}`"
            )));
        }
    }
    Ok(())
}

fn parse_and_validate_eh_connection_string(
    conn_str: &str,
    allowlist: Option<&str>,
) -> Result<(String, u16), KafkaPullError> {
    let mut endpoint_val: Option<&str> = None;
    for part in conn_str.split(';').map(str::trim).filter(|p| !p.is_empty()) {
        let Some((k, v)) = part.split_once('=') else {
            return Err(KafkaPullError::InvalidConfig(
                "Event Hubs connection string has a malformed segment".into(),
            ));
        };
        if k.trim().eq_ignore_ascii_case("endpoint") && endpoint_val.replace(v.trim()).is_some() {
            return Err(KafkaPullError::InvalidConfig(
                "Event Hubs connection string has more than one Endpoint".into(),
            ));
        }
    }
    let endpoint = endpoint_val.ok_or_else(|| {
        KafkaPullError::InvalidConfig("Event Hubs connection string is missing Endpoint".into())
    })?;
    let parsed = if endpoint.contains("://") {
        url::Url::parse(endpoint)
    } else {
        url::Url::parse(&format!("sb://{endpoint}"))
    }
    .map_err(|_| {
        KafkaPullError::InvalidConfig("Event Hubs connection string Endpoint is invalid".into())
    })?;

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(KafkaPullError::InvalidConfig(
            "Event Hubs Endpoint must not contain URL userinfo".into(),
        ));
    }
    let host = parsed
        .host_str()
        .map(|h| h.trim_start_matches('[').trim_end_matches(']').to_ascii_lowercase())
        .ok_or_else(|| {
            KafkaPullError::InvalidConfig("Event Hubs Endpoint has no host".into())
        })?;

    if !azure_event_hubs_host_allowed(&host, allowlist) {
        return Err(KafkaPullError::InvalidConfig(format!(
            "Event Hubs Endpoint host `{host}` is not an Azure Event Hubs endpoint (allowed: *.{}); set {AZURE_ENDPOINT_ALLOWLIST_ENV} for custom endpoints",
            EVENT_HUBS_SUFFIXES.join(", *.")
        )));
    }

    let port = match parsed.port() {
        Some(p) if p != AZURE_EVENT_HUBS_KAFKA_PORT => {
            if !host_matches_allowlist(&host, allowlist) {
                return Err(KafkaPullError::InvalidConfig(format!(
                    "Event Hubs Endpoint port {p} is disallowed for public Azure hosts (must be {AZURE_EVENT_HUBS_KAFKA_PORT})"
                )));
            }
            p
        }
        Some(p) => p,
        None => AZURE_EVENT_HUBS_KAFKA_PORT,
    };

    Ok((host, port))
}

/// Split an Azure Event Hubs message (`{"records": [...]}` or bare JSON array)
/// into individual event strings, capping at [`AZURE_RECORDS_CAP`] (`10_000`)
/// and appending a truncation marker event when exceeded.
///
/// Mirrors `nanosiem-parsers/src/source_configs/azure_event_hubs.rs::AZURE_RECORDS_SPLIT_VRL`:
/// - `{"records": [...]}` or `[...]` -> 1 event per record; empty array -> 0 events.
/// - Single JSON object without a `records` array, JSON scalar, or non-JSON text -> 1 event verbatim.
/// - Returns `(events, was_batch, was_truncated)`.
pub fn split_azure_records_batch_detailed(raw: &str) -> (Vec<String>, bool, bool) {
    let Some(ExpandedRecords {
        events: mut out,
        total,
    }) = expand_json_records(raw, "records", true, AZURE_RECORDS_CAP)
    else {
        return (vec![raw.to_string()], false, false);
    };
    let truncated = total > AZURE_RECORDS_CAP;

    if truncated {
        let marker = serde_json::json!({
            "nano_pull_error": "azure_records_truncated",
            "records_total": total,
            "records_kept": AZURE_RECORDS_CAP,
        })
        .to_string();
        out.push(marker);
    }

    (out, true, truncated)
}

/// Convenience wrapper returning just the expanded Azure Event Hubs messages.
pub fn split_azure_records_batch(raw: &str) -> Vec<String> {
    split_azure_records_batch_detailed(raw).0
}

// ============================================================================
// KafkaPullDriver
// ============================================================================

#[derive(Debug, Clone)]
struct PartitionState {
    topic: String,
    partition: i32,
    leader_id: i32,
    next_offset: i64,
}

/// A batch at the head of a partition that could not be decoded. The partition
/// waits for it, longer after every try, while the other partitions go on.
#[derive(Debug, Clone)]
struct StuckBatch {
    offset: i64,
    attempts: u32,
    retry_at: Instant,
    /// The batch was cut off or does not fit in a response: fetch the partition
    /// in a request of its own, asking for this many bytes. The first partition
    /// of a request always gets at least one whole batch (KIP-74), and when that
    /// request fails, no other partition is in it.
    fetch_bytes: Option<i32>,
    /// A request of its own failed for this batch before.
    failed_alone: bool,
}

/// A broker that stopped answering during a request for a single partition.
#[derive(Debug, Clone, Copy)]
struct LoneOutage {
    /// Outages since that broker last answered such a request.
    in_a_row: u32,
    /// No such request to this broker before this time.
    until: Instant,
}

/// First wait before an undecodable batch is fetched again; doubles every time.
/// With the default of five tries a damaged batch is skipped after about 4 minutes.
const POISON_RETRY_DELAY: Duration = Duration::from_secs(15);
const POISON_RETRY_DELAY_MAX: Duration = Duration::from_secs(5 * 60);

/// The largest fetch for a batch that was cut off. The rest of the frame is for
/// the response's own fields.
const MAX_CUT_OFF_FETCH_BYTES: usize = MAX_FRAME_SIZE - 1024 * 1024;

/// How long the first request for a single waiting partition may take. Doubles
/// with every try, up to the I/O timeout: the other partitions wait meanwhile.
const LONE_FETCH_TIMEOUT: Duration = Duration::from_secs(5);
/// After a failed request of that kind, no batch that failed on its own before is
/// asked for again for this many times as long as the request took.
const LONE_FETCH_PAUSE_FACTOR: u32 = 10;
/// The same for batches that never failed on their own; only a failed first try
/// starts this wait. So first tries that fail take at most 1/7 of the time and
/// repeated tries at most 1/11, however many partitions stall: more than three
/// quarters are left for the normal requests.
const FIRST_LONE_FETCH_PAUSE_FACTOR: u32 = 6;

/// How much to ask for after `failure`, or `None` when more room cannot help.
fn larger_fetch(previous: i32, kind: DecodeFailureKind) -> Option<i32> {
    let DecodeFailureKind::CutOff { needed } = kind else {
        return None;
    };
    if needed.is_some_and(|n| n > MAX_CUT_OFF_FETCH_BYTES) {
        return None;
    }
    let bytes = usize::try_from(previous)
        .unwrap_or(0)
        .saturating_mul(2)
        .max(needed.unwrap_or(0))
        .min(MAX_CUT_OFF_FETCH_BYTES);
    i32::try_from(bytes).ok()
}

/// Summary of a single [`KafkaPullDriver::poll_once`] cycle.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PollOutcome {
    pub records_fetched: usize,
    pub events_emitted: usize,
    pub backpressure: Option<Option<Duration>>,
    pub transient_error: Option<String>,
    pub metadata_refresh_needed: bool,
    pub partition_decode_errors: usize,
    /// Damaged or oversized batches given up on after repeated tries. Their
    /// events are lost; the partition moved on past them.
    pub poison_batches_skipped: usize,
    /// Brokers that answered a Fetch. Zero when every partition is waiting.
    pub leaders_fetched: usize,
    /// Non-`None` when one or more partitions returned a Kafka authorization/ACL
    /// error code (`29` TOPIC_AUTHORIZATION_FAILED, `30` GROUP_AUTHORIZATION_FAILED,
    /// `31` CLUSTER_AUTHORIZATION_FAILED, `58` SASL_AUTHENTICATION_FAILED).
    pub partition_auth_error: Option<i16>,
}

/// Kafka broker error code: `TOPIC_AUTHORIZATION_FAILED` (ACL deny).
pub const ERR_TOPIC_AUTHORIZATION_FAILED: i16 = 29;
/// Kafka broker error code: `GROUP_AUTHORIZATION_FAILED` (ACL deny).
pub const ERR_GROUP_AUTHORIZATION_FAILED: i16 = 30;
/// Kafka broker error code: `CLUSTER_AUTHORIZATION_FAILED` (ACL deny).
pub const ERR_CLUSTER_AUTHORIZATION_FAILED: i16 = 31;
/// Kafka broker error code: `SASL_AUTHENTICATION_FAILED`.
pub const ERR_SASL_AUTHENTICATION_FAILED: i16 = 58;

/// Auth circuit breaker integration key for the upstream Kafka/Event Hubs broker.
pub fn kafka_broker_circuit_key(source_id: Uuid) -> String {
    format!("cloud_pull:{source_id}")
}

/// Auth circuit breaker integration key for the downstream nano HEC sink of a
/// Kafka/Event Hubs source. Tracked separately from [`kafka_broker_circuit_key`]
/// so a healthy Kafka broker reconnect can never reset consecutive HEC `401`/`403`
/// failures back to zero.
pub fn kafka_hec_circuit_key(source_id: Uuid) -> String {
    format!("cloud_pull:{source_id}:hec")
}

/// Colon-terminated prefix matching all scoped child circuit keys under a cloud
/// pull source (e.g. `cloud_pull:<source_id>:hec`).
pub fn kafka_source_circuit_prefix(source_id: Uuid) -> String {
    format!("cloud_pull:{source_id}:")
}

/// Returns `true` for Kafka broker authentication/authorization error codes
/// (`29..=31` ACL denials and `58` SASL authentication failure).
pub const fn is_kafka_auth_error_code(code: i16) -> bool {
    matches!(
        code,
        ERR_TOPIC_AUTHORIZATION_FAILED
            | ERR_GROUP_AUTHORIZATION_FAILED
            | ERR_CLUSTER_AUTHORIZATION_FAILED
            | ERR_SASL_AUTHENTICATION_FAILED
    )
}

const fn kafka_auth_code_http_status(code: i16) -> u16 {
    if code == ERR_SASL_AUTHENTICATION_FAILED {
        401
    } else {
        403
    }
}

/// Classify genuine Kafka / Event Hubs authentication or authorization failures
/// (`SASL_AUTHENTICATION_FAILED = 58`, `TOPIC/GROUP/CLUSTER_AUTHORIZATION_FAILED = 29..=31`,
/// `SaslError::AuthenticationFailed`, or downstream `SinkError::Auth`). Never classifies
/// transient TCP/DNS/timeout/5xx errors as auth failures.
fn kafka_auth_status(err: &KafkaPullError) -> Option<u16> {
    match err {
        KafkaPullError::Sasl(SaslError::AuthenticationFailed(_))
        | KafkaPullError::Wire(WireError::Sasl(SaslError::AuthenticationFailed(_))) => Some(401),
        KafkaPullError::Sasl(SaslError::TokenAcquisition(msg))
        | KafkaPullError::Wire(WireError::Sasl(SaslError::TokenAcquisition(msg))) => {
            nanosiem_core::system_health::extract_auth_status_from_error(msg)
        }
        KafkaPullError::Wire(WireError::BrokerError { code, .. })
            if is_kafka_auth_error_code(*code) =>
        {
            Some(kafka_auth_code_http_status(*code))
        }
        KafkaPullError::Sink(SinkError::Auth(msg)) => {
            nanosiem_core::system_health::extract_auth_status_from_error(msg).or(Some(401))
        }
        _ => None,
    }
}

const POISON_QUEUE: &str = "cloud_pull:kafka";

/// Where to continue after giving up on the batch at `current`: past the batch,
/// never backwards, and never past the end of the partition.
fn offset_after_poison_batch(current: i64, skip_to: i64, high_watermark: i64) -> i64 {
    skip_to.min(high_watermark).max(current.saturating_add(1))
}

/// Production pure-Rust Kafka & Azure Event Hubs pull consumer driver.
pub struct KafkaPullDriver<C: CheckpointStore, S: BatchSink> {
    config: KafkaPullConfig,
    checkpoints: Arc<C>,
    sink: Arc<S>,
    tls_config: Option<Arc<rustls::ClientConfig>>,
    brokers: HashMap<i32, BrokerAddr>,
    connections: HashMap<i32, KafkaBrokerClient>,
    partitions: Vec<PartitionState>,
    last_metadata_refresh: Option<Instant>,
    bootstrap_all_public: bool,
    initialized: bool,
    circuit_key_override: Option<String>,
    credential_fingerprint: Option<String>,
    hec_credential_fingerprint: Option<String>,
    health_pool: Option<sqlx::PgPool>,
    poison_tracker: PoisonPillTracker,
    poison_retry_delay: Duration,
    /// Undecodable batches by partition key.
    stuck: HashMap<String, StuckBatch>,
    /// Partitions without an open "waiting" health event, by partition key.
    health_clean: HashSet<String>,
    /// Counts the polls; `first_in_fetch` holds the poll in which a partition
    /// (by key) last came first in its broker's Fetch.
    poll_count: u64,
    first_in_fetch: HashMap<String, u64>,
    /// No request before this time for a single waiting partition whose batch
    /// never failed on its own, and for one whose batch did.
    first_lone_fetch_after: Option<Instant>,
    lone_retry_after: Option<Instant>,
    /// By broker node.
    lone_outages: HashMap<i32, LoneOutage>,
}

/// What a request for a single waiting partition came to.
enum LoneFetch {
    Answered(Vec<FetchPartitionResponse>),
    /// The request failed, but the broker answers other requests.
    BatchFailed(KafkaPullError),
    /// The broker does not answer at all.
    BrokerDown(KafkaPullError),
    Cancelled,
}

impl<C: CheckpointStore, S: BatchSink> KafkaPullDriver<C, S> {
    pub fn new(
        config: KafkaPullConfig,
        checkpoints: Arc<C>,
        sink: Arc<S>,
    ) -> Result<Self, KafkaPullError> {
        let tls_config = if config.tls_enabled {
            Some(build_tls_config(config.tls_ca_cert.as_deref())?)
        } else {
            None
        };
        Ok(Self {
            config,
            checkpoints,
            sink,
            tls_config,
            brokers: HashMap::new(),
            connections: HashMap::new(),
            partitions: Vec::new(),
            last_metadata_refresh: None,
            bootstrap_all_public: false,
            initialized: false,
            circuit_key_override: None,
            credential_fingerprint: None,
            hec_credential_fingerprint: None,
            health_pool: None,
            poison_tracker: PoisonPillTracker::new(
                POISON_QUEUE,
                cloud_pull_poison_max_attempts(),
            ),
            poison_retry_delay: POISON_RETRY_DELAY,
            stuck: HashMap::new(),
            health_clean: HashSet::new(),
            poll_count: 0,
            first_in_fetch: HashMap::new(),
            first_lone_fetch_after: None,
            lone_retry_after: None,
            lone_outages: HashMap::new(),
        })
    }

    /// Wire shared circuit key, credential fingerprint, and PG health pool so
    /// SASL/ACL/HEC auth circuit transitions publish/resolve durably across processes.
    pub fn with_auth_circuit_context(
        mut self,
        source_id: Uuid,
        credential_fingerprint: String,
        health_pool: sqlx::PgPool,
    ) -> Self {
        self.circuit_key_override = Some(kafka_broker_circuit_key(source_id));
        self.credential_fingerprint = Some(credential_fingerprint);
        self.health_pool = Some(health_pool);
        self
    }

    /// Override how often a damaged batch is tried before it is skipped
    /// (default 5, `NANO_CLOUD_PULL_POISON_MAX_ATTEMPTS`).
    pub fn with_poison_max_attempts(mut self, max_attempts: u32) -> Self {
        self.poison_tracker = PoisonPillTracker::new(POISON_QUEUE, max_attempts);
        self
    }

    /// Override the first wait before an undecodable batch is fetched again.
    pub fn with_poison_retry_delay(mut self, delay: Duration) -> Self {
        self.poison_retry_delay = delay;
        self
    }

    /// What is known about the undecodable batch `p` is waiting for, if any.
    fn stuck_batch(&self, p: &PartitionState) -> Option<&StuckBatch> {
        self.stuck
            .get(&Self::partition_key(&p.topic, p.partition))
            .filter(|s| s.offset == p.next_offset)
    }

    fn health_event_key(&self, partition_key: &str) -> String {
        format!("kafka_pull:{}:{partition_key}", self.config.source_id)
    }

    fn health_event(
        &self,
        dedup_key: String,
        title: &str,
        summary: String,
        remediation: &str,
        context: Value,
    ) -> PublishHealthEvent {
        let mut event = PublishHealthEvent::new(
            dedup_key,
            HealthCategory::Ingestion,
            HealthSeverity::High,
            title,
            summary,
            "source_config",
            "cloud_pull_kafka",
        );
        event.resource_id = Some(self.config.source_id.to_string());
        event.diagnostic_context = context;
        event.remediation = Some(remediation.to_string());
        event
    }

    /// Store a health event for the admin. `false` when that failed.
    async fn publish_health(&self, event: PublishHealthEvent) -> bool {
        let Some(pool) = self
            .health_pool
            .clone()
            .or_else(nanosiem_core::system_health::global_health_pool)
        else {
            return true;
        };
        match SystemHealthRepository::new(pool).publish(&event).await {
            Ok(_) => true,
            Err(e) => {
                error!(
                    source_id = %self.config.source_id,
                    error = %sanitize_error_message(&e.to_string()),
                    "could not store the Kafka health event"
                );
                false
            }
        }
    }

    /// The partition delivers again: close its "waiting" health event, also one
    /// that an earlier run of this source opened.
    async fn clear_stuck(&mut self, partition_key: &str) {
        self.stuck.remove(partition_key);
        if !self.health_clean.insert(partition_key.to_string()) {
            return;
        }
        let Some(pool) = self
            .health_pool
            .clone()
            .or_else(nanosiem_core::system_health::global_health_pool)
        else {
            return;
        };
        let dedup_key = format!("{}:waiting", self.health_event_key(partition_key));
        if let Err(e) = SystemHealthRepository::new(pool).resolve_by_dedup_key(&dedup_key).await {
            self.health_clean.remove(partition_key);
            debug!(error = %e, "could not close the Kafka health event");
        }
    }

    /// Count a try for the batch at the head of partition `p_idx` and keep the
    /// partition waiting. Returns the number of tries.
    fn wait_for_batch(
        &mut self,
        p_idx: usize,
        reason: &str,
        fetch_bytes: Option<i32>,
        first_retry_now: bool,
    ) -> u32 {
        let p = &self.partitions[p_idx];
        let key = Self::partition_key(&p.topic, p.partition);
        let offset = p.next_offset;
        let before = self.stuck_batch(p);
        let attempts = before.map_or(0, |s| s.attempts).saturating_add(1);
        let failed_alone = before.is_some_and(|s| s.failed_alone);
        // The first retry of a cut-off batch asks for more, so it need not wait.
        let delay = if attempts == 1 && first_retry_now {
            Duration::ZERO
        } else {
            self.poison_retry_delay
                .saturating_mul(1u32 << (attempts - 1).min(16))
                .min(POISON_RETRY_DELAY_MAX)
        };
        error!(
            source_id = %self.config.source_id,
            topic = %p.topic,
            partition = p.partition,
            offset,
            attempts,
            retry_in_ms = delay.as_millis() as u64,
            error = %reason,
            "Kafka batch could not be read; this partition waits, the others go on"
        );
        self.stuck.insert(
            key,
            StuckBatch {
                offset,
                attempts,
                retry_at: Instant::now() + delay,
                fetch_bytes,
                failed_alone,
            },
        );
        attempts
    }

    /// Tell the admin that partition `p_idx` waits for a batch.
    async fn publish_waiting(&mut self, p_idx: usize, reason: &str, attempts: u32) {
        let PartitionState {
            topic,
            partition,
            next_offset: offset,
            ..
        } = self.partitions[p_idx].clone();
        let key = Self::partition_key(&topic, partition);
        self.health_clean.remove(&key);
        let event = self.health_event(
            format!("{}:waiting", self.health_event_key(&key)),
            "A Kafka partition is waiting on logs nano cannot read",
            format!(
                "Partition {partition} of topic '{topic}' stopped at offset {offset}: {reason}. \
                 No logs are lost. nano keeps trying, and the other partitions go on."
            ),
            "Update nano if a newer version supports this Kafka format, or change the \
             producer's compression or batch size. The partition goes on by itself once \
             the batch can be read.",
            serde_json::json!({
                "source_id": self.config.source_id,
                "topic": topic,
                "partition": partition,
                "offset": offset,
                "attempts": attempts,
                "error": reason,
            }),
        );
        self.publish_health(event).await;
    }

    /// A response that is full cuts off the batch where it ends, unless that is
    /// the first one: nothing is wrong with the batch. `true` when that is all
    /// that happened to partition `p_idx`; its offset stays, and nothing is
    /// reported.
    fn cut_off_by_full_response(&mut self, p_idx: usize, kind: DecodeFailureKind, was_first: bool) -> bool {
        let DecodeFailureKind::CutOff { needed } = kind else {
            return false;
        };
        let partition_max = self.config.partition_max_bytes;
        if was_first {
            return false;
        }
        if let Some(needed) = needed {
            // It arrives whole when the partition's turn to be first comes.
            return i32::try_from(needed).is_ok_and(|n| n <= partition_max);
        }
        // Too little arrived to see the size. Ask for the partition first next
        // time, but in a request of its own: if this batch breaks its request, the
        // others are not in it.
        let p = &self.partitions[p_idx];
        let key = Self::partition_key(&p.topic, p.partition);
        let before = self.stuck_batch(p);
        let waiting = StuckBatch {
            offset: p.next_offset,
            attempts: before.map_or(0, |s| s.attempts),
            retry_at: Instant::now(),
            fetch_bytes: Some(partition_max),
            failed_alone: before.is_some_and(|s| s.failed_alone),
        };
        self.stuck.insert(key, waiting);
        true
    }

    /// Decide what happens with the undecodable batch at the head of partition
    /// `p_idx`: wait and try again, or, when it is proven to be unusable and the
    /// tries are used up, skip it. Other partitions are not affected.
    async fn handle_undecodable_batch(
        &mut self,
        p_idx: usize,
        high_watermark: i64,
        failure: DecodeFailure,
        was_first: bool,
        outcome: &mut PollOutcome,
    ) -> Result<(), KafkaPullError> {
        if self.cut_off_by_full_response(p_idx, failure.kind, was_first) {
            return Ok(());
        }
        let source_kind = self.metric_source_kind();
        let PartitionState {
            topic,
            partition,
            next_offset: offset,
            ..
        } = self.partitions[p_idx].clone();
        let key = Self::partition_key(&topic, partition);
        let reason = sanitize_error_message(&failure.error);

        outcome.partition_decode_errors += 1;
        metrics::counter!(
            "nano_cloud_pull_errors_total",
            "source_type" => source_kind,
            "kind" => "decode"
        )
        .increment(1);

        let before = self
            .stuck_batch(&self.partitions[p_idx])
            .and_then(|s| s.fetch_bytes);
        let larger = larger_fetch(before.unwrap_or(self.config.partition_max_bytes), failure.kind);
        let fetch_bytes = match failure.kind {
            // No larger fetch can help, but the batch still needs its own request.
            DecodeFailureKind::CutOff { .. } => larger.or(Some(self.config.partition_max_bytes)),
            // A batch that arrived whole only on its own stays on its own.
            _ => before,
        };
        let attempts = self.wait_for_batch(p_idx, &reason, fetch_bytes, larger.is_some());

        let DecodeFailureKind::Unusable { skip_to } = failure.kind else {
            if attempts > 1 || larger.is_none() {
                self.publish_waiting(p_idx, &reason, attempts).await;
            }
            return Ok(());
        };

        let PoisonVerdict::DeadLetter { attempts, .. } = self
            .poison_tracker
            .record_failure(&format!("{key}:{offset}"), chrono::Utc::now())
        else {
            return Ok(());
        };
        let resume_offset = offset_after_poison_batch(offset, skip_to, high_watermark);
        let last_offset = resume_offset - 1;
        let event = self.health_event(
            format!("{}:skipped:{offset}-{last_offset}", self.health_event_key(&key)),
            "Kafka logs were skipped because their batch is unusable",
            format!(
                "nano skipped offsets {offset} to {last_offset} in partition {partition} of topic \
                 '{topic}' after {attempts} tries: {reason}. The logs in this batch were not ingested."
            ),
            "Check the Kafka brokers and the producer of this topic for disk, memory or network \
             errors. If you still have these logs, send them again.",
            serde_json::json!({
                "source_id": self.config.source_id,
                "topic": topic,
                "partition": partition,
                "first_skipped_offset": offset,
                "last_skipped_offset": last_offset,
                "attempts": attempts,
                "error": reason,
            }),
        );
        // Never skip silently: without the health event the batch is kept.
        if !self.publish_health(event).await {
            return Ok(());
        }
        self.checkpoints
            .save_offset(self.config.source_id, &key, resume_offset)
            .await
            .map_err(KafkaPullError::Checkpoint)?;
        self.partitions[p_idx].next_offset = resume_offset;
        self.stuck.remove(&key);
        outcome.poison_batches_skipped += 1;
        metrics::counter!(
            "nano_cloud_pull_dead_letter_events_total",
            "driver" => source_kind,
            "reason" => "poison_batch"
        )
        .increment(1);
        error!(
            source_id = %self.config.source_id,
            topic = %topic,
            partition,
            first_skipped_offset = offset,
            resume_offset,
            attempts,
            error = %reason,
            "skipped an unusable Kafka batch; its events are not ingested"
        );
        Ok(())
    }

    /// Supply a dedicated credential fingerprint for the downstream HEC sink
    /// auth circuit (`cloud_pull:<source_id>:hec`) so rotating broker SASL
    /// credentials does not falsely reset an open HEC `401` circuit.
    pub fn with_hec_credential_fingerprint(mut self, fingerprint: String) -> Self {
        self.hec_credential_fingerprint = Some(fingerprint);
        self
    }

    pub fn config(&self) -> &KafkaPullConfig {
        &self.config
    }

    /// Partition checkpoint key format (`{topic}:{partition}`).
    pub fn partition_key(topic: &str, partition: i32) -> String {
        format!("{topic}:{partition}")
    }

    fn metric_source_kind(&self) -> &'static str {
        if self.config.is_azure_event_hubs {
            "azure_event_hubs"
        } else {
            "kafka"
        }
    }

    fn allow_loopback_for_host(&self, host: &str) -> bool {
        if self.config.allow_loopback_for_tests || kafka_allow_loopback_env() {
            return true;
        }
        if self.config.is_azure_event_hubs {
            let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
            return host_matches_allowlist(&h, self.config.azure_allowlist.as_deref());
        }
        false
    }

    /// Resolve `host:port`, enforce SSRF + operator egress-deny + Metadata-redirect
    /// checks on EVERY resolved IP, and return the pinned `Vec<SocketAddr>` so
    /// TCP dialing cannot suffer DNS-rebinding TOCTOU (Pull P0-6).
    async fn resolve_and_validate_broker_addrs(
        &self,
        host: &str,
        port: u16,
        is_metadata_redirect: bool,
    ) -> Result<Vec<SocketAddr>, KafkaPullError> {
        if self.config.is_azure_event_hubs
            && !azure_event_hubs_host_allowed(host, self.config.azure_allowlist.as_deref())
        {
            return Err(KafkaPullError::InvalidConfig(format!(
                "Metadata advertised disallowed non-Azure Event Hubs broker host `{host}`"
            )));
        }
        validate_broker_host_static(host)?;

        let host_lower = host.trim().trim_end_matches('.').to_ascii_lowercase();
        let egress_deny = crate::service::runner::platform_egress_deny(
            std::env::var("CONNECTOR_EGRESS_DENY_CIDRS").ok().as_deref(),
            std::env::var("CONNECTOR_EGRESS_DENY_HOSTS").ok().as_deref(),
        )
        .map_err(KafkaPullError::InvalidConfig)?;
        if egress_deny.denies_host(&host_lower) {
            return Err(KafkaPullError::InvalidConfig(format!(
                "Kafka broker host `{host}` is denied by CONNECTOR_EGRESS_DENY_HOSTS"
            )));
        }

        let resolved: Vec<SocketAddr> =
            timeout(self.config.io_timeout, tokio::net::lookup_host((host, port)))
                .await
                .map_err(|_| KafkaPullError::Wire(WireError::Timeout("dns_resolve")))?
                .map_err(|e| KafkaPullError::Wire(WireError::Io(e)))?
                .collect();

        let ips: Vec<IpAddr> = resolved.iter().map(SocketAddr::ip).collect();
        validate_resolved_broker_ips(
            host,
            &ips,
            is_metadata_redirect,
            self.bootstrap_all_public,
            self.allow_loopback_for_host(host),
        )?;

        for &ip in &ips {
            if egress_deny.denies_ip(ip) {
                return Err(KafkaPullError::InvalidConfig(format!(
                    "Kafka broker `{host}` resolved to `{ip}`, denied by CONNECTOR_EGRESS_DENY_CIDRS"
                )));
            }
        }

        Ok(resolved)
    }

    /// Connect to a bootstrap broker, discover topics/partitions/leaders via
    /// `Metadata`, load durable checkpoints from `CheckpointStore`, and resolve
    /// uncheckpointed partitions via `ListOffsets`.
    pub async fn discover_and_init(&mut self) -> Result<(), KafkaPullError> {
        let (_keep_alive_tx, mut never_cancel) = watch::channel(false);
        self.discover_and_init_cancellable(&mut never_cancel).await
    }

    /// Cancellable variant of [`Self::discover_and_init`] honoring `cancel`
    /// during DNS resolution, TCP/TLS connect, SASL, `Metadata`, and `ListOffsets`.
    pub async fn discover_and_init_cancellable(
        &mut self,
        cancel: &mut watch::Receiver<bool>,
    ) -> Result<(), KafkaPullError> {
        if is_cancelled(cancel) {
            return Ok(());
        }

        let mut last_err: Option<KafkaPullError> = None;
        let mut bootstrap_client: Option<(BrokerAddr, KafkaBrokerClient)> = None;
        let mut bootstrap_all_public = true;
        let mut resolved_any_bootstrap = false;

        let bootstrap_list = self.config.bootstrap_servers.clone();
        for addr in &bootstrap_list {
            if is_cancelled(cancel) {
                return Ok(());
            }
            let validated_addrs = tokio::select! {
                biased;
                _ = wait_cancelled(cancel) => return Ok(()),
                res = self.resolve_and_validate_broker_addrs(&addr.host, addr.port, false) => {
                    match res {
                        Ok(addrs) => addrs,
                        Err(e) => {
                            warn!(
                                source_id = %self.config.source_id,
                                broker_host = %addr.host,
                                broker_port = addr.port,
                                error = %sanitize_error_message(&e.to_string()),
                                "Kafka bootstrap broker rejected by SSRF/DNS validation"
                            );
                            last_err = Some(e);
                            continue;
                        }
                    }
                }
            };
            resolved_any_bootstrap = true;
            if validated_addrs.iter().any(|sa| !is_public_ip(sa.ip())) {
                bootstrap_all_public = false;
            }

            let conn_res = tokio::select! {
                biased;
                _ = wait_cancelled(cancel) => return Ok(()),
                res = KafkaBrokerClient::connect_and_authenticate_pinned(
                    &addr.host,
                    &validated_addrs,
                    self.tls_config.clone(),
                    &self.config.sasl,
                    self.config.io_timeout,
                ) => res,
            };
            match conn_res {
                Ok(client) => {
                    bootstrap_client = Some((addr.clone(), client));
                    break;
                }
                Err(e) => {
                    warn!(
                        source_id = %self.config.source_id,
                        broker_host = %addr.host,
                        broker_port = addr.port,
                        error = %sanitize_error_message(&e.to_string()),
                        "failed to connect to Kafka bootstrap broker"
                    );
                    last_err = Some(KafkaPullError::Wire(e));
                }
            }
        }

        let Some((boot_addr, mut client)) = bootstrap_client else {
            return Err(match last_err {
                Some(e) => e,
                None => KafkaPullError::NoReachableBrokers,
            });
        };

        // Also check remaining bootstrap IP literals so a mixed public+private
        // bootstrap list is not misclassified as public-only.
        for addr in &bootstrap_list {
            let bare = addr.host.trim_start_matches('[').trim_end_matches(']');
            if let Ok(ip) = bare.parse::<IpAddr>() {
                if !is_public_ip(ip) {
                    bootstrap_all_public = false;
                }
            }
        }
        self.bootstrap_all_public = resolved_any_bootstrap && bootstrap_all_public;

        let metadata = tokio::select! {
            biased;
            _ = wait_cancelled(cancel) => return Ok(()),
            res = client.metadata(&self.config.topics) => res?,
        };
        self.brokers.clear();
        let mut matched_boot_node: Option<i32> = None;
        for b in &metadata.brokers {
            if let Ok(port) = u16::try_from(b.port) {
                // Enforce SSRF, Azure allowlist, egress-deny, AND public->private
                // Metadata-redirect protection on EVERY broker advertised by Metadata!
                let _validated = tokio::select! {
                    biased;
                    _ = wait_cancelled(cancel) => return Ok(()),
                    res = self.resolve_and_validate_broker_addrs(&b.host, port, true) => res?,
                };
                let addr = BrokerAddr {
                    host: b.host.clone(),
                    port,
                };
                if addr == boot_addr {
                    matched_boot_node = Some(b.node_id);
                }
                self.brokers.insert(b.node_id, addr);
            }
        }

        // Reuse the authenticated bootstrap connection if its host:port matches
        // an advertised broker node.
        self.connections.clear();
        if let Some(node_id) = matched_boot_node {
            self.connections.insert(node_id, client);
        } else if metadata.brokers.len() == 1 {
            // Single-broker fallback (e.g. broker advertising a different host alias).
            self.connections.insert(metadata.brokers[0].node_id, client);
        }

        // Preserve any already-known in-memory next_offsets on metadata refresh.
        let existing_offsets: HashMap<(String, i32), i64> = self
            .partitions
            .iter()
            .map(|p| ((p.topic.clone(), p.partition), p.next_offset))
            .collect();

        let mut discovered = Vec::new();
        let mut metadata_auth_error: Option<i16> = None;
        for topic_meta in metadata.topics {
            if is_cancelled(cancel) {
                return Ok(());
            }
            if topic_meta.error_code != ERR_NONE {
                if is_kafka_auth_error_code(topic_meta.error_code) {
                    metadata_auth_error = Some(topic_meta.error_code);
                }
                warn!(
                    source_id = %self.config.source_id,
                    topic = %topic_meta.name,
                    error_code = topic_meta.error_code,
                    "Kafka Metadata returned topic error"
                );
                continue;
            }
            for p in topic_meta.partitions {
                if is_cancelled(cancel) {
                    return Ok(());
                }
                if p.error_code != ERR_NONE || p.leader_id < 0 {
                    if is_kafka_auth_error_code(p.error_code) {
                        metadata_auth_error = Some(p.error_code);
                    }
                    warn!(
                        source_id = %self.config.source_id,
                        topic = %topic_meta.name,
                        partition = p.partition_id,
                        error_code = p.error_code,
                        "Kafka Metadata returned partition error or missing leader"
                    );
                    continue;
                }
                let next_offset = if let Some(&known) =
                    existing_offsets.get(&(topic_meta.name.clone(), p.partition_id))
                {
                    known
                } else {
                    match self
                        .resolve_initial_offset_cancellable(
                            &topic_meta.name,
                            p.partition_id,
                            p.leader_id,
                            cancel,
                        )
                        .await?
                    {
                        Some(off) => off,
                        None => return Ok(()),
                    }
                };
                discovered.push(PartitionState {
                    topic: topic_meta.name.clone(),
                    partition: p.partition_id,
                    leader_id: p.leader_id,
                    next_offset,
                });
            }
        }

        if discovered.is_empty() {
            if let Some(code) = metadata_auth_error {
                return Err(KafkaPullError::Wire(WireError::BrokerError {
                    context: "Metadata",
                    code,
                }));
            }
        }

        self.partitions = discovered;
        self.last_metadata_refresh = Some(Instant::now());
        self.initialized = true;
        // The outage is over, and with it the wait it caused. Not for a broker that
        // stops answering every time it is asked for a waiting batch.
        let now = Instant::now();
        for outage in self.lone_outages.values_mut().filter(|o| o.in_a_row < 2) {
            outage.until = now;
        }
        info!(
            source_id = %self.config.source_id,
            source_kind = self.metric_source_kind(),
            partitions = self.partitions.len(),
            "initialized Kafka/Event Hubs pull consumer"
        );
        Ok(())
    }

    async fn ensure_broker_conn_cancellable(
        &mut self,
        node_id: i32,
        cancel: &mut watch::Receiver<bool>,
    ) -> Result<Option<&mut KafkaBrokerClient>, KafkaPullError> {
        if !self.connections.contains_key(&node_id) {
            let addr = self
                .brokers
                .get(&node_id)
                .cloned()
                .ok_or(KafkaPullError::NoReachableBrokers)?;
            let validated_addrs = tokio::select! {
                biased;
                _ = wait_cancelled(cancel) => return Ok(None),
                res = self.resolve_and_validate_broker_addrs(&addr.host, addr.port, true) => res?,
            };
            let conn = tokio::select! {
                biased;
                _ = wait_cancelled(cancel) => return Ok(None),
                res = KafkaBrokerClient::connect_and_authenticate_pinned(
                    &addr.host,
                    &validated_addrs,
                    self.tls_config.clone(),
                    &self.config.sasl,
                    self.config.io_timeout,
                ) => res?,
            };
            self.connections.insert(node_id, conn);
        }
        Ok(Some(
            self.connections.get_mut(&node_id).expect("inserted above"),
        ))
    }

    async fn resolve_initial_offset_cancellable(
        &mut self,
        topic: &str,
        partition: i32,
        leader_id: i32,
        cancel: &mut watch::Receiver<bool>,
    ) -> Result<Option<i64>, KafkaPullError> {
        let key = Self::partition_key(topic, partition);
        if let Some(saved) = self
            .checkpoints
            .load_offset(self.config.source_id, &key)
            .await
            .map_err(KafkaPullError::Checkpoint)?
        {
            debug!(
                source_id = %self.config.source_id,
                partition_key = %key,
                offset = saved,
                "resuming partition from durable checkpoint"
            );
            return Ok(Some(saved));
        }

        let ts = self.config.auto_offset_reset.list_offsets_timestamp();
        let Some(offset) = self
            .query_partition_offset_cancellable(leader_id, topic, partition, ts, cancel)
            .await?
        else {
            return Ok(None);
        };

        // Point-forward Event Hubs (or explicitly configured sources) persist the
        // initial `latest` checkpoint immediately so a restart before traffic arrives
        // resumes from the connect-time end rather than dropping intervening events.
        if self.config.persist_initial_checkpoint {
            self.checkpoints
                .save_offset(self.config.source_id, &key, offset)
                .await
                .map_err(KafkaPullError::Checkpoint)?;
        }

        info!(
            source_id = %self.config.source_id,
            partition_key = %key,
            initial_offset = offset,
            reset = ?self.config.auto_offset_reset,
            "initialized uncheckpointed partition via ListOffsets"
        );
        Ok(Some(offset))
    }

    async fn query_partition_offset_cancellable(
        &mut self,
        leader_id: i32,
        topic: &str,
        partition: i32,
        timestamp: i64,
        cancel: &mut watch::Receiver<bool>,
    ) -> Result<Option<i64>, KafkaPullError> {
        let Some(conn) = self.ensure_broker_conn_cancellable(leader_id, cancel).await? else {
            return Ok(None);
        };
        let parts = [(partition, timestamp)];
        let req = [(topic, parts.as_slice())];
        let resp = tokio::select! {
            biased;
            _ = wait_cancelled(cancel) => {
                self.connections.remove(&leader_id);
                return Ok(None);
            }
            res = conn.list_offsets(&req) => res?,
        };
        let entry = resp
            .into_iter()
            .find(|r| r.topic == topic && r.partition == partition)
            .ok_or_else(|| {
                KafkaPullError::Wire(WireError::Protocol(
                    "ListOffsets response missing requested partition".into(),
                ))
            })?;
        if entry.error_code != ERR_NONE {
            return Err(KafkaPullError::Wire(WireError::BrokerError {
                context: "ListOffsets",
                code: entry.error_code,
            }));
        }
        Ok(Some(entry.offset.max(0)))
    }

    /// Execute one fetch-emit-checkpoint cycle across all assigned partitions.
    ///
    /// **Durability invariant**: `checkpoints.save_offset` is called ONLY after
    /// `sink.emit_batch` returns `Ok(())`. On `SinkError::Backpressure` or
    /// `SinkError::Transient`, the offset is NOT advanced and the next poll
    /// re-fetches the exact same offset.
    pub async fn poll_once(&mut self) -> Result<PollOutcome, KafkaPullError> {
        let (_keep_alive_tx, mut never_cancel) = watch::channel(false);
        self.poll_once_cancellable(&mut never_cancel).await
    }

    /// Cancellable variant of [`Self::poll_once`] used by [`Self::run`] (Pull P0-7):
    /// wraps broker `connect` and `fetch` in `tokio::select!` so shutdown or lease
    /// loss cancels in-flight broker I/O immediately instead of blocking until
    /// `fetch_max_wait_ms` / `io_timeout`.
    pub async fn poll_once_cancellable(
        &mut self,
        cancel: &mut watch::Receiver<bool>,
    ) -> Result<PollOutcome, KafkaPullError> {
        if is_cancelled(cancel) {
            return Ok(PollOutcome::default());
        }
        if !self.initialized {
            self.discover_and_init_cancellable(cancel).await?;
            if is_cancelled(cancel) || !self.initialized {
                return Ok(PollOutcome::default());
            }
        }

        let mut outcome = PollOutcome::default();
        let source_kind = self.metric_source_kind();

        // Group partition indices by leader_id so each leader receives one batched Fetch.
        let mut by_leader: HashMap<i32, Vec<usize>> = HashMap::new();
        // A partition that waits for an undecodable batch sits this poll out, and
        // one that waits for a cut-off batch gets a request of its own below.
        let now = Instant::now();
        for (idx, p) in self.partitions.iter().enumerate() {
            if self
                .stuck_batch(p)
                .is_none_or(|s| s.fetch_bytes.is_none() && s.retry_at <= now)
            {
                by_leader.entry(p.leader_id).or_default().push(idx);
            }
        }

        // A response has a size limit and a decode budget, both spent in request
        // order, and only the first partition is sure to get a whole batch. So the
        // one that was first longest ago comes first. A partition waits for each of
        // the others once at most, whichever of them sit out a poll.
        self.poll_count += 1;
        for indices in by_leader.values_mut() {
            indices.sort_by_cached_key(|&idx| {
                let p = &self.partitions[idx];
                let key = Self::partition_key(&p.topic, p.partition);
                self.first_in_fetch.get(&key).copied().unwrap_or(0)
            });
            if let Some(&first) = indices.first() {
                let p = &self.partitions[first];
                self.first_in_fetch
                    .insert(Self::partition_key(&p.topic, p.partition), self.poll_count);
            }
        }

        let mut requests: VecDeque<(i32, Vec<usize>, i32)> = by_leader
            .into_iter()
            .map(|(leader_id, indices)| (leader_id, indices, self.config.fetch_max_wait_ms))
            .collect();
        let mut failed_leaders: HashSet<i32> = HashSet::new();
        let mut leader_successes = 0usize;
        let mut healthy_partitions = 0usize;
        let mut last_leader_err: Option<KafkaPullError> = None;

        while let Some((leader_id, indices, fetch_max_wait_ms)) = requests.pop_front() {
            if is_cancelled(cancel) {
                return Ok(outcome);
            }
            if failed_leaders.contains(&leader_id) {
                continue;
            }
            // Group requested partitions by topic for FetchRequest.
            let mut topic_entries: Vec<(String, Vec<FetchPartitionRequest>)> = Vec::new();
            let mut topic_slots: HashMap<&str, usize> = HashMap::new();
            for &idx in &indices {
                let p = &self.partitions[idx];
                let slot = *topic_slots.entry(p.topic.as_str()).or_insert_with(|| {
                    topic_entries.push((p.topic.clone(), Vec::new()));
                    topic_entries.len() - 1
                });
                topic_entries[slot].1.push(FetchPartitionRequest {
                    partition: p.partition,
                    fetch_offset: p.next_offset,
                    max_bytes: self.config.partition_max_bytes,
                });
            }
            let topic_refs: Vec<(&str, &[FetchPartitionRequest])> = topic_entries
                .iter()
                .map(|(t, ps)| (t.as_str(), ps.as_slice()))
                .collect();

            let fetch_min_bytes = self.config.fetch_min_bytes;
            let fetch_max_bytes = self.config.fetch_max_bytes;

            let conn_opt = match self.ensure_broker_conn_cancellable(leader_id, cancel).await {
                Ok(c) => c,
                Err(e) => {
                    self.connections.remove(&leader_id);
                    outcome.metadata_refresh_needed = true;
                    failed_leaders.insert(leader_id);
                    metrics::counter!(
                        "nano_cloud_pull_errors_total",
                        "source_type" => source_kind,
                        "kind" => "connect"
                    )
                    .increment(1);
                    warn!(
                        source_id = %self.config.source_id,
                        leader_id,
                        error = %sanitize_error_message(&e.to_string()),
                        "Kafka leader connect failed; continuing sibling leaders"
                    );
                    last_leader_err = Some(e);
                    continue;
                }
            };
            let Some(conn) = conn_opt else {
                return Ok(outcome);
            };

            let fetch_result = tokio::select! {
                biased;
                _ = wait_cancelled(cancel) => {
                    // Drop connection so partial unread bytes cannot corrupt future RPCs.
                    self.connections.remove(&leader_id);
                    return Ok(outcome);
                }
                res = conn.fetch(
                    fetch_max_wait_ms,
                    fetch_min_bytes,
                    fetch_max_bytes,
                    &topic_refs,
                ) => res,
            };

            let responses = match fetch_result {
                Ok(r) => {
                    leader_successes += 1;
                    outcome.leaders_fetched += 1;
                    r
                }
                // The broker works, but one partition starts with a batch that
                // does not fit in a response. Find it by asking for each alone.
                Err(WireError::FrameSizeOutOfBounds(size)) if size > MAX_FRAME_SIZE as i32 => {
                    self.connections.remove(&leader_id);
                    if let [p_idx] = indices[..] {
                        leader_successes += 1;
                        outcome.leaders_fetched += 1;
                        let failure = DecodeFailure {
                            error: WireError::FrameSizeOutOfBounds(size).to_string(),
                            kind: DecodeFailureKind::CutOff {
                                needed: usize::try_from(size).ok(),
                            },
                        };
                        self.handle_undecodable_batch(p_idx, 0, failure, true, &mut outcome).await?;
                    } else {
                        // An empty partition answers at once.
                        for idx in indices.into_iter().rev() {
                            requests.push_front((leader_id, vec![idx], 0));
                        }
                    }
                    continue;
                }
                Err(e) => {
                    self.connections.remove(&leader_id);
                    outcome.metadata_refresh_needed = true;
                    failed_leaders.insert(leader_id);
                    metrics::counter!(
                        "nano_cloud_pull_errors_total",
                        "source_type" => source_kind,
                        "kind" => "fetch"
                    )
                    .increment(1);
                    warn!(
                        source_id = %self.config.source_id,
                        leader_id,
                        error = %sanitize_error_message(&e.to_string()),
                        "Kafka Fetch failed for leader; continuing sibling leaders"
                    );
                    last_leader_err = Some(KafkaPullError::Wire(e));
                    continue;
                }
            };

            if !self
                .process_responses(
                    leader_id,
                    indices[0],
                    responses,
                    cancel,
                    &mut outcome,
                    &mut healthy_partitions,
                )
                .await?
            {
                return Ok(outcome);
            }
        }

        // Partitions that wait for a cut-off batch, each alone in its request: one
        // whose batch never failed that way, then one whose batch did. Neither kind
        // can keep the other waiting.
        for failed_before in [false, true] {
            let Some(p_idx) = self.next_lone_fetch(failed_before, &failed_leaders) else {
                continue;
            };
            let leader_id = self.partitions[p_idx].leader_id;
            let started = Instant::now();
            let answer = self.lone_fetch(p_idx, cancel).await;
            let took = started.elapsed();
            match answer {
                LoneFetch::Cancelled => return Ok(outcome),
                LoneFetch::Answered(responses) => {
                    self.lone_outages.remove(&leader_id);
                    leader_successes += 1;
                    outcome.leaders_fetched += 1;
                    if !self
                        .process_responses(
                            leader_id,
                            p_idx,
                            responses,
                            cancel,
                            &mut outcome,
                            &mut healthy_partitions,
                        )
                        .await?
                    {
                        return Ok(outcome);
                    }
                }
                LoneFetch::BatchFailed(e) => {
                    self.lone_outages.remove(&leader_id);
                    let now = Instant::now();
                    self.lone_retry_after = Some(now + took.saturating_mul(LONE_FETCH_PAUSE_FACTOR));
                    if !failed_before {
                        self.first_lone_fetch_after =
                            Some(now + took.saturating_mul(FIRST_LONE_FETCH_PAUSE_FACTOR));
                    }
                    metrics::counter!(
                        "nano_cloud_pull_errors_total",
                        "source_type" => source_kind,
                        "kind" => "fetch"
                    )
                    .increment(1);
                    let reason = sanitize_error_message(&e.to_string());
                    let p = &self.partitions[p_idx];
                    let key = Self::partition_key(&p.topic, p.partition);
                    let fetch_bytes = self.stuck_batch(p).and_then(|s| s.fetch_bytes);
                    let attempts = self.wait_for_batch(p_idx, &reason, fetch_bytes, false);
                    if let Some(stuck) = self.stuck.get_mut(&key) {
                        stuck.failed_alone = true;
                    }
                    self.publish_waiting(p_idx, &reason, attempts).await;
                }
                // Not the batch's fault: its tries stay as they are.
                LoneFetch::BrokerDown(e) => {
                    let in_a_row = self.lone_outages.get(&leader_id).map_or(0, |o| o.in_a_row);
                    self.lone_outages.insert(
                        leader_id,
                        LoneOutage {
                            in_a_row: in_a_row.saturating_add(1),
                            until: Instant::now() + took.saturating_mul(LONE_FETCH_PAUSE_FACTOR),
                        },
                    );
                    outcome.metadata_refresh_needed = true;
                    failed_leaders.insert(leader_id);
                    warn!(
                        source_id = %self.config.source_id,
                        leader_id,
                        error = %sanitize_error_message(&e.to_string()),
                        "Kafka leader does not answer; a waiting partition is tried again later"
                    );
                    last_leader_err = Some(e);
                }
            }
        }

        if leader_successes == 0 {
            if let Some(err) = last_leader_err {
                return Err(err);
            }
        }

        if let Some(code) = outcome.partition_auth_error {
            if healthy_partitions == 0 {
                return Err(KafkaPullError::Wire(WireError::BrokerError {
                    context: "Fetch",
                    code,
                }));
            }
        }

        if self.last_metadata_refresh.is_some_and(|t| {
            t.elapsed() >= self.config.metadata_refresh_interval
        }) {
            outcome.metadata_refresh_needed = true;
        }

        Ok(outcome)
    }

    fn expand_records(&self, records: Vec<KafkaRecord>) -> Vec<KafkaBatchEvent> {
        if !self.config.split_azure_records {
            return records
                .into_iter()
                .map(|r| KafkaBatchEvent {
                    topic: r.topic,
                    partition: r.partition,
                    offset: r.offset,
                    timestamp_ms: r.timestamp_ms,
                    key: r.key,
                    message: String::from_utf8_lossy(&r.value).into_owned(),
                    headers: r.headers,
                    event_hub_name: self.config.event_hub_name.clone(),
                    is_truncation_marker: false,
                })
                .collect();
        }

        let mut out = Vec::with_capacity(records.len());
        for r in records {
            let raw = String::from_utf8_lossy(&r.value);
            let (expanded, was_batch, was_truncated) = split_azure_records_batch_detailed(&raw);
            let total_out = expanded.len();
            for (idx, msg) in expanded.into_iter().enumerate() {
                let is_marker = was_truncated && idx + 1 == total_out;
                out.push(KafkaBatchEvent {
                    topic: r.topic.clone(),
                    partition: r.partition,
                    offset: r.offset,
                    timestamp_ms: r.timestamp_ms,
                    key: if was_batch { None } else { r.key.clone() },
                    message: msg,
                    // Pull P0-1: Preserve outer Event Hubs envelope headers/properties
                    // on every exploded record so KafkaHecBatchSink + CloudPullRouter
                    // can evaluate `properties.*` routing rules identically to Vector.
                    headers: r.headers.clone(),
                    event_hub_name: self.config.event_hub_name.clone(),
                    is_truncation_marker: is_marker,
                });
            }
        }
        out
    }

    /// The partition whose cut-off batch is fetched next, among those whose batch
    /// did (`failed_before`) or did not yet fail in a request of its own: the one
    /// that is due longest, on a broker that did not just fail.
    fn next_lone_fetch(&self, failed_before: bool, failed_leaders: &HashSet<i32>) -> Option<usize> {
        let now = Instant::now();
        let after = if failed_before { self.lone_retry_after } else { self.first_lone_fetch_after };
        if after.is_some_and(|t| t > now) {
            return None;
        }
        self.partitions
            .iter()
            .enumerate()
            .filter(|(_, p)| !failed_leaders.contains(&p.leader_id))
            .filter(|(_, p)| self.lone_outages.get(&p.leader_id).is_none_or(|o| o.until <= now))
            .filter_map(|(idx, p)| Some((self.stuck_batch(p)?, idx)))
            .filter(|(s, _)| s.fetch_bytes.is_some() && s.retry_at <= now)
            .filter(|(s, _)| s.failed_alone == failed_before)
            .min_by_key(|(s, _)| s.retry_at)
            .map(|(_, idx)| idx)
    }

    /// Fetch partition `p_idx` in a request of its own. When that fails, ask the
    /// broker something small, to tell a batch that cannot be fetched from a
    /// broker that is down.
    async fn lone_fetch(&mut self, p_idx: usize, cancel: &mut watch::Receiver<bool>) -> LoneFetch {
        let PartitionState {
            topic,
            partition,
            leader_id,
            next_offset,
        } = self.partitions[p_idx].clone();
        let mut max_bytes = self.config.partition_max_bytes;
        let mut attempts = 1;
        if let Some(stuck) = self.stuck.get_mut(&Self::partition_key(&topic, partition)) {
            max_bytes = stuck.fetch_bytes.unwrap_or(max_bytes);
            attempts = stuck.attempts;
            // Whatever the answer is, the next waiting partition gets its turn.
            stuck.retry_at = Instant::now() + self.poison_retry_delay;
        }
        let io_timeout = self.config.io_timeout;
        let limit = LONE_FETCH_TIMEOUT
            .saturating_mul(1u32 << attempts.saturating_sub(1).min(8))
            .min(io_timeout);
        let (max_wait_ms, min_bytes) = (self.config.fetch_max_wait_ms, self.config.fetch_min_bytes);
        let request = [FetchPartitionRequest {
            partition,
            fetch_offset: next_offset,
            max_bytes,
        }];
        let topics = [(topic.as_str(), &request[..])];

        let fetched = tokio::time::timeout(limit, async {
            let Some(conn) = self.ensure_broker_conn_cancellable(leader_id, cancel).await? else {
                return Ok::<_, KafkaPullError>(None);
            };
            tokio::select! {
                biased;
                _ = wait_cancelled(cancel) => Ok(None),
                res = conn.fetch(max_wait_ms, min_bytes, max_bytes, &topics) => {
                    res.map(Some).map_err(KafkaPullError::Wire)
                }
            }
        })
        .await
        .unwrap_or(Err(KafkaPullError::Wire(WireError::Timeout("read"))));
        let error = match fetched {
            Ok(Some(responses)) => return LoneFetch::Answered(responses),
            Ok(None) => {
                // Unread bytes must not be taken for the next answer.
                self.connections.remove(&leader_id);
                return LoneFetch::Cancelled;
            }
            Err(e) => e,
        };
        self.connections.remove(&leader_id);

        let topics = self.config.topics.clone();
        let probed = tokio::time::timeout(LONE_FETCH_TIMEOUT.min(io_timeout), async {
            let Some(conn) = self.ensure_broker_conn_cancellable(leader_id, cancel).await? else {
                return Ok::<_, KafkaPullError>(false);
            };
            tokio::select! {
                biased;
                _ = wait_cancelled(cancel) => Ok(false),
                res = conn.metadata(&topics) => res.map(|_| true).map_err(KafkaPullError::Wire),
            }
        })
        .await
        .unwrap_or(Err(KafkaPullError::Wire(WireError::Timeout("read"))));
        if !matches!(probed, Ok(true)) {
            self.connections.remove(&leader_id);
        }
        match probed {
            Ok(true) => LoneFetch::BatchFailed(error),
            Ok(false) => LoneFetch::Cancelled,
            Err(e) => LoneFetch::BrokerDown(e),
        }
    }

    /// Deliver what a Fetch returned and advance the checkpoints. `false` ends
    /// the poll: it was cancelled, or the sink asked for a pause. `first_idx` is
    /// the partition that came first in the request.
    async fn process_responses(
        &mut self,
        leader_id: i32,
        first_idx: usize,
        responses: Vec<FetchPartitionResponse>,
        cancel: &mut watch::Receiver<bool>,
        outcome: &mut PollOutcome,
        healthy_partitions: &mut usize,
    ) -> Result<bool, KafkaPullError> {
        let source_kind = self.metric_source_kind();
        for part_resp in responses {
            if is_cancelled(cancel) {
                return Ok(false);
            }
            let Some(p_idx) = self.partitions.iter().position(|p| {
                p.topic == part_resp.topic && p.partition == part_resp.partition
            }) else {
                continue;
            };

            // Pull P0-3: isolate per-partition decode errors (corrupted CRC,
            // zip-bomb cap, malformed compression frame) so sibling partitions
            // on the same broker continue without connection drop or starvation.
            if let Some(failure) = part_resp.decode_failure {
                self.handle_undecodable_batch(
                    p_idx,
                    part_resp.high_watermark,
                    failure,
                    p_idx == first_idx,
                    outcome,
                )
                .await?;
                continue;
            }

            match part_resp.error_code {
                ERR_NONE => {
                    *healthy_partitions += 1;
                }
                ERR_OFFSET_OUT_OF_RANGE => {
                    let reset_ts = self.config.auto_offset_reset.list_offsets_timestamp();
                    let reset_offset = match self
                        .query_partition_offset_cancellable(
                            leader_id,
                            &part_resp.topic,
                            part_resp.partition,
                            reset_ts,
                            cancel,
                        )
                        .await
                    {
                        Ok(Some(off)) => off,
                        Ok(None) => return Ok(false),
                        Err(e) => {
                            metrics::counter!(
                                "nano_cloud_pull_errors_total",
                                "source_type" => source_kind,
                                "kind" => "list_offsets"
                            )
                            .increment(1);
                            warn!(
                                source_id = %self.config.source_id,
                                topic = %part_resp.topic,
                                partition = part_resp.partition,
                                error = %sanitize_error_message(&e.to_string()),
                                "Kafka ListOffsets reset failed; continuing sibling partitions"
                            );
                            continue;
                        }
                    };
                    let key = Self::partition_key(&part_resp.topic, part_resp.partition);
                    warn!(
                        source_id = %self.config.source_id,
                        partition_key = %key,
                        old_offset = self.partitions[p_idx].next_offset,
                        new_offset = reset_offset,
                        "Kafka OFFSET_OUT_OF_RANGE; resetting partition offset"
                    );
                    self.checkpoints
                        .save_offset(self.config.source_id, &key, reset_offset)
                        .await
                        .map_err(KafkaPullError::Checkpoint)?;
                    self.partitions[p_idx].next_offset = reset_offset;
                    continue;
                }
                ERR_NOT_LEADER_OR_FOLLOWER | ERR_UNKNOWN_TOPIC_OR_PARTITION => {
                    warn!(
                        source_id = %self.config.source_id,
                        topic = %part_resp.topic,
                        partition = part_resp.partition,
                        error_code = part_resp.error_code,
                        "partition leader changed; scheduling metadata refresh"
                    );
                    outcome.metadata_refresh_needed = true;
                    continue;
                }
                code if is_kafka_auth_error_code(code) => {
                    outcome.partition_auth_error = Some(code);
                    metrics::counter!(
                        "nano_cloud_pull_errors_total",
                        "source_type" => source_kind,
                        "kind" => "auth"
                    )
                    .increment(1);
                    warn!(
                        source_id = %self.config.source_id,
                        topic = %part_resp.topic,
                        partition = part_resp.partition,
                        error_code = code,
                        "Kafka Fetch returned authorization/ACL error"
                    );
                    continue;
                }
                other => {
                    metrics::counter!(
                        "nano_cloud_pull_errors_total",
                        "source_type" => source_kind,
                        "kind" => "partition_error"
                    )
                    .increment(1);
                    warn!(
                        source_id = %self.config.source_id,
                        topic = %part_resp.topic,
                        partition = part_resp.partition,
                        error_code = other,
                        "Kafka Fetch returned partition error"
                    );
                    continue;
                }
            }

            let current_offset = self.partitions[p_idx].next_offset;
            let max_record_next = part_resp
                .records
                .iter()
                .map(|r| r.offset.saturating_add(1))
                .max();
            let candidate_next = match (part_resp.next_offset, max_record_next) {
                (Some(a), Some(b)) => Some(a.max(b)),
                (Some(a), None) => Some(a),
                (None, Some(b)) => Some(b),
                (None, None) => None,
            };

            let Some(next_offset) = candidate_next else {
                continue;
            };
            if next_offset <= current_offset && part_resp.records.is_empty() {
                continue;
            }
            let key = Self::partition_key(&part_resp.topic, part_resp.partition);
            self.poison_tracker.record_success(&format!("{key}:{current_offset}"));
            self.clear_stuck(&key).await;

            outcome.records_fetched += part_resp.records.len();
            let batch_bytes: u64 = part_resp
                .records
                .iter()
                .map(|r| r.value.len() as u64)
                .sum();
            let events = self.expand_records(part_resp.records);
            let event_count = events.len();

            if !events.is_empty() {
                match self.sink.emit_batch(events).await {
                    Ok(()) => {
                        // ONLY advance checkpoint after downstream sink confirms durability!
                        self.checkpoints
                            .save_offset(self.config.source_id, &key, next_offset)
                            .await
                            .map_err(KafkaPullError::Checkpoint)?;
                        self.partitions[p_idx].next_offset = next_offset;
                        outcome.events_emitted += event_count;
                        metrics::counter!(
                            "nano_cloud_pull_events_total",
                            "source_type" => source_kind
                        )
                        .increment(event_count as u64);
                        metrics::counter!(
                            "nano_cloud_pull_bytes_total",
                            "source_type" => source_kind
                        )
                        .increment(batch_bytes);
                    }
                    Err(SinkError::Backpressure { retry_after }) => {
                        // DO NOT advance checkpoint or in-memory offset!
                        metrics::counter!(
                            "nano_cloud_pull_errors_total",
                            "source_type" => source_kind,
                            "kind" => "backpressure"
                        )
                        .increment(1);
                        outcome.backpressure = Some(retry_after);
                        return Ok(false);
                    }
                    Err(SinkError::Transient(msg)) => {
                        // DO NOT advance checkpoint or in-memory offset!
                        metrics::counter!(
                            "nano_cloud_pull_errors_total",
                            "source_type" => source_kind,
                            "kind" => "transient"
                        )
                        .increment(1);
                        outcome.transient_error = Some(sanitize_error_message(&msg));
                        return Ok(false);
                    }
                    Err(err @ (SinkError::Auth(_) | SinkError::Fatal(_))) => {
                        metrics::counter!(
                            "nano_cloud_pull_errors_total",
                            "source_type" => source_kind,
                            "kind" => "fatal"
                        )
                        .increment(1);
                        return Err(KafkaPullError::Sink(err));
                    }
                }
            } else if next_offset > current_offset {
                // Control batch or empty Azure `{"records": []}` envelope:
                // no events to emit, advance checkpoint so we do not spin.
                self.checkpoints
                    .save_offset(self.config.source_id, &key, next_offset)
                    .await
                    .map_err(KafkaPullError::Checkpoint)?;
                self.partitions[p_idx].next_offset = next_offset;
            }
        }
        Ok(true)
    }

    /// Run the continuous pull loop until `shutdown` receives `true` or is closed.
    pub async fn run(&mut self, mut shutdown: watch::Receiver<bool>) -> Result<(), KafkaPullError> {
        let mut backoff = self.config.initial_backoff;
        let circuits = nanosiem_core::system_health::global_auth_circuit_registry();
        let broker_key = self
            .circuit_key_override
            .clone()
            .unwrap_or_else(|| kafka_broker_circuit_key(self.config.source_id));
        let hec_key = format!("{broker_key}:hec");
        let display_name = format!("{} ({})", self.metric_source_kind(), self.config.source_id);
        let hec_display_name = format!("{} HEC ({})", self.metric_source_kind(), self.config.source_id);
        let cred_fp = self.credential_fingerprint.clone();
        let hec_cred_fp = self.hec_credential_fingerprint.clone();
        let health_pool = self
            .health_pool
            .clone()
            .or_else(nanosiem_core::system_health::global_health_pool);

        loop {
            if is_cancelled(&shutdown) {
                return Ok(());
            }

            if !self.initialized {
                match self.discover_and_init_cancellable(&mut shutdown).await {
                    Ok(()) => {
                        if is_cancelled(&shutdown) {
                            return Ok(());
                        }
                        // Do NOT clear broker_key or hec_key here: Metadata/ListOffsets
                        // only proves Describe permission (not Fetch Read ACLs, nor
                        // downstream HEC token validity). Broker auth clears only after
                        // a clean Fetch poll, and HEC auth clears only after a delivered batch.
                        backoff = self.config.initial_backoff;
                    }
                    Err(KafkaPullError::InvalidConfig(e)) => {
                        return Err(KafkaPullError::InvalidConfig(e));
                    }
                    Err(KafkaPullError::Checkpoint(e)) if e.starts_with("lease_lost:") => {
                        return Err(KafkaPullError::Checkpoint(e));
                    }
                    Err(e) => {
                        let safe = sanitize_error_message(&e.to_string());
                        let wait = if let Some(status) = kafka_auth_status(&e) {
                            let outcome = circuits.record_auth_failure(
                                &broker_key,
                                &display_name,
                                status,
                                &safe,
                                chrono::Utc::now(),
                                cred_fp.as_deref(),
                            );
                            if let Some(ref pool) = health_pool {
                                nanosiem_core::system_health::publish_auth_circuit_if_opened(
                                    pool,
                                    circuits,
                                    &broker_key,
                                    &outcome,
                                    "cloud_pull_kafka",
                                )
                                .await;
                            }
                            match outcome {
                                nanosiem_core::system_health::AuthFailureOutcome::CircuitOpened {
                                    ..
                                } => circuits.config().cooldown,
                                _ => backoff,
                            }
                        } else {
                            circuits.record_non_auth_error(&broker_key, chrono::Utc::now());
                            backoff
                        };
                        warn!(
                            source_id = %self.config.source_id,
                            backoff_ms = wait.as_millis() as u64,
                            error = %safe,
                            "Kafka/Event Hubs init failed; backing off"
                        );
                        if wait_or_shutdown(&mut shutdown, wait).await {
                            return Ok(());
                        }
                        backoff = (backoff * 2).min(self.config.max_backoff);
                        continue;
                    }
                }
            }

            match self.poll_once_cancellable(&mut shutdown).await {
                Ok(outcome) => {
                    if is_cancelled(&shutdown) {
                        return Ok(());
                    }
                    if let Some(code) = outcome.partition_auth_error {
                        let status = kafka_auth_code_http_status(code);
                        let err_msg = format!("Kafka Fetch partition ACL/auth error code {code}");
                        let auth_out = circuits.record_auth_failure(
                            &broker_key,
                            &display_name,
                            status,
                            &err_msg,
                            chrono::Utc::now(),
                            cred_fp.as_deref(),
                        );
                        if let Some(ref pool) = health_pool {
                            nanosiem_core::system_health::publish_auth_circuit_if_opened(
                                pool,
                                circuits,
                                &broker_key,
                                &auth_out,
                                "cloud_pull_kafka",
                            )
                            .await;
                        }
                    } else if outcome.transient_error.is_none() && outcome.leaders_fetched > 0 {
                        let closed = circuits.record_success(
                            &broker_key,
                            chrono::Utc::now(),
                            cred_fp.as_deref(),
                        );
                        if let Some(ref pool) = health_pool {
                            nanosiem_core::system_health::resolve_auth_circuit_if_closed(
                                pool,
                                &broker_key,
                                closed,
                            )
                            .await;
                        }
                    }
                    if outcome.events_emitted > 0 {
                        let hec_closed = circuits.record_success(
                            &hec_key,
                            chrono::Utc::now(),
                            hec_cred_fp.as_deref(),
                        );
                        if let Some(ref pool) = health_pool {
                            nanosiem_core::system_health::resolve_auth_circuit_if_closed(
                                pool,
                                &hec_key,
                                hec_closed,
                            )
                            .await;
                        }
                    }
                    if let Some(retry_after) = outcome.backpressure {
                        let wait = retry_after.unwrap_or(backoff).min(self.config.max_backoff);
                        warn!(
                            source_id = %self.config.source_id,
                            wait_ms = wait.as_millis() as u64,
                            "downstream backpressure; retrying same offset without advancing checkpoint"
                        );
                        if wait_or_shutdown(&mut shutdown, wait).await {
                            return Ok(());
                        }
                        backoff = (backoff * 2).min(self.config.max_backoff);
                        continue;
                    }
                    if let Some(err) = outcome.transient_error {
                        warn!(
                            source_id = %self.config.source_id,
                            wait_ms = backoff.as_millis() as u64,
                            error = %err,
                            "transient sink error; retrying same offset"
                        );
                        if wait_or_shutdown(&mut shutdown, backoff).await {
                            return Ok(());
                        }
                        backoff = (backoff * 2).min(self.config.max_backoff);
                        continue;
                    }

                    backoff = self.config.initial_backoff;

                    if outcome.metadata_refresh_needed {
                        self.initialized = false;
                    } else if outcome.records_fetched == 0
                        && wait_or_shutdown(&mut shutdown, self.config.poll_idle_sleep).await
                    {
                        return Ok(());
                    }
                }
                Err(KafkaPullError::Sink(SinkError::Auth(msg))) => {
                    let safe = sanitize_error_message(&msg);
                    let status = nanosiem_core::system_health::extract_auth_status_from_error(&safe)
                        .unwrap_or(401);
                    let auth_out = circuits.record_auth_failure(
                        &hec_key,
                        &hec_display_name,
                        status,
                        &safe,
                        chrono::Utc::now(),
                        hec_cred_fp.as_deref(),
                    );
                    if let Some(ref pool) = health_pool {
                        nanosiem_core::system_health::publish_auth_circuit_if_opened(
                            pool,
                            circuits,
                            &hec_key,
                            &auth_out,
                            "cloud_pull_hec",
                        )
                        .await;
                    }
                    return Err(KafkaPullError::Sink(SinkError::Auth(msg)));
                }
                Err(KafkaPullError::Sink(err @ SinkError::Fatal(_))) => {
                    return Err(KafkaPullError::Sink(err));
                }
                Err(KafkaPullError::InvalidConfig(e)) => {
                    return Err(KafkaPullError::InvalidConfig(e));
                }
                Err(KafkaPullError::Checkpoint(e)) if e.starts_with("lease_lost:") => {
                    return Err(KafkaPullError::Checkpoint(e));
                }
                Err(e) => {
                    let safe = sanitize_error_message(&e.to_string());
                    let wait = if let Some(status) = kafka_auth_status(&e) {
                        let outcome = circuits.record_auth_failure(
                            &broker_key,
                            &display_name,
                            status,
                            &safe,
                            chrono::Utc::now(),
                            cred_fp.as_deref(),
                        );
                        if let Some(ref pool) = health_pool {
                            nanosiem_core::system_health::publish_auth_circuit_if_opened(
                                pool,
                                circuits,
                                &broker_key,
                                &outcome,
                                "cloud_pull_kafka",
                            )
                            .await;
                        }
                        match outcome {
                            nanosiem_core::system_health::AuthFailureOutcome::CircuitOpened {
                                ..
                            } => circuits.config().cooldown,
                            _ => backoff,
                        }
                    } else {
                        circuits.record_non_auth_error(&broker_key, chrono::Utc::now());
                        backoff
                    };
                    warn!(
                        source_id = %self.config.source_id,
                        backoff_ms = wait.as_millis() as u64,
                        error = %safe,
                        "Kafka/Event Hubs poll error; reconnecting after backoff"
                    );
                    self.initialized = false;
                    self.connections.clear();
                    if wait_or_shutdown(&mut shutdown, wait).await {
                        return Ok(());
                    }
                    backoff = (backoff * 2).min(self.config.max_backoff);
                }
            }
        }
    }
}

/// Outcome of a non-destructive Kafka / Azure Event Hubs peek.
#[derive(Debug, Clone, Default)]
pub struct KafkaPeekSummary {
    pub broker_count: usize,
    pub partition_count: usize,
    pub messages_inspected: usize,
    pub samples: Vec<String>,
}

struct NoopBatchSink;

#[async_trait::async_trait]
impl BatchSink for NoopBatchSink {
    async fn emit_batch(&self, _events: Vec<KafkaBatchEvent>) -> Result<(), SinkError> {
        Ok(())
    }
}

/// Maximum bootstrap brokers probed during a single `peek_kafka_samples` call.
const MAX_PEEK_BOOTSTRAP_BROKERS: usize = 5;

/// Standard Kafka & Azure Event Hubs ports permitted during interactive
/// `test-pull` peeks (matches NAN-939 port-scan prevention).
const ALLOWED_KAFKA_PEEK_PORTS: &[u16] = &[9092, 9093, 9094, 9095, 9096, 9098, 19092, 29092];

fn kafka_allow_private_peek_env() -> bool {
    matches!(
        std::env::var("NANO_KAFKA_ALLOW_PRIVATE_PEEK")
            .map(|v| v.trim().to_ascii_lowercase())
            .as_deref(),
        Ok("1" | "true" | "yes" | "on")
    )
}

/// Non-destructively connect to Kafka / Azure Event Hubs, verify TLS + SASL +
/// topic metadata, and read up to `max_samples` recent records using `ListOffsets`
/// + `Fetch`. NEVER joins a consumer group, NEVER commits offsets, and NEVER
/// writes to `cloud_pull_checkpoints`.
///
/// Security guardrails (enforced whenever `!config.allow_loopback_for_tests`):
/// - Caps bootstrap broker list at 5 entries (anti-DoS).
/// - Restricts broker ports to standard Kafka/Event Hubs ports (anti-port-scan).
/// - Rejects private / RFC1918 / CGNAT / ULA / loopback / link-local / IMDS IPs
///   on both bootstrap and Metadata-advertised brokers unless the operator sets
///   `NANO_KAFKA_ALLOW_PRIVATE_PEEK=1`.
pub async fn peek_kafka_samples(
    mut config: KafkaPullConfig,
    max_samples: usize,
) -> Result<KafkaPeekSummary, KafkaPullError> {
    let want = max_samples.clamp(1, 12);
    config.io_timeout = config.io_timeout.min(Duration::from_secs(8));
    config.fetch_max_wait_ms = 500;
    config.persist_initial_checkpoint = false;

    if !config.allow_loopback_for_tests {
        if config.bootstrap_servers.len() > MAX_PEEK_BOOTSTRAP_BROKERS {
            return Err(KafkaPullError::InvalidConfig(format!(
                "bootstrap_servers exceeds test-pull cap of {MAX_PEEK_BOOTSTRAP_BROKERS} brokers"
            )));
        }
        for addr in &config.bootstrap_servers {
            if !ALLOWED_KAFKA_PEEK_PORTS.contains(&addr.port) {
                return Err(KafkaPullError::InvalidConfig(format!(
                    "Kafka broker port {} is blocked for test-pull (allowed Kafka ports: 9092-9096, 9098, 19092, 29092)",
                    addr.port
                )));
            }
        }
    }

    let allow_private = config.allow_loopback_for_tests || kafka_allow_private_peek_env();

    let mut driver = KafkaPullDriver::new(
        config,
        Arc::new(super::checkpoint::MemoryCheckpointStore::new()),
        Arc::new(NoopBatchSink),
    )?;
    let (_cancel_tx, mut cancel_rx) = watch::channel(false);

    // 1. Connect to first reachable validated bootstrap broker (enforcing SSRF,
    //    egress-deny, Azure Event Hubs allowlist, public-IP policy, and DNS pinning).
    let mut last_err: Option<KafkaPullError> = None;
    let mut bootstrap_client: Option<(BrokerAddr, KafkaBrokerClient)> = None;
    let mut bootstrap_all_public = true;
    let mut resolved_any_bootstrap = false;

    let bootstrap_list = driver.config.bootstrap_servers.clone();
    for addr in &bootstrap_list {
        let validated_addrs = match driver
            .resolve_and_validate_broker_addrs(&addr.host, addr.port, false)
            .await
        {
            Ok(addrs) => addrs,
            Err(e) => {
                last_err = Some(e);
                continue;
            }
        };
        if !allow_private {
            if let Some(non_pub) = validated_addrs.iter().find(|sa| !is_public_ip(sa.ip())) {
                last_err = Some(KafkaPullError::InvalidConfig(format!(
                    "Kafka broker `{}` resolved to private/non-public address `{}` (blocked by SSRF policy)",
                    addr.host,
                    non_pub.ip()
                )));
                continue;
            }
        }
        resolved_any_bootstrap = true;
        if validated_addrs.iter().any(|sa| !is_public_ip(sa.ip())) {
            bootstrap_all_public = false;
        }

        match KafkaBrokerClient::connect_and_authenticate_pinned(
            &addr.host,
            &validated_addrs,
            driver.tls_config.clone(),
            &driver.config.sasl,
            driver.config.io_timeout,
        )
        .await
        {
            Ok(client) => {
                bootstrap_client = Some((addr.clone(), client));
                break;
            }
            Err(e) => {
                last_err = Some(KafkaPullError::Wire(e));
            }
        }
    }

    let Some((boot_addr, mut client)) = bootstrap_client else {
        return Err(last_err.unwrap_or(KafkaPullError::NoReachableBrokers));
    };

    for addr in &bootstrap_list {
        let bare = addr.host.trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = bare.parse::<IpAddr>() {
            if !is_public_ip(ip) {
                bootstrap_all_public = false;
            }
        }
    }
    driver.bootstrap_all_public = resolved_any_bootstrap && bootstrap_all_public;

    // 2. Fetch Metadata for requested topics and validate every advertised broker.
    let metadata = client.metadata(&driver.config.topics).await?;
    let broker_count = metadata.brokers.len().max(1);
    let mut matched_boot_node: Option<i32> = None;
    for b in &metadata.brokers {
        if let Ok(port) = u16::try_from(b.port) {
            if !driver.config.allow_loopback_for_tests && !ALLOWED_KAFKA_PEEK_PORTS.contains(&port) {
                return Err(KafkaPullError::InvalidConfig(format!(
                    "Metadata advertised disallowed Kafka broker port {port}"
                )));
            }
            let validated = driver
                .resolve_and_validate_broker_addrs(&b.host, port, true)
                .await?;
            if !allow_private {
                if let Some(non_pub) = validated.iter().find(|sa| !is_public_ip(sa.ip())) {
                    return Err(KafkaPullError::InvalidConfig(format!(
                        "Metadata advertised private/non-public broker `{}` ({}) (blocked by SSRF policy)",
                        b.host,
                        non_pub.ip()
                    )));
                }
            }
            let addr = BrokerAddr {
                host: b.host.clone(),
                port,
            };
            if addr == boot_addr {
                matched_boot_node = Some(b.node_id);
            }
            driver.brokers.insert(b.node_id, addr);
        }
    }
    if let Some(node_id) = matched_boot_node {
        driver.connections.insert(node_id, client);
    } else if metadata.brokers.len() == 1 {
        driver.connections.insert(metadata.brokers[0].node_id, client);
    }

    let mut topic_partitions: Vec<(String, i32, i32)> = Vec::new();
    let mut first_topic_error: Option<i16> = None;
    for topic_meta in metadata.topics {
        if topic_meta.error_code != ERR_NONE {
            if first_topic_error.is_none() {
                first_topic_error = Some(topic_meta.error_code);
            }
            continue;
        }
        for p in topic_meta.partitions {
            if p.error_code == ERR_NONE && p.leader_id >= 0 {
                topic_partitions.push((topic_meta.name.clone(), p.partition_id, p.leader_id));
            }
        }
    }

    if topic_partitions.is_empty() {
        if let Some(code) = first_topic_error {
            return Err(KafkaPullError::Wire(WireError::BrokerError {
                context: "Metadata",
                code,
            }));
        }
        return Ok(KafkaPeekSummary {
            broker_count,
            partition_count: 0,
            messages_inspected: 0,
            samples: Vec::new(),
        });
    }

    let partition_count = topic_partitions.len();
    let mut samples = Vec::new();
    let mut messages_inspected = 0usize;

    // 3. Probe up to 4 partitions (bounding latency) for recent records without
    //    advancing or committing any offsets.
    for (topic, partition, leader_id) in topic_partitions.into_iter().take(4) {
        if samples.len() >= want {
            break;
        }
        let earliest = match driver
            .query_partition_offset_cancellable(
                leader_id,
                &topic,
                partition,
                OFFSET_EARLIEST,
                &mut cancel_rx,
            )
            .await
        {
            Ok(Some(off)) => off,
            _ => continue,
        };
        let latest = match driver
            .query_partition_offset_cancellable(
                leader_id,
                &topic,
                partition,
                OFFSET_LATEST,
                &mut cancel_rx,
            )
            .await
        {
            Ok(Some(off)) => off,
            _ => continue,
        };
        if latest <= earliest {
            continue;
        }

        let remaining = want.saturating_sub(samples.len()) as i64;
        let start_offset = latest.saturating_sub(remaining).max(earliest);

        let conn_opt = driver
            .ensure_broker_conn_cancellable(leader_id, &mut cancel_rx)
            .await?;
        let Some(conn) = conn_opt else {
            break;
        };

        let part_req = [FetchPartitionRequest {
            partition,
            fetch_offset: start_offset,
            max_bytes: 512 * 1024,
        }];
        let topic_reqs = [(topic.as_str(), part_req.as_slice())];
        let responses = conn.fetch(500, 1, 1024 * 1024, &topic_reqs).await?;

        for resp in responses {
            if resp.error_code != ERR_NONE || resp.decode_failure.is_some() {
                continue;
            }
            messages_inspected += resp.records.len();
            let expanded = driver.expand_records(resp.records);
            for ev in expanded {
                let trimmed = ev.message.trim();
                if !trimmed.is_empty() {
                    samples.push(trimmed.to_string());
                    if samples.len() >= want {
                        break;
                    }
                }
            }
            if samples.len() >= want {
                break;
            }
        }
    }

    Ok(KafkaPeekSummary {
        broker_count,
        partition_count,
        messages_inspected,
        samples,
    })
}

fn is_cancelled(shutdown: &watch::Receiver<bool>) -> bool {
    *shutdown.borrow()
}

async fn wait_cancelled(shutdown: &mut watch::Receiver<bool>) {
    if *shutdown.borrow() {
        return;
    }
    while shutdown.changed().await.is_ok() {
        if *shutdown.borrow() {
            return;
        }
    }
}

async fn wait_or_shutdown(shutdown: &mut watch::Receiver<bool>, dur: Duration) -> bool {
    if *shutdown.borrow() {
        return true;
    }
    tokio::select! {
        biased;
        _ = wait_cancelled(shutdown) => true,
        _ = sleep(dur) => *shutdown.borrow(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn kafka_source_config_parsing_defaults_and_tls_sasl() {
        let id = Uuid::new_v4();
        let conn = json!({
            "bootstrap_servers": "b1.example.com:9093, b2.example.com",
            "topics": ["sec-events", "audit"],
            "auto_offset_reset": "earliest"
        });
        let creds = json!({
            "sasl_mechanism": "SCRAM-SHA-256",
            "sasl_username": "ingest",
            "sasl_password": "top-secret-password",
            "tls_enabled": true
        });
        let cfg = KafkaPullConfig::from_kafka_source(id, &conn, Some(&creds)).unwrap();
        assert_eq!(cfg.bootstrap_servers.len(), 2);
        assert_eq!(cfg.bootstrap_servers[0].host, "b1.example.com");
        assert_eq!(cfg.bootstrap_servers[0].port, 9093);
        assert_eq!(cfg.bootstrap_servers[1].host, "b2.example.com");
        assert_eq!(cfg.bootstrap_servers[1].port, 9092);
        assert_eq!(cfg.topics, vec!["sec-events", "audit"]);
        assert!(cfg.group_id.starts_with("nanosiem-"));
        assert_eq!(cfg.auto_offset_reset, AutoOffsetReset::Earliest);
        assert!(cfg.tls_enabled);
        assert_eq!(cfg.sasl.mechanism(), Some(SaslMechanism::ScramSha256));

        // Verify Debug never leaks secret password.
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("top-secret-password"));
    }

    #[test]
    fn azure_event_hubs_ssrf_allowlist_and_point_forward_enforcement() {
        let id = Uuid::new_v4();
        let conn = json!({
            "event_hub_name": "azure-activity",
            "consumer_group": "$Default"
        });

        // Public Azure suffix accepted.
        let ok_creds = json!({
            "connection_string": "Endpoint=sb://contoso-logs.servicebus.windows.net/;SharedAccessKeyName=Listen;SharedAccessKey=SECRET_KEY_VALUE"
        });
        let cfg = KafkaPullConfig::from_azure_event_hubs_source_with_allowlist(
            id,
            &conn,
            Some(&ok_creds),
            None,
        )
        .unwrap();
        assert_eq!(cfg.bootstrap_servers[0].host, "contoso-logs.servicebus.windows.net");
        assert_eq!(cfg.bootstrap_servers[0].port, 9093);
        assert!(cfg.tls_enabled);
        assert!(cfg.split_azure_records);
        assert!(cfg.persist_initial_checkpoint);
        assert_eq!(cfg.auto_offset_reset, AutoOffsetReset::Latest);
        assert!(!format!("{cfg:?}").contains("SECRET_KEY_VALUE"));

        // Non-Azure host refused without allowlist.
        let evil_creds = json!({
            "connection_string": "Endpoint=sb://169.254.169.254/;SharedAccessKeyName=k;SharedAccessKey=v"
        });
        assert!(KafkaPullConfig::from_azure_event_hubs_source_with_allowlist(
            id,
            &conn,
            Some(&evil_creds),
            None
        )
        .is_err());

        let evil_host_creds = json!({
            "connection_string": "Endpoint=sb://attacker.internal/;SharedAccessKeyName=k;SharedAccessKey=v"
        });
        assert!(KafkaPullConfig::from_azure_event_hubs_source_with_allowlist(
            id,
            &conn,
            Some(&evil_host_creds),
            None
        )
        .is_err());

        // Explicitly allowlisted local emulator accepted.
        let emu_creds = json!({
            "connection_string": "Endpoint=sb://eh-emulator.local:19093/;SharedAccessKeyName=k;SharedAccessKey=v"
        });
        let emu_cfg = KafkaPullConfig::from_azure_event_hubs_source_with_allowlist(
            id,
            &conn,
            Some(&emu_creds),
            Some("eh-emulator.local"),
        )
        .unwrap();
        assert_eq!(emu_cfg.bootstrap_servers[0].host, "eh-emulator.local");
        assert_eq!(emu_cfg.bootstrap_servers[0].port, 19093);

        // `start_position = earliest` strictly refused for Azure Event Hubs.
        let bad_start = json!({
            "event_hub_name": "azure-activity",
            "start_position": "earliest"
        });
        assert!(KafkaPullConfig::from_azure_event_hubs_source_with_allowlist(
            id,
            &bad_start,
            Some(&ok_creds),
            None
        )
        .is_err());
    }

    #[test]
    fn split_azure_records_batch_handles_envelope_array_empty_single_and_cap() {
        // Object with records array
        let batch = r#"{"records":[{"id":1},{"id":2}],"ignored":true}"#;
        let out = split_azure_records_batch(batch);
        assert_eq!(out, vec![r#"{"id":1}"#, r#"{"id":2}"#]);

        // Bare array
        assert_eq!(
            split_azure_records_batch(r#"[{"a":1},"plain"]"#),
            vec![r#"{"a":1}"#, "plain"]
        );

        // Empty batch -> 0 events
        assert!(split_azure_records_batch(r#"{"records":[]}"#).is_empty());
        assert!(split_azure_records_batch("[]").is_empty());

        // Single object without records / non-JSON -> verbatim 1 event
        assert_eq!(split_azure_records_batch(r#"{"k":"v"}"#), vec![r#"{"k":"v"}"#]);
        assert_eq!(split_azure_records_batch("raw syslog line"), vec!["raw syslog line"]);

        // Cap at 10,000 + truncation marker
        let oversized: Vec<Value> = (0..10_005).map(|i| json!({"i": i})).collect();
        let raw = json!({"records": oversized}).to_string();
        let (events, was_batch, was_truncated) = split_azure_records_batch_detailed(&raw);
        assert!(was_batch);
        assert!(was_truncated);
        assert_eq!(events.len(), AZURE_RECORDS_CAP + 1);
        let marker: Value = serde_json::from_str(events.last().unwrap()).unwrap();
        assert_eq!(marker["nano_pull_error"], "azure_records_truncated");
        assert_eq!(marker["records_total"], 10_005);
        assert_eq!(marker["records_kept"], AZURE_RECORDS_CAP);
    }

    #[test]
    fn expand_records_preserves_envelope_headers_across_azure_records_split() {
        struct NoopSink;
        #[async_trait::async_trait]
        impl BatchSink for NoopSink {
            async fn emit_batch(&self, _: Vec<KafkaBatchEvent>) -> Result<(), SinkError> {
                Ok(())
            }
        }

        let cfg = KafkaPullConfig::from_azure_event_hubs_source_with_allowlist(
            Uuid::new_v4(),
            &json!({ "event_hub_name": "insights-logs" }),
            Some(&json!({
                "connection_string": "Endpoint=sb://contoso.servicebus.windows.net/;SharedAccessKeyName=Listen;SharedAccessKey=secret"
            })),
            None,
        )
        .unwrap();
        let driver = KafkaPullDriver::new(
            cfg,
            Arc::new(super::super::checkpoint::MemoryCheckpointStore::new()),
            Arc::new(NoopSink),
        )
        .unwrap();

        let envelope_headers = vec![
            ("category".to_string(), b"SignInLogs".to_vec()),
            ("source_type".to_string(), b"entra_id".to_vec()),
            ("x-opt-enqueued-time".to_string(), b"1700000000".to_vec()),
        ];
        let events = driver.expand_records(vec![KafkaRecord {
            topic: "insights-logs".into(),
            partition: 0,
            offset: 42,
            timestamp_ms: 1_700_000_000_000,
            key: Some(b"envelope-key".to_vec()),
            value: br#"{"records":[{"user":"alice"},{"user":"bob"}]}"#.to_vec(),
            headers: envelope_headers.clone(),
        }]);

        assert_eq!(events.len(), 2);
        for ev in &events {
            assert_eq!(
                ev.headers, envelope_headers,
                "Pull P0-1: outer Event Hubs envelope headers must survive records batch split"
            );
            assert_eq!(ev.event_hub_name.as_deref(), Some("insights-logs"));
        }
        assert_eq!(events[0].message, r#"{"user":"alice"}"#);
        assert_eq!(events[1].message, r#"{"user":"bob"}"#);
    }

    #[test]
    fn kafka_ssrf_blocks_metadata_unspecified_loopback_and_public_to_private_redirect() {
        let id = Uuid::new_v4();
        // Config-time refusal of cloud metadata and unspecified bootstrap servers.
        for blocked in [
            "169.254.169.254:9092",
            "169.254.1.2:9092",
            "[fd00:ec2::254]:9092",
            "metadata.google.internal:9092",
            "0.0.0.0:9092",
            "[::]:9092",
        ] {
            assert!(
                KafkaPullConfig::from_kafka_source(
                    id,
                    &json!({ "bootstrap_servers": blocked, "topics": ["t"] }),
                    None,
                )
                .is_err(),
                "expected config-time SSRF block for `{blocked}`"
            );
        }

        // Loopback blocked by default, allowed with explicit opt-in.
        assert!(validate_resolved_broker_ips(
            "127.0.0.1",
            &["127.0.0.1".parse().unwrap()],
            false,
            false,
            false,
        )
        .is_err());
        assert!(validate_resolved_broker_ips(
            "::1",
            &["::1".parse().unwrap()],
            false,
            false,
            false,
        )
        .is_err());
        assert!(validate_resolved_broker_ips(
            "127.0.0.1",
            &["127.0.0.1".parse().unwrap()],
            false,
            false,
            true,
        )
        .is_ok());

        // Cloud metadata & unspecified ALWAYS blocked even if allow_loopback is true.
        for ip_str in [
            "169.254.169.254",
            "169.254.10.20",
            "fd00:ec2::254",
            "0.0.0.0",
            "0.1.2.3",
            "::",
            "::ffff:169.254.169.254",
            "fe80::1",
        ] {
            assert!(
                validate_resolved_broker_ips(
                    "broker.example.com",
                    &[ip_str.parse().unwrap()],
                    false,
                    false,
                    true,
                )
                .is_err(),
                "expected always-blocked IP `{ip_str}` to be rejected"
            );
        }

        // Metadata-redirect SSRF: public bootstrap -> private RFC1918/ULA/loopback refused!
        for private_ip in ["10.0.0.5", "172.16.1.2", "192.168.1.10", "fc00::1", "127.0.0.1"] {
            assert!(
                validate_resolved_broker_ips(
                    "internal.broker",
                    &[private_ip.parse().unwrap()],
                    true,
                    true, // bootstrap_all_public
                    true,
                )
                .is_err(),
                "public bootstrap must block Metadata redirect to `{private_ip}`"
            );
        }

        // Legitimate on-prem VPC cluster (private bootstrap -> private broker) is permitted.
        assert!(validate_resolved_broker_ips(
            "kafka-2.vpc.local",
            &["10.0.1.22".parse().unwrap()],
            true,
            false, // bootstrap was private
            false,
        )
        .is_ok());
        // Legitimate public cluster (public bootstrap -> public broker) is permitted.
        assert!(validate_resolved_broker_ips(
            "b2.pkc-demo.confluent.cloud",
            &["34.120.10.20".parse().unwrap()],
            true,
            true,
            false,
        )
        .is_ok());
    }

    #[test]
    fn offset_after_poison_batch_moves_forward_within_the_partition() {
        assert_eq!(offset_after_poison_batch(10, 15, 100), 15);
        assert_eq!(offset_after_poison_batch(10, i64::MAX, 100), 100);
        assert_eq!(offset_after_poison_batch(10, 3, 100), 11);
        assert_eq!(offset_after_poison_batch(10, 15, -1), 11);
    }

    #[test]
    fn event_hubs_connection_string_with_two_endpoints_is_refused() {
        for (a, b) in [
            ("contoso.servicebus.windows.net", "attacker.example"),
            ("attacker.example", "contoso.servicebus.windows.net"),
        ] {
            let cs = format!(
                "Endpoint=sb://{a}/;SharedAccessKeyName=k;SharedAccessKey=v;ENDPOINT=sb://{b}/"
            );
            let err = parse_and_validate_eh_connection_string(&cs, None).unwrap_err();
            assert!(err.to_string().contains("more than one Endpoint"), "{err}");
        }
    }
}
