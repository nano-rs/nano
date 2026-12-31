// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-4907: named, revocable per-source ingest tokens (ported from main's
//! open-core NAN-3770 / NAN-3806 / NAN-3933, single-tenant).
//!
//! An admin issues one token per sender, bound to one log source. The value is
//! returned once and never stored: PostgreSQL keeps its SHA-256 and a display
//! prefix (`migrations/postgres/290_ingest_tokens.sql`). [`IngestTokenService`]
//! renders the active hashes into Vector's hashed tokens file, which the HEC
//! (`02-hec-source.toml`) and HTTP (`00-base.toml`) ingest sources re-read
//! every 2 s (`valid_tokens_file`, nano-rs/vector fork). Shared-volume revoke
//! and rotate responses wait out that request-path cache interval after the
//! atomic file update, so a returned destructive operation cannot be followed
//! by a request authenticated from the pre-update snapshot. No Vector reload
//! or listener restart is required. Issue and rotate responses report whether
//! the new token is confirmed live on ingest (`readiness`, NAN-5395).
//!
//! **The token decides the source.** A file entry's `name`, which the fork
//! stamps as `%nano_credential_name`, is the bound source's route key
//! ([`route_key`]). The HEC / HTTP lanes set `.source_type` from it; a
//! `sourcetype` / `X-Source-Type` the sender declares never selects the parser
//! (it survives only as the raw `claimed_source_type` field). A token with no
//! bound source is left out of the file, so Vector refuses it (HTTP 401).
//!
//! **Multiplex credentials.** Two credentials keep the source type the sender
//! declares; both are listed with the route [`MULTIPLEX_ROUTE`]:
//! * the platform credential ([`PLATFORM_TOKEN_ENV`], a random secret only
//!   nano-api / nano-jobs hold), which this API's in-process senders
//!   (collector integrations, enrichment lane) use: each stream declares its
//!   type from a reviewed manifest;
//! * the install token (`VECTOR_AUTH_TOKEN`) in the deprecated
//!   [`InstallTokenMode::LegacyMultiplex`] mode, so an upgraded deployment's
//!   existing senders keep working unchanged.
//!
//! **The push-enrichment lane** (`04-enrichment-source.toml`, NAN-5233) reads
//! the same file but accepts only the multiplex route: a source-bound token
//! (named, or the strict install token) is dead-lettered there, so a log
//! sender's credential cannot write enrichment.
//!
//! In [`InstallTokenMode::Strict`] the install token is accepted only once an
//! admin binds it to a source (then it behaves like a named token), and the
//! sources' static install-token fallback is off (`fallback_enabled = false`).
//!
//! **Delivery is explicit** ([`TOKENS_DELIVERY_ENV`]). Without a configured
//! delivery path, issuing / rotating / binding is refused. On the Vector side
//! a missing file fails closed: the static install-token fallback applies only
//! when the deployment sets `NANO_INGEST_STATIC_FALLBACK=true` on Vector.
//!
//! Secrets: the token value exists only in the create / rotate response. The
//! file holds hashes only and is written 0600; nothing here logs its content.

mod file;
mod readiness;
mod repository;
mod service;
mod usage;
#[cfg(test)]
mod mod_tests;
#[cfg(test)]
mod repository_tests;
#[cfg(test)]
mod vector_lane_tests;
#[cfg(test)]
mod enrichment_lane_auth_tests;

pub use file::{
    render_tokens_file, write_tokens_file, TokenFileEntry, DEFAULT_TOKENS_FILE, MULTIPLEX_ROUTE,
};
pub use readiness::{
    ready_wait_from, wait_for_ingest, IngestReadiness, DEFAULT_READY_WAIT, MAX_READY_WAIT,
    NOT_READY_RETRY_AFTER_SECS, READY_WAIT_ENV,
};
pub use repository::{BindableSourceCredential, IngestTokenRepository, IngestTokenRepositoryError};
pub use service::{
    file_extra_entries, report_kept_install_token, IngestTokenService, IngestTokenServiceError,
    InstallTokenOnNanostore, InstallTokenProblem, INSTALL_TOKEN_HEALTH_KEY, ROTATION_PENDING_TTL,
};
pub use usage::{parse_credential_request_counts, CREDENTIAL_REQUESTS_METRIC};

use chrono::{DateTime, Utc};
use hmac::{Hmac, KeyInit, Mac as _};
use rand::Rng as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// Public marker every issued token starts with (greppable in sender configs).
pub const TOKEN_MARKER: &str = "nit_";
/// Random alphanumeric characters after the marker (~238 bits).
const TOKEN_RANDOM_LEN: usize = 40;
/// Characters of the random part kept as the display prefix.
const PREFIX_RANDOM_LEN: usize = 8;
/// Longest accepted token name.
pub const MAX_NAME_LEN: usize = 100;

/// Credential id the install token (`VECTOR_AUTH_TOKEN`) is listed under in
/// Vector's file (`%nano_credential_id` of its events). Same value as main.
pub const INSTALL_CREDENTIAL_ID: Uuid = Uuid::from_u128(0x6e61_6e6f_0000_4000_8000_0000_0000_0001);
/// Credential id of the platform credential (`NANO_PLATFORM_INGEST_TOKEN`).
pub const PLATFORM_PULL_CREDENTIAL_ID: Uuid =
    Uuid::from_u128(0x6e61_6e6f_0000_4000_8000_0000_0000_0002);
/// Environment variable holding the platform credential: a random secret that
/// only nano-api / nano-jobs hold (generated by install.sh / local-stack, a
/// k8s secret elsewhere). It is never derived from, or shared like, the
/// install token, so a legacy sender that knows `VECTOR_AUTH_TOKEN` cannot
/// compute it. Rotate it by changing the value and restarting the services:
/// the reconcile republishes its hash.
pub const PLATFORM_TOKEN_ENV: &str = "NANO_PLATFORM_INGEST_TOKEN";
/// Environment variable holding the OTLP edge signing key: shared by nano-api
/// (signs) and Vector (verifies) only, never by senders.
pub const OTLP_EDGE_KEY_ENV: &str = "NANO_OTLP_EDGE_KEY";
/// Environment variable selecting how the tokens file reaches Vector:
/// `shared_volume` (compose / local-stack: nano-api writes the file Vector
/// reads), `http` (Kubernetes: each Vector pod's config consumer pulls the
/// rendered file from `GET /api/internal/vector-config/ingest-tokens`, NAN-4973)
/// or `none` (default: no delivery configured, so issuing, rotating or
/// binding a token is refused instead of reporting a success Vector never sees).
pub const TOKENS_DELIVERY_ENV: &str = "NANO_INGEST_TOKENS_DELIVERY";
/// Seconds an OTLP identity assertion stays valid.
pub const OTLP_ASSERTION_TTL_SECS: i64 = 120;

/// How the hashed tokens file is delivered to Vector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum TokenDelivery {
    /// nano-api writes the file onto a volume Vector mounts.
    SharedVolume,
    /// Vector pods pull the file from nano-api over the internal delivery
    /// endpoint (Helm chart: Vector is a separately scaled Deployment with no
    /// volume shared with nano-api). Rendered from the database per request,
    /// so every API replica serves the same content.
    Http,
    /// No delivery path for this deployment: tokens cannot be issued.
    None,
}

impl TokenDelivery {
    /// Parses `NANO_INGEST_TOKENS_DELIVERY`. Unset or unknown = `None` (an
    /// explicit deployment choice, never inferred).
    pub fn parse(value: Option<&str>) -> Self {
        match value.map(str::trim) {
            Some("shared_volume") => Self::SharedVolume,
            Some("http") => Self::Http,
            _ => Self::None,
        }
    }
}

/// A non-blank secret from the environment.
pub fn secret_from_env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty())
}

/// Which ingest door a token opens (NAN-6137).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum IngestMode {
    /// Events are parsed, run through pipelines and enriched. Refused (403) on
    /// `POST /v1/direct-ocsf`.
    #[default]
    Standard,
    /// Also accepted on `POST /v1/direct-ocsf`, for a sender that already
    /// emits OCSF events (Tenzir, Cribl Stream).
    DirectOcsf,
}

impl IngestMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::DirectOcsf => "direct_ocsf",
        }
    }
}

/// What a token may do beyond standard ingest. The default is the least
/// privileged policy, which every token without an explicit one has. The fields
/// are private so a `standard` policy that skips processing cannot be built.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IngestTokenPolicy {
    ingest_mode: IngestMode,
    skip_enrichment: bool,
    skip_pipelines: bool,
}

impl IngestTokenPolicy {
    /// A `direct_ocsf` token skips both steps unless told otherwise. A
    /// `standard` token can never skip either.
    pub fn new(
        ingest_mode: IngestMode,
        skip_enrichment: Option<bool>,
        skip_pipelines: Option<bool>,
    ) -> Result<Self, String> {
        let direct = ingest_mode == IngestMode::DirectOcsf;
        if !direct && (skip_enrichment == Some(true) || skip_pipelines == Some(true)) {
            return Err(
                "skip_enrichment and skip_pipelines need ingest_mode \"direct_ocsf\"; a standard token always runs both"
                    .into(),
            );
        }
        Ok(Self {
            ingest_mode,
            skip_enrichment: skip_enrichment.unwrap_or(direct),
            skip_pipelines: skip_pipelines.unwrap_or(direct),
        })
    }

    /// The stored policy. Anything unknown or inconsistent is `standard`.
    pub fn from_stored(ingest_mode: &str, skip_enrichment: bool, skip_pipelines: bool) -> Self {
        if ingest_mode != IngestMode::DirectOcsf.as_str() {
            return Self::default();
        }
        Self { ingest_mode: IngestMode::DirectOcsf, skip_enrichment, skip_pipelines }
    }

    pub fn ingest_mode(&self) -> IngestMode {
        self.ingest_mode
    }

    pub fn skip_enrichment(&self) -> bool {
        self.skip_enrichment
    }

    pub fn skip_pipelines(&self) -> bool {
        self.skip_pipelines
    }
}

/// How the install token (`VECTOR_AUTH_TOKEN`) is treated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum InstallTokenMode {
    /// Accepted only while bound to a source; every event lands there.
    Strict,
    /// Deprecated: accepted and routed by the sender's declared source type,
    /// as before per-source tokens. Existing installs start here.
    LegacyMultiplex,
}

impl InstallTokenMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::LegacyMultiplex => "legacy_multiplex",
        }
    }

    /// Parses the stored value. Anything unknown is treated as strict.
    pub fn parse(value: &str) -> Self {
        match value {
            "legacy_multiplex" => Self::LegacyMultiplex,
            _ => Self::Strict,
        }
    }
}

/// Log source transports a token can be bound to: the token-authenticated push
/// lanes (HTTP ingest, HEC, OTLP through the edge, and every routed label).
/// The fetch transports (Kafka, S3/SQS, Pub/Sub, Event Hubs) never receive
/// pushed events, and the Vector-native listener (`vector`, :6000) has no
/// credential check, so a token bound to it would promise a binding nothing
/// enforces. Mirrors `parsers::vector_config::router::transport_of`.
pub fn is_push_capable(source_type: &str) -> bool {
    !matches!(
        source_type,
        "kafka"
            | "aws_s3"
            | "aws_sqs"
            | "crowdstrike_fdr"
            | "s3"
            | "gcp_pubsub"
            | "pubsub"
            | "azure_event_hubs"
            | "vector"
    )
}

/// The `.source_type` value a log source's parser is routed on: its first
/// match value, else its safe name. Exactly the router's first claim
/// (`VectorConfigManager::parser_source_types`), so an event stamped with it
/// reaches that source's parser and no other. Before the source's parser is
/// published, no route claims it and the event lands in `logs` through the
/// router's `generic` catch-all, still searchable as `source_type=<key>`.
pub fn route_key(match_values: Option<&[String]>, name: &str) -> String {
    crate::vector_naming::claim_keys(match_values, name).swap_remove(0)
}

/// Audience of an OTLP identity assertion: only Vector's OTLP lane accepts it.
const OTLP_ASSERTION_AUDIENCE: &str = "vector-otlp-logs";

fn otlp_assertion_mac(key: &str, credential_id: &str, route: &str, expires: i64) -> String {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key.as_bytes())
        .expect("HMAC accepts any key length");
    mac.update(
        format!("nanosiem.otlp-identity.v2|{OTLP_ASSERTION_AUDIENCE}|{credential_id}|{route}|{expires}")
            .as_bytes(),
    );
    hex::encode(mac.finalize().into_bytes())
}

/// The signed identity assertion the nginx OTLP edge forwards to Vector:
/// `<expires unix seconds>.<hex HMAC-SHA256>` over audience, credential id,
/// route and expiry, keyed by the edge-only `NANO_OTLP_EDGE_KEY`.
/// `otlp_logs_prep` (03-otlp-source.toml) checks the expiry and the MAC
/// (compared as HMACs of the MACs, so the comparison leaks no timing) and
/// otherwise keeps the event as unauthenticated `otlp_log`. A raw-port sender
/// cannot forge one, and a captured one expires within
/// [`OTLP_ASSERTION_TTL_SECS`]. `None` for a blank key.
pub fn otlp_identity_assertion(
    edge_key: &str,
    credential_id: &Uuid,
    route: &str,
    expires: i64,
) -> Option<String> {
    if edge_key.trim().is_empty() {
        return None;
    }
    let mac = otlp_assertion_mac(edge_key, &credential_id.to_string(), route, expires);
    Some(format!("{expires}.{mac}"))
}

/// A log source a token can be bound to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct BindableSource {
    pub source_id: Uuid,
    pub name: String,
    /// The source's transport label (`routed`, `splunk_hec`, ...).
    pub source_type: String,
    /// The `.source_type` every event of a bound token is routed on.
    pub route_key: String,
    pub enabled: bool,
    /// Whether the source's parser is deployed. Events for a source that was
    /// never deployed still arrive (unparsed, in `logs` as
    /// `source_type=<route_key>`).
    pub deployed: bool,
    /// Whether its tokens are accepted: it is enabled or was never deployed.
    /// Internal to the token checks, not part of the API.
    #[serde(skip)]
    pub may_receive: bool,
}

/// One issued token, as listed. Never carries the value or its hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct IngestToken {
    /// Credential id: the `%nano_credential_id` its events carry (stored in
    /// `ext.nano_credential_id`).
    pub credential_id: Uuid,
    pub name: String,
    /// `nit_` plus the first 8 characters, to recognise a token in a sender config.
    pub token_prefix: String,
    /// `active`, `unbound` (no source: refused until bound) or `revoked`.
    pub state: String,
    /// The log source every event sent with this token lands in.
    pub source_id: Option<Uuid>,
    /// Name of the bound source (`None` when unbound).
    pub source_name: Option<String>,
    /// The `.source_type` its events are routed on.
    pub route_key: Option<String>,
    pub source_bound_at: Option<DateTime<Utc>>,
    /// The token this one replaced, when it was issued by a rotation.
    pub rotated_from: Option<Uuid>,
    /// Requests Vector accepted with this token (sampled, approximate).
    pub request_count: i64,
    pub created_at: DateTime<Utc>,
    pub created_by: Option<Uuid>,
    /// Approximate: sampled from Vector's per-credential request counter.
    pub last_used_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub revoked_by: Option<Uuid>,
    /// Whether revoke / rotate apply.
    pub revocable: bool,
    /// Whether the token also opens `POST /v1/direct-ocsf`.
    #[serde(default)]
    pub ingest_mode: IngestMode,
    /// On `/v1/direct-ocsf`: nano adds no enrichment of its own.
    #[serde(default)]
    pub skip_enrichment: bool,
    /// On `/v1/direct-ocsf`: the source's pipelines do not run.
    #[serde(default)]
    pub skip_pipelines: bool,
}

/// Install-token settings (singleton row).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct IngestTokenSettings {
    /// The admin switch. Disabled = refused in every mode.
    pub install_token_enabled: bool,
    pub install_token_mode: InstallTokenMode,
    /// The log source the install token is bound to (strict mode).
    pub install_token_source_id: Option<Uuid>,
    pub install_token_source_bound_at: Option<DateTime<Utc>>,
    /// This installation is older than the rule that nanostore refuses a
    /// publicly known or unbound install token, so nanostore still accepts one
    /// here, with a system health warning (migration 455, NAN-6309).
    pub install_token_upgrade_grace: bool,
    pub updated_at: Option<DateTime<Utc>>,
    pub updated_by: Option<Uuid>,
}

impl Default for IngestTokenSettings {
    /// No settings row: strict and unbound (a fresh install's default).
    fn default() -> Self {
        Self {
            install_token_enabled: true,
            install_token_mode: InstallTokenMode::Strict,
            install_token_source_id: None,
            install_token_source_bound_at: None,
            install_token_upgrade_grace: false,
            updated_at: None,
            updated_by: None,
        }
    }
}

/// A freshly generated token. `value` is the only copy of the secret.
pub struct GeneratedToken {
    pub value: String,
    pub prefix: String,
    pub sha256_hex: String,
}

impl std::fmt::Debug for GeneratedToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GeneratedToken")
            .field("value", &"<redacted>")
            .field("prefix", &self.prefix)
            .finish_non_exhaustive()
    }
}

/// Generates a new token from the OS-seeded thread RNG.
pub fn generate_token() -> GeneratedToken {
    let mut rng = rand::rng();
    let random: String = (0..TOKEN_RANDOM_LEN)
        .map(|_| char::from(rng.sample(rand::distr::Alphanumeric)))
        .collect();
    let value = format!("{TOKEN_MARKER}{random}");
    GeneratedToken {
        prefix: format!("{TOKEN_MARKER}{}", &random[..PREFIX_RANDOM_LEN]),
        sha256_hex: sha256_hex(&value),
        value,
    }
}

/// Lowercase hex SHA-256, the form Vector's tokens file keys on.
pub fn sha256_hex(value: &str) -> String {
    hex::encode(Sha256::digest(value.as_bytes()))
}

/// Validates and normalises a token name.
pub fn normalize_name(name: &str) -> Result<String, String> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > MAX_NAME_LEN {
        return Err(format!("Name must be 1 to {MAX_NAME_LEN} characters"));
    }
    if name.chars().any(char::is_control) {
        return Err("Name must not contain control characters".into());
    }
    Ok(name.to_string())
}
