// SPDX-License-Identifier: AGPL-3.0-or-later

//! Prevalence Tracking Types
//!
//! Core types for prevalence tracking including data structures,
//! configuration, and enums for artifact types and time windows.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Prevalence data for an artifact (hash or domain)
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct PrevalenceData {
    /// The artifact value (hash or domain)
    pub artifact: String,
    /// Type of artifact
    pub artifact_type: ArtifactType,
    /// Number of unique hosts that have seen this artifact over the 30-day
    /// prevalence baseline (the requested window only requires the artifact
    /// to have been seen inside it; NAN-5722). `null` when the
    /// artifact was not found and prevalence does not cover the requested
    /// window yet (warming / partial; see `product_state`): unknown, never
    /// "zero hosts". `0` only when the window is covered and the artifact was
    /// genuinely not seen.
    pub host_count: Option<u64>,
    /// Total number of occurrences across all hosts
    pub total_occurrences: u64,
    /// First time this artifact was observed
    pub first_seen: DateTime<Utc>,
    /// Last time this artifact was observed
    pub last_seen: DateTime<Utc>,
    /// Whether this artifact is considered rare (below threshold)
    pub is_rare: bool,
    /// Prevalence score (0-100, lower = rarer)
    pub prevalence_score: u8,
}

impl PrevalenceData {
    /// Create a new PrevalenceData with zero counts (for missing artifacts)
    pub fn empty(artifact: String, artifact_type: ArtifactType) -> Self {
        let now = Utc::now();
        Self {
            artifact,
            artifact_type,
            host_count: Some(0),
            total_occurrences: 0,
            first_seen: now,
            last_seen: now,
            is_rare: true,
            prevalence_score: 0,
        }
    }

    /// The placeholder [`Self::empty`] builds for an artifact that was not
    /// found (no hosts, no occurrences).
    pub fn is_miss(&self) -> bool {
        self.host_count == Some(0) && self.total_occurrences == 0
    }

    /// Turn a miss into "unknown" when prevalence does not cover the window
    /// (warming / partial): `host_count` becomes `null` and the artifact is
    /// not called rare. Found rows and covered misses are untouched.
    pub fn apply_coverage(&mut self, state: &super::coverage::PrevalenceProductState) {
        if self.is_miss() && !state.miss_is_definitive() {
            self.host_count = None;
            self.is_rare = false;
            self.prevalence_score = 0;
        }
    }
}

/// Type of artifact being tracked for prevalence
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactType {
    /// MD5 hash (32 hex characters)
    HashMd5,
    /// SHA256 hash (64 hex characters)
    HashSha256,
    /// Unknown hash type
    HashUnknown,
    /// Root domain (e.g., "example.com")
    Domain,
    /// Subdomain (e.g., "evil.example.com")
    Subdomain,
    /// Public IP address (destination / general)
    IpAddress,
    /// Private IP address (RFC1918)
    IpAddressPrivate,
    /// Registered domain (eTLD+1, e.g., "example.co.uk")
    RegisteredDomain,
    /// Non-web source IP address (network/auth traffic)
    SrcIp,
    /// Web/HTTP/Proxy/WAF client source IP address
    WebSrcIp,
    /// Normalized process executable basename (e.g., "powershell.exe")
    ProcessName,
    /// Parent->child process execution lineage (e.g., "winword.exe->powershell.exe")
    ParentChildProcess,
}

impl ArtifactType {
    /// Detect artifact type from a string value with strict validation
    ///
    /// Hash validation:
    /// - MD5: exactly 32 lowercase hex characters
    /// - SHA256: exactly 64 lowercase hex characters
    ///
    /// IP validation:
    /// - Must be a valid IPv4 or IPv6 address
    /// - Private IPs (RFC1918) are marked as IpAddressPrivate
    ///
    /// Parent->child lineage validation:
    /// - Contains a single `"->"` with valid non-empty left and right process
    ///   tokens/paths (optional whitespace around `"->"` is allowed)
    ///
    /// Process name validation:
    /// - Unambiguous non-IANA-TLD executable/script/package basenames (`.exe`,
    ///   `.dll`, `.ps1`, etc.) OR explicit Unix/Windows filesystem paths
    ///   (e.g. `/bin/sh`, `/usr/bin/python3`, `C:\Users\alice\foo.py`)
    /// - Bare valid IANA ccTLD domains (`.sh`, `.py`, `.so`, etc.) are NOT
    ///   classified as processes and stay `Domain` / `Subdomain`
    ///
    /// Domain validation:
    /// - Must contain at least one dot
    /// - Must not be an IP address
    /// - Must have valid domain characters (alphanumeric, hyphens, dots)
    /// - TLD must be at least 2 characters and not numeric-only
    pub fn detect(value: &str) -> Self {
        // Normalize to lowercase for consistent checking
        let value_lower = value.to_lowercase();

        // Check if it looks like a valid hash (all hex characters, correct length)
        if value_lower.len() == 32 || value_lower.len() == 64 {
            if value_lower.chars().all(|c| c.is_ascii_hexdigit()) {
                return match value_lower.len() {
                    32 => ArtifactType::HashMd5,
                    64 => ArtifactType::HashSha256,
                    _ => ArtifactType::HashUnknown,
                };
            }
        }

        // Check if it's an IP address
        if let Ok(ip) = value.parse::<std::net::IpAddr>() {
            return if Self::is_private_ip(&ip) {
                ArtifactType::IpAddressPrivate
            } else {
                ArtifactType::IpAddress
            };
        }

        // Check for parent->child process lineage BEFORE domain validation
        // (e.g. "winword.exe->powershell.exe", "cmd.exe -> powershell.exe").
        // Reject strings containing more than one "->" or multi-word non-path
        // segments to stay in parity with TypeScript `detectArtifact`.
        if let Some((raw_parent, raw_child)) = value.trim().split_once("->") {
            let parent = raw_parent.trim();
            let child = raw_child.trim();
            let looks_like_token = |s: &str| {
                if s.is_empty() || s.chars().any(char::is_control) || s.contains("://") {
                    return false;
                }
                let has_sep = s.contains('/') || s.contains('\\');
                if s.chars().any(char::is_whitespace) && !has_sep {
                    return false;
                }
                let unquoted = s.trim_matches(|c| c == '"' || c == '\'').trim();
                let base = unquoted
                    .rsplit(['\\', '/'])
                    .next()
                    .unwrap_or(unquoted)
                    .trim();
                !base.chars().any(char::is_whitespace) && Self::is_valid_process_basename(base)
            };
            if !child.contains("->") && looks_like_token(parent) && looks_like_token(child) {
                return ArtifactType::ParentChildProcess;
            }
        }

        // Check for unambiguous executable/script basenames and explicit
        // filesystem paths BEFORE domain validation so values like
        // `powershell.exe`, `dropper.dll`, `evil.ps1`, `/bin/sh`, or
        // `C:\Users\alice\foo.py` classify as `ProcessName`, while bare real
        // IANA ccTLDs (`transfer.sh`, `example.py`, `nic.so`) remain `Domain`.
        if Self::is_executable_name(&value_lower) {
            return ArtifactType::ProcessName;
        }

        // Check if it's a valid domain
        if Self::is_valid_domain(&value_lower) {
            let parts: Vec<&str> = value_lower.split('.').collect();
            if parts.len() > 2 {
                return ArtifactType::Subdomain;
            } else {
                return ArtifactType::Domain;
            }
        }

        ArtifactType::HashUnknown
    }

    /// Unambiguous executable, library, script, and package filename extensions
    /// that are NOT valid IANA TLDs and must not be misclassified as domain TLDs
    /// (e.g. `.exe`, `.dll`, `.ps1`). Real IANA ccTLDs such as `.sh`, `.py`, and
    /// `.so` are deliberately excluded so bare domains like `transfer.sh`,
    /// `example.py`, and `nic.so` stay classified as `Domain`.
    const EXECUTABLE_EXTENSIONS: &'static [&'static str] = &[
        "exe", "dll", "sys", "bat", "cmd", "ps1", "vbs", "msi", "scr", "jar", "bin", "elf",
        "dylib", "apk", "dmg", "pkg", "deb", "rpm", "appimage",
    ];

    fn is_executable_extension(ext: &str) -> bool {
        Self::EXECUTABLE_EXTENSIONS.contains(&ext)
    }

    fn is_valid_process_basename(base: &str) -> bool {
        !base.is_empty()
            && base.len() <= 128
            && !base.bytes().any(|b| b < 0x20 || b == 0x7f)
            && !base.bytes().all(|b| b.is_ascii_digit())
            && base.chars().any(|c| c.is_ascii_alphanumeric())
    }

    fn is_executable_path(value_lower: &str) -> bool {
        if value_lower.is_empty()
            || value_lower.contains("->")
            || value_lower.contains("://")
            || value_lower.chars().any(char::is_control)
            || value_lower.ends_with('/')
            || value_lower.ends_with('\\')
        {
            return false;
        }

        let has_slash = value_lower.contains('/');
        let has_backslash = value_lower.contains('\\');
        if !has_slash && !has_backslash {
            return false;
        }

        let bytes = value_lower.as_bytes();
        let is_drive_backslash = bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && bytes[2] == b'\\';
        let is_drive_slash = bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && bytes[2] == b'/';
        let is_unc = value_lower.starts_with("\\\\") && value_lower[2..].contains('\\');

        // Reject colons outside a leading Windows drive prefix (`C:\...` / `C:/...`).
        let colon_start = if is_drive_backslash || is_drive_slash {
            2
        } else {
            0
        };
        if value_lower[colon_start..].contains(':') {
            return false;
        }

        if value_lower.chars().any(char::is_whitespace) {
            // Allow whitespace only inside canonical Windows backslash directory
            // names (`C:\Program Files\...\python.exe`, `\\server\My Share\tool.exe`);
            // reject command lines like `/bin/sh -c id` or `C:\Windows\cmd.exe /c`.
            if (!is_drive_backslash && !is_unc) || has_slash {
                return false;
            }
            let segments: Vec<&str> = value_lower.split('\\').collect();
            let Some(&base) = segments.last() else {
                return false;
            };
            if base.chars().any(char::is_whitespace) || !Self::is_valid_process_basename(base) {
                return false;
            }
            return segments.iter().all(|seg| seg.trim() == *seg);
        }

        // No whitespace: require an explicit filesystem path shape so scheme-less
        // URLs (`example.com/path`), CIDRs (`10.0.0.0/24`), dates (`2026/12/13`),
        // and prose (`and/or`) do not classify as `ProcessName`.
        let looks_like_path = value_lower.starts_with('/')
            || value_lower.starts_with("./")
            || value_lower.starts_with("../")
            || value_lower.starts_with("~/")
            || is_drive_slash
            || is_drive_backslash
            || is_unc
            || (has_backslash && !value_lower.starts_with("\\\\"));
        if !looks_like_path {
            return false;
        }

        let Some(base) = value_lower.rsplit(['/', '\\']).next() else {
            return false;
        };
        Self::is_valid_process_basename(base)
    }

    fn is_executable_name(value_lower: &str) -> bool {
        if value_lower.is_empty()
            || value_lower.contains("->")
            || value_lower.chars().any(char::is_control)
        {
            return false;
        }
        if value_lower.contains('/') || value_lower.contains('\\') {
            return Self::is_executable_path(value_lower);
        }
        if value_lower.chars().any(char::is_whitespace) {
            return false;
        }
        let Some((stem, ext)) = value_lower.rsplit_once('.') else {
            return false;
        };
        stem.chars().any(|c| c.is_ascii_alphanumeric()) && Self::is_executable_extension(ext)
    }

    /// Check if an IP address is private (RFC1918 for IPv4, or private ranges for IPv6)
    fn is_private_ip(ip: &std::net::IpAddr) -> bool {
        match ip {
            std::net::IpAddr::V4(ipv4) => {
                let octets = ipv4.octets();
                // 10.0.0.0/8
                octets[0] == 10
                // 172.16.0.0/12
                || (octets[0] == 172 && (16..=31).contains(&octets[1]))
                // 192.168.0.0/16
                || (octets[0] == 192 && octets[1] == 168)
                // 127.0.0.0/8 (loopback)
                || octets[0] == 127
                // 169.254.0.0/16 (link-local)
                || (octets[0] == 169 && octets[1] == 254)
            }
            std::net::IpAddr::V6(ipv6) => {
                ipv6.is_loopback() || ipv6.is_unspecified()
                // fc00::/7 (unique local)
                || (ipv6.segments()[0] & 0xfe00) == 0xfc00
                // fe80::/10 (link-local)
                || (ipv6.segments()[0] & 0xffc0) == 0xfe80
            }
        }
    }

    /// Validate if a string is a valid domain name
    fn is_valid_domain(value: &str) -> bool {
        // Must contain at least one dot
        if !value.contains('.') {
            return false;
        }

        // Must not be an IP address
        if value.parse::<std::net::IpAddr>().is_ok() {
            return false;
        }

        // Check for IPv4-like pattern (4 numeric octets)
        let parts: Vec<&str> = value.split('.').collect();
        if parts.len() == 4 && parts.iter().all(|p| p.parse::<u8>().is_ok()) {
            return false;
        }

        // Max domain length
        if value.len() > 253 {
            return false;
        }

        // TLD must be at least 2 characters, not numeric-only, and not an executable extension
        if let Some(tld) = parts.last() {
            if tld.len() < 2 {
                return false;
            }
            // TLD must not be numeric-only
            if tld.chars().all(|c| c.is_ascii_digit()) {
                return false;
            }
            if Self::is_executable_extension(tld) {
                return false;
            }
        }

        // Each label must be valid
        for part in &parts {
            // Label must not be empty
            if part.is_empty() {
                return false;
            }
            // Label max length is 63
            if part.len() > 63 {
                return false;
            }
            // Label must start and end with alphanumeric
            if let (Some(first), Some(last)) = (part.chars().next(), part.chars().last()) {
                if !first.is_ascii_alphanumeric() || !last.is_ascii_alphanumeric() {
                    return false;
                }
            }
            // Label must only contain alphanumeric and hyphens
            if !part.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
                return false;
            }
        }

        true
    }

    /// Check if a value is a valid hash (MD5 or SHA256)
    pub fn is_valid_hash(value: &str) -> bool {
        let value_lower = value.to_lowercase();
        (value_lower.len() == 32 || value_lower.len() == 64)
            && value_lower.chars().all(|c| c.is_ascii_hexdigit())
    }

    /// Check if a value is a valid domain
    pub fn is_valid_domain_value(value: &str) -> bool {
        Self::is_valid_domain(&value.to_lowercase())
    }

    /// Check if this is a hash type
    pub fn is_hash(&self) -> bool {
        matches!(
            self,
            ArtifactType::HashMd5 | ArtifactType::HashSha256 | ArtifactType::HashUnknown
        )
    }

    /// Check if this is a hostname/domain type (root domain or subdomain)
    pub fn is_domain(&self) -> bool {
        matches!(self, ArtifactType::Domain | ArtifactType::Subdomain)
    }

    /// Check if this is a registered domain (eTLD+1) type
    pub fn is_registered_domain(&self) -> bool {
        matches!(self, ArtifactType::RegisteredDomain)
    }

    /// Check if this is any domain-family type (domain, subdomain, or registered domain)
    pub fn is_any_domain(&self) -> bool {
        matches!(
            self,
            ArtifactType::Domain | ArtifactType::Subdomain | ArtifactType::RegisteredDomain
        )
    }

    /// Check if this is a destination/general IP address type
    pub fn is_ip(&self) -> bool {
        matches!(
            self,
            ArtifactType::IpAddress | ArtifactType::IpAddressPrivate
        )
    }

    /// Check if this is any IP-family type (destination IP, private IP, source IP, or web source IP)
    pub fn is_any_ip(&self) -> bool {
        matches!(
            self,
            ArtifactType::IpAddress
                | ArtifactType::IpAddressPrivate
                | ArtifactType::SrcIp
                | ArtifactType::WebSrcIp
        )
    }

    /// Check if this is a process-family type (process name or parent->child lineage)
    pub fn is_process(&self) -> bool {
        matches!(
            self,
            ArtifactType::ProcessName | ArtifactType::ParentChildProcess
        )
    }

    /// Check if this is a parent->child process lineage type
    pub fn is_parent_child(&self) -> bool {
        matches!(self, ArtifactType::ParentChildProcess)
    }
}

impl std::fmt::Display for ArtifactType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ArtifactType::HashMd5 => write!(f, "md5"),
            ArtifactType::HashSha256 => write!(f, "sha256"),
            ArtifactType::HashUnknown => write!(f, "unknown"),
            ArtifactType::Domain => write!(f, "domain"),
            ArtifactType::Subdomain => write!(f, "subdomain"),
            ArtifactType::IpAddress => write!(f, "ip"),
            ArtifactType::IpAddressPrivate => write!(f, "ip_private"),
            ArtifactType::RegisteredDomain => write!(f, "registered_domain"),
            ArtifactType::SrcIp => write!(f, "src_ip"),
            ArtifactType::WebSrcIp => write!(f, "web_src_ip"),
            ArtifactType::ProcessName => write!(f, "process_name"),
            ArtifactType::ParentChildProcess => write!(f, "parent_child_process"),
        }
    }
}

/// Time window for prevalence calculations
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum TimeWindow {
    /// Last 1 hour
    OneHour,
    /// Last 24 hours (default)
    #[default]
    TwentyFourHours,
    /// Last 7 days
    SevenDays,
    /// Last 30 days
    ThirtyDays,
}

impl TimeWindow {
    /// Get the number of hours in this time window
    pub fn hours(&self) -> i64 {
        match self {
            TimeWindow::OneHour => 1,
            TimeWindow::TwentyFourHours => 24,
            TimeWindow::SevenDays => 168,
            TimeWindow::ThirtyDays => 720,
        }
    }

    /// Parse a time window from a string (e.g., "1h", "24h", "7d", "30d")
    pub fn from_str(s: &str) -> Option<Self> {
        match s.to_lowercase().as_str() {
            "1h" | "1hour" | "one_hour" => Some(TimeWindow::OneHour),
            "24h" | "24hours" | "twenty_four_hours" => Some(TimeWindow::TwentyFourHours),
            "7d" | "7days" | "seven_days" => Some(TimeWindow::SevenDays),
            "30d" | "30days" | "thirty_days" => Some(TimeWindow::ThirtyDays),
            _ => None,
        }
    }
}

impl std::fmt::Display for TimeWindow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TimeWindow::OneHour => write!(f, "1h"),
            TimeWindow::TwentyFourHours => write!(f, "24h"),
            TimeWindow::SevenDays => write!(f, "7d"),
            TimeWindow::ThirtyDays => write!(f, "30d"),
        }
    }
}

/// Configuration for prevalence tracking
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct PrevalenceConfig {
    /// Number of hosts below which an artifact is considered "rare"
    pub rarity_threshold: u64,
    /// Whether to track file hash prevalence
    pub enable_hash_tracking: bool,
    /// Whether to track domain prevalence
    pub enable_domain_tracking: bool,
    /// Whether to track IP address prevalence
    #[serde(default = "default_enable_ip_tracking")]
    pub enable_ip_tracking: bool,
    /// Number of days to retain prevalence data
    pub retention_days: u32,
    /// Cache TTL in seconds for prevalence queries
    pub cache_ttl_seconds: u64,
}

fn default_enable_ip_tracking() -> bool {
    true
}

impl Default for PrevalenceConfig {
    fn default() -> Self {
        Self {
            rarity_threshold: 3,
            enable_hash_tracking: true,
            enable_domain_tracking: true,
            enable_ip_tracking: true,
            retention_days: 90,
            cache_ttl_seconds: 60,
        }
    }
}

/// Request for bulk prevalence lookup
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct BulkPrevalenceRequest {
    /// List of artifacts to look up
    pub artifacts: Vec<String>,
    /// Time window for prevalence calculation
    #[serde(default)]
    pub time_window: TimeWindow,
}

/// Data point for scatter plot visualization
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct PrevalenceScatterPoint {
    /// The artifact value (hash or domain)
    pub artifact: String,
    /// Type of artifact
    pub artifact_type: ArtifactType,
    /// Number of unique hosts (Y-axis value). `null` = unknown (prevalence
    /// does not cover the window yet), never "zero hosts".
    pub host_count: Option<u64>,
    /// First seen timestamp (X-axis value)
    pub first_seen: DateTime<Utc>,
    /// Last seen timestamp
    pub last_seen: DateTime<Utc>,
    /// Total occurrence count
    pub total_occurrences: u64,
    /// Whether this artifact is below the rarity threshold
    pub is_rare: bool,
    /// Prevalence score (0-100)
    pub prevalence_score: u8,
}

impl From<PrevalenceData> for PrevalenceScatterPoint {
    fn from(data: PrevalenceData) -> Self {
        Self {
            artifact: data.artifact,
            artifact_type: data.artifact_type,
            host_count: data.host_count,
            first_seen: data.first_seen,
            last_seen: data.last_seen,
            total_occurrences: data.total_occurrences,
            is_rare: data.is_rare,
            prevalence_score: data.prevalence_score,
        }
    }
}

/// Response for scatter plot data
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct PrevalenceScatterData {
    /// Hash prevalence points
    pub hash_points: Vec<PrevalenceScatterPoint>,
    /// Domain prevalence points
    pub domain_points: Vec<PrevalenceScatterPoint>,
    /// Destination IP address prevalence points
    #[serde(default)]
    pub ip_points: Vec<PrevalenceScatterPoint>,
    /// Registered domain (eTLD+1) prevalence points
    #[serde(default)]
    pub registered_domain_points: Vec<PrevalenceScatterPoint>,
    /// Non-web source IP address prevalence points
    #[serde(default)]
    pub src_ip_points: Vec<PrevalenceScatterPoint>,
    /// Web/HTTP/Proxy/WAF client source IP prevalence points
    #[serde(default)]
    pub web_src_ip_points: Vec<PrevalenceScatterPoint>,
    /// Process basename prevalence points
    #[serde(default)]
    pub process_points: Vec<PrevalenceScatterPoint>,
    /// Parent->child process lineage prevalence points
    #[serde(default)]
    pub parent_child_points: Vec<PrevalenceScatterPoint>,
    /// Current rarity threshold
    pub rarity_threshold: u64,
    /// Coverage of the lookup window (warming / partial / ready).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_state: Option<super::coverage::PrevalenceProductState>,
}

/// Export format for prevalence data
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum ExportFormat {
    Csv,
    Json,
}

impl Default for ExportFormat {
    fn default() -> Self {
        ExportFormat::Csv
    }
}

/// Extended artifact data with daily breakdown for explorer view.
///
/// `daily_counts` is a packed, dense array of per-day counts in chronological
/// order; index 0 corresponds to `daily_start`, index `N-1` to today. Days with
/// no activity are 0. This replaces the prior `[{date, count}, ...]` shape to
/// roughly halve the wire size on large pages (50 artifacts × 30 days).
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ArtifactExplorerItem {
    /// The artifact value (hash, domain, or IP)
    pub artifact: String,
    /// Type of artifact
    pub artifact_type: ArtifactType,
    /// Number of unique hosts that have seen this artifact
    pub host_count: u64,
    /// Total number of occurrences across all hosts
    pub total_occurrences: u64,
    /// First time this artifact was observed
    pub first_seen: DateTime<Utc>,
    /// Last time this artifact was observed
    pub last_seen: DateTime<Utc>,
    /// Whether this artifact is considered rare (below threshold)
    pub is_rare: bool,
    /// Prevalence score (0-100, lower = rarer)
    pub prevalence_score: u8,
    /// Packed daily counts, oldest first; index `i` corresponds to
    /// `daily_start + i` days.
    pub daily_counts: Vec<u64>,
    /// Date of `daily_counts[0]` in YYYY-MM-DD format
    pub daily_start: String,
    /// Inline context fields populated for the list view so each row is
    /// scannable without expanding. All optional — clients render a fallback
    /// when missing. Populated by `PrevalenceService::enrich_explorer_items`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<ArtifactInlineContext>,
}

/// Inline subtitle data shown beneath each prevalence list row. Tuned per
/// artifact type — see Prevalence.tsx for the rendering rules.
#[derive(Debug, Clone, Default, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ArtifactInlineContext {
    /// Hash artifacts: top observed on-disk file name (`7zG.exe`,
    /// `tiledatamodelsvc.dll`, ...). Distinct from `top_process_name`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub top_file_name: Option<String>,
    /// Hash artifacts: top running image name (`svchost.exe`, `7zG.exe`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub top_process_name: Option<String>,
    /// Hash artifacts: short command-line excerpt for the top process.
    /// Useful when `top_process_name` is a wrapper (svchost, rundll32).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub top_command_line: Option<String>,
    /// Hash artifacts: true when `top_process_name` is a wrapper binary.
    #[serde(default)]
    pub top_process_is_wrapper: bool,
    /// IP artifacts: country name (e.g. "United States").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    /// IP artifacts: ASN number string (e.g. "15169").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asn: Option<String>,
    /// IP artifacts: AS organization (e.g. "Google LLC").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asn_org: Option<String>,
    /// Total distinct users associated with the artifact (cheap count).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_count: Option<u64>,
    /// Top source_type by event count for the artifact.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub top_source_type: Option<String>,
}

impl ArtifactExplorerItem {
    /// Create from PrevalenceData with a packed daily-counts array.
    pub fn from_prevalence_data(
        data: PrevalenceData,
        daily_counts: Vec<u64>,
        daily_start: String,
    ) -> Self {
        Self {
            artifact: data.artifact,
            artifact_type: data.artifact_type,
            // Explorer rows are always found rows (read from the snapshot).
            host_count: data.host_count.unwrap_or(0),
            total_occurrences: data.total_occurrences,
            first_seen: data.first_seen,
            last_seen: data.last_seen,
            is_rare: data.is_rare,
            prevalence_score: data.prevalence_score,
            daily_counts,
            daily_start,
            context: None,
        }
    }
}

/// Response for the artifact explorer endpoint
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ArtifactExplorerResponse {
    /// Artifacts with daily breakdown data
    pub artifacts: Vec<ArtifactExplorerItem>,
    /// Total count of artifacts matching the query (before pagination)
    pub total: usize,
    /// Page size
    pub limit: i64,
    /// Page offset
    pub offset: i64,
    /// Whether more results are available
    pub has_more: bool,
    /// Current rarity threshold from configuration
    pub rarity_threshold: u64,
    /// Count of rare artifacts (below rarity threshold)
    pub rare_count: usize,
    /// Count of new artifacts (first seen within last 24h)
    pub new_count: usize,
    /// Count of high-risk assets (both rare AND active in last 24h)
    pub high_risk_asset_count: usize,
    /// The headline counts (`total`, `rare_count`, `new_count`,
    /// `high_risk_asset_count`) are computed over a bounded fetch buffer, not a
    /// full table scan. When any underlying per-type fetch hit that buffer cap,
    /// these counts are FLOORS (real values are higher) and the UI should render
    /// them as `N+` rather than an exact total (audit P6). `false` means the
    /// buffer was not capped and the counts are exact.
    #[serde(default)]
    pub counts_approximate: bool,
    /// Coverage and freshness of the refreshed snapshot these lists read
    /// (warming / stale / partial / ready).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_state: Option<super::coverage::PrevalenceProductState>,
}

/// A host that observed an artifact, with occurrence count
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ArtifactHostEntry {
    pub host: String,
    pub count: u64,
    pub last_seen: DateTime<Utc>,
}

/// A user associated with an artifact
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ArtifactUserEntry {
    pub user: String,
    pub count: u64,
}

/// A source type that reported an artifact
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ArtifactSourceEntry {
    pub source_type: String,
    pub count: u64,
}

/// Process context for hash artifacts.
///
/// `is_wrapper` is set when the process_name is a well-known host/wrapper
/// (svchost.exe, rundll32.exe, powershell.exe, etc.). Wrapper rows are nearly
/// uninformative on their own — the command line is the real identity. The
/// UI groups consecutive wrapper rows under a single sub-heading so a hash
/// like svchost reads as "one service host, many command lines" rather than
/// 10 identical-looking rows.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ArtifactProcessEntry {
    pub process_name: String,
    pub command_line: String,
    pub count: u64,
    /// True when `process_name` is a well-known wrapper/host process whose
    /// identity is carried by `command_line`, not the image name itself.
    #[serde(default)]
    pub is_wrapper: bool,
}

/// On-disk file name observed for a hash artifact.
///
/// `file_name` is the on-disk identity (e.g. `7zG.exe`), distinct from the
/// running image (`process_name`). They differ when a binary is renamed or
/// loaded via a wrapper (rundll32.exe loading `evil.dll`, svchost.exe
/// hosting `tiledatamodelsvc.dll`, etc.). For hashes, file_name is usually
/// the truer answer to "what is this thing?"
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ArtifactFileNameEntry {
    pub file_name: String,
    pub count: u64,
}

/// Threat-intelligence verdict from an enrichment source (ThreatFox, TOR
/// exit nodes, etc.). Empty when no source returned a hit for the artifact.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ArtifactThreatIntelEntry {
    /// Enrichment source slug (e.g. `threatfox`, `tor_exit_nodes`)
    pub source: String,
    /// Human-readable verdict line (e.g. "Malware C2 — Cobalt Strike")
    pub verdict: String,
    /// Confidence/score 0-100 if the source provides one
    #[serde(skip_serializing_if = "Option::is_none")]
    pub score: Option<f32>,
    /// Raw details payload for the UI (tags, first_seen, etc.)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<serde_json::Value>,
}

/// Well-known wrapper / process-hosting binaries. Hash hits whose top
/// `process_name` is one of these are almost always uninformative without
/// the command line, which is why we surface this flag to the UI.
///
/// Case-insensitive match against `process_name`.
pub const WRAPPER_PROCESSES: &[&str] = &[
    "svchost.exe",
    "rundll32.exe",
    "dllhost.exe",
    "conhost.exe",
    "regsvr32.exe",
    "powershell.exe",
    "cmd.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
];

/// True when `process_name` matches a known wrapper binary (case-insensitive).
pub fn is_wrapper_process(process_name: &str) -> bool {
    let lower = process_name.trim().to_ascii_lowercase();
    WRAPPER_PROCESSES.iter().any(|w| *w == lower.as_str())
}

/// Network context for IP/domain artifacts
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ArtifactNetworkEntry {
    pub dest_port: u16,
    pub protocol: String,
    pub count: u64,
}

/// Geo/ASN context for IP artifacts
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ArtifactGeoEntry {
    pub country: String,
    pub asn: String,
    pub count: u64,
}

/// Detailed context for an artifact, fetched on demand when expanding a row
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ArtifactDetailResponse {
    pub artifact: String,
    pub artifact_type: ArtifactType,
    /// Top hosts that observed this artifact
    pub top_hosts: Vec<ArtifactHostEntry>,
    /// Top users associated with this artifact
    pub top_users: Vec<ArtifactUserEntry>,
    /// Source types that reported this artifact
    pub source_types: Vec<ArtifactSourceEntry>,
    /// Process context (hash artifacts only)
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[serde(default)]
    pub processes: Vec<ArtifactProcessEntry>,
    /// Top on-disk file names observed for this hash. Hash artifacts only.
    /// Distinct from `processes.process_name` — file_name is the on-disk
    /// identity and is usually the more interesting answer for hashes.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[serde(default)]
    pub top_file_names: Vec<ArtifactFileNameEntry>,
    /// Network context (IP/domain artifacts only)
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[serde(default)]
    pub network: Vec<ArtifactNetworkEntry>,
    /// Geo/ASN context (IP artifacts only)
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[serde(default)]
    pub geo: Vec<ArtifactGeoEntry>,
    /// Threat-intel verdicts from configured enrichment sources. Empty when
    /// the artifact is not present in any feed (or no feeds are configured).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[serde(default)]
    pub threat_intel: Vec<ArtifactThreatIntelEntry>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_artifact_type_detect_md5() {
        let md5 = "d41d8cd98f00b204e9800998ecf8427e";
        assert_eq!(ArtifactType::detect(md5), ArtifactType::HashMd5);
    }

    #[test]
    fn test_artifact_type_detect_md5_uppercase() {
        let md5 = "D41D8CD98F00B204E9800998ECF8427E";
        assert_eq!(ArtifactType::detect(md5), ArtifactType::HashMd5);
    }

    #[test]
    fn test_artifact_type_detect_sha256() {
        let sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        assert_eq!(ArtifactType::detect(sha256), ArtifactType::HashSha256);
    }

    #[test]
    fn test_artifact_type_detect_domain() {
        assert_eq!(ArtifactType::detect("example.com"), ArtifactType::Domain);
        assert_eq!(
            ArtifactType::detect("evil.example.com"),
            ArtifactType::Subdomain
        );
    }

    #[test]
    fn test_artifact_type_detect_ip_not_domain() {
        // IP addresses should not be detected as domains
        assert_eq!(
            ArtifactType::detect("192.168.1.1"),
            ArtifactType::IpAddressPrivate
        );
    }

    #[test]
    fn test_artifact_type_invalid_hash_length() {
        // Wrong length - not a valid hash
        assert_eq!(ArtifactType::detect("abc123"), ArtifactType::HashUnknown);
        assert_eq!(
            ArtifactType::detect("d41d8cd98f00b204e9800998ecf8427"),
            ArtifactType::HashUnknown
        ); // 31 chars
    }

    #[test]
    fn test_artifact_type_invalid_hash_chars() {
        // Right length but invalid characters
        assert_eq!(
            ArtifactType::detect("d41d8cd98f00b204e9800998ecf8427g"),
            ArtifactType::HashUnknown
        ); // 'g' is invalid
    }

    #[test]
    fn test_artifact_type_invalid_domain_single_label() {
        // Single label without TLD
        assert_eq!(ArtifactType::detect("localhost"), ArtifactType::HashUnknown);
    }

    #[test]
    fn test_artifact_type_invalid_domain_numeric_tld() {
        // Numeric-only TLD is invalid
        assert_eq!(
            ArtifactType::detect("example.123"),
            ArtifactType::HashUnknown
        );
    }

    #[test]
    fn test_artifact_type_invalid_domain_short_tld() {
        // TLD too short
        assert_eq!(ArtifactType::detect("example.a"), ArtifactType::HashUnknown);
    }

    #[test]
    fn test_artifact_type_valid_domain_with_hyphen() {
        assert_eq!(ArtifactType::detect("my-domain.com"), ArtifactType::Domain);
        assert_eq!(
            ArtifactType::detect("sub.my-domain.com"),
            ArtifactType::Subdomain
        );
    }

    #[test]
    fn test_artifact_type_invalid_domain_starts_with_hyphen() {
        assert_eq!(
            ArtifactType::detect("-example.com"),
            ArtifactType::HashUnknown
        );
    }

    #[test]
    fn test_artifact_type_invalid_domain_ends_with_hyphen() {
        assert_eq!(
            ArtifactType::detect("example-.com"),
            ArtifactType::HashUnknown
        );
    }

    #[test]
    fn test_is_valid_hash() {
        assert!(ArtifactType::is_valid_hash(
            "d41d8cd98f00b204e9800998ecf8427e"
        ));
        assert!(ArtifactType::is_valid_hash(
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        ));
        assert!(!ArtifactType::is_valid_hash("not-a-hash"));
        assert!(!ArtifactType::is_valid_hash(
            "d41d8cd98f00b204e9800998ecf8427"
        )); // 31 chars
    }

    #[test]
    fn test_is_valid_domain_value() {
        assert!(ArtifactType::is_valid_domain_value("example.com"));
        assert!(ArtifactType::is_valid_domain_value("sub.example.com"));
        assert!(ArtifactType::is_valid_domain_value("deep.sub.example.com"));
        assert!(!ArtifactType::is_valid_domain_value("192.168.1.1"));
        assert!(!ArtifactType::is_valid_domain_value("localhost"));
        assert!(!ArtifactType::is_valid_domain_value("example.123"));
    }

    #[test]
    fn test_time_window_hours() {
        assert_eq!(TimeWindow::OneHour.hours(), 1);
        assert_eq!(TimeWindow::TwentyFourHours.hours(), 24);
        assert_eq!(TimeWindow::SevenDays.hours(), 168);
        assert_eq!(TimeWindow::ThirtyDays.hours(), 720);
    }

    #[test]
    fn test_time_window_from_str() {
        assert_eq!(TimeWindow::from_str("1h"), Some(TimeWindow::OneHour));
        assert_eq!(
            TimeWindow::from_str("24h"),
            Some(TimeWindow::TwentyFourHours)
        );
        assert_eq!(TimeWindow::from_str("7d"), Some(TimeWindow::SevenDays));
        assert_eq!(TimeWindow::from_str("30d"), Some(TimeWindow::ThirtyDays));
        assert_eq!(TimeWindow::from_str("invalid"), None);
    }

    #[test]
    fn test_prevalence_config_default() {
        let config = PrevalenceConfig::default();
        assert_eq!(config.rarity_threshold, 3);
        assert!(config.enable_hash_tracking);
        assert!(config.enable_domain_tracking);
        assert_eq!(config.retention_days, 90);
        assert_eq!(config.cache_ttl_seconds, 60);
    }

    #[test]
    fn test_prevalence_data_empty() {
        let data = PrevalenceData::empty("test".to_string(), ArtifactType::HashMd5);
        assert_eq!(data.artifact, "test");
        assert_eq!(data.host_count, Some(0));
        assert!(data.is_rare);
        assert_eq!(data.prevalence_score, 0);
    }

    // ------------------------------------------------------------------
    // NAN-849: wrapper-process detection and inline-context plumbing
    // ------------------------------------------------------------------

    #[test]
    fn test_is_wrapper_process_known_wrappers() {
        // Every listed wrapper should match, case-insensitively.
        for name in [
            "svchost.exe",
            "SVCHOST.EXE",
            "SvcHost.Exe",
            "rundll32.exe",
            "DLLHOST.EXE",
            "conhost.exe",
            "regsvr32.exe",
            "powershell.exe",
            "PowerShell.exe",
            "cmd.exe",
            "wscript.exe",
            "cscript.exe",
            "mshta.exe",
        ] {
            assert!(
                is_wrapper_process(name),
                "expected {name} to be flagged as a wrapper"
            );
        }
    }

    #[test]
    fn test_is_wrapper_process_negative() {
        // Ordinary binaries are not wrappers — the hash row should render
        // with `is_wrapper = false` and no grouping in the UI.
        for name in [
            "explorer.exe",
            "chrome.exe",
            "7zG.exe",
            "notepad.exe",
            "",
            "  ",
            "tiledatamodelsvc.dll",
        ] {
            assert!(
                !is_wrapper_process(name),
                "did not expect {name:?} to be flagged as a wrapper"
            );
        }
    }

    #[test]
    fn test_is_wrapper_process_trims_whitespace() {
        // Logs frequently carry trailing spaces in process_name. The flag
        // must still light up.
        assert!(is_wrapper_process("  svchost.exe  "));
        assert!(is_wrapper_process("\tpowershell.exe\n"));
    }

    #[test]
    fn test_artifact_process_entry_is_wrapper_flag() {
        // The flag is what the UI keys off of when collapsing rows under a
        // sub-heading. Smoke-test that the struct serializes the field and
        // that the wrapper helper produces the right answer.
        let entry = ArtifactProcessEntry {
            process_name: "svchost.exe".to_string(),
            command_line: "C:\\Windows\\System32\\svchost.exe -k netsvcs".to_string(),
            count: 42,
            is_wrapper: is_wrapper_process("svchost.exe"),
        };
        assert!(entry.is_wrapper);
        let json = serde_json::to_value(&entry).unwrap();
        assert_eq!(json["is_wrapper"], serde_json::json!(true));
    }

    #[test]
    fn test_artifact_inline_context_optional_fields_omitted() {
        // Empty context should round-trip without exposing null fields —
        // the frontend differentiates "missing" from "explicitly null".
        let ctx = ArtifactInlineContext::default();
        let json = serde_json::to_value(&ctx).unwrap();
        // top_process_is_wrapper has #[serde(default)] but is a bool so it
        // stays in the payload as `false`. Everything else is optional and
        // should be absent.
        assert!(json.get("top_file_name").is_none());
        assert!(json.get("top_process_name").is_none());
        assert!(json.get("country").is_none());
        assert!(json.get("asn").is_none());
        assert!(json.get("user_count").is_none());
    }

    #[test]
    fn test_artifact_inline_context_populated_round_trip() {
        let ctx = ArtifactInlineContext {
            top_file_name: Some("tiledatamodelsvc.dll".to_string()),
            top_process_name: Some("svchost.exe".to_string()),
            top_command_line: Some("svchost.exe -k LocalServiceNetworkRestricted".to_string()),
            top_process_is_wrapper: true,
            user_count: Some(12),
            top_source_type: Some("microsoft_sysmon".to_string()),
            ..Default::default()
        };
        let json = serde_json::to_value(&ctx).unwrap();
        assert_eq!(json["top_file_name"], "tiledatamodelsvc.dll");
        assert_eq!(json["top_process_name"], "svchost.exe");
        assert_eq!(json["top_process_is_wrapper"], true);
        assert_eq!(json["user_count"], 12);
    }

    #[test]
    fn test_top_file_names_aggregation_pure() {
        // We can't hit ClickHouse in a unit test, but we can simulate the
        // aggregation that the repository does so the count + ordering
        // contract is locked in. Same input shape the CH query produces:
        // (file_name, count) rows sorted DESC by count.
        let raw: Vec<(&str, u64)> = vec![
            ("tiledatamodelsvc.dll", 1240),
            ("netman.dll", 410),
            ("WdiServiceHost.dll", 88),
        ];
        let entries: Vec<ArtifactFileNameEntry> = raw
            .into_iter()
            .map(|(n, c)| ArtifactFileNameEntry {
                file_name: n.to_string(),
                count: c,
            })
            .collect();

        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].file_name, "tiledatamodelsvc.dll");
        assert_eq!(entries[0].count, 1240);
        // The vec is in DESC order — counts strictly decrease.
        for w in entries.windows(2) {
            assert!(w[0].count >= w[1].count, "expected DESC ordering");
        }

        // Round-trips through the API JSON shape.
        let json = serde_json::to_value(&entries[0]).unwrap();
        assert_eq!(json["file_name"], "tiledatamodelsvc.dll");
        assert_eq!(json["count"], 1240);
    }

    #[test]
    fn test_artifact_detail_response_omits_empty_context_arrays() {
        // Backwards-compat: a hash with no process matches shouldn't push
        // empty `processes`/`top_file_names` keys onto the wire — old
        // clients that don't know about top_file_names mustn't break.
        let resp = ArtifactDetailResponse {
            artifact: "deadbeef".to_string(),
            artifact_type: ArtifactType::HashMd5,
            top_hosts: vec![],
            top_users: vec![],
            source_types: vec![],
            processes: vec![],
            top_file_names: vec![],
            network: vec![],
            geo: vec![],
            threat_intel: vec![],
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert!(json.get("processes").is_none(), "empty vec should be skipped");
        assert!(
            json.get("top_file_names").is_none(),
            "empty top_file_names should be skipped"
        );
        assert!(json.get("threat_intel").is_none());
    }

    #[test]
    fn test_v261_artifact_types_detect_serde_display_and_predicates() {
        assert_eq!(
            ArtifactType::detect("winword.exe->powershell.exe"),
            ArtifactType::ParentChildProcess
        );
        assert_eq!(
            ArtifactType::detect("bash->curl"),
            ArtifactType::ParentChildProcess
        );
        assert_ne!(
            ArtifactType::detect("->powershell.exe"),
            ArtifactType::ParentChildProcess
        );
        assert_ne!(
            ArtifactType::detect("winword.exe->"),
            ArtifactType::ParentChildProcess
        );
        assert_eq!(
            ArtifactType::detect("winword.exe -> powershell.exe"),
            ArtifactType::ParentChildProcess
        );
        assert_eq!(
            ArtifactType::detect("cmd.exe -> powershell.exe"),
            ArtifactType::ParentChildProcess
        );
        assert_ne!(
            ArtifactType::detect("not a process -> pair here"),
            ArtifactType::ParentChildProcess
        );
        // Reject strings with more than one "->" to match TypeScript `detectArtifact`.
        assert_ne!(
            ArtifactType::detect("a->b->c"),
            ArtifactType::ParentChildProcess
        );
        assert_ne!(
            ArtifactType::detect("winword.exe->cmd.exe->powershell.exe"),
            ArtifactType::ParentChildProcess
        );

        // Unambiguous non-IANA-TLD executable/script/package basenames classify
        // as ProcessName, never Domain.
        for exe in [
            "powershell.exe",
            "PowerShell.EXE",
            "cmd.exe",
            "svchost.exe",
            "dropper.dll",
            "driver.sys",
            "run.bat",
            "launch.cmd",
            "evil.ps1",
            "drop.vbs",
            "setup.msi",
            "screensaver.scr",
            "app.jar",
            "payload.bin",
            "implant.elf",
            "libfoo.dylib",
            "mobile.apk",
            "installer.dmg",
            "bundle.pkg",
            "agent.deb",
            "agent.rpm",
            "nano.appimage",
        ] {
            assert_eq!(
                ArtifactType::detect(exe),
                ArtifactType::ProcessName,
                "expected {exe} to classify as ProcessName"
            );
            assert!(
                !ArtifactType::is_valid_domain_value(exe),
                "expected {exe} not to be treated as a valid domain"
            );
        }

        let wire_cases = [
            (ArtifactType::RegisteredDomain, "registered_domain"),
            (ArtifactType::SrcIp, "src_ip"),
            (ArtifactType::WebSrcIp, "web_src_ip"),
            (ArtifactType::ProcessName, "process_name"),
            (ArtifactType::ParentChildProcess, "parent_child_process"),
        ];
        for (variant, expected) in wire_cases {
            assert_eq!(variant.to_string(), expected);
            assert_eq!(
                serde_json::to_value(variant).unwrap(),
                serde_json::json!(expected)
            );
            let round_trip: ArtifactType =
                serde_json::from_value(serde_json::json!(expected)).unwrap();
            assert_eq!(round_trip, variant);
        }

        assert!(ArtifactType::RegisteredDomain.is_registered_domain());
        assert!(ArtifactType::RegisteredDomain.is_any_domain());
        assert!(!ArtifactType::RegisteredDomain.is_domain());

        assert!(ArtifactType::SrcIp.is_any_ip());
        assert!(!ArtifactType::SrcIp.is_ip());
        assert!(ArtifactType::WebSrcIp.is_any_ip());
        assert!(!ArtifactType::WebSrcIp.is_ip());
        assert!(ArtifactType::IpAddress.is_any_ip());
        assert!(ArtifactType::IpAddress.is_ip());

        assert!(ArtifactType::ProcessName.is_process());
        assert!(!ArtifactType::ProcessName.is_parent_child());
        assert!(ArtifactType::ParentChildProcess.is_process());
        assert!(ArtifactType::ParentChildProcess.is_parent_child());

        // Legacy scatter JSON without the 5 new point arrays deserializes via #[serde(default)].
        let legacy_json = serde_json::json!({
            "hash_points": [],
            "domain_points": [],
            "ip_points": [],
            "rarity_threshold": 3
        });
        let scatter: PrevalenceScatterData = serde_json::from_value(legacy_json).unwrap();
        assert!(scatter.registered_domain_points.is_empty());
        assert!(scatter.src_ip_points.is_empty());
        assert!(scatter.web_src_ip_points.is_empty());
        assert!(scatter.process_points.is_empty());
        assert!(scatter.parent_child_points.is_empty());
    }

    #[test]
    fn test_iana_cctlds_classify_as_domain_and_paths_classify_as_process() {
        // Real IANA ccTLDs (.sh Saint Helena, .py Paraguay, .so Somalia, plus
        // .ai, .io, .com, .co, .ms, .pl, .rb) MUST classify as Domain / Subdomain
        // when given as bare hostnames without path separators.
        for domain in [
            "transfer.sh",
            "foo.sh",
            "example.py",
            "nic.so",
            "openai.ai",
            "evil.io",
            "example.com",
            "acme.co",
            "host.ms",
            "site.pl",
            "tool.rb",
        ] {
            assert_eq!(
                ArtifactType::detect(domain),
                ArtifactType::Domain,
                "expected IANA ccTLD domain {domain} to classify as Domain"
            );
            assert!(
                ArtifactType::is_valid_domain_value(domain),
                "expected {domain} to be a valid domain"
            );
        }

        for subdomain in ["sub.transfer.sh", "cdn.example.py", "dns.nic.so"] {
            assert_eq!(
                ArtifactType::detect(subdomain),
                ArtifactType::Subdomain,
                "expected {subdomain} to classify as Subdomain"
            );
            assert!(ArtifactType::is_valid_domain_value(subdomain));
        }

        // Unambiguous non-TLD executable extensions classify as ProcessName.
        for proc in ["cmd.exe", "powershell.exe", "evil.ps1", "dropper.dll"] {
            assert_eq!(
                ArtifactType::detect(proc),
                ArtifactType::ProcessName,
                "expected {proc} to classify as ProcessName"
            );
        }

        // Explicit Unix and Windows executable paths (including .sh/.py/.so)
        // classify as ProcessName.
        for path in [
            "/bin/sh",
            "/usr/bin/python3",
            "/usr/local/bin/deploy.sh",
            "/usr/lib/libfoo.so",
            "./run.sh",
            "../agent.py",
            "~/bin/tool",
            r"C:\Windows\System32\cmd.exe",
            r"C:\Users\alice\foo.py",
            r"C:\Program Files\Python311\python.exe",
            "C:/Users/alice/foo.py",
            r"\\fileserver\share\dropper.exe",
        ] {
            assert_eq!(
                ArtifactType::detect(path),
                ArtifactType::ProcessName,
                "expected path {path} to classify as ProcessName"
            );
        }

        // Parent -> child arrows (with or without spaces) classify as ParentChildProcess.
        for lineage in [
            "cmd.exe -> powershell.exe",
            "winword.exe->powershell.exe",
            r"C:\Windows\System32\cmd.exe -> /usr/bin/python3",
        ] {
            assert_eq!(
                ArtifactType::detect(lineage),
                ArtifactType::ParentChildProcess,
                "expected {lineage} to classify as ParentChildProcess"
            );
        }

        // URLs, CIDRs, command lines with arguments, prose, and degenerate paths
        // must NOT misclassify as ProcessName or ParentChildProcess.
        for non_process in [
            "https://transfer.sh/abc/foo.sh",
            "http://example.com/bin/sh",
            "example.com/path",
            "10.0.0.0/24",
            "and/or",
            "/bin/sh -c whoami",
            "/bin/sh /tmp/evil.sh",
            r"C:\Windows\System32\cmd.exe /c",
            r"C:\Windows\System32\cmd.exe /c whoami",
            r"C:\Windows\cmd.exe C:\temp\evil.bat",
            "run /bin/sh",
            "/",
            "/bin/",
            "/12345",
            r"C:\",
            ".exe",
            "..exe",
            "not a process -> pair here",
        ] {
            let detected = ArtifactType::detect(non_process);
            assert!(
                !detected.is_process(),
                "expected {non_process:?} not to classify as process, got {detected:?}"
            );
        }
    }
}
