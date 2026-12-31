// SPDX-License-Identifier: AGPL-3.0-or-later

//! Day-1 Ingest-Time Enrichment Engine (`IngestEnricher`):
//!
//! Avoids every legacy lake-trial anti-pattern (`NAN-4168`):
//! - **Ingest-only entitlement enforcement**: tenant grants (`EnrichmentGrant`) are evaluated
//!   once at ingest; stamped OCSF columns are plain immutable columns forever.
//! - **Zero per-row provenance bloat**: NO `bundle_sha256`, `grant_revision`, or `owned_fields`
//!   stamped onto event rows — provenance is emitted ONCE per segment header via
//!   [`IngestEnricher::provenance`] (`~0.001 B/ev` vs `200 B/ev`).
//! - **Zero `unknown` placeholders**: disabled feeds, private IPs, and lookups without hits
//!   stamp nothing.
//! - **Producer precedence**: never overwrites vendor-supplied `location.*` or
//!   `autonomous_system.*` fields.
//! - **Virtual ISO-3166 derivation**: `country_name` and `continent_code` are NOT stored on
//!   disk (`0.00 B/ev`); `@compat-query` derives them virtually from `*.location.country`.
//! - **Batch-deduplicated public-IP lookup**: RFC1918/loopback/link-local IPs skip in ~2 ns;
//!   Zipf-skewed public IPs are looked up once per batch via `maxminddb::Reader<Mmap>` or
//!   longest-prefix `CidrTable`.
//! - **`BinaryFuse8` negative pre-filter for IOCs**: 99.9% of benign IPs/domains/hashes reject
//!   in ~3 ns before ever touching the `HashMap`, attaching lean `enrichments[]` ONLY on real hits.
//! - **Lock-free `ArcSwap<EnrichmentSnapshot>`**: `< 1 ms` atomic hot-swap of MMDB/CIDR/IOC
//!   feeds with zero dropped events.

use crate::ingest::fingerprint::DEFAULT_TENANT_ID;
use crate::storage::entity_directory::{
    configured_entity_dir_max_lease_age_ms, configured_ingest_ip_stamp_enabled,
    EntityDirectorySnapshot, EntityIpLookupResult,
};
use crate::types::{
    canonicalize_ip, extract_registered_domain_from_normalized, extract_rightmost_public_xff_ip,
    format_canonical_ip, is_web_prevalence_event, normalize_prevalence_domain_cow,
    normalize_prevalence_hex_hash_cow, normalize_process_basename_cow, prevalence_disk_key_hash,
    EnrichmentProvenanceEntry, OcsfRecord, PrevalenceEntityKind, PrevalenceKindMaskCache,
    PrevalenceRecord, PrevalenceSnapshot, PrevalenceSpillDayBucket, PrevalenceSpillHostSketch,
    PrevalenceSpillRecord, PrevalenceSpillSink, SegmentPrevalenceSidecar,
};
use anyhow::Context;
use arc_swap::ArcSwap;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value as JsonValue};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::io::Read;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant, UNIX_EPOCH};
use xorf::{BinaryFuse8, Filter};
use xxhash_rust::xxh3::xxh3_64_with_seed;

const IOC_FUSE_SEED: u64 = 0x494F_435F_4655_5345; // "IOC_FUSE"

/// Default OCSF endpoint containers stamped with IPinfo Lite geo/ASN enrichment.
pub const DEFAULT_ENRICH_ENDPOINTS: &[&str] = &["src_endpoint", "dst_endpoint"];

/// Per-tenant ingest-time entitlement grant (`NAN-4168`: enforced at ingest only).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrichmentGrant {
    pub ipinfo_lite: bool,
    pub ioc_feeds: bool,
    /// Independent entitlement flag for stateless `ArcSwap` prevalence stamping & provenance.
    #[serde(default)]
    pub prevalence: bool,
    /// Independent entitlement flag for lock-free `ArcSwap` entity directory stamping & provenance.
    #[serde(default)]
    pub entity_directory: bool,
}

impl Default for EnrichmentGrant {
    fn default() -> Self {
        Self::all_enabled()
    }
}

impl EnrichmentGrant {
    pub const fn all_enabled() -> Self {
        Self {
            ipinfo_lite: true,
            ioc_feeds: true,
            prevalence: true,
            entity_directory: true,
        }
    }

    pub const fn disabled() -> Self {
        Self {
            ipinfo_lite: false,
            ioc_feeds: false,
            prevalence: false,
            entity_directory: false,
        }
    }
}

/// Canonical IPinfo Lite geo + ASN attributes stamped onto OCSF endpoints.
/// (`country_name` & `continent_code` are derived virtually at query time via ISO-3166.)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpinfoRecord {
    /// ISO 3166-1 alpha-2 country code (e.g. `"US"`, `"DE"`).
    pub country: String,
    /// Continent display name (e.g. `"North America"`, `"Europe"`).
    pub continent: String,
    /// Numeric ASN (stripped of `"AS"` prefix, e.g. `15169`).
    pub asn: u32,
    /// Autonomous System organization name (e.g. `"Google LLC"`).
    pub as_name: String,
    /// Autonomous System domain (e.g. `"google.com"`).
    pub as_domain: String,
}

/// Flexible MMDB `country` field supporting BOTH IPinfo Lite (`"United States"`) and
/// MaxMind GeoLite2 nested objects (`{ "iso_code": "US", ... }`).
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum MmdbCountryField {
    Str(String),
    Obj {
        #[serde(default)]
        iso_code: Option<String>,
    },
}

/// Flexible MMDB `continent` field supporting BOTH IPinfo Lite (`"North America"`) and
/// MaxMind GeoLite2 nested objects (`{ "code": "NA", "names": { "en": "North America" } }`).
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum MmdbContinentField {
    Str(String),
    Obj {
        #[serde(default)]
        code: Option<String>,
        #[serde(default)]
        names: Option<HashMap<String, String>>,
    },
}

/// Raw serde layout matching IPinfo Lite `.mmdb` records (`country_code`, `continent`, `asn`,
/// `as_name`, `as_domain`), plus GeoLite2-Country / GeoLite2-City / GeoLite2-ASN fallback fields.
#[derive(Debug, Deserialize)]
struct MmdbIpinfoRaw {
    #[serde(default)]
    country_code: Option<String>,
    #[serde(default)]
    country: Option<MmdbCountryField>,
    #[serde(default)]
    continent: Option<MmdbContinentField>,
    #[serde(default)]
    continent_code: Option<String>,
    #[serde(default)]
    asn: Option<String>,
    #[serde(default)]
    autonomous_system_number: Option<u32>,
    #[serde(default)]
    as_name: Option<String>,
    #[serde(default)]
    autonomous_system_organization: Option<String>,
    #[serde(default)]
    as_domain: Option<String>,
}

impl MmdbIpinfoRaw {
    fn into_record(self) -> Option<IpinfoRecord> {
        let country_fallback = match self.country {
            Some(MmdbCountryField::Str(s)) => Some(s),
            Some(MmdbCountryField::Obj { iso_code }) => iso_code,
            None => None,
        };
        let country = self
            .country_code
            .or(country_fallback)
            .unwrap_or_default()
            .trim()
            .to_ascii_uppercase();
        let continent = match self.continent {
            Some(MmdbContinentField::Str(s)) => s,
            Some(MmdbContinentField::Obj { code, names }) => names
                .and_then(|mut m| m.remove("en"))
                .or(code)
                .unwrap_or_default(),
            None => self.continent_code.unwrap_or_default(),
        }
        .trim()
        .to_string();
        let asn = self.autonomous_system_number.unwrap_or_else(|| {
            self.asn
                .as_deref()
                .map(parse_asn_number)
                .unwrap_or(0)
        });
        let as_name = self
            .as_name
            .or(self.autonomous_system_organization)
            .unwrap_or_default()
            .trim()
            .to_string();
        let as_domain = self.as_domain.unwrap_or_default().trim().to_string();
        if country.is_empty() && asn == 0 && as_name.is_empty() {
            return None;
        }
        Some(IpinfoRecord {
            country,
            continent,
            asn,
            as_name,
            as_domain,
        })
    }
}

/// Parse `"AS15169"` or `"15169"` into `15169`.
#[inline]
pub fn parse_asn_number(s: &str) -> u32 {
    let trimmed = s.trim();
    let digits = trimmed
        .strip_prefix("AS")
        .or_else(|| trimmed.strip_prefix("as"))
        .unwrap_or(trimmed);
    digits.parse::<u32>().unwrap_or(0)
}

/// Longest-prefix IPv4 + IPv6 sorted CIDR table (`IpinfoSource::CidrTable`).
/// Grouped by descending prefix length so binary search guarantees exact longest-prefix match
/// in ~30–60 ns with zero heap allocations on lookup.
#[derive(Debug, Clone, Default)]
pub struct CidrTable {
    records: Vec<IpinfoRecord>,
    /// `(prefix_len, sorted_entries: Vec<(masked_net_u32, rec_idx)>)`, ordered by `prefix_len DESC`.
    v4_buckets: Vec<(u8, Vec<(u32, u32)>)>,
    /// `(prefix_len, sorted_entries: Vec<(masked_net_u128, rec_idx)>)`, ordered by `prefix_len DESC`.
    v6_buckets: Vec<(u8, Vec<(u128, u32)>)>,
}

/// Builder for [`CidrTable`].
#[derive(Debug, Default)]
pub struct CidrTableBuilder {
    records: Vec<IpinfoRecord>,
    v4: HashMap<u8, Vec<(u32, u32)>>,
    v6: HashMap<u8, Vec<(u128, u32)>>,
}

impl CidrTableBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add an IPv4 or IPv6 CIDR entry (`"8.8.8.0/24"` or `"2001:4860::/32"`).
    pub fn add_cidr(&mut self, cidr: &str, record: IpinfoRecord) -> anyhow::Result<&mut Self> {
        let (ip_str, prefix_str) = cidr
            .split_once('/')
            .ok_or_else(|| anyhow::anyhow!("invalid CIDR `{cidr}` (missing `/`)"))?;
        let ip: IpAddr = ip_str.parse()?;
        let prefix: u8 = prefix_str.parse()?;
        let rec_idx = self.records.len() as u32;
        self.records.push(record);
        match ip {
            IpAddr::V4(v4) => {
                if prefix > 32 {
                    anyhow::bail!("invalid IPv4 prefix length {prefix} in `{cidr}`");
                }
                let masked = mask_v4(u32::from(v4), prefix);
                self.v4.entry(prefix).or_default().push((masked, rec_idx));
            }
            IpAddr::V6(v6) => {
                if prefix > 128 {
                    anyhow::bail!("invalid IPv6 prefix length {prefix} in `{cidr}`");
                }
                let masked = mask_v6(u128::from(v6), prefix);
                self.v6.entry(prefix).or_default().push((masked, rec_idx));
            }
        }
        Ok(self)
    }

    pub fn build(self) -> CidrTable {
        let mut v4_buckets: Vec<(u8, Vec<(u32, u32)>)> = self
            .v4
            .into_iter()
            .map(|(p, mut entries)| {
                entries.sort_unstable_by_key(|(net, _)| *net);
                entries.dedup_by_key(|(net, _)| *net);
                (p, entries)
            })
            .collect();
        v4_buckets.sort_unstable_by(|a, b| b.0.cmp(&a.0));

        let mut v6_buckets: Vec<(u8, Vec<(u128, u32)>)> = self
            .v6
            .into_iter()
            .map(|(p, mut entries)| {
                entries.sort_unstable_by_key(|(net, _)| *net);
                entries.dedup_by_key(|(net, _)| *net);
                (p, entries)
            })
            .collect();
        v6_buckets.sort_unstable_by(|a, b| b.0.cmp(&a.0));

        CidrTable {
            records: self.records,
            v4_buckets,
            v6_buckets,
        }
    }
}

impl CidrTable {
    #[inline]
    pub fn lookup(&self, ip: IpAddr) -> Option<&IpinfoRecord> {
        match canonicalize_ip(ip) {
            IpAddr::V4(v4) => {
                let raw = u32::from(v4);
                for (prefix, entries) in &self.v4_buckets {
                    let masked = mask_v4(raw, *prefix);
                    if let Ok(idx) = entries.binary_search_by_key(&masked, |(n, _)| *n) {
                        return self.records.get(entries[idx].1 as usize);
                    }
                }
                None
            }
            IpAddr::V6(v6) => {
                let raw = u128::from(v6);
                for (prefix, entries) in &self.v6_buckets {
                    let masked = mask_v6(raw, *prefix);
                    if let Ok(idx) = entries.binary_search_by_key(&masked, |(n, _)| *n) {
                        return self.records.get(entries[idx].1 as usize);
                    }
                }
                None
            }
        }
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Built-in realistic global IPinfo Lite CIDR table covering major cloud/CDN/ISP ASNs
    /// plus RFC 5737 / `log-blaster` / `ocsf_bench` public IP ranges for tests & benchmarks.
    pub fn builtin_demo() -> Self {
        let mut b = CidrTableBuilder::new();
        let entries: &[(&str, &str, &str, u32, &str, &str)] = &[
            // Major public DNS / Cloud / CDN networks (real ASNs)
            ("8.8.8.0/24", "US", "North America", 15169, "Google LLC", "google.com"),
            ("8.8.4.0/24", "US", "North America", 15169, "Google LLC", "google.com"),
            ("142.250.0.0/15", "US", "North America", 15169, "Google LLC", "google.com"),
            ("34.0.0.0/8", "US", "North America", 15169, "Google LLC", "google.com"),
            ("1.1.1.0/24", "US", "North America", 13335, "Cloudflare, Inc.", "cloudflare.com"),
            ("104.16.0.0/12", "US", "North America", 13335, "Cloudflare, Inc.", "cloudflare.com"),
            ("3.0.0.0/8", "US", "North America", 16509, "Amazon.com, Inc.", "amazon.com"),
            ("18.0.0.0/8", "US", "North America", 16509, "Amazon.com, Inc.", "amazon.com"),
            ("52.0.0.0/10", "US", "North America", 16509, "Amazon.com, Inc.", "amazon.com"),
            ("54.0.0.0/8", "US", "North America", 16509, "Amazon.com, Inc.", "amazon.com"),
            ("13.64.0.0/11", "US", "North America", 8075, "Microsoft Corporation", "microsoft.com"),
            ("20.0.0.0/8", "US", "North America", 8075, "Microsoft Corporation", "microsoft.com"),
            ("40.64.0.0/10", "US", "North America", 8075, "Microsoft Corporation", "microsoft.com"),
            ("151.101.0.0/16", "US", "North America", 54113, "Fastly, Inc.", "fastly.com"),
            ("23.0.0.0/12", "US", "North America", 20940, "Akamai Technologies, Inc.", "akamai.com"),
            ("93.184.216.0/24", "US", "North America", 15133, "Edgecast Inc.", "edgecast.com"),
            ("9.9.9.0/24", "CH", "Europe", 19281, "Quad9", "quad9.net"),
            // European & APAC Cloud / Hosting / Tor networks
            ("95.216.0.0/16", "FI", "Europe", 24940, "Hetzner Online GmbH", "hetzner.com"),
            ("116.202.0.0/16", "DE", "Europe", 24940, "Hetzner Online GmbH", "hetzner.com"),
            ("51.38.0.0/16", "FR", "Europe", 16276, "OVH SAS", "ovhcloud.com"),
            ("149.202.0.0/16", "FR", "Europe", 16276, "OVH SAS", "ovhcloud.com"),
            ("138.68.0.0/16", "NL", "Europe", 14061, "DigitalOcean, LLC", "digitalocean.com"),
            ("167.99.0.0/16", "US", "North America", 14061, "DigitalOcean, LLC", "digitalocean.com"),
            ("178.79.128.0/17", "GB", "Europe", 63949, "Akamai Connected Cloud", "linode.com"),
            ("185.220.100.0/22", "DE", "Europe", 205100, "F3 Netze e.V.", "f3netze.de"),
            ("45.33.32.0/24", "US", "North America", 63949, "Akamai Connected Cloud", "linode.com"),
            ("47.74.0.0/15", "SG", "Asia", 45102, "Alibaba (US) Technology Co., Ltd.", "alibaba.com"),
            ("210.128.0.0/12", "JP", "Asia", 2914, "NTT America, Inc.", "ntt.net"),
            ("200.160.0.0/16", "BR", "South America", 22548, "NIC.br", "nic.br"),
            ("196.200.0.0/16", "ZA", "Africa", 37100, "SEACOM Limited", "seacom.com"),
            ("1.128.0.0/11", "AU", "Oceania", 1221, "Telstra Limited", "telstra.com.au"),
            // RFC 5737 & realistic benchmark public blocks (`log-blaster` / `ocsf_bench`)
            ("198.51.100.0/24", "US", "North America", 13335, "Cloudflare, Inc.", "cloudflare.com"),
            ("203.0.113.0/24", "DE", "Europe", 24940, "Hetzner Online GmbH", "hetzner.com"),
            ("192.0.2.0/24", "GB", "Europe", 63949, "Akamai Connected Cloud", "linode.com"),
            // Broader regional allocations for realistic linear-NDV synthetic public IP corpora
            ("45.0.0.0/8", "US", "North America", 14061, "DigitalOcean, LLC", "digitalocean.com"),
            ("91.0.0.0/8", "DE", "Europe", 3320, "Deutsche Telekom AG", "telekom.de"),
            ("185.0.0.0/8", "NL", "Europe", 20473, "The Constant Company, LLC", "vultr.com"),
            ("194.0.0.0/8", "FR", "Europe", 16276, "OVH SAS", "ovhcloud.com"),
            ("195.0.0.0/8", "GB", "Europe", 2856, "British Telecommunications PLC", "bt.com"),
            ("198.0.0.0/8", "US", "North America", 16509, "Amazon.com, Inc.", "amazon.com"),
            ("203.0.0.0/8", "JP", "Asia", 2914, "NTT America, Inc.", "ntt.net"),
            ("212.0.0.0/8", "DE", "Europe", 24940, "Hetzner Online GmbH", "hetzner.com"),
            // IPv6 major blocks
            ("2001:4860::/32", "US", "North America", 15169, "Google LLC", "google.com"),
            ("2606:4700::/32", "US", "North America", 13335, "Cloudflare, Inc.", "cloudflare.com"),
            ("2a01:4f8::/32", "DE", "Europe", 24940, "Hetzner Online GmbH", "hetzner.com"),
        ];
        for &(cidr, cc, cont, asn, name, domain) in entries {
            b.add_cidr(
                cidr,
                IpinfoRecord {
                    country: cc.to_string(),
                    continent: cont.to_string(),
                    asn,
                    as_name: name.to_string(),
                    as_domain: domain.to_string(),
                },
            )
            .expect("built-in demo CIDR must parse");
        }
        b.build()
    }
}

#[inline]
fn mask_v4(ip: u32, prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        ip & (!0u32 << (32 - prefix))
    }
}

#[inline]
fn mask_v6(ip: u128, prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        ip & (!0u128 << (128 - prefix))
    }
}

/// Fast (~2 ns) check returning `true` ONLY for globally routable public IP addresses.
/// Delegates to canonical [`crate::types::is_public_ip`] (unwraps `::ffff:x.x.x.x` IPv4-mapped
/// IPv6 and rejects RFC1918, loopback, link-local, CGNAT, ULA, `2001:db8::/32`, `64:ff9b::/96`).
#[inline]
pub fn is_public_ip(ip: IpAddr) -> bool {
    crate::types::is_public_ip(ip)
}

/// Canonical filename for a declarative BulkFeed `ip_geo` slot override snapshot (`NANOIPC1`).
pub const BULK_IP_GEO_SNAP_FILENAME: &str = "ip_geo.snap";

/// Magic bytes for `NANOIPC1` binary deduplicated IPv4+IPv6 CIDR snapshots.
pub const NANOIPC1_MAGIC: [u8; 8] = *b"NANOIPC1";
const NANOIPC1_VERSION: u8 = 1;
const NANOIPC1_HEADER_LEN: usize = 32;
const NANOIPC1_FLAG_ZSTD: u16 = 0x0001;
pub const NANOIPC1_SLOT_IP_GEO: u8 = 1;
pub const NANOIPC1_SLOT_IP_CONTEXT: u8 = 2;

#[inline]
fn is_safe_bulk_ip_context_filename(fname: &str) -> bool {
    fname.starts_with("ip_context_")
        && fname.ends_with(".snap")
        && !fname.contains('/')
        && !fname.contains('\\')
        && !fname.contains("..")
        && !fname.contains('\0')
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum BulkInternedValue {
    Str(u32),
    Int(i64),
    Bool(bool),
    StrList(Vec<u32>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct BulkInternedRecord {
    fields: Vec<(u32, BulkInternedValue)>,
}

/// Zero-allocation view into one deduplicated attribute record inside [`BulkIpCidrSnap`].
#[derive(Debug, Clone, Copy)]
pub struct BulkIpRecordView<'a> {
    snap: &'a BulkIpCidrSnap,
    rec_idx: usize,
}

impl<'a> BulkIpRecordView<'a> {
    pub fn get_str(&self, key: &str) -> Option<&'a str> {
        let rec = &self.snap.records[self.rec_idx];
        for (k_id, v) in &rec.fields {
            if self.snap.str_by_id(*k_id) == key {
                if let BulkInternedValue::Str(s_id) = v {
                    return Some(self.snap.str_by_id(*s_id));
                }
            }
        }
        None
    }

    pub fn get_i64(&self, key: &str) -> Option<i64> {
        let rec = &self.snap.records[self.rec_idx];
        for (k_id, v) in &rec.fields {
            if self.snap.str_by_id(*k_id) == key {
                if let BulkInternedValue::Int(n) = v {
                    return Some(*n);
                }
            }
        }
        None
    }

    /// Materialize this record into a JSON object map suitable for OCSF `unmapped.<namespace>`.
    pub fn to_json_map(&self) -> Map<String, JsonValue> {
        let rec = &self.snap.records[self.rec_idx];
        let mut map = Map::with_capacity(rec.fields.len());
        for (k_id, v) in &rec.fields {
            let k = self.snap.str_by_id(*k_id).to_string();
            let jv = match v {
                BulkInternedValue::Str(s_id) => {
                    JsonValue::String(self.snap.str_by_id(*s_id).to_string())
                }
                BulkInternedValue::Int(n) => JsonValue::Number((*n).into()),
                BulkInternedValue::Bool(b) => JsonValue::Bool(*b),
                BulkInternedValue::StrList(ids) => JsonValue::Array(
                    ids.iter()
                        .map(|id| JsonValue::String(self.snap.str_by_id(*id).to_string()))
                        .collect(),
                ),
            };
            map.insert(k, jv);
        }
        map
    }

    /// Convert geo/ASN attributes in this record into an [`IpinfoRecord`] (for `ip_geo` slot).
    pub fn to_ipinfo_record(&self) -> Option<IpinfoRecord> {
        let country = self
            .get_str("country_code")
            .or_else(|| self.get_str("country"))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_uppercase())
            .unwrap_or_default();
        let continent = self
            .get_str("continent")
            .or_else(|| self.get_str("continent_code"))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_default();
        let asn = self
            .get_i64("asn")
            .and_then(|n| u32::try_from(n).ok())
            .or_else(|| {
                self.get_str("asn").map(|raw| {
                    let s = raw.trim();
                    let digits = s
                        .strip_prefix("AS")
                        .or_else(|| s.strip_prefix("as"))
                        .unwrap_or(s);
                    digits.trim().parse::<u32>().unwrap_or(0)
                })
            })
            .unwrap_or(0);
        let as_name = self
            .get_str("as_name")
            .or_else(|| self.get_str("organization"))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_default();
        let as_domain = self
            .get_str("as_domain")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_default();
        if country.is_empty()
            && continent.is_empty()
            && asn == 0
            && as_name.is_empty()
            && as_domain.is_empty()
        {
            return None;
        }
        Some(IpinfoRecord {
            country,
            continent,
            asn,
            as_name,
            as_domain,
        })
    }
}

/// Standalone `NANOIPC1` binary deduplicated IPv4+IPv6 CIDR snapshot decoder & zero-alloc matcher
/// (wire-compatible byte-for-byte with `nanosiem_core::enrichment::bulk_feed::BulkIpCidrSnap`).
#[derive(Debug, Clone)]
pub struct BulkIpCidrSnap {
    pub slug: String,
    pub namespace: String,
    pub slot_kind: u8,
    pub replaces_slot: u8,
    pub endpoints: Vec<String>,
    pub created_at_ms: i64,
    pub hard_expiry_ms: i64,
    string_bytes: String,
    string_offsets: Vec<u32>,
    records: Vec<BulkInternedRecord>,
    v4_host_entries: Vec<(u32, u32)>,
    v4_buckets: Vec<(u8, Vec<(u32, u32)>)>,
    v6_host_entries: Vec<(u128, u32)>,
    v6_buckets: Vec<(u8, Vec<(u128, u32)>)>,
}

struct SnapSliceCursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> SnapSliceCursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    #[inline]
    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn ensure_capacity(
        &self,
        count: usize,
        min_entry_bytes: usize,
        label: &str,
    ) -> anyhow::Result<()> {
        let min_required = count
            .checked_mul(min_entry_bytes)
            .ok_or_else(|| anyhow::anyhow!("NANOIPC1 {label} count overflow ({count})"))?;
        if min_required > self.remaining() {
            anyhow::bail!(
                "NANOIPC1 {label} count {count} exceeds remaining payload ({} bytes)",
                self.remaining()
            );
        }
        Ok(())
    }

    fn read_bytes(&mut self, len: usize) -> anyhow::Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| anyhow::anyhow!("NANOIPC1 offset overflow"))?;
        if end > self.buf.len() {
            anyhow::bail!("unexpected EOF decoding NANOIPC1 snapshot");
        }
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn read_u8(&mut self) -> anyhow::Result<u8> {
        Ok(self.read_bytes(1)?[0])
    }

    fn read_u16(&mut self) -> anyhow::Result<u16> {
        Ok(u16::from_le_bytes(self.read_bytes(2)?.try_into().unwrap()))
    }

    fn read_u32(&mut self) -> anyhow::Result<u32> {
        Ok(u32::from_le_bytes(self.read_bytes(4)?.try_into().unwrap()))
    }

    fn read_i64(&mut self) -> anyhow::Result<i64> {
        Ok(i64::from_le_bytes(self.read_bytes(8)?.try_into().unwrap()))
    }

    fn read_u128(&mut self) -> anyhow::Result<u128> {
        Ok(u128::from_le_bytes(self.read_bytes(16)?.try_into().unwrap()))
    }

    fn read_str_u16(&mut self) -> anyhow::Result<String> {
        let len = self.read_u16()? as usize;
        let bytes = self.read_bytes(len)?;
        std::str::from_utf8(bytes)
            .map(str::to_string)
            .context("invalid UTF-8 metadata string in NANOIPC1")
    }
}

#[inline]
fn decode_snap_u48_ms(b: &[u8]) -> i64 {
    let mut full = [0u8; 8];
    full[..6].copy_from_slice(&b[..6]);
    u64::from_le_bytes(full) as i64
}

/// Compute `xxh3_64` over the 32-byte `NANOIPC1` header (with checksum bytes `12..20`
/// zeroed) followed by the wire body, authenticating header metadata and payload together.
fn compute_nanoipc1_checksum(header: &[u8; NANOIPC1_HEADER_LEN], body_wire: &[u8]) -> u64 {
    let mut hdr = *header;
    hdr[12..20].fill(0);
    let mut hasher = xxhash_rust::xxh3::Xxh3::new();
    hasher.update(&hdr);
    hasher.update(body_wire);
    hasher.digest()
}

impl BulkIpCidrSnap {
    #[inline]
    fn str_by_id(&self, id: u32) -> &str {
        let idx = id as usize;
        let start = self.string_offsets[idx] as usize;
        let end = self.string_offsets[idx + 1] as usize;
        &self.string_bytes[start..end]
    }

    #[inline]
    pub fn is_expired_at_ms(&self, now_ms: i64) -> bool {
        self.hard_expiry_ms > 0 && now_ms >= self.hard_expiry_ms
    }

    /// Total number of stored IPv4 + IPv6 host and CIDR entries.
    pub fn cidr_count(&self) -> usize {
        self.v4_host_entries.len()
            + self.v4_buckets.iter().map(|(_, v)| v.len()).sum::<usize>()
            + self.v6_host_entries.len()
            + self.v6_buckets.iter().map(|(_, v)| v.len()).sum::<usize>()
    }

    /// Zero-allocation longest-prefix IPv4/IPv6 lookup (canonicalizes IPv4-mapped IPv6).
    #[inline]
    pub fn lookup(&self, ip: IpAddr) -> Option<BulkIpRecordView<'_>> {
        match canonicalize_ip(ip) {
            IpAddr::V4(v4) => {
                let bits = u32::from(v4);
                if let Ok(idx) = self.v4_host_entries.binary_search_by_key(&bits, |&(k, _)| k) {
                    let rec_idx = self.v4_host_entries[idx].1 as usize;
                    return Some(BulkIpRecordView { snap: self, rec_idx });
                }
                for (prefix, entries) in &self.v4_buckets {
                    let masked = mask_v4(bits, *prefix);
                    if let Ok(idx) = entries.binary_search_by_key(&masked, |&(k, _)| k) {
                        let rec_idx = entries[idx].1 as usize;
                        return Some(BulkIpRecordView { snap: self, rec_idx });
                    }
                }
                None
            }
            IpAddr::V6(v6) => {
                let bits = u128::from(v6);
                if let Ok(idx) = self.v6_host_entries.binary_search_by_key(&bits, |&(k, _)| k) {
                    let rec_idx = self.v6_host_entries[idx].1 as usize;
                    return Some(BulkIpRecordView { snap: self, rec_idx });
                }
                for (prefix, entries) in &self.v6_buckets {
                    let masked = mask_v6(bits, *prefix);
                    if let Ok(idx) = entries.binary_search_by_key(&masked, |&(k, _)| k) {
                        let rec_idx = entries[idx].1 as usize;
                        return Some(BulkIpRecordView { snap: self, rec_idx });
                    }
                }
                None
            }
        }
    }

    /// Fast deterministic validation of the 32-byte `NANOIPC1` header (magic, version,
    /// slot kind, flags) and full-image `xxh3_64` checksum without decompressing the body.
    pub fn validate_header_and_checksum(bytes: &[u8]) -> anyhow::Result<()> {
        if bytes.len() < NANOIPC1_HEADER_LEN {
            anyhow::bail!("truncated NANOIPC1 header");
        }
        let header: [u8; NANOIPC1_HEADER_LEN] = bytes[0..NANOIPC1_HEADER_LEN].try_into().unwrap();
        if header[0..8] != NANOIPC1_MAGIC {
            anyhow::bail!("invalid NANOIPC1 magic");
        }
        let version = header[8];
        if version != NANOIPC1_VERSION {
            anyhow::bail!("unsupported NANOIPC1 version {version}");
        }
        let slot_kind = header[9];
        if slot_kind != NANOIPC1_SLOT_IP_GEO && slot_kind != NANOIPC1_SLOT_IP_CONTEXT {
            anyhow::bail!("invalid NANOIPC1 slot_kind {slot_kind}");
        }
        let flags = u16::from_le_bytes([header[10], header[11]]);
        if (flags & !NANOIPC1_FLAG_ZSTD) != 0 {
            anyhow::bail!("unsupported NANOIPC1 flags 0x{flags:04x}");
        }
        let expected_hash = u64::from_le_bytes(header[12..20].try_into().unwrap());
        let body_wire = &bytes[NANOIPC1_HEADER_LEN..];
        let actual_hash = compute_nanoipc1_checksum(&header, body_wire);
        if actual_hash != expected_hash {
            anyhow::bail!("NANOIPC1 xxh3_64 checksum mismatch");
        }
        Ok(())
    }

    /// Decode a Zstd-framed `NANOIPC1` binary snapshot with full-image `xxh3_64` verification,
    /// allocation DoS guards, ascending key + masked CIDR validation, and bounded decompression.
    pub fn decode_zstd(bytes: &[u8], max_bytes: usize) -> anyhow::Result<Self> {
        Self::validate_header_and_checksum(bytes)?;
        let header: [u8; NANOIPC1_HEADER_LEN] = bytes[0..NANOIPC1_HEADER_LEN].try_into().unwrap();
        let slot_kind = header[9];
        let flags = u16::from_le_bytes([header[10], header[11]]);
        let created_at_ms = decode_snap_u48_ms(&header[20..26]);
        let hard_expiry_ms = decode_snap_u48_ms(&header[26..32]);

        let body_wire = &bytes[NANOIPC1_HEADER_LEN..];

        let raw = if (flags & NANOIPC1_FLAG_ZSTD) != 0 {
            let mut decoder = zstd::stream::read::Decoder::new(body_wire)
                .context("open zstd decoder for NANOIPC1")?;
            let mut out = Vec::new();
            decoder
                .by_ref()
                .take((max_bytes as u64).saturating_add(1))
                .read_to_end(&mut out)
                .context("zstd decode NANOIPC1")?;
            if out.len() > max_bytes {
                anyhow::bail!("NANOIPC1 decompressed body exceeds cap ({max_bytes} bytes)");
            }
            out
        } else {
            if body_wire.len() > max_bytes {
                anyhow::bail!("NANOIPC1 uncompressed body exceeds cap ({max_bytes} bytes)");
            }
            body_wire.to_vec()
        };

        let mut cur = SnapSliceCursor::new(&raw);
        let slug = cur.read_str_u16()?;
        let namespace = cur.read_str_u16()?;
        let replaces_slot = cur.read_u8()?;
        if !matches!(
            replaces_slot,
            0 | NANOIPC1_SLOT_IP_GEO | NANOIPC1_SLOT_IP_CONTEXT
        ) {
            anyhow::bail!("invalid NANOIPC1 replaces_slot tag {replaces_slot}");
        }
        let ep_count = cur.read_u8()? as usize;
        cur.ensure_capacity(ep_count, 2, "endpoints")?;
        let mut endpoints = Vec::with_capacity(ep_count);
        for _ in 0..ep_count {
            endpoints.push(cur.read_str_u16()?);
        }

        let sb_len = cur.read_u32()? as usize;
        let sb_slice = cur.read_bytes(sb_len)?;
        let string_bytes = std::str::from_utf8(sb_slice)
            .context("invalid UTF-8 string pool in NANOIPC1")?
            .to_string();
        let str_count = cur.read_u32()? as usize;
        let offset_count = str_count
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("NANOIPC1 string count overflow"))?;
        cur.ensure_capacity(offset_count, 4, "string_offsets")?;
        let mut string_offsets = Vec::with_capacity(offset_count);
        let mut prev_off = 0u32;
        for i in 0..=str_count {
            let off = cur.read_u32()?;
            if (i == 0 && off != 0)
                || off < prev_off
                || (off as usize) > string_bytes.len()
                || !string_bytes.is_char_boundary(off as usize)
            {
                anyhow::bail!("invalid NANOIPC1 string pool offset");
            }
            prev_off = off;
            string_offsets.push(off);
        }

        let rec_count = cur.read_u32()? as usize;
        cur.ensure_capacity(rec_count, 2, "records")?;
        let mut records = Vec::with_capacity(rec_count);
        for _ in 0..rec_count {
            let f_count = cur.read_u16()? as usize;
            cur.ensure_capacity(f_count, 5, "record fields")?;
            let mut fields = Vec::with_capacity(f_count);
            for _ in 0..f_count {
                let k_id = cur.read_u32()?;
                if (k_id as usize) >= str_count {
                    anyhow::bail!("NANOIPC1 record key string id out of bounds");
                }
                let tag = cur.read_u8()?;
                let val = match tag {
                    0 => {
                        let s_id = cur.read_u32()?;
                        if (s_id as usize) >= str_count {
                            anyhow::bail!("NANOIPC1 record str id out of bounds");
                        }
                        BulkInternedValue::Str(s_id)
                    }
                    1 => BulkInternedValue::Int(cur.read_i64()?),
                    2 => BulkInternedValue::Bool(cur.read_u8()? != 0),
                    3 => {
                        let l = cur.read_u16()? as usize;
                        cur.ensure_capacity(l, 4, "record string list")?;
                        let mut ids = Vec::with_capacity(l);
                        for _ in 0..l {
                            let s_id = cur.read_u32()?;
                            if (s_id as usize) >= str_count {
                                anyhow::bail!("NANOIPC1 record str list id out of bounds");
                            }
                            ids.push(s_id);
                        }
                        BulkInternedValue::StrList(ids)
                    }
                    other => anyhow::bail!("unknown NANOIPC1 value tag {other}"),
                };
                fields.push((k_id, val));
            }
            records.push(BulkInternedRecord { fields });
        }

        let v4_bucket_count = cur.read_u8()? as usize;
        if v4_bucket_count > 33 {
            anyhow::bail!("invalid NANOIPC1 IPv4 bucket count {v4_bucket_count}");
        }
        cur.ensure_capacity(v4_bucket_count, 5, "IPv4 buckets")?;
        let mut seen_v4_prefixes = [false; 33];
        let mut v4_host_entries = Vec::new();
        let mut v4_buckets = Vec::with_capacity(v4_bucket_count);
        for _ in 0..v4_bucket_count {
            let prefix = cur.read_u8()?;
            if prefix > 32 {
                anyhow::bail!("invalid NANOIPC1 IPv4 prefix {prefix}");
            }
            if seen_v4_prefixes[prefix as usize] {
                anyhow::bail!("duplicate NANOIPC1 IPv4 prefix bucket /{prefix}");
            }
            seen_v4_prefixes[prefix as usize] = true;
            let count = cur.read_u32()? as usize;
            cur.ensure_capacity(count, 8, "IPv4 entries")?;
            let mut entries = Vec::with_capacity(count);
            let mut prev_net: Option<u32> = None;
            for _ in 0..count {
                let net = cur.read_u32()?;
                let rec_id = cur.read_u32()?;
                if mask_v4(net, prefix) != net {
                    anyhow::bail!("unmasked NANOIPC1 IPv4 network 0x{net:08x} in /{prefix}");
                }
                if prev_net.is_some_and(|prev| net <= prev) {
                    anyhow::bail!("NANOIPC1 IPv4 /{prefix} entries are not strictly ascending");
                }
                prev_net = Some(net);
                if (rec_id as usize) >= records.len() {
                    anyhow::bail!("NANOIPC1 IPv4 entry rec_id out of bounds");
                }
                entries.push((net, rec_id));
            }
            if prefix == 32 {
                v4_host_entries = entries;
            } else {
                v4_buckets.push((prefix, entries));
            }
        }
        v4_buckets.sort_unstable_by(|a, b| b.0.cmp(&a.0));

        let v6_bucket_count = cur.read_u8()? as usize;
        if v6_bucket_count > 129 {
            anyhow::bail!("invalid NANOIPC1 IPv6 bucket count {v6_bucket_count}");
        }
        cur.ensure_capacity(v6_bucket_count, 5, "IPv6 buckets")?;
        let mut seen_v6_prefixes = [false; 129];
        let mut v6_host_entries = Vec::new();
        let mut v6_buckets = Vec::with_capacity(v6_bucket_count);
        for _ in 0..v6_bucket_count {
            let prefix = cur.read_u8()?;
            if prefix > 128 {
                anyhow::bail!("invalid NANOIPC1 IPv6 prefix {prefix}");
            }
            if seen_v6_prefixes[prefix as usize] {
                anyhow::bail!("duplicate NANOIPC1 IPv6 prefix bucket /{prefix}");
            }
            seen_v6_prefixes[prefix as usize] = true;
            let count = cur.read_u32()? as usize;
            cur.ensure_capacity(count, 20, "IPv6 entries")?;
            let mut entries = Vec::with_capacity(count);
            let mut prev_net: Option<u128> = None;
            for _ in 0..count {
                let net = cur.read_u128()?;
                let rec_id = cur.read_u32()?;
                if mask_v6(net, prefix) != net {
                    anyhow::bail!("unmasked NANOIPC1 IPv6 network in /{prefix}");
                }
                if prev_net.is_some_and(|prev| net <= prev) {
                    anyhow::bail!("NANOIPC1 IPv6 /{prefix} entries are not strictly ascending");
                }
                prev_net = Some(net);
                if (rec_id as usize) >= records.len() {
                    anyhow::bail!("NANOIPC1 IPv6 entry rec_id out of bounds");
                }
                entries.push((net, rec_id));
            }
            if prefix == 128 {
                v6_host_entries = entries;
            } else {
                v6_buckets.push((prefix, entries));
            }
        }
        v6_buckets.sort_unstable_by(|a, b| b.0.cmp(&a.0));

        if cur.remaining() != 0 {
            anyhow::bail!(
                "unexpected trailing bytes ({}) in NANOIPC1 payload",
                cur.remaining()
            );
        }

        Ok(Self {
            slug,
            namespace,
            slot_kind,
            replaces_slot,
            endpoints,
            created_at_ms,
            hard_expiry_ms,
            string_bytes,
            string_offsets,
            records,
            v4_host_entries,
            v4_buckets,
            v6_host_entries,
            v6_buckets,
        })
    }

    /// Read and decode a `NANOIPC1` `.snap` file from disk with dynamic `nano-budget` cap
    /// and authentic SHA-256 provenance.
    pub fn open_file_with_provenance<P: AsRef<Path>>(
        path: P,
    ) -> anyhow::Result<(Self, EnrichmentProvenanceEntry)> {
        let max_bytes =
            nano_budget::RuntimeResourceBudget::detect().mmdb_or_radix_max_file_bytes();
        let path_ref = path.as_ref();
        let (bytes, mtime_iso) = read_file_bytes_and_mtime_iso(path_ref, max_bytes as u64)
            .with_context(|| format!("load NANOIPC1 snap {}", path_ref.display()))?;
        let sha256 = sha256_hex(&bytes);
        let snap = Self::decode_zstd(&bytes, max_bytes)
            .with_context(|| format!("decode NANOIPC1 snap {}", path_ref.display()))?;
        let rev = format!("snap-{mtime_iso}-{}", &sha256[..12]);
        let prov = EnrichmentProvenanceEntry {
            feed_id: snap.slug.clone(),
            snapshot_sha256: sha256,
            revision: rev,
            enriched_at_ms: chrono::Utc::now().timestamp_millis(),
        };
        Ok((snap, prov))
    }
}

/// One loaded additive `ip_context` BulkFeed slot (e.g. Spur Anonymous Residential / DCH / IP Context).
#[derive(Debug, Clone)]
pub struct IpContextSlot {
    pub slug: String,
    pub namespace: String,
    pub endpoints: Vec<String>,
    pub snap: Arc<BulkIpCidrSnap>,
}

impl IpContextSlot {
    pub fn from_snap(snap: BulkIpCidrSnap) -> Self {
        let slug = snap.slug.clone();
        let namespace = if snap.namespace.trim().is_empty() {
            slug.clone()
        } else {
            snap.namespace.clone()
        };
        let endpoints = if snap.endpoints.is_empty() {
            DEFAULT_ENRICH_ENDPOINTS
                .iter()
                .map(|s| (*s).to_string())
                .collect()
        } else {
            snap.endpoints.clone()
        };
        Self {
            slug,
            namespace,
            endpoints,
            snap: Arc::new(snap),
        }
    }
}

/// Pluggable IPinfo / `ip_geo` slot backend supporting real memory-mapped `.mmdb` databases,
/// zero-copy sorted CIDR tables, AND declarative `NANOIPC1` `.snap` snapshots (`ip_geo.snap`).
pub enum IpinfoSource {
    Mmdb(maxminddb::Reader<maxminddb::Mmap>),
    MmdbOwned(maxminddb::Reader<Vec<u8>>),
    CidrTable(CidrTable),
    CidrSnap(Arc<BulkIpCidrSnap>),
}

impl std::fmt::Debug for IpinfoSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Mmdb(_) => f.write_str("IpinfoSource::Mmdb(<mmap>)"),
            Self::MmdbOwned(_) => f.write_str("IpinfoSource::MmdbOwned(<vec>)"),
            Self::CidrTable(t) => write!(f, "IpinfoSource::CidrTable({} cidrs)", t.len()),
            Self::CidrSnap(s) => write!(
                f,
                "IpinfoSource::CidrSnap(slug={}, {} cidrs)",
                s.slug,
                s.cidr_count()
            ),
        }
    }
}

impl IpinfoSource {
    /// Open a real IPinfo Lite / GeoLite2 `.mmdb` file via `mmap`.
    ///
    /// # Safety
    /// The underlying `.mmdb` file must not be mutated or truncated in-place while mapped
    /// (publish new revisions by atomic rename + [`IngestEnricher::hot_swap_ipinfo`]).
    pub unsafe fn open_mmdb_mmap<P: AsRef<Path>>(path: P) -> anyhow::Result<Self> {
        let reader = maxminddb::Reader::open_mmap(path)?;
        Ok(Self::Mmdb(reader))
    }

    /// Open a real `.mmdb` file by reading it into memory (100% safe, immune to file truncation).
    pub fn open_mmdb_readfile<P: AsRef<Path>>(path: P) -> anyhow::Result<Self> {
        let path_ref = path.as_ref();
        let reader = maxminddb::Reader::open_readfile(path_ref)
            .with_context(|| format!("open MMDB file {}", path_ref.display()))?;
        Ok(Self::MmdbOwned(reader))
    }

    /// Open a declarative `NANOIPC1` `.snap` file (`ip_geo.snap`) as an `ip_geo` backend.
    ///
    /// R2-11: Refuses already-expired snapshots (`hard_expiry` in the past) so boot and
    /// single-node hot-reload fall back cleanly to `ipinfo.mmdb` instead of serving empty geo.
    pub fn open_cidr_snap_with_provenance<P: AsRef<Path>>(
        path: P,
    ) -> anyhow::Result<(Self, EnrichmentProvenanceEntry)> {
        Self::open_cidr_snap_with_provenance_at(path, Utc::now().timestamp_millis())
    }

    /// Open a declarative `NANOIPC1` `.snap` file (`ip_geo.snap`) checked against `now_ms`.
    pub fn open_cidr_snap_with_provenance_at<P: AsRef<Path>>(
        path: P,
        now_ms: i64,
    ) -> anyhow::Result<(Self, EnrichmentProvenanceEntry)> {
        let (snap, prov) = BulkIpCidrSnap::open_file_with_provenance(path)?;
        if snap.is_expired_at_ms(now_ms) {
            anyhow::bail!(
                "declarative ip_geo.snap '{}' has passed hard_expiry ({})",
                snap.slug,
                snap.hard_expiry_ms
            );
        }
        Ok((Self::CidrSnap(Arc::new(snap)), prov))
    }

    /// Open a real IPinfo Lite / GeoLite2 `.mmdb` file into memory AND attach authentic
    /// file provenance (UTC file `mtime` + FIPS 180-4 SHA-256 of the exact bytes loaded).
    /// Fails loudly if the file is missing, unreadable, exceeds safety size cap, or is corrupt.
    pub fn open_mmdb_readfile_with_provenance<P: AsRef<Path>>(
        path: P,
    ) -> anyhow::Result<(Self, EnrichmentProvenanceEntry)> {
        let max_mmdb_file_bytes =
            nano_budget::RuntimeResourceBudget::detect().mmdb_or_radix_max_file_bytes() as u64;
        let path_ref = path.as_ref();
        let (bytes, mtime_iso) = read_file_bytes_and_mtime_iso(path_ref, max_mmdb_file_bytes)
            .with_context(|| format!("load IPinfo/GeoLite2 MMDB {}", path_ref.display()))?;
        let sha256 = sha256_hex(&bytes);
        let reader = maxminddb::Reader::from_source(bytes)
            .with_context(|| format!("parse MMDB file {}", path_ref.display()))?;
        let rev = format!("mmdb-{mtime_iso}-{}", &sha256[..12]);
        let prov = EnrichmentProvenanceEntry {
            feed_id: "ipinfo_lite".to_string(),
            snapshot_sha256: sha256,
            revision: rev,
            enriched_at_ms: chrono::Utc::now().timestamp_millis(),
        };
        Ok((Self::MmdbOwned(reader), prov))
    }

    /// Returns `true` when this IPinfo backend has passed its hard expiry as of `now_ms`.
    #[inline]
    pub fn is_expired_at_ms(&self, now_ms: i64) -> bool {
        match self {
            Self::CidrSnap(snap) => snap.is_expired_at_ms(now_ms),
            _ => false,
        }
    }

    pub fn lookup(&self, ip: IpAddr) -> Option<IpinfoRecord> {
        self.lookup_at_ms(ip, Utc::now().timestamp_millis())
    }

    /// Perform an uncached lookup evaluated at an explicit `now_ms` timestamp (avoids repeated
    /// wall-clock reads on hot batch misses).
    pub fn lookup_at_ms(&self, ip: IpAddr, now_ms: i64) -> Option<IpinfoRecord> {
        let ip = canonicalize_ip(ip);
        match self {
            Self::Mmdb(reader) => reader
                .lookup(ip)
                .ok()
                .and_then(|res| res.decode::<MmdbIpinfoRaw>().ok().flatten())
                .and_then(MmdbIpinfoRaw::into_record),
            Self::MmdbOwned(reader) => reader
                .lookup(ip)
                .ok()
                .and_then(|res| res.decode::<MmdbIpinfoRaw>().ok().flatten())
                .and_then(MmdbIpinfoRaw::into_record),
            Self::CidrTable(table) => table.lookup(ip).cloned(),
            Self::CidrSnap(snap) => {
                if snap.is_expired_at_ms(now_ms) {
                    return None;
                }
                snap.lookup(ip).and_then(|v| v.to_ipinfo_record())
            }
        }
    }
}

/// Conservative per-entry heap estimate for [`IpinfoLookupCache`] (`IpinfoCacheSlot` 40 B +
/// `HashMap<IpAddr, u32>` ~32 B + `Arc<IpinfoRecord>` & heap `String`s ~232 B = ~304 B/entry).
pub const IPINFO_CACHE_ESTIMATED_BYTES_PER_ENTRY: usize = 304;

/// Maximum share of container RAM (`1%`) permitted for [`IpinfoLookupCache`] when overriding
/// [`IPINFO_CACHE_MAX_ENTRIES_ENV`].
const IPINFO_CACHE_MAX_RAM_DIVISOR: u64 = 100;

/// Optional environment override bounding the cross-batch IPinfo lookup cache
/// (`NANO_IPINFO_CACHE_MAX_ENTRIES`; accepts `"auto"` / empty or `64..=1_048_576`, clamped
/// against container RAM so oversized overrides cannot OOM small containers).
pub const IPINFO_CACHE_MAX_ENTRIES_ENV: &str = "NANO_IPINFO_CACHE_MAX_ENTRIES";

/// Dynamically resolve `(shard_count, per_shard_cap)` for the cross-batch IPinfo lookup cache
/// from the container/host's effective memory and CPU budget (`nano-budget`):
///
/// (`~304 B/entry` including `IpinfoCacheSlot`, hash bucket, and `Arc<IpinfoRecord>` strings):
/// - `<= 1 GiB` RAM (sub-GiB / 1 GiB Cloudflare Containers): `2,048` entries (~0.6 MiB)
/// - `<= 2 GiB` RAM (2 GiB Cloudflare Containers / small edge): `4,096` entries (~1.2 MiB)
/// - `2–8 GiB` RAM: `16,384` entries (~4.8 MiB)
/// - `8–24 GiB` RAM: `65,536` entries (~19.0 MiB)
/// - `>= 24 GiB` RAM: `131,072` entries (~38.0 MiB)
///
/// Shard count is a power of two scaled from `effective_cpus` (`16..=64`), clamped so each shard
/// holds at least `64` entries whenever `total_cap >= 64`. Explicit env overrides are clamped
/// against `1%` of container RAM (floored at `64`, ceiling `1_048_576`).
pub fn resolve_ipinfo_cache_sizing(
    budget: &nano_budget::RuntimeResourceBudget,
    env_override: Option<&str>,
) -> (usize, usize) {
    let memory_mib = budget.memory_mib();
    let default_total: usize = if memory_mib <= 1_024 {
        2_048
    } else if memory_mib <= 2_048 {
        4_096
    } else if memory_mib < 8 * 1_024 {
        16_384
    } else if memory_mib < 24 * 1_024 {
        65_536
    } else {
        131_072
    };
    let max_ram_bytes = (budget.effective_memory_bytes / IPINFO_CACHE_MAX_RAM_DIVISOR) as usize;
    let max_entries_for_ram =
        (max_ram_bytes / IPINFO_CACHE_ESTIMATED_BYTES_PER_ENTRY).clamp(64, 1_048_576);
    let total_cap = match env_override
        .map(str::trim)
        .filter(|s| !nano_budget::is_auto_or_empty(s))
    {
        None => default_total.min(max_entries_for_ram),
        Some(raw) => match raw.parse::<usize>() {
            Ok(parsed) if parsed < 64 => {
                tracing::warn!(
                    env = IPINFO_CACHE_MAX_ENTRIES_ENV,
                    value = raw,
                    clamped = 64usize,
                    "IPinfo cache max entries override below floor; clamping to 64"
                );
                64
            }
            Ok(parsed) if parsed > max_entries_for_ram => {
                tracing::warn!(
                    env = IPINFO_CACHE_MAX_ENTRIES_ENV,
                    value = raw,
                    clamped = max_entries_for_ram,
                    container_memory_mib = memory_mib,
                    "IPinfo cache max entries override exceeds container RAM cap; clamping"
                );
                max_entries_for_ram
            }
            Ok(parsed) => parsed,
            Err(_) => {
                tracing::warn!(
                    env = IPINFO_CACHE_MAX_ENTRIES_ENV,
                    value = raw,
                    fallback = default_total.min(max_entries_for_ram),
                    "invalid IPinfo cache max entries override; falling back to auto-sized default"
                );
                default_total.min(max_entries_for_ram)
            }
        },
    };
    let desired_shards = budget
        .effective_cpus
        .clamp(1, 16)
        .saturating_mul(4)
        .next_power_of_two()
        .clamp(16, 64);
    let max_shards_for_cap = (total_cap / 64).max(1);
    let floor_pow2 = 1usize << (usize::BITS - 1 - max_shards_for_cap.leading_zeros());
    let shards = desired_shards.min(floor_pow2).max(1);
    let per_shard_cap = (total_cap / shards).max(1);
    (shards, per_shard_cap)
}

/// Worst-case RAM bytes reserved for the cross-batch [`IpinfoLookupCache`], accounted inside
/// `sizing::AutoSizedOcsfConfig::worst_case_total_budgeted_mib()`.
pub fn ipinfo_cache_budget_bytes(
    budget: &nano_budget::RuntimeResourceBudget,
    env_override: Option<&str>,
) -> usize {
    let (shards, per_shard_cap) = resolve_ipinfo_cache_sizing(budget, env_override);
    shards
        .saturating_mul(per_shard_cap)
        .saturating_mul(IPINFO_CACHE_ESTIMATED_BYTES_PER_ENTRY)
}

#[inline]
fn hash_ip_bits(ip: IpAddr, seed: u64) -> u64 {
    let mut x: u64 = match ip {
        IpAddr::V4(v4) => (u32::from(v4) as u64) ^ seed ^ 0x9E37_79B9_7F4A_7C15,
        IpAddr::V6(v6) => {
            let bits = u128::from(v6);
            let lo = bits as u64;
            let hi = (bits >> 64) as u64;
            lo ^ hi.rotate_left(31) ^ seed ^ 0xBF58_476D_1CE4_E5B9
        }
    };
    x ^= x >> 30;
    x = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

#[derive(Clone, Copy)]
struct SeededIpBuildHasher {
    seed: u64,
}

impl SeededIpBuildHasher {
    #[inline]
    fn new_random() -> Self {
        Self {
            seed: rand::random::<u64>(),
        }
    }
}

struct SeededIpHasher {
    state: u64,
}

impl std::hash::Hasher for SeededIpHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.state
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        self.state ^= xxh3_64_with_seed(bytes, self.state);
    }
}

impl std::hash::BuildHasher for SeededIpBuildHasher {
    type Hasher = SeededIpHasher;

    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        SeededIpHasher { state: self.seed }
    }
}

struct IpinfoCacheSlot {
    ip: IpAddr,
    val: Option<Arc<IpinfoRecord>>,
    referenced: bool,
}

struct IpinfoCacheShard {
    map: HashMap<IpAddr, u32, SeededIpBuildHasher>,
    slots: Vec<IpinfoCacheSlot>,
    clock_hand: usize,
}

impl IpinfoCacheShard {
    fn new(hasher: SeededIpBuildHasher) -> Self {
        Self {
            map: HashMap::with_hasher(hasher),
            slots: Vec::new(),
            clock_hand: 0,
        }
    }
}

/// Snapshot of runtime hit/miss/eviction/capacity counters for [`IpinfoLookupCache`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpinfoCacheStats {
    pub hits: u64,
    pub misses: u64,
    pub evictions: u64,
    pub entries: usize,
    pub capacity: usize,
    pub shards: usize,
}

/// Bounded, low-contention sharded cross-batch IPinfo cache attached directly to
/// [`EnrichmentSnapshot`].
///
/// - Stores `Option<Arc<IpinfoRecord>>` so BOTH positive hits (`Arc::clone`, zero MMDB decode and
///   zero `String` clones) AND negative lookups (`None` for unrouted/missing IPs) are cached.
/// - Per-shard Clock (Second-Chance) eviction strictly bounds memory even under random-IP floods
///   while preserving hot Zipf IPs.
/// - Shard locks are NEVER held across `IpinfoSource::lookup_at_ms` calls.
/// - Dropping/swapping [`EnrichmentSnapshot`] on IPinfo reload automatically drops this cache
///   with zero stale data.
pub struct IpinfoLookupCache {
    /// Lazily allocated shard table so `EnrichmentSnapshot::default()` and `clear_ipinfo()`
    /// reserve zero shard mutex/map heap when no `ipinfo` backend is active, while still
    /// preserving `(target_shards, per_shard_cap)` across reloads.
    shards: std::sync::OnceLock<Box<[std::sync::Mutex<IpinfoCacheShard>]>>,
    target_shards: usize,
    shard_mask: usize,
    per_shard_cap: usize,
    seed: u64,
    hits: AtomicU64,
    misses: AtomicU64,
    evictions: AtomicU64,
}

impl std::fmt::Debug for IpinfoLookupCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IpinfoLookupCache")
            .field("target_shards", &self.target_shards)
            .field(
                "allocated_shards",
                &self.shards.get().map_or(0, |s| s.len()),
            )
            .field("per_shard_cap", &self.per_shard_cap)
            .field("hits", &self.hits.load(Ordering::Relaxed))
            .field("misses", &self.misses.load(Ordering::Relaxed))
            .field("evictions", &self.evictions.load(Ordering::Relaxed))
            .finish()
    }
}

impl Default for IpinfoLookupCache {
    fn default() -> Self {
        Self::new_lazy()
    }
}

impl IpinfoLookupCache {
    /// Construct an eagerly-allocated, dynamically-sized cache scaled to the current
    /// container/host memory & CPU budget (`nano_budget::RuntimeResourceBudget::detect()`).
    pub fn new() -> Self {
        let env_val = std::env::var(IPINFO_CACHE_MAX_ENTRIES_ENV).ok();
        let (shards, per_shard_cap) = resolve_ipinfo_cache_sizing(
            nano_budget::RuntimeResourceBudget::detect(),
            env_val.as_deref(),
        );
        Self::with_sizing(shards, per_shard_cap)
    }

    /// Construct a lazily-allocated, dynamically-sized cache that defers allocating shard
    /// mutexes/maps until the first IP lookup (used when `ipinfo` is `None`).
    fn new_lazy() -> Self {
        let env_val = std::env::var(IPINFO_CACHE_MAX_ENTRIES_ENV).ok();
        let (shards, per_shard_cap) = resolve_ipinfo_cache_sizing(
            nano_budget::RuntimeResourceBudget::detect(),
            env_val.as_deref(),
        );
        Self::with_sizing_lazy(shards, per_shard_cap)
    }

    /// Construct a cache with explicit `(shards, per_shard_cap)` bounds (power-of-2 shards in
    /// `1..=64`, `per_shard_cap >= 1`). Useful for tight-cap scale-boundary unit tests.
    pub fn with_sizing(shards: usize, per_shard_cap: usize) -> Self {
        let cache = Self::with_sizing_lazy(shards, per_shard_cap);
        cache.init_shards();
        cache
    }

    fn with_sizing_lazy(shards: usize, per_shard_cap: usize) -> Self {
        let shard_count = shards.max(1).next_power_of_two().min(64);
        let cap = per_shard_cap.max(1);
        Self {
            shards: std::sync::OnceLock::new(),
            target_shards: shard_count,
            shard_mask: shard_count - 1,
            per_shard_cap: cap,
            seed: rand::random::<u64>(),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
        }
    }

    #[inline]
    fn init_shards(&self) -> &[std::sync::Mutex<IpinfoCacheShard>] {
        self.shards.get_or_init(|| {
            let mut shard_vec = Vec::with_capacity(self.target_shards);
            for _ in 0..self.target_shards {
                shard_vec.push(std::sync::Mutex::new(IpinfoCacheShard::new(
                    SeededIpBuildHasher::new_random(),
                )));
            }
            shard_vec.into_boxed_slice()
        })
    }

    #[inline]
    fn sizing(&self) -> (usize, usize) {
        (self.target_shards, self.per_shard_cap)
    }

    fn new_same_sizing(&self) -> Self {
        Self::with_sizing(self.target_shards, self.per_shard_cap)
    }

    fn new_same_sizing_lazy(&self) -> Self {
        Self::with_sizing_lazy(self.target_shards, self.per_shard_cap)
    }

    #[inline]
    fn shard_index(&self, ip: IpAddr) -> usize {
        (hash_ip_bits(ip, self.seed) as usize) & self.shard_mask
    }

    #[inline]
    fn get_canonical(&self, canon: IpAddr) -> Option<Option<Arc<IpinfoRecord>>> {
        let shards = self.init_shards();
        let mut shard = shards[self.shard_index(canon)]
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(&slot_idx) = shard.map.get(&canon) {
            let slot = &mut shard.slots[slot_idx as usize];
            slot.referenced = true;
            let cloned = slot.val.clone();
            drop(shard);
            self.hits.fetch_add(1, Ordering::Relaxed);
            return Some(cloned);
        }
        drop(shard);
        self.misses.fetch_add(1, Ordering::Relaxed);
        None
    }

    fn insert_canonical(&self, canon: IpAddr, val: Option<Arc<IpinfoRecord>>) {
        let shards = self.init_shards();
        let mut shard = shards[self.shard_index(canon)]
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(&slot_idx) = shard.map.get(&canon) {
            let slot = &mut shard.slots[slot_idx as usize];
            slot.referenced = true;
            slot.val = val;
            return;
        }
        if shard.slots.len() < self.per_shard_cap {
            let idx = shard.slots.len() as u32;
            shard.slots.push(IpinfoCacheSlot {
                ip: canon,
                val,
                referenced: false,
            });
            shard.map.insert(canon, idx);
            return;
        }
        let len = shard.slots.len();
        let mut hand = shard.clock_hand;
        loop {
            let next_hand = if hand + 1 == len { 0 } else { hand + 1 };
            if shard.slots[hand].referenced {
                shard.slots[hand].referenced = false;
                hand = next_hand;
            } else {
                let evicted_ip = shard.slots[hand].ip;
                shard.map.remove(&evicted_ip);
                shard.slots[hand] = IpinfoCacheSlot {
                    ip: canon,
                    val,
                    referenced: false,
                };
                shard.map.insert(canon, hand as u32);
                shard.clock_hand = next_hand;
                drop(shard);
                self.evictions.fetch_add(1, Ordering::Relaxed);
                return;
            }
        }
    }

    /// Look up `ip` in this cache (automatically canonicalizing IPv4-mapped IPv6 addresses).
    #[inline]
    pub fn get(&self, ip: IpAddr) -> Option<Option<Arc<IpinfoRecord>>> {
        self.get_canonical(canonicalize_ip(ip))
    }

    /// Insert `ip` into this cache (automatically canonicalizing IPv4-mapped IPv6 addresses).
    pub fn insert(&self, ip: IpAddr, val: Option<Arc<IpinfoRecord>>) {
        self.insert_canonical(canonicalize_ip(ip), val);
    }

    /// Look up `ip` in this cache (automatically canonicalizing IPv4-mapped IPv6 addresses),
    /// populating from `source.lookup_at_ms(canon, now_ms)` on miss (with the shard lock released
    /// during backend lookup). Expired `CidrSnap` sources bypass the cache and return `None`
    /// immediately so expired geo data is never served.
    #[inline]
    pub fn get_or_lookup(
        &self,
        source: &IpinfoSource,
        ip: IpAddr,
        now_ms: i64,
    ) -> Option<Arc<IpinfoRecord>> {
        if source.is_expired_at_ms(now_ms) {
            return None;
        }
        let canon = canonicalize_ip(ip);
        if let Some(hit) = self.get_canonical(canon) {
            return hit;
        }
        let resolved = source.lookup_at_ms(canon, now_ms).map(Arc::new);
        self.insert_canonical(canon, resolved.clone());
        resolved
    }

    pub fn stats(&self) -> IpinfoCacheStats {
        let (entries, allocated_shards) = match self.shards.get() {
            Some(shards) => {
                let n: usize = shards
                    .iter()
                    .map(|s| s.lock().unwrap_or_else(|e| e.into_inner()).slots.len())
                    .sum();
                (n, shards.len())
            }
            None => (0, 0),
        };
        IpinfoCacheStats {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            evictions: self.evictions.load(Ordering::Relaxed),
            entries,
            capacity: if allocated_shards > 0 {
                allocated_shards.saturating_mul(self.per_shard_cap)
            } else {
                0
            },
            shards: allocated_shards,
        }
    }
}

/// One threat-intelligence indicator record stored inside [`IocMatcher`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IocEntry {
    /// Normalized indicator value (IP, domain, or lowercase hex hash).
    pub indicator: String,
    /// Indicator kind (`"ip"`, `"domain"`, `"sha256"`, `"md5"`, `"sha1"`).
    pub ioc_type: String,
    /// Threat intel provider (`"threatfox"`, `"tor_exit_nodes"`, `"custom_ioc"`, ...).
    pub provider: String,
    /// Threat category (`"c2"`, `"malware_download"`, `"tor_exit"`, `"botnet"`, ...).
    pub threat_type: String,
    /// Confidence score `0..=100`.
    pub confidence: u8,
    /// Optional malware family name (e.g. `"CobaltStrike"`, `"LummaStealer"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub malware: Option<String>,
    /// Optional RFC3339 expiration timestamp; entries with `expires_at <= now`
    /// are excluded at load time and ignored at match time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
}

impl IocEntry {
    /// Returns `true` when this indicator has an `expires_at` timestamp at or before `now`.
    #[inline]
    pub fn is_expired_at(&self, now: DateTime<Utc>) -> bool {
        self.expires_at.is_some_and(|exp| exp <= now)
    }
}

/// The one key form both the indicator index and every lookup use: surrounding whitespace and the
/// DNS root dot(s) removed, so `evil.example.` and `evil.example` are the same name whichever
/// side carries the dot. Values with a `/` (URLs) keep their dots. Never allocates.
#[inline]
fn ioc_lookup_key(raw: &str) -> &str {
    let trimmed = raw.trim();
    if !trimmed.ends_with('.') || trimmed.contains('/') {
        return trimmed;
    }
    trimmed.trim_end_matches(|c: char| c == '.' || c.is_whitespace())
}

/// Immutable IOC matcher fronted by a **`BinaryFuse8` negative pre-filter** (`~3 ns` miss!).
pub struct IocMatcher {
    fuse: Option<BinaryFuse8>,
    entries: HashMap<String, Vec<IocEntry>>,
}

impl std::fmt::Debug for IocMatcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IocMatcher")
            .field("indicator_count", &self.entries.len())
            .field("has_fuse8", &self.fuse.is_some())
            .finish()
    }
}

impl IocMatcher {
    pub fn empty() -> Self {
        Self {
            fuse: None,
            entries: HashMap::new(),
        }
    }

    /// Build an immutable [`IocMatcher`] with a `BinaryFuse8` negative pre-filter.
    ///
    /// ThreatFox and similar feeds emit `ip:port` entries (`"1.117.228.117:8787"` or
    /// `"[2606:4700:4700::1111]:8443"`). Alongside the verbatim key, we ALSO index the
    /// extracted bare IP (preserving the original indicator metadata) so endpoint IP
    /// lookups (`src_endpoint.ip`, `dst_endpoint.ip`) hit at ingest time without
    /// false-matching URLs or domains.
    pub fn from_entries(items: Vec<IocEntry>) -> Self {
        let mut entries: HashMap<String, Vec<IocEntry>> = HashMap::with_capacity(items.len());
        for mut item in items {
            item.indicator = ioc_lookup_key(&item.indicator).to_ascii_lowercase();
            if item.indicator.is_empty() {
                continue;
            }
            let bare_ip = extract_bare_ip_from_ip_port(&item.indicator);
            if let Some(ip_key) = bare_ip {
                if ip_key != item.indicator {
                    let bucket = entries.entry(ip_key).or_default();
                    if !bucket
                        .iter()
                        .any(|e| e.provider == item.provider && e.indicator == item.indicator)
                    {
                        bucket.push(item.clone());
                    }
                }
            }
            let verbatim_bucket = entries.entry(item.indicator.clone()).or_default();
            if !verbatim_bucket
                .iter()
                .any(|e| e.provider == item.provider && e.indicator == item.indicator)
            {
                verbatim_bucket.push(item);
            }
        }
        let mut hashes: Vec<u64> = entries
            .keys()
            .map(|k| xxh3_64_with_seed(k.as_bytes(), IOC_FUSE_SEED))
            .collect();
        hashes.sort_unstable();
        hashes.dedup();
        let fuse = if !hashes.is_empty() {
            BinaryFuse8::try_from(&hashes).ok()
        } else {
            None
        };
        Self { fuse, entries }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Fast negative-filtered lookup. Returns `(hit_entries, fuse_rejected)`.
    /// Entries whose `expires_at` has passed are excluded when every matching
    /// entry for the key is expired; callers inspecting individual entries
    /// should also check [`IocEntry::is_expired_at`].
    #[inline]
    pub fn lookup_with_stats(&self, raw_indicator: &str) -> (Option<&[IocEntry]>, bool) {
        self.lookup_with_stats_at(raw_indicator, Utc::now())
    }

    /// Fast negative-filtered lookup evaluated at an explicit `now` timestamp.
    #[inline]
    pub fn lookup_with_stats_at(
        &self,
        raw_indicator: &str,
        now: DateTime<Utc>,
    ) -> (Option<&[IocEntry]>, bool) {
        if self.entries.is_empty() {
            return (None, true);
        }
        let trimmed = ioc_lookup_key(raw_indicator);
        if trimmed.is_empty() {
            return (None, true);
        }
        // Zero-copy fast path when already lowercase ASCII (canonical IPs, lowercase hashes/domains),
        // falling back to a 128-byte stack buffer for mixed-case indicators <= 128 B.
        let hit = if !trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
            if let Some(fuse) = &self.fuse {
                let h = xxh3_64_with_seed(trimmed.as_bytes(), IOC_FUSE_SEED);
                if !fuse.contains(&h) {
                    return (None, true);
                }
            }
            self.entries.get(trimmed).map(Vec::as_slice)
        } else if trimmed.len() <= 128 {
            let mut buf = [0u8; 128];
            for (dst, &src) in buf.iter_mut().zip(trimmed.as_bytes().iter()) {
                *dst = src.to_ascii_lowercase();
            }
            let lc_bytes = &buf[..trimmed.len()];
            if let Some(fuse) = &self.fuse {
                let h = xxh3_64_with_seed(lc_bytes, IOC_FUSE_SEED);
                if !fuse.contains(&h) {
                    return (None, true);
                }
            }
            let lc_str = std::str::from_utf8(lc_bytes).unwrap_or("");
            self.entries.get(lc_str).map(Vec::as_slice)
        } else {
            let lc = trimmed.to_ascii_lowercase();
            if let Some(fuse) = &self.fuse {
                let h = xxh3_64_with_seed(lc.as_bytes(), IOC_FUSE_SEED);
                if !fuse.contains(&h) {
                    return (None, true);
                }
            }
            self.entries.get(&lc).map(Vec::as_slice)
        };
        let active_hit = hit.filter(|slice| slice.iter().any(|e| !e.is_expired_at(now)));
        // When every matching entry for this key has expired, report `fuse_rejected=true`
        // so expired entries do not inflate "Fuse false positive" telemetry.
        let expired_only = hit.is_some() && active_hit.is_none();
        (active_hit, expired_only)
    }

    /// Lookup returning only active (non-expired) entries at `now`.
    pub fn lookup_active_at(&self, raw_indicator: &str, now: DateTime<Utc>) -> Vec<IocEntry> {
        let (found, _) = self.lookup_with_stats_at(raw_indicator, now);
        found
            .map(|slice| {
                slice
                    .iter()
                    .filter(|e| !e.is_expired_at(now))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    #[inline]
    pub fn lookup(&self, raw_indicator: &str) -> Option<&[IocEntry]> {
        self.lookup_with_stats(raw_indicator).0
    }

    /// Built-in realistic ThreatFox + Tor Exit Node demo IOC set for tests & Gate 6.
    pub fn builtin_demo() -> Self {
        Self::from_entries(vec![
            IocEntry {
                indicator: "185.220.101.42".to_string(),
                ioc_type: "ip".to_string(),
                provider: "tor_exit_nodes".to_string(),
                threat_type: "tor_exit".to_string(),
                confidence: 95,
                malware: None,
                expires_at: None,
            },
            IocEntry {
                indicator: "185.220.101.1".to_string(),
                ioc_type: "ip".to_string(),
                provider: "tor_exit_nodes".to_string(),
                threat_type: "tor_exit".to_string(),
                confidence: 95,
                malware: None,
                expires_at: None,
            },
            IocEntry {
                indicator: "198.51.100.66".to_string(),
                ioc_type: "ip".to_string(),
                provider: "threatfox".to_string(),
                threat_type: "c2".to_string(),
                confidence: 90,
                malware: Some("CobaltStrike".to_string()),
                expires_at: None,
            },
            IocEntry {
                indicator: "203.0.113.99".to_string(),
                ioc_type: "ip".to_string(),
                provider: "threatfox".to_string(),
                threat_type: "botnet_cc".to_string(),
                confidence: 88,
                malware: Some("LummaStealer".to_string()),
                expires_at: None,
            },
            IocEntry {
                indicator: "evil-c2.example.com".to_string(),
                ioc_type: "domain".to_string(),
                provider: "threatfox".to_string(),
                threat_type: "c2".to_string(),
                confidence: 98,
                malware: Some("CobaltStrike".to_string()),
                expires_at: None,
            },
            IocEntry {
                indicator: "malware.example.com".to_string(),
                ioc_type: "domain".to_string(),
                provider: "threatfox".to_string(),
                threat_type: "malware_download".to_string(),
                confidence: 92,
                malware: Some("AsyncRAT".to_string()),
                expires_at: None,
            },
            IocEntry {
                indicator: "deadbeef00112233445566778899aabbccddeeff00112233445566778899aabb"
                    .to_string(),
                ioc_type: "sha256".to_string(),
                provider: "threatfox".to_string(),
                threat_type: "payload".to_string(),
                confidence: 99,
                malware: Some("Mimikatz".to_string()),
                expires_at: None,
            },
        ])
    }

    /// Load an IOC JSON feed file from disk into an immutable `BinaryFuse8`-fronted [`IocMatcher`]
    /// along with real file-derived [`EnrichmentProvenanceEntry`] records (`mtime` + SHA-256).
    ///
    /// Supports both:
    /// - A top-level JSON array of IOC objects: `[{"indicator": "...", "ioc_type": "ip", ...}]`
    /// - A wrapper JSON object: `{"revision": "...", "provider": "...", "entries"|"indicators"|"iocs": [...]}`
    pub fn load_json_file<P: AsRef<Path>>(
        path: P,
    ) -> anyhow::Result<(Self, Vec<EnrichmentProvenanceEntry>)> {
        load_ioc_json_file(path)
    }
}

#[derive(Debug, Deserialize)]
struct RawIocJsonEntry {
    indicator: String,
    #[serde(default)]
    ioc_type: Option<String>,
    #[serde(default)]
    provider: Option<String>,
    #[serde(default)]
    threat_type: Option<String>,
    #[serde(default)]
    confidence: Option<u8>,
    #[serde(default)]
    malware: Option<String>,
    #[serde(default)]
    expires_at: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RawIocJsonEnvelope {
    #[serde(default)]
    revision: Option<String>,
    #[serde(default)]
    provider: Option<String>,
    #[serde(default)]
    feed_id: Option<String>,
    #[serde(default)]
    expires_at: Option<String>,
    #[serde(default, alias = "indicators", alias = "iocs")]
    entries: Option<Vec<RawIocJsonEntry>>,
}

/// Parsed RFC3339 expiry state for IOC feeds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParsedIocExpiry {
    /// No expiry configured (never expires).
    None,
    /// Valid future expiry (`dt > now`).
    Future(DateTime<Utc>),
    /// Valid timestamp that has already passed (`dt <= now`).
    Expired,
    /// Non-empty malformed timestamp (fail closed).
    Malformed,
}

fn parse_ioc_expires_at(raw: Option<&str>, now: DateTime<Utc>) -> ParsedIocExpiry {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return ParsedIocExpiry::None;
    };
    match DateTime::parse_from_rfc3339(s) {
        Ok(dt) => {
            let utc = dt.with_timezone(&Utc);
            if utc <= now {
                ParsedIocExpiry::Expired
            } else {
                ParsedIocExpiry::Future(utc)
            }
        }
        Err(_) => ParsedIocExpiry::Malformed,
    }
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum RawIocJsonDoc {
    Array(Vec<RawIocJsonEntry>),
    Envelope(RawIocJsonEnvelope),
}

/// Extract `(canonical_bare_ip, port)` from an `ip:port` IOC indicator (IPv4 `a.b.c.d:port`
/// or bracketed IPv6 `[addr]:port`). Rejects URLs, domains, bare IPs, and invalid ports.
fn extract_bare_ip_and_port(indicator: &str) -> Option<(String, u16)> {
    let trimmed = indicator.trim();
    if trimmed.is_empty()
        || trimmed.contains("://")
        || trimmed.contains('/')
        || trimmed.contains('@')
        || trimmed.bytes().any(|b| b.is_ascii_whitespace())
    {
        return None;
    }
    if trimmed.parse::<IpAddr>().is_ok() {
        return None;
    }
    let (host, port_str) = trimmed.rsplit_once(':')?;
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port = port_str.parse::<u16>().ok()?;
    if let Some(inner) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        let v6 = inner.parse::<std::net::Ipv6Addr>().ok()?;
        Some((canonicalize_ip(IpAddr::V6(v6)).to_string(), port))
    } else {
        let v4 = host.parse::<std::net::Ipv4Addr>().ok()?;
        Some((v4.to_string(), port))
    }
}

/// Extract a canonical bare IP from an `ip:port` IOC indicator (IPv4 `a.b.c.d:port`
/// or bracketed IPv6 `[addr]:port`). Rejects URLs, domains, bare IPs, and invalid ports.
fn extract_bare_ip_from_ip_port(indicator: &str) -> Option<String> {
    extract_bare_ip_and_port(indicator).map(|(ip, _)| ip)
}

fn infer_ioc_type(indicator: &str) -> &'static str {
    let trimmed = indicator.trim();
    if trimmed.parse::<IpAddr>().is_ok() {
        "ip"
    } else if extract_bare_ip_from_ip_port(trimmed).is_some() {
        "ip:port"
    } else if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        "sha256"
    } else if trimmed.len() == 40 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        "sha1"
    } else if trimmed.len() == 32 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        "md5"
    } else {
        "domain"
    }
}

/// Load a real IOC JSON feed file from disk, compute its FIPS 180-4 SHA-256 + mtime revision
/// provenance, and compile a `BinaryFuse8`-fronted [`IocMatcher`]. Fails loudly if missing or corrupt.
pub fn load_ioc_json_file<P: AsRef<Path>>(
    path: P,
) -> anyhow::Result<(IocMatcher, Vec<EnrichmentProvenanceEntry>)> {
    let max_ioc_json_file_bytes =
        nano_budget::RuntimeResourceBudget::detect().ioc_json_max_file_bytes() as u64;
    let path_ref = path.as_ref();
    let (bytes, mtime_iso) = read_file_bytes_and_mtime_iso(path_ref, max_ioc_json_file_bytes)
        .with_context(|| format!("load IOC JSON feed {}", path_ref.display()))?;
    let sha256 = sha256_hex(&bytes);
    let doc: RawIocJsonDoc = serde_json::from_slice(&bytes)
        .with_context(|| format!("parse IOC JSON feed {}", path_ref.display()))?;

    let now = Utc::now();
    let (raw_entries, default_provider, custom_revision, doc_expires_raw) = match doc {
        RawIocJsonDoc::Array(items) => (items, None, None, None),
        RawIocJsonDoc::Envelope(env) => {
            let Some(items) = env.entries else {
                anyhow::bail!(
                    "IOC JSON feed {} object must contain an `entries`, `indicators`, or `iocs` array",
                    path_ref.display()
                );
            };
            (items, env.provider.or(env.feed_id), env.revision, env.expires_at)
        }
    };

    let fallback_provider = default_provider
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("custom_ioc")
        .to_string();

    let mut entries = Vec::with_capacity(raw_entries.len());
    let mut providers = BTreeSet::new();
    let doc_expiry = parse_ioc_expires_at(doc_expires_raw.as_deref(), now);
    match doc_expiry {
        ParsedIocExpiry::Malformed => {
            tracing::warn!(
                path = %path_ref.display(),
                "IOC JSON feed has malformed document-level expires_at; failing closed with 0 entries"
            );
        }
        ParsedIocExpiry::Expired => {
            tracing::warn!(
                path = %path_ref.display(),
                "IOC JSON feed document-level expires_at has passed; dropping entries without an explicit future expires_at"
            );
        }
        ParsedIocExpiry::None | ParsedIocExpiry::Future(_) => {}
    }
    if doc_expiry != ParsedIocExpiry::Malformed {
        for raw in raw_entries {
            let ind = raw.indicator.trim().to_ascii_lowercase();
            if ind.is_empty() {
                continue;
            }
            let expires_at = match (parse_ioc_expires_at(raw.expires_at.as_deref(), now), doc_expiry)
            {
                (ParsedIocExpiry::Malformed | ParsedIocExpiry::Expired, _) => continue,
                (ParsedIocExpiry::None, ParsedIocExpiry::Expired) => continue,
                (ParsedIocExpiry::Future(a), ParsedIocExpiry::Future(b)) => Some(a.min(b)),
                (ParsedIocExpiry::Future(a), _) => Some(a),
                (ParsedIocExpiry::None, ParsedIocExpiry::Future(b)) => Some(b),
                (ParsedIocExpiry::None, ParsedIocExpiry::None) => None,
                (_, ParsedIocExpiry::Malformed) => continue,
            };
            let ioc_type = raw
                .ioc_type
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_ascii_lowercase)
                .unwrap_or_else(|| infer_ioc_type(&ind).to_string());
            let provider = raw
                .provider
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| fallback_provider.clone());
            let threat_type = raw
                .threat_type
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("malicious")
                .to_string();
            let confidence = raw.confidence.unwrap_or(80).min(100);
            providers.insert(provider.clone());
            entries.push(IocEntry {
                indicator: ind,
                ioc_type,
                provider,
                threat_type,
                confidence,
                malware: raw.malware.filter(|m| !m.trim().is_empty()),
                expires_at,
            });
        }
    }

    if providers.is_empty() {
        providers.insert(fallback_provider);
    }

    let revision = custom_revision
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("ioc-{mtime_iso}-{}", &sha256[..12]));
    let now_ms = chrono::Utc::now().timestamp_millis();
    let provenance: Vec<EnrichmentProvenanceEntry> = providers
        .into_iter()
        .map(|feed_id| EnrichmentProvenanceEntry {
            feed_id,
            snapshot_sha256: sha256.clone(),
            revision: revision.clone(),
            enriched_at_ms: now_ms,
        })
        .collect();

    Ok((IocMatcher::from_entries(entries), provenance))
}

fn read_file_bytes_and_mtime_iso(path: &Path, max_bytes: u64) -> anyhow::Result<(Vec<u8>, String)> {
    let file = File::open(path).with_context(|| format!("open feed file {}", path.display()))?;
    let meta = file
        .metadata()
        .with_context(|| format!("stat feed file {}", path.display()))?;
    if meta.len() > max_bytes {
        anyhow::bail!(
            "feed file {} size {} exceeds safety cap {} bytes",
            path.display(),
            meta.len(),
            max_bytes
        );
    }
    let mtime_secs = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let mtime_iso = chrono::DateTime::from_timestamp(mtime_secs, 0)
        .map(|dt| dt.format("%Y-%m-%dT%H:%M:%SZ").to_string())
        .unwrap_or_else(|| format!("ts{mtime_secs}"));
    let mut bytes = Vec::with_capacity(meta.len().min(64 * 1024 * 1024) as usize);
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .with_context(|| format!("read feed file {}", path.display()))?;
    if bytes.len() as u64 > max_bytes {
        anyhow::bail!(
            "feed file {} exceeded safety cap {} bytes while reading",
            path.display(),
            max_bytes
        );
    }
    Ok((bytes, mtime_iso))
}

/// Immutable enrichment snapshot swapped atomically via [`ArcSwap`].
#[derive(Debug)]
pub struct EnrichmentSnapshot {
    pub generation: u64,
    pub ipinfo: Option<Arc<IpinfoSource>>,
    pub ipinfo_provenance: Option<EnrichmentProvenanceEntry>,
    /// Cross-batch bounded sharded IPinfo lookup cache tied to this snapshot's `ipinfo` backend
    /// (automatically invalidated/dropped whenever `ipinfo` is hot-swapped or cleared).
    pub(crate) ipinfo_cache: Arc<IpinfoLookupCache>,
    /// Additive declarative BulkFeed IP context slots (`ip_context_<slug>.snap`, e.g. Spur).
    pub ip_context_slots: Vec<Arc<IpContextSlot>>,
    pub ip_context_provenance: Vec<EnrichmentProvenanceEntry>,
    pub ioc_matcher: Option<Arc<IocMatcher>>,
    pub ioc_provenance: Vec<EnrichmentProvenanceEntry>,
    /// Stateless fleet prevalence snapshot (built out-of-band by [`PrevalenceBuilder`]).
    /// `None` by default so un-enabled paths stamp zero extra bytes.
    pub prevalence: Option<Arc<PrevalenceSnapshot>>,
    /// Lock-free time-versioned entity directory snapshot (`SID -> user`, `sensor -> host`,
    /// time-versioned `IP -> host`).
    pub entity_directory: Option<Arc<EntityDirectorySnapshot>>,
    pub entity_directory_provenance: Option<EnrichmentProvenanceEntry>,
    /// OCSF endpoint keys to enrich (default: `["src_endpoint", "dst_endpoint"]`).
    pub endpoint_paths: Vec<String>,
}

impl EnrichmentSnapshot {
    /// Override the cross-batch IPinfo cache sizing on this snapshot (for tight-cap tests).
    pub fn with_ipinfo_cache_sizing(mut self, shards: usize, per_shard_cap: usize) -> Self {
        self.ipinfo_cache = Arc::new(IpinfoLookupCache::with_sizing(shards, per_shard_cap));
        self
    }

    #[inline]
    pub(crate) fn lookup_ipinfo_cached_at(
        &self,
        canon: IpAddr,
        now_ms: i64,
    ) -> Option<Arc<IpinfoRecord>> {
        let source = self.ipinfo.as_ref()?;
        self.ipinfo_cache.get_or_lookup(source, canon, now_ms)
    }
}

impl Default for EnrichmentSnapshot {
    fn default() -> Self {
        Self {
            generation: 0,
            ipinfo: None,
            ipinfo_provenance: None,
            ipinfo_cache: Arc::new(IpinfoLookupCache::new_lazy()),
            ip_context_slots: Vec::new(),
            ip_context_provenance: Vec::new(),
            ioc_matcher: None,
            ioc_provenance: Vec::new(),
            prevalence: None,
            entity_directory: None,
            entity_directory_provenance: None,
            endpoint_paths: DEFAULT_ENRICH_ENDPOINTS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
        }
    }
}

/// Per-batch enrichment stats returned by [`IngestEnricher::enrich_batch`].
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct EnrichBatchStats {
    pub records_processed: usize,
    pub unique_public_ips_looked_up: usize,
    pub geo_stamps_applied: usize,
    pub private_ips_skipped: usize,
    pub ioc_hits: usize,
    pub ioc_fuse_rejects: usize,
    pub prevalence_stamps_applied: usize,
    pub entity_sid_stamps: usize,
    pub entity_sensor_stamps: usize,
    pub entity_ip_host_stamps: usize,
}

/// Cumulative runtime counters exposed by [`IngestEnricher::stats`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EnrichStatsSnapshot {
    pub generation: u64,
    pub records_processed: u64,
    pub unique_public_ips_looked_up: u64,
    pub geo_stamps_applied: u64,
    pub private_ips_skipped: u64,
    pub ioc_hits: u64,
    pub ioc_fuse_rejects: u64,
    pub prevalence_stamps_applied: u64,
    pub entity_sid_stamps: u64,
    pub entity_sensor_stamps: u64,
    pub entity_ip_host_stamps: u64,
}

/// Lock-free Day-1 ingest enrichment engine backed by [`ArcSwap<EnrichmentSnapshot>`].
pub struct IngestEnricher {
    snapshot: ArcSwap<EnrichmentSnapshot>,
    /// Optional per-instance override for `NANO_ENTITY_DIR_INGEST_IP_STAMP` (default: `None`,
    /// which reads the env var and defaults to `false` so operators opt in once trusted
    /// sources are configured while keeping `SID -> user` and `sensor_id -> host` default-ON).
    ingest_ip_stamp_override: Option<bool>,
    records_processed: AtomicU64,
    unique_public_ips_looked_up: AtomicU64,
    geo_stamps_applied: AtomicU64,
    private_ips_skipped: AtomicU64,
    ioc_hits: AtomicU64,
    ioc_fuse_rejects: AtomicU64,
    prevalence_stamps_applied: AtomicU64,
    entity_sid_stamps: AtomicU64,
    entity_sensor_stamps: AtomicU64,
    entity_ip_host_stamps: AtomicU64,
}

impl Default for IngestEnricher {
    fn default() -> Self {
        Self::new_empty()
    }
}

impl IngestEnricher {
    pub fn new_empty() -> Self {
        Self::new(EnrichmentSnapshot::default())
    }

    pub fn new(snapshot: EnrichmentSnapshot) -> Self {
        if let Some(ref prev) = snapshot.prevalence {
            prev.warm_ram_accel();
        }
        if snapshot.ipinfo.is_some() {
            snapshot.ipinfo_cache.init_shards();
        }
        Self {
            snapshot: ArcSwap::from_pointee(snapshot),
            ingest_ip_stamp_override: None,
            records_processed: AtomicU64::new(0),
            unique_public_ips_looked_up: AtomicU64::new(0),
            geo_stamps_applied: AtomicU64::new(0),
            private_ips_skipped: AtomicU64::new(0),
            ioc_hits: AtomicU64::new(0),
            ioc_fuse_rejects: AtomicU64::new(0),
            prevalence_stamps_applied: AtomicU64::new(0),
            entity_sid_stamps: AtomicU64::new(0),
            entity_sensor_stamps: AtomicU64::new(0),
            entity_ip_host_stamps: AtomicU64::new(0),
        }
    }

    /// Explicitly enable or disable ingest-time `IP -> hostname` stamping on this enricher
    /// instance without mutating process-wide `NANO_ENTITY_DIR_INGEST_IP_STAMP`.
    pub fn with_ingest_ip_stamp_enabled(mut self, enabled: bool) -> Self {
        self.ingest_ip_stamp_override = Some(enabled);
        self
    }

    /// Construct a ready-to-run enricher loaded with the built-in realistic IPinfo Lite CIDR
    /// table and ThreatFox + Tor Exit Node `BinaryFuse8` IOC feed.
    pub fn demo_builtin() -> Self {
        let now_ms = chrono::Utc::now().timestamp_millis();
        Self::new(EnrichmentSnapshot {
            generation: 1,
            ipinfo: Some(Arc::new(IpinfoSource::CidrTable(CidrTable::builtin_demo()))),
            ipinfo_provenance: Some(EnrichmentProvenanceEntry {
                feed_id: "ipinfo_lite".to_string(),
                snapshot_sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                    .to_string(),
                revision: "2026-11-26-lite-builtin".to_string(),
                enriched_at_ms: now_ms,
            }),
            ipinfo_cache: Arc::new(IpinfoLookupCache::new_lazy()),
            ip_context_slots: Vec::new(),
            ip_context_provenance: Vec::new(),
            ioc_matcher: Some(Arc::new(IocMatcher::builtin_demo())),
            ioc_provenance: vec![
                EnrichmentProvenanceEntry {
                    feed_id: "threatfox".to_string(),
                    snapshot_sha256:
                        "7d865e959b2466918c9863afca942d0fb89d7c9ac0c99bafc3749504ded97730"
                            .to_string(),
                    revision: "2026-11-26-tf".to_string(),
                    enriched_at_ms: now_ms,
                },
                EnrichmentProvenanceEntry {
                    feed_id: "tor_exit_nodes".to_string(),
                    snapshot_sha256:
                        "b5bb9d8014a0f9b1d61e21e796d78dccdf1352f23cd32812f4850b878ae4944c"
                            .to_string(),
                    revision: "2026-11-26-tor".to_string(),
                    enriched_at_ms: now_ms,
                },
            ],
            prevalence: None,
            entity_directory: None,
            entity_directory_provenance: None,
            endpoint_paths: DEFAULT_ENRICH_ENDPOINTS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
        })
    }

    /// Construct an enricher starting from [`Self::demo_builtin`] fallback and overriding
    /// IPinfo Lite (`.mmdb`) and/or IOC feed (`.json`) whenever real feed paths are supplied.
    /// Fails loudly if any supplied feed file is missing, unreadable, or corrupt.
    pub fn from_feed_paths(
        ipinfo_mmdb: Option<&Path>,
        ioc_json: Option<&Path>,
    ) -> anyhow::Result<Self> {
        let enricher = Self::demo_builtin();
        if let Some(mmdb_path) = ipinfo_mmdb {
            let (source, prov) = IpinfoSource::open_mmdb_readfile_with_provenance(mmdb_path)?;
            enricher.hot_swap_ipinfo(source, prov);
        }
        if let Some(ioc_path) = ioc_json {
            let (matcher, prov) = load_ioc_json_file(ioc_path)?;
            enricher.hot_swap_iocs(matcher, prov);
        }
        Ok(enricher)
    }

    /// Construct an enricher from optional real feed paths while gracefully tolerating absent
    /// (`ErrorKind::NotFound`) files on initial boot (before an operator uploads a `.nanfeed`
    /// bundle into the shared `enrichment_feeds` volume) (`W10-P1-3a`).
    ///
    /// - When `use_demo_fallback` is `true` (e.g. `--enrich` dev/benchmark mode), starts from
    ///   [`Self::demo_builtin`] and overrides whichever real feed files already exist.
    /// - When `use_demo_fallback` is `false` (production env-var wiring), starts from
    ///   [`Self::new_empty`] so no synthetic demo IOCs/geo records are stamped before real feeds
    ///   are installed; the background [`spawn_enrichment_feed_watcher`] hot-loads files as soon
    ///   as they appear.
    /// - Existing files that are corrupt or unreadable STILL fail loudly!
    pub fn from_feed_paths_allow_missing(
        ipinfo_mmdb: Option<&Path>,
        ioc_json: Option<&Path>,
        use_demo_fallback: bool,
    ) -> anyhow::Result<Self> {
        let enricher = if use_demo_fallback {
            Self::demo_builtin()
        } else {
            Self::new_empty()
        };
        if let Some(mmdb_path) = ipinfo_mmdb {
            let sibling_geo_snap = mmdb_path
                .parent()
                .map(|p| p.join(BULK_IP_GEO_SNAP_FILENAME));
            let mut loaded_geo_snap = false;
            if let Some(ref snap_path) = sibling_geo_snap {
                if snap_path.is_file() {
                    match IpinfoSource::open_cidr_snap_with_provenance(snap_path) {
                        Ok((source, prov)) => {
                            enricher.hot_swap_ipinfo(source, prov);
                            loaded_geo_snap = true;
                        }
                        Err(err) => {
                            // P2-15: NEVER crash boot on an oversize or corrupt `ip_geo.snap`;
                            // warn and fall back cleanly to `ipinfo.mmdb`.
                            tracing::warn!(
                                path = %snap_path.display(),
                                error = %format!("{err:#}"),
                                "declarative ip_geo.snap failed to load at boot; falling back to ipinfo.mmdb"
                            );
                        }
                    }
                }
            }
            if !loaded_geo_snap {
                match std::fs::metadata(mmdb_path) {
                    Ok(_) => {
                        let (source, prov) =
                            IpinfoSource::open_mmdb_readfile_with_provenance(mmdb_path)?;
                        enricher.hot_swap_ipinfo(source, prov);
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        tracing::info!(
                            path = %mmdb_path.display(),
                            "IPinfo MMDB feed not yet present on boot; waiting for hot-reload watcher"
                        );
                    }
                    Err(err) => {
                        return Err(err).with_context(|| {
                            format!("stat IPinfo/GeoLite2 MMDB {}", mmdb_path.display())
                        });
                    }
                }
            }
        }
        // Load any pre-existing additive `ip_context_*.snap` files from the feeds directory
        // (skipping individual corrupt/oversize snaps cleanly with WARN).
        let feeds_dir_opt = ipinfo_mmdb
            .and_then(Path::parent)
            .or_else(|| ioc_json.and_then(Path::parent));
        if let Some(feeds_dir) = feeds_dir_opt {
            let (slots, provs, _failed) = load_ip_context_slots_from_dir(feeds_dir);
            if !slots.is_empty() {
                enricher.hot_swap_ip_context_slots(slots, provs);
            }
        }
        if let Some(ioc_path) = ioc_json {
            match std::fs::metadata(ioc_path) {
                Ok(_) => {
                    let (matcher, prov) = load_ioc_json_file(ioc_path)?;
                    enricher.hot_swap_iocs(matcher, prov);
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    tracing::info!(
                        path = %ioc_path.display(),
                        "IOC JSON feed not yet present on boot; waiting for hot-reload watcher"
                    );
                }
                Err(err) => {
                    return Err(err)
                        .with_context(|| format!("stat IOC JSON feed {}", ioc_path.display()));
                }
            }
        }
        Ok(enricher)
    }

    /// Atomically hot-swap the entire enrichment snapshot (`< 1 ms`, lock-free RCU!).
    pub fn hot_swap_snapshot(&self, next: EnrichmentSnapshot) -> u64 {
        if let Some(ref prev) = next.prevalence {
            prev.warm_ram_accel();
        }
        let fresh_cache = if next.ipinfo.is_some() {
            Arc::new(next.ipinfo_cache.new_same_sizing())
        } else {
            Arc::new(next.ipinfo_cache.new_same_sizing_lazy())
        };
        let mut assigned_gen = 0u64;
        self.snapshot.rcu(|cur| {
            let gen = cur.generation.saturating_add(1);
            assigned_gen = gen;
            Arc::new(EnrichmentSnapshot {
                generation: gen,
                ipinfo: next.ipinfo.clone(),
                ipinfo_provenance: next.ipinfo_provenance.clone(),
                ipinfo_cache: Arc::clone(&fresh_cache),
                ip_context_slots: next.ip_context_slots.clone(),
                ip_context_provenance: next.ip_context_provenance.clone(),
                ioc_matcher: next.ioc_matcher.clone(),
                ioc_provenance: next.ioc_provenance.clone(),
                prevalence: next.prevalence.clone(),
                entity_directory: next.entity_directory.clone(),
                entity_directory_provenance: next.entity_directory_provenance.clone(),
                endpoint_paths: next.endpoint_paths.clone(),
            })
        });
        assigned_gen
    }

    /// Atomically hot-swap ONLY the IPinfo Lite / `ip_geo` backend + provenance (`< 10 µs`, RCU — zero lost updates).
    /// Replaces the cross-batch IPinfo cache atomically (preserving configured cache sizing) so old
    /// entries are dropped with zero stale data.
    pub fn hot_swap_ipinfo(
        &self,
        ipinfo: IpinfoSource,
        provenance: EnrichmentProvenanceEntry,
    ) -> u64 {
        let ipinfo_arc = Arc::new(ipinfo);
        let prebuilt_cache = Arc::new(self.snapshot.load().ipinfo_cache.new_same_sizing());
        let mut assigned_gen = 0u64;
        self.snapshot.rcu(|cur| {
            let gen = cur.generation.saturating_add(1);
            assigned_gen = gen;
            let cache = if cur.ipinfo_cache.sizing() == prebuilt_cache.sizing() {
                Arc::clone(&prebuilt_cache)
            } else {
                Arc::new(cur.ipinfo_cache.new_same_sizing())
            };
            Arc::new(EnrichmentSnapshot {
                generation: gen,
                ipinfo: Some(Arc::clone(&ipinfo_arc)),
                ipinfo_provenance: Some(provenance.clone()),
                ipinfo_cache: cache,
                ip_context_slots: cur.ip_context_slots.clone(),
                ip_context_provenance: cur.ip_context_provenance.clone(),
                ioc_matcher: cur.ioc_matcher.clone(),
                ioc_provenance: cur.ioc_provenance.clone(),
                prevalence: cur.prevalence.clone(),
                entity_directory: cur.entity_directory.clone(),
                entity_directory_provenance: cur.entity_directory_provenance.clone(),
                endpoint_paths: cur.endpoint_paths.clone(),
            })
        });
        assigned_gen
    }

    /// Atomically hot-swap ONLY the additive `ip_context` BulkFeed slots + provenance (`< 10 µs`, RCU).
    pub fn hot_swap_ip_context_slots(
        &self,
        slots: Vec<Arc<IpContextSlot>>,
        provenance: Vec<EnrichmentProvenanceEntry>,
    ) -> u64 {
        let mut assigned_gen = 0u64;
        self.snapshot.rcu(|cur| {
            let gen = cur.generation.saturating_add(1);
            assigned_gen = gen;
            Arc::new(EnrichmentSnapshot {
                generation: gen,
                ipinfo: cur.ipinfo.clone(),
                ipinfo_provenance: cur.ipinfo_provenance.clone(),
                ipinfo_cache: Arc::clone(&cur.ipinfo_cache),
                ip_context_slots: slots.clone(),
                ip_context_provenance: provenance.clone(),
                ioc_matcher: cur.ioc_matcher.clone(),
                ioc_provenance: cur.ioc_provenance.clone(),
                prevalence: cur.prevalence.clone(),
                entity_directory: cur.entity_directory.clone(),
                entity_directory_provenance: cur.entity_directory_provenance.clone(),
                endpoint_paths: cur.endpoint_paths.clone(),
            })
        });
        assigned_gen
    }

    /// Atomically clear all additive `ip_context` BulkFeed slots (`< 10 µs`, RCU).
    pub fn clear_ip_context_slots(&self) -> u64 {
        self.hot_swap_ip_context_slots(Vec::new(), Vec::new())
    }

    /// Number of loaded additive `ip_context` BulkFeed slots.
    pub fn ip_context_slot_count(&self) -> usize {
        self.snapshot.load().ip_context_slots.len()
    }

    /// Atomically hot-swap ONLY the IOC matcher + provenance (`< 10 µs`, RCU — zero lost updates,
    /// preserving any memory-mapped `.mmdb` or `CidrTable` IPinfo backend!).
    pub fn hot_swap_iocs(
        &self,
        matcher: IocMatcher,
        provenance: Vec<EnrichmentProvenanceEntry>,
    ) -> u64 {
        let matcher_arc = Arc::new(matcher);
        let mut assigned_gen = 0u64;
        self.snapshot.rcu(|cur| {
            let gen = cur.generation.saturating_add(1);
            assigned_gen = gen;
            Arc::new(EnrichmentSnapshot {
                generation: gen,
                ipinfo: cur.ipinfo.clone(),
                ipinfo_provenance: cur.ipinfo_provenance.clone(),
                ipinfo_cache: Arc::clone(&cur.ipinfo_cache),
                ip_context_slots: cur.ip_context_slots.clone(),
                ip_context_provenance: cur.ip_context_provenance.clone(),
                ioc_matcher: Some(Arc::clone(&matcher_arc)),
                ioc_provenance: provenance.clone(),
                prevalence: cur.prevalence.clone(),
                entity_directory: cur.entity_directory.clone(),
                entity_directory_provenance: cur.entity_directory_provenance.clone(),
                endpoint_paths: cur.endpoint_paths.clone(),
            })
        });
        assigned_gen
    }

    /// Singular alias for [`Self::hot_swap_iocs`].
    pub fn hot_swap_ioc(
        &self,
        matcher: IocMatcher,
        provenance: Vec<EnrichmentProvenanceEntry>,
    ) -> u64 {
        self.hot_swap_iocs(matcher, provenance)
    }

    /// Atomically hot-swap ONLY the immutable [`PrevalenceSnapshot`] (`< 10 µs` once pre-warmed,
    /// lock-free RCU!). Pre-warms the RAM lookup accelerator off the hot ingest path before
    /// publishing so ingest workers never stall on `OnceLock` initialization after a swap.
    /// If the out-of-band [`PrevalenceBuilder`] crashes or stops publishing, ingest continues
    /// stamping seamlessly from the last installed snapshot with ZERO blocking and ZERO drops.
    pub fn hot_swap_prevalence(&self, snap: Arc<PrevalenceSnapshot>) -> u64 {
        snap.warm_ram_accel();
        let mut assigned_gen = 0u64;
        self.snapshot.rcu(|cur| {
            let gen = cur.generation.saturating_add(1);
            assigned_gen = gen;
            Arc::new(EnrichmentSnapshot {
                generation: gen,
                ipinfo: cur.ipinfo.clone(),
                ipinfo_provenance: cur.ipinfo_provenance.clone(),
                ipinfo_cache: Arc::clone(&cur.ipinfo_cache),
                ip_context_slots: cur.ip_context_slots.clone(),
                ip_context_provenance: cur.ip_context_provenance.clone(),
                ioc_matcher: cur.ioc_matcher.clone(),
                ioc_provenance: cur.ioc_provenance.clone(),
                prevalence: Some(Arc::clone(&snap)),
                entity_directory: cur.entity_directory.clone(),
                entity_directory_provenance: cur.entity_directory_provenance.clone(),
                endpoint_paths: cur.endpoint_paths.clone(),
            })
        });
        assigned_gen
    }

    /// Atomically hot-swap ONLY the immutable [`EntityDirectorySnapshot`] + provenance
    /// (`< 10 µs`, lock-free RCU!).
    pub fn hot_swap_entity_directory(&self, snap: Arc<EntityDirectorySnapshot>) -> u64 {
        let prov = snap.provenance();
        let mut assigned_gen = 0u64;
        self.snapshot.rcu(|cur| {
            let gen = cur.generation.saturating_add(1);
            assigned_gen = gen;
            Arc::new(EnrichmentSnapshot {
                generation: gen,
                ipinfo: cur.ipinfo.clone(),
                ipinfo_provenance: cur.ipinfo_provenance.clone(),
                ipinfo_cache: Arc::clone(&cur.ipinfo_cache),
                ip_context_slots: cur.ip_context_slots.clone(),
                ip_context_provenance: cur.ip_context_provenance.clone(),
                ioc_matcher: cur.ioc_matcher.clone(),
                ioc_provenance: cur.ioc_provenance.clone(),
                prevalence: cur.prevalence.clone(),
                entity_directory: Some(Arc::clone(&snap)),
                entity_directory_provenance: Some(prov.clone()),
                endpoint_paths: cur.endpoint_paths.clone(),
            })
        });
        assigned_gen
    }

    /// Atomically clear the active [`EntityDirectorySnapshot`] + provenance (`< 10 µs`, lock-free RCU).
    pub fn clear_entity_directory(&self) -> u64 {
        let mut assigned_gen = 0u64;
        self.snapshot.rcu(|cur| {
            let gen = cur.generation.saturating_add(1);
            assigned_gen = gen;
            Arc::new(EnrichmentSnapshot {
                generation: gen,
                ipinfo: cur.ipinfo.clone(),
                ipinfo_provenance: cur.ipinfo_provenance.clone(),
                ipinfo_cache: Arc::clone(&cur.ipinfo_cache),
                ip_context_slots: cur.ip_context_slots.clone(),
                ip_context_provenance: cur.ip_context_provenance.clone(),
                ioc_matcher: cur.ioc_matcher.clone(),
                ioc_provenance: cur.ioc_provenance.clone(),
                prevalence: cur.prevalence.clone(),
                entity_directory: None,
                entity_directory_provenance: None,
                endpoint_paths: cur.endpoint_paths.clone(),
            })
        });
        assigned_gen
    }

    /// Inspect the currently installed immutable [`EntityDirectorySnapshot`], if any.
    pub fn entity_directory_snapshot(&self) -> Option<Arc<EntityDirectorySnapshot>> {
        self.snapshot.load().entity_directory.clone()
    }

    /// Returns `true` when the active `ip_geo` slot is served by a declarative `NANOIPC1` `.snap`.
    pub fn ip_geo_is_snap(&self) -> bool {
        matches!(
            self.snapshot.load().ipinfo.as_deref(),
            Some(IpinfoSource::CidrSnap(_))
        )
    }

    /// Returns `true` when the active `ip_geo` slot is a declarative `NANOIPC1` `.snap`
    /// whose `hard_expiry` has passed as of `now_ms` (R2-11).
    pub fn ip_geo_snap_is_expired_at_ms(&self, now_ms: i64) -> bool {
        match self.snapshot.load().ipinfo.as_deref() {
            Some(IpinfoSource::CidrSnap(snap)) => snap.is_expired_at_ms(now_ms),
            _ => false,
        }
    }

    /// Atomically clear the active IPinfo Lite backend + provenance (`< 10 µs`, lock-free RCU).
    /// Called when `ipinfo.mmdb` is removed or passes hard expiry so stale geo/ASN data is never stamped.
    /// Installs a lazily-allocated cache preserving the current sizing (0 shards allocated while `ipinfo` is `None`).
    pub fn clear_ipinfo(&self) -> u64 {
        let prebuilt_lazy = Arc::new(self.snapshot.load().ipinfo_cache.new_same_sizing_lazy());
        let mut assigned_gen = 0u64;
        self.snapshot.rcu(|cur| {
            let gen = cur.generation.saturating_add(1);
            assigned_gen = gen;
            let cache = if cur.ipinfo_cache.sizing() == prebuilt_lazy.sizing() {
                Arc::clone(&prebuilt_lazy)
            } else {
                Arc::new(cur.ipinfo_cache.new_same_sizing_lazy())
            };
            Arc::new(EnrichmentSnapshot {
                generation: gen,
                ipinfo: None,
                ipinfo_provenance: None,
                ipinfo_cache: cache,
                ip_context_slots: cur.ip_context_slots.clone(),
                ip_context_provenance: cur.ip_context_provenance.clone(),
                ioc_matcher: cur.ioc_matcher.clone(),
                ioc_provenance: cur.ioc_provenance.clone(),
                prevalence: cur.prevalence.clone(),
                entity_directory: cur.entity_directory.clone(),
                entity_directory_provenance: cur.entity_directory_provenance.clone(),
                endpoint_paths: cur.endpoint_paths.clone(),
            })
        });
        assigned_gen
    }

    /// Atomically clear the active IOC matcher + provenance (`< 10 µs`, lock-free RCU).
    /// Called when `ioc.json` is removed or all IOC feeds expire.
    pub fn clear_iocs(&self) -> u64 {
        let mut assigned_gen = 0u64;
        self.snapshot.rcu(|cur| {
            let gen = cur.generation.saturating_add(1);
            assigned_gen = gen;
            Arc::new(EnrichmentSnapshot {
                generation: gen,
                ipinfo: cur.ipinfo.clone(),
                ipinfo_provenance: cur.ipinfo_provenance.clone(),
                ipinfo_cache: Arc::clone(&cur.ipinfo_cache),
                ip_context_slots: cur.ip_context_slots.clone(),
                ip_context_provenance: cur.ip_context_provenance.clone(),
                ioc_matcher: None,
                ioc_provenance: Vec::new(),
                prevalence: cur.prevalence.clone(),
                entity_directory: cur.entity_directory.clone(),
                entity_directory_provenance: cur.entity_directory_provenance.clone(),
                endpoint_paths: cur.endpoint_paths.clone(),
            })
        });
        assigned_gen
    }

    /// True when an IPinfo Lite MMDB or CIDR backend is currently loaded.
    pub fn ipinfo_loaded(&self) -> bool {
        self.snapshot.load().ipinfo.is_some()
    }

    /// Inspect runtime counters of the active snapshot's cross-batch IPinfo cache.
    pub fn ipinfo_cache_stats(&self) -> IpinfoCacheStats {
        self.snapshot.load().ipinfo_cache.stats()
    }

    /// Number of unique normalized IOC indicators currently loaded in memory.
    pub fn ioc_count(&self) -> usize {
        self.snapshot
            .load()
            .ioc_matcher
            .as_ref()
            .map(|m| m.len())
            .unwrap_or(0)
    }

    /// O(1) in-memory IPinfo Lite geo/ASN lookup (zero disk I/O; served via cross-batch cache).
    pub fn lookup_ip(&self, ip: &str) -> Option<IpinfoRecord> {
        let parsed: IpAddr = ip.trim().parse().ok()?;
        let canon = canonicalize_ip(parsed);
        let snap = self.snapshot.load();
        snap.lookup_ipinfo_cached_at(canon, Utc::now().timestamp_millis())
            .map(|arc| (*arc).clone())
    }

    /// O(1) in-memory single-indicator IOC lookup (zero disk I/O).
    pub fn lookup_ioc(&self, indicator: &str) -> Vec<IocEntry> {
        self.lookup_iocs(&[indicator.to_string()])
    }

    /// O(N) in-memory batch IOC lookup against the current `ArcSwap` snapshot (zero disk I/O).
    pub fn lookup_iocs(&self, values: &[String]) -> Vec<IocEntry> {
        self.lookup_iocs_at(values, Utc::now())
    }

    /// O(N) in-memory batch IOC lookup evaluated at an explicit `now` timestamp.
    pub fn lookup_iocs_at(&self, values: &[String], now: DateTime<Utc>) -> Vec<IocEntry> {
        if values.is_empty() {
            return Vec::new();
        }
        let snap = self.snapshot.load();
        let Some(matcher) = snap.ioc_matcher.as_ref() else {
            return Vec::new();
        };
        if matcher.is_empty() {
            return Vec::new();
        }
        let mut out: Vec<IocEntry> = Vec::new();
        let mut seen: BTreeSet<(String, String, String, String, u8)> = BTreeSet::new();
        for raw in values {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let mut candidates = vec![trimmed.to_string()];
            if let Ok(ip) = trimmed.parse::<IpAddr>() {
                let canon = canonicalize_ip(ip).to_string();
                if canon != trimmed {
                    candidates.push(canon);
                }
            } else {
                let no_dot = trimmed.trim_end_matches('.');
                if !no_dot.is_empty() && no_dot != trimmed {
                    candidates.push(no_dot.to_string());
                }
            }
            for cand in candidates {
                if let (Some(entries), _) = matcher.lookup_with_stats_at(&cand, now) {
                    for e in entries {
                        if e.is_expired_at(now) {
                            continue;
                        }
                        let key = (
                            e.provider.clone(),
                            e.indicator.clone(),
                            e.ioc_type.clone(),
                            e.threat_type.clone(),
                            e.confidence,
                        );
                        if seen.insert(key) {
                            out.push(e.clone());
                        }
                    }
                }
            }
        }
        out
    }

    /// Inspect the currently installed immutable [`PrevalenceSnapshot`], if any.
    pub fn prevalence_snapshot(&self) -> Option<Arc<PrevalenceSnapshot>> {
        self.snapshot.load().prevalence.clone()
    }

    /// Current atomic snapshot generation.
    pub fn generation(&self) -> u64 {
        self.snapshot.load().generation
    }

    /// Return all active segment-header provenance entries (to pass into `WriterConfig`).
    pub fn provenance(&self) -> Vec<EnrichmentProvenanceEntry> {
        self.provenance_for_grant(&EnrichmentGrant::all_enabled())
    }

    /// Return segment-header provenance entries ONLY for feeds enabled by `grant`.
    pub fn provenance_for_grant(&self, grant: &EnrichmentGrant) -> Vec<EnrichmentProvenanceEntry> {
        let snap = self.snapshot.load();
        let mut out = Vec::new();
        if grant.ipinfo_lite {
            if let Some(p) = &snap.ipinfo_provenance {
                out.push(p.clone());
            }
            out.extend(snap.ip_context_provenance.iter().cloned());
        }
        if grant.ioc_feeds {
            out.extend(snap.ioc_provenance.iter().cloned());
        }
        if grant.prevalence {
            if let Some(prev) = &snap.prevalence {
                out.push(prev.provenance());
            }
        }
        if grant.entity_directory {
            if let Some(ed) = &snap.entity_directory {
                if let Some(p) = &snap.entity_directory_provenance {
                    out.push(p.clone());
                } else {
                    out.push(ed.provenance());
                }
            }
        }
        out
    }

    /// Cumulative enrichment telemetry snapshot.
    pub fn stats(&self) -> EnrichStatsSnapshot {
        EnrichStatsSnapshot {
            generation: self.snapshot.load().generation,
            records_processed: self.records_processed.load(Ordering::Relaxed),
            unique_public_ips_looked_up: self.unique_public_ips_looked_up.load(Ordering::Relaxed),
            geo_stamps_applied: self.geo_stamps_applied.load(Ordering::Relaxed),
            private_ips_skipped: self.private_ips_skipped.load(Ordering::Relaxed),
            ioc_hits: self.ioc_hits.load(Ordering::Relaxed),
            ioc_fuse_rejects: self.ioc_fuse_rejects.load(Ordering::Relaxed),
            prevalence_stamps_applied: self.prevalence_stamps_applied.load(Ordering::Relaxed),
            entity_sid_stamps: self.entity_sid_stamps.load(Ordering::Relaxed),
            entity_sensor_stamps: self.entity_sensor_stamps.load(Ordering::Relaxed),
            entity_ip_host_stamps: self.entity_ip_host_stamps.load(Ordering::Relaxed),
        }
    }

    /// Convenience single-record wrapper around [`Self::enrich_batch`].
    pub fn enrich_record(&self, record: &mut OcsfRecord, grant: &EnrichmentGrant) -> EnrichBatchStats {
        self.enrich_batch_for_tenant(DEFAULT_TENANT_ID, std::slice::from_mut(record), grant)
    }

    /// Tenant-scoped single-record enrichment wrapper.
    pub fn enrich_record_for_tenant(
        &self,
        tenant_id: &str,
        record: &mut OcsfRecord,
        grant: &EnrichmentGrant,
    ) -> EnrichBatchStats {
        self.enrich_batch_for_tenant(tenant_id, std::slice::from_mut(record), grant)
    }

    /// Enrich a batch of [`OcsfRecord`]s under [`DEFAULT_TENANT_ID`].
    pub fn enrich_batch(
        &self,
        records: &mut [OcsfRecord],
        grant: &EnrichmentGrant,
    ) -> EnrichBatchStats {
        self.enrich_batch_for_tenant(DEFAULT_TENANT_ID, records, grant)
    }

    /// Enrich an entire batch of [`OcsfRecord`]s in-place scoped strictly to `tenant_id` with
    /// batch-deduplicated public-IP lookups, `BinaryFuse8`-guarded IOC matching, and fail-closed
    /// tenant-isolated prevalence stamping.
    ///
    /// - Enforces `grant` strictly (disabled feeds stamp nothing).
    /// - Preserves producer precedence (never overwrites existing `location.*` or
    ///   `autonomous_system.*` attributes).
    /// - Canonicalizes IPv4-mapped IPv6 (`::ffff:x.x.x.x`) before public-IP checks & lookups.
    /// - Stamps ZERO per-row SHA/grant metadata and ZERO `unknown` placeholders.
    pub fn enrich_batch_for_tenant(
        &self,
        tenant_id: &str,
        records: &mut [OcsfRecord],
        grant: &EnrichmentGrant,
    ) -> EnrichBatchStats {
        let mut bstats = EnrichBatchStats {
            records_processed: records.len(),
            ..EnrichBatchStats::default()
        };
        if records.is_empty()
            || (!grant.ipinfo_lite
                && !grant.ioc_feeds
                && !grant.prevalence
                && !grant.entity_directory)
        {
            return bstats;
        }

        let snap = self.snapshot.load();
        let do_ipinfo = grant.ipinfo_lite && snap.ipinfo.is_some();
        let do_ip_context = grant.ipinfo_lite && !snap.ip_context_slots.is_empty();
        let ioc_matcher = if grant.ioc_feeds {
            snap.ioc_matcher.as_deref().filter(|m| !m.is_empty())
        } else {
            None
        };
        let do_ioc = ioc_matcher.is_some();
        let prev_snap = if grant.prevalence {
            snap.prevalence.as_deref()
        } else {
            None
        };
        let do_prevalence = prev_snap.is_some();
        let ed_snap = if grant.entity_directory {
            snap.entity_directory.as_deref().filter(|ed| !ed.is_empty())
        } else {
            None
        };
        let do_entity_dir = ed_snap.is_some();
        if !do_ipinfo && !do_ip_context && !do_ioc && !do_prevalence && !do_entity_dir {
            return bstats;
        }

        let now = if do_ipinfo || do_ip_context || do_ioc {
            Some(Utc::now())
        } else {
            None
        };
        let now_ms = now.map_or(0, |dt| dt.timestamp_millis());
        let ipinfo_expired = do_ipinfo
            && snap
                .ipinfo
                .as_ref()
                .is_some_and(|src| src.is_expired_at_ms(now_ms));

        let eff_tenant = if tenant_id.trim().is_empty() {
            DEFAULT_TENANT_ID
        } else {
            tenant_id.trim()
        };

        let need_endpoint_parse = do_ipinfo || do_ip_context || do_ioc || do_prevalence;
        let need_canon_str = do_ioc || do_prevalence;
        let src_ep_idx = snap
            .endpoint_paths
            .iter()
            .position(|p| p == "src_endpoint");
        let dst_ep_idx = snap
            .endpoint_paths
            .iter()
            .position(|p| p == "dst_endpoint");

        // Batch-local dedup caches: small inline stack cache (<= 8 unique public IPs -> 0 heap
        // allocs!) spilling to HashMap only for wider batches, backed by the cross-batch sharded
        // `snap.ipinfo_cache`.
        let mut batch_ip_cache = BatchIpinfoCache::new();
        let mut batch_ctx_cache: HashMap<
            IpAddr,
            Vec<(String, Vec<String>, Map<String, JsonValue>)>,
        > = if do_ip_context {
            HashMap::with_capacity(records.len().min(64))
        } else {
            HashMap::new()
        };

        let prev_flags = prev_snap.map(PrevalenceTrackedFlags::from_snapshot);
        let mut prev_batch_scratch = if do_prevalence && records.len() > 1 {
            Some(PrevalenceBatchScratch::new(records.len().min(256)))
        } else {
            None
        };

        let (ed_ip_stamp_enabled, ed_max_lease_age_ms) = if do_entity_dir {
            (
                self.ingest_ip_stamp_override
                    .unwrap_or_else(configured_ingest_ip_stamp_enabled),
                configured_entity_dir_max_lease_age_ms(),
            )
        } else {
            (false, 0)
        };

        // Reused across all records in the batch (inline [Option<ParsedEndpointIp>; 4] -> 0 heap
        // allocs for default 2-endpoint configs!).
        let mut parsed_eps = ParsedRecordEndpoints::new(snap.endpoint_paths.len());

        // Single-pass per-record pipeline: keeps each record hot in L1 cache while parsing each
        // endpoint IP at most ONCE across GeoIP/ASN, IP-context, IOC matching, and Prevalence.
        for rec in records.iter_mut() {
            // Phase 1 + Single-Pass Endpoint IP Extraction:
            if need_endpoint_parse {
                parsed_eps.reset(snap.endpoint_paths.len());
                if let Some(obj) = rec.payload.as_object_mut() {
                    for (ep_idx, ep_path) in snap.endpoint_paths.iter().enumerate() {
                        let Some(ep_obj) =
                            obj.get_mut(ep_path).and_then(JsonValue::as_object_mut)
                        else {
                            continue;
                        };
                        // Registered BulkFeed `unmapped.<namespace>` keys are platform-owned
                        // (P2-20): strip any sender-supplied value under registered namespaces
                        // even when the endpoint has no IP or a private IP.
                        if do_ip_context {
                            clear_sender_owned_ip_context_namespaces(
                                ep_obj,
                                ep_path,
                                &snap.ip_context_slots,
                            );
                        }
                        let parsed_opt = ep_obj
                            .get("ip")
                            .and_then(JsonValue::as_str)
                            .and_then(|s| ParsedEndpointIp::parse(s, need_canon_str));
                        parsed_eps.set(ep_idx, parsed_opt);

                        let Some(parsed) = parsed_opt else {
                            continue;
                        };
                        if !parsed.is_public {
                            if do_ipinfo || do_ip_context {
                                bstats.private_ips_skipped += 1;
                            }
                            continue;
                        }
                        if do_ipinfo || do_ip_context {
                            let canon = parsed.canon;
                            let mut newly_seen = false;
                            if do_ipinfo {
                                let (info_opt, is_new) =
                                    batch_ip_cache.get_or_insert_with(canon, || {
                                        if ipinfo_expired {
                                            None
                                        } else {
                                            snap.lookup_ipinfo_cached_at(canon, now_ms)
                                        }
                                    });
                                if is_new {
                                    newly_seen = true;
                                }
                                if let Some(info) = info_opt {
                                    if stamp_ipinfo_with_precedence(ep_obj, info) {
                                        bstats.geo_stamps_applied += 1;
                                    }
                                }
                            }
                            if do_ip_context {
                                let ctx_hits = batch_ctx_cache.entry(canon).or_insert_with(|| {
                                    newly_seen = true;
                                    let mut hits = Vec::new();
                                    for slot in &snap.ip_context_slots {
                                        if slot.snap.is_expired_at_ms(now_ms) {
                                            continue;
                                        }
                                        if let Some(view) = slot.snap.lookup(canon) {
                                            let map = view.to_json_map();
                                            if !map.is_empty() {
                                                hits.push((
                                                    slot.namespace.clone(),
                                                    slot.endpoints.clone(),
                                                    map,
                                                ));
                                            }
                                        }
                                    }
                                    hits
                                });
                                for (namespace, endpoints, attrs) in ctx_hits.iter() {
                                    if !endpoints.is_empty()
                                        && !endpoints.iter().any(|e| e == ep_path)
                                    {
                                        continue;
                                    }
                                    stamp_ip_context_platform_owned(ep_obj, namespace, attrs);
                                }
                            }
                            if newly_seen {
                                bstats.unique_public_ips_looked_up += 1;
                            }
                        }
                    }
                }
            }

            // Phase 2: `BinaryFuse8`-guarded IOC matching (reuses parsed canonical endpoint IPs!).
            if let Some(matcher) = ioc_matcher {
                let hits = collect_record_ioc_hits_with_parsed(
                    &rec.payload,
                    &snap.endpoint_paths,
                    Some(&parsed_eps),
                    matcher,
                    now.unwrap(),
                    &mut bstats.ioc_fuse_rejects,
                );
                if !hits.is_empty() {
                    bstats.ioc_hits += hits.len();
                    append_lean_ioc_enrichments(&mut rec.payload, hits);
                }
            }

            // Phase 3: Stateless `ArcSwap` Tenant-Isolated Prevalence Stamping (reuses parsed
            // `src_endpoint.ip` / `dst_endpoint.ip` + zero-alloc lookups + per-batch scratch!).
            if let (Some(psnap), Some(pflags)) = (prev_snap, prev_flags.as_ref()) {
                let parsed_ips = PrevalenceParsedIps {
                    dst_ip: dst_ep_idx.map(|i| parsed_eps.get(i)),
                    src_ip: src_ep_idx.map(|i| parsed_eps.get(i)),
                };
                if stamp_prevalence_scalars_with_context(
                    eff_tenant,
                    &mut rec.payload,
                    psnap,
                    Some(parsed_ips),
                    pflags,
                    prev_batch_scratch.as_mut(),
                ) {
                    bstats.prevalence_stamps_applied += 1;
                }
            }

            // Phase 4: Lock-Free `ArcSwap` Entity Directory Stamping (strictly AFTER Phases 2 & 3
            // so stamped hostnames never alter IOC/Prevalence inputs).
            if let Some(ed) = ed_snap {
                stamp_entity_directory_record(
                    eff_tenant,
                    rec,
                    ed,
                    ed_ip_stamp_enabled,
                    ed_max_lease_age_ms,
                    &mut bstats,
                );
            }
        }

        self.records_processed
            .fetch_add(bstats.records_processed as u64, Ordering::Relaxed);
        self.unique_public_ips_looked_up
            .fetch_add(bstats.unique_public_ips_looked_up as u64, Ordering::Relaxed);
        self.geo_stamps_applied
            .fetch_add(bstats.geo_stamps_applied as u64, Ordering::Relaxed);
        self.private_ips_skipped
            .fetch_add(bstats.private_ips_skipped as u64, Ordering::Relaxed);
        self.ioc_hits
            .fetch_add(bstats.ioc_hits as u64, Ordering::Relaxed);
        self.ioc_fuse_rejects
            .fetch_add(bstats.ioc_fuse_rejects as u64, Ordering::Relaxed);
        self.prevalence_stamps_applied
            .fetch_add(bstats.prevalence_stamps_applied as u64, Ordering::Relaxed);
        self.entity_sid_stamps
            .fetch_add(bstats.entity_sid_stamps as u64, Ordering::Relaxed);
        self.entity_sensor_stamps
            .fetch_add(bstats.entity_sensor_stamps as u64, Ordering::Relaxed);
        self.entity_ip_host_stamps
            .fetch_add(bstats.entity_ip_host_stamps as u64, Ordering::Relaxed);

        bstats
    }
}

#[inline]
fn is_sid_prefix(raw: &str) -> bool {
    let t = raw.trim();
    t.len() >= 4 && t.as_bytes()[..4].eq_ignore_ascii_case(b"S-1-")
}

/// Stamp SID -> user on one OCSF user JSON object (`user` or `actor.user`) without clobbering
/// any existing resolved `name` or `email_addr`.
fn stamp_sid_on_user_obj(
    tenant_id: &str,
    u_obj: &mut Map<String, JsonValue>,
    ed: &EntityDirectorySnapshot,
) -> bool {
    let Some(uid) = u_obj
        .get("uid")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| is_sid_prefix(s))
        .map(str::to_string)
    else {
        return false;
    };
    let name_needs_stamp = is_missing_or_empty_str(u_obj.get("name"))
        || u_obj
            .get("name")
            .and_then(JsonValue::as_str)
            .is_some_and(|n| n.trim().eq_ignore_ascii_case(&uid));
    if !name_needs_stamp {
        return false;
    }
    let Some(resolved) = ed.lookup_sid(tenant_id, &uid) else {
        return false;
    };
    if resolved.username.trim().is_empty() {
        return false;
    }
    u_obj.insert("name".to_string(), JsonValue::String(resolved.username));
    if is_missing_or_empty_str(u_obj.get("email_addr")) {
        if let Some(email) = resolved.email {
            if !email.trim().is_empty() {
                u_obj.insert("email_addr".to_string(), JsonValue::String(email));
            }
        }
    }
    true
}

/// Phase 4 lock-free ingest-time entity directory stamping (`SID -> user`, `sensor_id -> hostname`,
/// and time-versioned `IP -> host`). Respects strict tenant isolation and producer precedence
/// (never overwrites non-empty `hostname` or resolved `user.name`), and records every stamped
/// dotted field name in `unmapped._nano_ed_stamped` so segment sidecar harvesting (`OCSFIDL1`)
/// NEVER re-ingests stamped values into a self-renewing feedback loop.
fn stamp_entity_directory_record(
    tenant_id: &str,
    rec: &mut OcsfRecord,
    ed: &EntityDirectorySnapshot,
    ingest_ip_stamp_enabled: bool,
    max_lease_age_ms: i64,
    bstats: &mut EnrichBatchStats,
) {
    let Some(root) = rec.payload.as_object_mut() else {
        return;
    };
    let mut stamped_fields: Vec<&'static str> = Vec::new();

    // 4a. SID -> user (`user` and `actor.user`)
    if let Some(user_obj) = root.get_mut("user").and_then(JsonValue::as_object_mut) {
        if stamp_sid_on_user_obj(tenant_id, user_obj, ed) {
            bstats.entity_sid_stamps += 1;
            stamped_fields.push("user.name");
        }
    }
    if let Some(actor_user_obj) = root
        .get_mut("actor")
        .and_then(JsonValue::as_object_mut)
        .and_then(|a| a.get_mut("user"))
        .and_then(JsonValue::as_object_mut)
    {
        if stamp_sid_on_user_obj(tenant_id, actor_user_obj, ed) {
            bstats.entity_sid_stamps += 1;
            stamped_fields.push("actor.user.name");
        }
    }

    // 4b. sensor_id -> hostname (`device.uid` fallback `metadata.product.feature.uid`)
    let device_needs_host = is_missing_or_empty_str(
        root.get("device")
            .and_then(JsonValue::as_object)
            .and_then(|d| d.get("hostname")),
    );
    if device_needs_host {
        let sensor_id: Option<String> = root
            .get("device")
            .and_then(JsonValue::as_object)
            .and_then(|d| d.get("uid"))
            .and_then(JsonValue::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                root.get("metadata")
                    .and_then(JsonValue::as_object)
                    .and_then(|m| m.get("product"))
                    .and_then(JsonValue::as_object)
                    .and_then(|p| p.get("feature"))
                    .and_then(JsonValue::as_object)
                    .and_then(|f| f.get("uid"))
                    .and_then(JsonValue::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            })
            .map(str::to_string);

        if let Some(sid) = sensor_id {
            if let Some(resolved) = ed.lookup_sensor(tenant_id, &sid) {
                if !resolved.hostname.trim().is_empty() {
                    let dev_val = root
                        .entry("device".to_string())
                        .or_insert_with(|| JsonValue::Object(Map::new()));
                    if dev_val.is_null() {
                        *dev_val = JsonValue::Object(Map::new());
                    }
                    if let Some(dev_map) = dev_val.as_object_mut() {
                        dev_map.insert(
                            "hostname".to_string(),
                            JsonValue::String(resolved.hostname),
                        );
                        bstats.entity_sensor_stamps += 1;
                        stamped_fields.push("device.hostname");
                    }
                }
            }
        }
    }

    // 4c. Time-versioned IP -> host (`src_endpoint` and `device`, strictly when `hostname` empty!)
    if ingest_ip_stamp_enabled {
        let event_time_ms = rec.event_time_ms;
        for (container, dotted_field) in [
            ("src_endpoint", "src_endpoint.hostname"),
            ("device", "device.hostname"),
        ] {
            let resolved_host = {
                let Some(ep_obj) = root.get(container).and_then(JsonValue::as_object) else {
                    continue;
                };
                if !is_missing_or_empty_str(ep_obj.get("hostname")) {
                    continue;
                }
                let Some(ip_str) = ep_obj
                    .get("ip")
                    .and_then(JsonValue::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                else {
                    continue;
                };
                match ed.lookup_ip_at(tenant_id, ip_str, event_time_ms, max_lease_age_ms, None) {
                    EntityIpLookupResult::Hit(lease)
                        if should_stamp_ingest_ip_lease(&lease, event_time_ms) =>
                    {
                        // Cross-worker contract (W2) + R2-30: stamp at ingest ONLY when confidence
                        // is `high` (or `medium` within 5 minutes of the winning interval), never
                        // `low` carry-forward, `ambiguous`, or reassignment-suspected attributions.
                        lease.hostname.filter(|h| !h.trim().is_empty())
                    }
                    _ => None,
                }
            };
            if let Some(host) = resolved_host {
                if let Some(ep_obj) = root.get_mut(container).and_then(JsonValue::as_object_mut) {
                    ep_obj.insert("hostname".to_string(), JsonValue::String(host));
                    bstats.entity_ip_host_stamps += 1;
                    stamped_fields.push(dotted_field);
                }
            }
        }
    }

    if !stamped_fields.is_empty() {
        let unmapped_val = root
            .entry("unmapped".to_string())
            .or_insert_with(|| JsonValue::Object(Map::new()));
        if unmapped_val.is_null() {
            *unmapped_val = JsonValue::Object(Map::new());
        }
        if let Some(unmapped_obj) = unmapped_val.as_object_mut() {
            let arr_val = unmapped_obj
                .entry("_nano_ed_stamped".to_string())
                .or_insert_with(|| JsonValue::Array(Vec::new()));
            if !arr_val.is_array() {
                *arr_val = JsonValue::Array(Vec::new());
            }
            if let Some(arr) = arr_val.as_array_mut() {
                for field in stamped_fields {
                    if !arr.iter().any(|v| v.as_str() == Some(field)) {
                        arr.push(JsonValue::String(field.to_string()));
                    }
                }
            }
        }
    }
}

/// Maximum distance (5 minutes) from `event_time_ms` to the winning IP lease interval
/// permitted for stamping a `medium`-confidence attribution at ingest time (R2-30).
const INGEST_IP_STAMP_MEDIUM_MAX_GAP_MS: i64 = 5 * 60 * 1_000;

/// R2-30: Restrict ingest-time IP→host stamping to `high` confidence, or `medium`
/// confidence ONLY when the winning interval is within 5 minutes of `event_time_ms`.
/// NEVER stamp `low` carry-forward, `ambiguous`, or reassignment-suspected leases.
fn should_stamp_ingest_ip_lease(
    lease: &crate::storage::entity_directory::ResolvedIpLease,
    event_time_ms: i64,
) -> bool {
    if lease.reassignment_suspected {
        return false;
    }
    match lease.identity_confidence.as_str() {
        "high" => true,
        "medium" => {
            if lease.valid_to_ms == i64::MAX {
                return false;
            }
            let gap_ms = if event_time_ms < lease.valid_from_ms {
                lease.valid_from_ms.saturating_sub(event_time_ms)
            } else if event_time_ms > lease.valid_to_ms {
                event_time_ms.saturating_sub(lease.valid_to_ms)
            } else {
                0
            };
            gap_ms <= INGEST_IP_STAMP_MEDIUM_MAX_GAP_MS
        }
        _ => false,
    }
}

/// Strip any sender-supplied values under registered platform-owned BulkFeed namespaces
/// (`<endpoint>.unmapped.<namespace>`) so untrusted events cannot spoof or suppress
/// platform IP context (P2-20).
fn clear_sender_owned_ip_context_namespaces(
    ep_obj: &mut Map<String, JsonValue>,
    ep_path: &str,
    slots: &[Arc<IpContextSlot>],
) {
    let Some(unmapped_val) = ep_obj.get_mut("unmapped") else {
        return;
    };
    let Some(unmapped_obj) = unmapped_val.as_object_mut() else {
        return;
    };
    for slot in slots {
        if slot.namespace.is_empty() {
            continue;
        }
        if !slot.endpoints.is_empty() && !slot.endpoints.iter().any(|e| e == ep_path) {
            continue;
        }
        unmapped_obj.remove(&slot.namespace);
    }
}

/// Stamp additive BulkFeed `ip_context` fields onto an OCSF endpoint under
/// `<endpoint>.unmapped.<namespace>` (e.g. `src_endpoint.unmapped.spur`) as platform-owned:
/// replaces non-object `unmapped` / `unmapped.<namespace>`, merges array values across
/// multiple platform feeds sharing a namespace, and overwrites scalar keys cleanly.
fn stamp_ip_context_platform_owned(
    ep_obj: &mut Map<String, JsonValue>,
    namespace: &str,
    attrs: &Map<String, JsonValue>,
) -> bool {
    if namespace.is_empty() || attrs.is_empty() {
        return false;
    }
    let unmapped = ep_obj
        .entry("unmapped".to_string())
        .or_insert_with(|| JsonValue::Object(Map::new()));
    if !unmapped.is_object() {
        *unmapped = JsonValue::Object(Map::new());
    }
    let Some(unmapped_obj) = unmapped.as_object_mut() else {
        return false;
    };
    let ns_val = unmapped_obj
        .entry(namespace.to_string())
        .or_insert_with(|| JsonValue::Object(Map::new()));
    if !ns_val.is_object() {
        *ns_val = JsonValue::Object(Map::new());
    }
    let Some(ns_obj) = ns_val.as_object_mut() else {
        return false;
    };
    let mut stamped = false;
    for (k, v) in attrs {
        match (ns_obj.get_mut(k), v) {
            // Merge distinct array elements when multiple platform feeds share one namespace.
            (Some(JsonValue::Array(existing)), JsonValue::Array(incoming)) => {
                for item in incoming {
                    if !existing.contains(item) {
                        existing.push(item.clone());
                        stamped = true;
                    }
                }
            }
            _ => {
                ns_obj.insert(k.clone(), v.clone());
                stamped = true;
            }
        }
    }
    stamped
}

/// Load all valid `ip_context_*.snap` files in `dir` sorted by filename, skipping individual
/// corrupt or oversize files with `WARN` (never failing boot or blocking sibling feeds).
/// Returns `(loaded_slots, provenances, failed_files_with_errors)`.
fn load_ip_context_slots_from_dir(
    dir: &Path,
) -> (
    Vec<Arc<IpContextSlot>>,
    Vec<EnrichmentProvenanceEntry>,
    Vec<(String, FeedFileStamp, String)>,
) {
    let mut names = Vec::new();
    let rd = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return (Vec::new(), Vec::new(), Vec::new());
        }
        Err(e) => {
            tracing::warn!(
                dir = %dir.display(),
                error = %e,
                "failed reading feeds dir for ip_context slots"
            );
            return (Vec::new(), Vec::new(), Vec::new());
        }
    };
    for entry in rd.flatten() {
        if let Ok(fname) = entry.file_name().into_string() {
            if is_safe_bulk_ip_context_filename(&fname) {
                names.push(fname);
            }
        }
    }
    names.sort();
    let mut slots = Vec::with_capacity(names.len());
    let mut provs = Vec::with_capacity(names.len());
    let mut failed = Vec::new();
    for fname in names {
        let full = dir.join(&fname);
        let stamp = stat_feed_file(&full);
        match BulkIpCidrSnap::open_file_with_provenance(&full) {
            Ok((snap, prov)) => {
                slots.push(Arc::new(IpContextSlot::from_snap(snap)));
                provs.push(prov);
            }
            Err(err) => {
                let msg = format!(
                    "declarative ip_context snap failed for {}: {err:#}",
                    full.display()
                );
                tracing::warn!("{msg}");
                if let Some(st) = stamp {
                    failed.push((fname, st, msg));
                }
            }
        }
    }
    (slots, provs, failed)
}

/// Stamp IPinfo Lite fields onto an OCSF endpoint object (`location.{country,continent}` and
/// `autonomous_system.{number,name,domain}`) WITHOUT overwriting any non-empty vendor value.
/// Returns `true` if at least one attribute was stamped.
fn stamp_ipinfo_with_precedence(ep_obj: &mut Map<String, JsonValue>, info: &IpinfoRecord) -> bool {
    let mut stamped = false;

    // 1. `<ep>.location.{country, continent}` (NEVER stamp `country_name` or `continent_code`!)
    if !info.country.is_empty() || !info.continent.is_empty() {
        let existing_loc = ep_obj.get("location");
        let loc_needs_country = !info.country.is_empty()
            && is_missing_or_empty_str(existing_loc.and_then(|l| l.get("country")));
        let loc_needs_continent = !info.continent.is_empty()
            && is_missing_or_empty_str(existing_loc.and_then(|l| l.get("continent")));

        if loc_needs_country || loc_needs_continent {
            let loc = ep_obj
                .entry("location".to_string())
                .or_insert_with(|| JsonValue::Object(Map::new()));
            if loc.is_null() {
                *loc = JsonValue::Object(Map::new());
            }
            if let Some(loc_map) = loc.as_object_mut() {
                if loc_needs_country {
                    loc_map.insert("country".to_string(), JsonValue::String(info.country.clone()));
                    stamped = true;
                }
                if loc_needs_continent {
                    loc_map.insert(
                        "continent".to_string(),
                        JsonValue::String(info.continent.clone()),
                    );
                    stamped = true;
                }
            }
        }
    }

    // 2. `<ep>.autonomous_system.{number, name, domain}`
    if info.asn > 0 || !info.as_name.is_empty() || !info.as_domain.is_empty() {
        let existing_as = ep_obj.get("autonomous_system");
        let as_needs_num = info.asn > 0
            && is_missing_or_zero_u64(existing_as.and_then(|a| a.get("number")));
        let as_needs_name = !info.as_name.is_empty()
            && is_missing_or_empty_str(existing_as.and_then(|a| a.get("name")));
        let as_needs_domain = !info.as_domain.is_empty()
            && is_missing_or_empty_str(existing_as.and_then(|a| a.get("domain")));

        if as_needs_num || as_needs_name || as_needs_domain {
            let asn_val = ep_obj
                .entry("autonomous_system".to_string())
                .or_insert_with(|| JsonValue::Object(Map::new()));
            if asn_val.is_null() {
                *asn_val = JsonValue::Object(Map::new());
            }
            if let Some(asn_map) = asn_val.as_object_mut() {
                if as_needs_num {
                    asn_map.insert("number".to_string(), JsonValue::Number((info.asn as u64).into()));
                    stamped = true;
                }
                if as_needs_name {
                    asn_map.insert("name".to_string(), JsonValue::String(info.as_name.clone()));
                    stamped = true;
                }
                if as_needs_domain {
                    asn_map.insert(
                        "domain".to_string(),
                        JsonValue::String(info.as_domain.clone()),
                    );
                    stamped = true;
                }
            }
        }
    }

    stamped
}

#[inline]
fn is_missing_or_empty_str(v: Option<&JsonValue>) -> bool {
    match v {
        None | Some(JsonValue::Null) => true,
        Some(JsonValue::String(s)) => s.trim().is_empty(),
        _ => false,
    }
}

#[inline]
fn is_missing_or_zero_u64(v: Option<&JsonValue>) -> bool {
    match v {
        None | Some(JsonValue::Null) => true,
        Some(JsonValue::Number(n)) => n.as_u64() == Some(0),
        _ => false,
    }
}

/// Stack-allocated canonical IP parsed once per endpoint per record and reused across GeoIP/ASN,
/// additive IP-context, IOC matching, and Prevalence stamping (zero heap allocation).
#[derive(Clone, Copy)]
struct ParsedEndpointIp {
    canon: IpAddr,
    is_public: bool,
    canon_buf: [u8; 40],
    canon_len: u8,
}

impl ParsedEndpointIp {
    #[inline]
    fn parse(raw: &str, need_canon_str: bool) -> Option<Self> {
        let parsed: IpAddr = raw.trim().parse().ok()?;
        let canon = canonicalize_ip(parsed);
        let is_public = is_public_ip(canon);
        let mut canon_buf = [0u8; 40];
        let canon_len = if is_public && need_canon_str {
            format_canonical_ip(canon, &mut canon_buf).len() as u8
        } else {
            0
        };
        Some(Self {
            canon,
            is_public,
            canon_buf,
            canon_len,
        })
    }

    #[inline]
    fn canon_str(&self) -> &str {
        std::str::from_utf8(&self.canon_buf[..self.canon_len as usize]).unwrap_or("")
    }
}

/// Reusable per-record parsed endpoint slots (inline `[Option<ParsedEndpointIp>; 4]` avoids heap
/// allocation for default 2-endpoint configs while cleanly supporting arbitrary endpoint lists).
struct ParsedRecordEndpoints {
    inline: [Option<ParsedEndpointIp>; 4],
    extra: Vec<Option<ParsedEndpointIp>>,
    len: usize,
}

impl ParsedRecordEndpoints {
    fn new(ep_count: usize) -> Self {
        Self {
            inline: [None; 4],
            extra: if ep_count > 4 {
                vec![None; ep_count - 4]
            } else {
                Vec::new()
            },
            len: ep_count,
        }
    }

    #[inline]
    fn reset(&mut self, ep_count: usize) {
        self.len = ep_count;
        let inline_n = ep_count.min(4);
        for slot in &mut self.inline[..inline_n] {
            *slot = None;
        }
        if ep_count > 4 {
            let extra_n = ep_count - 4;
            self.extra.clear();
            self.extra.resize(extra_n, None);
        }
    }

    #[inline]
    fn set(&mut self, idx: usize, val: Option<ParsedEndpointIp>) {
        if idx < 4 {
            self.inline[idx] = val;
        } else if let Some(slot) = self.extra.get_mut(idx - 4) {
            *slot = val;
        }
    }

    #[inline]
    fn get(&self, idx: usize) -> Option<ParsedEndpointIp> {
        if idx >= self.len {
            return None;
        }
        if idx < 4 {
            self.inline[idx]
        } else {
            self.extra.get(idx - 4).copied().flatten()
        }
    }
}

/// Zero-alloc per-batch dedup cache for up to 8 unique public IPs, spilling to a `HashMap` only
/// when a batch touches more than 8 distinct public IPs.
struct BatchIpinfoCache {
    inline: [(IpAddr, Option<Arc<IpinfoRecord>>); 8],
    inline_len: u8,
    spill: Option<HashMap<IpAddr, Option<Arc<IpinfoRecord>>, SeededIpBuildHasher>>,
}

impl BatchIpinfoCache {
    #[inline]
    fn new() -> Self {
        const ZERO_IP: IpAddr = IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED);
        Self {
            inline: [
                (ZERO_IP, None),
                (ZERO_IP, None),
                (ZERO_IP, None),
                (ZERO_IP, None),
                (ZERO_IP, None),
                (ZERO_IP, None),
                (ZERO_IP, None),
                (ZERO_IP, None),
            ],
            inline_len: 0,
            spill: None,
        }
    }

    #[inline]
    fn get_or_insert_with(
        &mut self,
        canon: IpAddr,
        compute: impl FnOnce() -> Option<Arc<IpinfoRecord>>,
    ) -> (Option<&Arc<IpinfoRecord>>, bool) {
        if let Some(ref mut map) = self.spill {
            let mut is_new = false;
            let entry = map.entry(canon).or_insert_with(|| {
                is_new = true;
                compute()
            });
            return (entry.as_ref(), is_new);
        }
        let n = self.inline_len as usize;
        for i in 0..n {
            if self.inline[i].0 == canon {
                return (self.inline[i].1.as_ref(), false);
            }
        }
        let val = compute();
        if n < self.inline.len() {
            self.inline[n] = (canon, val);
            self.inline_len = (n + 1) as u8;
            return (self.inline[n].1.as_ref(), true);
        }
        let mut map = HashMap::with_capacity_and_hasher(32, SeededIpBuildHasher::new_random());
        for slot in &mut self.inline {
            let ip = slot.0;
            let v = slot.1.take();
            map.insert(ip, v);
        }
        map.insert(canon, val);
        let map_ref = self.spill.insert(map);
        (map_ref.get(&canon).and_then(Option::as_ref), true)
    }
}

#[cfg(test)]
fn collect_record_ioc_hits(
    payload: &JsonValue,
    endpoint_paths: &[String],
    matcher: &IocMatcher,
    now: DateTime<Utc>,
    fuse_rejects: &mut usize,
) -> Vec<IocEntry> {
    collect_record_ioc_hits_with_parsed(payload, endpoint_paths, None, matcher, now, fuse_rejects)
}

fn collect_record_ioc_hits_with_parsed(
    payload: &JsonValue,
    endpoint_paths: &[String],
    parsed_eps: Option<&ParsedRecordEndpoints>,
    matcher: &IocMatcher,
    now: DateTime<Utc>,
    fuse_rejects: &mut usize,
) -> Vec<IocEntry> {
    let Some(obj) = payload.as_object() else {
        return Vec::new();
    };
    let mut hits: Vec<IocEntry> = Vec::new();

    let push_dedup = |hits: &mut Vec<IocEntry>, e: &IocEntry| {
        if !hits
            .iter()
            .any(|h| h.provider == e.provider && h.indicator == e.indicator)
        {
            hits.push(e.clone());
        }
    };

    let check_val = |hits: &mut Vec<IocEntry>, fuse_rejects: &mut usize, candidate: &str| {
        if candidate.is_empty() {
            return;
        }
        let (found, rejected) = matcher.lookup_with_stats_at(candidate, now);
        if rejected {
            *fuse_rejects += 1;
            return;
        }
        if let Some(entries) = found {
            for e in entries {
                if e.is_expired_at(now) {
                    continue;
                }
                push_dedup(hits, e);
            }
        }
    };

    // Port-aware endpoint IP lookup:
    // - Bare-IP IOC entries always match regardless of port.
    // - `ip:port` IOC entries require exact port match when the event reports a non-zero port.
    // - When the event has no port (missing or `port == 0`), fall back to bare-IP matching while
    //   capping `ip:port` fallback stamps to at most one highest-confidence entry per provider
    //   (skipping providers that already matched via a bare-IP entry) so an N-port IP never
    //   stamps N redundant enrichments.
    let check_endpoint_ip = |hits: &mut Vec<IocEntry>,
                             fuse_rejects: &mut usize,
                             canon_ip: &str,
                             ep_port: Option<u16>| {
        if canon_ip.is_empty() {
            return;
        }
        let (found, rejected) = matcher.lookup_with_stats_at(canon_ip, now);
        if rejected {
            *fuse_rejects += 1;
            return;
        }
        let Some(entries) = found else {
            return;
        };
        let mut bare_providers: BTreeSet<&str> = BTreeSet::new();
        let mut portless_best_by_provider: std::collections::BTreeMap<&str, &IocEntry> =
            std::collections::BTreeMap::new();
        for e in entries {
            if e.is_expired_at(now) {
                continue;
            }
            if let Some((_, ioc_port)) = extract_bare_ip_and_port(&e.indicator) {
                match ep_port {
                    Some(port) => {
                        if ioc_port == port {
                            push_dedup(hits, e);
                        }
                    }
                    None => {
                        portless_best_by_provider
                            .entry(e.provider.as_str())
                            .and_modify(|cur| {
                                if e.confidence > cur.confidence
                                    || (e.confidence == cur.confidence
                                        && e.indicator < cur.indicator)
                                {
                                    *cur = e;
                                }
                            })
                            .or_insert(e);
                    }
                }
            } else {
                bare_providers.insert(e.provider.as_str());
                push_dedup(hits, e);
            }
        }
        if ep_port.is_none() {
            for (prov, best_entry) in portless_best_by_provider {
                if !bare_providers.contains(prov) {
                    push_dedup(hits, best_entry);
                }
            }
        }
    };

    // 1. Endpoint IPs & hostnames (reusing single-pass parsed canonical public IPs when supplied;
    //    `::ffff:x.x.x.x` is already unwrapped and private/doc/NAT64 addresses are skipped!).
    for (ep_idx, ep) in endpoint_paths.iter().enumerate() {
        if let Some(ep_obj) = obj.get(ep).and_then(JsonValue::as_object) {
            let ep_port = ep_obj
                .get("port")
                .and_then(|v| {
                    v.as_u64()
                        .or_else(|| v.as_i64().and_then(|n| u64::try_from(n).ok()))
                        .or_else(|| v.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
                })
                .and_then(|p| u16::try_from(p).ok())
                .filter(|&p| p > 0);
            if let Some(parsed_all) = parsed_eps {
                if let Some(parsed) = parsed_all.get(ep_idx) {
                    if parsed.is_public {
                        check_endpoint_ip(&mut hits, fuse_rejects, parsed.canon_str(), ep_port);
                    }
                }
            } else if let Some(ip) = ep_obj.get("ip").and_then(JsonValue::as_str) {
                if let Some(parsed) = ParsedEndpointIp::parse(ip, true) {
                    if parsed.is_public {
                        check_endpoint_ip(&mut hits, fuse_rejects, parsed.canon_str(), ep_port);
                    }
                }
            }
            if let Some(host) = ep_obj.get("hostname").and_then(JsonValue::as_str) {
                check_val(&mut hits, fuse_rejects, host);
            }
        }
    }

    // 2. DNS query hostname
    if let Some(qhost) = obj
        .get("query")
        .and_then(|q| q.get("hostname"))
        .and_then(JsonValue::as_str)
    {
        check_val(&mut hits, fuse_rejects, qhost);
    }

    // 3. HTTP request URL hostname
    if let Some(uhost) = obj
        .get("http_request")
        .and_then(|r| r.get("url"))
        .and_then(|u| u.get("hostname"))
        .and_then(JsonValue::as_str)
    {
        check_val(&mut hits, fuse_rejects, uhost);
    }

    // 4. Process file hashes, actor process file hashes (Sysmon EventID 23), & top-level file hashes
    for file_val in [
        obj.get("process").and_then(|p| p.get("file")),
        obj.get("actor")
            .and_then(|a| a.get("process"))
            .and_then(|p| p.get("file")),
        obj.get("file"),
    ]
    .into_iter()
    .flatten()
    {
        if let Some(hashes) = file_val.get("hashes").and_then(JsonValue::as_array) {
            for h in hashes {
                if let Some(val) = h.get("value").and_then(JsonValue::as_str) {
                    check_val(&mut hits, fuse_rejects, val);
                }
            }
        }
    }

    hits
}

/// Append lean OCSF threat-intelligence `enrichments[]` entries ONLY on actual IOC hits.
/// ZERO `bundle_sha256` / `grant_revision` / `owned_fields` per-row bloat!
fn append_lean_ioc_enrichments(payload: &mut JsonValue, hits: Vec<IocEntry>) {
    let Some(obj) = payload.as_object_mut() else {
        return;
    };
    let arr = obj
        .entry("enrichments".to_string())
        .or_insert_with(|| JsonValue::Array(Vec::new()));
    let Some(list) = arr.as_array_mut() else {
        return;
    };
    for hit in hits {
        let already_present = list.iter().any(|existing| {
            existing.get("provider").and_then(JsonValue::as_str) == Some(hit.provider.as_str())
                && existing.get("value").and_then(JsonValue::as_str) == Some(hit.indicator.as_str())
        });
        if already_present {
            continue;
        }
        let mut data = Map::new();
        data.insert("ioc_type".to_string(), JsonValue::String(hit.ioc_type));
        data.insert(
            "threat_type".to_string(),
            JsonValue::String(hit.threat_type),
        );
        data.insert(
            "confidence".to_string(),
            JsonValue::Number((hit.confidence as u64).into()),
        );
        if let Some(malware) = hit.malware {
            data.insert("malware".to_string(), JsonValue::String(malware));
        }

        let mut enr = Map::new();
        enr.insert("provider".to_string(), JsonValue::String(hit.provider));
        enr.insert("name".to_string(), JsonValue::String("ioc_match".to_string()));
        enr.insert("value".to_string(), JsonValue::String(hit.indicator));
        enr.insert(
            "type".to_string(),
            JsonValue::String("threat_intelligence".to_string()),
        );
        enr.insert("data".to_string(), JsonValue::Object(data));
        list.push(JsonValue::Object(enr));
    }
}

// -----------------------------------------------------------------------------
// Background mtime/inode Hot-Reloader for `.mmdb` and IOC JSON Feeds
// -----------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FeedFileStamp {
    len: u64,
    mtime_nanos: u128,
    inode: u64,
}

fn stat_feed_file(path: &Path) -> Option<FeedFileStamp> {
    let meta = std::fs::metadata(path).ok()?;
    let mtime_nanos = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    #[cfg(unix)]
    let inode = {
        use std::os::unix::fs::MetadataExt;
        meta.ino()
    };
    #[cfg(not(unix))]
    let inode = 0u64;
    Some(FeedFileStamp {
        len: meta.len(),
        mtime_nanos,
        inode,
    })
}

/// Canonical object-store key for the atomic enrichment feed pointer document (D30-7).
pub const ENRICHMENT_FEEDS_POINTER_KEY: &str = "enrichment_feeds/pointer.json";

/// Dynamic safety size cap when downloading an MMDB or `NANOIPC1` `.snap` blob from object storage.
fn max_object_store_mmdb_bytes() -> usize {
    nano_budget::RuntimeResourceBudget::detect().mmdb_or_radix_max_file_bytes()
}
/// Dynamic safety size cap when downloading an IOC JSON blob from object storage.
fn max_object_store_ioc_bytes() -> usize {
    nano_budget::RuntimeResourceBudget::detect().ioc_json_max_file_bytes()
}

/// Content-addressed blob reference inside `enrichment_feeds/pointer.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ObjectStoreBlobRef {
    pub key: String,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hard_expiry: Option<String>,
}

/// Atomic pointer JSON published by `nanosiem-api` / `nanosiem-jobs` at
/// `enrichment_feeds/pointer.json` for zero-RWX Multi-VM enrichment feed sync.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ObjectStoreFeedPointer {
    pub generation: u64,
    #[serde(default)]
    pub updated_at: String,
    #[serde(default)]
    pub sequence: u64,
    #[serde(default)]
    pub ipinfo_mmdb: Option<ObjectStoreBlobRef>,
    #[serde(default)]
    pub merged_ioc_json: Option<ObjectStoreBlobRef>,
    #[serde(default)]
    pub platform_ioc_json: Option<ObjectStoreBlobRef>,
    #[serde(default)]
    pub notice_txt: Option<ObjectStoreBlobRef>,
    #[serde(default)]
    pub bundle_manifest_json: Option<ObjectStoreBlobRef>,
    #[serde(default)]
    pub ip_geo_snap: Option<ObjectStoreBlobRef>,
    #[serde(default)]
    pub ip_context_snaps: BTreeMap<String, ObjectStoreBlobRef>,
    #[serde(default)]
    pub bulk_ioc_files: BTreeMap<String, ObjectStoreBlobRef>,
}

#[derive(Debug, Clone, Default)]
struct ObjectStoreSyncOutcome {
    pointer_found: bool,
    generation: u64,
    ipinfo_absent_in_pointer: bool,
    ip_geo_snap_absent_in_pointer: bool,
    ioc_absent_in_pointer: bool,
}

/// Fail-closed RFC3339 hard-expiry check (`H-1`):
/// - `None` or empty string -> no hard expiry configured (`false`),
/// - Valid RFC3339 timestamp -> `dt <= now`,
/// - Malformed non-empty timestamp -> fail-CLOSED (`true`, treated as expired so
///   corrupted expiry metadata can never keep expired threat-intel/IPinfo feeds live).
fn is_rfc3339_expired(raw: Option<&str>, now: chrono::DateTime<chrono::Utc>) -> bool {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    chrono::DateTime::parse_from_rfc3339(s)
        .map(|dt| dt.with_timezone(&chrono::Utc) <= now)
        .unwrap_or(true)
}

static FEED_SYNC_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn write_feed_file_atomic(dir: &Path, filename: &str, bytes: &[u8]) -> std::io::Result<PathBuf> {
    use std::io::Write as _;
    std::fs::create_dir_all(dir)?;
    let target = dir.join(filename);
    let seq = FEED_SYNC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!(".{filename}.tmp.{}.{seq}", std::process::id()));
    let write_res = (|| -> std::io::Result<()> {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = std::fs::rename(&tmp, &target) {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    #[cfg(unix)]
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(target)
}

fn remove_feed_file_if_exists(path: &Path) -> std::io::Result<bool> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// Syncs `enrichment_feeds/pointer.json` and referenced immutable blobs from a shared
/// [`crate::storage::object_store::ObjectStore`] (GCS / S3 / RustFS / LocalFs) into a
/// pod-local ephemeral cache directory.
pub struct ObjectStoreFeedSync {
    store: Arc<dyn crate::storage::object_store::ObjectStore>,
    cache_dir: PathBuf,
    last_generation: Option<u64>,
    last_ipinfo_sha256: Option<String>,
    last_ip_geo_snap_sha256: Option<String>,
    failed_ip_geo_snap_sha256: Option<String>,
    last_ip_context_shas: BTreeMap<String, String>,
    failed_ip_context_shas: BTreeMap<String, String>,
    last_ioc_sha256: Option<String>,
}

impl ObjectStoreFeedSync {
    pub fn new(
        store: Arc<dyn crate::storage::object_store::ObjectStore>,
        cache_dir: PathBuf,
    ) -> Self {
        Self {
            store,
            cache_dir,
            last_generation: None,
            last_ipinfo_sha256: None,
            last_ip_geo_snap_sha256: None,
            failed_ip_geo_snap_sha256: None,
            last_ip_context_shas: BTreeMap::new(),
            failed_ip_context_shas: BTreeMap::new(),
            last_ioc_sha256: None,
        }
    }

    pub fn last_generation(&self) -> u64 {
        self.last_generation.unwrap_or(0)
    }

    /// Public wrapper for non-ingest Multi-VM consumers (`nanosiem-search`, `nanosiem-api`,
    /// `nanosiem-agentlane`) to mirror `enrichment_feeds/pointer.json` + referenced blobs into
    /// their pod-local ephemeral cache directory (D30-7).
    pub fn sync_to_local_cache(&mut self) -> anyhow::Result<u64> {
        let outcome = self.sync_once()?;
        Ok(outcome.generation)
    }

    fn download_verified_classified(
        &self,
        blob: &ObjectStoreBlobRef,
        max_bytes: usize,
    ) -> std::result::Result<Vec<u8>, BlobDownloadError> {
        // M-4: Pre-flight `HEAD` size check BEFORE allocating/downloading payload bytes.
        let meta = self
            .store
            .head(&blob.key)
            .with_context(|| format!("head enrichment blob {}", blob.key))
            .map_err(BlobDownloadError::TransientIo)?;
        if meta.size > max_bytes as u64 {
            return Err(BlobDownloadError::PermanentValidation(anyhow::anyhow!(
                "enrichment blob {} head size {} exceeds cap {}",
                blob.key,
                meta.size,
                max_bytes
            )));
        }
        let bytes = self
            .store
            .get_all(&blob.key)
            .with_context(|| format!("fetch enrichment blob {}", blob.key))
            .map_err(BlobDownloadError::TransientIo)?;
        if bytes.len() > max_bytes {
            return Err(BlobDownloadError::PermanentValidation(anyhow::anyhow!(
                "enrichment blob {} size {} exceeds cap {}",
                blob.key,
                bytes.len(),
                max_bytes
            )));
        }
        let actual = sha256_hex(&bytes);
        if !actual.eq_ignore_ascii_case(blob.sha256.trim()) {
            return Err(BlobDownloadError::PermanentValidation(anyhow::anyhow!(
                "enrichment blob {} sha256 mismatch: expected {}, got {}",
                blob.key,
                blob.sha256,
                actual
            )));
        }
        Ok(bytes)
    }

    fn download_verified(
        &self,
        blob: &ObjectStoreBlobRef,
        max_bytes: usize,
    ) -> anyhow::Result<Vec<u8>> {
        self.download_verified_classified(blob, max_bytes)
            .map_err(BlobDownloadError::into_anyhow)
    }

    fn download_and_write_verified_snap(
        &self,
        blob: &ObjectStoreBlobRef,
        max_bytes: usize,
        local_filename: &str,
    ) -> std::result::Result<(), BlobDownloadError> {
        let bytes = self.download_verified_classified(blob, max_bytes)?;
        BulkIpCidrSnap::validate_header_and_checksum(&bytes)
            .with_context(|| format!("validate NANOIPC1 snap {}", blob.key))
            .map_err(BlobDownloadError::PermanentValidation)?;
        write_feed_file_atomic(&self.cache_dir, local_filename, &bytes)
            .with_context(|| format!("write synced {local_filename}"))
            .map_err(BlobDownloadError::TransientIo)?;
        Ok(())
    }

    fn sync_once(&mut self) -> anyhow::Result<ObjectStoreSyncOutcome> {
        const MAX_POINTER_BYTES: u64 = 1024 * 1024;
        match self.store.head(ENRICHMENT_FEEDS_POINTER_KEY) {
            Ok(meta) if meta.size > MAX_POINTER_BYTES => {
                anyhow::bail!(
                    "{ENRICHMENT_FEEDS_POINTER_KEY} size {} exceeds cap {}",
                    meta.size,
                    MAX_POINTER_BYTES
                );
            }
            Ok(_) => {}
            Err(crate::storage::StorageError::NotFound { .. }) => {
                return Ok(ObjectStoreSyncOutcome::default());
            }
            Err(err) => {
                return Err(anyhow::anyhow!(
                    "head {ENRICHMENT_FEEDS_POINTER_KEY}: {err}"
                ));
            }
        }
        let pointer_bytes = match self.store.get_all(ENRICHMENT_FEEDS_POINTER_KEY) {
            Ok(bytes) => bytes,
            Err(crate::storage::StorageError::NotFound { .. }) => {
                return Ok(ObjectStoreSyncOutcome::default());
            }
            Err(err) => {
                return Err(anyhow::anyhow!(
                    "fetch {ENRICHMENT_FEEDS_POINTER_KEY}: {err}"
                ));
            }
        };
        if pointer_bytes.len() as u64 > MAX_POINTER_BYTES {
            anyhow::bail!(
                "{ENRICHMENT_FEEDS_POINTER_KEY} payload size {} exceeds cap {}",
                pointer_bytes.len(),
                MAX_POINTER_BYTES
            );
        }
        let pointer: ObjectStoreFeedPointer = serde_json::from_slice(&pointer_bytes)
            .with_context(|| format!("parse {ENRICHMENT_FEEDS_POINTER_KEY}"))?;
        let now = chrono::Utc::now();

        let active_ipinfo = pointer
            .ipinfo_mmdb
            .as_ref()
            .filter(|b| !is_rfc3339_expired(b.hard_expiry.as_deref(), now));
        let active_ip_geo_snap = pointer
            .ip_geo_snap
            .as_ref()
            .filter(|b| !is_rfc3339_expired(b.hard_expiry.as_deref(), now));
        let active_ioc = pointer.merged_ioc_json.as_ref();

        let mmdb_path = self.cache_dir.join("ipinfo.mmdb");
        let ip_geo_snap_path = self.cache_dir.join(BULK_IP_GEO_SNAP_FILENAME);
        let ioc_path = self.cache_dir.join("ioc.json");

        // Fast no-op when generation matches AND local file presence matches expiry/pointer state.
        let ip_geo_snap_synced_or_failed = match active_ip_geo_snap {
            Some(b) => {
                (ip_geo_snap_path.is_file()
                    && self.last_ip_geo_snap_sha256.as_deref() == Some(b.sha256.as_str()))
                    || self.failed_ip_geo_snap_sha256.as_deref() == Some(b.sha256.as_str())
            }
            None => !ip_geo_snap_path.is_file(),
        };
        let all_ip_context_synced_or_failed = pointer.ip_context_snaps.iter().all(|(fname, blob)| {
            if !is_safe_bulk_ip_context_filename(fname)
                || is_rfc3339_expired(blob.hard_expiry.as_deref(), now)
            {
                return true;
            }
            let local_ok = self.cache_dir.join(fname).is_file()
                && self.last_ip_context_shas.get(fname).map(String::as_str)
                    == Some(blob.sha256.as_str());
            let pinned_failed = self.failed_ip_context_shas.get(fname).map(String::as_str)
                == Some(blob.sha256.as_str());
            local_ok || pinned_failed
        });
        if self.last_generation == Some(pointer.generation)
            && mmdb_path.is_file() == active_ipinfo.is_some()
            && ip_geo_snap_synced_or_failed
            && all_ip_context_synced_or_failed
            && ioc_path.is_file() == active_ioc.is_some()
        {
            return Ok(ObjectStoreSyncOutcome {
                pointer_found: true,
                generation: pointer.generation,
                ipinfo_absent_in_pointer: active_ipinfo.is_none(),
                ip_geo_snap_absent_in_pointer: active_ip_geo_snap.is_none(),
                ioc_absent_in_pointer: active_ioc.is_none(),
            });
        }

        std::fs::create_dir_all(&self.cache_dir).with_context(|| {
            format!(
                "create enrichment cache dir {}",
                self.cache_dir.display()
            )
        })?;

        let max_mmdb = max_object_store_mmdb_bytes();
        let max_ioc = max_object_store_ioc_bytes();
        let mut had_transient_snap_error = false;

        match active_ipinfo {
            Some(blob) => {
                if !(mmdb_path.is_file()
                    && self.last_ipinfo_sha256.as_deref() == Some(blob.sha256.as_str()))
                {
                    let bytes = self.download_verified(blob, max_mmdb)?;
                    write_feed_file_atomic(&self.cache_dir, "ipinfo.mmdb", &bytes)
                        .context("write synced ipinfo.mmdb")?;
                    self.last_ipinfo_sha256 = Some(blob.sha256.clone());
                }
            }
            None => {
                let _ = remove_feed_file_if_exists(&mmdb_path);
                self.last_ipinfo_sha256 = None;
            }
        }

        // P2-15 + R2-24: NEVER short-circuit before `ip_context` / `ioc.json` sync if an
        // `ip_geo.snap` blob fails. Pin the sha256 as permanently failed ONLY on deterministic
        // validation errors (oversize, sha256 mismatch, corrupt NANOIPC1 header/checksum);
        // NEVER pin on transient object-store/network/filesystem I/O errors so the next poll retries!
        match active_ip_geo_snap {
            Some(blob) => {
                let already_ok = ip_geo_snap_path.is_file()
                    && self.last_ip_geo_snap_sha256.as_deref() == Some(blob.sha256.as_str());
                let already_failed =
                    self.failed_ip_geo_snap_sha256.as_deref() == Some(blob.sha256.as_str());
                if !already_ok && !already_failed {
                    match self.download_and_write_verified_snap(
                        blob,
                        max_mmdb,
                        BULK_IP_GEO_SNAP_FILENAME,
                    ) {
                        Ok(()) => {
                            self.last_ip_geo_snap_sha256 = Some(blob.sha256.clone());
                            self.failed_ip_geo_snap_sha256 = None;
                        }
                        Err(BlobDownloadError::PermanentValidation(err)) => {
                            tracing::warn!(
                                key = %blob.key,
                                sha256 = %blob.sha256,
                                error = %format!("{err:#}"),
                                "pinning invalid ip_geo.snap blob as permanently failed; continuing sync and falling back to ipinfo.mmdb"
                            );
                            self.failed_ip_geo_snap_sha256 = Some(blob.sha256.clone());
                        }
                        Err(BlobDownloadError::TransientIo(err)) => {
                            tracing::warn!(
                                key = %blob.key,
                                error = %format!("{err:#}"),
                                "transient object-store/IO error downloading ip_geo.snap; will retry on next poll"
                            );
                            had_transient_snap_error = true;
                        }
                    }
                }
            }
            None => {
                let _ = remove_feed_file_if_exists(&ip_geo_snap_path);
                self.last_ip_geo_snap_sha256 = None;
                self.failed_ip_geo_snap_sha256 = None;
            }
        }

        // Sync additive `ip_context_<slug>.snap` files and remove stale/expired ones.
        // Per-file failures warn and skip without blocking sibling context snaps or `ioc.json`.
        let mut active_ctx_names = BTreeSet::new();
        for (fname, blob) in &pointer.ip_context_snaps {
            if !is_safe_bulk_ip_context_filename(fname)
                || is_rfc3339_expired(blob.hard_expiry.as_deref(), now)
            {
                continue;
            }
            active_ctx_names.insert(fname.clone());
            let local_path = self.cache_dir.join(fname);
            let already_ok = local_path.is_file()
                && self
                    .last_ip_context_shas
                    .get(fname)
                    .map(String::as_str)
                    == Some(blob.sha256.as_str());
            let already_failed = self
                .failed_ip_context_shas
                .get(fname)
                .map(String::as_str)
                == Some(blob.sha256.as_str());
            if already_ok || already_failed {
                continue;
            }
            match self.download_and_write_verified_snap(blob, max_mmdb, fname) {
                Ok(()) => {
                    self.last_ip_context_shas
                        .insert(fname.clone(), blob.sha256.clone());
                    self.failed_ip_context_shas.remove(fname);
                }
                Err(BlobDownloadError::PermanentValidation(err)) => {
                    tracing::warn!(
                        file = %fname,
                        key = %blob.key,
                        sha256 = %blob.sha256,
                        error = %format!("{err:#}"),
                        "pinning invalid ip_context snap blob as permanently failed; continuing sync"
                    );
                    self.failed_ip_context_shas
                        .insert(fname.clone(), blob.sha256.clone());
                }
                Err(BlobDownloadError::TransientIo(err)) => {
                    tracing::warn!(
                        file = %fname,
                        key = %blob.key,
                        error = %format!("{err:#}"),
                        "transient object-store/IO error downloading ip_context snap; will retry on next poll"
                    );
                    had_transient_snap_error = true;
                }
            }
        }
        let stale_ctx: Vec<String> = self
            .last_ip_context_shas
            .keys()
            .filter(|k| !active_ctx_names.contains(*k))
            .cloned()
            .collect();
        for stale in stale_ctx {
            self.last_ip_context_shas.remove(&stale);
            self.failed_ip_context_shas.remove(&stale);
            let _ = remove_feed_file_if_exists(&self.cache_dir.join(&stale));
        }
        self.failed_ip_context_shas
            .retain(|k, _| active_ctx_names.contains(k));

        match active_ioc {
            Some(blob) => {
                if !(ioc_path.is_file()
                    && self.last_ioc_sha256.as_deref() == Some(blob.sha256.as_str()))
                {
                    let bytes = self.download_verified(blob, max_ioc)?;
                    write_feed_file_atomic(&self.cache_dir, "ioc.json", &bytes)
                        .context("write synced ioc.json")?;
                    self.last_ioc_sha256 = Some(blob.sha256.clone());
                }
            }
            None => {
                let _ = remove_feed_file_if_exists(&ioc_path);
                self.last_ioc_sha256 = None;
            }
        }

        if !had_transient_snap_error {
            self.last_generation = Some(pointer.generation);
        }
        Ok(ObjectStoreSyncOutcome {
            pointer_found: true,
            generation: pointer.generation,
            ipinfo_absent_in_pointer: active_ipinfo.is_none(),
            ip_geo_snap_absent_in_pointer: active_ip_geo_snap.is_none(),
            ioc_absent_in_pointer: active_ioc.is_none(),
        })
    }
}

/// Classification of blob download/verification errors for R2-24 permanent failure pinning.
#[derive(Debug)]
enum BlobDownloadError {
    /// Deterministic validation error (oversize, SHA-256 mismatch, corrupt NANOIPC1 header/checksum).
    PermanentValidation(anyhow::Error),
    /// Transient object-store, network, or local filesystem I/O error — retry on next poll.
    TransientIo(anyhow::Error),
}

impl BlobDownloadError {
    fn into_anyhow(self) -> anyhow::Error {
        match self {
            Self::PermanentValidation(err) | Self::TransientIo(err) => err,
        }
    }
}

/// Result of a single [`EnrichmentFeedReloader::poll_once`] check.
#[derive(Debug, Clone, Default)]
pub struct FeedReloadOutcome {
    pub ipinfo_reloaded: bool,
    pub ioc_reloaded: bool,
    pub ipinfo_cleared: bool,
    pub ioc_cleared: bool,
    pub pointer_generation: u64,
    pub ipinfo_swap_us: Option<u64>,
    pub ioc_swap_us: Option<u64>,
    pub errors: Vec<String>,
}

/// Stateful mtime + inode (and optional GCS/S3 `ObjectStore`) watcher that hot-swaps `.mmdb`
/// and IOC JSON feeds into an [`IngestEnricher`] in `< 1 ms` whenever files are atomically
/// renamed into place, and clears active feeds immediately when files are removed or expire.
pub struct EnrichmentFeedReloader {
    enricher: Arc<IngestEnricher>,
    feeds_dir: Option<PathBuf>,
    ipinfo_mmdb: Option<PathBuf>,
    ipinfo_stamp: Option<FeedFileStamp>,
    ipinfo_failed_stamp: Option<FeedFileStamp>,
    ip_geo_snap: Option<PathBuf>,
    ip_geo_snap_stamp: Option<FeedFileStamp>,
    ip_geo_snap_failed_stamp: Option<FeedFileStamp>,
    ip_context_stamps: BTreeMap<String, FeedFileStamp>,
    ip_context_failed_stamps: BTreeMap<String, FeedFileStamp>,
    ioc_json: Option<PathBuf>,
    ioc_stamp: Option<FeedFileStamp>,
    ioc_failed_stamp: Option<FeedFileStamp>,
    object_store_sync: Option<ObjectStoreFeedSync>,
}

impl EnrichmentFeedReloader {
    /// Create a reloader initialized with the current on-disk file stamps (assuming the caller
    /// already loaded the initial feeds at startup).
    pub fn new(
        enricher: Arc<IngestEnricher>,
        ipinfo_mmdb: Option<PathBuf>,
        ioc_json: Option<PathBuf>,
    ) -> Self {
        let feeds_dir = ipinfo_mmdb
            .as_deref()
            .and_then(Path::parent)
            .or_else(|| ioc_json.as_deref().and_then(Path::parent))
            .map(Path::to_path_buf);
        let ip_geo_snap = feeds_dir
            .as_deref()
            .map(|d| d.join(BULK_IP_GEO_SNAP_FILENAME));
        let ip_geo_on_disk = ip_geo_snap.as_deref().and_then(stat_feed_file);
        // P2-15: only mark `ip_geo.snap` as loaded if the enricher actually loaded a snap
        // at boot; if a bad snap existed at boot and fell back to `ipinfo.mmdb`, record it as
        // failed so we neither skip `ipinfo.mmdb` nor spin retrying the same bad snap.
        let (ip_geo_snap_stamp, ip_geo_snap_failed_stamp) = if enricher.ip_geo_is_snap() {
            (ip_geo_on_disk, None)
        } else {
            (None, ip_geo_on_disk)
        };
        let ipinfo_on_disk = ipinfo_mmdb.as_deref().and_then(stat_feed_file);
        let ipinfo_stamp = if enricher.ipinfo_loaded() && !enricher.ip_geo_is_snap() {
            ipinfo_on_disk
        } else {
            None
        };
        let ip_context_stamps = if enricher.ip_context_slot_count() > 0 {
            feeds_dir
                .as_deref()
                .map(scan_ip_context_stamps)
                .unwrap_or_default()
        } else {
            BTreeMap::new()
        };
        let ioc_stamp = ioc_json.as_deref().and_then(stat_feed_file);
        Self {
            enricher,
            feeds_dir,
            ipinfo_mmdb,
            ipinfo_stamp,
            ipinfo_failed_stamp: None,
            ip_geo_snap,
            ip_geo_snap_stamp,
            ip_geo_snap_failed_stamp,
            ip_context_stamps,
            ip_context_failed_stamps: BTreeMap::new(),
            ioc_json,
            ioc_stamp,
            ioc_failed_stamp: None,
            object_store_sync: None,
        }
    }

    /// Create a reloader backed by a shared Multi-VM [`crate::storage::object_store::ObjectStore`]
    /// syncing `enrichment_feeds/pointer.json` -> `cache_dir` before hot-swapping `enricher`.
    pub fn with_object_store(
        enricher: Arc<IngestEnricher>,
        ipinfo_mmdb: Option<PathBuf>,
        ioc_json: Option<PathBuf>,
        store: Arc<dyn crate::storage::object_store::ObjectStore>,
        cache_dir: PathBuf,
    ) -> Self {
        let mut reloader = Self::new(enricher, ipinfo_mmdb, ioc_json);
        if reloader.feeds_dir.is_none() {
            reloader.feeds_dir = Some(cache_dir.clone());
            reloader.ip_geo_snap = Some(cache_dir.join(BULK_IP_GEO_SNAP_FILENAME));
            let on_disk = reloader.ip_geo_snap.as_deref().and_then(stat_feed_file);
            if reloader.enricher.ip_geo_is_snap() {
                reloader.ip_geo_snap_stamp = on_disk;
            } else {
                reloader.ip_geo_snap_stamp = None;
                reloader.ip_geo_snap_failed_stamp = on_disk;
            }
            if reloader.enricher.ip_context_slot_count() > 0 {
                reloader.ip_context_stamps = scan_ip_context_stamps(&cache_dir);
            }
        }
        reloader.object_store_sync = Some(ObjectStoreFeedSync::new(store, cache_dir));
        reloader
    }

    /// Access the underlying [`IngestEnricher`].
    pub fn enricher(&self) -> &Arc<IngestEnricher> {
        &self.enricher
    }

    /// Last synced object-store `pointer.json` generation (`0` if local-only or not yet synced).
    pub fn pointer_generation(&self) -> u64 {
        self.object_store_sync
            .as_ref()
            .map(ObjectStoreFeedSync::last_generation)
            .unwrap_or(0)
    }

    /// Check optional object store + watched files once; reload & atomically swap any file whose
    /// `(mtime, inode, len)` changed, and clear active feeds when files are removed/expired.
    /// On read/parse failure, logs an error and preserves the previously active live snapshot.
    pub fn poll_once(&mut self) -> FeedReloadOutcome {
        self.poll_once_at(Utc::now().timestamp_millis())
    }

    /// Deterministic clock variant of [`Self::poll_once`] for hard-expiry evaluation & tests (R2-11).
    pub fn poll_once_at(&mut self, now_ms: i64) -> FeedReloadOutcome {
        let mut out = FeedReloadOutcome::default();
        let mut sync_outcome = ObjectStoreSyncOutcome::default();

        if let Some(ref mut sync) = self.object_store_sync {
            match sync.sync_once() {
                Ok(so) => {
                    out.pointer_generation = so.generation;
                    sync_outcome = so;
                }
                Err(err) => {
                    out.pointer_generation = sync.last_generation();
                    let msg = format!("enrichment object-store sync failed: {err:#}");
                    tracing::warn!("{msg}");
                    out.errors.push(msg);
                }
            }
        }

        // 1. `ip_geo` slot: declarative `ip_geo.snap` takes precedence over `ipinfo.mmdb` ONLY
        // when it loads cleanly and is NOT past `hard_expiry`. If `ip_geo.snap` is corrupt,
        // oversize, or expired (at open or while loaded), treat it as removed so single-node
        // file mode falls back cleanly to `ipinfo.mmdb` (P2-15, R2-11).
        let mut ip_geo_snap_active = false;
        let mut ip_geo_snap_just_removed = false;
        if let Some(ref snap_path) = self.ip_geo_snap {
            let cur_snap_stamp = stat_feed_file(snap_path);
            if cur_snap_stamp.is_some() {
                if cur_snap_stamp != self.ip_geo_snap_stamp
                    && cur_snap_stamp != self.ip_geo_snap_failed_stamp
                {
                    match IpinfoSource::open_cidr_snap_with_provenance_at(snap_path, now_ms) {
                        Ok((source, prov)) => {
                            let rev = prov.revision.clone();
                            let t_swap = Instant::now();
                            let gen = self.enricher.hot_swap_ipinfo(source, prov);
                            let swap_us = t_swap.elapsed().as_micros() as u64;
                            self.ip_geo_snap_stamp = cur_snap_stamp;
                            self.ip_geo_snap_failed_stamp = None;
                            ip_geo_snap_active = true;
                            out.ipinfo_reloaded = true;
                            out.ipinfo_swap_us = Some(swap_us);
                            tracing::info!(
                                "hot-reloaded declarative ip_geo.snap {} (rev={rev}, gen={gen}, swap={swap_us}µs)",
                                snap_path.display()
                            );
                        }
                        Err(err) => {
                            self.ip_geo_snap_failed_stamp = cur_snap_stamp;
                            let msg = format!(
                                "declarative ip_geo.snap hot-reload failed for {}: {err:#}",
                                snap_path.display()
                            );
                            tracing::warn!("{msg}");
                            out.errors.push(msg);
                            // Keep previous working snap active ONLY if still valid & not expired;
                            // otherwise retire it and fall back cleanly to `ipinfo.mmdb` (R2-11).
                            if self.ip_geo_snap_stamp.is_some()
                                && self.enricher.ip_geo_is_snap()
                                && !self.enricher.ip_geo_snap_is_expired_at_ms(now_ms)
                            {
                                ip_geo_snap_active = true;
                            } else if self.ip_geo_snap_stamp.is_some()
                                || self.enricher.ip_geo_is_snap()
                            {
                                self.ip_geo_snap_stamp = None;
                                ip_geo_snap_active = false;
                                ip_geo_snap_just_removed = true;
                                self.ipinfo_stamp = None;
                                self.ipinfo_failed_stamp = None;
                            }
                        }
                    }
                } else if self.ip_geo_snap_stamp.is_some() && self.enricher.ip_geo_is_snap() {
                    if self.enricher.ip_geo_snap_is_expired_at_ms(now_ms) {
                        // R2-11: Loaded `ip_geo.snap` has crossed `hard_expiry` — retire it
                        // as removed and force fallback reload of `ipinfo.mmdb` (or clear geo).
                        tracing::warn!(
                            path = %snap_path.display(),
                            "loaded declarative ip_geo.snap passed hard_expiry; retiring override and falling back to ipinfo.mmdb"
                        );
                        self.ip_geo_snap_failed_stamp = cur_snap_stamp;
                        self.ip_geo_snap_stamp = None;
                        ip_geo_snap_active = false;
                        ip_geo_snap_just_removed = true;
                        self.ipinfo_stamp = None;
                        self.ipinfo_failed_stamp = None;
                    } else {
                        ip_geo_snap_active = true;
                    }
                }
            } else if self.ip_geo_snap_stamp.is_some() || self.ip_geo_snap_failed_stamp.is_some() {
                let was_active = self.ip_geo_snap_stamp.is_some();
                self.ip_geo_snap_stamp = None;
                self.ip_geo_snap_failed_stamp = None;
                if was_active {
                    ip_geo_snap_just_removed = true;
                    // Force `ipinfo.mmdb` below to re-load if present on disk!
                    self.ipinfo_stamp = None;
                    self.ipinfo_failed_stamp = None;
                }
            }
        }

        if !ip_geo_snap_active {
            if let Some(ref path) = self.ipinfo_mmdb {
                let cur_stamp = stat_feed_file(path);
                if cur_stamp.is_none() {
                    let should_clear = self.ipinfo_stamp.is_some()
                        || ip_geo_snap_just_removed
                        || (sync_outcome.pointer_found
                            && sync_outcome.ipinfo_absent_in_pointer
                            && sync_outcome.ip_geo_snap_absent_in_pointer
                            && self.enricher.ipinfo_loaded());
                    if should_clear {
                        let t_swap = Instant::now();
                        let gen = self.enricher.clear_ipinfo();
                        let swap_us = t_swap.elapsed().as_micros() as u64;
                        self.ipinfo_stamp = None;
                        self.ipinfo_failed_stamp = None;
                        out.ipinfo_reloaded = true;
                        out.ipinfo_cleared = true;
                        out.ipinfo_swap_us = Some(swap_us);
                        tracing::info!(
                            "cleared IPinfo MMDB from IngestEnricher (removed/expired: {}, gen={gen}, swap={swap_us}µs)",
                            path.display()
                        );
                    }
                } else if cur_stamp != self.ipinfo_stamp && cur_stamp != self.ipinfo_failed_stamp {
                    match IpinfoSource::open_mmdb_readfile_with_provenance(path) {
                        Ok((source, prov)) => {
                            let rev = prov.revision.clone();
                            let t_swap = Instant::now();
                            let gen = self.enricher.hot_swap_ipinfo(source, prov);
                            let swap_us = t_swap.elapsed().as_micros() as u64;
                            self.ipinfo_stamp = cur_stamp;
                            self.ipinfo_failed_stamp = None;
                            out.ipinfo_reloaded = true;
                            out.ipinfo_swap_us = Some(swap_us);
                            tracing::info!(
                                "hot-reloaded IPinfo/GeoLite2 MMDB {} (rev={rev}, gen={gen}, swap={swap_us}µs)",
                                path.display()
                            );
                        }
                        Err(err) => {
                            self.ipinfo_failed_stamp = cur_stamp;
                            let msg = format!(
                                "IPinfo MMDB hot-reload failed for {}: {err:#}",
                                path.display()
                            );
                            tracing::warn!("{msg}");
                            out.errors.push(msg);
                            if ip_geo_snap_just_removed && self.enricher.ip_geo_is_snap() {
                                let t_swap = Instant::now();
                                let _ = self.enricher.clear_ipinfo();
                                out.ipinfo_reloaded = true;
                                out.ipinfo_cleared = true;
                                out.ipinfo_swap_us = Some(t_swap.elapsed().as_micros() as u64);
                            }
                        }
                    }
                }
            } else if ip_geo_snap_just_removed && self.enricher.ipinfo_loaded() {
                let t_swap = Instant::now();
                let gen = self.enricher.clear_ipinfo();
                let swap_us = t_swap.elapsed().as_micros() as u64;
                out.ipinfo_reloaded = true;
                out.ipinfo_cleared = true;
                out.ipinfo_swap_us = Some(swap_us);
                tracing::info!(
                    "cleared declarative ip_geo.snap from IngestEnricher (gen={gen}, swap={swap_us}µs)"
                );
            }
        }

        // 2. Additive `ip_context_<slug>.snap` BulkFeed slots (e.g. Spur) with per-file failed
        // stamps so a corrupt/oversize snap never retry-loops or blocks valid sibling snaps (P2-15).
        if let Some(ref feeds_dir) = self.feeds_dir {
            let cur_ctx_stamps = scan_ip_context_stamps(feeds_dir);
            // Drop failed stamps for removed or modified files.
            self.ip_context_failed_stamps
                .retain(|fname, failed_st| cur_ctx_stamps.get(fname) == Some(failed_st));
            // Effective candidate map excludes files currently pinned in `ip_context_failed_stamps`.
            let needs_reload = cur_ctx_stamps.iter().any(|(fname, st)| {
                self.ip_context_stamps.get(fname) != Some(st)
                    && self.ip_context_failed_stamps.get(fname) != Some(st)
            }) || self
                .ip_context_stamps
                .keys()
                .any(|fname| !cur_ctx_stamps.contains_key(fname));
            if needs_reload {
                if cur_ctx_stamps.is_empty() {
                    let t_swap = Instant::now();
                    let gen = self.enricher.clear_ip_context_slots();
                    let swap_us = t_swap.elapsed().as_micros() as u64;
                    self.ip_context_stamps.clear();
                    self.ip_context_failed_stamps.clear();
                    out.ipinfo_reloaded = true;
                    out.ipinfo_swap_us = Some(swap_us);
                    tracing::info!(
                        "cleared declarative ip_context slots from IngestEnricher (gen={gen}, swap={swap_us}µs)"
                    );
                } else {
                    let (slots, provs, failed) = load_ip_context_slots_from_dir(feeds_dir);
                    let mut next_loaded = BTreeMap::new();
                    for (fname, st) in &cur_ctx_stamps {
                        if !failed.iter().any(|(f, _, _)| f == fname) {
                            next_loaded.insert(fname.clone(), st.clone());
                            self.ip_context_failed_stamps.remove(fname);
                        }
                    }
                    for (fname, st, msg) in failed {
                        self.ip_context_failed_stamps.insert(fname, st);
                        out.errors.push(msg);
                    }
                    let n_slots = slots.len();
                    let t_swap = Instant::now();
                    let gen = self.enricher.hot_swap_ip_context_slots(slots, provs);
                    let swap_us = t_swap.elapsed().as_micros() as u64;
                    self.ip_context_stamps = next_loaded;
                    out.ipinfo_reloaded = true;
                    out.ipinfo_swap_us = Some(swap_us);
                    tracing::info!(
                        "hot-reloaded {n_slots} declarative ip_context slot(s) from {} (gen={gen}, swap={swap_us}µs)",
                        feeds_dir.display()
                    );
                }
            }
        }

        if let Some(ref path) = self.ioc_json {
            let cur_stamp = stat_feed_file(path);
            if cur_stamp.is_none() {
                let should_clear = self.ioc_stamp.is_some()
                    || (sync_outcome.pointer_found
                        && sync_outcome.ioc_absent_in_pointer
                        && self.enricher.ioc_count() > 0);
                if should_clear {
                    let t_swap = Instant::now();
                    let gen = self.enricher.clear_iocs();
                    let swap_us = t_swap.elapsed().as_micros() as u64;
                    self.ioc_stamp = None;
                    self.ioc_failed_stamp = None;
                    out.ioc_reloaded = true;
                    out.ioc_cleared = true;
                    out.ioc_swap_us = Some(swap_us);
                    tracing::info!(
                        "cleared IOC feed from IngestEnricher (removed/expired: {}, gen={gen}, swap={swap_us}µs)",
                        path.display()
                    );
                }
            } else if cur_stamp != self.ioc_stamp && cur_stamp != self.ioc_failed_stamp {
                match load_ioc_json_file(path) {
                    Ok((matcher, prov)) => {
                        let n_iocs = matcher.len();
                        let rev = prov
                            .first()
                            .map(|p| p.revision.clone())
                            .unwrap_or_default();
                        let t_swap = Instant::now();
                        let gen = self.enricher.hot_swap_ioc(matcher, prov);
                        let swap_us = t_swap.elapsed().as_micros() as u64;
                        self.ioc_stamp = cur_stamp;
                        self.ioc_failed_stamp = None;
                        out.ioc_reloaded = true;
                        out.ioc_swap_us = Some(swap_us);
                        tracing::info!(
                            "hot-reloaded IOC JSON {} (indicators={n_iocs}, rev={rev}, gen={gen}, swap={swap_us}µs)",
                            path.display()
                        );
                    }
                    Err(err) => {
                        self.ioc_failed_stamp = cur_stamp;
                        let msg = format!("IOC JSON hot-reload failed for {}: {err:#}", path.display());
                        tracing::warn!("{msg}");
                        out.errors.push(msg);
                    }
                }
            }
        }

        out
    }
}

fn scan_ip_context_stamps(dir: &Path) -> BTreeMap<String, FeedFileStamp> {
    let mut out = BTreeMap::new();
    let Ok(rd) = std::fs::read_dir(dir) else {
        return out;
    };
    for entry in rd.flatten() {
        let Ok(fname) = entry.file_name().into_string() else {
            continue;
        };
        if !is_safe_bulk_ip_context_filename(&fname) {
            continue;
        }
        if let Some(stamp) = stat_feed_file(&entry.path()) {
            out.insert(fname, stamp);
        }
    }
    out
}

/// Handle to a background mtime/inode + optional object-store enrichment feed watcher thread.
pub struct EnrichmentFeedWatcherHandle {
    stop_tx: Option<mpsc::Sender<()>>,
    join: Option<std::thread::JoinHandle<()>>,
    reloader: Arc<std::sync::Mutex<EnrichmentFeedReloader>>,
    ipinfo_reloads: Arc<AtomicU64>,
    ioc_reloads: Arc<AtomicU64>,
    reload_errors: Arc<AtomicU64>,
    last_swap_us: Arc<AtomicU64>,
}

impl EnrichmentFeedWatcherHandle {
    pub fn ipinfo_reloads(&self) -> u64 {
        self.ipinfo_reloads.load(Ordering::Relaxed)
    }

    pub fn ioc_reloads(&self) -> u64 {
        self.ioc_reloads.load(Ordering::Relaxed)
    }

    pub fn reload_errors(&self) -> u64 {
        self.reload_errors.load(Ordering::Relaxed)
    }

    pub fn last_swap_us(&self) -> u64 {
        self.last_swap_us.load(Ordering::Relaxed)
    }

    /// Trigger an immediate object-store sync + local hot-reload (used by
    /// `POST /internal/enrichment/reload`), serialized cleanly with the background poll loop.
    pub fn trigger_reload_now(&self) -> FeedReloadOutcome {
        run_reloader_once(
            &self.reloader,
            &self.ipinfo_reloads,
            &self.ioc_reloads,
            &self.reload_errors,
            &self.last_swap_us,
        )
    }

    /// Build a thread-safe closure invoking [`Self::trigger_reload_now`] and returning a JSON
    /// payload `{ reloaded, ipinfo_loaded, ioc_count, generation, pointer_generation, errors }`
    /// suitable for `IngestServerConfig::enrichment_reload_handler`.
    pub fn reload_http_handler(&self) -> Arc<dyn Fn() -> serde_json::Value + Send + Sync> {
        let reloader = Arc::clone(&self.reloader);
        let ip_c = Arc::clone(&self.ipinfo_reloads);
        let ioc_c = Arc::clone(&self.ioc_reloads);
        let err_c = Arc::clone(&self.reload_errors);
        let swap_c = Arc::clone(&self.last_swap_us);
        Arc::new(move || {
            let outcome = run_reloader_once(&reloader, &ip_c, &ioc_c, &err_c, &swap_c);
            let (ipinfo_loaded, ioc_count, generation, pointer_generation) = {
                let guard = reloader.lock().unwrap_or_else(|e| e.into_inner());
                let enr = guard.enricher();
                (
                    enr.ipinfo_loaded(),
                    enr.ioc_count(),
                    enr.generation(),
                    guard.pointer_generation(),
                )
            };
            serde_json::json!({
                "reloaded": outcome.ipinfo_reloaded || outcome.ioc_reloaded,
                "ipinfo_loaded": ipinfo_loaded,
                "ioc_count": ioc_count,
                "generation": generation,
                "pointer_generation": pointer_generation,
                "ipinfo_cleared": outcome.ipinfo_cleared,
                "ioc_cleared": outcome.ioc_cleared,
                "errors": outcome.errors,
            })
        })
    }

    /// Gracefully wake and join the background feed watcher thread.
    pub fn shutdown(mut self) {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
        if let Some(jh) = self.join.take() {
            let _ = jh.join();
        }
    }
}

impl Drop for EnrichmentFeedWatcherHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
        if let Some(jh) = self.join.take() {
            let _ = jh.join();
        }
    }
}

fn run_reloader_once(
    reloader: &std::sync::Mutex<EnrichmentFeedReloader>,
    ip_c: &AtomicU64,
    ioc_c: &AtomicU64,
    err_c: &AtomicU64,
    swap_c: &AtomicU64,
) -> FeedReloadOutcome {
    let outcome = {
        let mut guard = reloader.lock().unwrap_or_else(|e| e.into_inner());
        guard.poll_once()
    };
    if outcome.ipinfo_reloaded {
        ip_c.fetch_add(1, Ordering::Relaxed);
        if let Some(us) = outcome.ipinfo_swap_us {
            swap_c.store(us, Ordering::Relaxed);
        }
    }
    if outcome.ioc_reloaded {
        ioc_c.fetch_add(1, Ordering::Relaxed);
        if let Some(us) = outcome.ioc_swap_us {
            swap_c.store(us, Ordering::Relaxed);
        }
    }
    if !outcome.errors.is_empty() {
        err_c.fetch_add(outcome.errors.len() as u64, Ordering::Relaxed);
    }
    outcome
}

/// Spawn a lightweight background thread polling an already-constructed [`EnrichmentFeedReloader`]
/// (supporting both local mtime/inode watching and Multi-VM GCS/S3 object-store syncing).
pub fn spawn_enrichment_feed_watcher_from_reloader(
    reloader: EnrichmentFeedReloader,
    poll_interval: Duration,
) -> anyhow::Result<EnrichmentFeedWatcherHandle> {
    let reloader = Arc::new(std::sync::Mutex::new(reloader));
    let interval = poll_interval.max(Duration::from_millis(25));
    let (stop_tx, stop_rx) = mpsc::channel::<()>();
    let ipinfo_reloads = Arc::new(AtomicU64::new(0));
    let ioc_reloads = Arc::new(AtomicU64::new(0));
    let reload_errors = Arc::new(AtomicU64::new(0));
    let last_swap_us = Arc::new(AtomicU64::new(0));

    let reloader_bg = Arc::clone(&reloader);
    let ip_c = Arc::clone(&ipinfo_reloads);
    let ioc_c = Arc::clone(&ioc_reloads);
    let err_c = Arc::clone(&reload_errors);
    let swap_c = Arc::clone(&last_swap_us);

    let join = std::thread::Builder::new()
        .name("enrich-feed-watcher".into())
        .spawn(move || {
            loop {
                match stop_rx.recv_timeout(interval) {
                    Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        let _ = run_reloader_once(&reloader_bg, &ip_c, &ioc_c, &err_c, &swap_c);
                    }
                }
            }
        })
        .context("spawn enrichment feed watcher thread")?;

    Ok(EnrichmentFeedWatcherHandle {
        stop_tx: Some(stop_tx),
        join: Some(join),
        reloader,
        ipinfo_reloads,
        ioc_reloads,
        reload_errors,
        last_swap_us,
    })
}

/// Spawn a lightweight background thread polling `ipinfo_mmdb` and/or `ioc_json` for atomic
/// rename replacements and hot-swapping them into `enricher` in `< 1 ms`.
pub fn spawn_enrichment_feed_watcher(
    enricher: Arc<IngestEnricher>,
    ipinfo_mmdb: Option<PathBuf>,
    ioc_json: Option<PathBuf>,
    poll_interval: Duration,
) -> anyhow::Result<EnrichmentFeedWatcherHandle> {
    let reloader = EnrichmentFeedReloader::new(enricher, ipinfo_mmdb, ioc_json);
    spawn_enrichment_feed_watcher_from_reloader(reloader, poll_interval)
}

// -----------------------------------------------------------------------------
// Round 4b: Stateless Decoupled Out-of-Band `PrevalenceBuilder` + Ingest Stamping
// (Exact small-set <= 16 hosts -> Compact 64-register 6-bit HyperLogLog 48 B!)
// -----------------------------------------------------------------------------

/// Exact distinct-host tracking limit before transitioning to 48-byte HLL64.
/// Security detections care about exact rarity (`1..=16` hosts: novel/rare/uncommon);
/// noisy CDN IPs & common OS binaries stay O(1) RAM (`48 B`)!
pub const PREVALENCE_EXACT_LIMIT: usize = 16;

/// Default hard upper bound on unique `(tenant_id, kind, value)` entities retained in
/// [`PrevalenceBuilder`] so multi-million-row bursts / high-cardinality IP scans cannot grow
/// `MALLOC_SMALL` heap unboundedly.
pub const DEFAULT_PREVALENCE_MAX_ENTITIES: usize = 500_000;

/// Optional environment variable overriding the [`PrevalenceBuilder`] entity cap
/// (`NANO_PREVALENCE_MAX_ENTITIES`, clamped `1_000..=5_000_000`).
pub const PREVALENCE_MAX_ENTITIES_ENV: &str = "NANO_PREVALENCE_MAX_ENTITIES";

/// Resolve the default [`PrevalenceBuilder`] entity cap: honors `NANO_PREVALENCE_MAX_ENTITIES`
/// when set, otherwise auto-scales smoothly via `nano_budget::RuntimeResourceBudget::detect()`.
pub fn configured_prevalence_max_entities() -> usize {
    if let Ok(raw) = std::env::var(PREVALENCE_MAX_ENTITIES_ENV) {
        if let Ok(n) = raw.trim().parse::<usize>() {
            return n.clamp(1_000, 5_000_000);
        }
    }
    nano_budget::RuntimeResourceBudget::detect().prevalence_max_entities()
}

/// Compact 64-register 6-bit HyperLogLog sketch (`64 * 6 = 384 bits = 48 bytes` exact!).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hll64 {
    regs: [u8; 48],
}

impl Default for Hll64 {
    fn default() -> Self {
        Self { regs: [0u8; 48] }
    }
}

impl Hll64 {
    pub const REGISTER_COUNT: usize = 64;
    /// Exact Flajolet et al. bias correction constant `alpha_64` for `m = 64`.
    const ALPHA_64: f64 = 0.709;

    #[inline]
    pub fn get_register(&self, idx: usize) -> u8 {
        debug_assert!(idx < Self::REGISTER_COUNT);
        let bit = idx * 6;
        let byte = bit >> 3;
        let shift = bit & 7;
        let lo = self.regs[byte] as u16;
        let hi = if shift > 2 {
            self.regs[byte + 1] as u16
        } else {
            0
        };
        (((lo | (hi << 8)) >> shift) & 0x3F) as u8
    }

    #[inline]
    fn set_register(&mut self, idx: usize, val: u8) {
        debug_assert!(idx < Self::REGISTER_COUNT);
        let v = (val & 0x3F) as u16;
        let bit = idx * 6;
        let byte = bit >> 3;
        let shift = bit & 7;
        let mask = !(0x3Fu16 << shift);
        let lo = self.regs[byte] as u16;
        let hi = if shift > 2 {
            self.regs[byte + 1] as u16
        } else {
            0
        };
        let combined = ((lo | (hi << 8)) & mask) | (v << shift);
        self.regs[byte] = (combined & 0xFF) as u8;
        if shift > 2 {
            self.regs[byte + 1] = ((combined >> 8) & 0xFF) as u8;
        }
    }

    /// Insert a 64-bit `host_hash` into the HLL64 sketch (applying SplitMix64 mixing so even
    /// sequential synthetic host IDs achieve uniform bit distribution).
    #[inline]
    pub fn insert(&mut self, host_hash: u64) {
        let h = splitmix64(host_hash);
        let idx = (h >> 58) as usize; // top 6 bits -> 0..64
        let rem = h & ((1u64 << 58) - 1);
        // Leading zeros within the remaining 58 bits + 1 => range 1..=59 (fits in 6 bits!)
        let rho = ((rem.leading_zeros() - 6) + 1).min(63) as u8;
        if rho > self.get_register(idx) {
            self.set_register(idx, rho);
        }
    }

    /// Estimate distinct host cardinality using Flajolet HyperLogLog + LinearCounting small-range
    /// correction.
    pub fn estimate(&self) -> u32 {
        let m = Self::REGISTER_COUNT as f64;
        let mut sum = 0.0f64;
        let mut zeros = 0u32;
        for i in 0..Self::REGISTER_COUNT {
            let r = self.get_register(i);
            if r == 0 {
                zeros += 1;
            }
            sum += f64::from_bits((1023u64 - r as u64) << 52); // exact 2.0^(-r)
        }
        let mut est = Self::ALPHA_64 * m * m / sum;
        if est <= 2.5 * m && zeros > 0 {
            est = m * (m / zeros as f64).ln();
        }
        est.round().max(1.0) as u32
    }

    /// Merge another `Hll64` into `self` by taking per-register bitwise max (exact HLL union).
    pub fn merge(&mut self, other: &Self) {
        for i in 0..Self::REGISTER_COUNT {
            let a = self.get_register(i);
            let b = other.get_register(i);
            if b > a {
                self.set_register(i, b);
            }
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.regs.iter().all(|&b| b == 0)
    }
}

#[inline]
fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

/// Domain-separated seed for synthesizing deterministic placeholder host hashes when restoring
/// exact (`<= 16` hosts) entries from a persisted [`PrevalenceSnapshot`] (`W10-P1-4`).
const PREVALENCE_RESTORE_SEED: u64 = 0x5052_4556_5253_5431; // "PREVRST1"

fn restored_seed_host_hash(
    tenant: &str,
    kind: PrevalenceEntityKind,
    val: &str,
    idx: u32,
) -> u64 {
    let kind_byte: u8 = kind.hash_tag();
    let mut buf = Vec::with_capacity(tenant.len() + val.len() + 7);
    buf.extend_from_slice(tenant.as_bytes());
    buf.push(0);
    buf.push(kind_byte);
    buf.extend_from_slice(val.as_bytes());
    buf.push(0);
    buf.extend_from_slice(&idx.to_le_bytes());
    xxh3_64_with_seed(&buf, PREVALENCE_RESTORE_SEED)
}

/// Compact per-day distinct-host sketch:
/// - `Inline`: up to 5 distinct hosts stored inline inside the enum's 48-byte HLL slot (**0 heap allocations!**)
/// - `Exact`: 6..=16 distinct hosts in a tiny `Vec<u64>`
/// - `Approx`: 48-byte 64-register HyperLogLog (`> 16` hosts, O(1) RAM) with optional `restored_base`
///   preserving O(1) restored cardinality across compactor restarts (`W10-P1-4`).
#[derive(Debug, Clone)]
enum HostSketch {
    Inline { len: u8, hosts: [u64; 5] },
    Exact(Vec<u64>),
    Approx { hll: Hll64, restored_base: u32 },
}

impl HostSketch {
    #[inline]
    fn new_with(host_hash: u64) -> Self {
        Self::Inline {
            len: 1,
            hosts: [host_hash, 0, 0, 0, 0],
        }
    }

    fn from_restored(
        tenant: &str,
        kind: PrevalenceEntityKind,
        val: &str,
        host_count: u32,
        is_exact: bool,
    ) -> Self {
        let count = host_count.max(1);
        if is_exact && count <= PREVALENCE_EXACT_LIMIT as u32 {
            let mut sketch = Self::new_with(restored_seed_host_hash(tenant, kind, val, 0));
            for idx in 1..count {
                sketch.insert(restored_seed_host_hash(tenant, kind, val, idx));
            }
            sketch
        } else {
            Self::Approx {
                hll: Hll64::default(),
                restored_base: count,
            }
        }
    }

    fn insert(&mut self, host_hash: u64) {
        match self {
            Self::Inline { len, hosts } => {
                let n = *len as usize;
                if hosts[..n].contains(&host_hash) {
                    return;
                }
                if n < hosts.len() {
                    hosts[n] = host_hash;
                    *len += 1;
                } else {
                    let mut set = Vec::with_capacity(8);
                    set.extend_from_slice(&hosts[..n]);
                    set.push(host_hash);
                    *self = Self::Exact(set);
                }
            }
            Self::Exact(set) => {
                if set.contains(&host_hash) {
                    return;
                }
                if set.len() < PREVALENCE_EXACT_LIMIT {
                    set.push(host_hash);
                } else {
                    let mut hll = Hll64::default();
                    for &h in set.iter() {
                        hll.insert(h);
                    }
                    hll.insert(host_hash);
                    *self = Self::Approx {
                        hll,
                        restored_base: 0,
                    };
                }
            }
            Self::Approx { hll, .. } => hll.insert(host_hash),
        }
    }

    /// Merge another daily bucket's `HostSketch` into `self` (preserving exactness up to
    /// `PREVALENCE_EXACT_LIMIT` and taking register-wise max on `Hll64`!).
    fn merge(&mut self, other: &Self) {
        match (self, other) {
            (this, Self::Inline { len, hosts }) => {
                for &h in &hosts[..(*len as usize)] {
                    this.insert(h);
                }
            }
            (this, Self::Exact(other_set)) => {
                for &h in other_set {
                    this.insert(h);
                }
            }
            (
                Self::Approx {
                    hll: a,
                    restored_base: rb_a,
                },
                Self::Approx {
                    hll: b,
                    restored_base: rb_b,
                },
            ) => {
                a.merge(b);
                *rb_a = (*rb_a).max(*rb_b);
            }
            (
                this @ Self::Inline { .. },
                Self::Approx {
                    hll: b,
                    restored_base,
                },
            ) => {
                let mut merged = b.clone();
                if let Self::Inline { len, hosts } = this {
                    for &h in &hosts[..(*len as usize)] {
                        merged.insert(h);
                    }
                }
                *this = Self::Approx {
                    hll: merged,
                    restored_base: *restored_base,
                };
            }
            (
                this @ Self::Exact(_),
                Self::Approx {
                    hll: b,
                    restored_base,
                },
            ) => {
                let mut merged = b.clone();
                if let Self::Exact(cur_set) = this {
                    for &h in cur_set.iter() {
                        merged.insert(h);
                    }
                }
                *this = Self::Approx {
                    hll: merged,
                    restored_base: *restored_base,
                };
            }
        }
    }

    #[inline]
    fn count_and_exact(&self) -> (u32, bool) {
        match self {
            Self::Inline { len, .. } => (*len as u32, true),
            Self::Exact(set) => (set.len() as u32, true),
            Self::Approx { hll, restored_base } => {
                if *restored_base > 0 {
                    let added = if hll.is_empty() { 0 } else { hll.estimate() };
                    (restored_base.saturating_add(added), false)
                } else {
                    (hll.estimate().max((PREVALENCE_EXACT_LIMIT + 1) as u32), false)
                }
            }
        }
    }

    fn to_spill(&self) -> PrevalenceSpillHostSketch {
        match self {
            Self::Inline { len, hosts } => {
                PrevalenceSpillHostSketch::Exact(hosts[..(*len as usize)].to_vec())
            }
            Self::Exact(set) => PrevalenceSpillHostSketch::Exact(set.clone()),
            Self::Approx { hll, restored_base } => PrevalenceSpillHostSketch::Hll {
                regs: hll.regs,
                restored_base: *restored_base,
            },
        }
    }
}

#[derive(Debug, Clone)]
struct DayBucket {
    hosts: HostSketch,
    first_seen_ms: i64,
    last_seen_ms: i64,
    event_count: u64,
}

/// Compact day-bucket container replacing per-entity `BTreeMap<i32, DayBucket>` (~1 KiB leaf node
/// per entity in `MALLOC_SMALL`!) with an inline single-day variant (**0 heap allocations** for
/// the >95% of entities observed on one UTC day, falling back to a small sorted `Vec` for multi-day!).
#[derive(Debug, Clone, Default)]
enum DayBuckets {
    #[default]
    Empty,
    One(i32, DayBucket),
    Many(Vec<(i32, DayBucket)>),
}

impl DayBuckets {
    fn insert_obs(&mut self, day: i32, host_hash: u64, event_time_ms: i64, add_count: u64) {
        match self {
            Self::Empty => {
                *self = Self::One(
                    day,
                    DayBucket {
                        hosts: HostSketch::new_with(host_hash),
                        first_seen_ms: event_time_ms,
                        last_seen_ms: event_time_ms,
                        event_count: add_count,
                    },
                );
            }
            Self::One(existing_day, bucket) => {
                if *existing_day == day {
                    bucket.hosts.insert(host_hash);
                    if event_time_ms < bucket.first_seen_ms {
                        bucket.first_seen_ms = event_time_ms;
                    }
                    if event_time_ms > bucket.last_seen_ms {
                        bucket.last_seen_ms = event_time_ms;
                    }
                    bucket.event_count = bucket.event_count.saturating_add(add_count);
                } else {
                    let prev = std::mem::replace(self, Self::Empty);
                    if let Self::One(prev_day, prev_bucket) = prev {
                        let new_bucket = DayBucket {
                            hosts: HostSketch::new_with(host_hash),
                            first_seen_ms: event_time_ms,
                            last_seen_ms: event_time_ms,
                            event_count: add_count,
                        };
                        let pair = if prev_day < day {
                            vec![(prev_day, prev_bucket), (day, new_bucket)]
                        } else {
                            vec![(day, new_bucket), (prev_day, prev_bucket)]
                        };
                        *self = Self::Many(pair);
                    }
                }
            }
            Self::Many(list) => match list.binary_search_by_key(&day, |(d, _)| *d) {
                Ok(idx) => {
                    let bucket = &mut list[idx].1;
                    bucket.hosts.insert(host_hash);
                    if event_time_ms < bucket.first_seen_ms {
                        bucket.first_seen_ms = event_time_ms;
                    }
                    if event_time_ms > bucket.last_seen_ms {
                        bucket.last_seen_ms = event_time_ms;
                    }
                    bucket.event_count = bucket.event_count.saturating_add(add_count);
                }
                Err(idx) => {
                    list.insert(
                        idx,
                        (
                            day,
                            DayBucket {
                                hosts: HostSketch::new_with(host_hash),
                                first_seen_ms: event_time_ms,
                                last_seen_ms: event_time_ms,
                                event_count: add_count,
                            },
                        ),
                    );
                }
            },
        }
    }

    fn merge_bucket(&mut self, day: i32, new_bucket: DayBucket) {
        match self {
            Self::Empty => {
                *self = Self::One(day, new_bucket);
            }
            Self::One(existing_day, bucket) => {
                if *existing_day == day {
                    bucket.hosts.merge(&new_bucket.hosts);
                    if new_bucket.first_seen_ms < bucket.first_seen_ms {
                        bucket.first_seen_ms = new_bucket.first_seen_ms;
                    }
                    if new_bucket.last_seen_ms > bucket.last_seen_ms {
                        bucket.last_seen_ms = new_bucket.last_seen_ms;
                    }
                    bucket.event_count = bucket.event_count.saturating_add(new_bucket.event_count);
                } else {
                    let prev = std::mem::replace(self, Self::Empty);
                    if let Self::One(prev_day, prev_bucket) = prev {
                        let pair = if prev_day < day {
                            vec![(prev_day, prev_bucket), (day, new_bucket)]
                        } else {
                            vec![(day, new_bucket), (prev_day, prev_bucket)]
                        };
                        *self = Self::Many(pair);
                    }
                }
            }
            Self::Many(list) => match list.binary_search_by_key(&day, |(d, _)| *d) {
                Ok(idx) => {
                    let bucket = &mut list[idx].1;
                    bucket.hosts.merge(&new_bucket.hosts);
                    if new_bucket.first_seen_ms < bucket.first_seen_ms {
                        bucket.first_seen_ms = new_bucket.first_seen_ms;
                    }
                    if new_bucket.last_seen_ms > bucket.last_seen_ms {
                        bucket.last_seen_ms = new_bucket.last_seen_ms;
                    }
                    bucket.event_count = bucket.event_count.saturating_add(new_bucket.event_count);
                }
                Err(idx) => {
                    list.insert(idx, (day, new_bucket));
                }
            },
        }
    }

    fn retain_since(&mut self, cutoff_ms: i64) -> bool {
        match self {
            Self::Empty => false,
            Self::One(_, b) => {
                if b.last_seen_ms >= cutoff_ms {
                    true
                } else {
                    *self = Self::Empty;
                    false
                }
            }
            Self::Many(list) => {
                list.retain(|(_, b)| b.last_seen_ms >= cutoff_ms);
                if list.is_empty() {
                    *self = Self::Empty;
                    false
                } else if list.len() == 1 {
                    let (d, b) = list.pop().unwrap();
                    *self = Self::One(d, b);
                    true
                } else {
                    list.shrink_to_fit();
                    true
                }
            }
        }
    }

    fn eviction_rank(&self) -> (u8, i64) {
        match self {
            Self::Empty => (0, i64::MIN),
            Self::One(_, b) => {
                let tier = if b.event_count <= 1 && b.hosts.count_and_exact().0 <= 1 {
                    0
                } else {
                    1
                };
                (tier, b.last_seen_ms)
            }
            Self::Many(list) => {
                let max_ts = list
                    .iter()
                    .map(|(_, b)| b.last_seen_ms)
                    .max()
                    .unwrap_or(i64::MIN);
                (2, max_ts)
            }
        }
    }

    fn shrink_to_fit(&mut self) {
        if let Self::Many(list) = self {
            list.shrink_to_fit();
        }
    }

    fn to_prevalence_record(&self) -> Option<PrevalenceRecord> {
        match self {
            Self::Empty => None,
            Self::One(_, b) => {
                let (host_count, is_exact) = b.hosts.count_and_exact();
                Some(PrevalenceRecord {
                    host_count,
                    is_exact,
                    first_seen_ms: b.first_seen_ms,
                    last_seen_ms: b.last_seen_ms,
                    event_count: b.event_count,
                })
            }
            Self::Many(list) => {
                let mut iter = list.iter().map(|(_, b)| b);
                let first = iter.next()?;
                let mut merged_hosts = first.hosts.clone();
                let mut first_seen = first.first_seen_ms;
                let mut last_seen = first.last_seen_ms;
                let mut total_events = first.event_count;
                for b in iter {
                    merged_hosts.merge(&b.hosts);
                    if b.first_seen_ms < first_seen {
                        first_seen = b.first_seen_ms;
                    }
                    if b.last_seen_ms > last_seen {
                        last_seen = b.last_seen_ms;
                    }
                    total_events = total_events.saturating_add(b.event_count);
                }
                let (host_count, is_exact) = merged_hosts.count_and_exact();
                Some(PrevalenceRecord {
                    host_count,
                    is_exact,
                    first_seen_ms: first_seen,
                    last_seen_ms: last_seen,
                    event_count: total_events,
                })
            }
        }
    }

    fn to_spill_days(&self) -> Vec<PrevalenceSpillDayBucket> {
        let one = |day: i32, b: &DayBucket| {
            let first_ms = b.first_seen_ms.min(b.last_seen_ms);
            let last_ms = b.first_seen_ms.max(b.last_seen_ms);
            PrevalenceSpillDayBucket {
                day,
                first_seen_secs: ms_to_clamped_u32_secs(first_ms),
                last_seen_secs: ms_to_clamped_u32_secs(last_ms),
                event_count: u32::try_from(b.event_count).unwrap_or(u32::MAX),
                hosts: b.hosts.to_spill(),
            }
        };
        match self {
            Self::Empty => Vec::new(),
            Self::One(d, b) => vec![one(*d, b)],
            Self::Many(list) => list.iter().map(|(d, b)| one(*d, b)).collect(),
        }
    }
}

#[derive(Debug, Clone, Default)]
struct BuilderEntry {
    /// Compact per-UTC-day sliding-window buckets so expired days cleanly decay old hosts out
    /// of the fleet cardinality sketch without SlateDB, restamp, or per-entity `BTreeMap` heap bloat!
    day_buckets: DayBuckets,
}

const MS_PER_DAY: i64 = 86_400_000;

#[inline]
fn ms_to_clamped_u32_secs(ms: i64) -> u32 {
    (ms / 1_000).clamp(0, u32::MAX as i64) as u32
}

fn to_spill_record(
    tenant: &str,
    kind: PrevalenceEntityKind,
    val: &str,
    entry: &BuilderEntry,
) -> Option<PrevalenceSpillRecord> {
    let days = entry.day_buckets.to_spill_days();
    if days.is_empty() {
        return None;
    }
    Some(PrevalenceSpillRecord {
        key_hash: prevalence_disk_key_hash(tenant, kind, val),
        kind,
        days,
    })
}

/// Decoupled out-of-band prevalence rollup builder (runs completely outside the ingest hot path;
/// zero SlateDB, zero restamp, zero ingest blocking even if the publisher crashes!).
///
/// Keyed strictly by `(tenant_id, entity_kind, normalized_value)` with compact inline daily
/// sliding buckets so:
/// - Tenants NEVER leak entity prevalence across tenant boundaries (fail-closed!).
/// - `evict_expired(now_ms)` drops aged day buckets so host counts decay accurately over `window_days`.
/// - Rare entities (`<= 16` hosts) remain exact (`is_exact = true`, zero heap alloc for `<= 5` hosts)
///   while common entities stay O(1) RAM via 48-byte `Hll64` register-max merges (`is_exact = false`).
/// - Bounded `max_entities` cap (default `500,000`) with work-conserving per-kind RAM quotas and
///   optional lossless `.psr` disk spill prevents unbounded heap growth without losing cold keys.
#[derive(Debug, Clone)]
pub struct PrevalenceBuilder {
    window_days: u16,
    max_entities: usize,
    max_seen_event_ms: i64,
    entries: HashMap<(String, PrevalenceEntityKind, String), BuilderEntry>,
    spill_sink: Option<Arc<dyn PrevalenceSpillSink>>,
    spilled_entities_total: u64,
}

impl PrevalenceBuilder {
    pub fn new(window_days: u16) -> Self {
        Self {
            window_days: window_days.max(1),
            max_entities: configured_prevalence_max_entities(),
            max_seen_event_ms: i64::MIN,
            entries: HashMap::new(),
            spill_sink: None,
            spilled_entities_total: 0,
        }
    }

    /// Override the hard entity cardinality cap (default [`DEFAULT_PREVALENCE_MAX_ENTITIES`]).
    pub fn with_max_entities(mut self, max_entities: usize) -> Self {
        self.max_entities = max_entities.max(1);
        self
    }

    /// Attach a lossless disk spill sink so evicted cold batches persist as `.psr` runs instead
    /// of being discarded when hot RAM reaches `max_entities`.
    pub fn with_spill_sink(mut self, sink: Arc<dyn PrevalenceSpillSink>) -> Self {
        self.spill_sink = Some(sink);
        self
    }

    /// Replace or clear the lossless disk spill sink in-place.
    pub fn set_spill_sink(&mut self, sink: Option<Arc<dyn PrevalenceSpillSink>>) {
        self.spill_sink = sink;
    }

    /// Cumulative number of evicted entities successfully flushed to the configured spill sink.
    pub fn spilled_entities_total(&self) -> u64 {
        self.spilled_entities_total
    }

    /// Current hot-RAM entity counts broken down by [`PrevalenceEntityKind::wire_tag`].
    pub fn per_kind_counts(&self) -> [usize; PrevalenceEntityKind::COUNT] {
        let mut counts = [0usize; PrevalenceEntityKind::COUNT];
        for (_, kind, _) in self.entries.keys() {
            counts[kind.wire_tag() as usize] += 1;
        }
        counts
    }

    /// Export all current hot-RAM entries as lossless [`PrevalenceSpillRecord`]s so the compactor
    /// can merge hot RAM state with external `.psr` spill runs into a `.prev` disk index.
    pub fn export_spill_records(&self) -> Vec<PrevalenceSpillRecord> {
        let mut out = Vec::with_capacity(self.entries.len());
        for ((tenant, kind, val), entry) in &self.entries {
            if let Some(rec) = to_spill_record(tenant, *kind, val, entry) {
                out.push(rec);
            }
        }
        out
    }

    pub fn max_entities(&self) -> usize {
        self.max_entities
    }

    /// Highest `event_time_ms` folded so far (`None` if empty / never folded).
    pub fn max_seen_event_ms(&self) -> Option<i64> {
        if self.max_seen_event_ms == i64::MIN {
            None
        } else {
            Some(self.max_seen_event_ms)
        }
    }

    /// Evict daily buckets older than `window_days` relative to the highest observed event
    /// timestamp watermark (safe for both real-time streams and historical replay/tests!).
    /// Remove every entity for which `keep(tenant_id, kind, normalized_value)` is false
    /// (GDPR erasure, R2 B2). Returns the number of entities removed.
    pub fn retain_entities<F>(&mut self, mut keep: F) -> usize
    where
        F: FnMut(&str, PrevalenceEntityKind, &str) -> bool,
    {
        let before = self.entries.len();
        self.entries.retain(|(t, k, v), _| keep(t, *k, v));
        before - self.entries.len()
    }

    pub fn evict_expired_watermark(&mut self) -> usize {
        match self.max_seen_event_ms() {
            Some(wm) => self.evict_expired(wm),
            None => 0,
        }
    }

    pub fn window_days(&self) -> u16 {
        self.window_days
    }

    /// Update the builder's sliding-window length (clamped `>= 1`).
    pub fn set_window_days(&mut self, window_days: u16) {
        self.window_days = window_days.max(1);
    }

    /// Clamp any future-skewed `max_seen_event_ms` watermark down to `max_ms` so a corrupt future
    /// timestamp in persisted state cannot evict valid historical buckets.
    pub fn clamp_max_seen_event_ms(&mut self, max_ms: i64) {
        if self.max_seen_event_ms != i64::MIN && self.max_seen_event_ms > max_ms {
            self.max_seen_event_ms = max_ms;
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns `true` when `(tenant_id, kind, normalized_value)` is currently tracked by this
    /// bounded builder (so companion attribution maps never retain evicted entities).
    pub fn contains_entity_key(&self, key: &(String, PrevalenceEntityKind, String)) -> bool {
        self.entries.contains_key(key)
    }

    /// Shrink internal hash table and multi-day vectors to release post-burst heap slack.
    pub fn shrink_to_fit(&mut self) {
        for entry in self.entries.values_mut() {
            entry.day_buckets.shrink_to_fit();
        }
        self.entries.shrink_to_fit();
    }

    /// Evict the coldest `target` entries using work-conserving per-kind RAM quota protection
    /// (so high-cardinality `FileHash` / `WebSrcIp` floods never starve low-cardinality high-signal
    /// kinds) and flush evicted batches losslessly to `self.spill_sink` when configured.
    fn evict_coldest(&mut self, target: usize) -> usize {
        if target == 0 || self.entries.is_empty() {
            return 0;
        }
        let to_remove = target.min(self.entries.len());

        // 1. Per-kind counts & fair RAM quotas (`(max_entities * ram_quota_weight / 100).max(1)`).
        let counts = self.per_kind_counts();
        let mut quotas = [1usize; PrevalenceEntityKind::COUNT];
        for kind in PrevalenceEntityKind::ALL {
            quotas[kind.wire_tag() as usize] =
                (self.max_entities.saturating_mul(kind.ram_quota_weight()) / 100).max(1);
        }

        // 2. Work-conserving quota eviction budget:
        //    Evict FIRST from over-quota kinds (`counts[k] > quotas[k]`), draining the kind(s)
        //    with the largest above-quota excess first so a single flooding kind absorbs eviction
        //    without starving lower-cardinality kinds or pushing any over-quota kind below its
        //    fair quota while other kinds are still over quota.
        let mut excess = [0usize; PrevalenceEntityKind::COUNT];
        for i in 0..PrevalenceEntityKind::COUNT {
            excess[i] = counts[i].saturating_sub(quotas[i]);
        }
        let mut evict_per_kind = [0usize; PrevalenceEntityKind::COUNT];
        let mut remaining = to_remove;
        while remaining > 0 {
            let max_ex = *excess.iter().max().unwrap_or(&0);
            if max_ex == 0 {
                break;
            }
            let second_ex = excess
                .iter()
                .copied()
                .filter(|&e| e < max_ex)
                .max()
                .unwrap_or(0);
            let tied_count = excess.iter().filter(|&&e| e == max_ex).count();
            let step_total = (max_ex - second_ex) * tied_count;
            if remaining >= step_total {
                let delta = max_ex - second_ex;
                for i in 0..PrevalenceEntityKind::COUNT {
                    if excess[i] == max_ex {
                        evict_per_kind[i] += delta;
                        excess[i] -= delta;
                    }
                }
                remaining -= step_total;
            } else {
                let base = remaining / tied_count;
                let mut rem_mod = remaining % tied_count;
                for i in 0..PrevalenceEntityKind::COUNT {
                    if excess[i] == max_ex {
                        let take = base + usize::from(rem_mod > 0);
                        if rem_mod > 0 {
                            rem_mod -= 1;
                        }
                        evict_per_kind[i] += take;
                        excess[i] -= take;
                    }
                }
                remaining = 0;
            }
        }

        // 3. Select coldest entries within each targeted kind (tier 0: single-host single-event,
        //    tier 1: single-day, tier 2: multi-day; oldest `last_seen_ms` first). If all
        //    over-quota excess is exhausted and `remaining > 0`, draw the remainder from the
        //    coldest surviving under-quota entries across all kinds.
        let mut by_kind: [Vec<((u8, i64), (String, PrevalenceEntityKind, String))>;
            PrevalenceEntityKind::COUNT] = std::array::from_fn(|_| Vec::new());
        for (k, e) in &self.entries {
            let idx = k.1.wire_tag() as usize;
            if remaining > 0 || evict_per_kind[idx] > 0 {
                by_kind[idx].push((e.day_buckets.eviction_rank(), k.clone()));
            }
        }

        let mut evict_keys: Vec<(String, PrevalenceEntityKind, String)> =
            Vec::with_capacity(to_remove);
        let mut under_quota_pool: Vec<((u8, i64), (String, PrevalenceEntityKind, String))> =
            Vec::new();

        for (idx, mut bucket) in by_kind.into_iter().enumerate() {
            let take = evict_per_kind[idx].min(bucket.len());
            if take > 0 {
                if take < bucket.len() {
                    bucket.select_nth_unstable_by(take - 1, |a, b| a.0.cmp(&b.0));
                }
                if remaining > 0 {
                    let rest = bucket.split_off(take);
                    under_quota_pool.extend(rest);
                } else {
                    bucket.truncate(take);
                }
                evict_keys.extend(bucket.into_iter().map(|(_, k)| k));
            } else if remaining > 0 {
                under_quota_pool.extend(bucket);
            }
        }

        if remaining > 0 && !under_quota_pool.is_empty() {
            let extra = remaining.min(under_quota_pool.len());
            if extra < under_quota_pool.len() {
                under_quota_pool.select_nth_unstable_by(extra - 1, |a, b| a.0.cmp(&b.0));
            }
            evict_keys.extend(under_quota_pool.into_iter().take(extra).map(|(_, k)| k));
        }

        // 4. Remove evicted entries from RAM and flush losslessly to `spill_sink` if attached.
        let has_sink = self.spill_sink.is_some();
        let mut spill_batch: Vec<PrevalenceSpillRecord> = if has_sink {
            Vec::with_capacity(evict_keys.len())
        } else {
            Vec::new()
        };
        let mut removed = 0usize;
        for key in evict_keys {
            if let Some(entry) = self.entries.remove(&key) {
                removed += 1;
                if has_sink {
                    if let Some(rec) = to_spill_record(&key.0, key.1, &key.2, &entry) {
                        spill_batch.push(rec);
                    }
                }
            }
        }

        if !spill_batch.is_empty() {
            if let Some(sink) = self.spill_sink.as_ref() {
                let batch_len = spill_batch.len();
                match sink.write_spill_batch(spill_batch) {
                    Ok(written) => {
                        self.spilled_entities_total =
                            self.spilled_entities_total.saturating_add(written as u64);
                    }
                    Err(err) => {
                        tracing::warn!(
                            error = %err,
                            batch_len,
                            "Failed to write evicted prevalence spill batch; continuing RAM eviction to avoid OOM"
                        );
                    }
                }
            }
        }

        removed
    }

    /// Seed (or merge) prior entities from a persisted [`PrevalenceSnapshot`] into this builder so
    /// a restarted Multi-VM compactor preserves 30-day fleet prevalence history instead of wiping
    /// the remote snapshot on restart (`W10-P1-4`).
    ///
    /// Handles both tenant-isolated `tenant_entries` and legacy single-tenant `entries`, respects
    /// `max_entities` (retaining freshest `last_seen_ms` entries first when capped), and merges
    /// cleanly with any newly folded sidecars. Returns the number of entities seeded.
    pub fn seed_from_snapshot(&mut self, snap: &PrevalenceSnapshot) -> usize {
        let mut items: Vec<(String, PrevalenceEntityKind, String, PrevalenceRecord)> =
            if !snap.tenant_entries.is_empty() {
                snap.tenant_entries
                    .iter()
                    .map(|((tenant, kind, val), rec)| (tenant.clone(), *kind, val.clone(), rec.clone()))
                    .collect()
            } else {
                snap.entries
                    .iter()
                    .map(|((kind, val), rec)| {
                        (
                            DEFAULT_TENANT_ID.to_string(),
                            *kind,
                            val.clone(),
                            rec.clone(),
                        )
                    })
                    .collect()
            };

        if items.is_empty() {
            return 0;
        }

        // If snapshot exceeds our entity cap, prioritize the most recently observed entities.
        if items.len() > self.max_entities {
            items.sort_unstable_by_key(|item| std::cmp::Reverse(item.3.last_seen_ms));
            items.truncate(self.max_entities);
        }

        let mut seeded = 0usize;
        for (raw_tenant, kind, raw_val, rec) in items {
            let norm = raw_val.trim().to_ascii_lowercase();
            if norm.is_empty() || rec.host_count == 0 {
                continue;
            }
            let tenant = if raw_tenant.trim().is_empty() {
                DEFAULT_TENANT_ID.to_string()
            } else {
                raw_tenant.trim().to_ascii_lowercase()
            };
            let day = rec.last_seen_ms.div_euclid(MS_PER_DAY) as i32;
            if rec.last_seen_ms > self.max_seen_event_ms {
                self.max_seen_event_ms = rec.last_seen_ms;
            }
            let key = (tenant.clone(), kind, norm.clone());
            if !self.entries.contains_key(&key) && self.entries.len() >= self.max_entities {
                let ref_now = self.max_seen_event_ms.max(rec.last_seen_ms);
                self.evict_expired(ref_now);
                if self.entries.len() >= self.max_entities {
                    let evict_batch = (self.max_entities / 10).max(1);
                    self.evict_coldest(evict_batch);
                }
            }
            let hosts =
                HostSketch::from_restored(&tenant, kind, &norm, rec.host_count, rec.is_exact);
            let bucket = DayBucket {
                hosts,
                first_seen_ms: rec.first_seen_ms.min(rec.last_seen_ms),
                last_seen_ms: rec.last_seen_ms,
                event_count: rec.event_count.max(1),
            };
            let entry = self.entries.entry(key).or_default();
            entry.day_buckets.merge_bucket(day, bucket);
            seeded += 1;
        }
        seeded
    }

    /// Fold a single observation `(tenant_id, kind, value, host_hash, event_time_ms, count)`
    /// directly into the tenant-scoped daily-bucketed rolling state, preserving exact minimum
    /// `first_seen_ms` and maximum `last_seen_ms` while enforcing bounded `max_entities` capacity
    /// (including lossless `.psr` disk spill when attached).
    ///
    /// Returns `true` when the observation was accepted (`false` if `value` is empty after trim).
    pub fn observe_entry(
        &mut self,
        tenant_id: &str,
        kind: PrevalenceEntityKind,
        value: &str,
        host_hash: u64,
        event_time_ms: i64,
        count: u64,
    ) -> bool {
        let tenant = if tenant_id.trim().is_empty() {
            DEFAULT_TENANT_ID.to_string()
        } else {
            tenant_id.trim().to_ascii_lowercase()
        };
        self.observe_entry_normalized_tenant(
            &tenant,
            kind,
            value,
            host_hash,
            event_time_ms,
            count,
            event_time_ms,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn observe_entry_normalized_tenant(
        &mut self,
        tenant: &str,
        kind: PrevalenceEntityKind,
        value: &str,
        host_hash: u64,
        event_time_ms: i64,
        count: u64,
        eviction_ref_ms: i64,
    ) -> bool {
        let norm = value.trim().to_ascii_lowercase();
        if norm.is_empty() {
            return false;
        }
        let day = event_time_ms.div_euclid(MS_PER_DAY) as i32;
        if event_time_ms > self.max_seen_event_ms {
            self.max_seen_event_ms = event_time_ms;
        }
        let key = (tenant.to_string(), kind, norm);
        let add_count = count.max(1);

        if !self.entries.contains_key(&key) && self.entries.len() >= self.max_entities {
            let ref_now = self.max_seen_event_ms.max(eviction_ref_ms);
            self.evict_expired(ref_now);
            if self.entries.len() >= self.max_entities {
                let evict_batch = (self.max_entities / 10).max(1);
                self.evict_coldest(evict_batch);
            }
        }

        let entry = self.entries.entry(key).or_default();
        entry
            .day_buckets
            .insert_obs(day, host_hash, event_time_ms, add_count);
        true
    }

    /// Fold one segment's [`SegmentPrevalenceSidecar`] observations into the tenant-scoped
    /// daily-bucketed rolling state, enforcing bounded `max_entities` capacity.
    pub fn fold_sidecar(&mut self, sidecar: &SegmentPrevalenceSidecar) {
        let tenant = if sidecar.tenant_id.trim().is_empty() {
            DEFAULT_TENANT_ID.to_string()
        } else {
            sidecar.tenant_id.trim().to_ascii_lowercase()
        };

        for obs in &sidecar.observations {
            self.observe_entry_normalized_tenant(
                &tenant,
                obs.kind,
                &obs.value,
                obs.host_hash,
                obs.event_time_ms,
                obs.count.max(1) as u64,
                sidecar.max_event_time_ms,
            );
        }
    }

    /// Drop daily buckets older than `window_days` (decaying stale hosts out of active entities!)
    /// and evict any entities with zero surviving buckets. Automatically shrinks table capacity
    /// when occupancy drops below 50%. Returns the number of evicted entities.
    pub fn evict_expired(&mut self, now_ms: i64) -> usize {
        let window_ms = (self.window_days as i64).saturating_mul(MS_PER_DAY);
        let cutoff_ms = now_ms.saturating_sub(window_ms);
        let before = self.entries.len();
        self.entries
            .retain(|_, entry| entry.day_buckets.retain_since(cutoff_ms));
        let evicted = before - self.entries.len();
        if evicted > 0 && self.entries.capacity() > self.entries.len().saturating_mul(2).max(1024) {
            self.entries.shrink_to_fit();
        }
        evicted
    }

    /// Build an immutable, tenant-isolated, canonically SHA-256-verified [`PrevalenceSnapshot`]
    /// by merging surviving daily buckets per `(tenant_id, kind, value)`.
    pub fn build_snapshot(
        &self,
        revision: impl Into<String>,
        now_ms: i64,
    ) -> Arc<PrevalenceSnapshot> {
        let mut sorted: Vec<(&(String, PrevalenceEntityKind, String), PrevalenceRecord)> = self
            .entries
            .iter()
            .filter_map(|(k, e)| Some((k, e.day_buckets.to_prevalence_record()?)))
            .collect();
        sorted.sort_unstable_by(|a, b| a.0.cmp(b.0));

        // Deterministic FIPS 180-4 SHA-256 over canonical sorted `(tenant_id, kind, val)` entries.
        let mut hasher = Sha256::new();
        hasher.update(&self.window_days.to_be_bytes());
        hasher.update(&(sorted.len() as u64).to_be_bytes());
        let mut tenant_entries = HashMap::with_capacity(sorted.len());
        for ((tenant, kind, val), rec) in sorted {
            let kind_byte: u8 = kind.hash_tag();
            hasher.update(&(tenant.len() as u32).to_be_bytes());
            hasher.update(tenant.as_bytes());
            hasher.update(&[kind_byte]);
            hasher.update(&(val.len() as u32).to_be_bytes());
            hasher.update(val.as_bytes());
            hasher.update(&rec.host_count.to_be_bytes());
            hasher.update(&[u8::from(rec.is_exact)]);
            hasher.update(&rec.first_seen_ms.to_be_bytes());
            hasher.update(&rec.last_seen_ms.to_be_bytes());
            hasher.update(&rec.event_count.to_be_bytes());
            tenant_entries.insert((tenant.clone(), *kind, val.clone()), rec);
        }
        tenant_entries.shrink_to_fit();

        let snap = Arc::new(PrevalenceSnapshot {
            snapshot_sha256: hasher.finalize_hex(),
            revision: revision.into(),
            built_at_ms: now_ms,
            window_days: self.window_days,
            entries: HashMap::new(),
            tenant_entries,
            disk_index: None,
            shared_disk_index: None,
            tracked_kinds_cache: PrevalenceKindMaskCache::new(),
        });
        // Pre-warm the RAM lookup accelerator off the hot ingest path before publishing.
        snap.warm_ram_accel();
        snap
    }
}

// -----------------------------------------------------------------------------
// Design 3A: lossless `PrevalenceBuilder` state persistence (v2)
// -----------------------------------------------------------------------------
//
// `PrevalenceSnapshot` (the published, query/stamping-facing artifact) stores one merged
// `PrevalenceRecord` per entity: a host COUNT, not host identities, and no per-day buckets. Seeding
// a restarted builder from it had to synthesize placeholder host hashes in one bucket on the
// `last_seen` day, so (a) every real host observed again after a restart was counted a second time
// (host-count inflation, rare artifacts drifting to "common") and (b) the day-window expiry could
// no longer drop the older days. The v2 builder state persists the REAL per-day buckets with their
// real host hashes / HLL registers, so a restart round-trip is exact. It is written next to the
// snapshot (`<snapshot key>.state`), leaving the snapshot wire format untouched for N-1 readers; a
// builder that finds no (or an unreadable) v2 state falls back to the v1 snapshot seed.

/// Magic for a persisted lossless [`PrevalenceBuilder`] state blob.
pub const PREVALENCE_BUILDER_STATE_MAGIC: [u8; 8] = *b"OCSFPBS2";
/// Trailing extension magic inside the `OCSFPBS2` body carrying v2.6.1 entity kinds (`3..=7`)
/// after the primary v2.6.0-compatible (`0..=2`) `PrevalenceBuilderStateV2` bincode payload so
/// N-1 v2.6.0 readers (`allow_trailing_bytes`) decode cleanly without `InvalidTagEncoding`.
pub const PREVALENCE_BUILDER_STATE_EXT261_MAGIC: [u8; 8] = *b"PBEXT261";
/// Current lossless builder-state format version.
pub const PREVALENCE_BUILDER_STATE_VERSION: u32 = 2;
/// Hard cap on the decompressed size of a builder-state blob (anti-zip-bomb / anti-OOM).
/// Dynamic cap on persisted `OCSFPBS2` prevalence builder state size (scaled via `nano-budget`).
pub fn configured_max_prevalence_builder_state_bytes() -> usize {
    nano_budget::RuntimeResourceBudget::detect().prevalence_builder_state_max_bytes()
}

pub const MAX_PREVALENCE_BUILDER_STATE_BYTES: usize = 512 * 1024 * 1024;
/// Suffix appended to the snapshot object key / file name for the v2 builder state.
pub const PREVALENCE_BUILDER_STATE_SUFFIX: &str = ".state";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
enum PersistedHostSketch {
    /// Real distinct host hashes (`<= PREVALENCE_EXACT_LIMIT`).
    Exact(Vec<u64>),
    /// Raw 48-byte `Hll64` registers plus any legacy `restored_base`.
    Hll { regs: Vec<u8>, restored_base: u32 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PersistedDayBucket {
    day: i32,
    first_seen_ms: i64,
    last_seen_ms: i64,
    event_count: u64,
    hosts: PersistedHostSketch,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PersistedPrevalenceEntity {
    tenant_id: String,
    kind: PrevalenceEntityKind,
    value: String,
    days: Vec<PersistedDayBucket>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PrevalenceBuilderStateV2 {
    window_days: u16,
    max_seen_event_ms: i64,
    entities: Vec<PersistedPrevalenceEntity>,
    /// `built_at_ms` of the `PrevalenceSnapshot` published together with this state (P1-6). A
    /// reader that finds a NEWER snapshot next to this state (an N-1 binary that only writes the
    /// snapshot ran in between) prefers the snapshot instead of resurrecting stale history.
    /// `0` = unknown. Appended last so the bincode layout of the leading fields is unchanged.
    #[serde(default)]
    snapshot_built_at_ms: i64,
}

impl HostSketch {
    fn to_persisted(&self) -> PersistedHostSketch {
        match self {
            Self::Inline { len, hosts } => PersistedHostSketch::Exact(hosts[..*len as usize].to_vec()),
            Self::Exact(set) => PersistedHostSketch::Exact(set.clone()),
            Self::Approx { hll, restored_base } => PersistedHostSketch::Hll {
                regs: hll.regs.to_vec(),
                restored_base: *restored_base,
            },
        }
    }

    fn from_persisted(p: &PersistedHostSketch) -> Option<Self> {
        match p {
            PersistedHostSketch::Exact(hosts) => {
                let (&first, rest) = hosts.split_first()?;
                let mut sketch = Self::new_with(first);
                for &h in rest {
                    sketch.insert(h);
                }
                Some(sketch)
            }
            PersistedHostSketch::Hll {
                regs,
                restored_base,
            } => {
                let regs: [u8; 48] = regs.as_slice().try_into().ok()?;
                Some(Self::Approx {
                    hll: Hll64 { regs },
                    restored_base: *restored_base,
                })
            }
        }
    }
}

impl DayBuckets {
    fn to_persisted(&self) -> Vec<PersistedDayBucket> {
        let one = |day: i32, b: &DayBucket| PersistedDayBucket {
            day,
            first_seen_ms: b.first_seen_ms,
            last_seen_ms: b.last_seen_ms,
            event_count: b.event_count,
            hosts: b.hosts.to_persisted(),
        };
        match self {
            Self::Empty => Vec::new(),
            Self::One(d, b) => vec![one(*d, b)],
            Self::Many(list) => list.iter().map(|(d, b)| one(*d, b)).collect(),
        }
    }
}

/// How a [`PrevalenceBuilder`] was seeded from persisted state on startup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrevalenceSeedOutcome {
    /// Lossless v2 builder state (real per-day buckets and host sketches).
    Lossless { entities: usize },
    /// Legacy v1 [`PrevalenceSnapshot`] fallback (merged records, placeholder hosts).
    LegacySnapshot { entities: usize },
    /// Nothing persisted.
    Empty,
}

/// A decoded, validated lossless builder state blob (see [`PrevalenceBuilder::to_state_bytes`]).
/// Decoding is separate from seeding so a caller can compare [`Self::snapshot_built_at_ms`]
/// against the snapshot next to it before deciding which one to trust (P1-6).
#[derive(Debug, Clone)]
pub struct DecodedPrevalenceState(PrevalenceBuilderStateV2);

impl DecodedPrevalenceState {
    /// Decode a `OCSFPBS2` blob: magic, version, xxh3 over the compressed body, then BOUNDED
    /// streaming Zstd decompression (P1-6: a forged header `body_len` never sizes an allocation;
    /// at most `min(body_len, MAX_PREVALENCE_BUILDER_STATE_BYTES) + 1` bytes are ever produced)
    /// and a size-limited bincode decode.
    pub fn decode(bytes: &[u8]) -> anyhow::Result<Self> {
        if bytes.len() < 28 || bytes[0..8] != PREVALENCE_BUILDER_STATE_MAGIC {
            anyhow::bail!("not a prevalence builder state blob (missing OCSFPBS2 magic)");
        }
        let version = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
        if version != PREVALENCE_BUILDER_STATE_VERSION {
            anyhow::bail!("unsupported prevalence builder state version {version}");
        }
        let max_state_bytes = configured_max_prevalence_builder_state_bytes();
        let body_len = u64::from_le_bytes(bytes[12..20].try_into().unwrap());
        if body_len > max_state_bytes as u64 {
            anyhow::bail!("prevalence builder state body {body_len} exceeds cap {max_state_bytes}");
        }
        let expected = u64::from_le_bytes(bytes[20..28].try_into().unwrap());
        let compressed = &bytes[28..];
        let actual = xxhash_rust::xxh3::xxh3_64(compressed);
        if actual != expected {
            anyhow::bail!("corrupt prevalence builder state: xxh3 checksum mismatch");
        }
        let body = {
            let decoder = zstd::stream::read::Decoder::new(compressed)
                .context("open zstd stream for prevalence builder state")?;
            // Never trust `body_len` for the allocation: start from the compressed size.
            let mut out =
                Vec::with_capacity(compressed.len().saturating_mul(4).min(body_len as usize));
            decoder
                .take(body_len.saturating_add(1))
                .read_to_end(&mut out)
                .context("bounded zstd decode of prevalence builder state")?;
            out
        };
        if body.len() as u64 != body_len {
            anyhow::bail!(
                "corrupt prevalence builder state: body decoded to {} bytes, header says {body_len}",
                body.len()
            );
        }
        use bincode::Options;
        let bincode_opts = bincode::options()
            .with_fixint_encoding()
            .allow_trailing_bytes()
            .with_limit(max_state_bytes as u64);
        let mut cursor = std::io::Cursor::new(body.as_slice());
        let mut state: PrevalenceBuilderStateV2 = bincode_opts
            .deserialize_from(&mut cursor)
            .context("bincode-deserialize prevalence builder state")?;

        let consumed = (cursor.position() as usize).min(body.len());
        let trailing = &body[consumed..];
        if trailing.starts_with(&PREVALENCE_BUILDER_STATE_EXT261_MAGIC) {
            let after_magic = &trailing[PREVALENCE_BUILDER_STATE_EXT261_MAGIC.len()..];
            if after_magic.len() < 4 {
                anyhow::bail!(
                    "corrupt prevalence builder state: truncated PBEXT261 extension length"
                );
            }
            let ext_len = u32::from_le_bytes(after_magic[0..4].try_into().unwrap()) as usize;
            if ext_len > max_state_bytes {
                anyhow::bail!(
                    "corrupt prevalence builder state: PBEXT261 extension length {ext_len} exceeds cap"
                );
            }
            let ext_body = &after_magic[4..];
            if ext_len > ext_body.len() {
                anyhow::bail!(
                    "corrupt prevalence builder state: PBEXT261 extension length {ext_len} exceeds remaining {} bytes",
                    ext_body.len()
                );
            }
            let ext_entities: Vec<PersistedPrevalenceEntity> = bincode::options()
                .with_fixint_encoding()
                .reject_trailing_bytes()
                .with_limit(max_state_bytes as u64)
                .deserialize(&ext_body[..ext_len])
                .context("bincode-deserialize PBEXT261 prevalence builder state extension")?;
            state.entities.extend(ext_entities);
        }
        Ok(Self(state))
    }

    /// `built_at_ms` of the snapshot written with this state (`0` = unknown).
    pub fn snapshot_built_at_ms(&self) -> i64 {
        self.0.snapshot_built_at_ms
    }

    /// Window length (days) persisted in this builder state.
    pub fn window_days(&self) -> u16 {
        self.0.window_days
    }

    /// Number of persisted entities.
    pub fn entity_count(&self) -> usize {
        self.0.entities.len()
    }

    /// True when this state may be trusted over `snapshot`: no snapshot, or the snapshot is not
    /// newer than the one this state was written with (P1-6 stale-state-after-rollback guard).
    pub fn is_current_for(&self, snapshot: Option<&PrevalenceSnapshot>) -> bool {
        snapshot.is_none_or(|s| self.0.snapshot_built_at_ms >= s.built_at_ms)
    }

    /// Mixed-version GDPR guard (P0-1): when `snapshot` was rewritten by a GDPR erasure scrub
    /// (`-gdpr` / `gdpr-` revision), an N-1 eraser may have scrubbed only the snapshot and left
    /// this state, with the same pairing timestamp, still naming the subject. Keep only the
    /// entities the scrubbed snapshot still lists. Returns the count removed (`0` otherwise).
    pub fn reconcile_with_gdpr_snapshot(&mut self, snapshot: Option<&PrevalenceSnapshot>) -> usize {
        let Some(snap) = snapshot else {
            return 0;
        };
        if !(snap.revision.ends_with("-gdpr") || snap.revision.starts_with("gdpr-")) {
            return 0;
        }
        self.retain_entities(|t, k, v| {
            if snap.tenant_entries.is_empty() {
                t == DEFAULT_TENANT_ID && snap.entries.contains_key(&(k, v.to_string()))
            } else {
                snap.tenant_entries
                    .contains_key(&(t.to_string(), k, v.to_string()))
            }
        })
    }

    /// Drop every entity for which `keep(tenant_id, kind, value)` is false. Returns the count
    /// removed.
    pub fn retain_entities<F>(&mut self, mut keep: F) -> usize
    where
        F: FnMut(&str, PrevalenceEntityKind, &str) -> bool,
    {
        let before = self.0.entities.len();
        self.0
            .entities
            .retain(|e| keep(&e.tenant_id, e.kind, &e.value));
        before - self.0.entities.len()
    }

    /// Re-encode (same wire format as [`PrevalenceBuilder::to_state_bytes`]).
    pub fn encode(&self) -> anyhow::Result<Vec<u8>> {
        encode_prevalence_builder_state(&self.0)
    }
}

/// A point-in-time copy of a builder's lossless state, captured under the builder lock and
/// encoded (bincode + Zstd) AFTER the lock is released.
#[derive(Debug, Clone)]
pub struct PrevalenceStateCapture(PrevalenceBuilderStateV2);

impl PrevalenceStateCapture {
    pub fn encode(&self) -> anyhow::Result<Vec<u8>> {
        encode_prevalence_builder_state(&self.0)
    }
}

struct BoundedCountingWriter<W> {
    inner: W,
    written: usize,
    limit: usize,
}

impl<W: std::io::Write> std::io::Write for BoundedCountingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let next = self.written.saturating_add(buf.len());
        if next > self.limit {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "prevalence builder state {} bytes exceeds cap {}",
                    next, self.limit
                ),
            ));
        }
        let n = self.inner.write(buf)?;
        self.written = self.written.saturating_add(n);
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

#[derive(Serialize)]
struct PrevalenceBuilderStateV2Ref<'a> {
    window_days: u16,
    max_seen_event_ms: i64,
    entities: &'a [&'a PersistedPrevalenceEntity],
    snapshot_built_at_ms: i64,
}

fn encode_prevalence_builder_state(state: &PrevalenceBuilderStateV2) -> anyhow::Result<Vec<u8>> {
    use bincode::Options;
    use std::io::Write;

    // Partition entities so the primary `PrevalenceBuilderStateV2` bincode body contains ONLY
    // legacy v2.6.0 kinds (`0..=2`: `FileHash`, `Domain`, `DestIp`), while v2.6.1 kinds (`3..=7`)
    // are appended in a trailing `PBEXT261` extension still covered by Zstd + `xxh3_64`.
    // N-1 v2.6.0 decoders (`allow_trailing_bytes()`) decode the primary body with zero errors!
    let mut legacy_entities: Vec<&PersistedPrevalenceEntity> = Vec::new();
    let mut ext_entities: Vec<&PersistedPrevalenceEntity> = Vec::new();
    for ent in &state.entities {
        if ent.kind.is_legacy_v260() {
            legacy_entities.push(ent);
        } else {
            ext_entities.push(ent);
        }
    }
    let legacy_state = PrevalenceBuilderStateV2Ref {
        window_days: state.window_days,
        max_seen_event_ms: state.max_seen_event_ms,
        entities: &legacy_entities,
        snapshot_built_at_ms: state.snapshot_built_at_ms,
    };

    // Stream `bincode` directly into `zstd::stream::write::Encoder` writing into a single output
    // buffer with a 28-byte header placeholder — eliminates both the monolithic uncompressed
    // `body: Vec<u8>` and the duplicate `compressed: Vec<u8>` buffer while preserving the exact
    // `OCSFPBS2` on-disk wire layout.
    let bincode_opts = bincode::options()
        .with_fixint_encoding()
        .allow_trailing_bytes();
    let mut out = Vec::with_capacity(4096);
    out.extend_from_slice(&[0u8; 28]);
    let body_len = {
        let mut enc = zstd::stream::write::Encoder::new(&mut out, 3)
            .context("init zstd encoder for prevalence builder state")?;
        let max_state_bytes = configured_max_prevalence_builder_state_bytes();
        let mut cw = BoundedCountingWriter {
            inner: &mut enc,
            written: 0,
            limit: max_state_bytes,
        };
        bincode_opts
            .serialize_into(&mut cw, &legacy_state)
            .context("bincode-serialize prevalence builder state")?;
        if !ext_entities.is_empty() {
            let ext_len_u64 = bincode_opts
                .serialized_size(&ext_entities)
                .context("size PBEXT261 prevalence builder state extension")?;
            let ext_len = u32::try_from(ext_len_u64).map_err(|_| {
                anyhow::anyhow!(
                    "PBEXT261 prevalence builder state extension {ext_len_u64} exceeds u32::MAX"
                )
            })?;
            if (ext_len as usize) > max_state_bytes {
                anyhow::bail!(
                    "PBEXT261 prevalence builder state extension {ext_len} exceeds cap {max_state_bytes}"
                );
            }
            cw.write_all(&PREVALENCE_BUILDER_STATE_EXT261_MAGIC)
                .context("write PBEXT261 extension magic")?;
            cw.write_all(&ext_len.to_le_bytes())
                .context("write PBEXT261 extension length")?;
            let ext_start = cw.written;
            bincode_opts
                .serialize_into(&mut cw, &ext_entities)
                .context("bincode-serialize PBEXT261 prevalence builder state extension")?;
            if cw.written.saturating_sub(ext_start) != ext_len as usize {
                anyhow::bail!(
                    "PBEXT261 prevalence builder state extension length mismatch: wrote {} != expected {ext_len}",
                    cw.written.saturating_sub(ext_start)
                );
            }
        }
        let written = cw.written;
        enc.finish().context("zstd prevalence builder state")?;
        written
    };
    let checksum = xxhash_rust::xxh3::xxh3_64(&out[28..]);
    out[0..8].copy_from_slice(&PREVALENCE_BUILDER_STATE_MAGIC);
    out[8..12].copy_from_slice(&PREVALENCE_BUILDER_STATE_VERSION.to_le_bytes());
    out[12..20].copy_from_slice(&(body_len as u64).to_le_bytes());
    out[20..28].copy_from_slice(&checksum.to_le_bytes());
    Ok(out)
}

/// Filter an encoded lossless builder state blob through `keep(tenant_id, kind, value)` (the
/// GDPR erasure scrub of `<snapshot>.state`, P0-1). `Ok(None)` when nothing was removed;
/// otherwise the re-encoded blob, with `window_days`, the watermark and `snapshot_built_at_ms`
/// preserved so the scrubbed state stays paired with its (equally scrubbed) snapshot.
pub fn filter_prevalence_state_bytes<F>(bytes: &[u8], keep: F) -> anyhow::Result<Option<Vec<u8>>>
where
    F: FnMut(&str, PrevalenceEntityKind, &str) -> bool,
{
    let mut decoded = DecodedPrevalenceState::decode(bytes)?;
    if decoded.retain_entities(keep) == 0 {
        return Ok(None);
    }
    decoded.encode().map(Some)
}

impl PrevalenceBuilder {
    /// Capture the full lossless builder state, paired with the snapshot built at
    /// `snapshot_built_at_ms`. Entities are emitted in sorted key order (deterministic).
    pub fn capture_state(&self, snapshot_built_at_ms: i64) -> PrevalenceStateCapture {
        let mut keys: Vec<&(String, PrevalenceEntityKind, String)> = self.entries.keys().collect();
        keys.sort_unstable();
        let entities = keys
            .into_iter()
            .filter_map(|k| {
                let days = self.entries.get(k)?.day_buckets.to_persisted();
                (!days.is_empty()).then(|| PersistedPrevalenceEntity {
                    tenant_id: k.0.clone(),
                    kind: k.1,
                    value: k.2.clone(),
                    days,
                })
            })
            .collect();
        PrevalenceStateCapture(PrevalenceBuilderStateV2 {
            window_days: self.window_days,
            max_seen_event_ms: self.max_seen_event_ms,
            entities,
            snapshot_built_at_ms,
        })
    }

    /// Serialize the full lossless builder state (`OCSFPBS2` magic + version + xxh3 checksum over
    /// a Zstd-compressed bincode body), paired with the snapshot built at `snapshot_built_at_ms`.
    pub fn to_state_bytes(&self, snapshot_built_at_ms: i64) -> anyhow::Result<Vec<u8>> {
        self.capture_state(snapshot_built_at_ms).encode()
    }

    /// Merge a lossless v2 builder state (from [`Self::to_state_bytes`]) into this builder. Day
    /// buckets merge per day with real host hashes, so hosts already folded from new sidecars are
    /// never double-counted. Returns the number of entities seeded.
    pub fn seed_from_state_bytes(&mut self, bytes: &[u8]) -> anyhow::Result<usize> {
        Ok(self.seed_from_decoded_state(DecodedPrevalenceState::decode(bytes)?))
    }

    /// Merge an already decoded lossless state. Untrusted input is normalized and bounded
    /// (P1-6): keys are trimmed/lowercased like `fold_sidecar`, an exact host list longer than
    /// [`PREVALENCE_EXACT_LIMIT`] or a malformed HLL drops that bucket, at most
    /// `window_days + 2` (newest) days are kept per entity, days outside the window are
    /// expired BEFORE the entity cap is applied, and only then is the coldest evicted.
    pub fn seed_from_decoded_state(&mut self, decoded: DecodedPrevalenceState) -> usize {
        let state = decoded.0;
        let watermark = self.max_seen_event_ms.max(state.max_seen_event_ms);
        let window_ms = (self.window_days as i64).saturating_mul(MS_PER_DAY);
        let cutoff_ms = if watermark == i64::MIN {
            i64::MIN
        } else {
            watermark.saturating_sub(window_ms)
        };
        let max_days = self.window_days as usize + 2;

        let mut entities: Vec<PersistedPrevalenceEntity> = state
            .entities
            .into_iter()
            .filter_map(|mut ent| {
                let value = ent.value.trim().to_ascii_lowercase();
                if value.is_empty() {
                    return None;
                }
                let tenant = ent.tenant_id.trim();
                ent.tenant_id = if tenant.is_empty() {
                    DEFAULT_TENANT_ID.to_string()
                } else {
                    tenant.to_ascii_lowercase()
                };
                ent.value = value;
                ent.days.retain(|d| {
                    d.last_seen_ms >= cutoff_ms
                        && match &d.hosts {
                            PersistedHostSketch::Exact(h) => {
                                !h.is_empty() && h.len() <= PREVALENCE_EXACT_LIMIT
                            }
                            PersistedHostSketch::Hll { regs, .. } => regs.len() == 48,
                        }
                });
                if ent.days.len() > max_days {
                    ent.days.sort_unstable_by_key(|d| std::cmp::Reverse(d.day));
                    ent.days.truncate(max_days);
                }
                (!ent.days.is_empty()).then_some(ent)
            })
            .collect();

        if state.max_seen_event_ms > self.max_seen_event_ms {
            self.max_seen_event_ms = state.max_seen_event_ms;
        }
        if watermark != i64::MIN {
            self.evict_expired(watermark);
        }
        if entities.len() > self.max_entities {
            entities.sort_unstable_by_key(|e| {
                std::cmp::Reverse(e.days.iter().map(|d| d.last_seen_ms).max().unwrap_or(i64::MIN))
            });
            entities.truncate(self.max_entities);
        }
        let mut seeded = 0usize;
        for ent in entities {
            let key = (ent.tenant_id, ent.kind, ent.value);
            if !self.entries.contains_key(&key) && self.entries.len() >= self.max_entities {
                let evict_batch = (self.max_entities / 10).max(1);
                self.evict_coldest(evict_batch);
            }
            let entry = self.entries.entry(key).or_default();
            let mut any = false;
            for d in ent.days {
                let Some(hosts) = HostSketch::from_persisted(&d.hosts) else {
                    continue;
                };
                entry.day_buckets.merge_bucket(
                    d.day,
                    DayBucket {
                        hosts,
                        first_seen_ms: d.first_seen_ms.min(d.last_seen_ms),
                        last_seen_ms: d.last_seen_ms,
                        event_count: d.event_count,
                    },
                );
                any = true;
            }
            if any {
                seeded += 1;
            }
        }
        self.entries
            .retain(|_, e| !matches!(e.day_buckets, DayBuckets::Empty));
        seeded
    }

    /// Seed from whatever is persisted: the lossless v2 `state` blob when present, readable AND
    /// not older than `snapshot` (P1-6: after an N-1 rollback only the snapshot advanced, so a
    /// stale state must not win), otherwise the legacy v1 `snapshot`.
    pub fn seed_from_persisted(
        &mut self,
        state: Option<&[u8]>,
        snapshot: Option<&PrevalenceSnapshot>,
    ) -> PrevalenceSeedOutcome {
        if let Some(bytes) = state {
            match DecodedPrevalenceState::decode(bytes) {
                Ok(mut decoded) if decoded.is_current_for(snapshot) => {
                    decoded.reconcile_with_gdpr_snapshot(snapshot);
                    let entities = self.seed_from_decoded_state(decoded);
                    return PrevalenceSeedOutcome::Lossless { entities };
                }
                Ok(decoded) => tracing::warn!(
                    state_snapshot_built_at_ms = decoded.snapshot_built_at_ms(),
                    snapshot_built_at_ms = snapshot.map(|s| s.built_at_ms).unwrap_or_default(),
                    "Lossless prevalence builder state is older than the snapshot next to it; seeding from the snapshot"
                ),
                Err(e) => tracing::warn!(
                    error = %e,
                    "Unreadable lossless prevalence builder state; falling back to the v1 snapshot"
                ),
            }
        }
        match snapshot {
            Some(snap) => PrevalenceSeedOutcome::LegacySnapshot {
                entities: self.seed_from_snapshot(snap),
            },
            None => PrevalenceSeedOutcome::Empty,
        }
    }
}

/// Pre-computed per-batch `tracks_kind` flags for the 5 v2.6.1 entity kinds.
#[derive(Clone, Copy)]
struct PrevalenceTrackedFlags {
    registered_domain: bool,
    src_ip: bool,
    web_src_ip: bool,
    process_name: bool,
    parent_child: bool,
}

impl PrevalenceTrackedFlags {
    #[inline]
    fn from_snapshot(snap: &PrevalenceSnapshot) -> Self {
        Self {
            registered_domain: snap.tracks_kind(PrevalenceEntityKind::RegisteredDomain),
            src_ip: snap.tracks_kind(PrevalenceEntityKind::SrcIp),
            web_src_ip: snap.tracks_kind(PrevalenceEntityKind::WebSrcIp),
            process_name: snap.tracks_kind(PrevalenceEntityKind::ProcessName),
            parent_child: snap.tracks_kind(PrevalenceEntityKind::ParentChildProcess),
        }
    }
}

/// Optional pre-parsed `dst_endpoint.ip` and `src_endpoint.ip` slots handed from the single-pass
/// record parser into Phase 3 prevalence stamping.
///
/// Outer `Option`: `Some` means the endpoint is in `snap.endpoint_paths` and was already visited
/// (so `Some(None)` means absent/invalid IP and skips re-parsing); `None` means the caller did not
/// pre-parse that endpoint.
#[derive(Clone, Copy)]
struct PrevalenceParsedIps {
    dst_ip: Option<Option<ParsedEndpointIp>>,
    src_ip: Option<Option<ParsedEndpointIp>>,
}

/// Strictly bounded, batch-scoped scratch cache (dropped immediately at end of
/// `enrich_batch_for_tenant`, zero cross-batch staleness) avoiding duplicate `psl::domain_str`
/// folds and repeated two-tier prevalence lookups for identical entities within one batch.
struct PrevalenceBatchScratch {
    counts: HashMap<u128, u32, crate::types::SeededU128BuildHasher>,
    domains: HashMap<u128, (u32, Option<u32>), crate::types::SeededU128BuildHasher>,
}

impl PrevalenceBatchScratch {
    const MAX_ENTRIES_PER_BATCH: usize = 4_096;

    fn new(cap: usize) -> Self {
        Self {
            counts: HashMap::with_capacity_and_hasher(
                cap,
                crate::types::SeededU128BuildHasher::new_random(),
            ),
            domains: HashMap::with_capacity_and_hasher(
                cap / 2,
                crate::types::SeededU128BuildHasher::new_random(),
            ),
        }
    }
}

#[inline]
fn lookup_prevalence_count(
    snap: &PrevalenceSnapshot,
    tenant_id: &str,
    kind: PrevalenceEntityKind,
    normalized_value: &str,
    scratch: Option<&mut PrevalenceBatchScratch>,
) -> u32 {
    let val_trimmed = normalized_value.trim();
    if val_trimmed.is_empty() {
        return 1;
    }
    let t_trimmed = tenant_id.trim();
    let tenant_eff = if t_trimmed.is_empty() {
        "default"
    } else {
        t_trimmed
    };
    let key_hash = prevalence_disk_key_hash(tenant_eff, kind, val_trimmed);
    if let Some(sc) = scratch {
        if let Some(&cached) = sc.counts.get(&key_hash) {
            return cached;
        }
        let count = snap
            .lookup_record_for_tenant_prehashed(tenant_eff, kind, val_trimmed, key_hash)
            .map(|r| r.host_count.max(1))
            .unwrap_or(1);
        if sc.counts.len() < PrevalenceBatchScratch::MAX_ENTRIES_PER_BATCH {
            sc.counts.insert(key_hash, count);
        }
        return count;
    }
    snap.lookup_record_for_tenant_prehashed(tenant_eff, kind, val_trimmed, key_hash)
        .map(|r| r.host_count.max(1))
        .unwrap_or(1)
}

/// Stamp compact scalar prevalence fields across all 8 [`PrevalenceEntityKind`]s
/// (`prevalence_dst_ip`, `prevalence_file_hash`, `prevalence_domain`,
/// `prevalence_registered_domain`, `prevalence_src_ip`, `prevalence_web_src_ip`,
/// `prevalence_process_name`, `prevalence_parent_child`, and `prevalence_min`) onto an OCSF
/// payload using two-tier tenant-isolated lookup (hot RAM + mmap `.prev` disk index).
///
/// Legacy v2.6.0 kinds (`DestIp`, `FileHash`, `Domain`) always stamp `host_count.max(1)` or `1`
/// (novel) when present on the event; the 5 v2.6.1 kinds are gated by
/// [`PrevalenceSnapshot::tracks_kind`] so N-1 v2.6.0 snapshots never falsely stamp `1` or drop
/// `prevalence_min`.
#[cfg(test)]
fn stamp_prevalence_scalars(
    tenant_id: &str,
    payload: &mut JsonValue,
    snap: &PrevalenceSnapshot,
) -> bool {
    let flags = PrevalenceTrackedFlags::from_snapshot(snap);
    stamp_prevalence_scalars_with_context(tenant_id, payload, snap, None, &flags, None)
}

fn stamp_prevalence_scalars_with_context(
    tenant_id: &str,
    payload: &mut JsonValue,
    snap: &PrevalenceSnapshot,
    parsed_ips: Option<PrevalenceParsedIps>,
    flags: &PrevalenceTrackedFlags,
    mut scratch: Option<&mut PrevalenceBatchScratch>,
) -> bool {
    let Some(obj) = payload.as_object() else {
        return false;
    };
    let dst_ep = obj.get("dst_endpoint");
    let proc_obj = obj.get("process");
    let actor_proc = obj.get("actor").and_then(|a| a.get("process"));

    // 1. Canonical public `dst_endpoint.ip` (reuses single-pass parsed IP when available!).
    let mut dst_ip_prev: Option<u32> = None;
    let dst_parsed = match parsed_ips.and_then(|p| p.dst_ip) {
        Some(already) => already,
        None => dst_ep
            .and_then(|d| d.get("ip"))
            .and_then(JsonValue::as_str)
            .and_then(|ip_str| ParsedEndpointIp::parse(ip_str, true)),
    };
    if let Some(p) = dst_parsed {
        if p.is_public {
            dst_ip_prev = Some(lookup_prevalence_count(
                snap,
                tenant_id,
                PrevalenceEntityKind::DestIp,
                p.canon_str(),
                scratch.as_deref_mut(),
            ));
        }
    }

    // 2. File hashes (`file.hashes[].value`, `process.file.hashes[].value`,
    //    `actor.process.file.hashes[].value`, plus flattened `*.hashes.{sha256,sha1,md5,value}`,
    //    len >= 32 hex; covers Sysmon EventID 23)
    let mut file_hash_prev: Option<u32> = None;
    for file_val in [
        obj.get("file"),
        proc_obj.and_then(|p| p.get("file")),
        actor_proc.and_then(|p| p.get("file")),
    ]
    .into_iter()
    .flatten()
    {
        match file_val.get("hashes") {
            Some(JsonValue::Array(hashes)) => {
                for h in hashes {
                    let val_opt = match h {
                        JsonValue::Object(m) => m.get("value").and_then(JsonValue::as_str),
                        JsonValue::String(s) => Some(s.as_str()),
                        _ => None,
                    };
                    if let Some(val) = val_opt {
                        if let Some(norm) = normalize_prevalence_hex_hash_cow(val) {
                            let c = lookup_prevalence_count(
                                snap,
                                tenant_id,
                                PrevalenceEntityKind::FileHash,
                                &norm,
                                scratch.as_deref_mut(),
                            );
                            file_hash_prev = Some(file_hash_prev.map_or(c, |cur| cur.min(c)));
                        }
                    }
                }
            }
            Some(JsonValue::Object(map)) => {
                for key in ["sha256", "sha1", "md5", "value"] {
                    if let Some(val) = map.get(key).and_then(JsonValue::as_str) {
                        if let Some(norm) = normalize_prevalence_hex_hash_cow(val) {
                            let c = lookup_prevalence_count(
                                snap,
                                tenant_id,
                                PrevalenceEntityKind::FileHash,
                                &norm,
                                scratch.as_deref_mut(),
                            );
                            file_hash_prev = Some(file_hash_prev.map_or(c, |cur| cur.min(c)));
                        }
                    }
                }
            }
            _ => {}
        }
    }

    // 3 & 4. Domains (`query.hostname`, `http_request.url.hostname`, `dst_endpoint.domain`,
    //        `dst_endpoint.hostname`) + PSL eTLD+1 `RegisteredDomain` (N-1 gated via `tracks_kind`).
    let mut domain_prev: Option<u32> = None;
    let mut registered_domain_prev: Option<u32> = None;
    let track_reg_domain = flags.registered_domain;
    for dom in [
        obj.get("query")
            .and_then(|q| q.get("hostname"))
            .and_then(JsonValue::as_str),
        obj.get("http_request")
            .and_then(|r| r.get("url"))
            .and_then(|u| u.get("hostname"))
            .and_then(JsonValue::as_str),
        dst_ep.and_then(|d| d.get("domain")).and_then(JsonValue::as_str),
        dst_ep
            .and_then(|d| d.get("hostname"))
            .and_then(JsonValue::as_str),
    ]
    .into_iter()
    .flatten()
    {
        if let Some(norm_dom) = normalize_prevalence_domain_cow(dom) {
            let t_trimmed = tenant_id.trim();
            let tenant_eff = if t_trimmed.is_empty() {
                "default"
            } else {
                t_trimmed
            };
            let dom_hash =
                prevalence_disk_key_hash(tenant_eff, PrevalenceEntityKind::Domain, &norm_dom);
            if let Some(&(c, rc_opt)) = scratch
                .as_deref()
                .and_then(|sc| sc.domains.get(&dom_hash))
            {
                domain_prev = Some(domain_prev.map_or(c, |cur| cur.min(c)));
                if let Some(rc) = rc_opt {
                    registered_domain_prev =
                        Some(registered_domain_prev.map_or(rc, |cur| cur.min(rc)));
                }
                continue;
            }

            let c = snap
                .lookup_record_for_tenant_prehashed(
                    tenant_eff,
                    PrevalenceEntityKind::Domain,
                    &norm_dom,
                    dom_hash,
                )
                .map(|r| r.host_count.max(1))
                .unwrap_or(1);
            domain_prev = Some(domain_prev.map_or(c, |cur| cur.min(c)));

            let mut rc_opt = None;
            if track_reg_domain {
                if let Some(reg) = extract_registered_domain_from_normalized(&norm_dom) {
                    let rc = lookup_prevalence_count(
                        snap,
                        tenant_eff,
                        PrevalenceEntityKind::RegisteredDomain,
                        reg,
                        scratch.as_deref_mut(),
                    );
                    rc_opt = Some(rc);
                    registered_domain_prev =
                        Some(registered_domain_prev.map_or(rc, |cur| cur.min(rc)));
                }
            }
            if let Some(sc) = scratch.as_deref_mut() {
                if sc.domains.len() < PrevalenceBatchScratch::MAX_ENTRIES_PER_BATCH {
                    sc.domains.insert(dom_hash, (c, rc_opt));
                }
            }
        }
    }

    // 5. External client IP: web/HTTP/proxy traffic (`WebSrcIp`: direct public `src_endpoint.ip`
    //    first; ONLY inspect rightmost public `http_request.x_forwarded_for` when `src_endpoint.ip`
    //    is private/loopback/missing) vs general non-web traffic (`SrcIp`, `src_endpoint.ip`).
    let mut src_ip_prev: Option<u32> = None;
    let mut web_src_ip_prev: Option<u32> = None;
    let class_uid = obj
        .get("class_uid")
        .and_then(JsonValue::as_u64)
        .unwrap_or(0) as u32;
    if is_web_prevalence_event(class_uid, obj) {
        if flags.web_src_ip {
            let src_parsed = match parsed_ips.and_then(|p| p.src_ip) {
                Some(already) => already,
                None => obj
                    .get("src_endpoint")
                    .and_then(|s| s.get("ip"))
                    .and_then(JsonValue::as_str)
                    .and_then(|ip_str| ParsedEndpointIp::parse(ip_str, true)),
            };
            if let Some(p) = src_parsed.filter(|p| p.is_public) {
                web_src_ip_prev = Some(lookup_prevalence_count(
                    snap,
                    tenant_id,
                    PrevalenceEntityKind::WebSrcIp,
                    p.canon_str(),
                    scratch.as_deref_mut(),
                ));
            } else if let Some(canon_ip) = extract_rightmost_public_xff_ip(obj) {
                web_src_ip_prev = Some(lookup_prevalence_count(
                    snap,
                    tenant_id,
                    PrevalenceEntityKind::WebSrcIp,
                    &canon_ip,
                    scratch.as_deref_mut(),
                ));
            }
        }
    } else if flags.src_ip {
        let src_parsed = match parsed_ips.and_then(|p| p.src_ip) {
            Some(already) => already,
            None => obj
                .get("src_endpoint")
                .and_then(|s| s.get("ip"))
                .and_then(JsonValue::as_str)
                .and_then(|ip_str| ParsedEndpointIp::parse(ip_str, true)),
        };
        if let Some(p) = src_parsed {
            if p.is_public {
                src_ip_prev = Some(lookup_prevalence_count(
                    snap,
                    tenant_id,
                    PrevalenceEntityKind::SrcIp,
                    p.canon_str(),
                    scratch.as_deref_mut(),
                ));
            }
        }
    }

    // 6 & 7. Process basename (`ProcessName`) & `parent->child` pair (`ParentChildProcess`).
    let mut process_name_prev: Option<u32> = None;
    let mut parent_child_prev: Option<u32> = None;
    let track_proc_name = flags.process_name;
    let track_parent_child = flags.parent_child;
    if track_proc_name || track_parent_child {
        let child_norm = [
            proc_obj.and_then(|p| p.get("name")).and_then(JsonValue::as_str),
            proc_obj
                .and_then(|p| p.get("file"))
                .and_then(|f| f.get("name"))
                .and_then(JsonValue::as_str),
            proc_obj
                .and_then(|p| p.get("file"))
                .and_then(|f| f.get("path"))
                .and_then(JsonValue::as_str),
        ]
        .into_iter()
        .flatten()
        .find_map(normalize_process_basename_cow);

        if let Some(child_norm) = child_norm {
            if track_proc_name {
                process_name_prev = Some(lookup_prevalence_count(
                    snap,
                    tenant_id,
                    PrevalenceEntityKind::ProcessName,
                    &child_norm,
                    scratch.as_deref_mut(),
                ));
            }
            if track_parent_child {
                let parent_proc = proc_obj.and_then(|p| p.get("parent_process"));
                let parent_norm = [
                    parent_proc.and_then(|p| p.get("name")).and_then(JsonValue::as_str),
                    parent_proc
                        .and_then(|p| p.get("file"))
                        .and_then(|f| f.get("name"))
                        .and_then(JsonValue::as_str),
                    parent_proc
                        .and_then(|p| p.get("file"))
                        .and_then(|f| f.get("path"))
                        .and_then(JsonValue::as_str),
                    actor_proc.and_then(|p| p.get("name")).and_then(JsonValue::as_str),
                    actor_proc
                        .and_then(|p| p.get("file"))
                        .and_then(|f| f.get("name"))
                        .and_then(JsonValue::as_str),
                    actor_proc
                        .and_then(|p| p.get("file"))
                        .and_then(|f| f.get("path"))
                        .and_then(JsonValue::as_str),
                ]
                .into_iter()
                .flatten()
                .find_map(normalize_process_basename_cow);

                if let Some(parent_norm) = parent_norm {
                    // Both parent and child basenames are guaranteed <= 128 B, so `parent->child`
                    // always fits in a 258-byte stack buffer with zero heap allocation!
                    let pb = parent_norm.as_bytes();
                    let cb = child_norm.as_bytes();
                    let mut pair_buf = [0u8; 258];
                    let total_len = pb.len() + 2 + cb.len();
                    pair_buf[..pb.len()].copy_from_slice(pb);
                    pair_buf[pb.len()] = b'-';
                    pair_buf[pb.len() + 1] = b'>';
                    pair_buf[pb.len() + 2..total_len].copy_from_slice(cb);
                    let norm_pair = std::str::from_utf8(&pair_buf[..total_len])
                        .expect("normalized basenames + -> are valid UTF-8");
                    parent_child_prev = Some(lookup_prevalence_count(
                        snap,
                        tenant_id,
                        PrevalenceEntityKind::ParentChildProcess,
                        norm_pair,
                        scratch.as_deref_mut(),
                    ));
                }
            }
        }
    }

    let mut min_val: Option<u32> = None;
    for v in [
        dst_ip_prev,
        file_hash_prev,
        domain_prev,
        registered_domain_prev,
        src_ip_prev,
        web_src_ip_prev,
        process_name_prev,
        parent_child_prev,
    ]
    .into_iter()
    .flatten()
    {
        min_val = Some(min_val.map_or(v, |cur| cur.min(v)));
    }
    let Some(min_prev) = min_val else {
        return false;
    };

    let Some(obj_mut) = payload.as_object_mut() else {
        return false;
    };
    if let Some(c) = dst_ip_prev {
        obj_mut.insert(
            "prevalence_dst_ip".to_string(),
            JsonValue::Number((c as u64).into()),
        );
    }
    if let Some(c) = file_hash_prev {
        obj_mut.insert(
            "prevalence_file_hash".to_string(),
            JsonValue::Number((c as u64).into()),
        );
    }
    if let Some(c) = domain_prev {
        obj_mut.insert(
            "prevalence_domain".to_string(),
            JsonValue::Number((c as u64).into()),
        );
    }
    if let Some(c) = registered_domain_prev {
        obj_mut.insert(
            "prevalence_registered_domain".to_string(),
            JsonValue::Number((c as u64).into()),
        );
    }
    if let Some(c) = src_ip_prev {
        obj_mut.insert(
            "prevalence_src_ip".to_string(),
            JsonValue::Number((c as u64).into()),
        );
    }
    if let Some(c) = web_src_ip_prev {
        obj_mut.insert(
            "prevalence_web_src_ip".to_string(),
            JsonValue::Number((c as u64).into()),
        );
    }
    if let Some(c) = process_name_prev {
        obj_mut.insert(
            "prevalence_process_name".to_string(),
            JsonValue::Number((c as u64).into()),
        );
    }
    if let Some(c) = parent_child_prev {
        obj_mut.insert(
            "prevalence_parent_child".to_string(),
            JsonValue::Number((c as u64).into()),
        );
    }
    obj_mut.insert(
        "prevalence_min".to_string(),
        JsonValue::Number((min_prev as u64).into()),
    );
    true
}

/// Self-contained zero-dependency FIPS 180-4 SHA-256 for deterministic feed & snapshot digests.
pub(crate) fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize_hex()
}

struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bits: u64,
}

impl Sha256 {
    const H0: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];

    fn new() -> Self {
        Self {
            state: Self::H0,
            buf: [0u8; 64],
            buf_len: 0,
            total_bits: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_bits = self.total_bits.wrapping_add((data.len() as u64) << 3);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(Self::K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }

    fn finalize_hex(mut self) -> String {
        let bits = self.total_bits;
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            for b in &mut self.buf[self.buf_len..64] {
                *b = 0;
            }
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
        }
        for b in &mut self.buf[self.buf_len..56] {
            *b = 0;
        }
        self.buf[56..64].copy_from_slice(&bits.to_be_bytes());
        let block = self.buf;
        self.compress(&block);

        let mut hex = String::with_capacity(64);
        for word in self.state {
            use std::fmt::Write;
            let _ = write!(&mut hex, "{word:08x}");
        }
        hex
    }
}

#[cfg(test)]
mod w10_enrich_tests {
    use super::*;
    use crate::types::{OcsfVersion, PrevalenceObservation};
    use serde_json::json;

    #[test]
    fn w10_p1_3a_from_feed_paths_allow_missing_boots_cleanly_and_hot_reloads() {
        let dir = tempfile::tempdir().unwrap();
        let mmdb_path = dir.path().join("ipinfo.mmdb");
        let ioc_path = dir.path().join("ioc.json");

        // 1. Both files absent on initial boot (before `.nanfeed` upload):
        //    Production mode (`use_demo_fallback = false`) boots cleanly with empty feeds.
        let enricher = Arc::new(
            IngestEnricher::from_feed_paths_allow_missing(
                Some(&mmdb_path),
                Some(&ioc_path),
                false,
            )
            .expect("must boot cleanly when feed files do not yet exist"),
        );
        assert!(enricher.provenance().is_empty());

        // 2. Dev mode (`use_demo_fallback = true`) keeps built-in demo fallback when absent.
        let dev_enricher = IngestEnricher::from_feed_paths_allow_missing(
            Some(&mmdb_path),
            Some(&ioc_path),
            true,
        )
        .expect("dev fallback must boot cleanly");
        assert!(!dev_enricher.provenance().is_empty());

        // 3. Hot-reloader picks up `ioc.json` the moment `.nanfeed` extraction writes it!
        let mut reloader =
            EnrichmentFeedReloader::new(Arc::clone(&enricher), Some(mmdb_path.clone()), Some(ioc_path.clone()));
        let r0 = reloader.poll_once();
        assert!(!r0.ioc_reloaded);
        assert!(r0.errors.is_empty());

        let ioc_payload = serde_json::json!({
            "revision": "nanfeed-seq-7",
            "provider": "platform_feeds",
            "entries": [{
                "indicator": "bad-c2.nanfeed.test",
                "ioc_type": "domain",
                "provider": "threatfox",
                "threat_type": "c2",
                "confidence": 95
            }]
        });
        std::fs::write(&ioc_path, serde_json::to_vec(&ioc_payload).unwrap()).unwrap();

        let r1 = reloader.poll_once();
        assert!(r1.ioc_reloaded, "reloader must hot-load newly created ioc.json");
        assert!(r1.errors.is_empty());

        let mut rec = OcsfRecord {
            id: [1u8; 16],
            event_time_ms: 1_766_000_000_000,
            ingest_time_ms: 1_766_000_000_000,
            class_uid: 4003,
            ocsf_version: OcsfVersion::V1_9,
            source_type_id: 1,
            source_type: "dns".into(),
            payload: json!({
                "class_uid": 4003,
                "query": { "hostname": "bad-c2.nanfeed.test" }
            }),
            wire_bytes: 64,
            matched_rule_ids: Vec::new(),
        };
        let stats = enricher.enrich_record(&mut rec, &EnrichmentGrant::all_enabled());
        assert_eq!(stats.ioc_hits, 1);

        // 4. Corrupt existing file MUST still fail loudly on startup!
        std::fs::write(&ioc_path, b"{not valid json").unwrap();
        assert!(
            IngestEnricher::from_feed_paths_allow_missing(Some(&mmdb_path), Some(&ioc_path), false)
                .is_err(),
            "corrupt existing feed file must still fail loudly"
        );
    }

    #[test]
    fn design_3a_lossless_builder_state_round_trip_has_zero_host_inflation_and_exact_days() {
        let base_ms = 1_766_500_000_000i64 - 1_766_500_000_000i64 % MS_PER_DAY;
        let d1 = base_ms - 10 * MS_PER_DAY;
        let d2 = base_ms - 2 * MS_PER_DAY;
        let obs = |kind, v: &str, host: u64, ts: i64| PrevalenceObservation {
            kind,
            value: v.into(),
            host_hash: host,
            event_time_ms: ts,
            count: 1,
        };
        let sidecar = |id: &str, tenant: &str, o: Vec<PrevalenceObservation>| SegmentPrevalenceSidecar {
            segment_id: id.into(),
            tenant_id: tenant.into(),
            min_event_time_ms: o.iter().map(|x| x.event_time_ms).min().unwrap(),
            max_event_time_ms: o.iter().map(|x| x.event_time_ms).max().unwrap(),
            observations: o,
        };
        let dom = PrevalenceEntityKind::Domain;
        let ip = PrevalenceEntityKind::DestIp;
        // Rare domain: hosts 1..=3 on day d1, hosts 2..=4 on day d2 (4 distinct, multi-day).
        let mut history = vec![
            sidecar("s1", "tenant-a", (1..=3).map(|h| obs(dom, "rare.example.com", h, d1 + h as i64)).collect()),
            sidecar("s2", "tenant-a", (2..=4).map(|h| obs(dom, "rare.example.com", h, d2 + h as i64)).collect()),
        ];
        // Common IP on 40 hosts (HLL) for another tenant.
        history.push(sidecar(
            "s3",
            "tenant-b",
            (0..40u64).map(|h| obs(ip, "1.1.1.1", 10_000 + h, d2 + h as i64)).collect(),
        ));

        let mut before = PrevalenceBuilder::new(30);
        for sc in &history {
            before.fold_sidecar(sc);
        }
        let state = before.to_state_bytes(0).unwrap();

        // Restart: fresh builder seeded from the lossless state.
        let mut after = PrevalenceBuilder::new(30);
        assert_eq!(
            after.seed_from_persisted(Some(&state), None),
            PrevalenceSeedOutcome::Lossless { entities: 2 }
        );
        // The same real hosts are observed again after the restart (and one new host).
        let replay = vec![
            sidecar("s4", "tenant-a", vec![obs(dom, "rare.example.com", 1, base_ms), obs(dom, "rare.example.com", 4, base_ms + 1), obs(dom, "rare.example.com", 5, base_ms + 2)]),
            sidecar("s5", "tenant-b", (0..40u64).map(|h| obs(ip, "1.1.1.1", 10_000 + h, base_ms + h as i64)).collect()),
        ];
        for sc in &replay {
            before.fold_sidecar(sc);
            after.fold_sidecar(sc);
        }
        let snap_ref = before.build_snapshot("ref", base_ms + 10);
        let snap_new = after.build_snapshot("new", base_ms + 10);
        let rare_ref = snap_ref.lookup_for_tenant("tenant-a", dom, "rare.example.com").unwrap();
        let rare_new = snap_new.lookup_for_tenant("tenant-a", dom, "rare.example.com").unwrap();
        assert_eq!(rare_new.host_count, 5, "hosts 1..=5, zero inflation from the restart");
        assert!(rare_new.is_exact);
        assert_eq!(rare_ref, rare_new);
        assert_eq!(
            snap_ref.lookup_for_tenant("tenant-b", ip, "1.1.1.1"),
            snap_new.lookup_for_tenant("tenant-b", ip, "1.1.1.1"),
            "HLL registers persisted exactly"
        );
        assert_eq!(snap_ref.snapshot_sha256, snap_new.snapshot_sha256);

        // Exact multi-day buckets: expiring day d1 drops host 1-only history in both builders.
        let expire_at = d1 + 30 * MS_PER_DAY + MS_PER_DAY;
        before.evict_expired(expire_at);
        after.evict_expired(expire_at);
        let r1 = before.build_snapshot("r", expire_at);
        let r2 = after.build_snapshot("r", expire_at);
        let rare_after = r2.lookup_for_tenant("tenant-a", dom, "rare.example.com").unwrap();
        assert_eq!(rare_after.host_count, 5, "host 1 still seen on base day");
        assert_eq!(rare_after.first_seen_ms, d2 + 2, "d1 bucket expired exactly");
        assert_eq!(r1.snapshot_sha256, r2.snapshot_sha256);

        // Re-encoding is deterministic.
        assert_eq!(after.to_state_bytes(0).unwrap(), after.to_state_bytes(0).unwrap());
    }

    #[test]
    fn design_3a_v1_snapshot_fallback_when_state_missing_or_corrupt() {
        let base_ms = 1_766_500_000_000i64;
        let mut pb = PrevalenceBuilder::new(30);
        pb.fold_sidecar(&SegmentPrevalenceSidecar {
            segment_id: "s".into(),
            tenant_id: "tenant-a".into(),
            min_event_time_ms: base_ms,
            max_event_time_ms: base_ms,
            observations: vec![PrevalenceObservation {
                kind: PrevalenceEntityKind::Domain,
                value: "v1.example.com".into(),
                host_hash: 7,
                event_time_ms: base_ms,
                count: 1,
            }],
        });
        let v1 = pb.build_snapshot("v1", base_ms);
        let mut state = pb.to_state_bytes(0).unwrap();

        let mut a = PrevalenceBuilder::new(30);
        assert_eq!(
            a.seed_from_persisted(None, Some(&v1)),
            PrevalenceSeedOutcome::LegacySnapshot { entities: 1 }
        );
        // A corrupted v2 state never half-seeds: it falls back to the v1 snapshot.
        let last = state.len() - 1;
        state[last] ^= 0xFF;
        let mut b = PrevalenceBuilder::new(30);
        assert!(b.seed_from_state_bytes(&state).is_err());
        assert_eq!(
            b.seed_from_persisted(Some(&state), Some(&v1)),
            PrevalenceSeedOutcome::LegacySnapshot { entities: 1 }
        );
        assert!(PrevalenceBuilder::new(30).seed_from_state_bytes(b"OCSFPVS1garbage-garbage-garbage").is_err());
        assert_eq!(PrevalenceBuilder::new(30).seed_from_persisted(None, None), PrevalenceSeedOutcome::Empty);
        assert_eq!(
            b.build_snapshot("x", base_ms)
                .lookup_for_tenant("tenant-a", PrevalenceEntityKind::Domain, "v1.example.com")
                .unwrap()
                .host_count,
            1
        );
    }

    fn a1_sidecar(tenant: &str, obs: Vec<PrevalenceObservation>) -> SegmentPrevalenceSidecar {
        SegmentPrevalenceSidecar {
            segment_id: "a1".into(),
            tenant_id: tenant.into(),
            min_event_time_ms: obs.iter().map(|o| o.event_time_ms).min().unwrap(),
            max_event_time_ms: obs.iter().map(|o| o.event_time_ms).max().unwrap(),
            observations: obs,
        }
    }

    fn a1_obs(value: &str, host: u64, ts: i64) -> PrevalenceObservation {
        PrevalenceObservation {
            kind: PrevalenceEntityKind::Domain,
            value: value.into(),
            host_hash: host,
            event_time_ms: ts,
            count: 1,
        }
    }

    /// Hand-build a state blob (any header `body_len`) around an arbitrary body.
    fn a1_state_blob(body: &[u8], header_body_len: u64) -> Vec<u8> {
        let compressed = zstd::bulk::compress(body, 3).unwrap();
        let mut out = Vec::new();
        out.extend_from_slice(&PREVALENCE_BUILDER_STATE_MAGIC);
        out.extend_from_slice(&PREVALENCE_BUILDER_STATE_VERSION.to_le_bytes());
        out.extend_from_slice(&header_body_len.to_le_bytes());
        out.extend_from_slice(&xxhash_rust::xxh3::xxh3_64(&compressed).to_le_bytes());
        out.extend_from_slice(&compressed);
        out
    }

    #[test]
    fn p1_6_state_decode_never_trusts_header_body_len() {
        let base_ms = 1_766_500_000_000i64;
        let mut pb = PrevalenceBuilder::new(30);
        pb.fold_sidecar(&a1_sidecar("t", vec![a1_obs("x.example.com", 1, base_ms)]));
        let body = bincode::serialize(&pb.capture_state(base_ms).0).unwrap();

        // Forged header: claims the 512 MiB cap for a tiny body. The old `bulk::decompress`
        // reserved `body_len` up front and then ACCEPTED the blob; it must now be rejected.
        let forged = a1_state_blob(&body, MAX_PREVALENCE_BUILDER_STATE_BYTES as u64);
        let err = DecodedPrevalenceState::decode(&forged).unwrap_err();
        assert!(format!("{err:#}").contains("header says"), "{err:#}");
        assert!(PrevalenceBuilder::new(30).seed_from_state_bytes(&forged).is_err());

        // Zstd bomb: a header that understates the body. Decoding stops after body_len + 1
        // bytes instead of inflating 64 MiB of zeros.
        let bomb = a1_state_blob(&vec![0u8; 64 * 1024 * 1024], 1024);
        let err = DecodedPrevalenceState::decode(&bomb).unwrap_err();
        assert!(format!("{err:#}").contains("1025 bytes"), "{err:#}");

        // An honest header still round-trips.
        let honest = a1_state_blob(&body, body.len() as u64);
        assert_eq!(DecodedPrevalenceState::decode(&honest).unwrap().entity_count(), 1);
    }

    #[test]
    fn p1_6_stale_state_loses_to_newer_snapshot_after_rollback() {
        let base_ms = 1_766_500_000_000i64;
        let mut pb = PrevalenceBuilder::new(30);
        pb.fold_sidecar(&a1_sidecar("t", vec![a1_obs("old.example.com", 1, base_ms)]));
        let state = pb.to_state_bytes(base_ms).unwrap();
        let paired_snap = pb.build_snapshot("paired", base_ms);

        // An N-1 binary (no `.state` writer) kept publishing: the snapshot moved on.
        let mut n1 = pb.clone();
        n1.fold_sidecar(&a1_sidecar("t", vec![a1_obs("new.example.com", 2, base_ms + 1_000)]));
        let newer_snap = n1.build_snapshot("n-1", base_ms + 5_000);

        let mut stale = PrevalenceBuilder::new(30);
        assert_eq!(
            stale.seed_from_persisted(Some(&state), Some(&newer_snap)),
            PrevalenceSeedOutcome::LegacySnapshot { entities: 2 },
            "a state older than the snapshot must not win"
        );
        assert!(stale
            .build_snapshot("x", base_ms + 5_000)
            .lookup_for_tenant("t", PrevalenceEntityKind::Domain, "new.example.com")
            .is_some());

        let mut paired = PrevalenceBuilder::new(30);
        assert_eq!(
            paired.seed_from_persisted(Some(&state), Some(&paired_snap)),
            PrevalenceSeedOutcome::Lossless { entities: 1 },
            "a state paired with (or newer than) the snapshot wins"
        );
        assert!(DecodedPrevalenceState::decode(&state).unwrap().is_current_for(None));
    }

    #[test]
    fn p1_6_seed_bounds_and_normalizes_untrusted_state() {
        let now = 1_766_500_000_000i64;
        let day = |d: i64| PersistedDayBucket {
            day: (now.div_euclid(MS_PER_DAY) - d) as i32,
            first_seen_ms: now - d * MS_PER_DAY,
            last_seen_ms: now - d * MS_PER_DAY,
            event_count: 1,
            hosts: PersistedHostSketch::Exact(vec![7]),
        };
        let state = PrevalenceBuilderStateV2 {
            window_days: 30,
            max_seen_event_ms: now,
            entities: vec![
                // 100 days (window 30 + 2 allowed) incl. long-expired ones, un-normalized key.
                PersistedPrevalenceEntity {
                    tenant_id: "  t  ".into(),
                    kind: PrevalenceEntityKind::Domain,
                    value: "  MiXeD.Example.COM ".into(),
                    days: (0..100).map(day).collect(),
                },
                // An "exact" host list far over PREVALENCE_EXACT_LIMIT is rejected.
                PersistedPrevalenceEntity {
                    tenant_id: "t".into(),
                    kind: PrevalenceEntityKind::Domain,
                    value: "oversized.example.com".into(),
                    days: vec![PersistedDayBucket {
                        hosts: PersistedHostSketch::Exact((0..10_000).collect()),
                        ..day(0)
                    }],
                },
                // Only expired days: dropped entirely, never occupying a cap slot.
                PersistedPrevalenceEntity {
                    tenant_id: "t".into(),
                    kind: PrevalenceEntityKind::Domain,
                    value: "expired.example.com".into(),
                    days: vec![day(90)],
                },
            ],
            snapshot_built_at_ms: now,
        };
        let blob = encode_prevalence_builder_state(&state).unwrap();
        let mut pb = PrevalenceBuilder::new(30);
        assert_eq!(pb.seed_from_state_bytes(&blob).unwrap(), 1);
        let snap = pb.build_snapshot("x", now);
        let rec = snap
            .lookup_for_tenant("t", PrevalenceEntityKind::Domain, "mixed.example.com")
            .expect("key normalized like fold_sidecar");
        assert_eq!(rec.event_count, 31, "only the 31 in-window days (0..=30) survive");
        assert_eq!(rec.first_seen_ms, now - 30 * MS_PER_DAY);
        assert!(snap
            .lookup_for_tenant("t", PrevalenceEntityKind::Domain, "oversized.example.com")
            .is_none());
        assert!(snap
            .lookup_for_tenant("t", PrevalenceEntityKind::Domain, "expired.example.com")
            .is_none());

        // Expired entities are dropped BEFORE the entity cap: with room for one entity the live
        // one is kept even though the expired one sorts first.
        let mut capped = PrevalenceBuilder::new(30).with_max_entities(1);
        let mut st2 = state.clone();
        st2.entities.swap(0, 2);
        capped.seed_from_state_bytes(&encode_prevalence_builder_state(&st2).unwrap()).unwrap();
        assert_eq!(capped.len(), 1);
        assert!(capped
            .build_snapshot("y", now)
            .lookup_for_tenant("t", PrevalenceEntityKind::Domain, "mixed.example.com")
            .is_some());
    }

    #[test]
    fn p0_1_filter_state_bytes_drops_subject_and_keeps_pairing() {
        let base_ms = 1_766_500_000_000i64;
        let mut pb = PrevalenceBuilder::new(30);
        pb.fold_sidecar(&a1_sidecar(
            "t",
            vec![a1_obs("erase-me.example.com", 1, base_ms), a1_obs("keep.example.com", 2, base_ms)],
        ));
        let state = pb.to_state_bytes(base_ms).unwrap();
        assert!(filter_prevalence_state_bytes(&state, |_, _, _| true).unwrap().is_none());
        let clean = filter_prevalence_state_bytes(&state, |t, _, v| {
            !(t == "t" && v == "erase-me.example.com")
        })
        .unwrap()
        .expect("subject removed");
        let decoded = DecodedPrevalenceState::decode(&clean).unwrap();
        assert_eq!(decoded.entity_count(), 1);
        assert_eq!(decoded.snapshot_built_at_ms(), base_ms, "pairing with the snapshot preserved");
        let mut restarted = PrevalenceBuilder::new(30);
        restarted.seed_from_state_bytes(&clean).unwrap();
        let snap = restarted.build_snapshot("r", base_ms);
        assert!(snap
            .lookup_for_tenant("t", PrevalenceEntityKind::Domain, "erase-me.example.com")
            .is_none());
        assert!(snap
            .lookup_for_tenant("t", PrevalenceEntityKind::Domain, "keep.example.com")
            .is_some());
    }

    #[test]
    fn p0_1_n_minus_1_snapshot_only_scrub_never_resurrects_from_state() {
        let base_ms = 1_766_500_000_000i64;
        let mut pb = PrevalenceBuilder::new(30);
        pb.fold_sidecar(&a1_sidecar(
            "t",
            vec![a1_obs("erase-me.example.com", 1, base_ms), a1_obs("keep.example.com", 2, base_ms)],
        ));
        let state = pb.to_state_bytes(base_ms).unwrap();
        // An N-1 eraser scrubs only the snapshot (same built_at, `-gdpr` revision).
        let mut snap = (*pb.build_snapshot("live-r1", base_ms)).clone();
        snap.tenant_entries.retain(|(_, _, v), _| v != "erase-me.example.com");
        snap.revision.push_str("-gdpr");

        let mut restarted = PrevalenceBuilder::new(30);
        assert_eq!(
            restarted.seed_from_persisted(Some(&state), Some(&snap)),
            PrevalenceSeedOutcome::Lossless { entities: 1 }
        );
        let rebuilt = restarted.build_snapshot("r", base_ms);
        assert!(rebuilt
            .lookup_for_tenant("t", PrevalenceEntityKind::Domain, "erase-me.example.com")
            .is_none());
        assert!(rebuilt
            .lookup_for_tenant("t", PrevalenceEntityKind::Domain, "keep.example.com")
            .is_some());
    }

    #[test]
    fn w10_p1_4_prevalence_builder_seed_from_snapshot_preserves_exact_approx_and_merges() {
        let base_ms = 1_766_500_000_000i64;
        let old_day_ms = base_ms - 20 * MS_PER_DAY;

        let mut pb1 = PrevalenceBuilder::new(30);
        // Exact rare domain seen on 3 hosts 20 days ago for tenant-a
        pb1.fold_sidecar(&SegmentPrevalenceSidecar {
            segment_id: "seg-old-1".into(),
            tenant_id: "tenant-a".into(),
            min_event_time_ms: old_day_ms,
            max_event_time_ms: old_day_ms + 1_000,
            observations: vec![
                PrevalenceObservation {
                    kind: PrevalenceEntityKind::Domain,
                    value: "rare-20d.example.com".into(),
                    host_hash: 101,
                    event_time_ms: old_day_ms,
                    count: 2,
                },
                PrevalenceObservation {
                    kind: PrevalenceEntityKind::Domain,
                    value: "rare-20d.example.com".into(),
                    host_hash: 102,
                    event_time_ms: old_day_ms + 500,
                    count: 3,
                },
                PrevalenceObservation {
                    kind: PrevalenceEntityKind::Domain,
                    value: "rare-20d.example.com".into(),
                    host_hash: 103,
                    event_time_ms: old_day_ms + 1_000,
                    count: 1,
                },
            ],
        });
        // Common IP seen on 40 hosts (HLL64 approx!) for tenant-b
        let many_obs: Vec<PrevalenceObservation> = (0..40u64)
            .map(|h| PrevalenceObservation {
                kind: PrevalenceEntityKind::DestIp,
                value: "1.1.1.1".into(),
                host_hash: 10_000 + h,
                event_time_ms: old_day_ms + h as i64 * 10,
                count: 5,
            })
            .collect();
        pb1.fold_sidecar(&SegmentPrevalenceSidecar {
            segment_id: "seg-old-2".into(),
            tenant_id: "tenant-b".into(),
            min_event_time_ms: old_day_ms,
            max_event_time_ms: old_day_ms + 500,
            observations: many_obs,
        });

        let snap1 = pb1.build_snapshot("rev-1", old_day_ms + 2_000);
        let orig_approx_count = snap1
            .lookup_for_tenant("tenant-b", PrevalenceEntityKind::DestIp, "1.1.1.1")
            .unwrap()
            .host_count;
        assert!(orig_approx_count > 16);

        // Simulate restart: new empty builder seeded from `snap1`, then folds a new sidecar!
        let mut pb2 = PrevalenceBuilder::new(30);
        let seeded = pb2.seed_from_snapshot(&snap1);
        assert_eq!(seeded, 2);

        pb2.fold_sidecar(&SegmentPrevalenceSidecar {
            segment_id: "seg-new-1".into(),
            tenant_id: "tenant-a".into(),
            min_event_time_ms: base_ms,
            max_event_time_ms: base_ms + 1_000,
            observations: vec![
                PrevalenceObservation {
                    kind: PrevalenceEntityKind::Domain,
                    value: "rare-20d.example.com".into(),
                    host_hash: 204,
                    event_time_ms: base_ms,
                    count: 4,
                },
                PrevalenceObservation {
                    kind: PrevalenceEntityKind::Domain,
                    value: "brand-new.example.com".into(),
                    host_hash: 204,
                    event_time_ms: base_ms + 1_000,
                    count: 1,
                },
            ],
        });

        let snap2 = pb2.build_snapshot("rev-2", base_ms + 2_000);
        let rare = snap2
            .lookup_for_tenant("tenant-a", PrevalenceEntityKind::Domain, "rare-20d.example.com")
            .expect("20-day-old entity must survive restart");
        assert_eq!(rare.host_count, 4, "3 restored hosts + 1 new host = 4");
        assert!(rare.is_exact);
        assert_eq!(rare.first_seen_ms, old_day_ms);
        assert_eq!(rare.last_seen_ms, base_ms);
        assert_eq!(rare.event_count, 10, "6 prior events + 4 new events = 10");

        let new_dom = snap2
            .lookup_for_tenant("tenant-a", PrevalenceEntityKind::Domain, "brand-new.example.com")
            .expect("new entity must be present");
        assert_eq!(new_dom.host_count, 1);

        let common_b = snap2
            .lookup_for_tenant("tenant-b", PrevalenceEntityKind::DestIp, "1.1.1.1")
            .expect("tenant-b approx entity must survive restart");
        assert_eq!(common_b.host_count, orig_approx_count);
        assert!(!common_b.is_exact);
        assert!(
            snap2
                .lookup_for_tenant("tenant-a", PrevalenceEntityKind::DestIp, "1.1.1.1")
                .is_none(),
            "tenant isolation must hold across restore"
        );
    }

    #[test]
    fn v261_prevalence_builder_quota_protection_and_lossless_disk_spill() {
        #[derive(Debug, Default)]
        struct MockSpillSink {
            batches: std::sync::Mutex<Vec<Vec<PrevalenceSpillRecord>>>,
            fail_next: std::sync::atomic::AtomicBool,
        }

        impl PrevalenceSpillSink for MockSpillSink {
            fn write_spill_batch(&self, records: Vec<PrevalenceSpillRecord>) -> anyhow::Result<usize> {
                if self.fail_next.swap(false, Ordering::SeqCst) {
                    anyhow::bail!("simulated disk full");
                }
                let n = records.len();
                self.batches.lock().unwrap().push(records);
                Ok(n)
            }
        }

        let base_ms = 1_766_500_000_000i64;
        let sink = Arc::new(MockSpillSink::default());
        let mut pb = PrevalenceBuilder::new(30)
            .with_max_entities(500)
            .with_spill_sink(Arc::clone(&sink) as Arc<dyn PrevalenceSpillSink>);

        // Seed 100 RegisteredDomain + 100 ParentChildProcess with OLDER timestamps (tier 0),
        // then flood 2,000 NEWER FileHash entries into a 500-entity RAM cap.
        let mut reg_obs = Vec::with_capacity(100);
        for i in 0..100usize {
            reg_obs.push(PrevalenceObservation {
                kind: PrevalenceEntityKind::RegisteredDomain,
                value: format!("reg-{i}.example.com"),
                host_hash: 10,
                event_time_ms: base_ms,
                count: 1,
            });
        }
        pb.fold_sidecar(&SegmentPrevalenceSidecar {
            segment_id: "seg-reg".into(),
            tenant_id: "tenant-a".into(),
            min_event_time_ms: base_ms,
            max_event_time_ms: base_ms,
            observations: reg_obs,
        });

        let mut pc_obs = Vec::with_capacity(100);
        for i in 0..100usize {
            pc_obs.push(PrevalenceObservation {
                kind: PrevalenceEntityKind::ParentChildProcess,
                value: format!("explorer.exe->app-{i}.exe"),
                host_hash: 20,
                event_time_ms: base_ms,
                count: 1,
            });
        }
        pb.fold_sidecar(&SegmentPrevalenceSidecar {
            segment_id: "seg-pc".into(),
            tenant_id: "tenant-a".into(),
            min_event_time_ms: base_ms,
            max_event_time_ms: base_ms,
            observations: pc_obs,
        });

        let mut fh_obs = Vec::with_capacity(2_000);
        for i in 0..2_000usize {
            fh_obs.push(PrevalenceObservation {
                kind: PrevalenceEntityKind::FileHash,
                value: format!("{i:064x}"),
                host_hash: 30,
                event_time_ms: base_ms + 10_000 + i as i64,
                count: 1,
            });
        }
        pb.fold_sidecar(&SegmentPrevalenceSidecar {
            segment_id: "seg-fh-flood".into(),
            tenant_id: "tenant-a".into(),
            min_event_time_ms: base_ms + 10_000,
            max_event_time_ms: base_ms + 12_000,
            observations: fh_obs,
        });

        assert!(pb.len() <= 500, "RAM cap must be enforced: len={}", pb.len());
        let counts = pb.per_kind_counts();
        assert_eq!(
            counts[PrevalenceEntityKind::RegisteredDomain.wire_tag() as usize],
            100,
            "100% of RegisteredDomain must survive FileHash flood"
        );
        assert_eq!(
            counts[PrevalenceEntityKind::ParentChildProcess.wire_tag() as usize],
            100,
            "100% of ParentChildProcess must survive FileHash flood"
        );
        let fh_in_ram = counts[PrevalenceEntityKind::FileHash.wire_tag() as usize];
        assert!(
            fh_in_ram > 0 && fh_in_ram <= 300,
            "FileHash should fill remaining RAM slots work-conservingly, got {fh_in_ram}"
        );

        let expected_spilled = 2_000 - fh_in_ram;
        assert_eq!(pb.spilled_entities_total(), expected_spilled as u64);

        {
            let batches = sink.batches.lock().unwrap();
            assert!(!batches.is_empty(), "evicted FileHash batches must spill to sink");
            let total_spilled: usize = batches.iter().map(Vec::len).sum();
            assert_eq!(total_spilled, expected_spilled);
            for batch in batches.iter() {
                for rec in batch {
                    assert_eq!(
                        rec.kind,
                        PrevalenceEntityKind::FileHash,
                        "only excess FileHash should be evicted and spilled"
                    );
                    assert_eq!(rec.days.len(), 1);
                    assert_eq!(rec.days[0].event_count, 1);
                    assert!(rec.days[0].first_seen_secs > 0);
                    assert_eq!(
                        rec.days[0].hosts,
                        PrevalenceSpillHostSketch::Exact(vec![30])
                    );
                }
            }
        }

        // Export current hot-RAM entries for disk compaction and verify canonical key hashes.
        let exported = pb.export_spill_records();
        assert_eq!(exported.len(), pb.len());
        let reg0_kh = prevalence_disk_key_hash(
            "tenant-a",
            PrevalenceEntityKind::RegisteredDomain,
            "reg-0.example.com",
        );
        let pc0_kh = prevalence_disk_key_hash(
            "tenant-a",
            PrevalenceEntityKind::ParentChildProcess,
            "explorer.exe->app-0.exe",
        );
        assert!(exported
            .iter()
            .any(|r| r.key_hash == reg0_kh && r.kind == PrevalenceEntityKind::RegisteredDomain));
        assert!(exported
            .iter()
            .any(|r| r.key_hash == pc0_kh && r.kind == PrevalenceEntityKind::ParentChildProcess));

        // Spill failure must warn and STILL evict from RAM so the compactor never OOMs.
        sink.fail_next.store(true, Ordering::SeqCst);
        let extra_fh: Vec<PrevalenceObservation> = (2_000..2_100usize)
            .map(|i| PrevalenceObservation {
                kind: PrevalenceEntityKind::FileHash,
                value: format!("{i:064x}"),
                host_hash: 31,
                event_time_ms: base_ms + 20_000 + i as i64,
                count: 1,
            })
            .collect();
        pb.fold_sidecar(&SegmentPrevalenceSidecar {
            segment_id: "seg-fh-err".into(),
            tenant_id: "tenant-a".into(),
            min_event_time_ms: base_ms + 22_000,
            max_event_time_ms: base_ms + 22_100,
            observations: extra_fh,
        });
        assert!(pb.len() <= 500, "RAM cap must hold even if spill sink fails");
        let counts_after = pb.per_kind_counts();
        assert_eq!(
            counts_after[PrevalenceEntityKind::RegisteredDomain.wire_tag() as usize],
            100
        );
        assert_eq!(
            counts_after[PrevalenceEntityKind::ParentChildProcess.wire_tag() as usize],
            100
        );

        pb.set_spill_sink(None);
    }

    #[test]
    fn v261_stamp_prevalence_scalars_all_8_kinds_n_minus_1_and_disk_tier() {
        use crate::types::PrevalenceDiskLookup;

        #[derive(Debug)]
        struct MockDiskLookup {
            records: HashMap<u128, PrevalenceRecord>,
            kind_counts: [u64; PrevalenceEntityKind::COUNT],
        }

        impl PrevalenceDiskLookup for MockDiskLookup {
            fn lookup_for_tenant(
                &self,
                tenant_id: &str,
                kind: PrevalenceEntityKind,
                normalized_value: &str,
            ) -> Option<PrevalenceRecord> {
                let kh = prevalence_disk_key_hash(tenant_id, kind, normalized_value);
                self.records.get(&kh).cloned()
            }

            fn entry_count(&self) -> u64 {
                self.records.len() as u64
            }

            fn kind_counts(&self) -> [u64; PrevalenceEntityKind::COUNT] {
                self.kind_counts
            }

            fn file_bytes(&self) -> u64 {
                4096
            }

            fn erasure_generation(&self) -> u64 {
                0
            }

            fn file_sha256(&self) -> &str {
                "0000000000000000000000000000000000000000000000000000000000000000"
            }
        }

        let base_ms = 1_766_500_000_000i64;
        let add_entity = |pb: &mut PrevalenceBuilder,
                          tenant: &str,
                          kind: PrevalenceEntityKind,
                          val: &str,
                          hosts: u64| {
            let obs: Vec<PrevalenceObservation> = (1..=hosts)
                .map(|h| PrevalenceObservation {
                    kind,
                    value: val.to_string(),
                    host_hash: h,
                    event_time_ms: base_ms + h as i64,
                    count: 1,
                })
                .collect();
            pb.fold_sidecar(&SegmentPrevalenceSidecar {
                segment_id: format!("seg-{}-{val}", kind.as_str()),
                tenant_id: tenant.to_string(),
                min_event_time_ms: base_ms,
                max_event_time_ms: base_ms + hosts as i64,
                observations: obs,
            });
        };

        // 1. Full 8-kind snapshot stamps every kind + accurate `prevalence_min`.
        let mut full_pb = PrevalenceBuilder::new(30);
        let hash_a = "a".repeat(64);
        add_entity(&mut full_pb, "tenant-a", PrevalenceEntityKind::FileHash, &hash_a, 12);
        add_entity(
            &mut full_pb,
            "tenant-a",
            PrevalenceEntityKind::Domain,
            "sub.rare-cdn.example.com",
            7,
        );
        add_entity(
            &mut full_pb,
            "tenant-a",
            PrevalenceEntityKind::RegisteredDomain,
            "example.com",
            15,
        );
        add_entity(&mut full_pb, "tenant-a", PrevalenceEntityKind::DestIp, "198.51.100.42", 9);
        add_entity(&mut full_pb, "tenant-a", PrevalenceEntityKind::SrcIp, "203.0.113.10", 4);
        add_entity(&mut full_pb, "tenant-a", PrevalenceEntityKind::WebSrcIp, "192.0.2.77", 3);
        add_entity(&mut full_pb, "tenant-a", PrevalenceEntityKind::ProcessName, "curl", 11);
        add_entity(
            &mut full_pb,
            "tenant-a",
            PrevalenceEntityKind::ParentChildProcess,
            "bash->curl",
            2,
        );
        add_entity(
            &mut full_pb,
            "tenant-a",
            PrevalenceEntityKind::ParentChildProcess,
            "cmd.exe->curl",
            6,
        );
        let full_snap = full_pb.build_snapshot("v261-full", base_ms + 1_000);
        for kind in PrevalenceEntityKind::ALL {
            assert!(
                full_snap.tracks_kind(kind),
                "full snapshot must track {kind:?}"
            );
        }

        // Non-web process/network event stamps all non-web kinds (NOT `prevalence_web_src_ip`).
        let mut non_web = json!({
            "class_uid": 1007,
            "dst_endpoint": {
                "ip": "::ffff:198.51.100.42",
                "domain": "SUB.RARE-CDN.EXAMPLE.COM."
            },
            "src_endpoint": { "ip": "203.0.113.10" },
            "process": {
                "file": {
                    "path": "/usr/bin/curl",
                    "hashes": [{ "value": hash_a.to_ascii_uppercase() }]
                },
                "parent_process": { "file": { "path": "/bin/bash" } }
            }
        });
        assert!(stamp_prevalence_scalars("tenant-a", &mut non_web, &full_snap));
        assert_eq!(non_web["prevalence_file_hash"], 12);
        assert_eq!(non_web["prevalence_domain"], 7);
        assert_eq!(non_web["prevalence_registered_domain"], 15);
        assert_eq!(non_web["prevalence_dst_ip"], 9);
        assert_eq!(non_web["prevalence_src_ip"], 4);
        assert!(non_web.get("prevalence_web_src_ip").is_none());
        assert_eq!(non_web["prevalence_process_name"], 11);
        assert_eq!(non_web["prevalence_parent_child"], 2);
        assert_eq!(non_web["prevalence_min"], 2);

        // Parent process fallback to `actor.process.file.path` when `process.parent_process` is absent.
        let mut actor_parent_ev = json!({
            "class_uid": 1007,
            "process": { "name": "curl" },
            "actor": { "process": { "file": { "path": "C:\\Windows\\System32\\CMD.EXE" } } }
        });
        assert!(stamp_prevalence_scalars(
            "tenant-a",
            &mut actor_parent_ev,
            &full_snap
        ));
        assert_eq!(actor_parent_ev["prevalence_process_name"], 11);
        assert_eq!(actor_parent_ev["prevalence_parent_child"], 6);
        assert_eq!(actor_parent_ev["prevalence_min"], 6);

        // Web event (`class_uid == 4002`) behind private reverse proxy (`src_endpoint.ip = 10.0.0.5`)
        // selects the RIGHTMOST public XFF hop (`192.0.2.77`), ignoring spoofed leftmost hop (`198.51.100.99`).
        let mut web = json!({
            "class_uid": 4002,
            "src_endpoint": { "ip": "10.0.0.5" },
            "dst_endpoint": { "ip": "198.51.100.42" },
            "http_request": {
                "x_forwarded_for": "198.51.100.99, 192.0.2.77, 10.1.2.3",
                "url": { "hostname": "sub.rare-cdn.example.com" }
            }
        });
        assert!(stamp_prevalence_scalars("tenant-a", &mut web, &full_snap));
        assert_eq!(web["prevalence_web_src_ip"], 3);
        assert!(web.get("prevalence_src_ip").is_none());
        assert_eq!(web["prevalence_dst_ip"], 9);
        assert_eq!(web["prevalence_domain"], 7);
        assert_eq!(web["prevalence_registered_domain"], 15);
        assert_eq!(web["prevalence_min"], 3);

        // Web event with direct public `src_endpoint.ip` prefers direct peer over spoofed XFF.
        let mut web_direct = json!({
            "class_uid": 4002,
            "src_endpoint": { "ip": "192.0.2.77" },
            "http_request": { "x_forwarded_for": ["198.51.100.99"] }
        });
        assert!(stamp_prevalence_scalars(
            "tenant-a",
            &mut web_direct,
            &full_snap
        ));
        assert_eq!(web_direct["prevalence_web_src_ip"], 3);
        assert!(web_direct.get("prevalence_src_ip").is_none());
        assert_eq!(web_direct["prevalence_min"], 3);

        // 2. Legacy v2.6.0 snapshot (ONLY Domain + DestIp) MUST NOT falsely stamp v2.6.1 kinds
        //    as `1` or drag `prevalence_min` down to `1` during N-1 rolling upgrades!
        let mut legacy_pb = PrevalenceBuilder::new(30);
        add_entity(
            &mut legacy_pb,
            "tenant-a",
            PrevalenceEntityKind::Domain,
            "sub.rare-cdn.example.com",
            7,
        );
        add_entity(&mut legacy_pb, "tenant-a", PrevalenceEntityKind::DestIp, "198.51.100.42", 9);
        let legacy_snap = legacy_pb.build_snapshot("v260-legacy", base_ms + 1_000);
        assert!(!legacy_snap.tracks_kind(PrevalenceEntityKind::RegisteredDomain));
        assert!(!legacy_snap.tracks_kind(PrevalenceEntityKind::SrcIp));
        assert!(!legacy_snap.tracks_kind(PrevalenceEntityKind::WebSrcIp));
        assert!(!legacy_snap.tracks_kind(PrevalenceEntityKind::ProcessName));
        assert!(!legacy_snap.tracks_kind(PrevalenceEntityKind::ParentChildProcess));

        let mut legacy_ev = json!({
            "class_uid": 1007,
            "dst_endpoint": {
                "ip": "198.51.100.42",
                "domain": "sub.rare-cdn.example.com"
            },
            "src_endpoint": { "ip": "203.0.113.10" },
            "process": {
                "name": "curl",
                "parent_process": { "name": "bash" }
            }
        });
        assert!(stamp_prevalence_scalars(
            "tenant-a",
            &mut legacy_ev,
            &legacy_snap
        ));
        assert_eq!(legacy_ev["prevalence_domain"], 7);
        assert_eq!(legacy_ev["prevalence_dst_ip"], 9);
        assert_eq!(
            legacy_ev["prevalence_min"], 7,
            "untracked v2.6.1 kinds must NOT drop prevalence_min to 1"
        );
        assert!(legacy_ev.get("prevalence_registered_domain").is_none());
        assert!(legacy_ev.get("prevalence_src_ip").is_none());
        assert!(legacy_ev.get("prevalence_web_src_ip").is_none());
        assert!(legacy_ev.get("prevalence_process_name").is_none());
        assert!(legacy_ev.get("prevalence_parent_child").is_none());

        // 3. Mock `PrevalenceDiskLookup` attached to `PrevalenceSnapshot` serves disk-only keys
        //    accurately during ingest stamping while enforcing strict tenant isolation.
        let hash_b = "b".repeat(64);
        let mut disk_records = HashMap::new();
        let mut kind_counts = [0u64; PrevalenceEntityKind::COUNT];
        let mut insert_disk = |tenant: &str, kind: PrevalenceEntityKind, val: &str, hosts: u32| {
            disk_records.insert(
                prevalence_disk_key_hash(tenant, kind, val),
                PrevalenceRecord {
                    host_count: hosts,
                    is_exact: hosts <= PREVALENCE_EXACT_LIMIT as u32,
                    first_seen_ms: base_ms,
                    last_seen_ms: base_ms,
                    event_count: hosts as u64,
                },
            );
            kind_counts[kind.wire_tag() as usize] += 1;
        };
        insert_disk("tenant-a", PrevalenceEntityKind::ProcessName, "powershell.exe", 14);
        insert_disk(
            "tenant-a",
            PrevalenceEntityKind::ParentChildProcess,
            "winword.exe->powershell.exe",
            2,
        );
        insert_disk("tenant-a", PrevalenceEntityKind::FileHash, &hash_b, 8);

        let disk_lookup: Arc<dyn PrevalenceDiskLookup> = Arc::new(MockDiskLookup {
            records: disk_records,
            kind_counts,
        });
        let disk_snap = PrevalenceSnapshot::default().with_disk_index(Some(disk_lookup));
        assert!(disk_snap.tracks_kind(PrevalenceEntityKind::ProcessName));
        assert!(disk_snap.tracks_kind(PrevalenceEntityKind::ParentChildProcess));
        assert!(!disk_snap.tracks_kind(PrevalenceEntityKind::RegisteredDomain));

        let mut disk_ev_a = json!({
            "class_uid": 1007,
            "process": {
                "name": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\PowerShell.EXE",
                "file": { "hashes": [{ "value": &hash_b }] },
                "parent_process": { "name": "WINWORD.EXE" }
            }
        });
        assert!(stamp_prevalence_scalars("tenant-a", &mut disk_ev_a, &disk_snap));
        assert_eq!(disk_ev_a["prevalence_process_name"], 14);
        assert_eq!(disk_ev_a["prevalence_parent_child"], 2);
        assert_eq!(disk_ev_a["prevalence_file_hash"], 8);
        assert_eq!(disk_ev_a["prevalence_min"], 2);

        // Tenant-b MUST NOT see tenant-a's disk-tier prevalence counts.
        let mut disk_ev_b = json!({
            "class_uid": 1007,
            "process": {
                "name": "powershell.exe",
                "file": { "hashes": [{ "value": &hash_b }] },
                "parent_process": { "name": "winword.exe" }
            }
        });
        assert!(stamp_prevalence_scalars("tenant-b", &mut disk_ev_b, &disk_snap));
        assert_eq!(disk_ev_b["prevalence_process_name"], 1);
        assert_eq!(disk_ev_b["prevalence_parent_child"], 1);
        assert_eq!(disk_ev_b["prevalence_file_hash"], 1);
        assert_eq!(disk_ev_b["prevalence_min"], 1);
    }

    #[test]
    fn n_minus_1_v260_decoder_reads_v261_8kind_ocsfpbs2_state_cleanly() {
        use bincode::Options;

        #[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
        enum LegacyKindV260 {
            FileHash,
            Domain,
            DestIp,
        }

        #[derive(Debug, Deserialize)]
        struct LegacyPersistedEntityV260 {
            tenant_id: String,
            kind: LegacyKindV260,
            value: String,
            days: Vec<PersistedDayBucket>,
        }

        #[allow(dead_code)]
        #[derive(Debug, Deserialize)]
        struct LegacyPrevalenceBuilderStateV260 {
            window_days: u16,
            max_seen_event_ms: i64,
            entities: Vec<LegacyPersistedEntityV260>,
            #[serde(default)]
            snapshot_built_at_ms: i64,
        }

        let base_ms = 1_766_800_000_000i64;
        let mut pb = PrevalenceBuilder::new(30);
        let samples: [(PrevalenceEntityKind, &str); 8] = [
            (
                PrevalenceEntityKind::FileHash,
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            ),
            (PrevalenceEntityKind::Domain, "sub.n1.example.com"),
            (PrevalenceEntityKind::DestIp, "198.51.100.77"),
            (PrevalenceEntityKind::RegisteredDomain, "example.com"),
            (PrevalenceEntityKind::SrcIp, "203.0.113.15"),
            (PrevalenceEntityKind::WebSrcIp, "192.0.2.99"),
            (PrevalenceEntityKind::ProcessName, "powershell.exe"),
            (
                PrevalenceEntityKind::ParentChildProcess,
                "winword.exe->powershell.exe",
            ),
        ];
        let obs: Vec<PrevalenceObservation> = samples
            .iter()
            .enumerate()
            .map(|(i, &(kind, val))| PrevalenceObservation {
                kind,
                value: val.to_string(),
                host_hash: (i as u64) + 100,
                event_time_ms: base_ms + (i as i64) * 1_000,
                count: (i as u32) + 1,
            })
            .collect();
        pb.fold_sidecar(&SegmentPrevalenceSidecar {
            segment_id: "seg-n1-state".into(),
            tenant_id: "tenant-n1".into(),
            min_event_time_ms: base_ms,
            max_event_time_ms: base_ms + 8_000,
            observations: obs,
        });

        let state_bytes = pb.to_state_bytes(base_ms + 10_000).expect("encode 8-kind state");

        // Verify OCSFPBS2 framing and simulate a v2.6.0 reader decoding with 3-variant enum.
        assert_eq!(&state_bytes[0..8], &PREVALENCE_BUILDER_STATE_MAGIC);
        assert_eq!(
            u32::from_le_bytes(state_bytes[8..12].try_into().unwrap()),
            PREVALENCE_BUILDER_STATE_VERSION
        );
        let body_len = u64::from_le_bytes(state_bytes[12..20].try_into().unwrap());
        let expected_xxh3 = u64::from_le_bytes(state_bytes[20..28].try_into().unwrap());
        let compressed = &state_bytes[28..];
        assert_eq!(xxhash_rust::xxh3::xxh3_64(compressed), expected_xxh3);
        let body = zstd::stream::decode_all(compressed).expect("decompress state body");
        assert_eq!(body.len() as u64, body_len);

        let v260_state: LegacyPrevalenceBuilderStateV260 = bincode::options()
            .with_fixint_encoding()
            .allow_trailing_bytes()
            .with_limit(MAX_PREVALENCE_BUILDER_STATE_BYTES as u64)
            .deserialize(&body)
            .expect("v2.6.0 decoder MUST decode v2.6.1 8-kind .state blob without InvalidTagEncoding");
        assert_eq!(v260_state.window_days, 30);
        assert_eq!(v260_state.snapshot_built_at_ms, base_ms + 10_000);
        assert_eq!(v260_state.entities.len(), 3, "v2.6.0 sees all 3 legacy kinds 0..=2");
        assert_eq!(v260_state.entities[0].kind, LegacyKindV260::FileHash);
        assert_eq!(v260_state.entities[1].kind, LegacyKindV260::Domain);
        assert_eq!(v260_state.entities[2].kind, LegacyKindV260::DestIp);
        assert_eq!(v260_state.entities[1].tenant_id, "tenant-n1");
        assert_eq!(v260_state.entities[1].value, "sub.n1.example.com");
        assert_eq!(v260_state.entities[1].days.len(), 1);

        // v2.6.1 decoder recovers ALL 8 kinds losslessly.
        let decoded = DecodedPrevalenceState::decode(&state_bytes).expect("v2.6.1 decode");
        assert_eq!(decoded.entity_count(), 8);
        assert_eq!(decoded.snapshot_built_at_ms(), base_ms + 10_000);

        let mut restored = PrevalenceBuilder::new(30);
        assert_eq!(restored.seed_from_decoded_state(decoded), 8);
        let restored_snap = restored.build_snapshot("restored", base_ms + 10_000);
        for &(kind, val) in &samples {
            assert!(
                restored_snap
                    .lookup_for_tenant("tenant-n1", kind, val)
                    .is_some(),
                "restored v2.6.1 builder missing {kind:?} {val}"
            );
        }

        // GDPR scrub of a v2.6.1 extension kind removes it cleanly and preserves remaining 7.
        let scrubbed = filter_prevalence_state_bytes(&state_bytes, |_t, kind, val| {
            !(kind == PrevalenceEntityKind::WebSrcIp && val == "192.0.2.99")
        })
        .expect("scrub v2.6.1 kind")
        .expect("scrub removed 1 entry");
        let after_scrub = DecodedPrevalenceState::decode(&scrubbed).expect("decode scrubbed");
        assert_eq!(after_scrub.entity_count(), 7);

        // Truncated PBEXT261 extension fails closed.
        let trunc_body = &body[..body.len() - 4];
        let bad_blob = a1_state_blob(trunc_body, trunc_body.len() as u64);
        assert!(DecodedPrevalenceState::decode(&bad_blob).is_err());
    }
}

#[cfg(test)]
mod determinism_tests {
    use super::*;

    /// The IOC pre-filter must be identical on every build, so a given benign indicator is either
    /// always or never a filter false positive. With xorf's `uniform-random` feature the unused
    /// fingerprint slots of this tiny (7-key) filter were random, so `8.8.8.8` or `203.0.113.10`
    /// occasionally passed the filter and the round-4 enricher test saw 60 rejects instead of 120.
    #[test]
    fn ioc_fuse_prefilter_is_identical_across_builds_and_rejects_benign_ips() {
        let first = IocMatcher::builtin_demo();
        let first_fp = first.fuse.as_ref().expect("demo IOC set builds a fuse filter").fingerprints.clone();
        for _ in 0..32 {
            let again = IocMatcher::builtin_demo();
            let fp = &again.fuse.as_ref().expect("fuse").fingerprints;
            assert_eq!(fp, &first_fp, "IOC BinaryFuse8 fingerprints differ between builds");
            for benign in ["8.8.8.8", "203.0.113.10"] {
                let (hit, rejected) = again.lookup_with_stats(benign);
                assert!(hit.is_none());
                assert!(rejected, "benign {benign} must be rejected by the fuse pre-filter");
            }
            assert!(again.lookup("198.51.100.66").is_some());
        }
    }

    fn build_test_ipinfo_mmdb(country_code: &str, asn: &str, as_name: &str) -> Vec<u8> {
        fn enc_str(out: &mut Vec<u8>, s: &str) {
            let b = s.as_bytes();
            assert!(b.len() < 29);
            out.push((2u8 << 5) | (b.len() as u8));
            out.extend_from_slice(b);
        }
        fn enc_u16(out: &mut Vec<u8>, v: u16) {
            out.push((5u8 << 5) | 2u8);
            out.extend_from_slice(&v.to_be_bytes());
        }
        fn enc_u32(out: &mut Vec<u8>, v: u32) {
            out.push((6u8 << 5) | 4u8);
            out.extend_from_slice(&v.to_be_bytes());
        }
        fn enc_u64(out: &mut Vec<u8>, v: u64) {
            out.push(8u8);
            out.push(2u8);
            out.extend_from_slice(&v.to_be_bytes());
        }
        fn enc_map(out: &mut Vec<u8>, pairs: usize) {
            assert!(pairs < 29);
            out.push((7u8 << 5) | (pairs as u8));
        }

        let mut out = Vec::new();
        let data_ptr: u32 = 1 + 16;
        for _ in 0..2 {
            out.push(((data_ptr >> 16) & 0xff) as u8);
            out.push(((data_ptr >> 8) & 0xff) as u8);
            out.push((data_ptr & 0xff) as u8);
        }
        out.extend_from_slice(&[0u8; 16]);
        enc_map(&mut out, 3);
        enc_str(&mut out, "country_code");
        enc_str(&mut out, country_code);
        enc_str(&mut out, "asn");
        enc_str(&mut out, asn);
        enc_str(&mut out, "as_name");
        enc_str(&mut out, as_name);
        out.extend_from_slice(b"\xab\xcd\xefMaxMind.com");
        enc_map(&mut out, 9);
        enc_str(&mut out, "binary_format_major_version");
        enc_u16(&mut out, 2);
        enc_str(&mut out, "binary_format_minor_version");
        enc_u16(&mut out, 0);
        enc_str(&mut out, "build_epoch");
        enc_u64(&mut out, 1_766_000_000);
        enc_str(&mut out, "database_type");
        enc_str(&mut out, "ipinfo_lite");
        enc_str(&mut out, "ip_version");
        enc_u16(&mut out, 4);
        enc_str(&mut out, "node_count");
        enc_u32(&mut out, 1);
        enc_str(&mut out, "record_size");
        enc_u16(&mut out, 24);
        enc_str(&mut out, "languages");
        out.push(1u8);
        out.push(4u8);
        enc_str(&mut out, "en");
        enc_str(&mut out, "description");
        enc_map(&mut out, 1);
        enc_str(&mut out, "en");
        enc_str(&mut out, "test");
        out
    }

    #[test]
    fn d30_7_reloader_clears_active_feeds_when_files_are_removed() {
        let dir = tempfile::tempdir().unwrap();
        let mmdb_path = dir.path().join("ipinfo.mmdb");
        let ioc_path = dir.path().join("ioc.json");
        std::fs::write(&mmdb_path, build_test_ipinfo_mmdb("US", "AS15169", "Google LLC")).unwrap();
        std::fs::write(
            &ioc_path,
            serde_json::to_vec(&serde_json::json!({
                "revision": "r1",
                "provider": "platform_feeds",
                "entries": [{
                    "indicator": "198.51.100.77",
                    "ioc_type": "ip",
                    "provider": "threatfox",
                    "threat_type": "c2",
                    "confidence": 95
                }]
            }))
            .unwrap(),
        )
        .unwrap();

        let enricher = Arc::new(
            IngestEnricher::from_feed_paths_allow_missing(
                Some(&mmdb_path),
                Some(&ioc_path),
                false,
            )
            .unwrap(),
        );
        assert!(enricher.ipinfo_loaded());
        assert_eq!(enricher.ioc_count(), 1);
        assert_eq!(enricher.lookup_ip("8.8.8.8").unwrap().country, "US");
        assert_eq!(enricher.lookup_iocs(&["198.51.100.77".into()]).len(), 1);

        let mut reloader = EnrichmentFeedReloader::new(
            Arc::clone(&enricher),
            Some(mmdb_path.clone()),
            Some(ioc_path.clone()),
        );

        // Delete both files (simulating hard expiry withdrawal): reloader MUST clear active feeds!
        std::fs::remove_file(&mmdb_path).unwrap();
        std::fs::remove_file(&ioc_path).unwrap();
        let outcome = reloader.poll_once();
        assert!(outcome.ipinfo_cleared);
        assert!(outcome.ioc_cleared);
        assert!(!enricher.ipinfo_loaded());
        assert_eq!(enricher.ioc_count(), 0);
        assert!(enricher.lookup_ip("8.8.8.8").is_none());
        assert!(enricher.lookup_iocs(&["198.51.100.77".into()]).is_empty());
        assert!(enricher.provenance().is_empty());
    }

    #[test]
    fn d30_7_object_store_reloader_syncs_reloads_and_clears_on_pointer_withdrawal() {
        use crate::storage::object_store::{InMemoryObjectStore, ObjectStore};

        let store = Arc::new(InMemoryObjectStore::new());
        let cache_dir = tempfile::tempdir().unwrap();
        let mmdb_path = cache_dir.path().join("ipinfo.mmdb");
        let ioc_path = cache_dir.path().join("ioc.json");

        let enricher = Arc::new(IngestEnricher::new_empty());
        let reloader = EnrichmentFeedReloader::with_object_store(
            Arc::clone(&enricher),
            Some(mmdb_path.clone()),
            Some(ioc_path.clone()),
            Arc::clone(&store) as Arc<dyn ObjectStore>,
            cache_dir.path().to_path_buf(),
        );
        let watcher =
            spawn_enrichment_feed_watcher_from_reloader(reloader, Duration::from_secs(60)).unwrap();

        // 1. Before any pointer exists, reload is a clean empty no-op.
        let o0 = watcher.trigger_reload_now();
        assert!(o0.errors.is_empty());
        assert!(!enricher.ipinfo_loaded());
        assert_eq!(enricher.ioc_count(), 0);

        // 2. Upload generation 1 blobs + pointer.json into object store.
        let mmdb_bytes = build_test_ipinfo_mmdb("DE", "AS24940", "Hetzner Online");
        let mmdb_sha = sha256_hex(&mmdb_bytes);
        let mmdb_key = "enrichment_feeds/platform/seq_5_abc/ipinfo.mmdb";
        store.put(mmdb_key, &mmdb_bytes).unwrap();

        let ioc_bytes = serde_json::to_vec(&serde_json::json!({
            "revision": "merged-1",
            "provider": "nanostore_ioc",
            "entries": [{
                "indicator": "evil-c2.d30.test",
                "ioc_type": "domain",
                "provider": "threatfox",
                "threat_type": "c2",
                "confidence": 96,
                "malware": "CobaltStrike"
            }]
        }))
        .unwrap();
        let ioc_sha = sha256_hex(&ioc_bytes);
        let ioc_key = "enrichment_feeds/merged/ioc_1_def.json";
        store.put(ioc_key, &ioc_bytes).unwrap();

        let future = (chrono::Utc::now() + chrono::Duration::hours(24)).to_rfc3339();
        let ptr1 = ObjectStoreFeedPointer {
            generation: 1,
            updated_at: chrono::Utc::now().to_rfc3339(),
            sequence: 5,
            ipinfo_mmdb: Some(ObjectStoreBlobRef {
                key: mmdb_key.into(),
                sha256: mmdb_sha,
                hard_expiry: Some(future),
            }),
            merged_ioc_json: Some(ObjectStoreBlobRef {
                key: ioc_key.into(),
                sha256: ioc_sha,
                hard_expiry: None,
            }),
            ..Default::default()
        };
        store
            .put(ENRICHMENT_FEEDS_POINTER_KEY, &serde_json::to_vec(&ptr1).unwrap())
            .unwrap();

        let o1 = watcher.trigger_reload_now();
        assert!(o1.errors.is_empty(), "errors: {:?}", o1.errors);
        assert!(o1.ipinfo_reloaded);
        assert!(o1.ioc_reloaded);
        assert_eq!(o1.pointer_generation, 1);
        assert!(enricher.ipinfo_loaded());
        assert_eq!(enricher.ioc_count(), 1);
        let geo = enricher.lookup_ip("1.1.1.1").expect("synced MMDB lookup");
        assert_eq!(geo.country, "DE");
        assert_eq!(geo.asn, 24940);
        let ioc_hits = enricher.lookup_iocs(&["EVIL-C2.D30.TEST.".into()]);
        assert_eq!(ioc_hits.len(), 1);
        assert_eq!(ioc_hits[0].malware.as_deref(), Some("CobaltStrike"));

        // 3. Generation 2 withdraws ipinfo_mmdb (hard expiry) and clears merged_ioc_json.
        let ptr2 = ObjectStoreFeedPointer {
            generation: 2,
            updated_at: chrono::Utc::now().to_rfc3339(),
            sequence: 5,
            ipinfo_mmdb: None,
            merged_ioc_json: None,
            ..Default::default()
        };
        store
            .put(ENRICHMENT_FEEDS_POINTER_KEY, &serde_json::to_vec(&ptr2).unwrap())
            .unwrap();

        let o2 = watcher.trigger_reload_now();
        assert!(o2.errors.is_empty());
        assert!(o2.ipinfo_cleared);
        assert!(o2.ioc_cleared);
        assert!(!enricher.ipinfo_loaded());
        assert_eq!(enricher.ioc_count(), 0);
        assert!(!mmdb_path.exists());
        assert!(!ioc_path.exists());
        watcher.shutdown();
    }

    #[test]
    fn opus_h1_m4_fail_closed_hard_expiry_and_preflight_head_size_cap() {
        let now = chrono::Utc::now();
        // H-1: None/empty => not expired; malformed non-empty => fail CLOSED (expired).
        assert!(!is_rfc3339_expired(None, now));
        assert!(!is_rfc3339_expired(Some("  "), now));
        assert!(!is_rfc3339_expired(
            Some(&(now + chrono::Duration::hours(2)).to_rfc3339()),
            now
        ));
        assert!(is_rfc3339_expired(
            Some(&(now - chrono::Duration::seconds(5)).to_rfc3339()),
            now
        ));
        assert!(
            is_rfc3339_expired(Some("2026-12-01T00:00:00+00:0"), now),
            "malformed hard_expiry must fail closed"
        );

        // M-4: ObjectStoreFeedSync must check HEAD size before calling get_all.
        struct OversizedHeadStore {
            get_all_called: std::sync::atomic::AtomicBool,
        }
        impl crate::storage::object_store::ObjectStore for OversizedHeadStore {
            fn head(
                &self,
                key: &str,
            ) -> crate::storage::Result<crate::storage::object_store::ObjectMeta> {
                Ok(crate::storage::object_store::ObjectMeta {
                    key: key.to_string(),
                    size: (max_object_store_mmdb_bytes() as u64) + 1024,
                    etag: "etag".to_string(),
                    last_modified_ms: None,
                })
            }
            fn get_range(&self, _key: &str, _offset: u64, _len: usize) -> crate::storage::Result<Vec<u8>> {
                unreachable!()
            }
            fn get_all(&self, _key: &str) -> crate::storage::Result<Vec<u8>> {
                self.get_all_called.store(true, Ordering::SeqCst);
                Ok(Vec::new())
            }
            fn put(
                &self,
                _key: &str,
                _data: &[u8],
            ) -> crate::storage::Result<crate::storage::object_store::ObjectMeta> {
                unreachable!()
            }
            fn put_if_match(
                &self,
                _key: &str,
                _data: &[u8],
                _expected_etag: Option<&str>,
            ) -> crate::storage::Result<crate::storage::object_store::ObjectMeta> {
                unreachable!()
            }
            fn delete(&self, _key: &str) -> crate::storage::Result<()> {
                Ok(())
            }
            fn list_prefix(
                &self,
                _prefix: &str,
            ) -> crate::storage::Result<Vec<crate::storage::object_store::ObjectMeta>> {
                Ok(Vec::new())
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(OversizedHeadStore {
            get_all_called: std::sync::atomic::AtomicBool::new(false),
        });
        let sync = ObjectStoreFeedSync::new(store.clone(), dir.path().to_path_buf());
        let blob = ObjectStoreBlobRef {
            key: "enrichment_feeds/platform/too_big.mmdb".into(),
            sha256: "00".repeat(32),
            hard_expiry: None,
        };
        let err = sync
            .download_verified(&blob, max_object_store_mmdb_bytes())
            .expect_err("oversized blob must fail preflight HEAD check");
        assert!(err.to_string().contains("head size"));
        assert!(
            !store.get_all_called.load(Ordering::SeqCst),
            "get_all must not run when HEAD reports oversized blob"
        );
    }

    #[test]
    fn ioc_matcher_enforces_expires_at_on_load_and_at_match_time() {
        let dir = tempfile::tempdir().unwrap();
        let past = (Utc::now() - chrono::Duration::hours(2)).to_rfc3339();
        let future = (Utc::now() + chrono::Duration::hours(2)).to_rfc3339();
        let feed_path = dir.path().join("ioc.json");
        let payload = serde_json::json!({
            "revision": "rev-expiry-test",
            "provider": "nanostore_ioc",
            "entries": [
                {
                    "indicator": "198.51.100.10",
                    "ioc_type": "ip",
                    "provider": "list-a",
                    "threat_type": "c2",
                    "confidence": 90,
                    "expires_at": past
                },
                {
                    "indicator": "198.51.100.11",
                    "ioc_type": "ip",
                    "provider": "list-a",
                    "threat_type": "c2",
                    "confidence": 90,
                    "expires_at": "not-a-timestamp"
                },
                {
                    "indicator": "198.51.100.12",
                    "ioc_type": "ip",
                    "provider": "list-a",
                    "threat_type": "c2",
                    "confidence": 90,
                    "expires_at": future
                },
                {
                    "indicator": "198.51.100.13",
                    "ioc_type": "ip",
                    "provider": "list-a",
                    "threat_type": "c2",
                    "confidence": 90
                }
            ]
        });
        std::fs::write(&feed_path, serde_json::to_vec(&payload).unwrap()).unwrap();

        let (matcher, _) = load_ioc_json_file(&feed_path).unwrap();
        // Expired and malformed entries must be filtered out on load.
        assert_eq!(matcher.len(), 2);
        assert!(matcher.lookup("198.51.100.10").is_none());
        assert!(matcher.lookup("198.51.100.11").is_none());
        assert!(matcher.lookup("198.51.100.12").is_some());
        assert!(matcher.lookup("198.51.100.13").is_some());

        // Match-time enforcement: once time passes `expires_at`, the loaded entry stops matching
        // while the non-expiring entry continues to match.
        let after_expiry = Utc::now() + chrono::Duration::hours(3);
        assert!(matcher.lookup_active_at("198.51.100.12", after_expiry).is_empty());
        assert_eq!(matcher.lookup_active_at("198.51.100.13", after_expiry).len(), 1);

        let mut rejects = 0usize;
        let rec_payload = serde_json::json!({
            "dst_endpoint": { "ip": "198.51.100.12" }
        });
        let hits_before = collect_record_ioc_hits(
            &rec_payload,
            &["dst_endpoint".to_string()],
            &matcher,
            Utc::now(),
            &mut rejects,
        );
        assert_eq!(hits_before.len(), 1);
        let hits_after = collect_record_ioc_hits(
            &rec_payload,
            &["dst_endpoint".to_string()],
            &matcher,
            after_expiry,
            &mut rejects,
        );
        assert!(hits_after.is_empty(), "expired IOC must not stamp enrichments at match time");
        // Expired-only key returns fuse_rejected=true so it does not inflate false-positive counters.
        assert_eq!(matcher.lookup_with_stats_at("198.51.100.12", after_expiry), (None, true));

        // Document-level expired `expires_at` drops entries without an explicit future expiry,
        // while preserving entries carrying their own valid future `expires_at`.
        let doc_exp_path = dir.path().join("doc_expired_ioc.json");
        std::fs::write(
            &doc_exp_path,
            serde_json::to_vec(&serde_json::json!({
                "provider": "list-b",
                "expires_at": past,
                "entries": [
                    { "indicator": "198.51.100.20", "ioc_type": "ip" },
                    { "indicator": "198.51.100.21", "ioc_type": "ip", "expires_at": future }
                ]
            }))
            .unwrap(),
        )
        .unwrap();
        let (doc_exp_matcher, _) = load_ioc_json_file(&doc_exp_path).unwrap();
        assert_eq!(doc_exp_matcher.len(), 1);
        assert!(doc_exp_matcher.lookup("198.51.100.20").is_none());
        assert!(doc_exp_matcher.lookup("198.51.100.21").is_some());

        // Malformed document-level `expires_at` still fails closed with 0 entries.
        let doc_bad_path = dir.path().join("doc_malformed_ioc.json");
        std::fs::write(
            &doc_bad_path,
            serde_json::to_vec(&serde_json::json!({
                "provider": "list-c",
                "expires_at": "invalid-date",
                "entries": [
                    { "indicator": "198.51.100.22", "ioc_type": "ip", "expires_at": future }
                ]
            }))
            .unwrap(),
        )
        .unwrap();
        let (doc_bad_matcher, _) = load_ioc_json_file(&doc_bad_path).unwrap();
        assert_eq!(doc_bad_matcher.len(), 0);
    }

    #[test]
    fn ioc_matcher_indexes_threatfox_ip_port_bare_ipv4_and_ipv6_for_ingest_enrichment() {
        let dir = tempfile::tempdir().unwrap();
        let feed_path = dir.path().join("threatfox.json");
        let payload = serde_json::json!({
            "revision": "rev-threatfox-ip-port",
            "provider": "threatfox",
            "entries": [
                {
                    "indicator": "1.117.228.117:8787",
                    "ioc_type": "ip:port",
                    "provider": "threatfox",
                    "threat_type": "botnet_cc",
                    "confidence": 100,
                    "malware": "CobaltStrike"
                },
                {
                    "indicator": "[2606:4700:4700::1111]:8443",
                    "ioc_type": "ip:port",
                    "provider": "threatfox",
                    "threat_type": "c2",
                    "confidence": 95,
                    "malware": "Sliver"
                },
                {
                    "indicator": "http://1.2.3.4:8080/drop.bin",
                    "ioc_type": "url",
                    "provider": "threatfox",
                    "threat_type": "payload_delivery",
                    "confidence": 85
                },
                {
                    "indicator": "evil.example:8443",
                    "ioc_type": "domain",
                    "provider": "threatfox",
                    "threat_type": "c2",
                    "confidence": 80
                }
            ]
        });
        std::fs::write(&feed_path, serde_json::to_vec(&payload).unwrap()).unwrap();

        let (matcher, prov) = load_ioc_json_file(&feed_path).unwrap();
        assert!(matcher.lookup("1.117.228.117").is_some(), "bare IPv4 from ip:port must hit");
        assert!(matcher.lookup("1.117.228.117:8787").is_some(), "verbatim ip:port must still hit");
        assert!(
            matcher.lookup("2606:4700:4700::1111").is_some(),
            "bare IPv6 from [ipv6]:port must hit"
        );
        assert!(matcher.lookup("1.2.3.4").is_none(), "URL must not falsely index bare IP");
        assert!(matcher.lookup("evil.example").is_none(), "domain:port must not falsely index");
        assert_eq!(infer_ioc_type("1.117.228.117:8787"), "ip:port");
        assert_eq!(infer_ioc_type("[2606:4700:4700::1111]:8443"), "ip:port");

        let enricher = IngestEnricher::new(EnrichmentSnapshot {
            ioc_matcher: Some(Arc::new(matcher)),
            ioc_provenance: prov,
            ..Default::default()
        });

        let mut records = vec![
            OcsfRecord {
                id: [1u8; 16],
                event_time_ms: 1_770_000_000_000,
                ingest_time_ms: 1_770_000_000_000,
                class_uid: 4001,
                ocsf_version: crate::types::OcsfVersion::V1_10,
                source_type_id: 1,
                source_type: "zeek_conn".to_string(),
                wire_bytes: 128,
                payload: serde_json::json!({
                    "class_uid": 4001,
                    "src_endpoint": { "ip": "10.0.0.5" },
                    "dst_endpoint": { "ip": "1.117.228.117", "port": 8787 }
                }),
                matched_rule_ids: Vec::new(),
            },
            OcsfRecord {
                id: [2u8; 16],
                event_time_ms: 1_770_000_001_000,
                ingest_time_ms: 1_770_000_001_000,
                class_uid: 4001,
                ocsf_version: crate::types::OcsfVersion::V1_10,
                source_type_id: 1,
                source_type: "zeek_conn".to_string(),
                wire_bytes: 128,
                payload: serde_json::json!({
                    "class_uid": 4001,
                    "src_endpoint": { "ip": "10.0.0.5" },
                    "dst_endpoint": { "ip": "2606:4700:4700::1111", "port": 8443 }
                }),
                matched_rule_ids: Vec::new(),
            },
        ];

        let stats = enricher.enrich_batch(&mut records, &EnrichmentGrant::all_enabled());
        assert_eq!(stats.ioc_hits, 2, "both IPv4 and IPv6 ip:port records must stamp IOC hits");

        let enr0 = records[0].payload["enrichments"]
            .as_array()
            .expect("class_uid=4001 event must have enrichments[] stamped");
        assert_eq!(enr0.len(), 1);
        assert_eq!(enr0[0]["provider"], "threatfox");
        assert_eq!(enr0[0]["name"], "ioc_match");
        assert_eq!(enr0[0]["value"], "1.117.228.117:8787");
        assert_eq!(enr0[0]["data"]["ioc_type"], "ip:port");
        assert_eq!(enr0[0]["data"]["threat_type"], "botnet_cc");
        assert_eq!(enr0[0]["data"]["confidence"], 100);
        assert_eq!(enr0[0]["data"]["malware"], "CobaltStrike");

        let enr1 = records[1].payload["enrichments"]
            .as_array()
            .expect("IPv6 class_uid=4001 event must have enrichments[] stamped");
        assert_eq!(enr1.len(), 1);
        assert_eq!(enr1[0]["value"], "[2606:4700:4700::1111]:8443");
        assert_eq!(enr1[0]["data"]["malware"], "Sliver");
    }

    #[test]
    fn ioc_matcher_ip_port_matches_exact_port_skips_wrong_port_and_caps_portless_fallback() {
        let matcher = IocMatcher::from_entries(vec![
            IocEntry {
                indicator: "1.117.228.117:8787".to_string(),
                ioc_type: "ip:port".to_string(),
                provider: "threatfox".to_string(),
                threat_type: "botnet_cc".to_string(),
                confidence: 100,
                malware: Some("CobaltStrike".to_string()),
                expires_at: None,
            },
            IocEntry {
                indicator: "1.117.228.117:4444".to_string(),
                ioc_type: "ip:port".to_string(),
                provider: "threatfox".to_string(),
                threat_type: "c2".to_string(),
                confidence: 90,
                malware: Some("Sliver".to_string()),
                expires_at: None,
            },
            IocEntry {
                indicator: "1.117.228.117:9999".to_string(),
                ioc_type: "ip:port".to_string(),
                provider: "threatfox".to_string(),
                threat_type: "c2".to_string(),
                confidence: 80,
                malware: Some("AsyncRAT".to_string()),
                expires_at: None,
            },
        ]);

        let enricher = IngestEnricher::new(EnrichmentSnapshot {
            ioc_matcher: Some(Arc::new(matcher)),
            ..Default::default()
        });

        let make_rec = |id_byte: u8, payload: serde_json::Value| OcsfRecord {
            id: [id_byte; 16],
            event_time_ms: 1_770_000_000_000 + (id_byte as i64) * 1_000,
            ingest_time_ms: 1_770_000_000_000 + (id_byte as i64) * 1_000,
            class_uid: 4001,
            ocsf_version: crate::types::OcsfVersion::V1_10,
            source_type_id: 1,
            source_type: "zeek_conn".to_string(),
            wire_bytes: 128,
            payload,
            matched_rule_ids: Vec::new(),
        };

        let mut records = vec![
            // 0: dst_endpoint exact port 8787 -> ONLY :8787 stamped.
            make_rec(
                1,
                serde_json::json!({
                    "class_uid": 4001,
                    "src_endpoint": { "ip": "10.0.0.5", "port": 51000 },
                    "dst_endpoint": { "ip": "1.117.228.117", "port": 8787 }
                }),
            ),
            // 1: src_endpoint exact port 4444 -> ONLY :4444 stamped.
            make_rec(
                2,
                serde_json::json!({
                    "class_uid": 4001,
                    "src_endpoint": { "ip": "1.117.228.117", "port": 4444 },
                    "dst_endpoint": { "ip": "10.0.0.5", "port": 51001 }
                }),
            ),
            // 2: non-matching port 443 -> ZERO enrichments stamped.
            make_rec(
                3,
                serde_json::json!({
                    "class_uid": 4001,
                    "src_endpoint": { "ip": "10.0.0.5", "port": 51002 },
                    "dst_endpoint": { "ip": "1.117.228.117", "port": 443 }
                }),
            ),
            // 3: portless event (no `port` key) -> bare-IP fallback stamps 1 best entry (NOT 3!).
            make_rec(
                4,
                serde_json::json!({
                    "class_uid": 4001,
                    "src_endpoint": { "ip": "10.0.0.5" },
                    "dst_endpoint": { "ip": "1.117.228.117" }
                }),
            ),
            // 4: `port: 0` event -> bare-IP fallback stamps 1 best entry (NOT 3!).
            make_rec(
                5,
                serde_json::json!({
                    "class_uid": 4001,
                    "src_endpoint": { "ip": "10.0.0.5" },
                    "dst_endpoint": { "ip": "1.117.228.117", "port": 0 }
                }),
            ),
        ];

        let stats = enricher.enrich_batch(&mut records, &EnrichmentGrant::all_enabled());
        assert_eq!(stats.ioc_hits, 4, "4 matching events (1 stamp each); port-443 event skipped");

        let e0 = records[0].payload["enrichments"].as_array().unwrap();
        assert_eq!(e0.len(), 1);
        assert_eq!(e0[0]["value"], "1.117.228.117:8787");

        let e1 = records[1].payload["enrichments"].as_array().unwrap();
        assert_eq!(e1.len(), 1);
        assert_eq!(e1[0]["value"], "1.117.228.117:4444");

        assert!(
            records[2].payload.get("enrichments").is_none(),
            "non-matching port 443 must not stamp ip:port IOCs: {:?}",
            records[2].payload.get("enrichments")
        );

        let e3 = records[3].payload["enrichments"].as_array().unwrap();
        assert_eq!(
            e3.len(),
            1,
            "portless event must cap bare-IP fallback to 1 best entry per provider, not stamp all 3 ports: {e3:?}"
        );
        assert_eq!(e3[0]["value"], "1.117.228.117:8787");

        let e4 = records[4].payload["enrichments"].as_array().unwrap();
        assert_eq!(
            e4.len(),
            1,
            "port=0 event must cap bare-IP fallback to 1 best entry per provider: {e4:?}"
        );
        assert_eq!(e4[0]["value"], "1.117.228.117:8787");
    }

    #[test]
    fn phase4_entity_directory_stamps_sid_sensor_and_3_dhcp_eras_without_clobbering() {
        use crate::storage::entity_directory::{
            EntityDirectoryBuilder, IdentityIpIntervalObservation, IdentitySensorObservation,
            IdentitySidObservation, SegmentIdentitySidecar, ENTITY_DIR_PRIORITY_DHCP,
        };
        use crate::types::OcsfVersion;
        use serde_json::json;
        use std::collections::BTreeMap;
        use std::net::Ipv4Addr;

        let base = 1_760_000_000_000i64;
        let h = 3_600_000i64;
        let shared_ip = IpAddr::V4(Ipv4Addr::new(10, 42, 0, 100));

        let mut builder = EntityDirectoryBuilder::new(30);
        builder.fold_sidecar(&SegmentIdentitySidecar {
            segment_id: "seg-ed-1".to_string(),
            tenant_id: "tenant-a".to_string(),
            min_event_time_ms: base,
            max_event_time_ms: base + 10 * h,
            source_type_names: BTreeMap::from([
                (10u16, "windows_dhcp".to_string()),
                (20u16, "crowdstrike_edr".to_string()),
            ]),
            sid_bindings: vec![IdentitySidObservation {
                sid: "S-1-5-21-100-200-300-1001".to_string(),
                username: "jdoe".to_string(),
                upn: Some("jdoe@corp.local".to_string()),
                email: Some("jdoe@example.com".to_string()),
                source_type_id: 20,
                observed_at_ms: base,
            }],
            sensor_bindings: vec![IdentitySensorObservation {
                sensor_id: "aid-sensor-77".to_string(),
                hostname: "wkstn-sensor-77".to_string(),
                fqdn: Some("wkstn-sensor-77.corp.local".to_string()),
                os_name: Some("Windows 11".to_string()),
                source_type_id: 20,
                observed_at_ms: base,
            }],
            ip_intervals: vec![
                // Era 1: [base, base + 2h] -> host-era-1
                IdentityIpIntervalObservation {
                    ip: shared_ip,
                    hostname: Some("host-era-1".to_string()),
                    user: None,
                    priority: ENTITY_DIR_PRIORITY_DHCP,
                    source_type_id: 10,
                    valid_from_ms: base,
                    valid_to_ms: base + 2 * h,
                },
                // Era 2: [base + 4h, base + 6h] -> host-era-2
                IdentityIpIntervalObservation {
                    ip: shared_ip,
                    hostname: Some("host-era-2".to_string()),
                    user: None,
                    priority: ENTITY_DIR_PRIORITY_DHCP,
                    source_type_id: 10,
                    valid_from_ms: base + 4 * h,
                    valid_to_ms: base + 6 * h,
                },
                // Era 3: [base + 8h, base + 10h] -> host-era-3
                IdentityIpIntervalObservation {
                    ip: shared_ip,
                    hostname: Some("host-era-3".to_string()),
                    user: None,
                    priority: ENTITY_DIR_PRIORITY_DHCP,
                    source_type_id: 10,
                    valid_from_ms: base + 8 * h,
                    valid_to_ms: base + 10 * h,
                },
            ],
        });

        let ed_snap = Arc::new(builder.build_snapshot(base + 10 * h, 1, "ed-r1".to_string()));
        let ed_only_grant = EnrichmentGrant {
            ipinfo_lite: false,
            ioc_feeds: false,
            prevalence: false,
            entity_directory: true,
        };

        let mk_rec = |ts: i64, payload: JsonValue| OcsfRecord {
            id: crate::types::mint_uuidv8(ts, 4001, 0, ts as u64),
            event_time_ms: ts,
            ingest_time_ms: base + 11 * h,
            class_uid: 4001,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: 50,
            source_type: "firewall".to_string(),
            payload,
            wire_bytes: 128,
            matched_rule_ids: Vec::new(),
        };

        // 0. Default `NANO_ENTITY_DIR_INGEST_IP_STAMP=false`: `SID -> user` and `sensor_id -> host`
        //    are stamped by default, while ingest-time `IP -> hostname` stamping stays opt-in!
        {
            let default_enricher = IngestEnricher::new_empty();
            default_enricher.hot_swap_entity_directory(Arc::clone(&ed_snap));
            let mut default_rec = mk_rec(
                base + h,
                json!({
                    "class_uid": 4001,
                    "user": { "uid": "S-1-5-21-100-200-300-1001" },
                    "device": { "uid": "aid-sensor-77" },
                    "src_endpoint": { "ip": "10.42.0.100" }
                }),
            );
            let default_stats =
                default_enricher.enrich_record_for_tenant("tenant-a", &mut default_rec, &ed_only_grant);
            assert_eq!(default_rec.payload["user"]["name"], "jdoe");
            assert_eq!(default_rec.payload["device"]["hostname"], "wkstn-sensor-77");
            assert!(
                default_rec.payload["src_endpoint"].get("hostname").is_none(),
                "ingest-time IP->hostname stamping must default to OFF unless opted in"
            );
            assert_eq!(default_stats.entity_sid_stamps, 1);
            assert_eq!(default_stats.entity_sensor_stamps, 1);
            assert_eq!(default_stats.entity_ip_host_stamps, 0);
        }

        // Explicitly opt into ingest-time IP->hostname stamping to verify all 3 DHCP eras.
        let enricher = IngestEnricher::new_empty().with_ingest_ip_stamp_enabled(true);
        let gen = enricher.hot_swap_entity_directory(Arc::clone(&ed_snap));
        assert_eq!(gen, 1);
        assert!(enricher.entity_directory_snapshot().is_some());

        // Provenance emits ONE `entity_directory` entry when grant.entity_directory == true
        let prov = enricher.provenance_for_grant(&ed_only_grant);
        assert_eq!(prov.len(), 1);
        assert_eq!(prov[0].feed_id, "entity_directory");
        assert_eq!(prov[0].snapshot_sha256, ed_snap.snapshot_sha256());
        assert!(enricher
            .provenance_for_grant(&EnrichmentGrant::disabled())
            .is_empty());

        // 1. Delayed/backfilled event from Era 1 + SID (user.name == uid) + sensor via metadata fallback
        let r_era1 = mk_rec(
            base + h,
            json!({
                "class_uid": 4001,
                "user": { "uid": "s-1-5-21-100-200-300-1001", "name": "s-1-5-21-100-200-300-1001" },
                "actor": { "user": { "uid": "S-1-5-21-100-200-300-1001" } },
                "src_endpoint": { "ip": "::ffff:10.42.0.100" },
                "metadata": { "product": { "feature": { "uid": "AID-SENSOR-77" } } }
            }),
        );
        // 2. Era 2 event (src_endpoint & device IP -> host-era-2)
        let r_era2 = mk_rec(
            base + 5 * h,
            json!({
                "class_uid": 4001,
                "src_endpoint": { "ip": "10.42.0.100" },
                "device": { "ip": "10.42.0.100" }
            }),
        );
        // 3. Era 3 event WITH existing hostname & resolved user.name -> MUST NEVER CLOBBER!
        let r_era3_preserve = mk_rec(
            base + 9 * h,
            json!({
                "class_uid": 4001,
                "user": { "uid": "S-1-5-21-100-200-300-1001", "name": "producer_user", "email_addr": "producer@corp.local" },
                "src_endpoint": { "ip": "10.42.0.100", "hostname": "producer-host" },
                "device": { "uid": "aid-sensor-77", "hostname": "producer-device", "ip": "10.42.0.100" }
            }),
        );
        // 4. Era 3 event WITHOUT hostname -> gets host-era-3
        let r_era3_stamp = mk_rec(
            base + 9 * h,
            json!({
                "class_uid": 4001,
                "src_endpoint": { "ip": "10.42.0.100" }
            }),
        );

        let mut batch = vec![r_era1, r_era2, r_era3_preserve, r_era3_stamp];
        let bstats = enricher.enrich_batch_for_tenant("tenant-a", &mut batch, &ed_only_grant);

        // Verify Era 1 delayed event
        assert_eq!(batch[0].payload["user"]["name"], "jdoe");
        assert_eq!(batch[0].payload["user"]["email_addr"], "jdoe@example.com");
        assert_eq!(batch[0].payload["actor"]["user"]["name"], "jdoe");
        assert_eq!(batch[0].payload["actor"]["user"]["email_addr"], "jdoe@example.com");
        assert_eq!(batch[0].payload["device"]["hostname"], "wkstn-sensor-77");
        assert_eq!(batch[0].payload["src_endpoint"]["hostname"], "host-era-1");

        // Verify Era 2 event
        assert_eq!(batch[1].payload["src_endpoint"]["hostname"], "host-era-2");
        assert_eq!(batch[1].payload["device"]["hostname"], "host-era-2");

        // Verify producer precedence (ZERO overwrites!)
        assert_eq!(batch[2].payload["user"]["name"], "producer_user");
        assert_eq!(batch[2].payload["user"]["email_addr"], "producer@corp.local");
        assert_eq!(batch[2].payload["src_endpoint"]["hostname"], "producer-host");
        assert_eq!(batch[2].payload["device"]["hostname"], "producer-device");

        // Verify Era 3 event
        assert_eq!(batch[3].payload["src_endpoint"]["hostname"], "host-era-3");

        // Verify batch & cumulative atomic counters
        assert_eq!(bstats.entity_sid_stamps, 2);
        assert_eq!(bstats.entity_sensor_stamps, 1);
        assert_eq!(bstats.entity_ip_host_stamps, 4);
        let cumulative = enricher.stats();
        assert_eq!(cumulative.entity_sid_stamps, 2);
        assert_eq!(cumulative.entity_sensor_stamps, 1);
        assert_eq!(cumulative.entity_ip_host_stamps, 4);

        // Strict tenant isolation: tenant-b MUST receive ZERO stamps from tenant-a's directory!
        let mut rec_b = mk_rec(
            base + h,
            json!({
                "class_uid": 4001,
                "user": { "uid": "S-1-5-21-100-200-300-1001" },
                "device": { "uid": "aid-sensor-77" },
                "src_endpoint": { "ip": "10.42.0.100" }
            }),
        );
        let b_stats = enricher.enrich_record_for_tenant("tenant-b", &mut rec_b, &ed_only_grant);
        assert_eq!(b_stats.entity_sid_stamps, 0);
        assert_eq!(b_stats.entity_sensor_stamps, 0);
        assert_eq!(b_stats.entity_ip_host_stamps, 0);
        assert!(rec_b.payload["user"].get("name").is_none());
        assert!(rec_b.payload["device"].get("hostname").is_none());
        assert!(rec_b.payload["src_endpoint"].get("hostname").is_none());

        // Clear entity directory removes snapshot & provenance immediately.
        let gen2 = enricher.clear_entity_directory();
        assert_eq!(gen2, 2);
        assert!(enricher.entity_directory_snapshot().is_none());
        assert!(enricher.provenance_for_grant(&ed_only_grant).is_empty());
    }

    #[test]
    fn fable_p0_2_stamped_fields_marked_and_excluded_from_ocsfidl1_sidecar_harvest() {
        use crate::storage::entity_directory::{
            EntityDirectoryBuilder, IdentityIpIntervalObservation, IdentitySensorObservation,
            IdentitySidObservation, SegmentIdentitySidecar, ENTITY_DIR_PRIORITY_DHCP,
            ENTITY_DIR_PRIORITY_EDR_DEVICE,
        };
        use crate::storage::writer::build_identity_sidecar_for_records;
        use crate::types::OcsfVersion;
        use serde_json::json;
        use std::collections::BTreeMap;
        use std::net::{IpAddr, Ipv4Addr};

        let base = 1_760_000_000_000i64;
        let mut builder = EntityDirectoryBuilder::new(30);
        builder.fold_sidecar(&SegmentIdentitySidecar {
            segment_id: "seed".into(),
            tenant_id: "tenant-a".into(),
            min_event_time_ms: base,
            max_event_time_ms: base + 60_000,
            source_type_names: BTreeMap::from([(10u16, "dhcp".into()), (20u16, "edr".into())]),
            sid_bindings: vec![IdentitySidObservation {
                sid: "S-1-5-21-100-200-300-1001".into(),
                username: "stamped_alice".into(),
                upn: None,
                email: Some("alice@corp.test".into()),
                source_type_id: 20,
                observed_at_ms: base,
            }],
            sensor_bindings: vec![IdentitySensorObservation {
                sensor_id: "sensor-77".into(),
                hostname: "stamped-sensor-host".into(),
                fqdn: None,
                os_name: None,
                source_type_id: 20,
                observed_at_ms: base,
            }],
            ip_intervals: vec![IdentityIpIntervalObservation {
                ip: IpAddr::V4(Ipv4Addr::new(10, 42, 0, 100)),
                hostname: Some("stamped-ip-host".into()),
                user: None,
                priority: ENTITY_DIR_PRIORITY_DHCP,
                source_type_id: 10,
                valid_from_ms: base,
                valid_to_ms: base + 60_000,
            }],
        });
        let snap = Arc::new(builder.build_snapshot(base + 60_000, 1, "rev-1".into()));

        let enricher = IngestEnricher::new_empty().with_ingest_ip_stamp_enabled(true);
        enricher.hot_swap_entity_directory(snap);
        let ed_grant = EnrichmentGrant {
            ioc_feeds: false,
            ipinfo_lite: false,
            prevalence: false,
            entity_directory: true,
        };

        let mk_rec = |seq: u64, payload: JsonValue| OcsfRecord {
            id: crate::types::mint_uuidv8(base + 10_000, 4001, 20, seq),
            event_time_ms: base + 10_000,
            ingest_time_ms: base + 10_050,
            class_uid: 4001,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: 20,
            source_type: "edr".into(),
            wire_bytes: 256,
            payload,
            matched_rule_ids: Vec::new(),
        };

        // Record 1: ALL 4 fields stamped by Phase 4 (SID user, SID actor.user, sensor device.hostname, IP src_endpoint.hostname)
        let rec_all_stamped = mk_rec(
            1,
            json!({
                "class_uid": 4001,
                "user": { "uid": "S-1-5-21-100-200-300-1001" },
                "actor": { "user": { "uid": "S-1-5-21-100-200-300-1001", "name": "S-1-5-21-100-200-300-1001" } },
                "device": { "uid": "sensor-77", "ip": "10.42.0.100" },
                "src_endpoint": { "ip": "10.42.0.100" }
            }),
        );
        // Record 2: Mixed record — `src_endpoint.hostname` and `user.name` stamped by Phase 4,
        // while `device.hostname` and `actor.user` are genuinely vendor-supplied!
        let rec_mixed = mk_rec(
            2,
            json!({
                "class_uid": 4001,
                "user": { "uid": "S-1-5-21-100-200-300-1001" },
                "actor": { "user": { "uid": "S-1-5-21-100-200-300-2002", "name": "vendor_bob" } },
                "device": { "uid": "vendor-sensor-88", "hostname": "vendor-device-host", "ip": "10.42.0.200" },
                "src_endpoint": { "ip": "10.42.0.100" }
            }),
        );

        let mut batch = vec![rec_all_stamped, rec_mixed];
        enricher.enrich_batch_for_tenant("tenant-a", &mut batch, &ed_grant);

        // 1. Verify `unmapped._nano_ed_stamped` marks all stamped fields on Record 1.
        let stamped_1: Vec<&str> = batch[0].payload["unmapped"]["_nano_ed_stamped"]
            .as_array()
            .expect("unmapped._nano_ed_stamped array")
            .iter()
            .filter_map(JsonValue::as_str)
            .collect();
        for expected in [
            "user.name",
            "actor.user.name",
            "device.hostname",
            "src_endpoint.hostname",
        ] {
            assert!(
                stamped_1.contains(&expected),
                "expected `{expected}` in unmapped._nano_ed_stamped, got {stamped_1:?}"
            );
        }

        // 2. Record 1 alone MUST produce ZERO OCSFIDL1 observations (feedback loop broken for ALL 3 mappings!).
        let sidecar_1 = build_identity_sidecar_for_records("seg-r1", "tenant-a", &batch[0..1]);
        assert!(
            sidecar_1.sid_bindings.is_empty(),
            "stamped user.name/actor.user.name MUST NOT produce SID bindings: {:?}",
            sidecar_1.sid_bindings
        );
        assert!(
            sidecar_1.sensor_bindings.is_empty(),
            "stamped device.hostname MUST NOT produce sensor bindings: {:?}",
            sidecar_1.sensor_bindings
        );
        assert!(
            sidecar_1.ip_intervals.is_empty(),
            "stamped device/src_endpoint hostnames and user names MUST NOT produce IP intervals: {:?}",
            sidecar_1.ip_intervals
        );

        // 3. Mixed Record 2 harvests ONLY genuinely vendor-supplied fields (vendor_bob, vendor-sensor-88, vendor-device-host)
        //    and NEVER harvests stamped `stamped_alice` or `stamped-ip-host`!
        let sidecar_2 = build_identity_sidecar_for_records("seg-r2", "tenant-a", &batch[1..2]);
        assert_eq!(sidecar_2.sid_bindings.len(), 1);
        assert_eq!(sidecar_2.sid_bindings[0].username, "vendor_bob");
        assert_eq!(sidecar_2.sensor_bindings.len(), 1);
        assert_eq!(sidecar_2.sensor_bindings[0].sensor_id, "vendor-sensor-88");
        assert_eq!(sidecar_2.sensor_bindings[0].hostname, "vendor-device-host");
        assert!(
            !sidecar_2
                .ip_intervals
                .iter()
                .any(|iv| iv.hostname.as_deref() == Some("stamped-ip-host")
                    || iv.user.as_deref() == Some("stamped_alice")),
            "mixed record MUST NOT harvest stamped hostname/user: {:?}",
            sidecar_2.ip_intervals
        );
        assert!(
            sidecar_2.ip_intervals.iter().any(|iv| {
                iv.ip == IpAddr::V4(Ipv4Addr::new(10, 42, 0, 200))
                    && iv.hostname.as_deref() == Some("vendor-device-host")
                    && iv.user.as_deref() == Some("vendor_bob")
            }),
            "mixed record MUST still harvest genuinely vendor-supplied device IP/host/user: {:?}",
            sidecar_2.ip_intervals
        );
        let _ = ENTITY_DIR_PRIORITY_EDR_DEVICE;
    }

    /// Encode a synthetic `NANOIPC1` binary snapshot matching `nanosiem_core::enrichment::bulk_feed`
    /// wire layout byte-for-byte for standalone `nano-spool` hot-swap & OCSF stamping tests.
    fn encode_test_nanoipc1(
        slug: &str,
        namespace: &str,
        slot_kind: u8,
        replaces_slot: u8,
        endpoints: &[&str],
        strings: &[&str],
        records: &[Vec<(u32, BulkInternedValue)>],
        v4_buckets: &[(u8, Vec<(u32, u32)>)],
        v6_buckets: &[(u8, Vec<(u128, u32)>)],
    ) -> Vec<u8> {
        let mut raw = Vec::new();
        let write_str = |buf: &mut Vec<u8>, s: &str| {
            buf.extend_from_slice(&(s.len() as u16).to_le_bytes());
            buf.extend_from_slice(s.as_bytes());
        };
        write_str(&mut raw, slug);
        write_str(&mut raw, namespace);
        raw.push(replaces_slot);
        raw.push(endpoints.len() as u8);
        for ep in endpoints {
            write_str(&mut raw, ep);
        }

        let mut string_bytes = String::new();
        let mut offsets = vec![0u32];
        for s in strings {
            string_bytes.push_str(s);
            offsets.push(string_bytes.len() as u32);
        }
        raw.extend_from_slice(&(string_bytes.len() as u32).to_le_bytes());
        raw.extend_from_slice(string_bytes.as_bytes());
        raw.extend_from_slice(&(strings.len() as u32).to_le_bytes());
        for off in offsets {
            raw.extend_from_slice(&off.to_le_bytes());
        }

        raw.extend_from_slice(&(records.len() as u32).to_le_bytes());
        for rec in records {
            raw.extend_from_slice(&(rec.len() as u16).to_le_bytes());
            for (k_id, val) in rec {
                raw.extend_from_slice(&k_id.to_le_bytes());
                match val {
                    BulkInternedValue::Str(s_id) => {
                        raw.push(0);
                        raw.extend_from_slice(&s_id.to_le_bytes());
                    }
                    BulkInternedValue::Int(n) => {
                        raw.push(1);
                        raw.extend_from_slice(&n.to_le_bytes());
                    }
                    BulkInternedValue::Bool(b) => {
                        raw.push(2);
                        raw.push(u8::from(*b));
                    }
                    BulkInternedValue::StrList(ids) => {
                        raw.push(3);
                        raw.extend_from_slice(&(ids.len() as u16).to_le_bytes());
                        for id in ids {
                            raw.extend_from_slice(&id.to_le_bytes());
                        }
                    }
                }
            }
        }

        raw.push(v4_buckets.len() as u8);
        for (prefix, entries) in v4_buckets {
            raw.push(*prefix);
            raw.extend_from_slice(&(entries.len() as u32).to_le_bytes());
            for (net, rec_id) in entries {
                raw.extend_from_slice(&net.to_le_bytes());
                raw.extend_from_slice(&rec_id.to_le_bytes());
            }
        }

        raw.push(v6_buckets.len() as u8);
        for (prefix, entries) in v6_buckets {
            raw.push(*prefix);
            raw.extend_from_slice(&(entries.len() as u32).to_le_bytes());
            for (net, rec_id) in entries {
                raw.extend_from_slice(&net.to_le_bytes());
                raw.extend_from_slice(&rec_id.to_le_bytes());
            }
        }

        let compressed = zstd::bulk::compress(&raw, 3).unwrap();
        let mut header = [0u8; NANOIPC1_HEADER_LEN];
        header[0..8].copy_from_slice(&NANOIPC1_MAGIC);
        header[8] = NANOIPC1_VERSION;
        header[9] = slot_kind;
        header[10..12].copy_from_slice(&NANOIPC1_FLAG_ZSTD.to_le_bytes());
        let hash = compute_nanoipc1_checksum(&header, &compressed);
        header[12..20].copy_from_slice(&hash.to_le_bytes());
        let mut out = Vec::with_capacity(NANOIPC1_HEADER_LEN + compressed.len());
        out.extend_from_slice(&header);
        out.extend_from_slice(&compressed);
        out
    }

    #[test]
    fn bulk_feed_nanoipc1_spur_ipv4_ipv6_stamping_and_replaces_slot_revert() {
        use std::net::{Ipv4Addr, Ipv6Addr};
        let dir = tempfile::tempdir().unwrap();

        // Build Spur IP Context `.snap` covering IPv4 /32 (1.1.1.10) + IPv6 /48 (2606:4700:4700::/48).
        let spur_ctx_bytes = encode_test_nanoipc1(
            "spur_anonymous_residential",
            "spur",
            NANOIPC1_SLOT_IP_CONTEXT,
            0,
            &["src_endpoint", "dst_endpoint"],
            &[
                "infrastructure", // 0
                "RESIDENTIAL",    // 1
                "proxies",        // 2
                "LUMINATI_PROXY", // 3
                "tunnel_operators", // 4
                "NORDVPN",        // 5
                "risks",          // 6
                "CALLBACK_PROXY", // 7
            ],
            &[vec![
                (0, BulkInternedValue::Str(1)),
                (2, BulkInternedValue::StrList(vec![3])),
                (4, BulkInternedValue::StrList(vec![5])),
                (6, BulkInternedValue::StrList(vec![7])),
            ]],
            &[(32, vec![(u32::from(Ipv4Addr::new(1, 1, 1, 10)), 0)])],
            &[(
                48,
                vec![(
                    u128::from("2606:4700:4700::".parse::<Ipv6Addr>().unwrap()),
                    0,
                )],
            )],
        );

        // Build Spur `replaces_slot: ip_geo` override `.snap` (1.1.1.0/24 -> CA / AS64999).
        let ip_geo_override_bytes = encode_test_nanoipc1(
            "spur_ip_context",
            "spur",
            NANOIPC1_SLOT_IP_CONTEXT,
            NANOIPC1_SLOT_IP_GEO,
            &["src_endpoint", "dst_endpoint"],
            &[
                "country",          // 0
                "CA",               // 1
                "asn",              // 2
                "as_name",          // 3
                "Spur Override AS", // 4
            ],
            &[vec![
                (0, BulkInternedValue::Str(1)),
                (2, BulkInternedValue::Int(64999)),
                (3, BulkInternedValue::Str(4)),
            ]],
            &[(24, vec![(u32::from(Ipv4Addr::new(1, 1, 1, 0)), 0)])],
            &[],
        );

        // Start with baseline IPinfo Lite CIDR table, then hot-swap via EnrichmentFeedReloader.
        let enricher = Arc::new(IngestEnricher::new_empty());
        enricher.hot_swap_ipinfo(
            IpinfoSource::CidrTable(CidrTable::builtin_demo()),
            EnrichmentProvenanceEntry {
                feed_id: "ipinfo_lite".to_string(),
                snapshot_sha256: "baseline".to_string(),
                revision: "baseline".to_string(),
                enriched_at_ms: 1_770_000_000_000,
            },
        );
        assert_eq!(enricher.lookup_ip("1.1.1.10").unwrap().asn, 13335);

        let mut reloader = EnrichmentFeedReloader::new(
            Arc::clone(&enricher),
            Some(dir.path().join("ipinfo.mmdb")),
            Some(dir.path().join("ioc.json")),
        );

        std::fs::write(
            dir.path().join("ip_context_spur_anonymous_residential.snap"),
            &spur_ctx_bytes,
        )
        .unwrap();
        std::fs::write(
            dir.path().join(BULK_IP_GEO_SNAP_FILENAME),
            &ip_geo_override_bytes,
        )
        .unwrap();

        let out = reloader.poll_once();
        assert!(out.errors.is_empty(), "errors: {:?}", out.errors);
        assert!(out.ipinfo_reloaded);
        assert_eq!(enricher.ip_context_slot_count(), 1);

        let mut batch = vec![OcsfRecord {
            id: [7u8; 16],
            event_time_ms: 1_770_000_000_000,
            ingest_time_ms: 1_770_000_000_000,
            class_uid: 4001,
            ocsf_version: crate::types::OcsfVersion::V1_10,
            source_type_id: 1,
            source_type: "zeek_conn".to_string(),
            wire_bytes: 128,
            payload: serde_json::json!({
                "class_uid": 4001,
                "src_endpoint": { "ip": "1.1.1.10" },
                "dst_endpoint": { "ip": "2606:4700:4700::42" }
            }),
            matched_rule_ids: Vec::new(),
        }];

        let stats = enricher.enrich_batch(&mut batch, &EnrichmentGrant::all_enabled());
        assert_eq!(stats.geo_stamps_applied, 1);
        assert_eq!(batch[0].payload["src_endpoint"]["location"]["country"], "CA");
        assert_eq!(
            batch[0].payload["src_endpoint"]["autonomous_system"]["number"],
            64999
        );
        assert_eq!(
            batch[0].payload["src_endpoint"]["unmapped"]["spur"]["infrastructure"],
            "RESIDENTIAL"
        );
        assert_eq!(
            batch[0].payload["src_endpoint"]["unmapped"]["spur"]["proxies"],
            serde_json::json!(["LUMINATI_PROXY"])
        );
        assert_eq!(
            batch[0].payload["dst_endpoint"]["unmapped"]["spur"]["tunnel_operators"],
            serde_json::json!(["NORDVPN"])
        );

        // Removing `ip_geo.snap` cleanly clears the override when no `ipinfo.mmdb` exists.
        std::fs::remove_file(dir.path().join(BULK_IP_GEO_SNAP_FILENAME)).unwrap();
        let reverted = reloader.poll_once();
        assert!(reverted.ipinfo_reloaded);
        assert!(reverted.ipinfo_cleared);
        assert!(!enricher.ipinfo_loaded());

        // Removing `ip_context_*.snap` cleanly clears additive slots.
        std::fs::remove_file(dir.path().join("ip_context_spur_anonymous_residential.snap")).unwrap();
        let cleared = reloader.poll_once();
        assert!(cleared.ipinfo_reloaded);
        assert_eq!(enricher.ip_context_slot_count(), 0);
    }

    #[test]
    fn p2_18_spool_nanoipc1_decoder_rejects_dos_counts_tampered_header_and_unmasked_cidrs() {
        use std::net::Ipv4Addr;

        let valid = encode_test_nanoipc1(
            "spur_test",
            "spur",
            NANOIPC1_SLOT_IP_CONTEXT,
            0,
            &["src_endpoint"],
            &["risk", "VPN"],
            &[vec![(0, BulkInternedValue::Str(1))]],
            &[(24, vec![(u32::from(Ipv4Addr::new(198, 51, 100, 0)), 0)])],
            &[],
        );
        assert!(BulkIpCidrSnap::decode_zstd(&valid, 16 * 1024 * 1024).is_ok());

        // 1. Header-inclusive checksum: flipping `hard_expiry_ms` byte fails decode!
        let mut tampered_header = valid.clone();
        tampered_header[26] ^= 0x01;
        assert!(BulkIpCidrSnap::decode_zstd(&tampered_header, 16 * 1024 * 1024).is_err());

        // 2. `0xFFFF_FFFF` string count returns Err safely (no allocator abort!).
        let mut dos_raw = Vec::new();
        dos_raw.extend_from_slice(&1u16.to_le_bytes());
        dos_raw.push(b'a');
        dos_raw.extend_from_slice(&1u16.to_le_bytes());
        dos_raw.push(b'b');
        dos_raw.push(0); // replaces_slot
        dos_raw.push(0); // endpoints
        dos_raw.extend_from_slice(&0u32.to_le_bytes()); // string_bytes_len = 0
        dos_raw.extend_from_slice(&u32::MAX.to_le_bytes()); // string_count = 0xFFFF_FFFF
        let compressed = zstd::bulk::compress(&dos_raw, 3).unwrap();
        let mut hdr = [0u8; NANOIPC1_HEADER_LEN];
        hdr[0..8].copy_from_slice(&NANOIPC1_MAGIC);
        hdr[8] = NANOIPC1_VERSION;
        hdr[9] = NANOIPC1_SLOT_IP_CONTEXT;
        hdr[10..12].copy_from_slice(&NANOIPC1_FLAG_ZSTD.to_le_bytes());
        let sum = compute_nanoipc1_checksum(&hdr, &compressed);
        hdr[12..20].copy_from_slice(&sum.to_le_bytes());
        let mut dos_blob = Vec::with_capacity(hdr.len() + compressed.len());
        dos_blob.extend_from_slice(&hdr);
        dos_blob.extend_from_slice(&compressed);
        assert!(BulkIpCidrSnap::decode_zstd(&dos_blob, 16 * 1024 * 1024).is_err());

        // 3. Unmasked CIDR in `/24` bucket fails decode!
        let unmasked = encode_test_nanoipc1(
            "spur_test",
            "spur",
            NANOIPC1_SLOT_IP_CONTEXT,
            0,
            &["src_endpoint"],
            &["risk", "VPN"],
            &[vec![(0, BulkInternedValue::Str(1))]],
            &[(24, vec![(u32::from(Ipv4Addr::new(198, 51, 100, 1)), 0)])],
            &[],
        );
        assert!(BulkIpCidrSnap::decode_zstd(&unmasked, 16 * 1024 * 1024).is_err());

        // 4. Unsorted IPv4 keys fail decode!
        let unsorted = encode_test_nanoipc1(
            "spur_test",
            "spur",
            NANOIPC1_SLOT_IP_CONTEXT,
            0,
            &["src_endpoint"],
            &["risk", "VPN"],
            &[vec![(0, BulkInternedValue::Str(1))]],
            &[(
                24,
                vec![
                    (u32::from(Ipv4Addr::new(198, 51, 101, 0)), 0),
                    (u32::from(Ipv4Addr::new(198, 51, 100, 0)), 0),
                ],
            )],
            &[],
        );
        assert!(BulkIpCidrSnap::decode_zstd(&unsorted, 16 * 1024 * 1024).is_err());
    }

    #[test]
    fn p2_15_corrupt_snaps_never_crash_boot_or_poison_good_siblings() {
        use std::net::Ipv4Addr;

        let dir = tempfile::tempdir().unwrap();
        let mmdb_path = dir.path().join("ipinfo.mmdb");
        let ioc_path = dir.path().join("ioc.json");
        let geo_snap_path = dir.path().join(BULK_IP_GEO_SNAP_FILENAME);

        // Corrupt `ip_geo.snap` + corrupt `ip_context_bad.snap` + valid `ip_context_good.snap` + valid `ioc.json`.
        std::fs::write(&geo_snap_path, b"CORRUPT_NOT_NANOIPC1").unwrap();
        std::fs::write(dir.path().join("ip_context_bad.snap"), b"CORRUPT_CTX").unwrap();
        let good_ctx = encode_test_nanoipc1(
            "spur_good",
            "spur",
            NANOIPC1_SLOT_IP_CONTEXT,
            0,
            &["src_endpoint"],
            &["risks", "TUNNEL"],
            &[vec![(0, BulkInternedValue::StrList(vec![1]))]],
            &[(32, vec![(u32::from(Ipv4Addr::new(198, 51, 100, 9)), 0)])],
            &[],
        );
        std::fs::write(dir.path().join("ip_context_good.snap"), &good_ctx).unwrap();
        std::fs::write(
            &ioc_path,
            serde_json::json!({
                "revision": "1",
                "provider": "threatfox",
                "entries": [{
                    "indicator": "203.0.113.77",
                    "ioc_type": "ip",
                    "threat_type": "botnet_cc",
                    "confidence": 90,
                    "provider": "threatfox"
                }]
            })
            .to_string(),
        )
        .unwrap();

        // Boot MUST succeed despite corrupt `ip_geo.snap` and corrupt `ip_context_bad.snap`!
        let enricher = Arc::new(
            IngestEnricher::from_feed_paths_allow_missing(Some(&mmdb_path), Some(&ioc_path), true)
                .expect("corrupt .snap must not crash boot"),
        );
        assert!(!enricher.ip_geo_is_snap(), "corrupt ip_geo.snap must fall back to baseline");
        assert!(enricher.ipinfo_loaded(), "demo fallback stays active when ip_geo.snap is corrupt");
        assert_eq!(enricher.ip_context_slot_count(), 1, "good sibling ip_context snap must load");
        assert_eq!(enricher.ioc_count(), 1, "IOC feed must still load");

        // Reloader records the pre-existing failed boot snap so immediate poll does not error-loop.
        let mut reloader = EnrichmentFeedReloader::new(
            Arc::clone(&enricher),
            Some(mmdb_path),
            Some(ioc_path),
        );
        let initial = reloader.poll_once();
        assert!(
            initial.errors.is_empty(),
            "boot-failed snaps should already be stamped and not spam errors: {:?}",
            initial.errors
        );

        // When a NEW corrupt ip_geo.snap and NEW corrupt ip_context snap arrive at runtime,
        // the first poll surfaces errors (preserving good siblings and baseline ipinfo), and
        // the second poll does not error-loop on the unchanged corrupt files.
        std::fs::write(&geo_snap_path, b"NEW_CORRUPT_IP_GEO_SNAP_PAYLOAD").unwrap();
        std::fs::write(dir.path().join("ip_context_bad2.snap"), b"NEW_CORRUPT_CTX_PAYLOAD").unwrap();
        let first = reloader.poll_once();
        assert!(!first.errors.is_empty(), "newly arrived corrupt snaps should surface reload errors");
        assert!(!enricher.ip_geo_is_snap());
        assert_eq!(enricher.ip_context_slot_count(), 1);
        let second = reloader.poll_once();
        assert!(
            second.errors.is_empty(),
            "unchanged corrupt snaps should be stamped as failed and not spam errors: {:?}",
            second.errors
        );
    }

    #[test]
    fn p2_20_platform_owned_ip_context_strips_and_overwrites_sender_spoofing() {
        use std::net::Ipv4Addr;

        let spur_bytes = encode_test_nanoipc1(
            "spur_res",
            "spur",
            NANOIPC1_SLOT_IP_CONTEXT,
            0,
            &["src_endpoint", "dst_endpoint"],
            &["infrastructure", "RESIDENTIAL", "risks", "CALLBACK_PROXY"],
            &[vec![
                (0, BulkInternedValue::Str(1)),
                (2, BulkInternedValue::StrList(vec![3])),
            ]],
            &[(32, vec![(u32::from(Ipv4Addr::new(198, 51, 100, 42)), 0)])],
            &[],
        );
        let snap = BulkIpCidrSnap::decode_zstd(&spur_bytes, 16 * 1024 * 1024).unwrap();
        let slot = Arc::new(IpContextSlot {
            slug: snap.slug.clone(),
            namespace: snap.namespace.clone(),
            endpoints: snap.endpoints.clone(),
            snap: Arc::new(snap),
        });
        let enricher = IngestEnricher::new_empty();
        enricher.hot_swap_ip_context_slots(vec![slot], Vec::new());

        let mut batch = vec![OcsfRecord {
            id: [9u8; 16],
            event_time_ms: 1_770_000_000_000,
            ingest_time_ms: 1_770_000_000_000,
            class_uid: 4001,
            ocsf_version: crate::types::OcsfVersion::V1_10,
            source_type_id: 1,
            source_type: "firewall".to_string(),
            wire_bytes: 256,
            payload: serde_json::json!({
                "class_uid": 4001,
                "src_endpoint": {
                    "ip": "198.51.100.42",
                    "unmapped": {
                        "spur": {
                            "infrastructure": "SPOOFED_CLEAN",
                            "risks": ["BENIGN"],
                            "attacker_extra": "should_be_stripped"
                        },
                        "vendor_custom": "keep_me"
                    }
                },
                "dst_endpoint": {
                    "ip": "203.0.113.99",
                    "unmapped": {
                        "spur": "non_object_spoof"
                    }
                }
            }),
            matched_rule_ids: Vec::new(),
        }];

        enricher.enrich_batch(&mut batch, &EnrichmentGrant::all_enabled());

        // Matched IP: platform-owned `unmapped.spur` overwrites sender spoof completely while
        // preserving unrelated `vendor_custom`.
        let src_spur = &batch[0].payload["src_endpoint"]["unmapped"]["spur"];
        assert_eq!(src_spur["infrastructure"], "RESIDENTIAL");
        assert_eq!(src_spur["risks"], serde_json::json!(["CALLBACK_PROXY"]));
        assert!(src_spur.get("attacker_extra").is_none(), "sender spoof key must be stripped");
        assert_eq!(batch[0].payload["src_endpoint"]["unmapped"]["vendor_custom"], "keep_me");

        // Unmatched IP: sender-spoofed `dst_endpoint.unmapped.spur` MUST be stripped!
        assert!(
            batch[0].payload["dst_endpoint"]["unmapped"].get("spur").is_none(),
            "sender-spoofed platform namespace must be stripped even on unmatched IPs"
        );
    }

    fn encode_test_nanoipc1_with_expiry(
        slug: &str,
        namespace: &str,
        slot_kind: u8,
        replaces_slot: u8,
        endpoints: &[&str],
        strings: &[&str],
        records: &[Vec<(u32, BulkInternedValue)>],
        v4_buckets: &[(u8, Vec<(u32, u32)>)],
        v6_buckets: &[(u8, Vec<(u128, u32)>)],
        hard_expiry_ms: i64,
    ) -> Vec<u8> {
        let mut blob = encode_test_nanoipc1(
            slug,
            namespace,
            slot_kind,
            replaces_slot,
            endpoints,
            strings,
            records,
            v4_buckets,
            v6_buckets,
        );
        // Stamp 48-bit `hard_expiry_ms` at header[26..32] and recompute header-inclusive xxh3_64!
        let exp = (hard_expiry_ms.max(0) as u64).to_le_bytes();
        blob[26..32].copy_from_slice(&exp[0..6]);
        let mut hdr = [0u8; NANOIPC1_HEADER_LEN];
        hdr.copy_from_slice(&blob[0..NANOIPC1_HEADER_LEN]);
        let hash = compute_nanoipc1_checksum(&hdr, &blob[NANOIPC1_HEADER_LEN..]);
        blob[12..20].copy_from_slice(&hash.to_le_bytes());
        blob
    }

    #[test]
    fn r2_11_expired_ip_geo_snap_refused_at_open_and_falls_back_to_mmdb_in_poll_once() {
        use std::net::Ipv4Addr;

        let dir = tempfile::tempdir().unwrap();
        let mmdb_path = dir.path().join("ipinfo.mmdb");
        let geo_snap_path = dir.path().join(BULK_IP_GEO_SNAP_FILENAME);

        let mmdb_bytes = build_test_ipinfo_mmdb("DE", "AS24940", "Hetzner Online");
        std::fs::write(&mmdb_path, &mmdb_bytes).unwrap();

        let now_ms = Utc::now().timestamp_millis();

        // 1. Boot with an already-expired `ip_geo.snap`: open MUST refuse it and fall back to `ipinfo.mmdb`.
        let expired_snap = encode_test_nanoipc1_with_expiry(
            "bulk_geo",
            "bulk_geo",
            NANOIPC1_SLOT_IP_GEO,
            NANOIPC1_SLOT_IP_GEO,
            &["src_endpoint"],
            &["country", "Canada", "country_code", "CA", "asn", "AS64999"],
            &[vec![
                (0, BulkInternedValue::Str(1)),
                (2, BulkInternedValue::Str(3)),
                (4, BulkInternedValue::Str(5)),
            ]],
            &[(24, vec![(u32::from(Ipv4Addr::new(1, 1, 1, 0)), 0)])],
            &[],
            now_ms - 60_000,
        );
        std::fs::write(&geo_snap_path, &expired_snap).unwrap();

        assert!(
            IpinfoSource::open_cidr_snap_with_provenance_at(&geo_snap_path, now_ms).is_err(),
            "open_cidr_snap_with_provenance must refuse expired ip_geo.snap"
        );
        let boot_enricher =
            IngestEnricher::from_feed_paths_allow_missing(Some(&mmdb_path), None, false)
                .expect("expired ip_geo.snap at boot must fall back to ipinfo.mmdb");
        assert!(!boot_enricher.ip_geo_is_snap());
        let boot_geo = boot_enricher
            .lookup_ip("1.1.1.1")
            .expect("ipinfo.mmdb fallback must serve geo");
        assert_eq!(boot_geo.country, "DE");
        assert_eq!(boot_geo.asn, 24940);

        // 2. Live `ip_geo.snap` valid at boot, then clock advances past `hard_expiry`:
        // `poll_once_at` must retire the expired snap and fall back cleanly to `ipinfo.mmdb`!
        let exp_ms = now_ms + 3_600_000;
        let fresh_snap = encode_test_nanoipc1_with_expiry(
            "bulk_geo",
            "bulk_geo",
            NANOIPC1_SLOT_IP_GEO,
            NANOIPC1_SLOT_IP_GEO,
            &["src_endpoint"],
            &["country", "Canada", "country_code", "CA", "asn", "AS64999"],
            &[vec![
                (0, BulkInternedValue::Str(1)),
                (2, BulkInternedValue::Str(3)),
                (4, BulkInternedValue::Str(5)),
            ]],
            &[(24, vec![(u32::from(Ipv4Addr::new(1, 1, 1, 0)), 0)])],
            &[],
            exp_ms,
        );
        std::fs::write(&geo_snap_path, &fresh_snap).unwrap();

        let live_enricher = Arc::new(
            IngestEnricher::from_feed_paths_allow_missing(Some(&mmdb_path), None, false)
                .expect("fresh ip_geo.snap at boot must load"),
        );
        assert!(live_enricher.ip_geo_is_snap());
        assert_eq!(live_enricher.lookup_ip("1.1.1.1").unwrap().country, "CA");
        assert_eq!(live_enricher.lookup_ip("1.1.1.1").unwrap().asn, 64999);

        let mut reloader = EnrichmentFeedReloader::new(
            Arc::clone(&live_enricher),
            Some(mmdb_path.clone()),
            None,
        );

        let r1 = reloader.poll_once_at(now_ms);
        assert!(r1.errors.is_empty(), "errors: {:?}", r1.errors);
        assert!(live_enricher.ip_geo_is_snap());
        assert_eq!(live_enricher.lookup_ip("1.1.1.1").unwrap().country, "CA");

        // Advance clock past `hard_expiry` without modifying files on disk:
        let r2 = reloader.poll_once_at(exp_ms + 1_000);
        assert!(r2.errors.is_empty(), "expiry fallback should not error: {:?}", r2.errors);
        assert!(r2.ipinfo_reloaded, "must reload ipinfo.mmdb fallback");
        assert!(!live_enricher.ip_geo_is_snap(), "expired snap must be retired");
        let fallback_geo = live_enricher
            .lookup_ip("1.1.1.1")
            .expect("must serve ipinfo.mmdb instead of empty geo");
        assert_eq!(fallback_geo.country, "DE");
        assert_eq!(fallback_geo.asn, 24940);

        // Next poll on unchanged expired snap stays on `ipinfo.mmdb` without error-looping.
        let r3 = reloader.poll_once_at(exp_ms + 60_000);
        assert!(r3.errors.is_empty());
        assert!(!r3.ipinfo_reloaded);
        assert!(!live_enricher.ip_geo_is_snap());
        assert_eq!(live_enricher.lookup_ip("1.1.1.1").unwrap().country, "DE");
    }

    #[test]
    fn r2_24_transient_object_store_errors_not_pinned_deterministic_validation_errors_pinned() {
        use crate::storage::object_store::{InMemoryObjectStore, ObjectMeta, ObjectStore};
        use std::net::Ipv4Addr;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        struct FlakyStore {
            inner: InMemoryObjectStore,
            fail_snap_get: AtomicBool,
            snap_get_calls: AtomicUsize,
        }
        impl ObjectStore for FlakyStore {
            fn head(&self, key: &str) -> crate::storage::Result<ObjectMeta> {
                self.inner.head(key)
            }
            fn get_all(&self, key: &str) -> crate::storage::Result<Vec<u8>> {
                if key.ends_with(".snap") {
                    self.snap_get_calls.fetch_add(1, Ordering::SeqCst);
                    if self.fail_snap_get.load(Ordering::SeqCst) {
                        return Err(crate::storage::StorageError::Io(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "simulated transient S3 503 timeout",
                        )));
                    }
                }
                self.inner.get_all(key)
            }
            fn get_range(&self, key: &str, offset: u64, len: usize) -> crate::storage::Result<Vec<u8>> {
                self.inner.get_range(key, offset, len)
            }
            fn put(&self, key: &str, data: &[u8]) -> crate::storage::Result<ObjectMeta> {
                self.inner.put(key, data)
            }
            fn put_if_match(
                &self,
                key: &str,
                data: &[u8],
                expected_etag: Option<&str>,
            ) -> crate::storage::Result<ObjectMeta> {
                self.inner.put_if_match(key, data, expected_etag)
            }
            fn delete(&self, key: &str) -> crate::storage::Result<()> {
                self.inner.delete(key)
            }
            fn list_prefix(&self, prefix: &str) -> crate::storage::Result<Vec<ObjectMeta>> {
                self.inner.list_prefix(prefix)
            }
        }

        let store = Arc::new(FlakyStore {
            inner: InMemoryObjectStore::new(),
            fail_snap_get: AtomicBool::new(true),
            snap_get_calls: AtomicUsize::new(0),
        });
        let cache_dir = tempfile::tempdir().unwrap();
        let future = (Utc::now() + chrono::Duration::hours(24)).to_rfc3339();

        let geo_bytes = encode_test_nanoipc1(
            "bulk_geo",
            "bulk_geo",
            NANOIPC1_SLOT_IP_GEO,
            NANOIPC1_SLOT_IP_GEO,
            &["src_endpoint"],
            &["country_code", "CA"],
            &[vec![(0, BulkInternedValue::Str(1))]],
            &[(24, vec![(u32::from(Ipv4Addr::new(1, 1, 1, 0)), 0)])],
            &[],
        );
        let ctx_bytes = encode_test_nanoipc1(
            "spur_res",
            "spur",
            NANOIPC1_SLOT_IP_CONTEXT,
            0,
            &["src_endpoint"],
            &["risk", "VPN"],
            &[vec![(0, BulkInternedValue::Str(1))]],
            &[(32, vec![(u32::from(Ipv4Addr::new(198, 51, 100, 1)), 0)])],
            &[],
        );
        let geo_key = "enrichment_feeds/bulk/ip_geo_1.snap";
        let ctx_key = "enrichment_feeds/bulk/ip_context_spur_res_1.snap";
        store.inner.put(geo_key, &geo_bytes).unwrap();
        store.inner.put(ctx_key, &ctx_bytes).unwrap();

        let mut ctx_map = BTreeMap::new();
        ctx_map.insert(
            "ip_context_spur_res.snap".to_string(),
            ObjectStoreBlobRef {
                key: ctx_key.to_string(),
                sha256: sha256_hex(&ctx_bytes),
                hard_expiry: Some(future.clone()),
            },
        );
        let ptr1 = ObjectStoreFeedPointer {
            generation: 1,
            updated_at: Utc::now().to_rfc3339(),
            sequence: 1,
            ip_geo_snap: Some(ObjectStoreBlobRef {
                key: geo_key.to_string(),
                sha256: sha256_hex(&geo_bytes),
                hard_expiry: Some(future.clone()),
            }),
            ip_context_snaps: ctx_map,
            ..Default::default()
        };
        store
            .inner
            .put(ENRICHMENT_FEEDS_POINTER_KEY, &serde_json::to_vec(&ptr1).unwrap())
            .unwrap();

        let mut syncer = ObjectStoreFeedSync::new(
            Arc::clone(&store) as Arc<dyn crate::storage::object_store::ObjectStore>,
            cache_dir.path().to_path_buf(),
        );

        // Poll 1: transient I/O timeout -> MUST NOT pin as permanently failed!
        let _ = syncer.sync_once().unwrap();
        assert!(!cache_dir.path().join(BULK_IP_GEO_SNAP_FILENAME).is_file());
        assert!(!cache_dir.path().join("ip_context_spur_res.snap").is_file());
        assert!(syncer.failed_ip_geo_snap_sha256.is_none());
        assert!(syncer.failed_ip_context_shas.is_empty());
        assert_eq!(syncer.last_generation(), 0, "transient error must not advance last_generation");

        // Transient outage clears -> Poll 2 MUST retry and succeed!
        store.fail_snap_get.store(false, Ordering::SeqCst);
        let _ = syncer.sync_once().unwrap();
        assert!(cache_dir.path().join(BULK_IP_GEO_SNAP_FILENAME).is_file());
        assert!(cache_dir.path().join("ip_context_spur_res.snap").is_file());
        assert_eq!(syncer.last_generation(), 1);

        // Generation 2: deterministic validation errors (sha mismatch on ip_geo + corrupt magic on ip_context)
        // MUST be pinned so subsequent polls do not re-download them!
        let corrupt_ctx = b"NOT_A_VALID_NANOIPC1_SNAPSHOT_HEADER_BYTES".to_vec();
        let bad_geo_key = "enrichment_feeds/bulk/ip_geo_2.snap";
        let bad_ctx_key = "enrichment_feeds/bulk/ip_context_bad_2.snap";
        store.inner.put(bad_geo_key, &geo_bytes).unwrap();
        store.inner.put(bad_ctx_key, &corrupt_ctx).unwrap();
        let mut bad_ctx_map = BTreeMap::new();
        bad_ctx_map.insert(
            "ip_context_bad.snap".to_string(),
            ObjectStoreBlobRef {
                key: bad_ctx_key.to_string(),
                sha256: sha256_hex(&corrupt_ctx),
                hard_expiry: Some(future.clone()),
            },
        );
        let ptr2 = ObjectStoreFeedPointer {
            generation: 2,
            updated_at: Utc::now().to_rfc3339(),
            sequence: 2,
            ip_geo_snap: Some(ObjectStoreBlobRef {
                key: bad_geo_key.to_string(),
                sha256: "0000000000000000000000000000000000000000000000000000000000000000".to_string(),
                hard_expiry: Some(future),
            }),
            ip_context_snaps: bad_ctx_map,
            ..Default::default()
        };
        store
            .inner
            .put(ENRICHMENT_FEEDS_POINTER_KEY, &serde_json::to_vec(&ptr2).unwrap())
            .unwrap();

        let calls_before = store.snap_get_calls.load(Ordering::SeqCst);
        let _ = syncer.sync_once().unwrap();
        let calls_after_first = store.snap_get_calls.load(Ordering::SeqCst);
        assert_eq!(calls_after_first - calls_before, 2, "attempted both bad blobs once");
        assert!(syncer.failed_ip_geo_snap_sha256.is_some(), "sha mismatch must be pinned");
        assert!(
            syncer.failed_ip_context_shas.contains_key("ip_context_bad.snap"),
            "corrupt NANOIPC1 header must be pinned"
        );
        assert_eq!(syncer.last_generation(), 2);

        // Repeat poll on unchanged generation 2: zero re-downloads because deterministic errors are pinned!
        let _ = syncer.sync_once().unwrap();
        assert_eq!(
            store.snap_get_calls.load(Ordering::SeqCst),
            calls_after_first,
            "permanently pinned validation failures must not re-download"
        );
    }

    #[test]
    fn r2_30_ingest_ip_host_stamping_blocks_low_and_distant_medium_allows_high_and_fresh_medium() {
        use crate::storage::entity_directory::{
            EntityDirectoryBuilder, IdentityIpIntervalObservation, ResolvedIpLease,
            SegmentIdentitySidecar, ENTITY_DIR_PRIORITY_DHCP,
        };
        use crate::types::OcsfVersion;
        use serde_json::json;
        use std::net::{IpAddr, Ipv4Addr};

        // 1. Direct helper boundary assertions.
        let mk_lease = |conf: &str, from: i64, to: i64, suspected: bool| ResolvedIpLease {
            ip: "10.10.0.1".to_string(),
            hostname: Some("host-a".to_string()),
            user: None,
            fqdn: None,
            source: Some("dhcp".to_string()),
            source_type_id: 10,
            priority: ENTITY_DIR_PRIORITY_DHCP,
            valid_from_ms: from,
            valid_to_ms: to,
            identity_source: "dhcp".to_string(),
            identity_confidence: conf.to_string(),
            reassignment_suspected: suspected,
            identity_gap_secs: None,
            identity_candidates: Vec::new(),
        };
        let t0 = 1_770_000_000_000i64;
        let m = 60_000i64;
        assert!(should_stamp_ingest_ip_lease(&mk_lease("high", t0, t0 + 10 * m, false), t0 + 5 * m));
        assert!(!should_stamp_ingest_ip_lease(&mk_lease("high", t0, t0 + 10 * m, true), t0 + 5 * m));
        assert!(should_stamp_ingest_ip_lease(&mk_lease("medium", t0, t0 + 10 * m, false), t0 + 15 * m));
        assert!(!should_stamp_ingest_ip_lease(&mk_lease("medium", t0, t0 + 10 * m, false), t0 + 15 * m + 1));
        assert!(!should_stamp_ingest_ip_lease(&mk_lease("low", t0, t0 + 10 * m, false), t0 + 11 * m));
        assert!(!should_stamp_ingest_ip_lease(&mk_lease("ambiguous", t0, t0 + 10 * m, false), t0 + 5 * m));

        // 2. End-to-end through `IngestEnricher` + real `EntityDirectorySnapshot`.
        let mut builder = EntityDirectoryBuilder::new(30);
        builder.fold_sidecar(&SegmentIdentitySidecar {
            segment_id: "r2_30_seed".into(),
            tenant_id: "tenant-r2".into(),
            min_event_time_ms: t0,
            max_event_time_ms: t0 + 10 * m,
            source_type_names: BTreeMap::from([(10u16, "dhcp".into())]),
            sid_bindings: Vec::new(),
            sensor_bindings: Vec::new(),
            ip_intervals: vec![IdentityIpIntervalObservation {
                ip: IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1)),
                hostname: Some("host-dhcp".into()),
                user: None,
                priority: ENTITY_DIR_PRIORITY_DHCP,
                source_type_id: 10,
                valid_from_ms: t0,
                valid_to_ms: t0 + 10 * m,
            }],
        });
        let snap = Arc::new(builder.build_snapshot(t0 + 10 * m, 1, "rev-r2-30".into()));
        let enricher = IngestEnricher::new_empty().with_ingest_ip_stamp_enabled(true);
        enricher.hot_swap_entity_directory(snap);
        let grant = EnrichmentGrant {
            ioc_feeds: false,
            ipinfo_lite: false,
            prevalence: false,
            entity_directory: true,
        };
        let mk_rec = |ev_ms: i64, seq: u64| OcsfRecord {
            id: crate::types::mint_uuidv8(ev_ms, 4001, 10, seq),
            event_time_ms: ev_ms,
            ingest_time_ms: ev_ms + 50,
            class_uid: 4001,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: 10,
            source_type: "firewall".into(),
            wire_bytes: 128,
            payload: json!({ "class_uid": 4001, "src_endpoint": { "ip": "10.10.0.1" } }),
            matched_rule_ids: Vec::new(),
        };

        let mut batch = vec![
            mk_rec(t0 + 5 * m, 1),   // Active covering DHCP -> high -> STAMP
            mk_rec(t0 + 13 * m, 2),  // 3m past DHCP expiry -> medium within 5m -> STAMP
            mk_rec(t0 + 20 * m, 3),  // 10m past DHCP expiry -> medium > 5m -> DO NOT STAMP
            mk_rec(t0 + 120 * m, 4), // 110m past DHCP expiry -> low carry-forward -> DO NOT STAMP
        ];
        let stats = enricher.enrich_batch_for_tenant("tenant-r2", &mut batch, &grant);
        assert_eq!(stats.entity_ip_host_stamps, 2, "only high + fresh medium (<=5m) should stamp");
        assert_eq!(batch[0].payload["src_endpoint"]["hostname"], "host-dhcp");
        assert_eq!(batch[1].payload["src_endpoint"]["hostname"], "host-dhcp");
        assert!(
            batch[2].payload["src_endpoint"].get("hostname").is_none(),
            "medium attribution >5m from interval must NOT be stamped at ingest"
        );
        assert!(
            batch[3].payload["src_endpoint"].get("hostname").is_none(),
            "low carry-forward attribution must NOT be stamped at ingest"
        );
    }

    /// Build a valid 3-node IPv4 MaxMind DB v2 with 3 populated subnets + 1 unrouted miss range
    /// (`0..63` -> US/AS15169, `64..127` -> DE/AS24940, `128..191` -> GB/AS13335, `192..255` -> miss).
    fn build_multi_subnet_test_ipinfo_mmdb() -> Vec<u8> {
        fn enc_str(out: &mut Vec<u8>, s: &str) {
            let b = s.as_bytes();
            assert!(b.len() < 29);
            out.push((2u8 << 5) | (b.len() as u8));
            out.extend_from_slice(b);
        }
        fn enc_u16(out: &mut Vec<u8>, v: u16) {
            out.push((5u8 << 5) | 2u8);
            out.extend_from_slice(&v.to_be_bytes());
        }
        fn enc_u32(out: &mut Vec<u8>, v: u32) {
            out.push((6u8 << 5) | 4u8);
            out.extend_from_slice(&v.to_be_bytes());
        }
        fn enc_u64(out: &mut Vec<u8>, v: u64) {
            out.push(8u8);
            out.push(2u8);
            out.extend_from_slice(&v.to_be_bytes());
        }
        fn enc_map(out: &mut Vec<u8>, pairs: usize) {
            assert!(pairs < 29);
            out.push((7u8 << 5) | (pairs as u8));
        }
        fn enc_rec24(out: &mut Vec<u8>, val: u32) {
            out.push(((val >> 16) & 0xff) as u8);
            out.push(((val >> 8) & 0xff) as u8);
            out.push((val & 0xff) as u8);
        }

        let mut data = Vec::new();
        let off0 = data.len() as u32;
        enc_map(&mut data, 5);
        enc_str(&mut data, "country_code");
        enc_str(&mut data, "US");
        enc_str(&mut data, "continent");
        enc_str(&mut data, "North America");
        enc_str(&mut data, "asn");
        enc_str(&mut data, "AS15169");
        enc_str(&mut data, "as_name");
        enc_str(&mut data, "Google LLC");
        enc_str(&mut data, "as_domain");
        enc_str(&mut data, "google.com");

        let off1 = data.len() as u32;
        enc_map(&mut data, 5);
        enc_str(&mut data, "country_code");
        enc_str(&mut data, "DE");
        enc_str(&mut data, "continent");
        enc_str(&mut data, "Europe");
        enc_str(&mut data, "asn");
        enc_str(&mut data, "AS24940");
        enc_str(&mut data, "as_name");
        enc_str(&mut data, "Hetzner Online GmbH");
        enc_str(&mut data, "as_domain");
        enc_str(&mut data, "hetzner.com");

        let off2 = data.len() as u32;
        enc_map(&mut data, 5);
        enc_str(&mut data, "country_code");
        enc_str(&mut data, "GB");
        enc_str(&mut data, "continent");
        enc_str(&mut data, "Europe");
        enc_str(&mut data, "asn");
        enc_str(&mut data, "AS13335");
        enc_str(&mut data, "as_name");
        enc_str(&mut data, "Cloudflare Inc");
        enc_str(&mut data, "as_domain");
        enc_str(&mut data, "cloudflare.com");

        let node_count = 3u32;
        let ptr0 = node_count + 16 + off0;
        let ptr1 = node_count + 16 + off1;
        let ptr2 = node_count + 16 + off2;
        let miss = node_count;

        let mut out = Vec::new();
        // Node 0: bit 0 -> 0 => node 1, 1 => node 2
        enc_rec24(&mut out, 1);
        enc_rec24(&mut out, 2);
        // Node 1: bit 1 -> 0 => ptr0 (0..63), 1 => ptr1 (64..127)
        enc_rec24(&mut out, ptr0);
        enc_rec24(&mut out, ptr1);
        // Node 2: bit 1 -> 0 => ptr2 (128..191), 1 => miss (192..255)
        enc_rec24(&mut out, ptr2);
        enc_rec24(&mut out, miss);
        // 16-byte data section separator
        out.extend_from_slice(&[0u8; 16]);
        out.extend_from_slice(&data);
        // Metadata marker + map
        out.extend_from_slice(b"\xab\xcd\xefMaxMind.com");
        enc_map(&mut out, 9);
        enc_str(&mut out, "binary_format_major_version");
        enc_u16(&mut out, 2);
        enc_str(&mut out, "binary_format_minor_version");
        enc_u16(&mut out, 0);
        enc_str(&mut out, "build_epoch");
        enc_u64(&mut out, 1_766_000_000);
        enc_str(&mut out, "database_type");
        enc_str(&mut out, "ipinfo_lite");
        enc_str(&mut out, "ip_version");
        enc_u16(&mut out, 4);
        enc_str(&mut out, "node_count");
        enc_u32(&mut out, node_count);
        enc_str(&mut out, "record_size");
        enc_u16(&mut out, 24);
        enc_str(&mut out, "languages");
        out.push(1u8);
        out.push(4u8);
        enc_str(&mut out, "en");
        enc_str(&mut out, "description");
        enc_map(&mut out, 1);
        enc_str(&mut out, "en");
        enc_str(&mut out, "multi-subnet bench");
        out
    }

    #[test]
    fn nan_6234_enrichment_hot_path_microbenchmark() {
        use crate::storage::prevalence_disk::{
            PrevalenceDiskCompactor, PrevalenceDiskIndex, PrevalenceSpillDir,
        };
        use crate::types::{
            OcsfVersion, PrevalenceDiskLookup, PrevalenceSpillDayBucket, PrevalenceSpillHostSketch,
            PrevalenceSpillRecord,
        };

        let is_release = !cfg!(debug_assertions);
        let batch_count: usize = if is_release { 400 } else { 5 };
        let batch_size: usize = 100;
        let ioc_count: usize = if is_release { 50_000 } else { 1_000 };
        let ram_prev_count: usize = if is_release { 10_000 } else { 300 };
        let disk_prev_count: usize = if is_release { 25_000 } else { 300 };
        let prev_bench_iters: usize = if is_release { 100_000 } else { 2_000 };

        let dir = tempfile::tempdir().unwrap();
        let mmdb_path = dir.path().join("bench_ipinfo.mmdb");
        std::fs::write(&mmdb_path, build_multi_subnet_test_ipinfo_mmdb()).unwrap();
        let (ipinfo_src, ipinfo_prov) =
            IpinfoSource::open_mmdb_readfile_with_provenance(&mmdb_path).unwrap();

        // Build realistic IOC matcher with BinaryFuse8.
        let mut ioc_entries = Vec::with_capacity(ioc_count + 4);
        for i in 0..ioc_count {
            let a = 11 + (i % 100);
            let b = (i / 100) % 250;
            let c = (i / 25_000) % 250;
            let d = 1 + (i % 250);
            ioc_entries.push(IocEntry {
                indicator: format!("{a}.{b}.{c}.{d}"),
                ioc_type: "ip".to_string(),
                provider: "threatfox".to_string(),
                threat_type: "c2".to_string(),
                confidence: 90,
                malware: Some("CobaltStrike".to_string()),
                expires_at: None,
            });
        }
        ioc_entries.push(IocEntry {
            indicator: "8.8.8.17".to_string(),
            ioc_type: "ip".to_string(),
            provider: "threatfox".to_string(),
            threat_type: "c2".to_string(),
            confidence: 95,
            malware: Some("CobaltStrike".to_string()),
            expires_at: None,
        });
        let ioc_matcher = IocMatcher::from_entries(ioc_entries);

        // Build two-tier prevalence snapshot (hot RAM + mmap .prev disk index).
        let now_ms = 1_770_000_000_000i64;
        let day = crate::types::utc_day_bucket(now_ms);
        let t_secs = (now_ms / 1_000) as u32;
        let mut tenant_entries = HashMap::with_capacity(ram_prev_count + 512);
        for i in 0..ram_prev_count {
            let rec = PrevalenceRecord {
                host_count: 10 + (i as u32 % 50),
                is_exact: (i % 2) == 0,
                first_seen_ms: now_ms - 86_400_000,
                last_seen_ms: now_ms,
                event_count: 50 + i as u64,
            };
            tenant_entries.insert(
                (
                    "tenant-bench".to_string(),
                    PrevalenceEntityKind::Domain,
                    format!("svc-{i}.prod.example.com"),
                ),
                rec,
            );
        }
        for i in 0..100usize {
            let rec = PrevalenceRecord {
                host_count: 12 + (i as u32 % 20),
                is_exact: true,
                first_seen_ms: now_ms - 86_400_000,
                last_seen_ms: now_ms,
                event_count: 40,
            };
            tenant_entries.insert(
                (
                    "tenant-bench".to_string(),
                    PrevalenceEntityKind::DestIp,
                    format!("8.8.8.{}", 1 + (i % 200)),
                ),
                rec.clone(),
            );
            tenant_entries.insert(
                (
                    "tenant-bench".to_string(),
                    PrevalenceEntityKind::SrcIp,
                    format!("80.80.80.{}", 1 + (i % 200)),
                ),
                rec.clone(),
            );
            tenant_entries.insert(
                (
                    "tenant-bench".to_string(),
                    PrevalenceEntityKind::WebSrcIp,
                    format!("151.101.1.{}", 1 + (i % 200)),
                ),
                rec.clone(),
            );
            tenant_entries.insert(
                (
                    "tenant-bench".to_string(),
                    PrevalenceEntityKind::Domain,
                    format!("api-{}.service.example.com", i % 64),
                ),
                rec.clone(),
            );
            tenant_entries.insert(
                (
                    "tenant-bench".to_string(),
                    PrevalenceEntityKind::RegisteredDomain,
                    "example.com".to_string(),
                ),
                rec.clone(),
            );
            tenant_entries.insert(
                (
                    "tenant-bench".to_string(),
                    PrevalenceEntityKind::ProcessName,
                    format!("worker-{}.exe", i % 32),
                ),
                rec.clone(),
            );
            tenant_entries.insert(
                (
                    "tenant-bench".to_string(),
                    PrevalenceEntityKind::ParentChildProcess,
                    format!("svchost.exe->worker-{}.exe", i % 32),
                ),
                rec,
            );
        }
        tenant_entries.insert(
            (
                "tenant-bench".to_string(),
                PrevalenceEntityKind::FileHash,
                "a".repeat(64),
            ),
            PrevalenceRecord {
                host_count: 25,
                is_exact: false,
                first_seen_ms: now_ms - 86_400_000,
                last_seen_ms: now_ms,
                event_count: 200,
            },
        );

        let spill_dir = PrevalenceSpillDir::new(dir.path().join("spill")).unwrap();
        let mut spill_records = Vec::with_capacity(disk_prev_count + 200);
        for i in 0..disk_prev_count {
            let kind = match i % 4 {
                0 => PrevalenceEntityKind::Domain,
                1 => PrevalenceEntityKind::DestIp,
                2 => PrevalenceEntityKind::SrcIp,
                _ => PrevalenceEntityKind::FileHash,
            };
            let val = match kind {
                PrevalenceEntityKind::Domain => format!("cold-{i}.archive.example.org"),
                PrevalenceEntityKind::DestIp => {
                    format!("151.101.{}.{}", (i / 200) % 250, 1 + (i % 200))
                }
                PrevalenceEntityKind::SrcIp => {
                    format!("80.80.{}.{}", 1 + (i / 200) % 250, 1 + (i % 200))
                }
                _ => format!("{i:064x}"),
            };
            spill_records.push(PrevalenceSpillRecord {
                key_hash: prevalence_disk_key_hash("tenant-bench", kind, &val),
                kind,
                days: vec![PrevalenceSpillDayBucket {
                    day,
                    first_seen_secs: t_secs - 3_600,
                    last_seen_secs: t_secs,
                    event_count: 15,
                    hosts: PrevalenceSpillHostSketch::Exact(vec![1, 2, 3, 4, 5, 6, 7]),
                }],
            });
        }
        // Overlapping RAM+disk hot DestIp keys so two-tier merge runs on hot traffic too.
        for i in 0..50usize {
            let ip = format!("8.8.8.{}", 1 + i);
            spill_records.push(PrevalenceSpillRecord {
                key_hash: prevalence_disk_key_hash("tenant-bench", PrevalenceEntityKind::DestIp, &ip),
                kind: PrevalenceEntityKind::DestIp,
                days: vec![PrevalenceSpillDayBucket {
                    day,
                    first_seen_secs: t_secs - 7_200,
                    last_seen_secs: t_secs - 100,
                    event_count: 100,
                    hosts: PrevalenceSpillHostSketch::Exact((1..=16).collect()),
                }],
            });
        }
        spill_dir.write_spill_batch(spill_records).unwrap();
        let prev_path = dir.path().join("bench.prev");
        PrevalenceDiskCompactor::compact_to_disk_index(
            &spill_dir,
            Vec::new(),
            &prev_path,
            30,
            now_ms,
            now_ms,
            1,
        )
        .unwrap();
        let disk_idx: Arc<dyn PrevalenceDiskLookup> =
            Arc::new(PrevalenceDiskIndex::open(&prev_path).unwrap());

        let prev_snap = Arc::new(
            PrevalenceSnapshot {
                snapshot_sha256: "bench-sha".to_string(),
                revision: "bench-rev".to_string(),
                built_at_ms: now_ms,
                window_days: 30,
                entries: HashMap::new(),
                tenant_entries,
                ..Default::default()
            }
            .with_disk_index(Some(disk_idx)),
        );

        let enricher = IngestEnricher::new_empty();
        enricher.hot_swap_ipinfo(ipinfo_src, ipinfo_prov);
        enricher.hot_swap_iocs(ioc_matcher, Vec::new());
        enricher.hot_swap_prevalence(Arc::clone(&prev_snap));

        // Build one template batch of 100 realistic mixed OCSF events (re-cloned per batch).
        let hash_a = "a".repeat(64);
        let template_batch: Vec<OcsfRecord> = (0..batch_size)
            .map(|i| {
                // Zipf-like working set across ~250 distinct public IPs (hits + misses + mapped v6).
                let hot_id = 1 + ((i * 7) % 80);
                let payload = match i % 4 {
                    0 => serde_json::json!({
                        "class_uid": 4001,
                        "src_endpoint": { "ip": format!("80.80.80.{hot_id}"), "port": 50000 + (i as u64) },
                        "dst_endpoint": { "ip": format!("8.8.8.{hot_id}"), "port": 443 }
                    }),
                    1 => serde_json::json!({
                        "class_uid": 4002,
                        "src_endpoint": { "ip": format!("::ffff:151.101.1.{hot_id}"), "port": 51000 + (i as u64) },
                        "dst_endpoint": { "ip": format!("198.51.100.{hot_id}"), "port": 443 },
                        "http_request": { "url": { "hostname": format!("api-{}.service.example.com", i % 64) } }
                    }),
                    2 => serde_json::json!({
                        "class_uid": 4003,
                        "src_endpoint": { "ip": "10.0.1.5" },
                        "dst_endpoint": { "ip": format!("8.8.8.{hot_id}"), "port": 53 },
                        "query": { "hostname": format!("api-{}.service.example.com.", i % 64) }
                    }),
                    _ => serde_json::json!({
                        "class_uid": 1007,
                        "src_endpoint": { "ip": "10.0.1.9" },
                        "dst_endpoint": { "ip": format!("151.101.1.{hot_id}") },
                        "process": {
                            "name": format!("worker-{}.exe", i % 32),
                            "file": { "hashes": [{ "value": &hash_a }] },
                            "parent_process": { "name": "svchost.exe" }
                        }
                    }),
                };
                OcsfRecord {
                    id: crate::types::mint_uuidv8(now_ms, 4001, 0, i as u64),
                    event_time_ms: now_ms,
                    ingest_time_ms: now_ms,
                    class_uid: payload["class_uid"].as_u64().unwrap() as u32,
                    ocsf_version: OcsfVersion::V1_10,
                    source_type_id: 1,
                    source_type: "bench".to_string(),
                    wire_bytes: 256,
                    payload,
                    matched_rule_ids: Vec::new(),
                }
            })
            .collect();

        let grant = EnrichmentGrant {
            ipinfo_lite: true,
            ioc_feeds: true,
            prevalence: true,
            entity_directory: false,
        };

        // Pre-clone all batches so timing measures ONLY `enrich_batch_for_tenant`!
        let mut all_batches: Vec<Vec<OcsfRecord>> =
            (0..batch_count).map(|_| template_batch.clone()).collect();

        let t0 = Instant::now();
        let mut total_geo = 0usize;
        let mut total_prev = 0usize;
        let mut total_ioc = 0usize;
        for batch in &mut all_batches {
            let st = enricher.enrich_batch_for_tenant("tenant-bench", batch, &grant);
            total_geo += st.geo_stamps_applied;
            total_prev += st.prevalence_stamps_applied;
            total_ioc += st.ioc_hits;
        }
        let enrich_dt = t0.elapsed();
        let total_events = batch_count * batch_size;
        let us_per_event = (enrich_dt.as_secs_f64() * 1_000_000.0) / (total_events as f64);

        // Focused two-tier prevalence lookup microbenchmark (RAM hit, RAM+disk merged, disk-only, miss).
        let t_prev = Instant::now();
        let mut prev_sum = 0u64;
        for i in 0..prev_bench_iters {
            let rec = match i % 4 {
                0 => prev_snap.lookup_record_for_tenant(
                    "tenant-bench",
                    PrevalenceEntityKind::Domain,
                    "api-5.service.example.com",
                ),
                1 => prev_snap.lookup_record_for_tenant(
                    "tenant-bench",
                    PrevalenceEntityKind::DestIp,
                    "8.8.8.10",
                ),
                2 => prev_snap.lookup_record_for_tenant(
                    "tenant-bench",
                    PrevalenceEntityKind::Domain,
                    "cold-42.archive.example.org",
                ),
                _ => prev_snap.lookup_record_for_tenant(
                    "tenant-bench",
                    PrevalenceEntityKind::Domain,
                    "never-seen-domain.invalid",
                ),
            };
            prev_sum = prev_sum.wrapping_add(rec.map_or(0, |r| r.host_count as u64));
        }
        let prev_dt = t_prev.elapsed();
        let ns_per_prev = (prev_dt.as_secs_f64() * 1_000_000_000.0) / (prev_bench_iters as f64);

        println!(
            "NAN-6234 BENCH (release={is_release}): events={total_events} ({batch_count}x{batch_size}) elapsed={:.2}ms ({us_per_event:.2} µs/ev) geo={total_geo} prev={total_prev} ioc={total_ioc} | prev_lookups={prev_bench_iters} elapsed={:.2}ms ({ns_per_prev:.1} ns/lookup) sum={prev_sum}",
            enrich_dt.as_secs_f64() * 1000.0,
            prev_dt.as_secs_f64() * 1000.0,
        );

        assert!(total_geo > 0);
        assert!(total_prev == total_events);
        assert!(total_ioc > 0);
        assert!(prev_sum > 0);
    }

    #[test]
    fn nan_6234_ipinfo_cache_dynamic_sizing_scales_from_cf_container_to_large_node() {
        use nano_budget::{RuntimeResourceBudget, GIB, MIB};

        // 256 MiB & 512 MiB / 1 vCPU sub-GiB containers: lean 2,048 entries (~0.6 MiB worst case).
        let b256 = RuntimeResourceBudget::for_testing(256 * MIB, 1);
        let (s256, c256) = resolve_ipinfo_cache_sizing(&b256, None);
        assert!(s256.is_power_of_two() && s256 <= 16);
        assert_eq!(s256 * c256, 2_048);

        let b512 = RuntimeResourceBudget::for_testing(512 * MIB, 1);
        let (s512, c512) = resolve_ipinfo_cache_sizing(&b512, None);
        assert!(s512.is_power_of_two() && s512 <= 16);
        assert_eq!(s512 * c512, 2_048);

        // 1 GiB / 1 vCPU Cloudflare Container: 2,048 entries (~0.6 MiB worst case).
        let (s1, c1) =
            resolve_ipinfo_cache_sizing(&RuntimeResourceBudget::for_testing(GIB, 1), None);
        assert_eq!(s1 * c1, 2_048);

        // 2 GiB / 2 vCPU Cloudflare Container: 4,096 entries (~1.2 MiB worst case).
        let (s2, c2) =
            resolve_ipinfo_cache_sizing(&RuntimeResourceBudget::for_testing(2 * GIB, 2), None);
        assert_eq!(s2 * c2, 4_096);

        // 4 GiB / 4 vCPU small VM: 16,384 entries (~4.8 MiB).
        let (s4, c4) =
            resolve_ipinfo_cache_sizing(&RuntimeResourceBudget::for_testing(4 * GIB, 4), None);
        assert_eq!(s4 * c4, 16_384);

        // 16 GiB / 16 vCPU ingest pod: 65,536 entries across 64 shards (~19 MiB).
        let (s16, c16) =
            resolve_ipinfo_cache_sizing(&RuntimeResourceBudget::for_testing(16 * GIB, 16), None);
        assert_eq!(s16, 64);
        assert_eq!(s16 * c16, 65_536);

        // 32 GiB / 32 vCPU AKS/EKS/GKE node: 131,072 entries across 64 shards (~38 MiB).
        let b32 = RuntimeResourceBudget::for_testing(32 * GIB, 32);
        let (s32, c32) = resolve_ipinfo_cache_sizing(&b32, None);
        assert_eq!(s32, 64);
        assert_eq!(s32 * c32, 131_072);

        // Huge effective_cpus (e.g. usize::MAX) must never overflow `.next_power_of_two()`.
        let (s_huge_cpu, c_huge_cpu) = resolve_ipinfo_cache_sizing(
            &RuntimeResourceBudget::for_testing(32 * GIB, usize::MAX),
            None,
        );
        assert_eq!(s_huge_cpu, 64);
        assert_eq!(s_huge_cpu * c_huge_cpu, 131_072);

        // Env overrides: "auto" / invalid fall back; explicit values clamp against container RAM
        // (<= 1% RAM, floored at 64, hard ceiling 1,048,576) so huge overrides cannot OOM CF pods.
        assert_eq!(
            resolve_ipinfo_cache_sizing(
                &RuntimeResourceBudget::for_testing(2 * GIB, 2),
                Some("auto"),
            ),
            (s2, c2)
        );
        assert_eq!(
            resolve_ipinfo_cache_sizing(
                &RuntimeResourceBudget::for_testing(2 * GIB, 2),
                Some("invalid"),
            ),
            (s2, c2)
        );
        assert_eq!(
            resolve_ipinfo_cache_sizing(
                &RuntimeResourceBudget::for_testing(16 * GIB, 16),
                Some("32"),
            ),
            (1, 64)
        );
        let (s256_ov, c256_ov) = resolve_ipinfo_cache_sizing(&b256, Some("5000000"));
        assert!(
            s256_ov * c256_ov * IPINFO_CACHE_ESTIMATED_BYTES_PER_ENTRY
                <= (b256.effective_memory_bytes / 100) as usize,
            "256 MiB override must clamp <= 1% RAM"
        );
        assert!(s256_ov * c256_ov < 10_000);

        let (s512_ov, c512_ov) = resolve_ipinfo_cache_sizing(&b512, Some("5000000"));
        assert!(
            s512_ov * c512_ov * IPINFO_CACHE_ESTIMATED_BYTES_PER_ENTRY
                <= (b512.effective_memory_bytes / 100) as usize,
            "512 MiB override must clamp <= 1% RAM"
        );

        // On 32 GiB, 1% RAM (~327 MiB) permits the full 1,048,576 ceiling (~304 MiB).
        let (s_max, c_max) = resolve_ipinfo_cache_sizing(&b32, Some("5000000"));
        assert_eq!(s_max * c_max, 1_048_576);
        assert_eq!(
            ipinfo_cache_budget_bytes(&b32, None),
            s32 * c32 * IPINFO_CACHE_ESTIMATED_BYTES_PER_ENTRY
        );
    }

    #[test]
    fn nan_6234_cross_batch_ipinfo_cache_hits_ipv4_ipv6_negative_eviction_and_reload_invalidation() {
        use crate::types::OcsfVersion;
        use std::net::Ipv4Addr;

        let mk_rec = |src_ip: &str, dst_ip: &str| OcsfRecord {
            id: [1u8; 16],
            event_time_ms: 1_770_000_000_000,
            ingest_time_ms: 1_770_000_000_000,
            class_uid: 4001,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: 1,
            source_type: "zeek".to_string(),
            wire_bytes: 128,
            payload: serde_json::json!({
                "class_uid": 4001,
                "src_endpoint": { "ip": src_ip },
                "dst_endpoint": { "ip": dst_ip }
            }),
            matched_rule_ids: Vec::new(),
        };

        // 1. Cross-batch IPv4 + IPv6 + negative cache hits across separate batches.
        let mut table_b = CidrTableBuilder::new();
        table_b
            .add_cidr(
                "8.8.8.0/24",
                IpinfoRecord {
                    country: "US".into(),
                    continent: "North America".into(),
                    asn: 15169,
                    as_name: "Google LLC".into(),
                    as_domain: "google.com".into(),
                },
            )
            .unwrap();
        table_b
            .add_cidr(
                "2001:4860:4860::/48",
                IpinfoRecord {
                    country: "US".into(),
                    continent: "North America".into(),
                    asn: 15169,
                    as_name: "Google LLC".into(),
                    as_domain: "google.com".into(),
                },
            )
            .unwrap();
        let enricher = IngestEnricher::new(
            EnrichmentSnapshot {
                generation: 1,
                ipinfo: Some(Arc::new(IpinfoSource::CidrTable(table_b.build()))),
                ..Default::default()
            }
            .with_ipinfo_cache_sizing(4, 8),
        );
        let grant = EnrichmentGrant {
            ipinfo_lite: true,
            ioc_feeds: false,
            prevalence: false,
            entity_directory: false,
        };

        // Batch 1: 1 IPv4 hit (8.8.8.8), 1 IPv6 hit (2001:4860:4860::8888), 1 IPv4 miss (198.51.100.99),
        //          1 IPv6 miss (2606:4700:4700::9999) -> 4 misses, 0 hits.
        let mut b1 = vec![
            mk_rec("8.8.8.8", "2001:4860:4860::8888"),
            mk_rec("198.51.100.99", "2606:4700:4700::9999"),
        ];
        let st1 = enricher.enrich_batch(&mut b1, &grant);
        assert_eq!(st1.unique_public_ips_looked_up, 4);
        assert_eq!(st1.geo_stamps_applied, 2);
        assert_eq!(b1[0].payload["src_endpoint"]["location"]["country"], "US");
        assert_eq!(b1[0].payload["dst_endpoint"]["autonomous_system"]["number"], 15169);
        assert!(b1[1].payload["src_endpoint"].get("location").is_none());
        assert!(b1[1].payload["dst_endpoint"].get("location").is_none());
        let c1 = enricher.ipinfo_cache_stats();
        assert_eq!(c1.capacity, 32);
        assert_eq!(c1.entries, 4);
        assert_eq!(c1.misses, 4);
        assert_eq!(c1.hits, 0);

        // Batch 2 (exact same IPs including negative misses + IPv4-mapped IPv6 + uppercase IPv6):
        // MUST hit cross-batch cache on all 4 IPs with ZERO new backend misses!
        let mut b2 = vec![
            mk_rec("::ffff:8.8.8.8", "2001:4860:4860:0000::8888"),
            mk_rec("198.51.100.99", "2606:4700:4700::9999"),
        ];
        let st2 = enricher.enrich_batch(&mut b2, &grant);
        assert_eq!(st2.geo_stamps_applied, 2);
        assert_eq!(b2[0].payload["src_endpoint"]["location"]["country"], "US");
        assert_eq!(b2[0].payload["dst_endpoint"]["autonomous_system"]["number"], 15169);
        let c2 = enricher.ipinfo_cache_stats();
        assert_eq!(c2.misses, 4, "batch 2 must incur zero backend misses for cached positive & negative IPs");
        assert_eq!(c2.hits, 4, "batch 2 must hit cache on both positive and negative IPv4/IPv6 IPs");

        // Unrelated IOC hot-swap MUST preserve warm IPinfo cache!
        enricher.hot_swap_iocs(IocMatcher::empty(), Vec::new());
        assert_eq!(
            enricher.ipinfo_cache_stats().entries,
            4,
            "unrelated IOC swap must keep warm IPinfo cache"
        );

        // 2. Tight-cap scale-boundary eviction: stream 200 unique public IPs through 32-entry cache!
        let mut flood: Vec<OcsfRecord> = (1..=200u8)
            .map(|oct| mk_rec(&format!("8.8.8.{oct}"), "10.0.0.1"))
            .collect();
        let st_flood = enricher.enrich_batch(&mut flood, &grant);
        assert_eq!(st_flood.geo_stamps_applied, 200);
        let c_flood = enricher.ipinfo_cache_stats();
        assert!(
            c_flood.entries <= 32,
            "cache entries {} must never exceed tight cap 32",
            c_flood.entries
        );
        assert!(
            c_flood.evictions > 0,
            "streaming 200 unique IPs over cap 32 must trigger Clock evictions"
        );

        // 3. Automatic invalidation on MMDB reload (`hot_swap_ipinfo`) & `clear_ipinfo`:
        let dir = tempfile::tempdir().unwrap();
        let mmdb_v1 = dir.path().join("v1.mmdb");
        let mmdb_v2 = dir.path().join("v2.mmdb");
        std::fs::write(&mmdb_v1, build_test_ipinfo_mmdb("DE", "AS24940", "Hetzner Online")).unwrap();
        std::fs::write(&mmdb_v2, build_test_ipinfo_mmdb("FR", "AS16276", "OVH SAS")).unwrap();

        let (src_v1, prov_v1) = IpinfoSource::open_mmdb_readfile_with_provenance(&mmdb_v1).unwrap();
        enricher.hot_swap_ipinfo(src_v1, prov_v1);
        let st_v1_fresh = enricher.ipinfo_cache_stats();
        assert_eq!(
            st_v1_fresh.entries, 0,
            "hot_swap_ipinfo must install a fresh empty cache"
        );
        assert_eq!(
            (st_v1_fresh.shards, st_v1_fresh.capacity),
            (4, 32),
            "hot_swap_ipinfo must preserve configured cache sizing (P3-2)"
        );

        let mut r_v1_a = vec![mk_rec("8.8.8.8", "10.0.0.1")];
        enricher.enrich_batch(&mut r_v1_a, &grant);
        assert_eq!(r_v1_a[0].payload["src_endpoint"]["location"]["country"], "DE");
        assert_eq!(r_v1_a[0].payload["src_endpoint"]["autonomous_system"]["number"], 24940);
        let mut r_v1_b = vec![mk_rec("8.8.8.8", "10.0.0.1")];
        enricher.enrich_batch(&mut r_v1_b, &grant);
        assert_eq!(enricher.ipinfo_cache_stats().hits, 1);

        // Swap to MMDB v2 -> old DE/24940 cache entry MUST NOT bleed through!
        let (src_v2, prov_v2) = IpinfoSource::open_mmdb_readfile_with_provenance(&mmdb_v2).unwrap();
        enricher.hot_swap_ipinfo(src_v2, prov_v2);
        assert_eq!(enricher.ipinfo_cache_stats().hits, 0);
        assert_eq!(enricher.ipinfo_cache_stats().entries, 0);
        let mut r_v2 = vec![mk_rec("8.8.8.8", "10.0.0.1")];
        enricher.enrich_batch(&mut r_v2, &grant);
        assert_eq!(r_v2[0].payload["src_endpoint"]["location"]["country"], "FR");
        assert_eq!(r_v2[0].payload["src_endpoint"]["autonomous_system"]["number"], 16276);

        // `clear_ipinfo` installs a lazy 0-shard cache (no 16–64 shard allocation while ipinfo=None)
        // AND a subsequent `hot_swap_ipinfo` restores the preserved `(4, 32)` sizing!
        enricher.clear_ipinfo();
        let st_cleared = enricher.ipinfo_cache_stats();
        assert_eq!(st_cleared.entries, 0);
        assert_eq!(st_cleared.shards, 0, "clear_ipinfo must defer shard allocation when ipinfo=None");
        assert_eq!(st_cleared.capacity, 0);
        let mut r_cleared = vec![mk_rec("8.8.8.8", "10.0.0.1")];
        enricher.enrich_batch(&mut r_cleared, &grant);
        assert!(r_cleared[0].payload["src_endpoint"].get("location").is_none());

        let (src_v2_again, prov_v2_again) =
            IpinfoSource::open_mmdb_readfile_with_provenance(&mmdb_v2).unwrap();
        enricher.hot_swap_ipinfo(src_v2_again, prov_v2_again);
        let st_restored = enricher.ipinfo_cache_stats();
        assert_eq!(
            (st_restored.shards, st_restored.capacity),
            (4, 32),
            "hot_swap_ipinfo after clear_ipinfo must restore preserved sizing"
        );

        // Direct public API canonicalization (P3-1): inserting `::ffff:8.8.8.8` hits on `8.8.8.8`
        // and vice-versa without caller-side canonicalization.
        let direct_cache = IpinfoLookupCache::with_sizing(2, 4);
        let mapped_v6: IpAddr = "::ffff:8.8.8.8".parse().unwrap();
        let plain_v4: IpAddr = "8.8.8.8".parse().unwrap();
        direct_cache.insert(
            mapped_v6,
            Some(Arc::new(IpinfoRecord {
                country: "US".into(),
                continent: "North America".into(),
                asn: 15169,
                as_name: "Google LLC".into(),
                as_domain: "google.com".into(),
            })),
        );
        assert_eq!(
            direct_cache
                .get(plain_v4)
                .expect("plain IPv4 must hit entry inserted as IPv4-mapped IPv6")
                .expect("positive entry")
                .asn,
            15169
        );
        assert_eq!(
            direct_cache
                .get(mapped_v6)
                .expect("mapped IPv6 must hit same canonical slot")
                .expect("positive entry")
                .asn,
            15169
        );
        assert_eq!(direct_cache.stats().entries, 1);

        // 4. `CidrSnap` hard-expiry safety: cached hit MUST NOT be served once `now_ms >= hard_expiry_ms`!
        let exp_ms = 1_770_000_060_000i64;
        let snap_bytes = encode_test_nanoipc1_with_expiry(
            "bulk_geo",
            "bulk_geo",
            NANOIPC1_SLOT_IP_GEO,
            NANOIPC1_SLOT_IP_GEO,
            &["src_endpoint"],
            &["country_code", "JP", "asn", "AS2516"],
            &[vec![
                (0, BulkInternedValue::Str(1)),
                (2, BulkInternedValue::Str(3)),
            ]],
            &[(24, vec![(u32::from(Ipv4Addr::new(1, 1, 1, 0)), 0)])],
            &[],
            exp_ms,
        );
        let cidr_snap = BulkIpCidrSnap::decode_zstd(&snap_bytes, 1024 * 1024).unwrap();
        let esnap = EnrichmentSnapshot {
            generation: 1,
            ipinfo: Some(Arc::new(IpinfoSource::CidrSnap(Arc::new(cidr_snap)))),
            ..Default::default()
        };
        let ip = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
        assert_eq!(
            esnap
                .lookup_ipinfo_cached_at(ip, exp_ms - 1_000)
                .expect("fresh snap hits")
                .country,
            "JP"
        );
        assert_eq!(
            esnap
                .lookup_ipinfo_cached_at(ip, exp_ms - 500)
                .expect("cached hit before expiry")
                .country,
            "JP"
        );
        assert_eq!(esnap.ipinfo_cache.stats().hits, 1);
        assert!(
            esnap.lookup_ipinfo_cached_at(ip, exp_ms).is_none(),
            "expired CidrSnap must bypass cache and return None at/after hard_expiry"
        );
    }

    #[test]
    fn nan_6234_single_pass_ip_enrichment_parity_across_geo_ioc_prevalence_and_custom_endpoints() {
        use crate::types::OcsfVersion;
        use std::net::Ipv4Addr;

        // Build enricher with GeoIP (IPv4 + IPv6), Spur IP context, IOC (bare IP + ip:port IPv4/IPv6),
        // and all 8 Prevalence kinds!
        let mut cidr_b = CidrTableBuilder::new();
        cidr_b
            .add_cidr(
                "198.51.100.0/24",
                IpinfoRecord {
                    country: "US".into(),
                    continent: "North America".into(),
                    asn: 13335,
                    as_name: "Cloudflare".into(),
                    as_domain: "cloudflare.com".into(),
                },
            )
            .unwrap();
        cidr_b
            .add_cidr(
                "2606:4700:4700::/48",
                IpinfoRecord {
                    country: "US".into(),
                    continent: "North America".into(),
                    asn: 13335,
                    as_name: "Cloudflare".into(),
                    as_domain: "cloudflare.com".into(),
                },
            )
            .unwrap();

        let ioc_matcher = IocMatcher::from_entries(vec![
            IocEntry {
                indicator: "198.51.100.66:8443".into(),
                ioc_type: "ip:port".into(),
                provider: "threatfox".into(),
                threat_type: "c2".into(),
                confidence: 95,
                malware: Some("CobaltStrike".into()),
                expires_at: None,
            },
            IocEntry {
                indicator: "2606:4700:4700::abcd".into(),
                ioc_type: "ip".into(),
                provider: "tor_exit_nodes".into(),
                threat_type: "tor_exit".into(),
                confidence: 90,
                malware: None,
                expires_at: None,
            },
        ]);

        let mut prev_entries = HashMap::new();
        for (kind, val, hosts) in [
            (PrevalenceEntityKind::DestIp, "198.51.100.66", 9u32),
            (PrevalenceEntityKind::DestIp, "2606:4700:4700::abcd", 6u32),
            (PrevalenceEntityKind::SrcIp, "198.51.100.10", 4u32),
            (PrevalenceEntityKind::WebSrcIp, "198.51.100.20", 3u32),
            (PrevalenceEntityKind::WebSrcIp, "198.51.100.30", 5u32),
            (PrevalenceEntityKind::Domain, "sub.example.com", 7u32),
            (PrevalenceEntityKind::RegisteredDomain, "example.com", 20u32),
            (PrevalenceEntityKind::ProcessName, "curl", 12u32),
            (PrevalenceEntityKind::ParentChildProcess, "bash->curl", 2u32),
        ] {
            prev_entries.insert(
                ("t-parity".to_string(), kind, val.to_string()),
                PrevalenceRecord {
                    host_count: hosts,
                    is_exact: true,
                    first_seen_ms: 1_000,
                    last_seen_ms: 2_000,
                    event_count: hosts as u64,
                },
            );
        }
        let prev_snap = Arc::new(PrevalenceSnapshot {
            tenant_entries: prev_entries,
            ..Default::default()
        });

        let spur_bytes = encode_test_nanoipc1(
            "spur_p",
            "spur",
            NANOIPC1_SLOT_IP_CONTEXT,
            0,
            &["src_endpoint", "dst_endpoint"],
            &["risk", "VPN"],
            &[vec![(0, BulkInternedValue::Str(1))]],
            &[(32, vec![(u32::from(Ipv4Addr::new(198, 51, 100, 10)), 0)])],
            &[],
        );
        let spur_slot = Arc::new(IpContextSlot::from_snap(
            BulkIpCidrSnap::decode_zstd(&spur_bytes, 1024 * 1024).unwrap(),
        ));

        let enricher = IngestEnricher::new(EnrichmentSnapshot {
            generation: 1,
            ipinfo: Some(Arc::new(IpinfoSource::CidrTable(cidr_b.build()))),
            ip_context_slots: vec![spur_slot],
            ioc_matcher: Some(Arc::new(ioc_matcher)),
            prevalence: Some(Arc::clone(&prev_snap)),
            endpoint_paths: vec![
                "src_endpoint".into(),
                "dst_endpoint".into(),
                "proxy".into(),
                "nat_endpoint".into(),
                "extra_endpoint".into(), // > 4 endpoints exercises `ParsedRecordEndpoints::extra`!
            ],
            ..Default::default()
        });

        let mk_rec = |id: u8, payload: serde_json::Value| OcsfRecord {
            id: [id; 16],
            event_time_ms: 1_770_000_000_000,
            ingest_time_ms: 1_770_000_000_000,
            class_uid: payload["class_uid"].as_u64().unwrap() as u32,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: 1,
            source_type: "net".into(),
            wire_bytes: 256,
            payload,
            matched_rule_ids: Vec::new(),
        };

        let template = vec![
            // 0: IPv4-mapped IPv6 (`::ffff:198.51.100.66:8443`) + public src (`198.51.100.10`) + 5th endpoint!
            mk_rec(
                1,
                serde_json::json!({
                    "class_uid": 4001,
                    "src_endpoint": { "ip": "  198.51.100.10  " },
                    "dst_endpoint": { "ip": "::ffff:198.51.100.66", "port": 8443, "domain": "SUB.EXAMPLE.COM." },
                    "extra_endpoint": { "ip": "198.51.100.10" },
                    "process": { "name": "/usr/bin/curl", "parent_process": { "name": "/bin/bash" } }
                }),
            ),
            // 1: Uppercase uncompressed IPv6 (`2606:4700:4700:0000::ABCD`) + private IPv4-mapped src (`::ffff:10.0.0.1`)
            //    with sender-spoofed `unmapped.spur` (must STILL be stripped on private IP!).
            mk_rec(
                2,
                serde_json::json!({
                    "class_uid": 4002,
                    "src_endpoint": {
                        "ip": "::ffff:10.0.0.1",
                        "unmapped": { "spur": { "risk": "SPOOF" } }
                    },
                    "dst_endpoint": { "ip": "2606:4700:4700:0000:0000:0000:0000:ABCD" },
                    "http_request": { "x_forwarded_for": "198.51.100.30, 198.51.100.20, 10.1.2.3" }
                }),
            ),
            // 2: Web event with direct public `src_endpoint.ip` (must beat XFF!) + doc/NAT64 non-public IPs.
            mk_rec(
                3,
                serde_json::json!({
                    "class_uid": 4002,
                    "src_endpoint": { "ip": "198.51.100.30" },
                    "dst_endpoint": { "ip": "64:ff9b::192.0.2.1" },
                    "proxy": { "ip": "2001:db8::1" },
                    "http_request": { "x_forwarded_for": "198.51.100.20" }
                }),
            ),
        ];

        // Compare batch execution vs record-by-record execution -> MUST be 100% byte-identical!
        let grant = EnrichmentGrant {
            ipinfo_lite: true,
            ioc_feeds: true,
            prevalence: true,
            entity_directory: false,
        };
        let mut batch_recs = template.clone();
        let batch_stats = enricher.enrich_batch_for_tenant("t-parity", &mut batch_recs, &grant);

        let mut single_recs = template.clone();
        for r in &mut single_recs {
            enricher.enrich_record_for_tenant("t-parity", r, &grant);
        }

        for (i, (b, s)) in batch_recs.iter().zip(single_recs.iter()).enumerate() {
            assert_eq!(
                b.payload, s.payload,
                "record {i} payload diverged between multi-record batch and single-record enrichment"
            );
        }

        // Verify all expected fields on Record 0:
        assert_eq!(batch_recs[0].payload["src_endpoint"]["location"]["country"], "US");
        assert_eq!(batch_recs[0].payload["src_endpoint"]["unmapped"]["spur"]["risk"], "VPN");
        assert_eq!(batch_recs[0].payload["dst_endpoint"]["location"]["country"], "US");
        assert_eq!(batch_recs[0].payload["extra_endpoint"]["location"]["country"], "US");
        assert_eq!(batch_recs[0].payload["enrichments"][0]["value"], "198.51.100.66:8443");
        assert_eq!(batch_recs[0].payload["prevalence_dst_ip"], 9);
        assert_eq!(batch_recs[0].payload["prevalence_src_ip"], 4);
        assert_eq!(batch_recs[0].payload["prevalence_domain"], 7);
        assert_eq!(batch_recs[0].payload["prevalence_registered_domain"], 20);
        assert_eq!(batch_recs[0].payload["prevalence_process_name"], 12);
        assert_eq!(batch_recs[0].payload["prevalence_parent_child"], 2);
        assert_eq!(batch_recs[0].payload["prevalence_min"], 2);

        // Verify Record 1: private `::ffff:10.0.0.1` skipped for GeoIP, spoofed spur stripped,
        // rightmost public XFF (`198.51.100.20` -> 3) stamped, uppercase IPv6 hit GeoIP + IOC + Prevalence!
        assert!(batch_recs[1].payload["src_endpoint"].get("location").is_none());
        assert!(batch_recs[1].payload["src_endpoint"]["unmapped"].get("spur").is_none());
        assert_eq!(batch_recs[1].payload["dst_endpoint"]["location"]["country"], "US");
        assert_eq!(batch_recs[1].payload["enrichments"][0]["value"], "2606:4700:4700::abcd");
        assert_eq!(batch_recs[1].payload["prevalence_dst_ip"], 6);
        assert_eq!(batch_recs[1].payload["prevalence_web_src_ip"], 3);
        assert_eq!(batch_recs[1].payload["prevalence_min"], 3);

        // Verify Record 2: direct public `src_endpoint.ip` (`198.51.100.30` -> 5) wins over XFF,
        // NAT64 and RFC3849 doc IPs skipped cleanly (`private_ips_skipped == 3`: `::ffff:10.0.0.1`, `64:ff9b::...`, `2001:db8::1`).
        assert_eq!(batch_recs[2].payload["prevalence_web_src_ip"], 5);
        assert!(batch_recs[2].payload["dst_endpoint"].get("location").is_none());
        assert!(batch_recs[2].payload["proxy"].get("location").is_none());
        assert_eq!(batch_stats.private_ips_skipped, 3);
        assert_eq!(batch_stats.ioc_hits, 2);

        // Custom `endpoint_paths` excluding `dst_endpoint` must STILL stamp `prevalence_dst_ip`!
        let custom_enricher = IngestEnricher::new(EnrichmentSnapshot {
            generation: 1,
            prevalence: Some(prev_snap),
            endpoint_paths: vec!["src_endpoint".into()],
            ..Default::default()
        });
        let mut custom_rec = vec![mk_rec(
            4,
            serde_json::json!({
                "class_uid": 4001,
                "src_endpoint": { "ip": "198.51.100.10" },
                "dst_endpoint": { "ip": "198.51.100.66" }
            }),
        )];
        custom_enricher.enrich_batch_for_tenant("t-parity", &mut custom_rec, &grant);
        assert_eq!(custom_rec[0].payload["prevalence_src_ip"], 4);
        assert_eq!(custom_rec[0].payload["prevalence_dst_ip"], 9);
    }

    #[test]
    fn nan_6234_ipinfo_cache_multithreaded_stress_under_tight_cap() {
        use std::net::{Ipv4Addr, Ipv6Addr};
        use std::sync::Barrier;

        let mut tb = CidrTableBuilder::new();
        tb.add_cidr(
            "198.51.100.0/24",
            IpinfoRecord {
                country: "US".into(),
                continent: "North America".into(),
                asn: 13335,
                as_name: "Cloudflare".into(),
                as_domain: "cloudflare.com".into(),
            },
        )
        .unwrap();
        tb.add_cidr(
            "2001:4860:4860::/48",
            IpinfoRecord {
                country: "US".into(),
                continent: "North America".into(),
                asn: 15169,
                as_name: "Google LLC".into(),
                as_domain: "google.com".into(),
            },
        )
        .unwrap();
        let source = Arc::new(IpinfoSource::CidrTable(tb.build()));
        let cache = Arc::new(IpinfoLookupCache::with_sizing(4, 8)); // 32 entries max across 4 shards
        let barrier = Arc::new(Barrier::new(8));
        let now_ms = 1_770_000_000_000i64;

        let mut handles = Vec::with_capacity(8);
        for tid in 0..8usize {
            let source = Arc::clone(&source);
            let cache = Arc::clone(&cache);
            let barrier = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                for step in 0..500usize {
                    let idx = (step.wrapping_mul(37).wrapping_add(tid * 19)) % 150;
                    match idx % 4 {
                        0 => {
                            let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, (idx as u8) + 1));
                            let rec = cache
                                .get_or_lookup(&source, ip, now_ms)
                                .expect("routed IPv4 must hit");
                            assert_eq!(rec.asn, 13335);
                        }
                        1 => {
                            // IPv4-mapped IPv6 exercises canonicalization inside `get_or_lookup`.
                            let ip = IpAddr::V6(
                                Ipv4Addr::new(198, 51, 100, (idx as u8) + 1).to_ipv6_mapped(),
                            );
                            let rec = cache
                                .get_or_lookup(&source, ip, now_ms)
                                .expect("mapped IPv4-in-IPv6 must hit");
                            assert_eq!(rec.asn, 13335);
                        }
                        2 => {
                            let ip = IpAddr::V6(Ipv6Addr::new(
                                0x2001, 0x4860, 0x4860, 0, 0, 0, 0, (idx as u16) + 1,
                            ));
                            let rec = cache
                                .get_or_lookup(&source, ip, now_ms)
                                .expect("routed IPv6 must hit");
                            assert_eq!(rec.asn, 15169);
                        }
                        _ => {
                            let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, (idx as u8) + 1));
                            assert!(
                                cache.get_or_lookup(&source, ip, now_ms).is_none(),
                                "unrouted IPv4 must return None"
                            );
                        }
                    }
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        let st = cache.stats();
        assert_eq!(st.shards, 4);
        assert_eq!(st.capacity, 32);
        assert!(
            st.entries <= 32,
            "concurrent Clock eviction must never exceed tight cap 32, got {}",
            st.entries
        );
        assert!(
            st.hits > 0 && st.misses > 0 && st.evictions > 0,
            "expected concurrent hits, misses, and Clock evictions: {st:?}"
        );
        assert_eq!(st.hits + st.misses, 8 * 500);
    }

    #[test]
    fn f238_trailing_dot_matches_on_either_side() {
        let ioc = |indicator: &str| IocEntry {
            indicator: indicator.to_string(),
            ioc_type: "domain".to_string(),
            provider: "p".to_string(),
            threat_type: "c2".to_string(),
            confidence: 90,
            malware: None,
            expires_at: None,
        };
        let m = IocMatcher::from_entries(vec![ioc("evil.example"), ioc("Bad.Example."), ioc("..."), ioc("http://x.example/a.")]);
        for name in ["evil.example", "evil.example.", "EVIL.example..", " evil.example. ", "bad.example", "bad.example."] {
            assert!(m.lookup(name).is_some(), "{name}");
        }
        let long = format!("{}.evil.example.", "a".repeat(200));
        assert!(m.lookup(&long).is_none());
        for name in ["", ".", "...", "example.", "http://x.example/a"] {
            assert!(m.lookup(name).is_none(), "{name}");
        }
        assert!(m.lookup("http://x.example/a.").is_some());
    }

    /// Endpoint and URL host names, not only DNS queries.
    #[test]
    fn f238_ingest_enrichment_matches_hostnames_with_a_trailing_dot() {
        let matcher = IocMatcher::builtin_demo();
        let endpoints = vec!["src_endpoint".to_string(), "dst_endpoint".to_string()];
        for payload in [
            serde_json::json!({"dst_endpoint": {"hostname": "evil-c2.example.com."}}),
            serde_json::json!({"http_request": {"url": {"hostname": "EVIL-C2.example.com."}}}),
            serde_json::json!({"query": {"hostname": "evil-c2.example.com."}}),
        ] {
            let hits = collect_record_ioc_hits(&payload, &endpoints, &matcher, Utc::now(), &mut 0);
            assert_eq!(hits.len(), 1, "{payload}");
        }
    }
}
