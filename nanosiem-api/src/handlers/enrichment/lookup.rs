// SPDX-License-Identifier: AGPL-3.0-or-later

//! IP enrichment lookup against the ingest-time IP dictionary.
//!
//! NAN-4959: IPinfo Lite geo/ASN comes only from nano's signed platform feed
//! bundle (`platform_feeds`); the native bring-your-own IPinfo configure and
//! sync endpoints that lived here are removed.

use std::net::IpAddr;
use std::path::Path;

use axum::{
    extract::{Path as AxumPath, State},
    Extension, Json,
};
use nanosiem_core::auth::permissions;
use nanosiem_core::enrichment::nano_feeds;

use super::types::*;
use crate::middleware::{ensure_permission, AuthContext};
use crate::{error::ApiError, state::AppState};

/// Lookup one IP in `nano_ocsf` mode via local GeoIP MMDB, live `nanostore`
/// enrichment endpoint (best-effort), and local IOC feeds (`ioc.json`,
/// `ioc_lists.json`, `custom_*.json`) — zero ClickHouse calls (NAN-6080).
pub(crate) async fn lookup_ip_nanostore(
    ip: &str,
    mmdb_path: Option<&Path>,
    feeds_dir: Option<&Path>,
    nanostore_urls: &[String],
    internal_token: Option<&str>,
) -> Result<IpLookupResponse, String> {
    let parsed_ip: IpAddr = ip
        .parse()
        .map_err(|_| format!("Invalid IP address: {ip}"))?;

    let mut geo = if let Some(path) = mmdb_path.filter(|p| p.is_file()) {
        let path_owned = path.to_path_buf();
        tokio::task::spawn_blocking(move || nano_feeds::lookup_ip_mmdb(&path_owned, parsed_ip))
            .await
            .map_err(|e| format!("MMDB lookup worker failed: {e}"))?
            .unwrap_or_else(|err| {
                tracing::warn!(error = %err, ip = %ip, "Local MMDB IP lookup failed");
                None
            })
    } else {
        None
    };

    if geo.is_none() {
        if let Some(base_url) = nanostore_urls.first() {
            geo = nano_feeds::lookup_ip_on_nanostore(
                nano_feeds::shared_nanostore_http_client(),
                base_url,
                internal_token,
                ip,
            )
            .await;
        }
    }

    let mut ioc_matches: Vec<IpLookupIocMatch> = Vec::new();
    if let Some(dir) = feeds_dir.filter(|d| d.is_dir()) {
        let dir_owned = dir.to_path_buf();
        let candidates = vec![ip.to_string(), parsed_ip.to_string()];
        let now = chrono::Utc::now();
        let (_, hits) = tokio::task::spawn_blocking(move || {
            nano_feeds::lookup_indicators_in_feeds_dir(&dir_owned, &candidates, now)
        })
        .await
        .map_err(|e| format!("IOC lookup worker failed: {e}"))?;

        for hit in hits.into_iter().filter(|h| h.found) {
            let provider = hit
                .source_id
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "ioc".to_string());
            let entry = IpLookupIocMatch {
                provider,
                threat_type: hit.threat_type,
                malware: hit.malware,
                confidence: hit.confidence_level,
                tags: hit.tags,
            };
            let dup = ioc_matches.iter().any(|existing| {
                existing.provider == entry.provider
                    && existing.threat_type == entry.threat_type
                    && existing.malware == entry.malware
                    && existing.confidence == entry.confidence
            });
            if !dup {
                ioc_matches.push(entry);
            }
        }
    }

    // In Multi-VM mode where local feeds_dir may be ephemeral/empty on `api`,
    // also query live in-memory IOC matches from the `nanostore-ingest` peer.
    if ioc_matches.is_empty() {
        if let Some(base_url) = nanostore_urls.first() {
            let remote_hits = nano_feeds::lookup_indicator_on_nanostore(
                nano_feeds::shared_nanostore_http_client(),
                base_url,
                internal_token,
                ip,
                Some("ip"),
            )
            .await;
            for hit in remote_hits.into_iter().filter(|h| h.found) {
                let provider = hit
                    .source_id
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| "ioc".to_string());
                let entry = IpLookupIocMatch {
                    provider,
                    threat_type: hit.threat_type,
                    malware: hit.malware,
                    confidence: hit.confidence_level,
                    tags: hit.tags,
                };
                let dup = ioc_matches.iter().any(|existing| {
                    existing.provider == entry.provider
                        && existing.threat_type == entry.threat_type
                        && existing.malware == entry.malware
                        && existing.confidence == entry.confidence
                });
                if !dup {
                    ioc_matches.push(entry);
                }
            }
        }
    }
    ioc_matches.sort_by(|a, b| {
        b.confidence
            .cmp(&a.confidence)
            .then_with(|| a.provider.cmp(&b.provider))
    });

    let found = geo.is_some() || !ioc_matches.is_empty();
    let (country, country_code, continent, continent_code, asn, as_name, as_domain) = match geo {
        Some(r) => (
            r.country,
            r.country_code,
            r.continent,
            r.continent_code,
            r.asn,
            r.as_name,
            r.as_domain,
        ),
        None => (None, None, None, None, None, None, None),
    };

    Ok(IpLookupResponse {
        ip: ip.to_string(),
        found,
        country,
        country_code,
        continent,
        continent_code,
        asn,
        as_name,
        as_domain,
        ioc_matches,
    })
}

/// Lookup enrichment for a specific IP
#[utoipa::path(
    get,
    path = "/api/enrichment/lookup/{ip}",
    tag = "enrichment",
    security(
        ("bearer_auth" = []),
        ("api_key" = [])
    ),
    params(
        ("ip" = String, Path, description = "IP address to lookup")
    ),
    responses(
        (status = 200, description = "IP enrichment data", body = IpLookupResponse),
        (status = 403, description = "Forbidden - missing permission"),
    )
)]
pub async fn lookup_ip(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    AxumPath(ip): AxumPath<String>,
) -> Result<Json<IpLookupResponse>, ApiError> {
    ensure_permission(&auth, permissions::ENRICHMENTS_VIEW)?;

    // Validate IP format before hitting the database
    if ip.parse::<IpAddr>().is_err() {
        return Err(ApiError::ValidationError(format!(
            "Invalid IP address: {}",
            ip
        )));
    }

    if state.nano_ocsf.is_some() || nano_feeds::is_nano_ocsf_mode() {
        let data_dir = state.nano_ocsf.as_ref().map(|n| n.store().data_dir());
        let mmdb_path = nano_feeds::resolve_ipinfo_mmdb_path(data_dir);
        let feeds_dir = nano_feeds::resolve_enrichment_feeds_dir(data_dir);
        let urls = nano_feeds::resolve_nano_ocsf_base_urls();
        let token = nano_feeds::resolve_nano_internal_control_token();
        let response = lookup_ip_nanostore(
            &ip,
            mmdb_path.as_deref(),
            feeds_dir.as_deref(),
            &urls,
            token.as_deref(),
        )
        .await
        .map_err(|e| {
            tracing::error!(error = %e, ip = %ip, "Nanostore enrichment lookup failed");
            ApiError::InternalError("Enrichment lookup failed".to_string())
        })?;
        return Ok(Json(response));
    }

    let enrichment = state.enrichment.read().await;
    let result = enrichment.lookup_ip(&ip).await.map_err(|e| {
        tracing::error!(error = %e, ip = %ip, "Enrichment lookup failed");
        ApiError::InternalError("Enrichment lookup failed".to_string())
    })?;

    match result {
        Some(r) => Ok(Json(IpLookupResponse {
            ip,
            found: true,
            country: r.country,
            country_code: r.country_code,
            continent: r.continent,
            continent_code: r.continent_code,
            asn: r.asn,
            as_name: r.as_name,
            as_domain: r.as_domain,
            ioc_matches: Vec::new(),
        })),
        None => Ok(Json(IpLookupResponse {
            ip,
            found: false,
            country: None,
            country_code: None,
            continent: None,
            continent_code: None,
            asn: None,
            as_name: None,
            as_domain: None,
            ioc_matches: Vec::new(),
        })),
    }
}

#[cfg(test)]
mod nanostore_lookup_tests {
    use super::*;
    use axum::{routing::get, Router};
    use chrono::{Duration, Utc};
    use nanosiem_core::enrichment::nano_feeds::{
        write_file_atomic, NanoIocEntry, NanoIocFeedDoc, INTERNAL_CONTROL_TOKEN_HEADER,
    };

    #[tokio::test]
    async fn lookup_ip_nanostore_combines_nanostore_geo_and_local_ioc_feeds() {
        let dir = tempfile::tempdir().unwrap();
        let now = Utc::now();
        let ioc_doc = NanoIocFeedDoc {
            revision: "rev-1".into(),
            provider: "platform_feeds".into(),
            is_ioc: Some(true),
            enrichment_id: None,
            namespace: None,
            key_type: None,
            fetched_at: Some(now.to_rfc3339()),
            expires_at: None,
            sources: vec!["threatfox".into()],
            entries: vec![NanoIocEntry {
                indicator: "198.51.100.42".into(),
                ioc_type: "ip".into(),
                provider: "threatfox".into(),
                threat_type: "botnet_cc".into(),
                confidence: 92,
                malware: Some("Qakbot".into()),
                tags: vec!["c2".into()],
                risk_score: Some(92),
                first_seen_at: None,
                last_seen_at: None,
                expires_at: Some((now + Duration::hours(12)).to_rfc3339()),
                data: None,
            }],
        };
        write_file_atomic(dir.path(), "ioc.json", &serde_json::to_vec(&ioc_doc).unwrap()).unwrap();

        let app = Router::new().route(
            "/internal/enrichment/lookup/{ip}",
            get(|headers: axum::http::HeaderMap, AxumPath(ip): AxumPath<String>| async move {
                assert_eq!(
                    headers
                        .get(INTERNAL_CONTROL_TOKEN_HEADER)
                        .and_then(|v| v.to_str().ok()),
                    Some("ctrl-tok")
                );
                assert_eq!(ip, "198.51.100.42");
                Json(serde_json::json!({
                    "found": true,
                    "country": "United States",
                    "country_code": "US",
                    "continent": "North America",
                    "continent_code": "NA",
                    "asn": "AS13335",
                    "as_name": "Cloudflare, Inc.",
                    "as_domain": "cloudflare.com"
                }))
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let resp = lookup_ip_nanostore(
            "198.51.100.42",
            None,
            Some(dir.path()),
            &[format!("http://{addr}")],
            Some("ctrl-tok"),
        )
        .await
        .unwrap();

        assert!(resp.found);
        assert_eq!(resp.country_code.as_deref(), Some("US"));
        assert_eq!(resp.asn.as_deref(), Some("AS13335"));
        assert_eq!(resp.ioc_matches.len(), 1);
        assert_eq!(resp.ioc_matches[0].provider, "threatfox");
        assert_eq!(resp.ioc_matches[0].malware.as_deref(), Some("Qakbot"));

        // Unknown IP returns 200 found: false cleanly without hitting ClickHouse.
        let miss = lookup_ip_nanostore("203.0.113.99", None, Some(dir.path()), &[], None)
            .await
            .unwrap();
        assert!(!miss.found);
        assert!(miss.ioc_matches.is_empty());
    }
}
