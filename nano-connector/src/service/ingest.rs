// SPDX-License-Identifier: AGPL-3.0-or-later

//! Where a feed's events are delivered, and with which ingest token.
//!
//! Every feed posts to the deployment's local Vector HEC listener
//! (`splunk_hec_ingest`, `:8088`) with the platform ingest credential
//! (`NANO_PLATFORM_INGEST_TOKEN`, NAN-4907): [`StaticIngest`]. nano-api lists
//! it in Vector's tokens file as a MULTIPLEX credential (route `*`), so
//! `hec_normalize` routes each envelope on its own `sourcetype`, which is the
//! feed stream's rendered `source_type`: one runner credential serves every
//! feed and every lane, each event keeping its per-feed source.
//!
//! Never the install token (`VECTOR_AUTH_TOKEN`): on a fresh install it is
//! strict (refused while unbound), and once bound every envelope would be
//! rewritten to that one source. [`resolve_ingest_token`] refuses it.
//!
//! Seam for per-source ingest tokens (NAN-4907): a token bound to the feed's
//! source, read from the same `valid_tokens_file` Vector uses, so revoking
//! one feed does not rotate the install token. That lands as another
//! [`IngestRoute`] implementation keyed by [`FeedDefinition::feed_id`] /
//! [`FeedDefinition::source_type`]; the runner, the HEC sink and the store do
//! not change.

use super::feed::{FeedDefinition, Secret};

pub trait IngestRoute: Send + Sync {
    /// `(HEC base or event URL, ingest token)` for one run of `feed`.
    fn route(&self, feed: &FeedDefinition) -> Result<(String, Secret), String>;
}

/// One URL and one token for every feed.
pub struct StaticIngest {
    pub url: String,
    pub token: Secret,
}

impl IngestRoute for StaticIngest {
    fn route(&self, _feed: &FeedDefinition) -> Result<(String, Secret), String> {
        if self.token.expose().trim().is_empty() {
            return Err("ingest token is not configured (CONNECTOR_HEC_TOKEN / CONNECTOR_HEC_TOKEN_FILE)".into());
        }
        Ok((self.url.clone(), self.token.clone()))
    }
}

/// Resolve ALL valid connector runner HEC ingest endpoints from the environment.
///
/// Precedence:
/// 1. Explicit `CONNECTOR_HEC_URL`
/// 2. `nanostore` mode (`NANO_OCSF_INGEST_URLS` / `NANO_OCSF_INGEST_URL` /
///    `NANO_OCSF_URL` / `NANO_OCSF_DATA_DIR`) -> every valid comma-separated
///    base normalized to `{base}/services/collector/event`
/// 3. Legacy Vector default (`http://vector:8088`)
///
/// Returns `(urls, is_nano_ocsf)` where `urls` is guaranteed non-empty.
pub fn resolve_ingest_endpoints(env: &dyn Fn(&str) -> Option<String>) -> (Vec<String>, bool) {
    let mut nano_bases: Vec<String> = Vec::new();
    if let Some(raw) = env("NANO_OCSF_INGEST_URLS")
        .or_else(|| env("NANO_OCSF_INGEST_URL"))
        .or_else(|| env("NANO_OCSF_URL"))
    {
        for entry in raw
            .split(',')
            .map(|s| s.trim().trim_end_matches('/'))
            .filter(|s| s.starts_with("http://") || s.starts_with("https://"))
        {
            let base = entry
                .strip_suffix("/services/collector/event/1.0")
                .or_else(|| entry.strip_suffix("/services/collector/event"))
                .or_else(|| entry.strip_suffix("/ingest"))
                .unwrap_or(entry)
                .trim_end_matches('/')
                .to_string();
            if !base.is_empty() && !nano_bases.contains(&base) {
                nano_bases.push(base);
            }
        }
    }
    if nano_bases.is_empty() && env("NANO_OCSF_DATA_DIR").is_some() {
        nano_bases.push("http://127.0.0.1:18080".to_string());
    }

    if let Some(explicit) = env("CONNECTOR_HEC_URL") {
        let is_nano = !nano_bases.is_empty();
        return (vec![explicit], is_nano);
    }
    if !nano_bases.is_empty() {
        let endpoints = nano_bases
            .into_iter()
            .map(|base| format!("{base}/services/collector/event"))
            .collect();
        return (endpoints, true);
    }
    (vec!["http://vector:8088".to_string()], false)
}

/// Resolve the connector runner's primary HEC ingest endpoint from the environment.
///
/// Backwards-compatible wrapper over [`resolve_ingest_endpoints`] returning the
/// first resolved endpoint.
///
/// Returns `(url, is_nano_ocsf)`.
pub fn resolve_ingest_endpoint(env: &dyn Fn(&str) -> Option<String>) -> (String, bool) {
    let (endpoints, is_nano) = resolve_ingest_endpoints(env);
    (
        endpoints
            .into_iter()
            .next()
            .unwrap_or_else(|| "http://vector:8088".to_string()),
        is_nano,
    )
}

/// The runner's ingest token from its environment, in order:
/// `CONNECTOR_HEC_TOKEN_FILE`, `CONNECTOR_HEC_TOKEN`, `NANO_PLATFORM_INGEST_TOKEN`,
/// and (in `nano_ocsf` mode) `NANO_OCSF_INGEST_TOKEN` / `NANO_INGEST_TOKEN`.
/// In legacy Vector mode, refused when it equals the install token (`VECTOR_AUTH_TOKEN`)
/// or is missing. `read_file` reads a token file.
pub fn resolve_ingest_token(
    env: &dyn Fn(&str) -> Option<String>,
    read_file: &dyn Fn(&str) -> Result<String, String>,
) -> Result<Secret, String> {
    let nano_ocsf = env("NANO_OCSF_INGEST_URLS").is_some()
        || env("NANO_OCSF_INGEST_URL").is_some()
        || env("NANO_OCSF_URL").is_some()
        || env("NANO_OCSF_DATA_DIR").is_some();

    let token = if let Some(path) = env("CONNECTOR_HEC_TOKEN_FILE") {
        read_file(&path).map_err(|e| format!("CONNECTOR_HEC_TOKEN_FILE: {e}"))?.trim().to_string()
    } else if let Some(t) = env("CONNECTOR_HEC_TOKEN") {
        t.trim().to_string()
    } else if let Some(t) = env("NANO_PLATFORM_INGEST_TOKEN") {
        t.trim().to_string()
    } else if nano_ocsf {
        env("NANO_OCSF_INGEST_TOKEN")
            .or_else(|| env("NANO_INGEST_TOKEN"))
            .or_else(|| {
                env("NANO_INGEST_TOKENS").and_then(|csv| {
                    csv.split(',')
                        .map(str::trim)
                        .find(|s| !s.is_empty())
                        .map(str::to_string)
                })
            })
            .unwrap_or_default()
            .trim()
            .to_string()
    } else {
        String::new()
    };
    if token.is_empty() {
        return Err(if nano_ocsf {
            "the runner needs an ingest credential: set NANO_INGEST_TOKEN or NANO_PLATFORM_INGEST_TOKEN \
             (or CONNECTOR_HEC_TOKEN / CONNECTOR_HEC_TOKEN_FILE)"
                .into()
        } else {
            "the runner needs the platform ingest credential: set NANO_PLATFORM_INGEST_TOKEN \
             (or CONNECTOR_HEC_TOKEN / CONNECTOR_HEC_TOKEN_FILE to it)"
                .into()
        });
    }
    if !nano_ocsf && env("VECTOR_AUTH_TOKEN").is_some_and(|install| install.trim() == token) {
        return Err("the runner's ingest token is the install token (VECTOR_AUTH_TOKEN); use the platform \
                    ingest credential NANO_PLATFORM_INGEST_TOKEN instead (a strict install token is refused, \
                    a bound one rewrites every event to one source)"
            .into());
    }
    Ok(Secret::new(token))
}

#[cfg(test)]
mod nanostore_ingest_tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn resolve_ingest_endpoint_routes_to_nanostore_hec_in_nano_ocsf_mode() {
        let vars: HashMap<&str, &str> = [("NANO_OCSF_URL", "http://127.0.0.1:18080/ingest")]
            .into_iter()
            .collect();
        let (url, is_nano) = resolve_ingest_endpoint(&|k| vars.get(k).map(|v| (*v).to_string()));
        assert!(is_nano);
        assert_eq!(url, "http://127.0.0.1:18080/services/collector/event");

        let empty: HashMap<&str, &str> = HashMap::new();
        let (url, is_nano) = resolve_ingest_endpoint(&|k| empty.get(k).map(|v| (*v).to_string()));
        assert!(!is_nano);
        assert_eq!(url, "http://vector:8088");
    }

    #[test]
    fn resolve_ingest_token_accepts_nano_ingest_token_in_nano_ocsf_mode() {
        let vars: HashMap<&str, &str> = [
            ("NANO_OCSF_URL", "http://127.0.0.1:18080"),
            ("NANO_INGEST_TOKEN", "nano-live-token"),
        ]
        .into_iter()
        .collect();
        let secret = resolve_ingest_token(
            &|k| vars.get(k).map(|v| (*v).to_string()),
            &|_| Err("unused".into()),
        )
        .unwrap();
        assert_eq!(secret.expose(), "nano-live-token");
    }

    #[test]
    fn resolve_ingest_endpoints_preserves_all_multivm_urls_and_deduplicates() {
        let vars: HashMap<&str, &str> = [(
            "NANO_OCSF_INGEST_URLS",
            " http://nano-ocsf-ingest-1:18080/ , invalid-entry , http://nano-ocsf-ingest-2:18080/ingest , http://nano-ocsf-ingest-1:18080/services/collector/event ",
        )]
        .into_iter()
        .collect();
        let (urls, is_nano) =
            resolve_ingest_endpoints(&|k| vars.get(k).map(|v| (*v).to_string()));
        assert!(is_nano);
        assert_eq!(
            urls,
            vec![
                "http://nano-ocsf-ingest-1:18080/services/collector/event",
                "http://nano-ocsf-ingest-2:18080/services/collector/event",
            ]
        );
        // Backwards-compat single-endpoint wrapper returns the primary URL.
        let (first, is_nano_single) =
            resolve_ingest_endpoint(&|k| vars.get(k).map(|v| (*v).to_string()));
        assert!(is_nano_single);
        assert_eq!(first, urls[0]);
    }
}
