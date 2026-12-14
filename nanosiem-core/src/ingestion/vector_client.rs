// SPDX-License-Identifier: AGPL-3.0-or-later

//! Generic client for POSTing NDJSON onto the Vector HTTP ingest source.
//!
//! Several subsystems push events into Vector rather than writing ClickHouse
//! directly — the enrichment lane (NAN-1151), operational telemetry, and
//! collector integrations (NAN-2189). They differ only in the `X-Source-Type`
//! they claim, so the envelope lives here once.
//!
//! Wire contract (see `config/vector/00-base.toml`): POST NDJSON to the Vector
//! HTTP ingest source (`:8080`) with `X-Source-Type: <type>` and
//! `Authorization: Bearer <token>`. The source authenticates the token before
//! any router claims the event.
//!
//! NAN-4907: source-bound ingest tokens decide the source, so a sender's
//! `X-Source-Type` routes only for a multiplex credential. The platform's own
//! senders post many types over one client, so they authenticate with the
//! platform credential (`NANO_PLATFORM_INGEST_TOKEN`, a random secret only
//! nano-api / nano-jobs hold, never derived from `VECTOR_AUTH_TOKEN`), which
//! nano-api lists in Vector's tokens file as a multiplex credential. If Vector
//! refuses it (401: no tokens file on this deployment, which then must opt into
//! the static install-token fallback) the client retries once with the install
//! token.

use serde::Serialize;
use thiserror::Error;

/// Default ingest endpoint when `VECTOR_INGEST_URL` is unset. Matches the
/// in-cluster Vector service (a separate pod — never loopback); dev overrides
/// to `http://localhost:8080/` via the env var.
const DEFAULT_INGEST_URL: &str = "http://vector:8080/";

#[derive(Debug, Error)]
pub enum VectorIngestError {
    #[error("vector ingest POST failed: {0}")]
    Http(#[from] reqwest::Error),
    #[error("serializing ingest record: {0}")]
    Serialize(#[from] serde_json::Error),
}

/// Posts NDJSON batches to the HTTP ingest source (`nanostore` `/ingest` in
/// `nano_ocsf` mode, or Vector `:8080` in legacy dual mode) under a
/// caller-chosen `source_type`.
///
/// Cheap to clone (wraps a connection-pooling `reqwest::Client`). Construct
/// once and share.
#[derive(Clone)]
pub struct VectorIngestClient {
    http: reqwest::Client,
    ingest_url: String,
    /// Bearer / `X-Nano-Ingest-Token` credentials tried in order on a 401.
    auth_tokens: Vec<String>,
    /// True when targeting `nanostore` (`{NANO_OCSF_URL}/ingest`).
    nano_ocsf: bool,
}

impl VectorIngestClient {
    pub fn new(ingest_url: impl Into<String>, auth_token: Option<String>) -> Self {
        Self::with_timeout(ingest_url, auth_token, std::time::Duration::from_secs(30))
    }

    /// Same, with an explicit request timeout. Collector batches are far larger
    /// than enrichment batches, so their caller wants a longer ceiling than the
    /// 30s default.
    pub fn with_timeout(
        ingest_url: impl Into<String>,
        auth_token: Option<String>,
        timeout: std::time::Duration,
    ) -> Self {
        Self {
            http: reqwest::Client::builder()
                .timeout(timeout)
                .build()
                .unwrap_or_default(),
            ingest_url: ingest_url.into(),
            // Treat an empty token the same as unset so a blank env var doesn't
            // send `Authorization: Bearer ` (which Vector would reject).
            auth_tokens: Self::bearer_candidates(
                crate::ingest_tokens::secret_from_env(crate::ingest_tokens::PLATFORM_TOKEN_ENV),
                auth_token,
            ),
            nano_ocsf: false,
        }
    }

    /// Construct a client explicitly targeting `nanostore` (`{base}/ingest`)
    /// with the supplied ingest token(s).
    pub fn for_nanostore(
        ingest_url: impl Into<String>,
        auth_tokens: Vec<String>,
        timeout: std::time::Duration,
    ) -> Self {
        let deduped = auth_tokens
            .into_iter()
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .fold(Vec::new(), |mut acc, t| {
                if !acc.contains(&t) {
                    acc.push(t);
                }
                acc
            });
        Self {
            // Wave 6B (a6-5): nanostore may serve the internal CA.
            http: crate::internal_tls_client::nanostore_client_builder()
                .timeout(timeout)
                .build()
                .unwrap_or_default(),
            ingest_url: ingest_url.into(),
            auth_tokens: deduped,
            nano_ocsf: true,
        }
    }

    /// Replaces the platform credential (tests; production reads
    /// `NANO_PLATFORM_INGEST_TOKEN`).
    pub fn with_platform_token(mut self, platform: Option<String>, install: Option<String>) -> Self {
        self.auth_tokens = Self::bearer_candidates(platform, install);
        self
    }

    /// The bearers tried in order: the platform credential, then the install
    /// token (accepted only where the deployment opted into the static
    /// fallback, or in legacy multiplex mode).
    fn bearer_candidates(platform: Option<String>, install: Option<String>) -> Vec<String> {
        [platform, install]
            .into_iter()
            .flatten()
            .filter(|t| !t.trim().is_empty())
            .fold(Vec::with_capacity(2), |mut acc, t| {
                if !acc.contains(&t) {
                    acc.push(t);
                }
                acc
            })
    }

    /// Pure endpoint resolver: in `nano_ocsf` mode, routes to
    /// `{nano_ocsf_base_url}/ingest`; otherwise falls back to
    /// `VECTOR_INGEST_URL` / `http://vector:8080/`.
    pub fn resolve_endpoint_from(
        nano_ocsf_base_url: Option<&str>,
        vector_ingest_url: Option<&str>,
    ) -> (String, bool) {
        if let Some(base) = nano_ocsf_base_url
            .and_then(crate::enrichment::nano_feeds::normalize_nano_ocsf_base_url)
        {
            return (format!("{base}/ingest"), true);
        }
        let url = vector_ingest_url
            .map(str::trim)
            .filter(|u| !u.is_empty())
            .unwrap_or(DEFAULT_INGEST_URL)
            .to_string();
        (url, false)
    }

    /// Pure token resolver: in `nano_ocsf` mode prefers `NANO_OCSF_INGEST_TOKEN` /
    /// `NANO_INGEST_TOKEN`, then `NANO_PLATFORM_INGEST_TOKEN`, then
    /// `VECTOR_AUTH_TOKEN`.
    pub fn resolve_tokens_from(
        nano_ocsf: bool,
        nano_ingest_token: Option<String>,
        platform_token: Option<String>,
        vector_auth_token: Option<String>,
    ) -> Vec<String> {
        let ordered: Vec<Option<String>> = if nano_ocsf {
            vec![nano_ingest_token, platform_token, vector_auth_token]
        } else {
            vec![platform_token, vector_auth_token]
        };
        ordered
            .into_iter()
            .flatten()
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .fold(Vec::with_capacity(3), |mut acc, t| {
                if !acc.contains(&t) {
                    acc.push(t);
                }
                acc
            })
    }

    /// Build from the environment with the default 30s timeout.
    ///
    /// In `nano_ocsf` mode (`NANO_OCSF_URL` / `NANO_OCSF_INGEST_URL(S)` /
    /// `NANO_OCSF_DATA_DIR`), routes to `{NANO_OCSF_URL}/ingest` with
    /// `NANO_INGEST_TOKEN` instead of dead Vector.
    pub fn from_env() -> Self {
        Self::from_env_with_timeout(std::time::Duration::from_secs(30))
    }

    /// Build from the environment with an explicit request timeout.
    pub fn from_env_with_timeout(timeout: std::time::Duration) -> Self {
        let nano_base = crate::enrichment::nano_feeds::resolve_nano_ocsf_base_url();
        let vector_url = std::env::var("VECTOR_INGEST_URL").ok();
        let (url, nano_ocsf) =
            Self::resolve_endpoint_from(nano_base.as_deref(), vector_url.as_deref());
        let tokens = Self::resolve_tokens_from(
            nano_ocsf,
            crate::enrichment::nano_feeds::resolve_nano_ingest_token(),
            crate::ingest_tokens::secret_from_env(crate::ingest_tokens::PLATFORM_TOKEN_ENV),
            std::env::var("VECTOR_AUTH_TOKEN").ok(),
        );
        if nano_ocsf {
            Self::for_nanostore(url, tokens, timeout)
        } else {
            Self {
                http: reqwest::Client::builder()
                    .timeout(timeout)
                    .build()
                    .unwrap_or_default(),
                ingest_url: url,
                auth_tokens: tokens,
                nano_ocsf: false,
            }
        }
    }

    pub fn url_from_env() -> String {
        let nano_base = crate::enrichment::nano_feeds::resolve_nano_ocsf_base_url();
        let vector_url = std::env::var("VECTOR_INGEST_URL").ok();
        Self::resolve_endpoint_from(nano_base.as_deref(), vector_url.as_deref()).0
    }

    /// Target ingest URL.
    pub fn ingest_url(&self) -> &str {
        &self.ingest_url
    }

    /// Whether this client is targeting `nanostore` (`nano_ocsf` mode).
    pub fn is_nano_ocsf(&self) -> bool {
        self.nano_ocsf
    }

    /// Whether an ingest credential is present.
    pub fn is_configured(&self) -> bool {
        !self.auth_tokens.is_empty()
    }

    /// POST a batch of pre-shaped records as NDJSON under `source_type`.
    ///
    /// An empty batch is a no-op (no request is sent).
    pub async fn push<T: Serialize>(
        &self,
        source_type: &str,
        records: &[T],
    ) -> Result<(), VectorIngestError> {
        if records.is_empty() {
            return Ok(());
        }
        self.push_ndjson(source_type, to_ndjson(records)?).await
    }

    /// POST an already-framed NDJSON body. Lets a caller that received JSON
    /// from elsewhere avoid a deserialize/reserialize round trip.
    pub async fn push_ndjson(
        &self,
        source_type: &str,
        body: String,
    ) -> Result<(), VectorIngestError> {
        if body.is_empty() {
            return Ok(());
        }
        let request = |token: Option<&String>| {
            let req = self
                .http
                .post(&self.ingest_url)
                .header("Content-Type", "application/x-ndjson")
                .header("X-Source-Type", source_type)
                .body(body.clone());
            match token {
                Some(token) => {
                    let req = req.bearer_auth(token);
                    if self.nano_ocsf {
                        req.header(
                            crate::enrichment::nano_feeds::NANO_INGEST_TOKEN_HEADER,
                            token,
                        )
                    } else {
                        req
                    }
                }
                None => req,
            }
        };
        let mut tokens = self.auth_tokens.iter().peekable();
        loop {
            let token = tokens.next();
            let response = request(token).send().await?;
            if response.status() == reqwest::StatusCode::UNAUTHORIZED && tokens.peek().is_some() {
                continue;
            }
            response.error_for_status()?;
            return Ok(());
        }
    }
}

/// Frame records as newline-delimited JSON (one compact JSON object per line).
/// Pure helper so the envelope shape is unit-testable without a live Vector.
pub fn to_ndjson<T: Serialize>(records: &[T]) -> Result<String, serde_json::Error> {
    let mut out = String::new();
    for (i, rec) in records.iter().enumerate() {
        if i > 0 {
            out.push('\n');
        }
        out.push_str(&serde_json::to_string(rec)?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn to_ndjson_is_newline_delimited_no_trailing_newline() {
        let recs = vec![json!({"a": 1}), json!({"a": 2})];
        let body = to_ndjson(&recs).unwrap();
        assert_eq!(body.split('\n').count(), 2);
        assert!(!body.ends_with('\n'));
    }

    #[test]
    fn to_ndjson_empty_is_empty_string() {
        let recs: Vec<serde_json::Value> = vec![];
        assert_eq!(to_ndjson(&recs).unwrap(), "");
    }

    #[test]
    fn platform_credential_is_tried_before_the_install_token() {
        let client = VectorIngestClient::new("http://vector:8080/", None)
            .with_platform_token(Some("platform".into()), Some("install".into()));
        assert_eq!(client.auth_tokens, vec!["platform".to_string(), "install".to_string()]);
        // Never derived from the install token.
        let client = VectorIngestClient::new("http://vector:8080/", None)
            .with_platform_token(None, Some("install".into()));
        assert_eq!(client.auth_tokens, vec!["install".to_string()]);
    }

    #[test]
    fn blank_token_is_treated_as_unset() {
        let client = VectorIngestClient::new("http://vector:8080/", Some(String::new()));
        assert!(
            !client.is_configured(),
            "a blank VECTOR_AUTH_TOKEN must not produce `Authorization: Bearer `"
        );
    }

    #[test]
    fn resolve_endpoint_and_tokens_prefer_nanostore_in_nano_ocsf_mode() {
        let (url, is_nano) = VectorIngestClient::resolve_endpoint_from(
            Some("http://127.0.0.1:18080/"),
            Some("http://vector:8080/"),
        );
        assert!(is_nano);
        assert_eq!(url, "http://127.0.0.1:18080/ingest");

        let (url, is_nano) =
            VectorIngestClient::resolve_endpoint_from(None, Some("http://vector:8080/"));
        assert!(!is_nano);
        assert_eq!(url, "http://vector:8080/");

        let tokens = VectorIngestClient::resolve_tokens_from(
            true,
            Some("nano-tok".into()),
            Some("plat-tok".into()),
            Some("vec-tok".into()),
        );
        assert_eq!(tokens, vec!["nano-tok", "plat-tok", "vec-tok"]);
    }

    #[tokio::test]
    async fn nanostore_client_posts_ndjson_with_nano_ingest_token_and_source_type() {
        use wiremock::matchers::{body_string, header, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/ingest"))
            .and(header("X-Source-Type", "okta"))
            .and(header("X-Nano-Ingest-Token", "nano-secret"))
            .and(header("Authorization", "Bearer nano-secret"))
            .and(body_string("{\"event\":\"login\"}"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;

        let client = VectorIngestClient::for_nanostore(
            format!("{}/ingest", server.uri()),
            vec!["nano-secret".into()],
            std::time::Duration::from_secs(5),
        );
        assert!(client.is_nano_ocsf());
        assert!(client.is_configured());
        client
            .push("okta", &[json!({"event": "login"})])
            .await
            .unwrap();
    }
}
