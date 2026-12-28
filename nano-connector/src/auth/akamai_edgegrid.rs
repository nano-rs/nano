//! Akamai EdgeGrid v1 (`EG1-HMAC-SHA256`) request signing plugin.
//!
//! Specification: Akamai OPEN EdgeGrid Authentication (`EG1-HMAC-SHA256`),
//! matching Akamai's reference signers (`AkamaiOPEN-edgegrid-*`):
//!
//! 1. Timestamp: UTC `YYYYMMDDTHH:mm:ss+0000`
//! 2. Nonce: lowercase UUIDv4
//! 3. Auth header prefix:
//!    `EG1-HMAC-SHA256 client_token={ct};access_token={at};timestamp={ts};nonce={nonce};`
//! 4. Content hash: for `POST` with non-empty body only,
//!    `base64(SHA-256(body[..min(body.len(), max_body)]))`; empty string for
//!    all other methods (`GET`, `PUT`, `PATCH`, `DELETE`, `HEAD`) and empty bodies.
//! 5. Data to sign (7 tab-separated fields):
//!    `{METHOD}\t{scheme}\t{host}\t{path_and_query}\t{canonical_headers}\t{content_hash}\t{auth_header_prefix}`
//! 6. Signing key: `base64(HMAC-SHA256(client_secret, timestamp))`
//! 7. Signature: `base64(HMAC-SHA256(signing_key, data_to_sign))`
//! 8. `Authorization`: `{auth_header_prefix}signature={signature}`

use std::collections::BTreeSet;
use std::sync::Mutex;

use aws_lc_rs::{digest, hmac};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{AuthContext, AuthError, AuthPlugin, OutboundRequest, check_header_name, set_header};
use crate::policy::is_plain_hostname;

/// Default maximum POST request body bytes hashed under Akamai EdgeGrid v1 (128 KiB).
pub const DEFAULT_MAX_BODY: u32 = 131_072;
/// Hard upper bound for `max_body` (1 MiB).
pub const MAX_ALLOWED_BODY: u32 = 1_048_576;
const MAX_HEADERS_TO_SIGN: usize = 32;
const MAX_CREDENTIAL_BYTES: usize = 4096;

fn default_max_body() -> u32 {
    DEFAULT_MAX_BODY
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AkamaiEdgeGridParams {
    /// Credential field holding the Akamai EdgeGrid `client_token`.
    pub client_token: String,
    /// Credential field holding the Akamai EdgeGrid `client_secret`.
    pub client_secret: String,
    /// Credential field holding the Akamai EdgeGrid `access_token`.
    pub access_token: String,
    /// Maximum POST request body bytes included in the SHA-256 content hash
    /// (default `131072` = 128 KiB).
    #[serde(default = "default_max_body")]
    #[schemars(range(min = 1, max = 1048576))]
    pub max_body: u32,
    /// Optional ordered list of request header names to canonicalize and sign.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub headers_to_sign: Vec<String>,
}

pub(super) struct AkamaiEdgeGridAuth {
    params: AkamaiEdgeGridParams,
    headers_to_sign_lower: Vec<String>,
    signatures: Mutex<Vec<[String; 2]>>,
    max_requests: usize,
}

fn valid_cred_field(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn normalize_headers_to_sign(headers_to_sign: &[String]) -> Result<Vec<String>, AuthError> {
    if headers_to_sign.len() > MAX_HEADERS_TO_SIGN {
        return Err(AuthError::Params(
            "Akamai EdgeGrid headers_to_sign exceeds limit".into(),
        ));
    }
    let mut seen_headers = BTreeSet::new();
    let mut lower_headers = Vec::with_capacity(headers_to_sign.len());
    for header in headers_to_sign {
        check_header_name(header)?;
        let lower = header.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "authorization" | "user-agent" | "accept-encoding"
        ) || !seen_headers.insert(lower.clone())
        {
            return Err(AuthError::Params(
                "Akamai EdgeGrid headers_to_sign must be distinct non-auth, non-transport headers"
                    .into(),
            ));
        }
        lower_headers.push(lower);
    }
    Ok(lower_headers)
}

impl AkamaiEdgeGridAuth {
    pub(super) fn new(params: AkamaiEdgeGridParams) -> Result<Self, AuthError> {
        let mut distinct_creds = BTreeSet::new();
        for name in [
            &params.client_token,
            &params.client_secret,
            &params.access_token,
        ] {
            if !valid_cred_field(name) || !distinct_creds.insert(name.as_str()) {
                return Err(AuthError::Params(
                    "invalid or duplicate Akamai EdgeGrid credential field".into(),
                ));
            }
        }
        if params.max_body == 0 || params.max_body > MAX_ALLOWED_BODY {
            return Err(AuthError::Params(
                "Akamai EdgeGrid max_body must be between 1 and 1048576".into(),
            ));
        }
        let headers_to_sign_lower = normalize_headers_to_sign(&params.headers_to_sign)?;
        Ok(Self {
            params,
            headers_to_sign_lower,
            signatures: Default::default(),
            max_requests: crate::spec::Limits::default().max_requests as usize,
        })
    }
}

fn invalid() -> AuthError {
    AuthError::Signing("invalid Akamai EdgeGrid request".into())
}

fn validate_token_value(value: &str) -> Result<(), AuthError> {
    if value.is_empty()
        || value.len() > MAX_CREDENTIAL_BYTES
        || !value
            .bytes()
            .all(|b| b.is_ascii_graphic() && b != b';' && b != b'=')
    {
        return Err(invalid());
    }
    Ok(())
}

fn validate_secret_value(value: &str) -> Result<(), AuthError> {
    if value.is_empty()
        || value.len() > MAX_CREDENTIAL_BYTES
        || !value.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(invalid());
    }
    Ok(())
}

/// Format UTC timestamp per Akamai EdgeGrid v1 (`YYYYMMDDTHH:mm:ss+0000`).
pub fn edgegrid_timestamp(now: DateTime<Utc>) -> String {
    now.format("%Y%m%dT%H:%M:%S+0000").to_string()
}

/// Derive the EdgeGrid v1 per-timestamp signing key:
/// `base64(HMAC-SHA256(client_secret, timestamp))`.
pub fn edgegrid_signing_key(client_secret: &str, timestamp: &str) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, client_secret.as_bytes());
    STANDARD.encode(hmac::sign(&key, timestamp.as_bytes()).as_ref())
}

/// Compute the EdgeGrid v1 content hash.
///
/// Per Akamai's EdgeGrid v1 specification (`AkamaiOPEN-edgegrid-*`), ONLY
/// `POST` requests with a non-empty body carry a content hash, computed over
/// at most `max_body` leading bytes: `base64(SHA-256(body[..min(len, max_body)]))`.
/// `GET`, `PUT`, `PATCH`, `DELETE`, `HEAD`, and empty `POST` bodies yield `""`.
pub fn edgegrid_content_hash(method: &http::Method, body: &[u8], max_body: usize) -> String {
    if !method.as_str().eq_ignore_ascii_case("POST") || body.is_empty() || max_body == 0 {
        return String::new();
    }
    let slice = &body[..body.len().min(max_body)];
    STANDARD.encode(digest::digest(&digest::SHA256, slice).as_ref())
}

fn canonicalize_headers(
    headers: &[(String, String)],
    headers_to_sign_lower: &[String],
) -> Result<String, AuthError> {
    if headers_to_sign_lower.is_empty() {
        return Ok(String::new());
    }
    let mut parts = Vec::with_capacity(headers_to_sign_lower.len());
    for target in headers_to_sign_lower {
        let mut matches = headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(target));
        let Some((_, value)) = matches.next() else {
            continue;
        };
        if matches.next().is_some() || value.chars().any(char::is_control) {
            return Err(invalid());
        }
        let normalized: String = value.split_whitespace().collect::<Vec<_>>().join(" ");
        parts.push(format!("{target}:{normalized}"));
    }
    Ok(parts.join("\t"))
}

fn validate_request_url(url: &url::Url) -> Result<String, AuthError> {
    if url.as_str().len() > crate::policy::MAX_URL_BYTES
        || url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.port_or_known_default() != Some(443)
    {
        return Err(invalid());
    }
    let host = match url.host() {
        Some(url::Host::Domain(domain)) => domain.trim_end_matches('.').to_ascii_lowercase(),
        _ => return Err(invalid()),
    };
    if !is_plain_hostname(&host) {
        return Err(invalid());
    }
    Ok(host)
}

/// Build the EdgeGrid v1 canonical `data_to_sign` string (7 tab-separated fields).
///
/// Exposed for deterministic vector verification against Akamai's reference suite.
pub fn edgegrid_data_to_sign(
    req: &OutboundRequest,
    headers_to_sign_lower: &[String],
    max_body: usize,
    auth_header_prefix: &str,
) -> Result<String, AuthError> {
    let host = validate_request_url(&req.url)?;
    let method = req.method.as_str().to_ascii_uppercase();
    let path_and_query = match req.url.query() {
        Some(q) if !q.is_empty() => format!("{}?{q}", req.url.path()),
        _ => req.url.path().to_string(),
    };
    let canonical_headers = canonicalize_headers(&req.headers, headers_to_sign_lower)?;
    let content_hash = edgegrid_content_hash(&req.method, &req.body, max_body);
    Ok([
        method.as_str(),
        req.url.scheme(),
        host.as_str(),
        path_and_query.as_str(),
        canonical_headers.as_str(),
        content_hash.as_str(),
        auth_header_prefix,
    ]
    .join("\t"))
}

fn edgegrid_authorization_normalized(
    req: &OutboundRequest,
    client_token: &str,
    client_secret: &str,
    access_token: &str,
    headers_to_sign_lower: &[String],
    max_body: usize,
    now: DateTime<Utc>,
    nonce: &str,
) -> Result<(String, String), AuthError> {
    validate_token_value(client_token)?;
    validate_secret_value(client_secret)?;
    validate_token_value(access_token)?;
    if nonce.is_empty()
        || nonce.len() > 128
        || !nonce
            .bytes()
            .all(|b| b.is_ascii_graphic() && b != b';' && b != b'=')
    {
        return Err(invalid());
    }
    let timestamp = edgegrid_timestamp(now);
    let auth_prefix = format!(
        "EG1-HMAC-SHA256 client_token={client_token};access_token={access_token};timestamp={timestamp};nonce={nonce};"
    );
    let data_to_sign = edgegrid_data_to_sign(req, headers_to_sign_lower, max_body, &auth_prefix)?;
    let signing_key = edgegrid_signing_key(client_secret, &timestamp);
    let sig_key = hmac::Key::new(hmac::HMAC_SHA256, signing_key.as_bytes());
    let signature = STANDARD.encode(hmac::sign(&sig_key, data_to_sign.as_bytes()).as_ref());
    let authorization = format!("{auth_prefix}signature={signature}");
    Ok((authorization, signature))
}

/// Compute the EdgeGrid v1 `Authorization` header value and isolated `signature`
/// with an injectable timestamp (`now`) and `nonce` for deterministic testing.
pub fn edgegrid_authorization(
    req: &OutboundRequest,
    client_token: &str,
    client_secret: &str,
    access_token: &str,
    headers_to_sign: &[String],
    max_body: usize,
    now: DateTime<Utc>,
    nonce: &str,
) -> Result<(String, String), AuthError> {
    let headers_lower = normalize_headers_to_sign(headers_to_sign)?;
    edgegrid_authorization_normalized(
        req,
        client_token,
        client_secret,
        access_token,
        &headers_lower,
        max_body,
        now,
        nonce,
    )
}

#[async_trait::async_trait]
impl AuthPlugin for AkamaiEdgeGridAuth {
    fn credential_fields(&self) -> Vec<String> {
        vec![
            self.params.client_token.clone(),
            self.params.client_secret.clone(),
            self.params.access_token.clone(),
        ]
    }

    fn set_request_limit(&mut self, limit: u32) {
        self.max_requests = limit as usize;
    }

    fn derived_secrets(&self) -> Vec<String> {
        self.signatures
            .lock()
            .expect("Akamai EdgeGrid signatures")
            .iter()
            .flatten()
            .cloned()
            .collect()
    }

    async fn apply(
        &self,
        request: &mut OutboundRequest,
        context: &AuthContext<'_>,
    ) -> Result<(), AuthError> {
        let client_token = context.creds.get(&self.params.client_token)?;
        let client_secret = context.creds.get(&self.params.client_secret)?;
        let access_token = context.creds.get(&self.params.access_token)?;
        let nonce = Uuid::new_v4().to_string();
        let (authorization, signature) = edgegrid_authorization_normalized(
            request,
            client_token,
            client_secret,
            access_token,
            &self.headers_to_sign_lower,
            self.params.max_body as usize,
            context.now,
            &nonce,
        )?;
        {
            let mut signatures = self
                .signatures
                .lock()
                .expect("Akamai EdgeGrid signatures");
            // Retain every issued Authorization envelope and signature for
            // response redaction; refuse before decorating when the run cap is spent.
            if signatures.len() >= self.max_requests {
                return Err(AuthError::Signing(
                    "Akamai EdgeGrid request cap reached".into(),
                ));
            }
            signatures.push([authorization.clone(), signature]);
        }
        set_header(request, "Authorization", authorization);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    const TEST_BASE_URL: &str = "https://akaa-baseurl-xxxxxxxxxxx-xxxxxxxxxxxxx.luna.akamaiapis.net";
    const TEST_CLIENT_TOKEN: &str = "akab-client-token-xxx-xxxxxxxxxxxxxxxx";
    const TEST_ACCESS_TOKEN: &str = "akab-access-token-xxx-xxxxxxxxxxxxxxxx";
    const TEST_CLIENT_SECRET: &str = "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx=";
    const TEST_NONCE: &str = "nonce-xx-xxxx-xxxx-xxxx-xxxxxxxxxxxx";
    const TEST_MAX_BODY: usize = 2048;

    fn vector_now() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2014-03-21T19:34:21Z")
            .unwrap()
            .with_timezone(&Utc)
    }

    fn vector_headers_to_sign() -> Vec<String> {
        vec!["X-Test1".into(), "X-Test2".into(), "X-Test3".into()]
    }

    /// Official Akamai `AkamaiOPEN-edgegrid-python` `testdata.json` primitives.
    #[test]
    fn official_akamai_signing_key_and_content_hash_vectors() {
        let ts = edgegrid_timestamp(vector_now());
        assert_eq!(ts, "20140321T19:34:21+0000");
        assert_eq!(
            edgegrid_signing_key(TEST_CLIENT_SECRET, &ts),
            "znsRMDBRqTXGJ7Ojip3/h2FGPu3LuoMYWgv9PKEnE/o="
        );
        assert_eq!(
            edgegrid_content_hash(&http::Method::POST, b"test_body", TEST_MAX_BODY),
            "REPGqEEubBHzJMhwqDZtbt515/ntEvAMNriNR53zcdY="
        );
        // Non-POST methods and empty POST bodies produce an empty content hash.
        assert_eq!(edgegrid_content_hash(&http::Method::GET, b"ignored", TEST_MAX_BODY), "");
        assert_eq!(edgegrid_content_hash(&http::Method::PUT, b"ignored", TEST_MAX_BODY), "");
        assert_eq!(edgegrid_content_hash(&http::Method::PATCH, b"ignored", TEST_MAX_BODY), "");
        assert_eq!(edgegrid_content_hash(&http::Method::DELETE, b"ignored", TEST_MAX_BODY), "");
        assert_eq!(edgegrid_content_hash(&http::Method::POST, b"", TEST_MAX_BODY), "");
    }

    /// Official Akamai `AkamaiOPEN-edgegrid-python` `testcases.json` + `testdata.json`
    /// end-to-end signing vectors.
    #[test]
    fn official_akamai_edgegrid_test_vectors() {
        let headers_to_sign = vector_headers_to_sign();
        let headers_lower: Vec<String> = headers_to_sign
            .iter()
            .map(|h| h.to_ascii_lowercase())
            .collect();
        let body_2048 = "d".repeat(2048);
        let body_2049 = "d".repeat(2049);

        let vectors: Vec<(&str, http::Method, &str, Vec<(&str, &str)>, &str, &str, &str)> = vec![
            (
                "simple GET",
                http::Method::GET,
                "/",
                vec![],
                "",
                "GET\thttps\takaa-baseurl-xxxxxxxxxxx-xxxxxxxxxxxxx.luna.akamaiapis.net\t/\t\t\t",
                "tL+y4hxyHxgWVD30X3pWnGKHcPzmrIF+LThiAOhMxYU=",
            ),
            (
                "GET with querystring",
                http::Method::GET,
                "/testapi/v1/t1?p1=1&p2=2",
                vec![],
                "",
                "GET\thttps\takaa-baseurl-xxxxxxxxxxx-xxxxxxxxxxxxx.luna.akamaiapis.net\t/testapi/v1/t1?p1=1&p2=2\t\t\t",
                "hKDH1UlnQySSHjvIcZpDMbQHihTQ0XyVAKZaApabdeA=",
            ),
            (
                "POST inside limit",
                http::Method::POST,
                "/testapi/v1/t3",
                vec![],
                "datadatadatadatadatadatadatadata",
                "POST\thttps\takaa-baseurl-xxxxxxxxxxx-xxxxxxxxxxxxx.luna.akamaiapis.net\t/testapi/v1/t3\t\tfDimoYqXOLntG3If/Z0K2aS9I19Pkv9P5OMCoL8lY0w=\t",
                "hXm4iCxtpN22m4cbZb4lVLW5rhX8Ca82vCFqXzSTPe4=",
            ),
            (
                "POST too large (truncated at max_body)",
                http::Method::POST,
                "/testapi/v1/t3",
                vec![],
                body_2049.as_str(),
                "POST\thttps\takaa-baseurl-xxxxxxxxxxx-xxxxxxxxxxxxx.luna.akamaiapis.net\t/testapi/v1/t3\t\tiysZKJ78BqF0NvDrpv9Hc3pJBWC5f5apR4qUK/Qfo5k=\t",
                "6Q6PiTipLae6n4GsSIDTCJ54bEbHUBp+4MUXrbQCBoY=",
            ),
            (
                "POST length equals max_body",
                http::Method::POST,
                "/testapi/v1/t3",
                vec![],
                body_2048.as_str(),
                "POST\thttps\takaa-baseurl-xxxxxxxxxxx-xxxxxxxxxxxxx.luna.akamaiapis.net\t/testapi/v1/t3\t\tiysZKJ78BqF0NvDrpv9Hc3pJBWC5f5apR4qUK/Qfo5k=\t",
                "6Q6PiTipLae6n4GsSIDTCJ54bEbHUBp+4MUXrbQCBoY=",
            ),
            (
                "POST empty body",
                http::Method::POST,
                "/testapi/v1/t6",
                vec![],
                "",
                "POST\thttps\takaa-baseurl-xxxxxxxxxxx-xxxxxxxxxxxxx.luna.akamaiapis.net\t/testapi/v1/t6\t\t\t",
                "1gEDxeQGD5GovIkJJGcBaKnZ+VaPtrc4qBUHixjsPCQ=",
            ),
            (
                "Simple header signing with GET",
                http::Method::GET,
                "/testapi/v1/t4",
                vec![("X-Test1", "test-simple-header")],
                "",
                "GET\thttps\takaa-baseurl-xxxxxxxxxxx-xxxxxxxxxxxxx.luna.akamaiapis.net\t/testapi/v1/t4\tx-test1:test-simple-header\t\t",
                "8F9AybcRw+PLxnvT+H0JRkjROrrUgsxJTnRXMzqvcwY=",
            ),
            (
                "Header containing spaces",
                http::Method::GET,
                "/testapi/v1/t4",
                vec![("X-Test1", "\"     test-header-with-spaces     \"")],
                "",
                "GET\thttps\takaa-baseurl-xxxxxxxxxxx-xxxxxxxxxxxxx.luna.akamaiapis.net\t/testapi/v1/t4\tx-test1:\" test-header-with-spaces \"\t\t",
                "ucq2AbjCNtobHfCTuS38fdkl5UDdWHZhQX46fYR8CqI=",
            ),
            (
                "Headers out of order",
                http::Method::GET,
                "/testapi/v1/t4",
                vec![("X-Test2", "t2"), ("X-Test1", "t1"), ("X-Test3", "t3")],
                "",
                "GET\thttps\takaa-baseurl-xxxxxxxxxxx-xxxxxxxxxxxxx.luna.akamaiapis.net\t/testapi/v1/t4\tx-test1:t1\tx-test2:t2\tx-test3:t3\t\t",
                "Wus73Nx8jOYM+kkBFF2q8D1EATRIMr0WLWwpLBgkBqY=",
            ),
            (
                "Extra header ignored",
                http::Method::GET,
                "/testapi/v1/t5",
                vec![
                    ("X-Test2", "t2"),
                    ("X-Test1", "t1"),
                    ("X-Test3", "t3"),
                    ("X-Extra", "this won't be included"),
                ],
                "",
                "GET\thttps\takaa-baseurl-xxxxxxxxxxx-xxxxxxxxxxxxx.luna.akamaiapis.net\t/testapi/v1/t5\tx-test1:t1\tx-test2:t2\tx-test3:t3\t\t",
                "Knd/jc0A5Ghhizjayr0AUUvl2MZjBpS3FDSzvtq4Ixc=",
            ),
            (
                "PUT ignores body in content hash",
                http::Method::PUT,
                "/testapi/v1/t6",
                vec![],
                "PPPPPPPPPPPPPPPPPPPPPPPPPPPPPPP",
                "PUT\thttps\takaa-baseurl-xxxxxxxxxxx-xxxxxxxxxxxxx.luna.akamaiapis.net\t/testapi/v1/t6\t\t\t",
                "GNBWEYSEWOLtu+7dD52da2C39aX/Jchpon3K/AmBqBU=",
            ),
            (
                "PATCH ignores body in content hash",
                http::Method::PATCH,
                "/testapi/v1/t6",
                vec![],
                "PPPPPPPPPPPPPPPPPPPPPPPPPPPPPPP",
                "PATCH\thttps\takaa-baseurl-xxxxxxxxxxx-xxxxxxxxxxxxx.luna.akamaiapis.net\t/testapi/v1/t6\t\t\t",
                "JIl05ImY1AOnMtmw+9LKgaFA8mnzsEKabbnHmI8LsQ4=",
            ),
            (
                "GET with query params",
                http::Method::GET,
                "/testapi/v1/configs/111?from=12345&limit=200000",
                vec![],
                "",
                "GET\thttps\takaa-baseurl-xxxxxxxxxxx-xxxxxxxxxxxxx.luna.akamaiapis.net\t/testapi/v1/configs/111?from=12345&limit=200000\t\t\t",
                "XM+hsuSs6nuy/5eDRty1IjtVCAdr8xPFRAZ/b8RXDm8=",
            ),
            (
                "GET with query params and semicolon separator in path",
                http::Method::GET,
                "/testapi/v1/configs/111;222;333?from=12345&limit=200000",
                vec![],
                "",
                "GET\thttps\takaa-baseurl-xxxxxxxxxxx-xxxxxxxxxxxxx.luna.akamaiapis.net\t/testapi/v1/configs/111;222;333?from=12345&limit=200000\t\t\t",
                "pmQF7Is2+O4r/mMojPR4yeF58BrempNNoBX5/DT0Fxs=",
            ),
        ];

        for (name, method, path, headers, body, expected_dts, expected_sig) in vectors {
            let req = OutboundRequest {
                method,
                url: format!("{TEST_BASE_URL}{path}").parse().unwrap(),
                headers: headers
                    .into_iter()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect(),
                body: body.as_bytes().to_vec().into(),
            };
            let dts = edgegrid_data_to_sign(&req, &headers_lower, TEST_MAX_BODY, "").unwrap();
            assert_eq!(dts, expected_dts, "data_to_sign mismatch on {name}");
            let (auth, sig) = edgegrid_authorization(
                &req,
                TEST_CLIENT_TOKEN,
                TEST_CLIENT_SECRET,
                TEST_ACCESS_TOKEN,
                &headers_to_sign,
                TEST_MAX_BODY,
                vector_now(),
                TEST_NONCE,
            )
            .unwrap();
            assert_eq!(sig, expected_sig, "signature mismatch on {name}");
            let expected_auth = format!(
                "EG1-HMAC-SHA256 client_token={TEST_CLIENT_TOKEN};access_token={TEST_ACCESS_TOKEN};timestamp=20140321T19:34:21+0000;nonce={TEST_NONCE};signature={expected_sig}"
            );
            assert_eq!(auth, expected_auth, "Authorization mismatch on {name}");
        }

        // Official `jsontest_hash` vector from `testdata.json` (POST JSON with query param, default 131072 max_body).
        let json_req = OutboundRequest {
            method: http::Method::POST,
            url: format!("{TEST_BASE_URL}/testapi/v1/t3?extended=true")
                .parse()
                .unwrap(),
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: br#"{"key": "value"}"#.as_slice().into(),
        };
        let (auth, _) = edgegrid_authorization(
            &json_req,
            TEST_CLIENT_TOKEN,
            TEST_CLIENT_SECRET,
            TEST_ACCESS_TOKEN,
            &[],
            DEFAULT_MAX_BODY as usize,
            vector_now(),
            TEST_NONCE,
        )
        .unwrap();
        assert_eq!(
            auth,
            "EG1-HMAC-SHA256 client_token=akab-client-token-xxx-xxxxxxxxxxxxxxxx;access_token=akab-access-token-xxx-xxxxxxxxxxxxxxxx;timestamp=20140321T19:34:21+0000;nonce=nonce-xx-xxxx-xxxx-xxxx-xxxxxxxxxxxx;signature=nONuDe50qGrPius4Rg4D2jfi/2zDZWAYRUG6RudJLNM="
        );
    }

    #[test]
    fn enforces_https_only_and_rejects_malformed_urls_and_headers() {
        for bad_url in [
            "http://akaa-example.luna.akamaiapis.net/appsec/v1/configs",
            "https://akaa-example.luna.akamaiapis.net:8443/appsec/v1/configs",
            "https://user:pass@akaa-example.luna.akamaiapis.net/appsec/v1/configs",
            "https://127.0.0.1/appsec/v1/configs",
            "https://169.254.169.254/latest/meta-data/",
        ] {
            let req = OutboundRequest {
                method: http::Method::GET,
                url: bad_url.parse().unwrap(),
                headers: vec![],
                body: Default::default(),
            };
            let err = edgegrid_authorization(
                &req,
                TEST_CLIENT_TOKEN,
                TEST_CLIENT_SECRET,
                TEST_ACCESS_TOKEN,
                &[],
                DEFAULT_MAX_BODY as usize,
                vector_now(),
                TEST_NONCE,
            )
            .unwrap_err();
            let msg = err.to_string();
            assert!(!msg.contains(TEST_CLIENT_SECRET));
            assert!(!msg.contains(TEST_ACCESS_TOKEN));
        }

        // Control chars / semicolon injection in credentials are refused without leaking values.
        let ok_req = OutboundRequest {
            method: http::Method::GET,
            url: format!("{TEST_BASE_URL}/appsec/v1/configs").parse().unwrap(),
            headers: vec![],
            body: Default::default(),
        };
        for (ct, cs, at) in [
            ("bad;token", TEST_CLIENT_SECRET, TEST_ACCESS_TOKEN),
            ("bad=token", TEST_CLIENT_SECRET, TEST_ACCESS_TOKEN),
            ("bad\u{00e9}token", TEST_CLIENT_SECRET, TEST_ACCESS_TOKEN),
            (TEST_CLIENT_TOKEN, "bad\nsecret", TEST_ACCESS_TOKEN),
            (TEST_CLIENT_TOKEN, TEST_CLIENT_SECRET, "bad access"),
        ] {
            let err = edgegrid_authorization(
                &ok_req,
                ct,
                cs,
                at,
                &[],
                DEFAULT_MAX_BODY as usize,
                vector_now(),
                TEST_NONCE,
            )
            .unwrap_err();
            let msg = err.to_string();
            assert!(!msg.contains("bad;token"));
            assert!(!msg.contains("bad=token"));
            assert!(!msg.contains("bad\nsecret"));
            assert!(!msg.contains("bad access"));
        }

        // Duplicate or control-bearing signed headers are refused.
        let dup_header_req = OutboundRequest {
            method: http::Method::GET,
            url: format!("{TEST_BASE_URL}/appsec/v1/configs").parse().unwrap(),
            headers: vec![
                ("X-Test1".into(), "a".into()),
                ("x-test1".into(), "b".into()),
            ],
            body: Default::default(),
        };
        assert!(edgegrid_authorization(
            &dup_header_req,
            TEST_CLIENT_TOKEN,
            TEST_CLIENT_SECRET,
            TEST_ACCESS_TOKEN,
            &["X-Test1".into()],
            DEFAULT_MAX_BODY as usize,
            vector_now(),
            TEST_NONCE,
        )
        .is_err());

        let ctrl_header_req = OutboundRequest {
            method: http::Method::GET,
            url: format!("{TEST_BASE_URL}/appsec/v1/configs").parse().unwrap(),
            headers: vec![("X-Test1".into(), "a\tb".into())],
            body: Default::default(),
        };
        assert!(edgegrid_authorization(
            &ctrl_header_req,
            TEST_CLIENT_TOKEN,
            TEST_CLIENT_SECRET,
            TEST_ACCESS_TOKEN,
            &["X-Test1".into()],
            DEFAULT_MAX_BODY as usize,
            vector_now(),
            TEST_NONCE,
        )
        .is_err());
    }

    #[test]
    fn parameter_validation_rejects_invalid_or_aliased_config() {
        let base = AkamaiEdgeGridParams {
            client_token: "CLIENT_TOKEN".into(),
            client_secret: "CLIENT_SECRET".into(),
            access_token: "ACCESS_TOKEN".into(),
            max_body: DEFAULT_MAX_BODY,
            headers_to_sign: vec![],
        };
        assert!(AkamaiEdgeGridAuth::new(base.clone()).is_ok());

        // Duplicate credential field aliases
        let mut aliased = base.clone();
        aliased.access_token = "CLIENT_TOKEN".into();
        assert!(AkamaiEdgeGridAuth::new(aliased).is_err());

        // Invalid max_body
        let mut zero_body = base.clone();
        zero_body.max_body = 0;
        assert!(AkamaiEdgeGridAuth::new(zero_body).is_err());

        let mut huge_body = base.clone();
        huge_body.max_body = MAX_ALLOWED_BODY + 1;
        assert!(AkamaiEdgeGridAuth::new(huge_body).is_err());

        // Forbidden or duplicate headers_to_sign
        let mut auth_hdr = base.clone();
        auth_hdr.headers_to_sign = vec!["Authorization".into()];
        assert!(AkamaiEdgeGridAuth::new(auth_hdr).is_err());

        let mut host_hdr = base.clone();
        host_hdr.headers_to_sign = vec!["Host".into()];
        assert!(AkamaiEdgeGridAuth::new(host_hdr).is_err());

        for broker_hdr in ["User-Agent", "user-agent", "Accept-Encoding", "accept-encoding"] {
            let mut transport_hdr = base.clone();
            transport_hdr.headers_to_sign = vec![broker_hdr.into()];
            assert!(
                AkamaiEdgeGridAuth::new(transport_hdr).is_err(),
                "broker-injected header {broker_hdr} must be rejected"
            );
        }

        let mut dup_hdr = base;
        dup_hdr.headers_to_sign = vec!["X-Test".into(), "x-test".into()];
        assert!(AkamaiEdgeGridAuth::new(dup_hdr).is_err());
    }

    #[test]
    fn empty_trailing_query_and_lowercase_methods_canonicalize_per_reference_spec() {
        // Empty trailing `?` signs `/path` without `?`, matching Akamai Python/Go signers.
        let bare = OutboundRequest {
            method: http::Method::GET,
            url: format!("{TEST_BASE_URL}/").parse().unwrap(),
            headers: vec![],
            body: Default::default(),
        };
        let trailing_q = OutboundRequest {
            method: http::Method::GET,
            url: format!("{TEST_BASE_URL}/?").parse().unwrap(),
            headers: vec![],
            body: Default::default(),
        };
        assert_eq!(
            edgegrid_data_to_sign(&trailing_q, &[], TEST_MAX_BODY, "").unwrap(),
            edgegrid_data_to_sign(&bare, &[], TEST_MAX_BODY, "").unwrap()
        );
        let (auth_bare, _) = edgegrid_authorization(
            &bare,
            TEST_CLIENT_TOKEN,
            TEST_CLIENT_SECRET,
            TEST_ACCESS_TOKEN,
            &[],
            TEST_MAX_BODY,
            vector_now(),
            TEST_NONCE,
        )
        .unwrap();
        let (auth_q, _) = edgegrid_authorization(
            &trailing_q,
            TEST_CLIENT_TOKEN,
            TEST_CLIENT_SECRET,
            TEST_ACCESS_TOKEN,
            &[],
            TEST_MAX_BODY,
            vector_now(),
            TEST_NONCE,
        )
        .unwrap();
        assert_eq!(auth_q, auth_bare);

        // Lowercase custom `post` method hashes body and uppercases to `POST`.
        let lower_post = http::Method::from_bytes(b"post").unwrap();
        assert_eq!(
            edgegrid_content_hash(&lower_post, b"test_body", TEST_MAX_BODY),
            "REPGqEEubBHzJMhwqDZtbt515/ntEvAMNriNR53zcdY="
        );
        let lower_req = OutboundRequest {
            method: lower_post,
            url: format!("{TEST_BASE_URL}/testapi/v1/t3").parse().unwrap(),
            headers: vec![],
            body: b"datadatadatadatadatadatadatadata".as_slice().into(),
        };
        let (auth_lower, sig_lower) = edgegrid_authorization(
            &lower_req,
            TEST_CLIENT_TOKEN,
            TEST_CLIENT_SECRET,
            TEST_ACCESS_TOKEN,
            &[],
            TEST_MAX_BODY,
            vector_now(),
            TEST_NONCE,
        )
        .unwrap();
        assert_eq!(sig_lower, "hXm4iCxtpN22m4cbZb4lVLW5rhX8Ca82vCFqXzSTPe4=");
        assert!(auth_lower.ends_with("signature=hXm4iCxtpN22m4cbZb4lVLW5rhX8Ca82vCFqXzSTPe4="));
    }

    #[tokio::test]
    async fn apply_generates_unique_uuid_nonces_and_enforces_bounded_signature_retention() {
        struct NoToken;
        #[async_trait::async_trait]
        impl super::super::TokenFetch for NoToken {
            async fn post_form(&self, _: &str, _: &[(String, String)]) -> Result<(u16, Vec<u8>), String> {
                panic!("Akamai EdgeGrid never requests a token")
            }
        }

        let mut plugin = AkamaiEdgeGridAuth::new(AkamaiEdgeGridParams {
            client_token: "CLIENT_TOKEN".into(),
            client_secret: "CLIENT_SECRET".into(),
            access_token: "ACCESS_TOKEN".into(),
            max_body: DEFAULT_MAX_BODY,
            headers_to_sign: vec![],
        })
        .unwrap();
        assert_eq!(
            plugin.credential_fields(),
            vec!["CLIENT_TOKEN", "CLIENT_SECRET", "ACCESS_TOKEN"]
        );
        assert_eq!(
            plugin.secret_fields(),
            vec!["CLIENT_TOKEN", "CLIENT_SECRET", "ACCESS_TOKEN"]
        );
        plugin.set_request_limit(2);

        let credentials = super::super::Credentials::new(HashMap::from([
            ("CLIENT_TOKEN".into(), TEST_CLIENT_TOKEN.into()),
            ("CLIENT_SECRET".into(), TEST_CLIENT_SECRET.into()),
            ("ACCESS_TOKEN".into(), TEST_ACCESS_TOKEN.into()),
        ]));
        let scope = crate::template::Scope::default();
        let cx = AuthContext {
            creds: &credentials,
            fetch: &NoToken,
            scope: &scope,
            now: vector_now(),
        };

        let mut nonces = BTreeSet::new();
        for _ in 0..2 {
            let mut req = OutboundRequest {
                method: http::Method::GET,
                url: format!("{TEST_BASE_URL}/appsec/v1/configs").parse().unwrap(),
                headers: vec![],
                body: Default::default(),
            };
            plugin.apply(&mut req, &cx).await.unwrap();
            let auth = req
                .headers
                .iter()
                .find(|(k, _)| k == "Authorization")
                .unwrap()
                .1
                .clone();
            assert!(auth.starts_with("EG1-HMAC-SHA256 "));
            assert!(auth.contains("timestamp=20140321T19:34:21+0000;"));
            let nonce_part = auth
                .split(';')
                .find_map(|p| p.strip_prefix("nonce="))
                .expect("nonce present");
            let parsed_uuid = Uuid::parse_str(nonce_part).expect("valid UUID");
            assert_eq!(parsed_uuid.get_version_num(), 4);
            assert_eq!(nonce_part, nonce_part.to_ascii_lowercase());
            nonces.insert(nonce_part.to_string());
        }
        assert_eq!(nonces.len(), 2, "each request gets a fresh UUIDv4 nonce");

        let retained = plugin.derived_secrets();
        assert_eq!(retained.len(), 4);

        // 3rd request exceeds cap: refused before setting Authorization, early secrets preserved.
        let mut overflow = OutboundRequest {
            method: http::Method::GET,
            url: format!("{TEST_BASE_URL}/appsec/v1/configs").parse().unwrap(),
            headers: vec![],
            body: Default::default(),
        };
        assert!(plugin.apply(&mut overflow, &cx).await.is_err());
        assert!(overflow.headers.is_empty());
        assert_eq!(retained, plugin.derived_secrets());
    }
}
