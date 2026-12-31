// SPDX-License-Identifier: AGPL-3.0-or-later

//! Secret handling for scheduled-job auth headers (NAN-1358).
//!
//! `ScheduledJob.auth_headers` can hold credentials for the remote ingestion
//! source (e.g. an `Authorization` bearer). Two rules:
//!
//! 1. **Never return them in cleartext** in an API response — values are masked
//!    with the shared [`REDACTED_PLACEHOLDER`].
//! 2. A write that echoes the placeholder back (or omits headers entirely) must
//!    **preserve** the stored secret, not overwrite it — so a read-modify-write
//!    round-trip (any client, including a stale frontend) can't wipe credentials
//!    and break ingestion.

use std::collections::HashMap;

/// Placeholder substituted for secret auth-header values in API responses.
///
/// Re-exported from [`crate::config_secrets`], the canonical definition shared
/// with the config-JSON redactor (NAN-2067/2068/2069) and the Vector-config
/// snapshot redactor, so the masking UX — and the sentinel clients echo back on
/// a read-modify-write — cannot drift between surfaces.
pub use crate::config_secrets::REDACTED_PLACEHOLDER;

/// Mask every auth-header value with [`REDACTED_PLACEHOLDER`], in place, before
/// the owning job is serialized into an API response. Keys are preserved so
/// callers can see *which* headers are configured without learning their values.
/// Call as `redact_auth_headers(&mut job.auth_headers)`.
pub fn redact_auth_headers(headers: &mut Option<HashMap<String, String>>) {
    if let Some(headers) = headers.as_mut() {
        for value in headers.values_mut() {
            *value = REDACTED_PLACEHOLDER.to_string();
        }
    }
}

/// Resolve the auth headers an upsert should persist, given the request's
/// `incoming` headers and the currently `existing` stored headers.
///
/// The result maps onto `UpdateScheduledJob.auth_headers`
/// (`Option<Option<HashMap<..>>>`):
/// - `None`               → leave stored headers unchanged (request omitted them);
/// - `Some(Some(merged))` → replace stored headers with `merged`.
///
/// When `incoming` is present, each entry is resolved as:
/// - value == [`REDACTED_PLACEHOLDER`] → keep the stored value for that key
///   (the client echoed a masked header back), or drop it if nothing is stored;
/// - any other value → a new/updated secret;
/// - keys absent from `incoming` → dropped;
/// - an empty map → clears all headers.
pub fn merge_auth_headers(
    incoming: Option<HashMap<String, String>>,
    existing: Option<&HashMap<String, String>>,
) -> Option<Option<HashMap<String, String>>> {
    let incoming = match incoming {
        // Request didn't include auth_headers → preserve whatever is stored.
        None => return None,
        Some(map) => map,
    };

    let mut merged = HashMap::with_capacity(incoming.len());
    for (key, value) in incoming {
        if value == REDACTED_PLACEHOLDER {
            if let Some(stored) = existing.and_then(|e| e.get(&key)) {
                merged.insert(key, stored.clone());
            }
            // else: masked value for an unknown key — drop it (nothing to keep).
        } else {
            merged.insert(key, value);
        }
    }
    Some(Some(merged))
}

/// NAN-5146: an update moved the job to a different origin while stored auth
/// headers would have been carried over unchanged.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "The URL origin (scheme, host or port) changed, so stored auth headers are not carried over. \
     Re-enter the auth headers for the new URL, or send an empty auth_headers object to clear them."
)]
pub struct AuthHeadersOriginChanged;

/// True when `a` and `b` share scheme, host and port. A URL that fails to
/// parse never matches, so an unparseable stored URL fails closed.
pub fn same_url_origin(a: &str, b: &str) -> bool {
    match (url::Url::parse(a), url::Url::parse(b)) {
        (Ok(a), Ok(b)) => {
            let (oa, ob) = (a.origin(), b.origin());
            oa.is_tuple() && oa == ob
        }
        _ => false,
    }
}

/// Scheme, host, port and path of a URL, for audit records: userinfo, query
/// and fragment can carry secrets and are dropped.
pub fn redact_url_for_audit(raw: &str) -> String {
    match url::Url::parse(raw) {
        Ok(mut u) => {
            let _ = u.set_username("");
            let _ = u.set_password(None);
            u.set_query(None);
            u.set_fragment(None);
            u.to_string()
        }
        Err(_) => "<unparseable>".to_string(),
    }
}

/// Query parameters whose value is a credential. Compared in lower case with
/// `-` read as `_`.
const SECRET_QUERY_PARAMS: &[&str] = &[
    "access_key",
    "access_token",
    "accesskey",
    "api_key",
    "api_token",
    "apikey",
    "auth",
    "auth_key",
    "auth_token",
    "authkey",
    "authorization",
    "bearer",
    "client_secret",
    "code",
    "credential",
    "credentials",
    "jwt",
    "key",
    "license_key",
    "pass",
    "passwd",
    "password",
    "private_key",
    "private_token",
    "pwd",
    "sas",
    "secret",
    "secret_key",
    "session",
    "session_token",
    "sig",
    "signature",
    "subscription_key",
    "token",
    "x_amz_credential",
    "x_amz_security_token",
    "x_amz_signature",
    "x_api_key",
    "x_goog_credential",
    "x_goog_signature",
];

fn is_secret_query_param(raw_name: &str) -> bool {
    let name = url::form_urlencoded::parse(raw_name.as_bytes())
        .next()
        .map(|(name, _)| name.trim().to_ascii_lowercase().replace('-', "_"))
        .unwrap_or_default();
    SECRET_QUERY_PARAMS.contains(&name.as_str())
}

/// The job URL as an API response may show it. Userinfo and the value of any
/// credential-like query parameter are replaced by [`REDACTED_PLACEHOLDER`].
/// `hide_all_values` hides every query value and the fragment too: for a
/// caller who may see the job but not edit it, because feeds also put keys in
/// parameters with ordinary names. A URL with nothing to hide is unchanged.
/// A secret inside the path is not recognized.
pub fn redact_job_url(raw: &str, hide_all_values: bool) -> String {
    let Ok(parsed) = url::Url::parse(raw) else {
        return REDACTED_PLACEHOLDER.to_string();
    };
    let has_userinfo = !parsed.username().is_empty() || parsed.password().is_some();
    let hides = |segment: &str| {
        let (name, value) = segment.split_once('=').unwrap_or((segment, ""));
        (hide_all_values && !segment.is_empty()) || (!value.is_empty() && is_secret_query_param(name))
    };
    let hides_query = parsed.query().is_some_and(|q| q.split('&').any(hides));
    let hides_fragment = hide_all_values && parsed.fragment().is_some();
    if !(has_userinfo || hides_query || hides_fragment) {
        return raw.to_string();
    }

    let mut bare = parsed.clone();
    let _ = bare.set_username("");
    let _ = bare.set_password(None);
    bare.set_query(None);
    bare.set_fragment(None);
    let mut shown = bare.to_string();
    if has_userinfo {
        let at = shown.find("://").map_or(0, |i| i + 3);
        shown.insert_str(at, &format!("{REDACTED_PLACEHOLDER}@"));
    }
    if let Some(query) = parsed.query() {
        shown.push('?');
        let segments: Vec<String> = query
            .split('&')
            .map(|segment| match (hides(segment), segment.split_once('=')) {
                (false, _) => segment.to_string(),
                (true, Some((name, _))) => format!("{name}={REDACTED_PLACEHOLDER}"),
                (true, None) => REDACTED_PLACEHOLDER.to_string(),
            })
            .collect();
        shown.push_str(&segments.join("&"));
    }
    if let Some(fragment) = parsed.fragment() {
        shown.push('#');
        shown.push_str(if hide_all_values { REDACTED_PLACEHOLDER } else { fragment });
    }
    shown
}

/// A saved URL still holds a masked value that cannot be filled in from the
/// stored URL.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "The URL contains a hidden value ({REDACTED_PLACEHOLDER}) that cannot be kept for this change. \
     Enter the full URL, including its key or password."
)]
pub struct JobUrlNotRestorable;

/// Undo [`redact_job_url`] on a URL that a client sends back.
///
/// Every placeholder is replaced by the stored value of the same part, and
/// only while the origin stays the same, so a stored key can never be sent to
/// another host. A URL without a placeholder is returned as it is.
pub fn restore_job_url(incoming: &str, stored: Option<&str>) -> Result<String, JobUrlNotRestorable> {
    let incoming = incoming
        .replace("%2A%2A%2AREDACTED%2A%2A%2A", REDACTED_PLACEHOLDER)
        .replace("%2a%2a%2aREDACTED%2a%2a%2a", REDACTED_PLACEHOLDER);
    if !incoming.contains(REDACTED_PLACEHOLDER) {
        return Ok(incoming);
    }
    let stored = stored.ok_or(JobUrlNotRestorable)?;
    if [false, true].iter().any(|all| redact_job_url(stored, *all) == incoming) {
        return Ok(stored.to_string());
    }
    if !same_url_origin(&incoming, stored) {
        return Err(JobUrlNotRestorable);
    }
    let (Ok(mut url), Ok(old)) = (url::Url::parse(&incoming), url::Url::parse(stored)) else {
        return Err(JobUrlNotRestorable);
    };
    if url.username() == REDACTED_PLACEHOLDER && url.password().is_none() {
        let _ = url.set_username(old.username());
        let _ = url.set_password(old.password());
    }
    if let Some(query) = url.query().map(str::to_string) {
        let old_values = |name: &str| -> Vec<String> {
            old.query()
                .unwrap_or_default()
                .split('&')
                .filter_map(|s| s.split_once('='))
                .filter(|(n, _)| *n == name)
                .map(|(_, v)| v.to_string())
                .collect()
        };
        let mut seen: HashMap<String, usize> = HashMap::new();
        let mut segments = Vec::new();
        for segment in query.split('&') {
            let Some((name, value)) = segment.split_once('=') else {
                segments.push(segment.to_string());
                continue;
            };
            let nth = seen.entry(name.to_string()).or_default();
            if value == REDACTED_PLACEHOLDER {
                let kept = old_values(name).into_iter().nth(*nth).ok_or(JobUrlNotRestorable)?;
                segments.push(format!("{name}={kept}"));
            } else {
                segments.push(segment.to_string());
            }
            *nth += 1;
        }
        url.set_query(Some(&segments.join("&")));
    }
    let restored = url.to_string();
    if restored.contains(REDACTED_PLACEHOLDER) {
        return Err(JobUrlNotRestorable);
    }
    Ok(restored)
}

/// Hide secrets in every URL that `error`, a job's error text, quotes. The
/// text can be older than `job_url`, or quote the target of a redirect: of such
/// a URL no parameter value is shown, because nobody can look it up any more.
pub fn redact_job_error(error: &str, job_url: &str, can_edit: bool) -> String {
    // The HTTP client writes the URL in its normal form.
    let written = url::Url::parse(job_url).map(|u| u.to_string()).unwrap_or_default();
    let shown = redact_job_url(job_url, !can_edit);
    let mut rest = error.to_string();
    // First as a whole: a stored URL can hold characters that end one in text.
    if shown != job_url {
        for url in [written.as_str(), job_url] {
            if !url.is_empty() {
                rest = rest.replace(url, &shown);
            }
        }
        if let Some(query) = url::Url::parse(job_url).ok().and_then(|u| u.query().map(str::to_string)) {
            if !query.is_empty() {
                rest = rest.replace(&query, REDACTED_PLACEHOLDER);
            }
        }
    }

    let mut out = String::with_capacity(rest.len());
    let mut text = rest.as_str();
    while let Some(sep) = text.find("://") {
        let scheme_len = text[..sep]
            .bytes()
            .rev()
            .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
            .count();
        let start = sep - scheme_len;
        let len = text[start..]
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '<' | '>'))
            .unwrap_or(text.len() - start);
        // Punctuation of the sentence, not of the URL.
        let url = text[start..start + len].trim_end_matches([')', ']', '}', '.', ',', ';', ':', '\'', '`']);
        out.push_str(&text[..start]);
        if url == shown || (url.contains(REDACTED_PLACEHOLDER) && shown.starts_with(url)) {
            out.push_str(url);
        } else {
            let current = url == job_url || url == written;
            out.push_str(&redact_job_url(url, !(can_edit && current)));
        }
        text = &text[start + url.len().max(scheme_len + 3)..];
    }
    out.push_str(text);
    out
}

/// Hide every stored secret of `job` before it goes into an API response:
/// auth headers, secrets in the URL, and secrets in URLs that the last error
/// quotes. `can_edit` is whether the caller may change the job.
pub fn redact_job_for_response(job: &mut super::ScheduledJob, can_edit: bool) {
    redact_auth_headers(&mut job.auth_headers);
    if let Some(error) = job.last_run_error.as_mut() {
        *error = redact_job_error(error, &job.url, can_edit);
    }
    job.url = redact_job_url(&job.url, !can_edit);
}

/// [`merge_auth_headers`] for an update that may also change the job's URL.
///
/// Stored header values are bound to the origin they were entered for. When
/// `new_url`'s origin differs from `existing_url`'s and stored headers exist,
/// a request that would carry any stored value over (headers omitted, or a
/// redacted placeholder echoed back for a stored key) is rejected, so the
/// caller re-supplies the headers for the new destination or clears them.
/// Same-origin edits resolve exactly like [`merge_auth_headers`].
pub fn merge_auth_headers_for_url(
    incoming: Option<HashMap<String, String>>,
    existing: Option<&HashMap<String, String>>,
    existing_url: Option<&str>,
    new_url: &str,
) -> Result<Option<Option<HashMap<String, String>>>, AuthHeadersOriginChanged> {
    let stored = existing.filter(|h| !h.is_empty());
    let origin_changed = existing_url.is_some_and(|old| !same_url_origin(old, new_url));
    if let (Some(stored), true) = (stored, origin_changed) {
        let carries_stored = match incoming.as_ref() {
            None => true,
            Some(map) => map
                .iter()
                .any(|(k, v)| v == REDACTED_PLACEHOLDER && stored.contains_key(k)),
        };
        if carries_stored {
            return Err(AuthHeadersOriginChanged);
        }
    }
    Ok(merge_auth_headers(incoming, existing))
}

#[cfg(test)]
#[path = "secrets_origin_tests.rs"]
mod secrets_origin_tests;

#[cfg(test)]
#[path = "secrets_url_tests.rs"]
mod secrets_url_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn map(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn redact_masks_values_keeps_keys() {
        let mut headers = Some(map(&[("Authorization", "Bearer sekret"), ("X-Api", "abc123")]));
        redact_auth_headers(&mut headers);
        let h = headers.unwrap();
        assert_eq!(h["Authorization"], REDACTED_PLACEHOLDER);
        assert_eq!(h["X-Api"], REDACTED_PLACEHOLDER);
        assert_eq!(h.len(), 2, "keys are preserved");
    }

    #[test]
    fn redact_noop_when_no_headers() {
        let mut headers: Option<HashMap<String, String>> = None;
        redact_auth_headers(&mut headers);
        assert!(headers.is_none());
    }

    #[test]
    fn merge_none_preserves_stored() {
        // Request omitted headers entirely -> leave stored unchanged.
        assert_eq!(merge_auth_headers(None, Some(&map(&[("Authorization", "real")]))), None);
    }

    #[test]
    fn merge_placeholder_keeps_stored_secret() {
        let existing = map(&[("Authorization", "Bearer real-secret")]);
        let incoming = map(&[("Authorization", REDACTED_PLACEHOLDER)]);
        let merged = merge_auth_headers(Some(incoming), Some(&existing)).unwrap().unwrap();
        assert_eq!(merged["Authorization"], "Bearer real-secret", "secret preserved on round-trip");
    }

    #[test]
    fn merge_real_value_updates_and_drops_missing_keys() {
        let existing = map(&[("Authorization", "old"), ("X-Old", "gone")]);
        let incoming = map(&[("Authorization", "new-secret")]);
        let merged = merge_auth_headers(Some(incoming), Some(&existing)).unwrap().unwrap();
        assert_eq!(merged["Authorization"], "new-secret", "real value updates");
        assert!(!merged.contains_key("X-Old"), "key absent from request is dropped");
    }

    #[test]
    fn merge_empty_map_clears() {
        let existing = map(&[("Authorization", "real")]);
        let merged = merge_auth_headers(Some(HashMap::new()), Some(&existing)).unwrap().unwrap();
        assert!(merged.is_empty(), "empty map clears all headers");
    }

    #[test]
    fn merge_placeholder_for_unknown_key_is_dropped() {
        let incoming = map(&[("X-Ghost", REDACTED_PLACEHOLDER)]);
        let merged = merge_auth_headers(Some(incoming), None).unwrap().unwrap();
        assert!(merged.is_empty(), "masked value with no stored secret is dropped");
    }
}
