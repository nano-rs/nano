// SPDX-License-Identifier: AGPL-3.0-or-later

//! Azure Event Hubs & Blob Storage endpoint validation (NAN-3764 / NAN-4914).
//!
//! Shared between cloud-credential validation (`credentials::types`) and the
//! Azure Event Hubs source-configuration validator (`nanosiem-parsers`).

/// Event Hubs namespace DNS suffixes of the Azure clouds (public, China,
/// US Government, legacy Germany).
pub const EVENT_HUBS_SUFFIXES: &[&str] = &[
    "servicebus.windows.net",
    "servicebus.chinacloudapi.cn",
    "servicebus.usgovcloudapi.net",
    "servicebus.cloudapi.de",
];

/// Blob Storage endpoint DNS suffixes of the same clouds.
pub const BLOB_SUFFIXES: &[&str] = &[
    "blob.core.windows.net",
    "blob.core.chinacloudapi.cn",
    "blob.core.usgovcloudapi.net",
    "blob.core.cloudapi.de",
];

/// Admin allowlist for Azure endpoints outside the public cloud suffixes
/// (Azure Stack Hub, a custom private DNS zone, the local Event Hubs
/// emulator): comma-separated exact hosts or `.suffix` entries. Read from the
/// deployment environment only, never from a request.
pub const AZURE_ENDPOINT_ALLOWLIST_ENV: &str = "NANO_AZURE_ENDPOINT_ALLOWLIST";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AzureService {
    EventHubs,
    Blob,
}

/// Whether Vector may be pointed at `host` for `service`.
///
/// The host must sit under a recognized Azure cloud suffix for the service,
/// or match the admin allowlist. That is the whole SSRF boundary here:
/// Vector, not nano, resolves and dials these hosts, so nano cannot pin the
/// resolution; it can only refuse every name it does not trust. Names under
/// Azure's own zones cannot be pointed at an attacker or an internal service
/// by a tenant (Azure owns the DNS; a Private Link name resolving to a
/// private address is the customer's legitimate private endpoint), and IP
/// literals, single-label and other names are refused unless an
/// administrator allowlisted them.
pub fn azure_host_allowed(host: &str, service: AzureService, allowlist: Option<&str>) -> bool {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return false;
    }
    let allowlisted = allowlist
        .unwrap_or_default()
        .split(',')
        .map(|e| e.trim().to_ascii_lowercase())
        .filter(|e| !e.is_empty())
        .any(|entry| match entry.strip_prefix('.') {
            Some(sfx) => host.ends_with(&format!(".{sfx}")),
            None => host == entry,
        });
    if allowlisted {
        return true;
    }
    // An IP literal (v4, or v6 in brackets) never matches a cloud suffix.
    if host.parse::<std::net::IpAddr>().is_ok() || host.starts_with('[') {
        return false;
    }
    let suffixes = match service {
        AzureService::EventHubs => EVENT_HUBS_SUFFIXES,
        AzureService::Blob => BLOB_SUFFIXES,
    };
    let label_ok = |l: &str| {
        !l.is_empty()
            && l.len() <= 63
            && l.bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
    };
    suffixes.iter().any(|sfx| {
        host.strip_suffix(sfx)
            .and_then(|rest| rest.strip_suffix('.'))
            .is_some_and(|account| account.split('.').all(label_ok))
    })
}

pub fn allowlist_env() -> Option<String> {
    std::env::var(AZURE_ENDPOINT_ALLOWLIST_ENV).ok()
}

/// Host of a connection-string endpoint value (`sb://host/`,
/// `https://host;`, a bare host).
fn endpoint_host(value: &str) -> Option<String> {
    let v = value.trim();
    let parsed = if v.contains("://") {
        url::Url::parse(v).ok()?
    } else {
        url::Url::parse(&format!("https://{v}")).ok()?
    };
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return None;
    }
    parsed.host_str().map(|h| h.to_ascii_lowercase())
}

/// Check every endpoint a connection string would make Vector dial.
/// Event Hubs: `Endpoint` (required). Storage: `BlobEndpoint`, or the host
/// derived from `AccountName` + `EndpointSuffix` (default public cloud);
/// queue/table/file endpoints are refused (the checkpoint store uses Blob
/// only). `UseDevelopmentEmulator` (and Azurite's `UseDevelopmentStorage`)
/// needs its endpoint host on the admin allowlist like any other name.
pub fn check_connection_string(
    conn_str: &str,
    service: AzureService,
    allowlist: Option<&str>,
) -> Result<(), String> {
    let mut fields: Vec<(String, String)> = Vec::new();
    for part in conn_str.split(';').map(str::trim).filter(|p| !p.is_empty()) {
        let (k, v) = part
            .split_once('=')
            .ok_or_else(|| "connection string has a malformed part".to_string())?;
        let name = k.trim().to_ascii_lowercase();
        // Readers disagree on which copy of a repeated key wins, so the one
        // checked here could differ from the one that is dialed.
        if fields.iter().any(|(n, _)| *n == name) {
            return Err(format!("connection string has more than one `{}`", k.trim()));
        }
        fields.push((name, v.trim().to_string()));
    }
    let get = |k: &str| fields.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
    let refuse = |what: &str, host: &str| {
        Err(format!(
            "{what} host `{host}` is not an Azure endpoint (allowed: *.{}); an administrator can allow other hosts with {AZURE_ENDPOINT_ALLOWLIST_ENV}",
            match service {
                AzureService::EventHubs => EVENT_HUBS_SUFFIXES.join(", *."),
                AzureService::Blob => BLOB_SUFFIXES.join(", *."),
            }
        ))
    };
    if get("usedevelopmentstorage").is_some_and(|v| v.eq_ignore_ascii_case("true")) {
        return Err(
            "UseDevelopmentStorage connection strings are refused; give the BlobEndpoint explicitly"
                .into(),
        );
    }
    match service {
        AzureService::EventHubs => {
            let endpoint = get("endpoint")
                .ok_or_else(|| "Event Hubs connection string has no Endpoint".to_string())?;
            let host = endpoint_host(endpoint)
                .ok_or_else(|| "Event Hubs connection string Endpoint is not a host".to_string())?;
            if !azure_host_allowed(&host, service, allowlist) {
                return refuse("Event Hubs Endpoint", &host);
            }
        }
        AzureService::Blob => {
            for other in ["queueendpoint", "tableendpoint", "fileendpoint"] {
                if get(other).is_some() {
                    return Err(format!(
                        "storage connection string must not carry {other}; the checkpoint store uses Blob only"
                    ));
                }
            }
            let host = match get("blobendpoint") {
                Some(endpoint) => {
                    endpoint_host(endpoint).ok_or_else(|| "BlobEndpoint is not a host".to_string())?
                }
                None => {
                    let account = get("accountname").ok_or_else(|| {
                        "storage connection string needs AccountName or BlobEndpoint".to_string()
                    })?;
                    let suffix = get("endpointsuffix").unwrap_or("core.windows.net");
                    format!(
                        "{}.blob.{}",
                        account.to_ascii_lowercase(),
                        suffix.to_ascii_lowercase()
                    )
                }
            };
            if !azure_host_allowed(&host, service, allowlist) {
                return refuse("Blob checkpoint store", &host);
            }
        }
    }
    Ok(())
}

/// Credential-time check of an `azure_event_hubs` payload's connection
/// strings (used by the credentials API at create and rotate).
pub fn check_credential_endpoints(credentials: &serde_json::Value) -> Result<(), String> {
    let allow = allowlist_env();
    if let Some(cs) = str_field(Some(credentials), "connection_string") {
        check_connection_string(cs, AzureService::EventHubs, allow.as_deref())?;
    }
    if let Some(cs) = str_field(Some(credentials), "checkpoint_connection_string") {
        check_connection_string(cs, AzureService::Blob, allow.as_deref())?;
    }
    Ok(())
}

fn str_field<'a>(value: Option<&'a serde_json::Value>, key: &str) -> Option<&'a str> {
    value
        .and_then(|v| v.get(key))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|v| !v.is_empty())
}
