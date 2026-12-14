//! Client side of nanostore's internal TLS / mTLS (Round 3 a6-5, Wave 6B).
//!
//! Every HTTP client that calls a nanostore node (ingest, `/internal/*`, the multi-VM search RPC)
//! starts from [`nanostore_client_builder`], which trusts `NANO_INTERNAL_TLS_CA_FILE` and presents
//! the client certificate in `NANO_INTERNAL_TLS_CLIENT_CERT_FILE` /
//! `NANO_INTERNAL_TLS_CLIENT_KEY_FILE` when set. These are the same variables nanostore's own
//! clients read (`nano_spool::internal_tls`); this crate does not depend on nanostore, so the
//! PEM handling is repeated here for this crate's reqwest.

use std::path::PathBuf;

pub const INTERNAL_TLS_CA_FILE_ENV: &str = "NANO_INTERNAL_TLS_CA_FILE";
pub const INTERNAL_TLS_CLIENT_CERT_FILE_ENV: &str = "NANO_INTERNAL_TLS_CLIENT_CERT_FILE";
pub const INTERNAL_TLS_CLIENT_KEY_FILE_ENV: &str = "NANO_INTERNAL_TLS_CLIENT_KEY_FILE";

fn env_path(name: &str) -> Option<PathBuf> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

fn read_nonempty(path: &PathBuf, what: &str) -> Result<Vec<u8>, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("read {what} {}: {e}", path.display()))?;
    if bytes.is_empty() {
        return Err(format!("{what} {} is empty", path.display()));
    }
    Ok(bytes)
}

/// Add the internal CA and client identity from the environment to `builder`.
pub fn apply_internal_tls(mut builder: reqwest::ClientBuilder) -> Result<reqwest::ClientBuilder, String> {
    if let Some(ca) = env_path(INTERNAL_TLS_CA_FILE_ENV) {
        let pem = read_nonempty(&ca, "internal TLS CA file")?;
        let certs = reqwest::Certificate::from_pem_bundle(&pem)
            .map_err(|e| format!("parse internal TLS CA file {}: {e}", ca.display()))?;
        if certs.is_empty() {
            return Err(format!("internal TLS CA file {} has no certificate", ca.display()));
        }
        for c in certs {
            builder = builder.add_root_certificate(c);
        }
    }
    match (
        env_path(INTERNAL_TLS_CLIENT_CERT_FILE_ENV),
        env_path(INTERNAL_TLS_CLIENT_KEY_FILE_ENV),
    ) {
        (Some(cert), Some(key)) => {
            let mut pem = read_nonempty(&cert, "internal TLS client certificate")?;
            pem.push(b'\n');
            pem.extend_from_slice(&read_nonempty(&key, "internal TLS client key")?);
            let id = reqwest::Identity::from_pem(&pem)
                .map_err(|e| format!("load internal TLS client certificate and key: {e}"))?;
            builder = builder.identity(id);
        }
        (None, None) => {}
        _ => {
            return Err(format!(
                "both {INTERNAL_TLS_CLIENT_CERT_FILE_ENV} and {INTERNAL_TLS_CLIENT_KEY_FILE_ENV} must be set for an mTLS client identity"
            ))
        }
    }
    Ok(builder)
}

/// A reqwest builder for calls to nanostore nodes. A bad TLS file is logged and the builder
/// falls back to the default trust store, so the call fails at the TLS handshake instead of
/// silently skipping TLS (an `https://` URL is never downgraded).
pub fn nanostore_client_builder() -> reqwest::ClientBuilder {
    match apply_internal_tls(reqwest::Client::builder()) {
        Ok(b) => b,
        Err(err) => {
            tracing::error!(error = %err, "internal TLS client settings are invalid; nanostore calls will not present them");
            reqwest::Client::builder()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn half_an_identity_is_refused() {
        // Process env: only this test in the module touches these variables.
        std::env::set_var(INTERNAL_TLS_CLIENT_CERT_FILE_ENV, "/nonexistent/cert.pem");
        std::env::remove_var(INTERNAL_TLS_CLIENT_KEY_FILE_ENV);
        let err = apply_internal_tls(reqwest::Client::builder()).err().unwrap_or_default();
        std::env::remove_var(INTERNAL_TLS_CLIENT_CERT_FILE_ENV);
        assert!(err.contains("must be set"), "{err}");
    }
}
