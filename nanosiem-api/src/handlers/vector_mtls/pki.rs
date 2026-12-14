// SPDX-License-Identifier: AGPL-3.0-or-later

//! Pure Rust PKI engine for Vector native (`:6000`) mutual-TLS client certificates.
//!
//! Security model (matches `scripts/lib/vector-native-pki.sh`):
//! - Each sender receives its own dedicated ECDSA P-256 CA anchor (`CA:TRUE, pathlen:0`,
//!   `KeyCertSign | CrlSign`, `EKU: clientAuth`, 10-year lifetime).
//! - Leaf certificates are signed with `CA:FALSE`, `DigitalSignature`, `EKU: clientAuth` only.
//! - Revoking sender X excludes only sender X's CA from the active bundle pushed to ingest nodes,
//!   leaving all other senders unaffected.
//! - Renewing sender X signs a fresh leaf certificate under the same per-sender CA for
//!   zero-downtime rollover (both old and new leaves validate until the old leaf expires).
//! - Client leaf private keys are wrapped in `Zeroizing<String>` while in flight, returned once
//!   to the caller, and NEVER stored or logged.
//! - Per-sender CA private keys are encrypted at rest via `EncryptionService` (AES-256-GCM JSON
//!   envelope bytes, registered in `nanosiem_core::crypto::rotation::TARGETS`).

use chrono::{DateTime, Duration, Timelike, Utc};
use nanosiem_core::crypto::{EncryptedData, EncryptionService};
use rand::RngCore;
use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, DistinguishedName,
    DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyIdMethod, KeyPair, KeyUsagePurpose,
    SerialNumber, PKCS_ECDSA_P256_SHA256,
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Default client leaf certificate lifetime in days.
pub const DEFAULT_VALIDITY_DAYS: u32 = 365;
/// Minimum allowed client leaf certificate lifetime in days.
pub const MIN_VALIDITY_DAYS: u32 = 1;
/// Maximum allowed client leaf certificate lifetime in days.
pub const MAX_VALIDITY_DAYS: u32 = 1095;
/// Per-sender CA anchor lifetime in days (10 years).
pub const SENDER_CA_VALIDITY_DAYS: i64 = 3650;
/// Maximum accepted CSR PEM size in bytes (32 KiB).
pub const MAX_CSR_PEM_BYTES: usize = 32 * 1024;
/// Maximum description length in characters.
pub const MAX_DESCRIPTION_LEN: usize = 500;
/// Threshold in days for flagging an active certificate as expiring soon.
pub const EXPIRING_SOON_DAYS: i64 = 30;
/// Default Vector native mTLS listener port.
pub const DEFAULT_VECTOR_NATIVE_PORT: u16 = 6000;

/// Mode used to issue or renew a client leaf certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertIssuanceMode {
    Generated,
    Csr,
}

impl CertIssuanceMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Generated => "generated",
            Self::Csr => "csr",
        }
    }
}

/// Errors returned by the pure Vector mTLS PKI engine. Never contains private key material.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PkiError {
    #[error("{0}")]
    InvalidInput(String),
    #[error("{0}")]
    Conflict(String),
    #[error("{0}")]
    Crypto(String),
}

/// Newly minted per-sender CA + signed client leaf certificate.
///
/// `Debug` intentionally redacts all private key fields.
pub struct MintedSenderCert {
    pub ca_cert_pem: String,
    pub ca_key_pem: Zeroizing<String>,
    pub leaf_cert_pem: String,
    pub client_key_pem: Option<Zeroizing<String>>,
    pub serial_hex: String,
    pub fingerprint_sha256: String,
    pub mode: CertIssuanceMode,
    pub not_before: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

impl std::fmt::Debug for MintedSenderCert {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MintedSenderCert")
            .field("serial_hex", &self.serial_hex)
            .field("fingerprint_sha256", &self.fingerprint_sha256)
            .field("mode", &self.mode)
            .field("not_before", &self.not_before)
            .field("expires_at", &self.expires_at)
            .field("ca_key_pem", &"<redacted>")
            .field(
                "client_key_pem",
                &self.client_key_pem.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

/// Newly signed renewal leaf certificate under an existing per-sender CA.
pub struct RenewedLeafCert {
    pub leaf_cert_pem: String,
    pub client_key_pem: Option<Zeroizing<String>>,
    pub serial_hex: String,
    pub fingerprint_sha256: String,
    pub mode: CertIssuanceMode,
    pub not_before: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

impl std::fmt::Debug for RenewedLeafCert {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RenewedLeafCert")
            .field("serial_hex", &self.serial_hex)
            .field("fingerprint_sha256", &self.fingerprint_sha256)
            .field("mode", &self.mode)
            .field("not_before", &self.not_before)
            .field("expires_at", &self.expires_at)
            .field(
                "client_key_pem",
                &self.client_key_pem.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

/// Validate a sender slug (`^[a-z0-9][a-z0-9._-]{0,62}$`).
pub fn validate_sender_name(raw: &str) -> Result<String, PkiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 63 {
        return Err(PkiError::InvalidInput(
            "Sender name must be 1-63 characters matching ^[a-z0-9][a-z0-9._-]{0,62}$".to_string(),
        ));
    }
    let bytes = trimmed.as_bytes();
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return Err(PkiError::InvalidInput(
            "Sender name must start with a lowercase letter or digit (^[a-z0-9][a-z0-9._-]{0,62}$)"
                .to_string(),
        ));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(PkiError::InvalidInput(
            "Sender name may only contain lowercase letters, digits, '.', '_', and '-'".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

/// Validate an optional log source slug used in `vector.toml` (`^[a-z0-9][a-z0-9._-]{0,62}$`).
pub fn validate_source_slug(raw: Option<&str>) -> Result<Option<String>, PkiError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    validate_sender_name(trimmed)
        .map(Some)
        .map_err(|_| {
            PkiError::InvalidInput(
                "source_slug must be 1-63 characters matching ^[a-z0-9][a-z0-9._-]{0,62}$"
                    .to_string(),
            )
        })
}

/// Validate an optional description string.
pub fn validate_description(raw: Option<&str>) -> Result<String, PkiError> {
    let trimmed = raw.unwrap_or("").trim();
    if trimmed.chars().count() > MAX_DESCRIPTION_LEN {
        return Err(PkiError::InvalidInput(format!(
            "description must be at most {MAX_DESCRIPTION_LEN} characters"
        )));
    }
    Ok(trimmed.to_string())
}

/// Validate certificate validity days (`1..=1095`, default `365`).
pub fn validate_validity_days(raw: Option<u32>) -> Result<u32, PkiError> {
    let days = raw.unwrap_or(DEFAULT_VALIDITY_DAYS);
    if !(MIN_VALIDITY_DAYS..=MAX_VALIDITY_DAYS).contains(&days) {
        return Err(PkiError::InvalidInput(format!(
            "validity_days must be between {MIN_VALIDITY_DAYS} and {MAX_VALIDITY_DAYS}"
        )));
    }
    Ok(days)
}

fn to_time_offset(dt: DateTime<Utc>) -> Result<::time::OffsetDateTime, PkiError> {
    ::time::OffsetDateTime::from_unix_timestamp(dt.timestamp())
        .map_err(|_| PkiError::Crypto("invalid certificate timestamp".to_string()))
}

fn random_positive_serial() -> SerialNumber {
    let mut bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut bytes);
    // Keep top bit 0 so ASN.1 INTEGER is strictly positive with fixed 16-byte width,
    // and ensure top byte is non-zero so DER canonical encoding preserves full length.
    bytes[0] &= 0x7f;
    if bytes[0] == 0 {
        bytes[0] = 0x01;
    }
    SerialNumber::from_slice(&bytes)
}

fn cert_serial_and_fingerprint(cert_der: &[u8]) -> Result<(String, String), PkiError> {
    let (_, parsed) = x509_parser::parse_x509_certificate(cert_der)
        .map_err(|_| PkiError::Crypto("failed to inspect generated X.509 certificate".to_string()))?;
    let serial_hex = hex::encode_upper(parsed.tbs_certificate.raw_serial());
    let fingerprint_sha256 = hex::encode(Sha256::digest(cert_der));
    Ok((serial_hex, fingerprint_sha256))
}

/// Skip ASCII whitespace and `#`-prefixed comment lines around a PEM block.
fn skip_ws_and_comments(mut input: &[u8]) -> &[u8] {
    loop {
        while let Some((&b, rest)) = input.split_first() {
            if b.is_ascii_whitespace() {
                input = rest;
            } else {
                break;
            }
        }
        if input.starts_with(b"#") {
            match input.iter().position(|&b| b == b'\n') {
                Some(idx) => input = &input[idx + 1..],
                None => return &[],
            }
        } else {
            return input;
        }
    }
}

/// Strictly parse, verify signature, and policy-check a client-supplied PEM CSR.
///
/// Rejects:
/// - oversized CSRs (> 32 KiB)
/// - private keys accidentally pasted into the CSR field
/// - multiple PEM blocks or trailing garbage
/// - invalid CSR signatures
/// - CSRs requesting CA privileges (`BasicConstraints CA:TRUE`, `KeyCertSign`, `CrlSign`)
/// - CSRs requesting `serverAuth` or `anyExtendedKeyUsage`
/// - weak RSA keys (< 2048 bits)
pub fn parse_and_validate_csr(csr_pem: &str) -> Result<CertificateSigningRequestParams, PkiError> {
    if csr_pem.len() > MAX_CSR_PEM_BYTES {
        return Err(PkiError::InvalidInput(format!(
            "csr_pem exceeds maximum size of {MAX_CSR_PEM_BYTES} bytes"
        )));
    }
    if csr_pem.to_ascii_uppercase().contains("PRIVATE KEY") {
        return Err(PkiError::InvalidInput(
            "csr_pem contains a private key; submit only the public certificate signing request"
                .to_string(),
        ));
    }

    let trimmed_bytes = skip_ws_and_comments(csr_pem.as_bytes());
    if trimmed_bytes.is_empty() || !trimmed_bytes.starts_with(b"-----BEGIN ") {
        return Err(PkiError::InvalidInput(
            "csr_pem must be a valid PEM-encoded CERTIFICATE REQUEST".to_string(),
        ));
    }
    let (rem, pem) = x509_parser::pem::parse_x509_pem(trimmed_bytes).map_err(|_| {
        PkiError::InvalidInput("csr_pem could not be parsed as a PEM block".to_string())
    })?;
    if !skip_ws_and_comments(rem).is_empty() {
        return Err(PkiError::InvalidInput(
            "csr_pem must contain exactly one PEM CERTIFICATE REQUEST block".to_string(),
        ));
    }
    if pem.label != "CERTIFICATE REQUEST" && pem.label != "NEW CERTIFICATE REQUEST" {
        return Err(PkiError::InvalidInput(format!(
            "csr_pem has PEM label '{}'; expected CERTIFICATE REQUEST",
            pem.label
        )));
    }

    use x509_parser::prelude::FromDer;
    let (der_rem, x509_csr) =
        x509_parser::certification_request::X509CertificationRequest::from_der(&pem.contents)
            .map_err(|_| {
                PkiError::InvalidInput("csr_pem is not a valid PKCS#10 DER CSR".to_string())
            })?;
    if !der_rem.is_empty() {
        return Err(PkiError::InvalidInput(
            "csr_pem contains trailing bytes after PKCS#10 CSR".to_string(),
        ));
    }

    // Cryptographically verify the CSR proof-of-possession signature.
    x509_csr.verify_signature().map_err(|_| {
        PkiError::InvalidInput("CSR signature verification failed".to_string())
    })?;

    // Reject weak RSA keys (< 2048 bits).
    if let Ok(x509_parser::public_key::PublicKey::RSA(rsa)) =
        x509_csr.certification_request_info.subject_pki.parsed()
    {
        if rsa.key_size() < 2048 {
            return Err(PkiError::InvalidInput(
                "CSR RSA public key must be at least 2048 bits".to_string(),
            ));
        }
    }

    // Explicitly reject any CSR attempting privilege escalation (CA / keyCertSign / serverAuth).
    if let Some(exts) = x509_csr.requested_extensions() {
        for ext in exts {
            match ext {
                x509_parser::extensions::ParsedExtension::BasicConstraints(bc) if bc.ca => {
                    return Err(PkiError::InvalidInput(
                        "CSR must not request CA privileges (BasicConstraints CA:TRUE is forbidden)"
                            .to_string(),
                    ));
                }
                x509_parser::extensions::ParsedExtension::KeyUsage(ku)
                    if ku.key_cert_sign() || ku.crl_sign() =>
                {
                    return Err(PkiError::InvalidInput(
                        "CSR must not request CA key usages (keyCertSign / cRLSign are forbidden)"
                            .to_string(),
                    ));
                }
                x509_parser::extensions::ParsedExtension::ExtendedKeyUsage(eku)
                    if eku.server_auth || eku.any =>
                {
                    return Err(PkiError::InvalidInput(
                        "CSR must not request serverAuth or anyExtendedKeyUsage".to_string(),
                    ));
                }
                _ => {}
            }
        }
    }

    // Also parse via rcgen so proof-of-possession and supported algorithm checks match signing.
    let csr_der = rustls_pki_types::CertificateSigningRequestDer::from(pem.contents);
    let parsed = CertificateSigningRequestParams::from_der(&csr_der).map_err(|e| {
        PkiError::InvalidInput(format!("CSR rejected by signing engine: {e}"))
    })?;

    // Defense-in-depth double check on rcgen-parsed extensions as well.
    if matches!(parsed.params.is_ca, IsCa::Ca(_)) {
        return Err(PkiError::InvalidInput(
            "CSR must not request CA privileges".to_string(),
        ));
    }

    Ok(parsed)
}

fn build_client_leaf_params(
    name: &str,
    now: DateTime<Utc>,
    validity_days: u32,
) -> Result<(CertificateParams, DateTime<Utc>, DateTime<Utc>), PkiError> {
    let now_secs = now
        .with_nanosecond(0)
        .unwrap_or(now);
    let not_before = now_secs - Duration::minutes(5);
    let expires_at = now_secs + Duration::days(i64::from(validity_days));

    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::OrganizationName, "nano vector-native sender");
    dn.push(DnType::CommonName, name);
    params.distinguished_name = dn;
    params.subject_alt_names = Vec::new();
    params.not_before = to_time_offset(not_before)?;
    params.not_after = to_time_offset(expires_at)?;
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    params.use_authority_key_identifier_extension = true;
    params.key_identifier_method = KeyIdMethod::Sha256;
    params.serial_number = Some(random_positive_serial());

    Ok((params, not_before, expires_at))
}

fn sign_leaf_with_issuer(
    name: &str,
    issuer: &Issuer<'_, impl rcgen::SigningKey>,
    validity_days: u32,
    csr_pem: Option<&str>,
    now: DateTime<Utc>,
) -> Result<RenewedLeafCert, PkiError> {
    let (leaf_params, not_before, expires_at) = build_client_leaf_params(name, now, validity_days)?;
    let trimmed_csr = csr_pem.map(str::trim).filter(|s| !s.is_empty());

    let (leaf_cert, client_key_pem, mode) = if let Some(csr) = trimmed_csr {
        let mut csr_params = parse_and_validate_csr(csr)?;
        // Unconditionally override ALL CSR parameters (CN, extensions, validity, IsCa, EKU, SANs)
        // so the sender can never smuggle extra SANs, lifetimes, or extensions.
        csr_params.params = leaf_params;
        let cert = csr_params
            .signed_by(issuer)
            .map_err(|e| PkiError::Crypto(format!("failed to sign CSR: {e}")))?;
        (cert, None, CertIssuanceMode::Csr)
    } else {
        let client_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .map_err(|e| PkiError::Crypto(format!("failed to generate client ECDSA P-256 keypair: {e}")))?;
        let cert = leaf_params
            .signed_by(&client_key, issuer)
            .map_err(|e| PkiError::Crypto(format!("failed to sign client leaf certificate: {e}")))?;
        let key_pem = Zeroizing::new(client_key.serialize_pem());
        (cert, Some(key_pem), CertIssuanceMode::Generated)
    };

    let (serial_hex, fingerprint_sha256) = cert_serial_and_fingerprint(leaf_cert.der().as_ref())?;
    Ok(RenewedLeafCert {
        leaf_cert_pem: leaf_cert.pem(),
        client_key_pem,
        serial_hex,
        fingerprint_sha256,
        mode,
        not_before,
        expires_at,
    })
}

/// Mint a brand-new per-sender ECDSA P-256 CA and signed client leaf certificate.
pub fn mint_sender_cert(
    name: &str,
    validity_days: u32,
    csr_pem: Option<&str>,
    now: DateTime<Utc>,
) -> Result<MintedSenderCert, PkiError> {
    let name = validate_sender_name(name)?;
    let validity_days = validate_validity_days(Some(validity_days))?;

    // Validate CSR BEFORE doing CA key generation so bad input fails fast.
    if let Some(csr) = csr_pem.map(str::trim).filter(|s| !s.is_empty()) {
        let _ = parse_and_validate_csr(csr)?;
    }

    let now_secs = now.with_nanosecond(0).unwrap_or(now);
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
        .map_err(|e| PkiError::Crypto(format!("failed to generate sender CA ECDSA P-256 keypair: {e}")))?;

    let mut ca_params = CertificateParams::default();
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::OrganizationName, "nano");
    ca_dn.push(DnType::CommonName, format!("nano-vector-client-ca:{name}"));
    ca_params.distinguished_name = ca_dn;
    ca_params.not_before = to_time_offset(now_secs - Duration::minutes(5))?;
    ca_params.not_after = to_time_offset(now_secs + Duration::days(SENDER_CA_VALIDITY_DAYS))?;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    ca_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    ca_params.key_identifier_method = KeyIdMethod::Sha256;
    ca_params.serial_number = Some(random_positive_serial());

    let ca_cert = ca_params
        .self_signed(&ca_key)
        .map_err(|e| PkiError::Crypto(format!("failed to self-sign per-sender CA: {e}")))?;
    let issuer = Issuer::from_params(&ca_params, &ca_key);

    let leaf = sign_leaf_with_issuer(&name, &issuer, validity_days, csr_pem, now)?;
    let ca_key_pem = Zeroizing::new(ca_key.serialize_pem());

    Ok(MintedSenderCert {
        ca_cert_pem: ca_cert.pem(),
        ca_key_pem,
        leaf_cert_pem: leaf.leaf_cert_pem,
        client_key_pem: leaf.client_key_pem,
        serial_hex: leaf.serial_hex,
        fingerprint_sha256: leaf.fingerprint_sha256,
        mode: leaf.mode,
        not_before: leaf.not_before,
        expires_at: leaf.expires_at,
    })
}

/// Renew an existing active sender's leaf certificate under its SAME per-sender CA
/// (zero-downtime rollover: the old leaf remains trusted until expiry while the new leaf deploys).
pub fn renew_sender_cert(
    name: &str,
    ca_cert_pem: &str,
    ca_key_pem: &str,
    validity_days: u32,
    csr_pem: Option<&str>,
    now: DateTime<Utc>,
) -> Result<RenewedLeafCert, PkiError> {
    let name = validate_sender_name(name)?;
    let validity_days = validate_validity_days(Some(validity_days))?;

    // Ensure the per-sender CA certificate itself is still valid before signing under it.
    let (_, ca_pem_obj) = x509_parser::pem::parse_x509_pem(ca_cert_pem.as_bytes())
        .map_err(|_| PkiError::Crypto("stored per-sender CA certificate is invalid PEM".to_string()))?;
    let (_, ca_x509) = x509_parser::parse_x509_certificate(&ca_pem_obj.contents)
        .map_err(|_| PkiError::Crypto("stored per-sender CA certificate is invalid DER".to_string()))?;
    if ca_x509.validity().not_after.timestamp() <= now.timestamp() {
        return Err(PkiError::Conflict(
            "This sender's per-sender CA anchor has expired; revoke it and mint a new sender certificate"
                .to_string(),
        ));
    }

    let ca_key = KeyPair::from_pem(ca_key_pem)
        .map_err(|_| PkiError::Crypto("failed to parse decrypted per-sender CA private key".to_string()))?;
    let issuer = Issuer::from_ca_cert_pem(ca_cert_pem, ca_key)
        .map_err(|_| PkiError::Crypto("failed to reconstruct per-sender CA issuer".to_string()))?;

    sign_leaf_with_issuer(&name, &issuer, validity_days, csr_pem, now)
}

/// Encrypt a per-sender CA private key PEM using a specific `EncryptionService` (JSON envelope bytes).
pub fn seal_ca_key_with(enc: &EncryptionService, ca_key_pem: &str) -> Result<Vec<u8>, PkiError> {
    enc.encrypt(ca_key_pem.as_bytes())
        .and_then(|e| e.to_json_bytes())
        .map_err(|e| PkiError::Crypto(format!("failed to encrypt sender CA private key: {e}")))
}

/// Decrypt a per-sender CA private key PEM using a specific `EncryptionService`.
/// Errors never carry private key material.
pub fn open_ca_key_with(
    enc: &EncryptionService,
    ca_key_enc: &[u8],
) -> Result<Zeroizing<String>, PkiError> {
    let env = EncryptedData::from_json_bytes(ca_key_enc)
        .map_err(|e| PkiError::Crypto(format!("invalid encrypted CA key envelope: {e}")))?;
    let plain = Zeroizing::new(
        enc.decrypt(&env)
            .map_err(|e| PkiError::Crypto(format!("failed to decrypt sender CA private key: {e}")))?,
    );
    std::str::from_utf8(&plain)
        .map(|s| Zeroizing::new(s.to_owned()))
        .map_err(|_| PkiError::Crypto("decrypted sender CA private key is not UTF-8".to_string()))
}

/// Encrypt a per-sender CA private key PEM with the process-wide `NANOSIEM_ENCRYPTION_KEY` ring.
pub fn seal_ca_key(ca_key_pem: &str) -> Result<Vec<u8>, PkiError> {
    let ring = EncryptionService::process_ring()
        .map_err(|e| PkiError::Crypto(format!("encryption key ring unavailable: {e}")))?;
    seal_ca_key_with(&ring, ca_key_pem)
}

/// Decrypt a per-sender CA private key PEM with the process-wide `NANOSIEM_ENCRYPTION_KEY` ring.
pub fn open_ca_key(ca_key_enc: &[u8]) -> Result<Zeroizing<String>, PkiError> {
    let ring = EncryptionService::process_ring()
        .map_err(|e| PkiError::Crypto(format!("encryption key ring unavailable: {e}")))?;
    open_ca_key_with(&ring, ca_key_enc)
}

/// Build a ready-to-paste `vector.toml` sink configuration for a Vector native (`:6000`) sender.
pub fn build_vector_toml(
    hostname: &str,
    port: u16,
    name: &str,
    source_slug: Option<&str>,
) -> String {
    let clean_host = sanitize_toml_host(hostname);
    let address = format_host_port(&clean_host, port);
    let crt_file = format!("/etc/nano/{name}.crt");
    let key_file = format!("/etc/nano/{name}.key");
    let ca_file = "/etc/nano/ca.crt";

    if let Some(slug) = source_slug.map(str::trim).filter(|s| !s.is_empty()) {
        let safe_id: String = slug
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' })
            .collect();
        let safe_id = if safe_id.is_empty() {
            "source".to_string()
        } else {
            safe_id
        };
        format!(
            "[transforms.tag_{safe_id}]\n\
             type = \"remap\"\n\
             inputs = [\"your_input\"]\n\
             source = '''\n\
             .\"metadata.log_source\" = \"{slug}\"\n\
             '''\n\
             \n\
             [sinks.nano_vector]\n\
             type = \"vector\"\n\
             inputs = [\"tag_{safe_id}\"]\n\
             address = \"{address}\"\n\
             version = \"2\"\n\
             tls.enabled = true\n\
             tls.ca_file = \"{ca_file}\"\n\
             tls.crt_file = \"{crt_file}\"\n\
             tls.key_file = \"{key_file}\"\n"
        )
    } else {
        format!(
            "[sinks.nano_vector]\n\
             type = \"vector\"\n\
             inputs = [\"your_input\"]\n\
             address = \"{address}\"\n\
             version = \"2\"\n\
             tls.enabled = true\n\
             tls.ca_file = \"{ca_file}\"\n\
             tls.crt_file = \"{crt_file}\"\n\
             tls.key_file = \"{key_file}\"\n"
        )
    }
}

fn sanitize_toml_host(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'))
        .collect();
    if cleaned.is_empty() || cleaned == "0.0.0.0" || cleaned == "::" {
        "nano.local".to_string()
    } else {
        cleaned
    }
}

fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Concatenate all active per-sender CA certificates into a single PEM bundle.
/// Revoked sender CAs are excluded.
pub fn assemble_active_ca_bundle(active_ca_pems: &[String]) -> String {
    let mut out = String::new();
    for pem in active_ca_pems {
        let trimmed = pem.trim();
        if trimmed.is_empty() {
            continue;
        }
        out.push_str(trimmed);
        out.push('\n');
    }
    out
}

/// Extract port from a listener address like `0.0.0.0:6000` or `[::]:16000`.
pub fn parse_listen_port(listen_addr: Option<&str>) -> u16 {
    listen_addr
        .and_then(|s| s.trim().parse::<std::net::SocketAddr>().ok())
        .map(|addr| addr.port())
        .unwrap_or(DEFAULT_VECTOR_NATIVE_PORT)
}
