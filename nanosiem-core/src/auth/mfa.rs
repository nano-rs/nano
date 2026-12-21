// SPDX-License-Identifier: AGPL-3.0-or-later

//! TOTP Multi-Factor Authentication Service
//!
//! Provides TOTP (RFC 6238) enrollment, verification, and backup code management.
//! Uses Google Authenticator-compatible settings (SHA1, 6 digits, 30s step).

use base64::Engine;
use thiserror::Error;
use totp_rs::{Algorithm, Builder, Secret, Totp};

use crate::crypto::{CryptoError, EncryptedData, EncryptionService};

/// MFA-related errors
#[derive(Debug, Error)]
pub enum MfaError {
    #[error("TOTP generation failed: {0}")]
    TotpError(String),
    #[error("Invalid TOTP code")]
    InvalidCode,
    #[error("MFA is not enabled for this user")]
    NotEnabled,
    #[error("MFA is already enabled for this user")]
    AlreadyEnabled,
    #[error("No pending TOTP secret found — start setup first")]
    NoPendingSecret,
    #[error("Invalid backup code")]
    InvalidBackupCode,
    #[error("No backup codes remaining")]
    NoBackupCodes,
    #[error("Encryption error: {0}")]
    EncryptionError(String),
    #[error("Invalid or expired MFA challenge")]
    InvalidChallenge,
    #[error("OIDC users cannot configure MFA (managed by identity provider)")]
    OidcUserNotAllowed,
    #[error("Password verification failed")]
    PasswordVerificationFailed,
}

impl From<CryptoError> for MfaError {
    fn from(err: CryptoError) -> Self {
        MfaError::EncryptionError(err.to_string())
    }
}

/// The one TOTP shape nano issues and verifies: SHA-1, 6 digits, ±1 step of
/// skew (30 s tolerance), 30 s steps, issuer "nano". Google Authenticator
/// compatible. `build()` enforces RFC 6238 (128+ bit secret, 6-8 digits), the
/// same checks totp-rs 5's `TOTP::new` made.
fn build_totp(secret: Secret, email: &str) -> Result<Totp, MfaError> {
    Builder::new()
        .with_algorithm(Algorithm::SHA1)
        .with_digits(6)
        .with_skew(1)
        .with_step_duration(30)
        .with_secret(secret)
        .with_issuer(Some("nano"))
        .with_account_name(email)
        .build()
        .map_err(|e| MfaError::TotpError(e.to_string()))
}

/// Generate a new TOTP secret and return the TOTP object + base32 secret
pub fn generate_totp_secret(email: &str) -> Result<(Totp, String), MfaError> {
    let secret = Secret::generate();
    // Unpadded RFC 4648 base32, the same text totp-rs 5 stored.
    let secret_base32 = secret.to_base32();
    let totp = build_totp(secret, email)?;
    Ok((totp, secret_base32))
}

/// Generate a QR code as a base64-encoded PNG from a TOTP object
pub fn generate_qr_code(totp: &Totp) -> Result<String, MfaError> {
    totp.to_qr_base64()
        .map_err(|e| MfaError::TotpError(e.to_string()))
}

/// Reconstruct a TOTP from a base32 secret for verification
pub fn totp_from_secret(secret_base32: &str, email: &str) -> Result<Totp, MfaError> {
    let secret = Secret::try_from_base32(secret_base32)
        .map_err(|e| MfaError::TotpError(e.to_string()))?;
    build_totp(secret, email)
}

/// Verify a TOTP code against a base32 secret and return the matched 30-second
/// RFC 6238 time step (`Some(step)`) when valid, or `None` when invalid.
///
/// Callers enforcing RFC 6238 replay prevention MUST atomically persist and
/// monotonically advance `users.last_totp_step` with the returned step.
pub fn verify_totp_step(
    secret_base32: &str,
    email: &str,
    code: &str,
) -> Result<Option<i64>, MfaError> {
    let totp = totp_from_secret(secret_base32, email)?;
    Ok(totp
        .check_current(code)
        .and_then(|step| i64::try_from(step).ok()))
}

/// Deterministic variant of [`verify_totp_step`] evaluated at an explicit Unix
/// timestamp (in seconds), returning the matched 30-second time step.
pub fn verify_totp_step_at(
    secret_base32: &str,
    email: &str,
    code: &str,
    unix_secs: u64,
) -> Result<Option<i64>, MfaError> {
    let totp = totp_from_secret(secret_base32, email)?;
    Ok(totp
        .check(code, unix_secs)
        .and_then(|step| i64::try_from(step).ok()))
}

/// Returns `true` when `candidate_step` strictly advances `last_totp_step`
/// (mirroring `WHERE last_totp_step IS NULL OR last_totp_step < $1`).
pub fn is_fresh_totp_step(last_totp_step: Option<i64>, candidate_step: i64) -> bool {
    last_totp_step.is_none_or(|prev| prev < candidate_step)
}

/// Verify a TOTP code against a base32 secret
pub fn verify_totp(secret_base32: &str, email: &str, code: &str) -> Result<bool, MfaError> {
    Ok(verify_totp_step(secret_base32, email, code)?.is_some())
}

/// Generate 10 random 8-character alphanumeric backup codes
pub fn generate_backup_codes() -> Vec<String> {
    use rand::Rng;
    let mut rng = rand::rng();
    let charset: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // No ambiguous chars (0/O, 1/I)

    (0..10)
        .map(|_| {
            let code: String = (0..8)
                .map(|_| {
                    let idx = rng.random_range(0..charset.len());
                    charset[idx] as char
                })
                .collect();
            // Format as XXXX-XXXX for readability
            format!("{}-{}", &code[..4], &code[4..])
        })
        .collect()
}

/// Hash backup codes with bcrypt (cost 10, lower than passwords since codes are random)
pub fn hash_backup_codes(codes: &[String]) -> Vec<String> {
    codes
        .iter()
        .map(|code| {
            // Strip dashes for hashing (user may enter with or without)
            let normalized = code.replace('-', "");
            bcrypt::hash(normalized, 10).expect("bcrypt hashing should not fail")
        })
        .collect()
}

/// Verify a backup code against a list of hashed codes.
/// Returns the index of the matching code (for removal after use).
pub fn verify_backup_code(code: &str, hashed_codes: &[String]) -> Option<usize> {
    let normalized = code.replace('-', "").to_uppercase();
    for (i, hash) in hashed_codes.iter().enumerate() {
        if bcrypt::verify(&normalized, hash).unwrap_or(false) {
            return Some(i);
        }
    }
    None
}

/// Encrypt a TOTP secret for database storage
pub fn encrypt_secret(
    secret_base32: &str,
    encryption: &EncryptionService,
) -> Result<EncryptedData, MfaError> {
    encryption
        .encrypt(secret_base32.as_bytes())
        .map_err(MfaError::from)
}

/// Decrypt a TOTP secret from database storage
pub fn decrypt_secret(
    ciphertext: &[u8],
    nonce: &str,
    encryption: &EncryptionService,
) -> Result<String, MfaError> {
    let encrypted = EncryptedData {
        ciphertext: base64::engine::general_purpose::STANDARD.encode(ciphertext),
        nonce: nonce.to_string(),
    };
    let plaintext = encryption.decrypt(&encrypted)?;
    String::from_utf8(plaintext).map_err(|e| MfaError::EncryptionError(e.to_string()))
}

/// Encrypt backup code hashes for database storage
pub fn encrypt_backup_codes(
    hashed_codes: &[String],
    encryption: &EncryptionService,
) -> Result<EncryptedData, MfaError> {
    encryption
        .encrypt_json(&hashed_codes.to_vec())
        .map_err(MfaError::from)
}

/// Decrypt backup code hashes from database storage
pub fn decrypt_backup_codes(
    ciphertext: &[u8],
    nonce: &str,
    encryption: &EncryptionService,
) -> Result<Vec<String>, MfaError> {
    let encrypted = EncryptedData {
        ciphertext: base64::engine::general_purpose::STANDARD.encode(ciphertext),
        nonce: nonce.to_string(),
    };
    encryption.decrypt_json(&encrypted).map_err(MfaError::from)
}

#[cfg(test)]
#[path = "mfa_compat_tests.rs"]
mod compat_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_totp_secret() {
        let (totp, secret) = generate_totp_secret("test@example.com").unwrap();
        assert!(!secret.is_empty());
        // Verify we can generate a code (doesn't panic)
        let _code = totp.generate_current();
    }

    #[test]
    fn test_verify_totp() {
        let (totp, secret) = generate_totp_secret("test@example.com").unwrap();
        let code = totp.generate_current().to_string();
        assert!(verify_totp(&secret, "test@example.com", &code).unwrap());
        assert!(!verify_totp(&secret, "test@example.com", "000000").unwrap());
    }

    #[test]
    fn test_verify_totp_step_returns_matched_step_and_rejects_skew_window_replay() {
        let (totp, secret) = generate_totp_secret("test@example.com").unwrap();
        let base_time = 1_700_000_010u64; // step 56_666_667
        let base_step = (base_time / 30) as i64;
        let prev_code = totp.generate(base_time - 30).to_string();
        let cur_code = totp.generate(base_time).to_string();
        let next_code = totp.generate(base_time + 30).to_string();

        // Exact, -1 skew, and +1 skew each report the code's OWN 30s time step.
        assert_eq!(
            verify_totp_step_at(&secret, "test@example.com", &cur_code, base_time).unwrap(),
            Some(base_step)
        );
        assert_eq!(
            verify_totp_step_at(&secret, "test@example.com", &cur_code, base_time + 30).unwrap(),
            Some(base_step),
            "replayed code 30s later still resolves to its original step"
        );
        assert_eq!(
            verify_totp_step_at(&secret, "test@example.com", &prev_code, base_time).unwrap(),
            Some(base_step - 1)
        );
        assert_eq!(
            verify_totp_step_at(&secret, "test@example.com", &next_code, base_time).unwrap(),
            Some(base_step + 1)
        );
        assert_eq!(
            verify_totp_step_at(&secret, "test@example.com", "000000", base_time).unwrap(),
            None
        );

        // Monotonic step check blocks replay within the 90s skew window and older codes.
        let mut last_step: Option<i64> = None;
        let s1 = verify_totp_step_at(&secret, "test@example.com", &cur_code, base_time)
            .unwrap()
            .expect("initial code valid");
        assert!(is_fresh_totp_step(last_step, s1));
        last_step = Some(s1);

        // Same code at same time OR 30s later (still inside +/-1 skew window) is rejected.
        let s_replay_now = verify_totp_step_at(&secret, "test@example.com", &cur_code, base_time)
            .unwrap()
            .expect("matches TOTP math");
        assert!(
            !is_fresh_totp_step(last_step, s_replay_now),
            "immediate replay of same step must be rejected"
        );
        let s_replay_30s =
            verify_totp_step_at(&secret, "test@example.com", &cur_code, base_time + 30)
                .unwrap()
                .expect("still in 90s skew window");
        assert!(
            !is_fresh_totp_step(last_step, s_replay_30s),
            "skew-window replay 30s later must be rejected"
        );
        let s_older = verify_totp_step_at(&secret, "test@example.com", &prev_code, base_time)
            .unwrap()
            .expect("prev code matches -1 skew");
        assert!(
            !is_fresh_totp_step(last_step, s_older),
            "older step must be rejected once a newer step was consumed"
        );

        // Next 30s code strictly advances last_step and succeeds.
        let s_next = verify_totp_step_at(&secret, "test@example.com", &next_code, base_time + 30)
            .unwrap()
            .expect("next step code valid");
        assert!(is_fresh_totp_step(last_step, s_next));
    }

    #[test]
    fn test_backup_codes() {
        let codes = generate_backup_codes();
        assert_eq!(codes.len(), 10);
        // Check format: XXXX-XXXX
        for code in &codes {
            assert_eq!(code.len(), 9); // 4 + 1 + 4
            assert_eq!(&code[4..5], "-");
        }

        let hashed = hash_backup_codes(&codes);
        assert_eq!(hashed.len(), 10);

        // Verify first code matches
        let idx = verify_backup_code(&codes[0], &hashed);
        assert_eq!(idx, Some(0));

        // Verify with stripped dashes
        let stripped = codes[0].replace('-', "");
        let idx = verify_backup_code(&stripped, &hashed);
        assert_eq!(idx, Some(0));

        // Invalid code doesn't match
        let idx = verify_backup_code("ZZZZ-ZZZZ", &hashed);
        assert!(idx.is_none());
    }
}
