// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Admin credential generation, parsing, and verifier hashing.
//!
//! Admin keys use the `padmin-{key_id}_{secret}` form. The `padmin-` prefix
//! keeps them distinct from consumer `sk-oai-` keys. Verifiers are
//! domain-separated SHA-256 digests, so an admin hash can never be confused
//! with a consumer API-key hash.

use praxis_ai_apis::hash::{Sha256, hex, random_bytes};

/// Prefix shared by every administrator key.
pub const ADMIN_KEY_PREFIX: &str = "padmin-";

/// Separator between the public admin key id and its secret.
pub const ADMIN_KEY_SEPARATOR: char = '_';

/// Domain separator for administrator key verifiers.
const ADMIN_KEY_DOMAIN: &[u8] = b"praxis-admin-key\0";

/// Domain separator for bootstrap credential verifiers.
const BOOTSTRAP_DOMAIN: &[u8] = b"praxis-admin-bootstrap\0";

/// The system CSPRNG could not generate admin key material.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AdminKeyGenerationError;

impl std::fmt::Display for AdminKeyGenerationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("admin key generation failed")
    }
}

impl std::error::Error for AdminKeyGenerationError {}

/// Generated public key id length in base62 characters.
const KEY_ID_CHARS: usize = 20;

/// Generated secret length in base62 characters.
const SECRET_CHARS: usize = 43;

/// Borrowed administrator key components.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct AdminKeyParts<'a> {
    /// Public key identifier.
    pub key_id: &'a str,
    /// Secret portion of the key.
    pub secret: &'a str,
}

impl std::fmt::Debug for AdminKeyParts<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminKeyParts")
            .field("key_id", &self.key_id)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

/// Why an administrator key could not be parsed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum AdminKeyParseError {
    /// The `padmin-` prefix is absent.
    MissingPrefix,
    /// The `_` separator is absent.
    MissingSeparator,
    /// The key id is empty.
    EmptyKeyId,
    /// The secret is empty.
    EmptySecret,
    /// The key id is not base62.
    InvalidKeyId,
    /// The secret is not base62 or contains another separator.
    InvalidSecret,
}

impl AdminKeyParseError {
    /// Stable non-secret reason.
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::MissingPrefix => "missing_prefix",
            Self::MissingSeparator => "missing_separator",
            Self::EmptyKeyId => "empty_key_id",
            Self::EmptySecret => "empty_secret",
            Self::InvalidKeyId => "invalid_key_id",
            Self::InvalidSecret => "invalid_secret",
        }
    }
}

impl std::fmt::Display for AdminKeyParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.reason())
    }
}

impl std::error::Error for AdminKeyParseError {}

/// Parse a `padmin-{key_id}_{secret}` administrator key.
///
/// # Errors
///
/// Returns [`AdminKeyParseError`] when the prefix, separator, or base62
/// alphabet is invalid, or when either component is empty.
pub fn parse_admin_key(key: &str) -> Result<AdminKeyParts<'_>, AdminKeyParseError> {
    let body = key
        .strip_prefix(ADMIN_KEY_PREFIX)
        .ok_or(AdminKeyParseError::MissingPrefix)?;
    let (key_id, secret) = body
        .split_once(ADMIN_KEY_SEPARATOR)
        .ok_or(AdminKeyParseError::MissingSeparator)?;
    if key_id.is_empty() {
        return Err(AdminKeyParseError::EmptyKeyId);
    }
    if secret.is_empty() {
        return Err(AdminKeyParseError::EmptySecret);
    }
    if !is_base62(key_id) {
        return Err(AdminKeyParseError::InvalidKeyId);
    }
    if !is_base62(secret) {
        return Err(AdminKeyParseError::InvalidSecret);
    }
    Ok(AdminKeyParts { key_id, secret })
}

/// Compute the domain-separated verifier for an admin key.
#[must_use]
pub fn hash_admin_key_parts(key_id: &str, secret: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(ADMIN_KEY_DOMAIN);
    hasher.update(key_id.as_bytes());
    hasher.update(&[0]);
    hasher.update(secret.as_bytes());
    hex(&hasher.finish())
}

/// Parse and hash an administrator key.
///
/// # Errors
///
/// Returns [`AdminKeyParseError`] when the key is malformed.
pub fn hash_admin_key(key: &str) -> Result<String, AdminKeyParseError> {
    let parts = parse_admin_key(key)?;
    Ok(hash_admin_key_parts(parts.key_id, parts.secret))
}

/// Compute the domain-separated verifier for a bootstrap credential.
#[must_use]
pub fn hash_bootstrap_credential(credential: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(BOOTSTRAP_DOMAIN);
    hasher.update(credential.as_bytes());
    hex(&hasher.finish())
}

/// Compare a computed verifier with a stored verifier in constant time.
#[must_use]
pub fn verify_hash(candidate: &str, stored: &str) -> bool {
    let candidate = candidate.as_bytes();
    let stored = stored.as_bytes();
    if candidate.len() != stored.len() {
        return false;
    }
    let mut difference = 0_u8;
    for (left, right) in candidate.iter().zip(stored) {
        difference |= left ^ right;
    }
    difference == 0
}

/// Generate a fresh admin key id.
///
/// # Errors
///
/// Returns [`AdminKeyGenerationError`] when the system CSPRNG is unavailable.
pub fn generate_key_id() -> Result<String, AdminKeyGenerationError> {
    random_base62(KEY_ID_CHARS)
}

/// Generate a fresh admin key secret.
///
/// # Errors
///
/// Returns [`AdminKeyGenerationError`] when the system CSPRNG is unavailable.
pub fn generate_secret() -> Result<String, AdminKeyGenerationError> {
    random_base62(SECRET_CHARS)
}

/// Generate a fresh `padmin-{key_id}_{secret}` administrator key.
///
/// # Errors
///
/// Returns [`AdminKeyGenerationError`] when the system CSPRNG is unavailable.
pub fn generate_admin_key() -> Result<String, AdminKeyGenerationError> {
    let key_id = generate_key_id()?;
    let secret = generate_secret()?;
    Ok(format!("{ADMIN_KEY_PREFIX}{key_id}_{secret}"))
}

/// Generate a random base62 string with rejection sampling.
fn random_base62(length: usize) -> Result<String, AdminKeyGenerationError> {
    const ALPHABET: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    const ACCEPT_BELOW: u8 = 248;

    let mut output = String::with_capacity(length);
    let mut buffer = [0_u8; 64];
    while output.len() < length {
        random_bytes(&mut buffer).map_err(|_error| AdminKeyGenerationError)?;
        for byte in buffer {
            if byte >= ACCEPT_BELOW {
                continue;
            }
            let index = usize::from(byte % 62);
            if let Some(character) = ALPHABET.get(index) {
                output.push(char::from(*character));
            }
            if output.len() == length {
                break;
            }
        }
    }
    Ok(output)
}

/// Whether every byte is an ASCII alphanumeric base62 character.
fn is_base62(value: &str) -> bool {
    value.bytes().all(|byte| byte.is_ascii_alphanumeric())
}

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(clippy::expect_used, clippy::unwrap_used, reason = "tests")]
mod tests {
    use super::*;

    #[test]
    fn admin_keys_are_distinct_from_consumer_keys_and_round_trip() {
        let key = generate_admin_key().expect("admin key");
        assert!(key.starts_with(ADMIN_KEY_PREFIX));
        assert!(!key.starts_with("sk-oai-"));
        let parts = parse_admin_key(&key).expect("parse");
        assert_eq!(parts.key_id.len(), KEY_ID_CHARS);
        assert_eq!(parts.secret.len(), SECRET_CHARS);
        assert_eq!(
            hash_admin_key(&key).expect("hash"),
            hash_admin_key_parts(parts.key_id, parts.secret)
        );
        assert!(verify_hash(
            &hash_admin_key(&key).expect("hash"),
            &hash_admin_key_parts(parts.key_id, parts.secret)
        ));
        assert!(!verify_hash("00", &hash_admin_key_parts(parts.key_id, parts.secret)));
    }

    #[test]
    fn malformed_admin_keys_are_rejected_without_echoing_secret_material() {
        for key in [
            "sk-oai-id_secret",
            "padmin-noSeparator",
            "padmin-_secret",
            "padmin-id_",
            "padmin-id-with-dash_secret",
            "padmin-id_sec_ret",
        ] {
            let error = parse_admin_key(key).expect_err("invalid key");
            assert!(!error.to_string().contains("sec_ret"), "{error}");
        }
    }

    #[test]
    fn hash_domains_are_separated_and_debug_is_redacted() {
        let key_hash = hash_admin_key_parts("id", "secret");
        let bootstrap_hash = hash_bootstrap_credential("secret");
        assert_ne!(key_hash, bootstrap_hash);
        let debug = format!("{:?}", parse_admin_key("padmin-id_secret").expect("parts"));
        assert!(!debug.contains("secret\""), "{debug}");
        assert!(debug.contains("[REDACTED]"), "{debug}");
    }

    #[test]
    fn random_ids_and_secrets_are_fresh_and_bounded() {
        let first = generate_key_id().expect("id");
        let second = generate_key_id().expect("id");
        assert_ne!(first, second);
        assert!(first.bytes().all(|byte| byte.is_ascii_alphanumeric()));
        assert_eq!(generate_secret().expect("secret").len(), SECRET_CHARS);
    }
}
