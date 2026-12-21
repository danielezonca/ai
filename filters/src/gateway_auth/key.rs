// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! `MaaS`-compatible API-key parsing and hashing.
//!
//! A `MaaS` API key has the form `sk-oai-{key_id}_{secret}`, where both the
//! key id and secret are non-empty base62 strings. The stored verifier is
//!
//! ```text
//! lowercase_hex(SHA-256(key_id + "\x00" + secret))
//! ```
//!
//! The `NUL` delimiter makes the hash input unambiguous. The key id is the
//! per-key salt, so equal secrets do not produce equal verifiers.

use std::fmt;

use praxis_ai_apis::{
    gateway::ApiKeyHash,
    hash::{Sha256, hex},
};

/// Prefix shared by every `MaaS`-compatible API key.
pub const API_KEY_PREFIX: &str = "sk-oai-";

/// Separator between the embedded key id and the secret.
pub const API_KEY_SEPARATOR: char = '_';

/// Length of a lowercase hexadecimal SHA-256 verifier.
pub const API_KEY_HASH_HEX_LEN: usize = 64;

/// Borrowed key id and secret extracted from a `MaaS`-compatible API key.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ApiKeyParts<'a> {
    /// Embedded per-key salt.
    pub key_id: &'a str,
    /// Secret portion of the key.
    pub secret: &'a str,
}

impl fmt::Debug for ApiKeyParts<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiKeyParts")
            .field("key_id", &self.key_id)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

/// Owned `MaaS`-compatible API key.
///
/// The secret is redacted from `Debug` output. Prefer the borrowed
/// [`ApiKeyParts`] form when the plaintext key is already available.
#[derive(Clone, Eq, PartialEq)]
pub struct MaaApiKey {
    /// Embedded per-key salt.
    key_id: String,
    /// Secret portion of the key.
    secret: String,
}

impl MaaApiKey {
    /// Parse an owned `sk-oai-{key_id}_{secret}` key.
    ///
    /// # Errors
    ///
    /// Returns [`ApiKeyParseError`] when the prefix, separator, or base62
    /// alphabet is invalid, or when either component is empty.
    pub fn parse(key: &str) -> Result<Self, ApiKeyParseError> {
        let parts = parse_api_key(key)?;
        Ok(Self {
            key_id: parts.key_id.to_owned(),
            secret: parts.secret.to_owned(),
        })
    }

    /// Embedded per-key salt.
    #[must_use]
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Secret portion of the key.
    #[must_use]
    pub fn secret(&self) -> &str {
        &self.secret
    }

    /// Borrow the parsed components.
    #[must_use]
    pub fn parts(&self) -> ApiKeyParts<'_> {
        ApiKeyParts {
            key_id: &self.key_id,
            secret: &self.secret,
        }
    }

    /// Lowercase hexadecimal SHA-256 verifier for this key.
    #[must_use]
    pub fn hash(&self) -> String {
        hash_api_key_parts(&self.key_id, &self.secret)
    }

    /// The verifier wrapped in the canonical [`ApiKeyHash`] type.
    #[must_use]
    pub fn hash_value(&self) -> ApiKeyHash {
        ApiKeyHash::new(self.hash())
    }

    /// Whether this key matches a stored verifier.
    ///
    /// The comparison is constant-time over equal-length verifier strings.
    #[must_use]
    pub fn verify(&self, stored_hash: &str) -> bool {
        verify_api_key_parts(&self.key_id, &self.secret, stored_hash)
    }
}

impl fmt::Debug for MaaApiKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MaaApiKey")
            .field("key_id", &self.key_id)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

/// Alias with the `MaaS` acronym capitalized.
pub type MaaSApiKey = MaaApiKey;

/// Alias with the `MaaS` acronym capitalized.
pub type MaaSApiKeyParts<'a> = ApiKeyParts<'a>;

/// Why a `MaaS`-compatible API key could not be parsed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ApiKeyParseError {
    /// The `sk-oai-` prefix is absent.
    MissingPrefix,
    /// The `_` separator is absent.
    MissingSeparator,
    /// The key id is empty.
    EmptyKeyId,
    /// The secret is empty.
    EmptySecret,
    /// The key id contains a non-base62 character.
    InvalidKeyId,
    /// The secret contains a non-base62 character, including an extra `_`.
    InvalidSecret,
}

impl ApiKeyParseError {
    /// Stable, non-secret reason suitable for a log or rejection category.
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

impl fmt::Display for ApiKeyParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.reason())
    }
}

impl std::error::Error for ApiKeyParseError {}

/// Parse a `MaaS`-compatible `sk-oai-{key_id}_{secret}` key without copying it.
///
/// Both components must be non-empty base62 strings. This intentionally does
/// not enforce the generator's current output lengths: migrated keys may have
/// different lengths while remaining valid `MaaS` keys.
///
/// # Errors
///
/// Returns [`ApiKeyParseError`] for a missing prefix or separator, empty
/// components, or non-base62 characters.
pub fn parse_api_key(key: &str) -> Result<ApiKeyParts<'_>, ApiKeyParseError> {
    let body = key
        .strip_prefix(API_KEY_PREFIX)
        .ok_or(ApiKeyParseError::MissingPrefix)?;
    let (key_id, secret) = body
        .split_once(API_KEY_SEPARATOR)
        .ok_or(ApiKeyParseError::MissingSeparator)?;
    if key_id.is_empty() {
        return Err(ApiKeyParseError::EmptyKeyId);
    }
    if secret.is_empty() {
        return Err(ApiKeyParseError::EmptySecret);
    }
    if !is_base62(key_id) {
        return Err(ApiKeyParseError::InvalidKeyId);
    }
    if !is_base62(secret) {
        return Err(ApiKeyParseError::InvalidSecret);
    }
    Ok(ApiKeyParts { key_id, secret })
}

/// Compute the `MaaS` verifier for an already-parsed key id and secret.
///
/// This function deliberately performs no validation: it is the raw
/// `SHA-256(key_id + `NUL` + secret)` operation used by `MaaS`. Callers accepting
/// untrusted keys should use [`parse_api_key`] or [`hash_api_key`] instead.
#[must_use]
pub fn hash_api_key_parts(key_id: &str, secret: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(key_id.as_bytes());
    hasher.update(&[0]);
    hasher.update(secret.as_bytes());
    hex(&hasher.finish())
}

/// Parse `key` and return its lowercase hexadecimal `MaaS` verifier.
///
/// # Errors
///
/// Returns [`ApiKeyParseError`] when the key is malformed.
pub fn hash_api_key(key: &str) -> Result<String, ApiKeyParseError> {
    let parts = parse_api_key(key)?;
    Ok(hash_api_key_parts(parts.key_id, parts.secret))
}

/// Parse `key` and return its verifier as an [`ApiKeyHash`].
///
/// # Errors
///
/// Returns [`ApiKeyParseError`] when the key is malformed.
pub fn hash_api_key_value(key: &str) -> Result<ApiKeyHash, ApiKeyParseError> {
    hash_api_key(key).map(ApiKeyHash::new)
}

/// Verify an already-parsed key against a stored verifier.
///
/// Equal-length verifiers are compared in constant time. A malformed stored
/// verifier simply does not match.
#[must_use]
pub fn verify_api_key_parts(key_id: &str, secret: &str, stored_hash: &str) -> bool {
    let computed = hash_api_key_parts(key_id, secret);
    constant_time_eq(computed.as_bytes(), stored_hash.as_bytes())
}

/// Parse and verify `key` against a stored verifier.
///
/// Returns `false` for a malformed key or a mismatched verifier.
#[must_use]
pub fn verify_api_key(key: &str, stored_hash: &str) -> bool {
    let Ok(parts) = parse_api_key(key) else {
        return false;
    };
    verify_api_key_parts(parts.key_id, parts.secret, stored_hash)
}

/// Whether `key` is a valid `MaaS` `sk-oai-{key_id}_{secret}` value.
///
/// This is the strict validation counterpart of [`parse_api_key`], matching
/// `MaaS`'s `IsValidKeyFormat`: both components must be non-empty base62.
#[must_use]
pub fn is_valid_api_key_format(key: &str) -> bool {
    parse_api_key(key).is_ok()
}

/// Whether every byte is an ASCII alphanumeric base62 character.
fn is_base62(value: &str) -> bool {
    value.bytes().all(|byte| byte.is_ascii_alphanumeric())
}

/// Constant-time byte-string equality for equal-length verifier strings.
pub(crate) fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0_u8;
    for (left, right) in left.iter().zip(right) {
        difference |= left ^ right;
    }
    difference == 0
}

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(clippy::expect_used, clippy::unwrap_used, reason = "tests")]
mod tests {
    use super::*;

    /// Independently computed with Python `hashlib.sha256` and OpenSSL:
    /// `SHA-256(b"testKeyID123\0testSecretValue456")`.
    const KNOWN_VECTOR_KEY: &str = "sk-oai-testKeyID123_testSecretValue456";
    const KNOWN_VECTOR_HASH: &str = "808d67492d1cb86b9e6f9c07a5db95803242782483b50f0dcab17f1f74a8a469";

    /// Independently computed with Python `hashlib.sha256`.
    const SECOND_VECTOR_KEY: &str = "sk-oai-myKeyID123_mySecretValue456";
    const SECOND_VECTOR_HASH: &str = "1fd0aebbbadbc4fd52b8c1e67594d4022343e771a421c2c0a9ee71f250bfdd38";

    #[test]
    fn parses_the_maas_key_format() {
        let parts = parse_api_key(KNOWN_VECTOR_KEY).expect("valid key");
        assert_eq!(parts.key_id, "testKeyID123");
        assert_eq!(parts.secret, "testSecretValue456");
        assert_eq!(
            MaaApiKey::parse(KNOWN_VECTOR_KEY).expect("owned key").parts(),
            parts,
            "owned and borrowed parsing agree"
        );
    }

    #[test]
    fn rejects_malformed_keys_like_maas() {
        let cases = [
            ("myKeyID123_mySecretValue456", ApiKeyParseError::MissingPrefix),
            ("sk-oai-noSeparatorHere", ApiKeyParseError::MissingSeparator),
            ("sk-oai-_onlySecret", ApiKeyParseError::EmptyKeyId),
            ("sk-oai-onlyKeyID_", ApiKeyParseError::EmptySecret),
            ("sk-oai-key-ID_secret", ApiKeyParseError::InvalidKeyId),
            ("sk-oai-keyID_sec-ret", ApiKeyParseError::InvalidSecret),
            ("sk-oai-keyID_secret_extra", ApiKeyParseError::InvalidSecret),
        ];
        for (key, expected) in cases {
            assert_eq!(parse_api_key(key), Err(expected), "key {key:?}");
            assert!(!verify_api_key(key, KNOWN_VECTOR_HASH), "key {key:?}");
        }
    }

    #[test]
    fn known_vectors_match_independent_sha256_computation() {
        assert_eq!(hash_api_key(KNOWN_VECTOR_KEY).expect("hash"), KNOWN_VECTOR_HASH);
        assert_eq!(hash_api_key(SECOND_VECTOR_KEY).expect("hash"), SECOND_VECTOR_HASH);
        assert_eq!(
            hash_api_key_value(KNOWN_VECTOR_KEY).expect("hash").as_str(),
            KNOWN_VECTOR_HASH
        );
        assert_eq!(KNOWN_VECTOR_HASH.len(), API_KEY_HASH_HEX_LEN);
        assert!(
            KNOWN_VECTOR_HASH
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
            "lowercase hex"
        );
    }

    #[test]
    fn hash_uses_the_nul_delimiter_and_key_id_as_salt() {
        let first = hash_api_key_parts("ab", "c");
        let second = hash_api_key_parts("a", "bc");
        assert_ne!(first, second, "NUL delimiter prevents length ambiguity");

        let same_secret_other_id = hash_api_key_parts("other", "secret");
        assert_ne!(
            hash_api_key_parts("first", "secret"),
            same_secret_other_id,
            "key id salts the verifier"
        );
    }

    #[test]
    fn verification_accepts_only_the_matching_key() {
        let key = MaaApiKey::parse(KNOWN_VECTOR_KEY).expect("key");
        assert!(key.verify(KNOWN_VECTOR_HASH), "matching verifier");
        assert!(verify_api_key(KNOWN_VECTOR_KEY, KNOWN_VECTOR_HASH));
        assert!(!key.verify(SECOND_VECTOR_HASH), "different verifier");
        assert!(
            !verify_api_key("sk-oai-testKeyID123_wrongSecret", KNOWN_VECTOR_HASH),
            "different secret"
        );
    }

    #[test]
    fn debug_output_redacts_the_secret() {
        let key = MaaApiKey::parse(KNOWN_VECTOR_KEY).expect("key");
        let debug = format!("{key:?}");
        assert!(!debug.contains("testSecretValue456"), "{debug}");
        assert!(debug.contains("testKeyID123"), "{debug}");
        assert!(debug.contains("[REDACTED]"), "{debug}");
    }
}
