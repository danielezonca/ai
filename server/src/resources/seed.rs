// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Bounded, secret-safe resource seed parsing and API-key resolution.
//!
//! A seed is a YAML or JSON [`ResourceSet`] document. Parsing validates the
//! complete resource graph but deliberately leaves environment/file secret
//! references unresolved. Initialization resolves API-key references into
//! MaaS-compatible hashes; upstream credential references remain references.
//!
//! Errors never include the seed document, a secret value, or parser messages
//! that could echo one. Parse diagnostics are limited to line and column.

use std::{
    fmt,
    fs::File,
    io::{self, Read as _},
    path::{Path, PathBuf},
};

use praxis_ai_apis::gateway::{ApiKeyHash, ResourceSet, SecretSource, ValidationError};
use praxis_ai_filters::gateway_auth::{ApiKeyParseError, hash_api_key_value};

/// Maximum accepted resource-seed size in bytes.
pub const MAX_RESOURCE_SEED_BYTES: usize = 4 * 1024 * 1024;

/// Maximum accepted API-key secret-source size in bytes.
pub const MAX_API_KEY_SECRET_BYTES: usize = 64 * 1024;

/// A validated resource graph whose API-key sources have been resolved.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreparedResourceSeed {
    /// Canonical resource graph with API-key hashes and no API-key sources.
    pub resources: ResourceSet,
    /// Number of API-key sources resolved while preparing the seed.
    pub resolved_api_keys: usize,
}

/// Why a resource seed could not be read, parsed, validated, or resolved.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum SeedError {
    /// The input exceeded [`MAX_RESOURCE_SEED_BYTES`].
    TooLarge {
        /// Configured byte limit.
        limit: usize,
    },
    /// The seed file could not be read.
    Read {
        /// Path that could not be read.
        path: PathBuf,
        /// I/O error category.
        kind: io::ErrorKind,
    },
    /// The seed was not valid UTF-8.
    InvalidUtf8,
    /// The seed document was malformed.
    Parse {
        /// One-based line, when the parser reported one.
        line: Option<usize>,
        /// One-based column, when the parser reported one.
        column: Option<usize>,
    },
    /// The canonical resource graph was invalid.
    Validation(ValidationError),
    /// One API-key source could not be resolved.
    ApiKey(ApiKeyResolutionError),
}

impl fmt::Display for SeedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge { limit } => write!(f, "resource seed exceeds the {limit}-byte limit"),
            Self::Read { path, kind } => {
                write!(f, "cannot read resource seed '{}': {kind:?}", path.display())
            },
            Self::InvalidUtf8 => f.write_str("resource seed is not valid UTF-8"),
            Self::Parse { line, column } => match (line, column) {
                (Some(line), Some(column)) => {
                    write!(f, "invalid resource seed at line {line}, column {column}")
                },
                (Some(line), None) => write!(f, "invalid resource seed at line {line}"),
                _ => f.write_str("invalid resource seed"),
            },
            Self::Validation(error) => write!(f, "invalid resource seed: {error}"),
            Self::ApiKey(error) => write!(f, "invalid resource seed: {error}"),
        }
    }
}

impl std::error::Error for SeedError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Validation(error) => Some(error),
            Self::ApiKey(error) => Some(error),
            _ => None,
        }
    }
}

/// Identifies an API key whose source could not be resolved.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ApiKeyResolutionError {
    /// Stable non-secret API-key identifier.
    pub api_key_id: String,
    /// Why the source could not be resolved.
    pub reason: ApiKeySourceError,
}

impl fmt::Display for ApiKeyResolutionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "API key '{}': {}", self.api_key_id, self.reason)
    }
}

impl std::error::Error for ApiKeyResolutionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.reason)
    }
}

/// Why an environment/file API-key source could not be resolved.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ApiKeySourceError {
    /// The source did not contain exactly one reference, or also had a hash.
    InvalidSource,
    /// The referenced environment variable was not set.
    MissingEnvironment {
        /// Environment variable name.
        variable: String,
    },
    /// The environment value was not valid Unicode.
    NonUnicodeEnvironment {
        /// Environment variable name.
        variable: String,
    },
    /// The referenced file could not be read.
    Read {
        /// File path.
        path: PathBuf,
        /// I/O error category.
        kind: io::ErrorKind,
    },
    /// The referenced file exceeded the secret-source limit.
    TooLarge {
        /// Configured byte limit.
        limit: usize,
    },
    /// The referenced file was not valid UTF-8.
    InvalidUtf8,
    /// The resolved key was empty after trimming surrounding whitespace.
    Empty,
    /// The key was not a valid `MaaS` `sk-oai-{key_id}_{secret}` value.
    Malformed {
        /// Stable non-secret parse reason.
        reason: &'static str,
    },
}

impl fmt::Display for ApiKeySourceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSource => f.write_str("expected exactly one of `env_var` or `file`"),
            Self::MissingEnvironment { variable } => {
                write!(f, "environment variable '{variable}' is not set")
            },
            Self::NonUnicodeEnvironment { variable } => {
                write!(f, "environment variable '{variable}' is not valid Unicode")
            },
            Self::Read { path, kind } => {
                write!(f, "cannot read key file '{}': {kind:?}", path.display())
            },
            Self::TooLarge { limit } => write!(f, "API-key source exceeds the {limit}-byte limit"),
            Self::InvalidUtf8 => f.write_str("API-key source is not valid UTF-8"),
            Self::Empty => f.write_str("API-key source is empty"),
            Self::Malformed { reason } => write!(f, "API-key source is malformed ({reason})"),
        }
    }
}

impl std::error::Error for ApiKeySourceError {}

/// Failure while reading a bounded file.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ReadFailure {
    /// I/O error category.
    Io(io::ErrorKind),
    /// File exceeded the requested bound.
    TooLarge {
        /// Configured byte limit.
        limit: usize,
    },
}

/// Read at most `limit` bytes from `path`.
fn read_bounded(path: &Path, limit: usize) -> Result<Vec<u8>, ReadFailure> {
    let file = File::open(path).map_err(|error| ReadFailure::Io(error.kind()))?;
    let capacity = u64::try_from(limit).unwrap_or(u64::MAX).saturating_add(1);
    let mut bytes = Vec::new();
    file.take(capacity)
        .read_to_end(&mut bytes)
        .map_err(|error| ReadFailure::Io(error.kind()))?;
    if bytes.len() > limit {
        return Err(ReadFailure::TooLarge { limit });
    }
    Ok(bytes)
}

/// Parse and validate a YAML/JSON resource seed without resolving secrets.
///
/// # Errors
///
/// Returns [`SeedError::TooLarge`] when the input exceeds
/// [`MAX_RESOURCE_SEED_BYTES`], [`SeedError::Parse`] for malformed input, and
/// [`SeedError::Validation`] when the resource graph is invalid.
pub fn parse_resource_seed(input: &str) -> Result<ResourceSet, SeedError> {
    if input.len() > MAX_RESOURCE_SEED_BYTES {
        return Err(SeedError::TooLarge {
            limit: MAX_RESOURCE_SEED_BYTES,
        });
    }
    let resources: ResourceSet = serde_yaml::from_str(input).map_err(|error: serde_yaml::Error| {
        let location = error.location();
        SeedError::Parse {
            line: location.as_ref().map(serde_yaml::Location::line),
            column: location.as_ref().map(serde_yaml::Location::column),
        }
    })?;
    resources.validate().map_err(SeedError::Validation)?;
    Ok(resources)
}

/// Parse and validate a bounded UTF-8 YAML/JSON resource seed.
///
/// # Errors
///
/// Returns [`SeedError::TooLarge`] for oversized input, [`SeedError::InvalidUtf8`]
/// for non-UTF-8 bytes, or the errors documented on [`parse_resource_seed`].
pub fn parse_resource_seed_bytes(input: &[u8]) -> Result<ResourceSet, SeedError> {
    if input.len() > MAX_RESOURCE_SEED_BYTES {
        return Err(SeedError::TooLarge {
            limit: MAX_RESOURCE_SEED_BYTES,
        });
    }
    let input = std::str::from_utf8(input).map_err(|_error| SeedError::InvalidUtf8)?;
    parse_resource_seed(input)
}

/// Read, parse, and validate a resource seed without resolving secrets.
///
/// # Errors
///
/// Returns [`SeedError::Read`] when the file cannot be read and the errors
/// documented on [`parse_resource_seed_bytes`].
pub fn read_resource_seed(path: impl AsRef<Path>) -> Result<ResourceSet, SeedError> {
    let path = path.as_ref();
    let bytes = read_bounded(path, MAX_RESOURCE_SEED_BYTES).map_err(|failure| match failure {
        ReadFailure::Io(kind) => SeedError::Read {
            path: path.to_path_buf(),
            kind,
        },
        ReadFailure::TooLarge { limit } => SeedError::TooLarge { limit },
    })?;
    parse_resource_seed_bytes(&bytes)
}

/// Resolve every API-key source in `resources`, leaving upstream credentials
/// as environment/file references.
///
/// Resolution is atomic: if any source fails, `resources` is unchanged.
///
/// # Errors
///
/// Returns [`ApiKeyResolutionError`] identifying the first API key whose
/// source could not be read, decoded, or parsed as a MaaS-compatible key.
pub fn resolve_api_key_sources(resources: &mut ResourceSet) -> Result<usize, ApiKeyResolutionError> {
    resolve_api_key_sources_with(
        resources,
        |variable| match std::env::var(variable) {
            Ok(value) => Ok(value),
            Err(std::env::VarError::NotPresent) => Err(ApiKeySourceError::MissingEnvironment {
                variable: variable.to_owned(),
            }),
            Err(std::env::VarError::NotUnicode(_)) => Err(ApiKeySourceError::NonUnicodeEnvironment {
                variable: variable.to_owned(),
            }),
        },
        read_secret_file,
    )
}

/// Resolve every API-key source with injected environment/file readers.
///
/// Resolution is atomic: if any source fails, `resources` is unchanged.
fn resolve_api_key_sources_with<E, F>(
    resources: &mut ResourceSet,
    read_env: E,
    read_file: F,
) -> Result<usize, ApiKeyResolutionError>
where
    E: Fn(&str) -> Result<String, ApiKeySourceError>,
    F: Fn(&Path) -> Result<String, ApiKeySourceError>,
{
    let mut resolved = Vec::new();
    for (index, api_key) in resources.api_keys.iter().enumerate() {
        let Some(source) = api_key.source.as_ref() else {
            continue;
        };
        if api_key.key_hash.is_some() {
            return Err(ApiKeyResolutionError {
                api_key_id: api_key.id.clone(),
                reason: ApiKeySourceError::InvalidSource,
            });
        }
        let hash =
            resolve_api_key_source_with(source, &read_env, &read_file).map_err(|reason| ApiKeyResolutionError {
                api_key_id: api_key.id.clone(),
                reason,
            })?;
        resolved.push((index, hash));
    }

    let count = resolved.len();
    for (index, hash) in resolved {
        if let Some(api_key) = resources.api_keys.get_mut(index) {
            api_key.key_hash = Some(hash);
            api_key.source = None;
        }
    }
    Ok(count)
}

/// Resolve one environment/file API-key source into its `MaaS` verifier.
///
/// Surrounding whitespace is trimmed from the referenced value so mounted
/// secret files may end with a newline. The plaintext is never returned.
///
/// # Errors
///
/// Returns [`ApiKeySourceError`] when the source is malformed, missing, not
/// UTF-8, or does not contain a valid MaaS-compatible key.
pub fn resolve_api_key_source(source: &SecretSource) -> Result<ApiKeyHash, ApiKeySourceError> {
    resolve_api_key_source_with(
        source,
        |variable| match std::env::var(variable) {
            Ok(value) => Ok(value),
            Err(std::env::VarError::NotPresent) => Err(ApiKeySourceError::MissingEnvironment {
                variable: variable.to_owned(),
            }),
            Err(std::env::VarError::NotUnicode(_)) => Err(ApiKeySourceError::NonUnicodeEnvironment {
                variable: variable.to_owned(),
            }),
        },
        read_secret_file,
    )
}

/// Resolve a source with injected environment/file readers for deterministic
/// tests. The production entry point is [`resolve_api_key_source`].
fn resolve_api_key_source_with<E, F>(
    source: &SecretSource,
    read_env: E,
    read_file: F,
) -> Result<ApiKeyHash, ApiKeySourceError>
where
    E: Fn(&str) -> Result<String, ApiKeySourceError>,
    F: Fn(&Path) -> Result<String, ApiKeySourceError>,
{
    let material = match (&source.env_var, &source.file) {
        (Some(variable), None) => read_env(variable)?,
        (None, Some(path)) => read_file(Path::new(path))?,
        (Some(_), Some(_)) | (None, None) => return Err(ApiKeySourceError::InvalidSource),
    };
    let material = material.trim();
    if material.is_empty() {
        return Err(ApiKeySourceError::Empty);
    }
    hash_api_key_value(material)
        .map_err(|error: ApiKeyParseError| ApiKeySourceError::Malformed { reason: error.reason() })
}

/// Read an API-key secret file with the dedicated secret bound.
fn read_secret_file(path: &Path) -> Result<String, ApiKeySourceError> {
    let bytes = read_bounded(path, MAX_API_KEY_SECRET_BYTES).map_err(|failure| match failure {
        ReadFailure::Io(kind) => ApiKeySourceError::Read {
            path: path.to_path_buf(),
            kind,
        },
        ReadFailure::TooLarge { limit } => ApiKeySourceError::TooLarge { limit },
    })?;
    String::from_utf8(bytes).map_err(|_error| ApiKeySourceError::InvalidUtf8)
}

/// Parse and resolve a YAML/JSON seed into its persistable form.
///
/// # Errors
///
/// Returns the errors documented on [`parse_resource_seed`] and
/// [`resolve_api_key_sources`].
pub fn prepare_resource_seed(input: &str) -> Result<PreparedResourceSeed, SeedError> {
    let mut resources = parse_resource_seed(input)?;
    let resolved_api_keys = resolve_api_key_sources(&mut resources).map_err(SeedError::ApiKey)?;
    resources.validate().map_err(SeedError::Validation)?;
    Ok(PreparedResourceSeed {
        resources,
        resolved_api_keys,
    })
}

/// Parse and resolve a bounded UTF-8 YAML/JSON seed.
///
/// # Errors
///
/// Returns the errors documented on [`parse_resource_seed_bytes`] and
/// [`resolve_api_key_sources`].
pub fn prepare_resource_seed_bytes(input: &[u8]) -> Result<PreparedResourceSeed, SeedError> {
    let mut resources = parse_resource_seed_bytes(input)?;
    let resolved_api_keys = resolve_api_key_sources(&mut resources).map_err(SeedError::ApiKey)?;
    resources.validate().map_err(SeedError::Validation)?;
    Ok(PreparedResourceSeed {
        resources,
        resolved_api_keys,
    })
}

/// Read, parse, and resolve a seed file into its persistable form.
///
/// # Errors
///
/// Returns [`SeedError::Read`] when the file cannot be read and the errors
/// documented on [`prepare_resource_seed_bytes`].
pub fn load_resource_seed(path: impl AsRef<Path>) -> Result<PreparedResourceSeed, SeedError> {
    let path = path.as_ref();
    let bytes = read_bounded(path, MAX_RESOURCE_SEED_BYTES).map_err(|failure| match failure {
        ReadFailure::Io(kind) => SeedError::Read {
            path: path.to_path_buf(),
            kind,
        },
        ReadFailure::TooLarge { limit } => SeedError::TooLarge { limit },
    })?;
    prepare_resource_seed_bytes(&bytes)
}

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::too_many_lines,
    clippy::unwrap_used,
    reason = "tests"
)]
mod tests {
    use std::io::Write as _;

    use praxis_ai_apis::gateway::ApiKeyHash;
    use praxis_ai_filters::gateway_auth::{hash_api_key, hash_api_key_value};

    use super::*;

    const VALID_SEED: &str = "
tenant_id: tenant-a
instance_id: gateway-a
upstreams:
  - id: ns/openai
    tenant_id: tenant-a
    endpoint:
      host: api.openai.com
      port: 443
    credential: ns/openai-credential
upstream_credentials:
  - id: ns/openai-credential
    tenant_id: tenant-a
    display_name: OpenAI production
    source:
      env_var: OPENAI_API_KEY
    header_name: Authorization
auth_policies:
  - id: ns/standard
    tenant_id: tenant-a
    users: [alice]
    model_refs: [ns/model-a]
models:
  - id: ns/model-a
    tenant_id: tenant-a
    model_id: model-a
    upstream: ns/openai
    target_model: provider/model-a
    auth_policy: ns/standard
subscriptions:
  - id: ns/sub-a
    tenant_id: tenant-a
    owner:
      users: [alice]
    model_refs: [ns/model-a]
    auth_policy: ns/standard
api_keys:
  - id: key-a
    tenant_id: tenant-a
    username: alice
    subscription: sub-a
    source:
      file: /var/run/secrets/key-a
";

    #[test]
    fn parses_yaml_and_json_without_resolving_sources() {
        let resources = parse_resource_seed(VALID_SEED).expect("valid YAML seed");
        assert_eq!(resources.tenant_id.as_str(), "tenant-a");
        assert_eq!(
            resources.api_keys[0].source,
            Some(SecretSource::file("/var/run/secrets/key-a"))
        );
        assert!(resources.api_keys[0].key_hash.is_none());
        assert_eq!(
            resources.upstream_credentials[0].source,
            SecretSource::env_var("OPENAI_API_KEY")
        );

        let json = serde_json::to_string(&resources).expect("serialize JSON");
        let from_json = parse_resource_seed(&json).expect("valid JSON seed");
        assert_eq!(from_json, resources);
    }

    #[test]
    fn reuses_resource_set_validation() {
        let mut resources = parse_resource_seed(VALID_SEED).expect("valid seed");
        resources.models[0].upstream = praxis_ai_apis::gateway::NamespacedId::new("ns", "missing");
        let error = resources.validate().expect_err("dangling upstream must fail");
        assert!(matches!(
            error,
            ValidationError::DanglingReference { field: "upstream", .. }
        ));

        let mut invalid = VALID_SEED.to_owned();
        invalid.push_str("unknown: true\n");
        assert!(matches!(parse_resource_seed(&invalid), Err(SeedError::Parse { .. })));
    }

    #[test]
    fn parse_errors_do_not_echo_secret_material() {
        let secret = "sk-oai-superSecret_value";
        let malformed = format!(
            "tenant_id: tenant-a\ninstance_id: gateway-a\napi_keys:\n  - id: key-a\n    tenant_id: tenant-a\n    username: alice\n    subscription: sub-a\n    source:\n      value: {secret}\n"
        );
        let error = parse_resource_seed(&malformed).expect_err("plaintext source field must fail");
        let display = error.to_string();
        let debug = format!("{error:?}");
        assert!(!display.contains(secret), "{display}");
        assert!(!debug.contains(secret), "{debug}");

        let malformed_type = malformed.replace("port: 443", &format!("port: \"{secret}\""));
        let error = parse_resource_seed(&malformed_type).expect_err("invalid scalar must fail");
        let display = error.to_string();
        let debug = format!("{error:?}");
        assert!(!display.contains(secret), "{display}");
        assert!(!debug.contains(secret), "{debug}");
    }

    #[test]
    fn input_is_bounded_before_parsing() {
        let oversized = "x".repeat(MAX_RESOURCE_SEED_BYTES + 1);
        assert_eq!(
            parse_resource_seed(&oversized),
            Err(SeedError::TooLarge {
                limit: MAX_RESOURCE_SEED_BYTES
            })
        );
        assert_eq!(
            parse_resource_seed_bytes(&vec![b'x'; MAX_RESOURCE_SEED_BYTES + 1]),
            Err(SeedError::TooLarge {
                limit: MAX_RESOURCE_SEED_BYTES
            })
        );
        assert_eq!(parse_resource_seed_bytes(&[0xFF, 0xFE]), Err(SeedError::InvalidUtf8));
    }

    #[test]
    fn resolves_environment_sources_without_exposing_plaintext() {
        let key = "sk-oai-envKeyID123_envSecretValue456";
        let source = SecretSource::env_var("PRAXIS_TEST_API_KEY");
        let hash = resolve_api_key_source_with(
            &source,
            |variable| {
                assert_eq!(variable, "PRAXIS_TEST_API_KEY");
                Ok(key.to_owned())
            },
            |_path| panic!("environment source must not read a file"),
        )
        .expect("environment key");
        assert_eq!(hash, hash_api_key_value(key).expect("hash"));
        assert_ne!(hash.as_str(), key);

        let mut resources = parse_resource_seed(VALID_SEED).expect("valid seed");
        resources.api_keys[0].source = Some(source);
        let count = resolve_api_key_sources_with(
            &mut resources,
            |variable| {
                assert_eq!(variable, "PRAXIS_TEST_API_KEY");
                Ok(key.to_owned())
            },
            |_path| panic!("environment source must not read a file"),
        )
        .expect("resolve source");
        assert_eq!(count, 1);
        assert_eq!(resources.api_keys[0].key_hash, Some(hash));
        assert!(resources.api_keys[0].source.is_none());
        assert_eq!(
            resources.upstream_credentials[0].source,
            SecretSource::env_var("OPENAI_API_KEY"),
            "upstream credential references must remain references"
        );
        resources.validate().expect("resolved graph remains valid");
    }

    #[test]
    fn resolves_file_sources_and_trims_surrounding_whitespace() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("api-key");
        let mut file = File::create(&path).expect("create key file");
        writeln!(file, "  sk-oai-fileKeyID123_fileSecretValue456  ").expect("write key");
        drop(file);

        let hash = resolve_api_key_source(&SecretSource::file(path.display().to_string())).expect("file key");
        assert_eq!(
            hash,
            hash_api_key_value("sk-oai-fileKeyID123_fileSecretValue456").expect("hash")
        );

        let source = SecretSource::file(path.display().to_string());
        let error = resolve_api_key_source_with(
            &source,
            |_variable| panic!("file source must not read the environment"),
            |_path| Ok("not-a-maas-key".to_owned()),
        )
        .expect_err("malformed key must fail");
        let display = error.to_string();
        let debug = format!("{error:?}");
        assert!(!display.contains("not-a-maas-key"), "{display}");
        assert!(!debug.contains("not-a-maas-key"), "{debug}");
        assert_eq!(
            error,
            ApiKeySourceError::Malformed {
                reason: "missing_prefix"
            }
        );
    }

    #[test]
    fn source_resolution_is_atomic_when_a_later_key_fails() {
        let mut resources = parse_resource_seed(VALID_SEED).expect("valid seed");
        resources.api_keys[0].source = Some(SecretSource::env_var("FIRST_KEY"));
        let mut second = resources.api_keys[0].clone();
        second.id = "key-b".to_owned();
        second.source = Some(SecretSource::env_var("MISSING_SECOND_KEY"));
        resources.api_keys.push(second);

        let original = resources.clone();
        let error = resolve_api_key_sources_with(
            &mut resources,
            |variable| match variable {
                "FIRST_KEY" => Ok("sk-oai-firstKeyID_firstSecret".to_owned()),
                "MISSING_SECOND_KEY" => Err(ApiKeySourceError::MissingEnvironment {
                    variable: variable.to_owned(),
                }),
                other => panic!("unexpected environment variable {other}"),
            },
            |_path| panic!("environment sources must not read files"),
        )
        .expect_err("missing env must fail");
        assert_eq!(error.api_key_id, "key-b");
        assert_eq!(resources, original, "failed resolution must not mutate the seed");
    }

    #[test]
    fn resolves_env_and_file_sources_into_distinct_verifiers() {
        let env_key = "sk-oai-sharedKeyID_sharedSecret";
        let file_key = "sk-oai-otherKeyID_otherSecret";
        let env_hash = resolve_api_key_source_with(
            &SecretSource::env_var("KEY"),
            |_variable| Ok(env_key.to_owned()),
            |_path| panic!("unexpected file read"),
        )
        .expect("env hash");
        let file_hash = resolve_api_key_source_with(
            &SecretSource::file("/unused"),
            |_variable| panic!("unexpected env read"),
            |_path| Ok(file_key.to_owned()),
        )
        .expect("file hash");
        assert_ne!(env_hash, file_hash);
        assert_eq!(env_hash, ApiKeyHash::new(hash_api_key(env_key).expect("hash")));
    }
}
