// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! One-shot resource-store initialization.
//!
//! The init path parses and validates the seed, opens the independent SQLite
//! resource store, runs its migrations, resolves API-key source references and
//! the one-time admin bootstrap credential, and writes the resource graph,
//! instance metadata, and admin state in one atomic bootstrap. Serving uses
//! [`crate::resources::ResourceService`] instead and never imports a seed.

use std::{
    fmt,
    fs::File,
    io::{self, Read as _},
    path::{Path, PathBuf},
};

use chrono::Utc;
use praxis_ai_apis::gateway::{AdminState, InstanceId, ResourceSet, SecretSource, TenantId};
use praxis_ai_store::{ResourceStore as _, ResourceStoreError};
use praxis_ai_store_backends::SqliteResourceStore;

use super::{
    records::{ResourceRecordError, bootstrap_records},
    seed::{SeedError, read_resource_seed, resolve_api_key_sources},
};

/// Default environment variable supplying the one-time bootstrap credential.
pub const ADMIN_BOOTSTRAP_ENV: &str = "PRAXIS_AI_ADMIN_BOOTSTRAP_TOKEN";
/// Maximum accepted bootstrap credential size in bytes.
pub const MAX_BOOTSTRAP_CREDENTIAL_BYTES: usize = 4096;

/// Inputs for one-shot resource-store initialization.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResourceInitConfig {
    /// SQLite database URL for the independent resource store.
    pub database_url: String,
    /// YAML/JSON resource seed path.
    pub seed_path: PathBuf,
    /// Validated resource-store table prefix.
    pub table_prefix: String,
    /// Env/file source for the one-time admin bootstrap credential.
    pub bootstrap_credential: SecretSource,
}

impl ResourceInitConfig {
    /// Create an init configuration using the default resource table prefix.
    #[must_use]
    pub fn new(database_url: impl Into<String>, seed_path: impl Into<PathBuf>) -> Self {
        Self {
            database_url: database_url.into(),
            seed_path: seed_path.into(),
            table_prefix: praxis_ai_store_backends::DEFAULT_RESOURCE_TABLE_PREFIX.to_owned(),
            bootstrap_credential: SecretSource::env_var(ADMIN_BOOTSTRAP_ENV),
        }
    }

    /// Use a caller-selected resource-store table prefix.
    #[must_use]
    pub fn with_table_prefix(mut self, table_prefix: impl Into<String>) -> Self {
        self.table_prefix = table_prefix.into();
        self
    }

    /// Use a caller-selected bootstrap credential source.
    #[must_use]
    pub fn with_bootstrap_credential(mut self, source: SecretSource) -> Self {
        self.bootstrap_credential = source;
        self
    }
}

/// Successful one-shot initialization summary.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResourceInitReport {
    /// Tenant written to the store.
    pub tenant_id: TenantId,
    /// Instance identity written to the store.
    pub instance_id: InstanceId,
    /// Store revision after the atomic bootstrap.
    pub revision: u64,
    /// Resource-store schema version.
    pub schema_version: u32,
    /// Number of records written by the bootstrap.
    pub resource_records: usize,
    /// Number of API-key source references resolved.
    pub resolved_api_keys: usize,
    /// Whether the one-time admin bootstrap state was written.
    pub admin_bootstrap_initialized: bool,
}

/// Why one-shot initialization failed.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum InitError {
    /// The seed could not be read, parsed, validated, or resolved.
    Seed(SeedError),
    /// The canonical graph could not be converted to storage records.
    Record(ResourceRecordError),
    /// The resource store could not be opened, migrated, or written.
    Store(ResourceStoreError),
    /// The store already contains an initialized resource graph.
    AlreadyInitialized,
    /// The one-time admin bootstrap credential could not be read or validated.
    Bootstrap(BootstrapCredentialError),
}

impl fmt::Display for InitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Seed(error) => write!(f, "resource seed error: {error}"),
            Self::Record(error) => write!(f, "resource record error: {error}"),
            Self::Store(error) => write!(f, "resource store error: {error}"),
            Self::AlreadyInitialized => f.write_str("resource store is already initialized"),
            Self::Bootstrap(error) => write!(f, "admin bootstrap credential error: {error}"),
        }
    }
}

impl std::error::Error for InitError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Seed(error) => Some(error),
            Self::Record(error) => Some(error),
            Self::Store(error) => Some(error),
            Self::AlreadyInitialized => None,
            Self::Bootstrap(error) => Some(error),
        }
    }
}

/// Why the one-time admin bootstrap credential could not be loaded.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum BootstrapCredentialError {
    /// The source did not contain exactly one env/file reference.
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
    /// The referenced file exceeded the credential bound.
    TooLarge {
        /// Configured byte limit.
        limit: usize,
    },
    /// The credential was not valid UTF-8.
    InvalidUtf8,
    /// The credential was empty after trimming.
    Empty,
    /// The credential contained control characters.
    InvalidCharacter,
}

impl fmt::Display for BootstrapCredentialError {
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
                write!(f, "cannot read bootstrap credential '{}': {kind:?}", path.display())
            },
            Self::TooLarge { limit } => {
                write!(f, "bootstrap credential exceeds the {limit}-byte limit")
            },
            Self::InvalidUtf8 => f.write_str("bootstrap credential is not valid UTF-8"),
            Self::Empty => f.write_str("bootstrap credential is empty"),
            Self::InvalidCharacter => f.write_str("bootstrap credential contains control characters"),
        }
    }
}

impl std::error::Error for BootstrapCredentialError {}

/// Initialize an empty SQLite resource store from a seed file.
///
/// This is the one-shot bootstrap entry point. It opens the store, runs
/// migrations, resolves API-key sources and the admin bootstrap credential,
/// and atomically writes the resource graph, instance metadata, and admin
/// state. Calling it on a store that already has a committed revision returns
/// [`InitError::AlreadyInitialized`] without changing resource records.
///
/// # Errors
///
/// Returns [`InitError`] when the seed or bootstrap credential is invalid, the
/// store cannot be opened or migrated, or the store is already initialized.
pub async fn initialize_resources(config: &ResourceInitConfig) -> Result<ResourceInitReport, InitError> {
    initialize_resources_with_bootstrap_reader(config, read_bootstrap_credential).await
}

/// Initialize with an injected bootstrap-credential reader.
///
/// The reader is called only after the store has been opened and confirmed
/// empty, so a duplicate init attempt cannot consume or expose new material.
/// Tests use this entry point instead of mutating process environment.
///
/// # Errors
///
/// Returns [`InitError`] under the same conditions as
/// [`initialize_resources`].
pub async fn initialize_resources_with_bootstrap_reader<F>(
    config: &ResourceInitConfig,
    read_bootstrap: F,
) -> Result<ResourceInitReport, InitError>
where
    F: FnOnce(&SecretSource) -> Result<String, BootstrapCredentialError>,
{
    let mut resources = read_resource_seed(&config.seed_path).map_err(InitError::Seed)?;
    let store = SqliteResourceStore::new(&config.database_url, &config.table_prefix, None)
        .await
        .map_err(InitError::Store)?;
    let result = initialize_open_store(&store, &mut resources, &config.bootstrap_credential, read_bootstrap).await;
    store.close().await;
    result
}

/// Initialize a resource store using the default table prefix.
///
/// # Errors
///
/// Returns [`InitError`] under the same conditions as
/// [`initialize_resources`].
pub async fn initialize_resources_from_path(
    database_url: impl Into<String>,
    seed_path: impl Into<PathBuf>,
) -> Result<ResourceInitReport, InitError> {
    initialize_resources(&ResourceInitConfig::new(database_url, seed_path)).await
}

/// Run the init sequence against an already-open store.
#[expect(
    clippy::too_many_lines,
    reason = "the one-shot init sequence is intentionally linear"
)]
async fn initialize_open_store<F>(
    store: &SqliteResourceStore,
    resources: &mut ResourceSet,
    bootstrap_source: &SecretSource,
    read_bootstrap: F,
) -> Result<ResourceInitReport, InitError>
where
    F: FnOnce(&SecretSource) -> Result<String, BootstrapCredentialError>,
{
    store.initialize().await.map_err(InitError::Store)?;
    let metadata = store.instance_metadata().await.map_err(InitError::Store)?;
    if metadata.revision != 0 {
        return Err(InitError::AlreadyInitialized);
    }

    let resolved_api_keys =
        resolve_api_key_sources(resources).map_err(|error| InitError::Seed(SeedError::ApiKey(error)))?;
    resources
        .validate()
        .map_err(|error| InitError::Seed(SeedError::Validation(error)))?;
    let bootstrap_credential = read_bootstrap(bootstrap_source)
        .and_then(|credential| validate_bootstrap_material(&credential))
        .map_err(InitError::Bootstrap)?;
    let bootstrap_hash = crate::admin::crypto::hash_bootstrap_credential(&bootstrap_credential);
    let mut admin_state = AdminState::new(
        resources.tenant_id.clone(),
        resources.instance_id.clone(),
        bootstrap_hash,
        Utc::now().to_rfc3339(),
    );
    admin_state.revision = 1;
    let records = bootstrap_records(resources, &admin_state).map_err(InitError::Record)?;
    let commit = match store.bootstrap(&records).await {
        Ok(commit) => commit,
        Err(ResourceStoreError::AlreadyInitialized) => return Err(InitError::AlreadyInitialized),
        Err(error) => return Err(InitError::Store(error)),
    };
    let metadata = store.instance_metadata().await.map_err(InitError::Store)?;

    Ok(ResourceInitReport {
        tenant_id: resources.tenant_id.clone(),
        instance_id: resources.instance_id.clone(),
        revision: commit.revision,
        schema_version: metadata.schema_version,
        resource_records: records.len(),
        resolved_api_keys,
        admin_bootstrap_initialized: true,
    })
}

/// Read and validate the configured bootstrap credential source.
fn read_bootstrap_credential(source: &SecretSource) -> Result<String, BootstrapCredentialError> {
    let material = match (&source.env_var, &source.file) {
        (Some(variable), None) => match std::env::var(variable) {
            Ok(value) => value,
            Err(std::env::VarError::NotPresent) => {
                return Err(BootstrapCredentialError::MissingEnvironment {
                    variable: variable.clone(),
                });
            },
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err(BootstrapCredentialError::NonUnicodeEnvironment {
                    variable: variable.clone(),
                });
            },
        },
        (None, Some(path)) => read_bootstrap_file(Path::new(path))?,
        (Some(_), Some(_)) | (None, None) => return Err(BootstrapCredentialError::InvalidSource),
    };
    validate_bootstrap_material(&material)
}

/// Read one bounded bootstrap credential file.
fn read_bootstrap_file(path: &Path) -> Result<String, BootstrapCredentialError> {
    let file = File::open(path).map_err(|error| BootstrapCredentialError::Read {
        path: path.to_path_buf(),
        kind: error.kind(),
    })?;
    let capacity = u64::try_from(MAX_BOOTSTRAP_CREDENTIAL_BYTES)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut bytes = Vec::new();
    file.take(capacity)
        .read_to_end(&mut bytes)
        .map_err(|error| BootstrapCredentialError::Read {
            path: path.to_path_buf(),
            kind: error.kind(),
        })?;
    if bytes.len() > MAX_BOOTSTRAP_CREDENTIAL_BYTES {
        return Err(BootstrapCredentialError::TooLarge {
            limit: MAX_BOOTSTRAP_CREDENTIAL_BYTES,
        });
    }
    String::from_utf8(bytes).map_err(|_error| BootstrapCredentialError::InvalidUtf8)
}

/// Trim and validate bootstrap material without returning it in errors.
fn validate_bootstrap_material(material: &str) -> Result<String, BootstrapCredentialError> {
    let material = material.trim();
    if material.is_empty() {
        return Err(BootstrapCredentialError::Empty);
    }
    if material.len() > MAX_BOOTSTRAP_CREDENTIAL_BYTES {
        return Err(BootstrapCredentialError::TooLarge {
            limit: MAX_BOOTSTRAP_CREDENTIAL_BYTES,
        });
    }
    if material.chars().any(char::is_control) {
        return Err(BootstrapCredentialError::InvalidCharacter);
    }
    Ok(material.to_owned())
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
    use std::path::Path;

    use praxis_ai_apis::gateway::{ApiKeyHash, SecretSource};
    use praxis_ai_filters::gateway_auth::hash_api_key;
    use praxis_ai_store::{ResourceStore as _, ResourceStoreError};

    use super::*;
    use crate::resources::records::{INSTANCE_METADATA_KIND, RESOURCE_SET_KIND, resource_set_from_payload};

    const API_KEY: &str = "sk-oai-testKeyID123_testSecretValue456";
    const BOOTSTRAP: &str = "test-bootstrap-credential";

    async fn initialize_test_resources(database_url: &str, seed_path: &Path) -> Result<ResourceInitReport, InitError> {
        let config = ResourceInitConfig::new(database_url, seed_path);
        initialize_resources_with_bootstrap_reader(&config, |_source| Ok(BOOTSTRAP.to_owned())).await
    }

    fn database_url(directory: &tempfile::TempDir, name: &str) -> String {
        format!("sqlite://{}?mode=rwc", directory.path().join(name).display())
    }

    fn seed_yaml(api_key_path: &Path) -> String {
        format!(
            "tenant_id: tenant-a
instance_id: gateway-a
upstreams:
  - id: ns/local
    tenant_id: tenant-a
    endpoint:
      host: 127.0.0.1
      port: 8080
    credential: ns/local-credential
upstream_credentials:
  - id: ns/local-credential
    tenant_id: tenant-a
    display_name: Local credential
    source:
      env_var: LOCAL_UPSTREAM_TOKEN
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
    upstream: ns/local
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
      file: {}
",
            api_key_path.display()
        )
    }

    fn write_seed(directory: &tempfile::TempDir, api_key_contents: &str) -> PathBuf {
        let key_path = directory.path().join("api-key");
        std::fs::write(&key_path, api_key_contents).expect("write API key");
        let seed_path = directory.path().join("seed.yaml");
        std::fs::write(&seed_path, seed_yaml(&key_path)).expect("write seed");
        seed_path
    }

    #[tokio::test]
    async fn init_bootstraps_atomically_and_second_init_is_rejected() -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let seed_path = write_seed(&directory, &format!("{API_KEY}\n"));
        let url = database_url(&directory, "init.db");

        let report = initialize_test_resources(&url, &seed_path).await?;
        assert_eq!(report.tenant_id, TenantId::new("tenant-a"));
        assert_eq!(report.instance_id, InstanceId::new("gateway-a"));
        assert_eq!(report.revision, 1);
        assert_eq!(report.resource_records, 3);
        assert_eq!(report.resolved_api_keys, 1);
        assert!(report.admin_bootstrap_initialized);

        let store = SqliteResourceStore::open(&url).await?;
        let before = store.read_snapshot().await?;
        assert_eq!(before.revision, 1);
        assert_eq!(before.records.len(), 3);
        let resource_record = before
            .records
            .iter()
            .find(|record| record.kind == RESOURCE_SET_KIND)
            .expect("resource-set record");
        let metadata_record = before
            .records
            .iter()
            .find(|record| record.kind == INSTANCE_METADATA_KIND)
            .expect("metadata record");
        assert_ne!(resource_record.key(), metadata_record.key());

        let resources = resource_set_from_payload(&resource_record.payload)?;
        assert_eq!(
            resources.api_keys[0].key_hash,
            Some(ApiKeyHash::new(hash_api_key(API_KEY)?))
        );
        assert!(resources.api_keys[0].source.is_none());
        assert_eq!(
            resources.upstream_credentials[0].source,
            SecretSource::env_var("LOCAL_UPSTREAM_TOKEN"),
            "upstream credential references must remain references"
        );
        let admin_record = before
            .records
            .iter()
            .find(|record| record.kind == crate::resources::records::ADMIN_STATE_KIND)
            .expect("admin-state record");
        let admin: AdminState = serde_json::from_value(admin_record.payload.clone())?;
        assert!(!admin.bootstrap.consumed);
        assert_ne!(admin.bootstrap.credential_hash, BOOTSTRAP);
        assert!(admin.admin_keys.is_empty());

        let serialized =
            serde_json::to_string(&before.records.iter().map(|record| &record.payload).collect::<Vec<_>>())?;
        assert!(!serialized.contains(API_KEY), "plaintext key must not be persisted");
        assert!(
            !serialized.contains("testSecretValue456"),
            "plaintext secret must not be persisted"
        );
        assert!(
            !serialized.contains(BOOTSTRAP),
            "plaintext bootstrap credential must not be persisted"
        );

        let error = initialize_test_resources(&url, &seed_path)
            .await
            .expect_err("second init must fail");
        assert_eq!(error, InitError::AlreadyInitialized);
        let after = store.read_snapshot().await?;
        assert_eq!(after, before, "second init must not mutate resource records");
        store.close().await;
        Ok(())
    }

    #[tokio::test]
    async fn failed_resolution_leaves_store_uninitialized() -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let seed_path = write_seed(&directory, "not-a-maas-key\n");
        let url = database_url(&directory, "invalid.db");

        let error = initialize_test_resources(&url, &seed_path)
            .await
            .expect_err("malformed key source must fail");
        assert!(matches!(error, InitError::Seed(SeedError::ApiKey(_))), "{error:?}");
        assert!(!error.to_string().contains("not-a-maas-key"), "{error}");

        let store = SqliteResourceStore::open(&url).await?;
        assert_eq!(store.current_revision().await?, 0);
        assert!(store.read_snapshot().await?.records.is_empty());
        assert_eq!(
            store.bootstrap(&[]).await,
            Err(ResourceStoreError::InvalidInput(
                "bootstrap requires at least one resource".to_owned()
            ))
        );
        store.close().await;
        Ok(())
    }

    #[tokio::test]
    async fn init_config_honors_custom_table_prefix() -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let seed_path = write_seed(&directory, API_KEY);
        let url = database_url(&directory, "custom-prefix.db");
        let config = ResourceInitConfig::new(url.clone(), seed_path).with_table_prefix("custom_resources");
        let report = initialize_resources_with_bootstrap_reader(&config, |_source| Ok(BOOTSTRAP.to_owned())).await?;
        assert_eq!(report.revision, 1);

        let store = SqliteResourceStore::new(&url, "custom_resources", None).await?;
        assert_eq!(store.current_revision().await?, 1);
        store.close().await;
        Ok(())
    }
}
