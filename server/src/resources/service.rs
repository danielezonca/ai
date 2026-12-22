// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Serving-runtime resource service.
//!
//! The service opens an already-initialized resource store, reads one
//! consistent snapshot, validates the instance metadata and resource graph,
//! and publishes an immutable [`GatewaySnapshot`] to readers. Store I/O always
//! happens before the publisher's short compare/swap lock. The service has no
//! dependency on response-store provisioning, the reaper, or the config
//! watcher.

use std::{fmt, future::Future, sync::Arc};

use praxis_ai_apis::gateway::{InstanceId, ResourceSet, TenantId, ValidationError};
use praxis_ai_filters::gateway_auth::{GatewaySnapshot, SnapshotError};
use praxis_ai_store::{
    RESOURCE_STORE_SCHEMA_VERSION, ResourceCommit, ResourceMutation, ResourceRecord, ResourceSnapshot, ResourceStore,
    ResourceStoreError,
};
use praxis_ai_store_backends::SqliteResourceStore;

use super::{
    publisher::{HydrationState, PublishStatus, ResourceServiceStatus, SnapshotPublisher},
    records::{InstanceMetadata, RecordLocator, instance_metadata_key, resource_set_from_payload, resource_set_key},
};

/// Configuration for the serving resource service.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResourceServiceConfig {
    /// SQLite database URL for the independent resource store.
    pub database_url: String,
    /// Tenant this gateway instance is allowed to serve.
    pub tenant_id: TenantId,
    /// Stable identity of this gateway instance.
    pub instance_id: InstanceId,
    /// Validated resource-store table prefix.
    pub table_prefix: String,
}

impl ResourceServiceConfig {
    /// Create a configuration using the default resource table prefix.
    #[must_use]
    pub fn new(
        database_url: impl Into<String>,
        tenant_id: impl Into<TenantId>,
        instance_id: impl Into<InstanceId>,
    ) -> Self {
        Self {
            database_url: database_url.into(),
            tenant_id: tenant_id.into(),
            instance_id: instance_id.into(),
            table_prefix: praxis_ai_store_backends::DEFAULT_RESOURCE_TABLE_PREFIX.to_owned(),
        }
    }

    /// Use a caller-selected resource-store table prefix.
    #[must_use]
    pub fn with_table_prefix(mut self, table_prefix: impl Into<String>) -> Self {
        self.table_prefix = table_prefix.into();
        self
    }
}

/// Result of a committed mutation and its publication attempt.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResourceMutationOutcome {
    /// Store commit result.
    pub commit: ResourceCommit,
    /// Outcome of publishing the post-commit snapshot.
    pub publication: PublishStatus,
}

/// Why the serving resource service could not open, hydrate, or mutate.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ResourceServiceError {
    /// The underlying resource store failed.
    Store(ResourceStoreError),
    /// The store has no bootstrap revision or resource graph.
    NotInitialized,
    /// The bootstrap metadata record is absent.
    MissingInstanceMetadata,
    /// The bootstrap metadata record is malformed or unsupported.
    InvalidInstanceMetadata {
        /// Stable reason category.
        reason: &'static str,
    },
    /// The store belongs to a different tenant/instance.
    InstanceMismatch {
        /// Configured tenant.
        expected_tenant: TenantId,
        /// Configured instance.
        expected_instance: InstanceId,
        /// Tenant found in the store.
        actual_tenant: TenantId,
        /// Instance found in the store.
        actual_instance: InstanceId,
    },
    /// A resource payload declared a different tenant.
    TenantMismatch {
        /// Configured tenant.
        expected: TenantId,
        /// Tenant found in the payload.
        actual: TenantId,
    },
    /// The canonical resource graph failed validation.
    InvalidResourceSet(ValidationError),
    /// A recognized resource payload could not be decoded.
    InvalidResourcePayload {
        /// Record kind.
        kind: String,
        /// Record name.
        name: String,
    },
    /// A snapshot could not be adapted.
    InvalidSnapshot,
    /// The mutation gate is closed until initial hydration completes.
    MutationUnavailable {
        /// Current hydration state.
        hydration: HydrationState,
    },
}

impl fmt::Display for ResourceServiceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Store(error) => write!(f, "resource store error: {error}"),
            Self::NotInitialized => f.write_str("resource store is not initialized"),
            Self::MissingInstanceMetadata => f.write_str("resource store is missing instance metadata"),
            Self::InvalidInstanceMetadata { reason } => {
                write!(f, "invalid resource-store instance metadata: {reason}")
            },
            Self::InstanceMismatch {
                expected_tenant,
                expected_instance,
                actual_tenant,
                actual_instance,
            } => fmt_instance_mismatch(f, expected_tenant, expected_instance, actual_tenant, actual_instance),
            Self::TenantMismatch { expected, actual } => {
                write!(
                    f,
                    "resource snapshot tenant mismatch: expected {expected}, got {actual}"
                )
            },
            Self::InvalidResourceSet(error) => write!(f, "invalid gateway resource graph: {error}"),
            Self::InvalidResourcePayload { kind, name } => {
                write!(f, "invalid {kind} resource payload '{name}'")
            },
            Self::InvalidSnapshot => f.write_str("resource snapshot could not be adapted"),
            Self::MutationUnavailable { hydration } => {
                write!(f, "resource mutations are unavailable while hydration is {hydration:?}")
            },
        }
    }
}

/// Format an instance mismatch without exposing snapshot payload contents.
fn fmt_instance_mismatch(
    f: &mut fmt::Formatter<'_>,
    expected_tenant: &TenantId,
    expected_instance: &InstanceId,
    actual_tenant: &TenantId,
    actual_instance: &InstanceId,
) -> fmt::Result {
    write!(
        f,
        "resource store belongs to {actual_tenant}/{actual_instance}, expected \
         {expected_tenant}/{expected_instance}"
    )
}

impl std::error::Error for ResourceServiceError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Store(error) => Some(error),
            Self::InvalidResourceSet(error) => Some(error),
            _ => None,
        }
    }
}

/// Serving resource service over an independent resource store.
pub struct ResourceService {
    /// Tenant/instance and store configuration.
    config: ResourceServiceConfig,
    /// Store used for normal hydration, refresh, and mutation reads.
    store: Arc<dyn ResourceStore>,
    /// Independent store handle used by the recovery path.
    recovery_store: Arc<dyn ResourceStore>,
    /// Immutable revision-fenced snapshot publisher.
    publisher: SnapshotPublisher,
}

impl fmt::Debug for ResourceService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResourceService")
            .field("tenant_id", &self.config.tenant_id)
            .field("instance_id", &self.config.instance_id)
            .field("status", &self.publisher.status())
            .finish_non_exhaustive()
    }
}

impl ResourceService {
    /// Open the configured SQLite store and hydrate the initial snapshot.
    ///
    /// A store with no bootstrap revision or instance metadata is rejected
    /// before the service is returned.
    ///
    /// # Errors
    ///
    /// Returns [`ResourceServiceError`] when the store cannot be opened or the
    /// initial snapshot is missing, invalid, or belongs to another instance.
    pub async fn open(config: ResourceServiceConfig) -> Result<Self, ResourceServiceError> {
        Self::open_sqlite(config).await
    }

    /// Open the configured SQLite store and hydrate the initial snapshot.
    ///
    /// # Errors
    ///
    /// Returns [`ResourceServiceError`] under the same conditions as
    /// [`Self::open`].
    pub async fn open_sqlite(config: ResourceServiceConfig) -> Result<Self, ResourceServiceError> {
        let store: Arc<dyn ResourceStore> = Arc::new(
            open_sqlite_store(&config.database_url, &config.table_prefix)
                .await
                .map_err(ResourceServiceError::Store)?,
        );
        let recovery_store: Arc<dyn ResourceStore> = Arc::new(
            open_sqlite_store(&config.database_url, &config.table_prefix)
                .await
                .map_err(ResourceServiceError::Store)?,
        );
        Self::open_with_stores(config, store, recovery_store).await
    }

    /// Hydrate a service from one store handle.
    ///
    /// # Errors
    ///
    /// Returns [`ResourceServiceError`] under the same conditions as
    /// [`Self::open`].
    pub async fn open_with_store(
        config: ResourceServiceConfig,
        store: Arc<dyn ResourceStore>,
    ) -> Result<Self, ResourceServiceError> {
        Self::open_with_stores(config, Arc::clone(&store), store).await
    }

    /// Hydrate a service from normal and recovery store handles.
    ///
    /// Separate handles let recovery continue when a normal snapshot read is
    /// stuck. The final publication path is identical for both handles.
    ///
    /// # Errors
    ///
    /// Returns [`ResourceServiceError`] under the same conditions as
    /// [`Self::open`].
    pub async fn open_with_stores(
        config: ResourceServiceConfig,
        store: Arc<dyn ResourceStore>,
        recovery_store: Arc<dyn ResourceStore>,
    ) -> Result<Self, ResourceServiceError> {
        let service = Self::new_with_recovery_store(config, store, recovery_store);
        service.hydrate().await?;
        Ok(service)
    }

    /// Build a service in the `Hydrating` state without performing I/O.
    ///
    /// Call [`Self::hydrate`] to publish the initial snapshot. Until then
    /// [`Self::check_mutation_gate`] rejects ordinary mutations.
    #[must_use]
    pub fn new(config: ResourceServiceConfig, store: Arc<dyn ResourceStore>) -> Self {
        Self::new_with_recovery_store(config, Arc::clone(&store), store)
    }

    /// Build a hydrating service with independent normal and recovery stores.
    #[must_use]
    pub fn new_with_recovery_store(
        config: ResourceServiceConfig,
        store: Arc<dyn ResourceStore>,
        recovery_store: Arc<dyn ResourceStore>,
    ) -> Self {
        Self {
            config,
            store,
            recovery_store,
            publisher: SnapshotPublisher::new(),
        }
    }

    /// Configured tenant.
    #[must_use]
    pub fn tenant_id(&self) -> &TenantId {
        &self.config.tenant_id
    }

    /// Configured instance identity.
    #[must_use]
    pub fn instance_id(&self) -> &InstanceId {
        &self.config.instance_id
    }

    /// Current readiness/hydration view.
    #[must_use]
    pub fn status(&self) -> ResourceServiceStatus {
        self.publisher.status()
    }

    /// Current immutable snapshot, if hydration has published one.
    #[must_use]
    pub fn snapshot(&self) -> Option<Arc<GatewaySnapshot>> {
        self.publisher.snapshot()
    }

    /// Check whether ordinary mutations are allowed.
    ///
    /// The gate opens only after a snapshot has been published. The recovery
    /// path deliberately bypasses this gate so an administrator can repair a
    /// stuck initial hydration.
    ///
    /// # Errors
    ///
    /// Returns [`ResourceServiceError::MutationUnavailable`] until the first
    /// snapshot is published.
    pub fn check_mutation_gate(&self) -> Result<(), ResourceServiceError> {
        let status = self.publisher.status();
        if status.hydration == HydrationState::Ready && status.revision.is_some() {
            Ok(())
        } else {
            Err(ResourceServiceError::MutationUnavailable {
                hydration: status.hydration,
            })
        }
    }

    /// Read and publish the initial snapshot.
    ///
    /// # Errors
    ///
    /// Returns [`ResourceServiceError`] when the store read fails or the
    /// snapshot is uninitialized, invalid, or belongs to another instance.
    pub async fn hydrate(&self) -> Result<PublishStatus, ResourceServiceError> {
        self.refresh_from(Arc::clone(&self.store)).await
    }

    /// Read the current store snapshot and publish it when strictly newer.
    ///
    /// # Errors
    ///
    /// Returns [`ResourceServiceError`] under the same conditions as
    /// [`Self::hydrate`]. A failure after a successful hydration leaves the
    /// last published snapshot ready.
    pub async fn refresh(&self) -> Result<PublishStatus, ResourceServiceError> {
        self.refresh_from(Arc::clone(&self.store)).await
    }

    /// Apply an ordinary mutation after the hydration gate opens, then publish
    /// the post-commit snapshot through the same non-blocking path as recovery.
    ///
    /// # Errors
    ///
    /// Returns [`ResourceServiceError::MutationUnavailable`] before hydration,
    /// [`ResourceServiceError::Store`] when the mutation fails, or a snapshot
    /// error when the committed graph cannot be published.
    pub async fn mutate(
        &self,
        expected_revision: Option<u64>,
        mutations: &[ResourceMutation],
    ) -> Result<ResourceMutationOutcome, ResourceServiceError> {
        self.check_mutation_gate()?;
        self.mutate_using(Arc::clone(&self.store), expected_revision, mutations)
            .await
    }

    /// Recovery-admin mutation path.
    ///
    /// This bypasses the ordinary hydration gate so an administrator can
    /// repair a stuck initial hydration, but it still requires an initialized
    /// store and uses the same lock-free-commit then revision-fenced
    /// publication path as [`Self::mutate`].
    ///
    /// # Errors
    ///
    /// Returns [`ResourceServiceError::NotInitialized`] for a blank store,
    /// [`ResourceServiceError::Store`] when the mutation fails, or a snapshot
    /// error when the committed graph cannot be published.
    pub async fn recovery_mutate(
        &self,
        expected_revision: Option<u64>,
        mutations: &[ResourceMutation],
    ) -> Result<ResourceMutationOutcome, ResourceServiceError> {
        let store = Arc::clone(&self.recovery_store);
        let snapshot = store.read_snapshot().await.map_err(ResourceServiceError::Store)?;
        decode_instance_metadata(&self.config, &snapshot)?;
        self.mutate_using(store, expected_revision, mutations).await
    }

    /// Read, adapt, and publish one candidate.
    async fn refresh_from(&self, store: Arc<dyn ResourceStore>) -> Result<PublishStatus, ResourceServiceError> {
        let candidate = match self.read_candidate(store.as_ref()).await {
            Ok(candidate) => candidate,
            Err(error) => {
                self.publisher.mark_failed();
                return Err(error);
            },
        };
        Ok(self.publisher.publish(candidate))
    }

    /// Commit through `store`, then read and publish without holding an
    /// application lock across either operation.
    async fn mutate_using(
        &self,
        store: Arc<dyn ResourceStore>,
        expected_revision: Option<u64>,
        mutations: &[ResourceMutation],
    ) -> Result<ResourceMutationOutcome, ResourceServiceError> {
        let commit = store
            .mutate(expected_revision, mutations)
            .await
            .map_err(ResourceServiceError::Store)?;
        let candidate = match self.read_candidate(store.as_ref()).await {
            Ok(candidate) => candidate,
            Err(error) => {
                self.publisher.mark_failed();
                return Err(error);
            },
        };
        let publication = self.publisher.publish(candidate);
        Ok(ResourceMutationOutcome { commit, publication })
    }

    /// Read one consistent snapshot and adapt it to the configured instance.
    async fn read_candidate(&self, store: &dyn ResourceStore) -> Result<GatewaySnapshot, ResourceServiceError> {
        let snapshot = store.read_snapshot().await.map_err(ResourceServiceError::Store)?;
        adapt_snapshot(&self.config, &snapshot)
    }
}

/// Validate the instance metadata in one consistent snapshot.
fn decode_instance_metadata(
    config: &ResourceServiceConfig,
    snapshot: &ResourceSnapshot,
) -> Result<InstanceMetadata, ResourceServiceError> {
    if snapshot.revision == 0 {
        return Err(ResourceServiceError::NotInitialized);
    }
    let key = instance_metadata_key(&config.tenant_id, &config.instance_id);
    let record = snapshot
        .records
        .iter()
        .find(|record| record.key() == key)
        .ok_or(ResourceServiceError::MissingInstanceMetadata)?;
    let metadata: InstanceMetadata = serde_json::from_value(record.payload.clone())
        .map_err(|_error| ResourceServiceError::InvalidInstanceMetadata { reason: "payload" })?;
    if metadata.tenant_id != config.tenant_id || metadata.instance_id != config.instance_id {
        return Err(ResourceServiceError::InstanceMismatch {
            expected_tenant: config.tenant_id.clone(),
            expected_instance: config.instance_id.clone(),
            actual_tenant: metadata.tenant_id,
            actual_instance: metadata.instance_id,
        });
    }
    if metadata.schema_version != RESOURCE_STORE_SCHEMA_VERSION {
        return Err(ResourceServiceError::InvalidInstanceMetadata {
            reason: "schema version",
        });
    }
    Ok(metadata)
}

/// Open one SQLite resource-store handle behind a boxed future.
///
/// The `SQLx` constructor future is large; boxing it here keeps the serving
/// open path's future small without changing when the store is opened.
fn open_sqlite_store<'a>(
    database_url: &'a str,
    table_prefix: &'a str,
) -> impl Future<Output = Result<SqliteResourceStore, ResourceStoreError>> + use<'a> {
    Box::pin(async move { SqliteResourceStore::new(database_url, table_prefix, None).await })
}

/// Adapt one consistent store snapshot to the configured tenant/instance.
fn adapt_snapshot(
    config: &ResourceServiceConfig,
    snapshot: &ResourceSnapshot,
) -> Result<GatewaySnapshot, ResourceServiceError> {
    let metadata = decode_instance_metadata(config, snapshot)?;
    let expected_set_key = resource_set_key(&config.tenant_id, &config.instance_id);
    if metadata.resource_set != RecordLocator::from(&expected_set_key) {
        return Err(ResourceServiceError::InvalidInstanceMetadata {
            reason: "resource-set locator",
        });
    }

    let resources = if let Some(record) = snapshot.records.iter().find(|record| record.key() == expected_set_key) {
        decode_stored_resources(config, record)?
    } else {
        decode_embedded_resources(config, snapshot)?
    };

    resources.validate().map_err(ResourceServiceError::InvalidResourceSet)?;
    Ok(GatewaySnapshot {
        revision: snapshot.revision,
        resources,
    })
}

/// Decode the complete resource-set record written by bootstrap.
fn decode_stored_resources(
    config: &ResourceServiceConfig,
    record: &ResourceRecord,
) -> Result<ResourceSet, ResourceServiceError> {
    let resources =
        resource_set_from_payload(&record.payload).map_err(|_error| ResourceServiceError::InvalidResourcePayload {
            kind: record.kind.clone(),
            name: record.name.clone(),
        })?;
    ensure_configured_instance(config, resources)
}

/// Adapt individually stored resource records when no bootstrap resource-set
/// record exists.
fn decode_embedded_resources(
    config: &ResourceServiceConfig,
    snapshot: &ResourceSnapshot,
) -> Result<ResourceSet, ResourceServiceError> {
    let gateway =
        GatewaySnapshot::from_resource_snapshot_with_instance(&config.tenant_id, &config.instance_id, snapshot)
            .map_err(map_snapshot_error)?;
    if has_no_resources(&gateway.resources) {
        return Err(ResourceServiceError::NotInitialized);
    }
    Ok(gateway.resources)
}

/// Reject a resource graph that belongs to another tenant or instance.
fn ensure_configured_instance(
    config: &ResourceServiceConfig,
    resources: ResourceSet,
) -> Result<ResourceSet, ResourceServiceError> {
    if resources.tenant_id != config.tenant_id || resources.instance_id != config.instance_id {
        return Err(ResourceServiceError::InstanceMismatch {
            expected_tenant: config.tenant_id.clone(),
            expected_instance: config.instance_id.clone(),
            actual_tenant: resources.tenant_id,
            actual_instance: resources.instance_id,
        });
    }
    Ok(resources)
}

/// Whether every resource collection is empty.
fn has_no_resources(resources: &ResourceSet) -> bool {
    resources.upstreams.is_empty()
        && resources.upstream_credentials.is_empty()
        && resources.auth_policies.is_empty()
        && resources.models.is_empty()
        && resources.subscriptions.is_empty()
        && resources.api_keys.is_empty()
}

/// Map snapshot-adapter failures without retaining payload excerpts.
fn map_snapshot_error(error: SnapshotError) -> ResourceServiceError {
    match error {
        SnapshotError::Store(error) => ResourceServiceError::Store(error),
        SnapshotError::TenantMismatch { expected, actual } => ResourceServiceError::TenantMismatch { expected, actual },
        SnapshotError::Deserialize { kind, name, .. } => ResourceServiceError::InvalidResourcePayload { kind, name },
        _ => ResourceServiceError::InvalidSnapshot,
    }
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
    use std::{
        sync::atomic::{AtomicBool, Ordering},
        time::{Duration, Instant},
    };

    use async_trait::async_trait;
    use praxis_ai_apis::gateway::{ApiKey, ApiKeyHash, SecretSource};
    use praxis_ai_filters::gateway_auth::hash_api_key;
    use praxis_ai_store::{ResourceKey, ResourceRecord, ResourceStoreMetadata};
    use tokio::sync::Notify;

    use super::*;
    use crate::resources::{
        init::{ResourceInitConfig, initialize_resources_with_bootstrap_reader},
        records::{instance_metadata_record, resource_set_payload},
    };

    async fn initialize_test_resources(
        database_url: &str,
        seed_path: &std::path::Path,
    ) -> Result<crate::resources::ResourceInitReport, crate::resources::InitError> {
        let config = ResourceInitConfig::new(database_url, seed_path);
        initialize_resources_with_bootstrap_reader(
            &config,
            |_source| Ok("service-test-bootstrap-credential".to_owned()),
        )
        .await
    }

    const API_KEY: &str = "sk-oai-testKeyID123_testSecretValue456";

    fn database_url(directory: &tempfile::TempDir, name: &str) -> String {
        format!("sqlite://{}?mode=rwc", directory.path().join(name).display())
    }

    fn seed_yaml(api_key_path: &std::path::Path) -> String {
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

    fn write_seed(directory: &tempfile::TempDir) -> std::path::PathBuf {
        let key_path = directory.path().join("api-key");
        std::fs::write(&key_path, format!("{API_KEY}\n")).expect("write API key");
        let seed_path = directory.path().join("seed.yaml");
        std::fs::write(&seed_path, seed_yaml(&key_path)).expect("write seed");
        seed_path
    }

    async fn initialized_service(
        directory: &tempfile::TempDir,
        name: &str,
    ) -> Result<(ResourceService, String), Box<dyn std::error::Error>> {
        let seed_path = write_seed(directory);
        let url = database_url(directory, name);
        initialize_test_resources(&url, &seed_path).await?;
        let config = ResourceServiceConfig::new(url.clone(), "tenant-a", "gateway-a");
        let service = ResourceService::open(config).await?;
        Ok((service, url))
    }

    #[tokio::test]
    async fn serving_blank_store_fails_closed() -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let config = ResourceServiceConfig::new(database_url(&directory, "blank.db"), "tenant-a", "gateway-a");
        let error = ResourceService::open(config)
            .await
            .expect_err("blank store must not serve");
        assert!(matches!(error, ResourceServiceError::NotInitialized), "{error:?}");
        Ok(())
    }

    #[tokio::test]
    async fn mutation_gate_stays_closed_until_hydration_completes() -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let seed_path = write_seed(&directory);
        let url = database_url(&directory, "gate.db");
        initialize_test_resources(&url, &seed_path).await?;
        let store: Arc<dyn ResourceStore> = Arc::new(SqliteResourceStore::open(&url).await?);
        let service = ResourceService::new(
            ResourceServiceConfig::new(url, "tenant-a", "gateway-a"),
            Arc::clone(&store),
        );

        assert!(matches!(
            service.check_mutation_gate(),
            Err(ResourceServiceError::MutationUnavailable {
                hydration: HydrationState::Hydrating
            })
        ));
        assert!(matches!(
            service.mutate(None, &[]).await,
            Err(ResourceServiceError::MutationUnavailable {
                hydration: HydrationState::Hydrating
            })
        ));

        service.hydrate().await?;
        assert_eq!(service.status().hydration, HydrationState::Ready);
        assert_eq!(service.status().revision, Some(1));
        service.check_mutation_gate()?;
        Ok(())
    }

    #[tokio::test]
    async fn seed_and_direct_store_graphs_are_equivalent() -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let (seed_service, _) = initialized_service(&directory, "seed.db").await?;
        let seeded = seed_service.snapshot().expect("seed snapshot").resources.clone();

        let payload = resource_set_payload(&seeded)?;
        let mut records = vec![instance_metadata_record(&seeded)];
        let mut push_records = |kind: &str, values: &serde_json::Value| {
            if let Some(values) = values.as_array() {
                for value in values {
                    let id = value["id"].as_str().expect("resource id");
                    let name = id.rsplit('/').next().expect("resource name");
                    records.push(ResourceRecord::new(
                        ResourceKey::new("tenant-a", kind, "direct", name),
                        0,
                        value.clone(),
                    ));
                }
            }
        };
        push_records("upstream", &payload["upstreams"]);
        push_records("upstream_credential", &payload["upstream_credentials"]);
        push_records("auth_policy", &payload["auth_policies"]);
        push_records("model", &payload["models"]);
        push_records("subscription", &payload["subscriptions"]);
        push_records("api_key", &payload["api_keys"]);

        let direct_url = database_url(&directory, "direct.db");
        let direct_store = SqliteResourceStore::open(&direct_url).await?;
        direct_store.bootstrap(&records).await?;
        direct_store.close().await;

        let direct_service =
            ResourceService::open(ResourceServiceConfig::new(direct_url, "tenant-a", "gateway-a")).await?;
        let direct = direct_service.snapshot().expect("direct snapshot");
        assert_eq!(direct.revision, seed_service.status().revision.expect("revision"));
        assert_eq!(direct.resources, seeded);
        Ok(())
    }

    #[tokio::test]
    async fn service_publication_is_monotonic_and_revision_fenced() -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let (service, url) = initialized_service(&directory, "monotonic.db").await?;
        let store = SqliteResourceStore::open(&url).await?;
        store
            .mutate(
                Some(1),
                &[ResourceMutation::put(
                    ResourceKey::new("tenant-a", "unrelated", "ns", "item"),
                    serde_json::json!({"ignored": true}),
                )],
            )
            .await?;
        store.close().await;

        assert_eq!(service.refresh().await?, PublishStatus::Published { revision: 2 });
        let active = service.snapshot().expect("active snapshot");
        let stale = GatewaySnapshot {
            revision: 1,
            resources: active.resources.clone(),
        };
        assert_eq!(
            service.publisher.publish(stale),
            PublishStatus::Fenced {
                candidate_revision: 1,
                active_revision: 2
            }
        );
        assert_eq!(service.snapshot().expect("still active").revision, 2);
        Ok(())
    }

    /// Store wrapper that can hang one snapshot read while delegating all
    /// other operations to the real SQLite store.
    struct HangingStore {
        /// Real store.
        inner: Arc<dyn ResourceStore>,
        /// Signalled when the hung read starts.
        entered: Arc<Notify>,
        /// Releases the hung read.
        release: Arc<Notify>,
        /// Whether the next snapshot read hangs.
        hang: AtomicBool,
    }

    #[async_trait]
    impl ResourceStore for HangingStore {
        async fn initialize(&self) -> Result<ResourceStoreMetadata, ResourceStoreError> {
            self.inner.initialize().await
        }

        async fn instance_metadata(&self) -> Result<ResourceStoreMetadata, ResourceStoreError> {
            self.inner.instance_metadata().await
        }

        async fn current_revision(&self) -> Result<u64, ResourceStoreError> {
            self.inner.current_revision().await
        }

        async fn read_snapshot(&self) -> Result<ResourceSnapshot, ResourceStoreError> {
            if self.hang.load(Ordering::SeqCst) {
                self.entered.notify_one();
                self.release.notified().await;
            }
            self.inner.read_snapshot().await
        }

        async fn mutate(
            &self,
            expected_revision: Option<u64>,
            mutations: &[ResourceMutation],
        ) -> Result<ResourceCommit, ResourceStoreError> {
            self.inner.mutate(expected_revision, mutations).await
        }

        async fn bootstrap(&self, records: &[ResourceRecord]) -> Result<ResourceCommit, ResourceStoreError> {
            self.inner.bootstrap(records).await
        }
    }

    /// Store wrapper that can fail snapshot reads after a successful commit.
    struct FailingReadStore {
        /// Real store.
        inner: Arc<dyn ResourceStore>,
        /// Whether snapshot reads fail.
        fail: AtomicBool,
    }

    #[async_trait]
    impl ResourceStore for FailingReadStore {
        async fn initialize(&self) -> Result<ResourceStoreMetadata, ResourceStoreError> {
            self.inner.initialize().await
        }

        async fn instance_metadata(&self) -> Result<ResourceStoreMetadata, ResourceStoreError> {
            self.inner.instance_metadata().await
        }

        async fn current_revision(&self) -> Result<u64, ResourceStoreError> {
            self.inner.current_revision().await
        }

        async fn read_snapshot(&self) -> Result<ResourceSnapshot, ResourceStoreError> {
            if self.fail.load(Ordering::SeqCst) {
                return Err(ResourceStoreError::Database(
                    "injected snapshot read failure".to_owned(),
                ));
            }
            self.inner.read_snapshot().await
        }

        async fn mutate(
            &self,
            expected_revision: Option<u64>,
            mutations: &[ResourceMutation],
        ) -> Result<ResourceCommit, ResourceStoreError> {
            self.inner.mutate(expected_revision, mutations).await
        }

        async fn bootstrap(&self, records: &[ResourceRecord]) -> Result<ResourceCommit, ResourceStoreError> {
            self.inner.bootstrap(records).await
        }
    }

    #[tokio::test]
    async fn post_commit_publication_failure_fails_closed_and_recovers() -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let seed_path = write_seed(&directory);
        let url = database_url(&directory, "publish-failure.db");
        initialize_test_resources(&url, &seed_path).await?;

        let real: Arc<dyn ResourceStore> = Arc::new(SqliteResourceStore::open(&url).await?);
        let failing = Arc::new(FailingReadStore {
            inner: Arc::clone(&real),
            fail: AtomicBool::new(false),
        });
        let failing_reader: Arc<dyn ResourceStore> = Arc::<FailingReadStore>::clone(&failing);
        let service = ResourceService::new_with_recovery_store(
            ResourceServiceConfig::new(url, "tenant-a", "gateway-a"),
            failing_reader,
            Arc::clone(&real),
        );
        service.hydrate().await?;
        assert_eq!(service.status().hydration, HydrationState::Ready);

        failing.fail.store(true, Ordering::SeqCst);
        let error = service
            .mutate(
                Some(1),
                &[ResourceMutation::put(
                    ResourceKey::new("tenant-a", "unrelated", "ns", "item"),
                    serde_json::json!({"ignored": true}),
                )],
            )
            .await
            .expect_err("post-commit snapshot read failure must fail the mutation");
        assert!(matches!(error, ResourceServiceError::Store(_)), "{error:?}");
        assert_eq!(
            service.status(),
            ResourceServiceStatus {
                hydration: HydrationState::Failed,
                revision: Some(1)
            },
            "consumer traffic must fail closed when the committed revision is unpublished"
        );
        assert!(matches!(
            service.check_mutation_gate(),
            Err(ResourceServiceError::MutationUnavailable {
                hydration: HydrationState::Failed
            })
        ));

        failing.fail.store(false, Ordering::SeqCst);
        let outcome = service
            .recovery_mutate(
                Some(2),
                &[ResourceMutation::put(
                    ResourceKey::new("tenant-a", "unrelated", "ns", "repair"),
                    serde_json::json!({"repaired": true}),
                )],
            )
            .await?;
        assert_eq!(outcome.commit.revision, 3);
        assert_eq!(outcome.publication, PublishStatus::Published { revision: 3 });
        assert_eq!(service.status().hydration, HydrationState::Ready);
        assert_eq!(service.status().revision, Some(3));
        Ok(())
    }

    #[tokio::test]
    async fn hung_snapshot_read_does_not_block_recovery_publication() -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let seed_path = write_seed(&directory);
        let url = database_url(&directory, "recovery.db");
        initialize_test_resources(&url, &seed_path).await?;

        let normal: Arc<dyn ResourceStore> = Arc::new(SqliteResourceStore::open(&url).await?);
        let recovery: Arc<dyn ResourceStore> = Arc::new(SqliteResourceStore::open(&url).await?);
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let hanging = Arc::new(HangingStore {
            inner: Arc::clone(&normal),
            entered: Arc::clone(&entered),
            release: Arc::clone(&release),
            hang: AtomicBool::new(true),
        });
        let service = Arc::new(ResourceService::new_with_recovery_store(
            ResourceServiceConfig::new(url, "tenant-a", "gateway-a"),
            hanging,
            recovery,
        ));

        let hydrating = Arc::clone(&service);
        let hydration_task = tokio::spawn(async move { hydrating.hydrate().await });
        tokio::time::timeout(Duration::from_secs(1), entered.notified())
            .await
            .expect("hung snapshot read must start");
        assert_eq!(service.status().hydration, HydrationState::Hydrating);

        let current = normal.read_snapshot().await?;
        let mut recovered = resource_set_from_payload(
            &current
                .records
                .iter()
                .find(|record| record.kind == crate::resources::records::RESOURCE_SET_KIND)
                .expect("resource-set record")
                .payload,
        )?;
        recovered.models[0].target_model = "provider/recovered".to_owned();
        let mutation = ResourceMutation::put(
            resource_set_key(&recovered.tenant_id, &recovered.instance_id),
            resource_set_payload(&recovered)?,
        );

        let started = Instant::now();
        let outcome = tokio::time::timeout(Duration::from_secs(5), service.recovery_mutate(Some(1), &[mutation]))
            .await
            .expect("recovery mutation must not wait for the hung publisher")?;
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "recovery must complete within the bounded wait"
        );
        assert_eq!(outcome.commit.revision, 2);
        assert_eq!(outcome.publication, PublishStatus::Published { revision: 2 });
        assert_eq!(service.status().revision, Some(2));
        assert_eq!(
            service.snapshot().expect("recovered snapshot").resources.models[0].target_model,
            "provider/recovered"
        );

        release.notify_waiters();
        hydration_task.abort();
        drop(hydration_task.await);
        Ok(())
    }

    #[test]
    fn recovered_payload_requires_hash_not_source() {
        let mut resources = ResourceSet {
            tenant_id: TenantId::new("tenant-a"),
            instance_id: InstanceId::new("gateway-a"),
            upstreams: Vec::new(),
            upstream_credentials: Vec::new(),
            auth_policies: Vec::new(),
            models: Vec::new(),
            subscriptions: Vec::new(),
            api_keys: vec![ApiKey {
                id: "key-a".to_owned(),
                tenant_id: TenantId::new("tenant-a"),
                username: "alice".to_owned(),
                groups: Vec::new(),
                subscription: "sub-a".to_owned(),
                key_hash: None,
                source: Some(SecretSource::env_var("KEY")),
                metadata: praxis_ai_apis::gateway::ApiKeyMetadata::default(),
                status: praxis_ai_apis::gateway::ApiKeyStatus::Active,
                revision: 0,
            }],
        };
        assert!(resource_set_payload(&resources).is_err());
        resources.api_keys[0].key_hash = Some(ApiKeyHash::new(hash_api_key(API_KEY).expect("hash")));
        resources.api_keys[0].source = None;
        assert!(resource_set_payload(&resources).is_ok());
    }
}
