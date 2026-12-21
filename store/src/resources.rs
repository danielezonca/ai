// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Independent revisioned resource persistence contract.
//!
//! The contract in this module is intentionally separate from
//! [`ResponseStore`](crate::ResponseStore) and
//! [`ConversationItemStore`](crate::ConversationItemStore). It stores
//! opaque JSON payloads keyed by `(tenant, kind, namespace, name)` and
//! exposes a single monotonically increasing revision for the whole store.
//! API resource types are adapted to these storage records by a higher
//! layer.

#[cfg(any(test, feature = "test-support"))]
use std::collections::BTreeMap;
use std::fmt;

use async_trait::async_trait;
use serde_json::Value;

/// Current resource-store schema version understood by this contract.
pub const RESOURCE_STORE_SCHEMA_VERSION: u32 = 2;

/// Tenant-qualified identity of a stored resource.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ResourceKey {
    /// Tenant that owns the resource.
    pub tenant: String,
    /// Resource kind, for example a configuration type.
    pub kind: String,
    /// Namespace within the tenant and kind.
    pub namespace: String,
    /// Name within the namespace.
    pub name: String,
}

impl ResourceKey {
    /// Create a resource key from its four components.
    #[must_use]
    pub fn new(
        tenant: impl Into<String>,
        kind: impl Into<String>,
        namespace: impl Into<String>,
        name: impl Into<String>,
    ) -> Self {
        Self {
            tenant: tenant.into(),
            kind: kind.into(),
            namespace: namespace.into(),
            name: name.into(),
        }
    }

    /// Reject empty identity components and embedded NUL characters.
    ///
    /// # Errors
    ///
    /// Returns [`ResourceStoreError::InvalidInput`] when tenant, kind, or name
    /// is empty, or when any component contains a NUL character.
    pub fn validate(&self) -> Result<(), ResourceStoreError> {
        if self.tenant.is_empty() || self.kind.is_empty() || self.name.is_empty() {
            return Err(ResourceStoreError::InvalidInput(
                "resource tenant, kind, and name must not be empty".to_owned(),
            ));
        }
        if [&self.tenant, &self.kind, &self.namespace, &self.name]
            .iter()
            .any(|component| component.contains('\0'))
        {
            return Err(ResourceStoreError::InvalidInput(
                "resource key components must not contain NUL".to_owned(),
            ));
        }
        Ok(())
    }
}

/// A storage-level resource record.
#[derive(Clone, Debug, PartialEq)]
pub struct ResourceRecord {
    /// Tenant that owns the resource.
    pub tenant: String,
    /// Resource kind.
    pub kind: String,
    /// Namespace within the tenant and kind.
    pub namespace: String,
    /// Name within the namespace.
    pub name: String,
    /// Revision at which this version of the resource was written.
    pub revision: u64,
    /// Opaque JSON payload.
    pub payload: Value,
}

impl ResourceRecord {
    /// Build a record from its key, revision, and payload.
    #[must_use]
    pub fn new(key: ResourceKey, revision: u64, payload: Value) -> Self {
        Self {
            tenant: key.tenant,
            kind: key.kind,
            namespace: key.namespace,
            name: key.name,
            revision,
            payload,
        }
    }

    /// Return the record's identity key.
    #[must_use]
    pub fn key(&self) -> ResourceKey {
        ResourceKey::new(&self.tenant, &self.kind, &self.namespace, &self.name)
    }
}

/// A point-in-time consistent view of every resource in the store.
#[derive(Clone, Debug, PartialEq)]
pub struct ResourceSnapshot {
    /// Store revision observed by the snapshot.
    pub revision: u64,
    /// Records ordered by `(tenant, kind, namespace, name)`.
    pub records: Vec<ResourceRecord>,
}

/// Metadata describing an initialized resource-store instance.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResourceStoreMetadata {
    /// Schema version of the backing store.
    pub schema_version: u32,
    /// Current committed revision.
    pub revision: u64,
}

/// One atomic change within a resource mutation batch.
#[derive(Clone, Debug, PartialEq)]
pub enum ResourceMutation {
    /// Insert or replace a resource payload.
    Put {
        /// Identity of the resource to write.
        key: ResourceKey,
        /// Opaque JSON payload.
        payload: Value,
    },
    /// Delete a resource. Deleting an absent key is a no-op.
    Delete {
        /// Identity of the resource to delete.
        key: ResourceKey,
    },
}

impl ResourceMutation {
    /// Create an upsert mutation.
    #[must_use]
    pub fn put(key: ResourceKey, payload: Value) -> Self {
        Self::Put { key, payload }
    }

    /// Create a delete mutation.
    #[must_use]
    pub fn delete(key: ResourceKey) -> Self {
        Self::Delete { key }
    }

    /// Return the key targeted by this mutation.
    #[must_use]
    pub fn key(&self) -> &ResourceKey {
        match self {
            Self::Put { key, .. } | Self::Delete { key } => key,
        }
    }
}

/// Result of a committed mutation or bootstrap operation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResourceCommit {
    /// Store revision after the operation.
    pub revision: u64,
    /// Number of records inserted, replaced, or deleted.
    pub mutated: usize,
}

/// Errors from resource-store operations.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ResourceStoreError {
    /// The store has not been initialized.
    NotInitialized,
    /// The store already contains a revision or records and cannot bootstrap.
    AlreadyInitialized,
    /// An optimistic revision precondition failed.
    RevisionConflict {
        /// Revision the caller expected.
        expected: u64,
        /// Revision currently committed.
        actual: u64,
    },
    /// Client-supplied keys or mutations are invalid.
    InvalidInput(String),
    /// JSON serialization or deserialization failed.
    Serialization(String),
    /// The backing store failed.
    Database(String),
    /// The backing store is unavailable.
    Unavailable(String),
}

impl fmt::Display for ResourceStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotInitialized => write!(f, "resource store is not initialized"),
            Self::AlreadyInitialized => write!(f, "resource store is already initialized"),
            Self::RevisionConflict { expected, actual } => {
                write!(f, "resource revision conflict: expected {expected}, actual {actual}")
            },
            Self::InvalidInput(message) => write!(f, "invalid resource input: {message}"),
            Self::Serialization(message) => write!(f, "resource serialization error: {message}"),
            Self::Database(message) => write!(f, "resource database error: {message}"),
            Self::Unavailable(message) => write!(f, "resource store unavailable: {message}"),
        }
    }
}

impl std::error::Error for ResourceStoreError {}

/// Async persistence contract for revisioned resources.
///
/// Implementations must make each mutation batch atomic, assign a
/// monotonically increasing store revision to every change, and return
/// snapshots whose records and revision come from one consistent read.
#[async_trait]
pub trait ResourceStore: Send + Sync {
    /// Create or validate the backing schema and return instance metadata.
    ///
    /// Implementations must make this operation idempotent.
    async fn initialize(&self) -> Result<ResourceStoreMetadata, ResourceStoreError>;

    /// Return metadata for the initialized instance.
    async fn instance_metadata(&self) -> Result<ResourceStoreMetadata, ResourceStoreError>;

    /// Return the current committed revision.
    async fn current_revision(&self) -> Result<u64, ResourceStoreError>;

    /// Read every resource and the revision at one consistent point in time.
    async fn read_snapshot(&self) -> Result<ResourceSnapshot, ResourceStoreError>;

    /// Atomically apply `mutations`.
    ///
    /// When `expected_revision` is `Some`, the batch commits only if the
    /// store is at that revision; otherwise it returns
    /// [`ResourceStoreError::RevisionConflict`] and writes nothing. An empty
    /// batch is a no-op that returns the current revision. Deletes of absent
    /// keys are no-ops and do not advance the revision.
    async fn mutate(
        &self,
        expected_revision: Option<u64>,
        mutations: &[ResourceMutation],
    ) -> Result<ResourceCommit, ResourceStoreError>;

    /// Atomically seed an empty store with `records`.
    ///
    /// Bootstrap succeeds only before any mutation has committed. The
    /// records' supplied revisions are replaced by the bootstrap revision.
    /// Duplicate keys reject the whole batch and leave the store empty.
    async fn bootstrap(&self, records: &[ResourceRecord]) -> Result<ResourceCommit, ResourceStoreError>;
}

/// Validate a mutation batch before it reaches the in-memory backend.
#[cfg(any(test, feature = "test-support"))]
fn validate_mutations(mutations: &[ResourceMutation]) -> Result<(), ResourceStoreError> {
    let mut seen = std::collections::BTreeSet::new();
    for mutation in mutations {
        let key = mutation.key();
        key.validate()?;
        if !seen.insert(key) {
            return Err(ResourceStoreError::InvalidInput(format!(
                "duplicate resource key in mutation batch: {}/{}/{}/{}",
                key.tenant, key.kind, key.namespace, key.name
            )));
        }
    }
    Ok(())
}

/// Validate records supplied to an in-memory bootstrap.
#[cfg(any(test, feature = "test-support"))]
fn validate_bootstrap_records(records: &[ResourceRecord]) -> Result<(), ResourceStoreError> {
    if records.is_empty() {
        return Err(ResourceStoreError::InvalidInput(
            "bootstrap requires at least one resource".to_owned(),
        ));
    }
    let mut seen = std::collections::BTreeSet::new();
    for record in records {
        let key = record.key();
        key.validate()?;
        if !seen.insert(key) {
            return Err(ResourceStoreError::InvalidInput(format!(
                "duplicate resource key in bootstrap: {}/{}/{}/{}",
                record.tenant, record.kind, record.namespace, record.name
            )));
        }
    }
    Ok(())
}

/// Deterministic in-memory implementation used by contract tests.
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, Default)]
pub struct InMemoryResourceStore {
    /// Mutex-protected store state.
    inner: std::sync::Mutex<InMemoryState>,
}

/// All state guarded by the in-memory store's mutex.
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, Default)]
struct InMemoryState {
    /// Whether the instance has been initialized.
    initialized: bool,
    /// Current committed revision.
    revision: u64,
    /// Records keyed by their full identity.
    records: BTreeMap<ResourceKey, (u64, Value)>,
}

#[cfg(any(test, feature = "test-support"))]
impl InMemoryResourceStore {
    /// Create an initialized, empty in-memory store.
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: std::sync::Mutex::new(InMemoryState {
                initialized: true,
                revision: 0,
                records: BTreeMap::new(),
            }),
        }
    }

    /// Lock the state, mapping poison to an unavailable error.
    fn lock(&self) -> Result<std::sync::MutexGuard<'_, InMemoryState>, ResourceStoreError> {
        self.inner
            .lock()
            .map_err(|err| ResourceStoreError::Unavailable(format!("in-memory mutex poisoned: {err}")))
    }

    /// Read metadata from locked state.
    fn metadata(state: &InMemoryState) -> Result<ResourceStoreMetadata, ResourceStoreError> {
        if !state.initialized {
            return Err(ResourceStoreError::NotInitialized);
        }
        Ok(ResourceStoreMetadata {
            schema_version: RESOURCE_STORE_SCHEMA_VERSION,
            revision: state.revision,
        })
    }
}

#[cfg(any(test, feature = "test-support"))]
#[async_trait]
#[expect(
    clippy::too_many_lines,
    reason = "the in-memory contract implementation is kept together for parity with the SQLite backend"
)]
impl ResourceStore for InMemoryResourceStore {
    async fn initialize(&self) -> Result<ResourceStoreMetadata, ResourceStoreError> {
        let mut state = self.lock()?;
        state.initialized = true;
        let metadata = Self::metadata(&state)?;
        drop(state);
        Ok(metadata)
    }

    async fn instance_metadata(&self) -> Result<ResourceStoreMetadata, ResourceStoreError> {
        let state = self.lock()?;
        Self::metadata(&state)
    }

    async fn current_revision(&self) -> Result<u64, ResourceStoreError> {
        let state = self.lock()?;
        Ok(Self::metadata(&state)?.revision)
    }

    async fn read_snapshot(&self) -> Result<ResourceSnapshot, ResourceStoreError> {
        let state = self.lock()?;
        let metadata = Self::metadata(&state)?;
        let records = state
            .records
            .iter()
            .map(|(key, (revision, payload))| ResourceRecord {
                tenant: key.tenant.clone(),
                kind: key.kind.clone(),
                namespace: key.namespace.clone(),
                name: key.name.clone(),
                revision: *revision,
                payload: payload.clone(),
            })
            .collect();
        drop(state);
        Ok(ResourceSnapshot {
            revision: metadata.revision,
            records,
        })
    }

    async fn mutate(
        &self,
        expected_revision: Option<u64>,
        mutations: &[ResourceMutation],
    ) -> Result<ResourceCommit, ResourceStoreError> {
        validate_mutations(mutations)?;
        let mut state = self.lock()?;
        let metadata = Self::metadata(&state)?;
        if let Some(expected) = expected_revision
            && expected != metadata.revision
        {
            return Err(ResourceStoreError::RevisionConflict {
                expected,
                actual: metadata.revision,
            });
        }
        if mutations.is_empty() {
            return Ok(ResourceCommit {
                revision: metadata.revision,
                mutated: 0,
            });
        }
        let next_revision = metadata
            .revision
            .checked_add(1)
            .ok_or_else(|| ResourceStoreError::Database("resource revision overflow".to_owned()))?;
        let mut mutated = 0;
        for mutation in mutations {
            match mutation {
                ResourceMutation::Put { key, payload } => {
                    state.records.insert(key.clone(), (next_revision, payload.clone()));
                    mutated += 1;
                },
                ResourceMutation::Delete { key } => {
                    if state.records.remove(key).is_some() {
                        mutated += 1;
                    }
                },
            }
        }
        if mutated > 0 {
            state.revision = next_revision;
        }
        Ok(ResourceCommit {
            revision: state.revision,
            mutated,
        })
    }

    async fn bootstrap(&self, records: &[ResourceRecord]) -> Result<ResourceCommit, ResourceStoreError> {
        validate_bootstrap_records(records)?;
        let mut state = self.lock()?;
        if !state.initialized {
            return Err(ResourceStoreError::NotInitialized);
        }
        if state.revision != 0 || !state.records.is_empty() {
            return Err(ResourceStoreError::AlreadyInitialized);
        }
        let mut staged = BTreeMap::new();
        for record in records {
            staged.insert(record.key(), (1, record.payload.clone()));
        }
        let count = staged.len();
        state.records = staged;
        state.revision = 1;
        drop(state);
        Ok(ResourceCommit {
            revision: 1,
            mutated: count,
        })
    }
}

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(clippy::unwrap_used, clippy::expect_used, reason = "tests")]
mod tests {
    use super::*;

    #[tokio::test]
    #[expect(clippy::too_many_lines, reason = "one linear contract scenario")]
    async fn memory_crud_revisions_and_snapshot_are_consistent() -> Result<(), Box<dyn std::error::Error>> {
        let store = InMemoryResourceStore::new();
        let key = ResourceKey::new("tenant-a", "config", "ns", "main");
        assert_eq!(store.current_revision().await?, 0);
        assert!(store.read_snapshot().await?.records.is_empty());

        let first = store
            .mutate(None, &[ResourceMutation::put(key.clone(), serde_json::json!({"v": 1}))])
            .await?;
        assert_eq!(
            first,
            ResourceCommit {
                revision: 1,
                mutated: 1
            }
        );
        let second = store
            .mutate(
                Some(1),
                &[ResourceMutation::put(key.clone(), serde_json::json!({"v": 2}))],
            )
            .await?;
        assert_eq!(
            second,
            ResourceCommit {
                revision: 2,
                mutated: 1
            }
        );

        let snapshot = store.read_snapshot().await?;
        assert_eq!(snapshot.revision, 2);
        assert_eq!(snapshot.records.len(), 1);
        let stored = snapshot.records.first().ok_or("stored record missing")?;
        assert_eq!(stored.revision, 2);
        assert_eq!(stored.payload, serde_json::json!({"v": 2}));

        let deleted = store.mutate(Some(2), &[ResourceMutation::delete(key.clone())]).await?;
        assert_eq!(
            deleted,
            ResourceCommit {
                revision: 3,
                mutated: 1
            }
        );
        assert!(store.read_snapshot().await?.records.is_empty());
        let missing = store.mutate(None, &[ResourceMutation::delete(key)]).await?;
        assert_eq!(
            missing,
            ResourceCommit {
                revision: 3,
                mutated: 0
            }
        );
        Ok(())
    }

    #[tokio::test]
    #[expect(clippy::too_many_lines, reason = "one linear bootstrap and conflict scenario")]
    async fn memory_bootstrap_is_atomic_and_revision_conflicts_leave_state_unchanged()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = InMemoryResourceStore::new();
        let duplicate = ResourceRecord::new(
            ResourceKey::new("tenant-a", "config", "ns", "main"),
            99,
            serde_json::json!({"ignored_revision": true}),
        );
        let err = store
            .bootstrap(&[duplicate.clone(), duplicate])
            .await
            .expect_err("duplicate bootstrap keys must fail");
        assert!(matches!(err, ResourceStoreError::InvalidInput(_)));
        assert_eq!(store.current_revision().await?, 0);
        assert!(store.read_snapshot().await?.records.is_empty());

        let record = ResourceRecord::new(
            ResourceKey::new("tenant-a", "config", "ns", "main"),
            99,
            serde_json::json!({"seed": true}),
        );
        let commit = store.bootstrap(&[record]).await?;
        assert_eq!(
            commit,
            ResourceCommit {
                revision: 1,
                mutated: 1
            }
        );
        let snapshot = store.read_snapshot().await?;
        let stored = snapshot.records.first().ok_or("bootstrap record missing")?;
        assert_eq!(stored.revision, 1);
        assert_eq!(stored.payload, serde_json::json!({"seed": true}));

        let err = store
            .bootstrap(&[ResourceRecord::new(
                ResourceKey::new("tenant-b", "config", "ns", "other"),
                1,
                serde_json::json!({}),
            )])
            .await
            .expect_err("second bootstrap must fail");
        assert_eq!(err, ResourceStoreError::AlreadyInitialized);

        let err = store
            .mutate(
                Some(0),
                &[ResourceMutation::put(
                    ResourceKey::new("tenant-a", "config", "ns", "main"),
                    serde_json::json!({"stale": true}),
                )],
            )
            .await
            .expect_err("stale revision must fail");
        assert_eq!(err, ResourceStoreError::RevisionConflict { expected: 0, actual: 1 });
        let snapshot = store.read_snapshot().await?;
        let stored = snapshot.records.first().ok_or("bootstrap record missing")?;
        assert_eq!(stored.payload, serde_json::json!({"seed": true}));
        Ok(())
    }
}
