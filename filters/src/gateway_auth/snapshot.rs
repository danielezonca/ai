// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Resource-store snapshot adapter for gateway authentication.
//!
//! The serving runtime owns `ResourceStore` and publishes immutable
//! `ResourceSnapshot` values. This module is the pure, transport-free
//! adaptation point: it filters records by the instance's configured tenant
//! and reconstructs the canonical gateway resource graph. It does not watch
//! files, open listeners, or know how the snapshot is published.

use std::fmt;

use praxis_ai_apis::gateway::{
    ApiKey, AuthPolicy, InstanceId, Model, ResourceSet, Subscription, TenantId, Upstream, UpstreamCredential,
};
use praxis_ai_store::{ResourceRecord, ResourceSnapshot, ResourceStore, ResourceStoreError};
use serde::de::DeserializeOwned;

/// A tenant-scoped gateway resource graph at one store revision.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GatewaySnapshot {
    /// Revision of the underlying resource store.
    pub revision: u64,
    /// Reconstructed canonical resources.
    pub resources: ResourceSet,
}

impl GatewaySnapshot {
    /// Wrap an already-assembled resource graph.
    #[must_use]
    pub fn from_resource_set(resources: ResourceSet) -> Self {
        Self { revision: 0, resources }
    }

    /// Adapt a store snapshot for `tenant`.
    ///
    /// A record may carry a complete [`ResourceSet`] payload. Otherwise the
    /// adapter assembles the graph from per-resource records whose `kind` is
    /// one of `api_key`, `subscription`, `auth_policy`, `model`, `upstream`,
    /// or `upstream_credential` (singular/plural and `-`/`_` spellings are
    /// accepted). Records for other tenants are ignored, and a payload whose
    /// own `tenant_id` differs from the record tenant is skipped rather than
    /// allowed to cross the tenant boundary.
    ///
    /// Trusted persistence must include `key_hash` in API-key payloads: the
    /// canonical type is write-only to serialization, so a normal
    /// `serde_json::to_value(ApiKey)` intentionally omits it.
    ///
    /// # Errors
    ///
    /// Returns [`SnapshotError`] when a recognized payload cannot be decoded
    /// or a complete resource set declares a different tenant.
    pub fn from_resource_snapshot(tenant: &TenantId, snapshot: &ResourceSnapshot) -> Result<Self, SnapshotError> {
        if let Some(resources) = find_embedded_resource_set(tenant, snapshot)? {
            return Ok(Self {
                revision: snapshot.revision,
                resources,
            });
        }
        Ok(Self {
            revision: snapshot.revision,
            resources: assemble_resource_set(tenant, snapshot)?,
        })
    }

    /// Adapt a store snapshot with an explicit instance identity.
    ///
    /// # Errors
    ///
    /// Returns [`SnapshotError`] under the same conditions as
    /// [`Self::from_resource_snapshot`].
    pub fn from_resource_snapshot_with_instance(
        tenant: &TenantId,
        instance: &InstanceId,
        snapshot: &ResourceSnapshot,
    ) -> Result<Self, SnapshotError> {
        let mut adapted = Self::from_resource_snapshot(tenant, snapshot)?;
        adapted.resources.instance_id = instance.clone();
        Ok(adapted)
    }
}

/// Why a resource snapshot could not be adapted.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum SnapshotError {
    /// The resource store read failed.
    Store(ResourceStoreError),
    /// A complete resource set declared a different tenant.
    TenantMismatch {
        /// Tenant configured on this gateway instance.
        expected: TenantId,
        /// Tenant found in the payload.
        actual: TenantId,
    },
    /// A recognized record payload could not be decoded.
    Deserialize {
        /// Record kind.
        kind: String,
        /// Record name.
        name: String,
        /// Decoder error.
        message: String,
    },
}

impl fmt::Display for SnapshotError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Store(error) => write!(f, "resource store read failed: {error}"),
            Self::TenantMismatch { expected, actual } => {
                write!(
                    f,
                    "resource snapshot tenant mismatch: expected {expected}, got {actual}"
                )
            },
            Self::Deserialize { kind, name, message } => {
                write!(f, "invalid {kind} resource {name:?}: {message}")
            },
        }
    }
}

impl std::error::Error for SnapshotError {}

impl From<ResourceStoreError> for SnapshotError {
    fn from(error: ResourceStoreError) -> Self {
        Self::Store(error)
    }
}

/// Read and adapt one consistent snapshot from a resource store.
///
/// # Errors
///
/// Returns [`SnapshotError::Store`] when the read fails and the adaptation
/// errors documented on [`GatewaySnapshot::from_resource_snapshot`].
pub async fn read_gateway_snapshot(
    store: &dyn ResourceStore,
    tenant: &TenantId,
) -> Result<GatewaySnapshot, SnapshotError> {
    let snapshot = store.read_snapshot().await?;
    GatewaySnapshot::from_resource_snapshot(tenant, &snapshot)
}

/// Find a complete resource-set payload, if the snapshot carries one.
fn find_embedded_resource_set(
    tenant: &TenantId,
    snapshot: &ResourceSnapshot,
) -> Result<Option<ResourceSet>, SnapshotError> {
    for record in snapshot
        .records
        .iter()
        .filter(|record| record.tenant == tenant.as_str())
    {
        if record.payload.get("tenant_id").is_none() || record.payload.get("instance_id").is_none() {
            continue;
        }
        let resources: ResourceSet = decode_record(record)?;
        if resources.tenant_id != *tenant {
            return Err(SnapshotError::TenantMismatch {
                expected: tenant.clone(),
                actual: resources.tenant_id,
            });
        }
        return Ok(Some(resources));
    }
    Ok(None)
}

/// Assemble per-resource records into a tenant-scoped graph.
#[expect(clippy::too_many_lines, reason = "explicit per-kind record adaptation")]
fn assemble_resource_set(tenant: &TenantId, snapshot: &ResourceSnapshot) -> Result<ResourceSet, SnapshotError> {
    let mut resources = empty_resource_set(tenant);
    for record in snapshot
        .records
        .iter()
        .filter(|record| record.tenant == tenant.as_str())
    {
        match normalize_kind(&record.kind).as_str() {
            "api_key" | "apikey" | "api_keys" => {
                let resource: ApiKey = decode_record(record)?;
                push_if_tenant(resource, tenant, &mut resources.api_keys, |item| &item.tenant_id);
            },
            "subscription" | "subscriptions" => {
                let resource: Subscription = decode_record(record)?;
                push_if_tenant(resource, tenant, &mut resources.subscriptions, |item| &item.tenant_id);
            },
            "auth_policy" | "authpolicy" | "auth_policies" => {
                let resource: AuthPolicy = decode_record(record)?;
                push_if_tenant(resource, tenant, &mut resources.auth_policies, |item| &item.tenant_id);
            },
            "model" | "models" => {
                let resource: Model = decode_record(record)?;
                push_if_tenant(resource, tenant, &mut resources.models, |item| &item.tenant_id);
            },
            "upstream" | "upstreams" => {
                let resource: Upstream = decode_record(record)?;
                push_if_tenant(resource, tenant, &mut resources.upstreams, |item| &item.tenant_id);
            },
            "upstream_credential" | "upstream_credentials" => {
                let resource: UpstreamCredential = decode_record(record)?;
                push_if_tenant(resource, tenant, &mut resources.upstream_credentials, |item| {
                    &item.tenant_id
                });
            },
            _ => {},
        }
    }
    Ok(resources)
}

/// Build an empty graph for the configured tenant.
fn empty_resource_set(tenant: &TenantId) -> ResourceSet {
    ResourceSet {
        tenant_id: tenant.clone(),
        instance_id: InstanceId::new("resource-snapshot"),
        upstreams: Vec::new(),
        upstream_credentials: Vec::new(),
        auth_policies: Vec::new(),
        models: Vec::new(),
        subscriptions: Vec::new(),
        api_keys: Vec::new(),
    }
}

/// Normalize a resource-kind spelling for matching.
fn normalize_kind(kind: &str) -> String {
    kind.trim().to_ascii_lowercase().replace('-', "_")
}

/// Decode one record payload.
fn decode_record<T: DeserializeOwned>(record: &ResourceRecord) -> Result<T, SnapshotError> {
    serde_json::from_value(record.payload.clone()).map_err(|error| SnapshotError::Deserialize {
        kind: record.kind.clone(),
        name: record.name.clone(),
        message: error.to_string(),
    })
}

/// Append a decoded resource only when its payload tenant matches the record tenant.
fn push_if_tenant<T>(
    resource: T,
    tenant: &TenantId,
    destination: &mut Vec<T>,
    resource_tenant: impl FnOnce(&T) -> &TenantId,
) {
    if resource_tenant(&resource) == tenant {
        destination.push(resource);
    }
}

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    reason = "tests"
)]
mod tests {
    use praxis_ai_store::{ResourceKey, ResourceRecord};
    use serde_json::json;

    use super::*;
    use crate::gateway_auth::key::hash_api_key_parts;

    const TENANT: &str = "tenant-a";

    fn key() -> ApiKey {
        ApiKey {
            id: "key-a".to_owned(),
            tenant_id: TenantId::new(TENANT),
            username: "alice".to_owned(),
            groups: vec!["ml".to_owned()],
            subscription: "sub-a".to_owned(),
            key_hash: Some(praxis_ai_apis::gateway::ApiKeyHash::new(hash_api_key_parts(
                "embedded", "secret",
            ))),
            source: None,
            metadata: praxis_ai_apis::gateway::ApiKeyMetadata::default(),
            status: praxis_ai_apis::gateway::ApiKeyStatus::Active,
            revision: 0,
        }
    }

    fn subscription() -> Subscription {
        Subscription {
            id: praxis_ai_apis::gateway::NamespacedId::new("ns", "sub-a"),
            tenant_id: TenantId::new(TENANT),
            owner: praxis_ai_apis::gateway::Owner {
                users: vec!["alice".to_owned()],
                groups: Vec::new(),
            },
            model_refs: Vec::new(),
            auth_policy: None,
            priority: 0,
            revision: 0,
        }
    }

    #[test]
    fn adapts_a_complete_resource_set_payload() {
        let resources = ResourceSet {
            tenant_id: TenantId::new(TENANT),
            instance_id: InstanceId::new("gateway-a"),
            upstreams: Vec::new(),
            upstream_credentials: Vec::new(),
            auth_policies: Vec::new(),
            models: Vec::new(),
            subscriptions: vec![subscription()],
            api_keys: vec![key()],
        };
        let mut payload = serde_json::to_value(&resources).expect("serialize resource set");
        // Trusted persistence writes the hash directly; normal serialization
        // intentionally omits it.
        payload["api_keys"][0]["key_hash"] = json!(hash_api_key_parts("embedded", "secret"));
        let record = ResourceRecord::new(ResourceKey::new(TENANT, "gateway", "ns", "snapshot"), 3, payload);
        let snapshot = ResourceSnapshot {
            revision: 9,
            records: vec![record],
        };

        let adapted =
            GatewaySnapshot::from_resource_snapshot(&TenantId::new(TENANT), &snapshot).expect("adapt snapshot");
        assert_eq!(adapted.revision, 9);
        assert_eq!(adapted.resources, resources);
    }

    #[test]
    #[expect(clippy::too_many_lines, reason = "one linear snapshot-adapter scenario")]
    fn assembles_per_resource_records_and_filters_other_tenants() {
        let key_record = ResourceRecord::new(
            ResourceKey::new(TENANT, "api_key", "ns", "key-a"),
            2,
            json!({
                "id": "key-a",
                "tenant_id": TENANT,
                "username": "alice",
                "groups": ["ml"],
                "subscription": "sub-a",
                "key_hash": hash_api_key_parts("embedded", "secret"),
            }),
        );
        let subscription_record = ResourceRecord::new(
            ResourceKey::new(TENANT, "subscriptions", "ns", "sub-a"),
            2,
            json!({
                "id": "ns/sub-a",
                "tenant_id": TENANT,
                "owner": {"users": ["alice"]},
            }),
        );
        let foreign = ResourceRecord::new(
            ResourceKey::new("tenant-b", "api_key", "ns", "key-b"),
            2,
            json!({
                "id": "key-b",
                "tenant_id": "tenant-b",
                "username": "mallory",
                "subscription": "sub-b",
            }),
        );
        let mismatched_payload = ResourceRecord::new(
            ResourceKey::new(TENANT, "api_key", "ns", "key-c"),
            2,
            json!({
                "id": "key-c",
                "tenant_id": "tenant-b",
                "username": "mallory",
                "subscription": "sub-b",
            }),
        );
        let snapshot = ResourceSnapshot {
            revision: 4,
            records: vec![key_record, subscription_record, foreign, mismatched_payload],
        };

        let adapted =
            GatewaySnapshot::from_resource_snapshot(&TenantId::new(TENANT), &snapshot).expect("assemble snapshot");
        assert_eq!(adapted.resources.api_keys, vec![key()]);
        assert_eq!(adapted.resources.subscriptions, vec![subscription()]);
        assert_eq!(adapted.resources.tenant_id, TenantId::new(TENANT));
    }

    #[test]
    fn malformed_recognized_payload_fails_closed() {
        let record = ResourceRecord::new(
            ResourceKey::new(TENANT, "model", "ns", "broken"),
            1,
            json!({"id": "ns/broken"}),
        );
        let snapshot = ResourceSnapshot {
            revision: 1,
            records: vec![record],
        };
        let error = GatewaySnapshot::from_resource_snapshot(&TenantId::new(TENANT), &snapshot)
            .expect_err("malformed model must fail");
        assert!(
            matches!(&error, SnapshotError::Deserialize { kind, .. } if kind == "model"),
            "{error:?}"
        );
    }
}
