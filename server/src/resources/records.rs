// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Persistence records for a bootstrapped gateway resource graph.
//!
//! Initialization writes three records in one atomic bootstrap: the complete
//! canonical [`ResourceSet`] (including write-only API-key hashes), a small
//! instance-metadata record, and the persistent [`AdminState`]. The metadata
//! and admin payloads deliberately use `tenant` and `instance` field names so
//! they cannot be mistaken for an embedded resource-set payload by the serving
//! snapshot adapter.

use std::fmt;

use praxis_ai_apis::gateway::{AdminState, InstanceId, ResourceSet, TenantId};
use praxis_ai_store::{RESOURCE_STORE_SCHEMA_VERSION, ResourceKey, ResourceRecord};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Record kind for the complete canonical resource graph.
pub const RESOURCE_SET_KIND: &str = "gateway_resource_set";

/// Record kind for instance bootstrap metadata.
pub const INSTANCE_METADATA_KIND: &str = "gateway_instance_metadata";

/// Namespace used by bootstrap-owned records.
pub const RECORD_NAMESPACE: &str = "system";

/// Record kind for persistent administrator state.
pub const ADMIN_STATE_KIND: &str = "admin_state";

/// Record kind for durable administrative audit events.
pub const ADMIN_AUDIT_KIND: &str = "admin_audit";

/// Location of a bootstrap-owned record.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordLocator {
    /// Resource kind.
    pub kind: String,
    /// Resource namespace.
    pub namespace: String,
    /// Resource name.
    pub name: String,
}

impl From<&ResourceKey> for RecordLocator {
    fn from(key: &ResourceKey) -> Self {
        Self {
            kind: key.kind.clone(),
            namespace: key.namespace.clone(),
            name: key.name.clone(),
        }
    }
}

/// Non-secret metadata written atomically with the resource graph.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstanceMetadata {
    /// Tenant configured for this gateway instance.
    #[serde(rename = "tenant")]
    pub tenant_id: TenantId,
    /// Stable identity of this gateway instance.
    #[serde(rename = "instance")]
    pub instance_id: InstanceId,
    /// Resource-store schema version at bootstrap time.
    pub schema_version: u32,
    /// Location of the complete resource-set record.
    pub resource_set: RecordLocator,
}

/// Why a canonical resource graph could not be converted to storage records.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ResourceRecordError {
    /// JSON serialization failed.
    Serialization(String),
    /// An API key still carried an unresolved environment/file source.
    UnresolvedApiKey {
        /// Stable non-secret API-key identifier.
        api_key: String,
    },
    /// An API key had neither a source nor a stored hash.
    MissingApiKeyHash {
        /// Stable non-secret API-key identifier.
        api_key: String,
    },
    /// A stored resource-set payload could not be decoded.
    InvalidResourceSet,
}

impl fmt::Display for ResourceRecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Serialization(message) => write!(f, "resource record serialization failed: {message}"),
            Self::UnresolvedApiKey { api_key } => {
                write!(f, "API key '{api_key}' still has an unresolved source")
            },
            Self::MissingApiKeyHash { api_key } => {
                write!(f, "API key '{api_key}' has no stored hash")
            },
            Self::InvalidResourceSet => f.write_str("stored resource-set payload is invalid"),
        }
    }
}

impl std::error::Error for ResourceRecordError {}

/// Key for the complete resource-set record.
#[must_use]
pub fn resource_set_key(tenant_id: &TenantId, instance_id: &InstanceId) -> ResourceKey {
    ResourceKey::new(
        tenant_id.as_str(),
        RESOURCE_SET_KIND,
        RECORD_NAMESPACE,
        instance_id.as_str(),
    )
}

/// Key for the instance-metadata record.
#[must_use]
pub fn instance_metadata_key(tenant_id: &TenantId, instance_id: &InstanceId) -> ResourceKey {
    ResourceKey::new(
        tenant_id.as_str(),
        INSTANCE_METADATA_KIND,
        RECORD_NAMESPACE,
        instance_id.as_str(),
    )
}

/// Key for the persistent admin-state record.
#[must_use]
pub fn admin_state_key(tenant_id: &TenantId, instance_id: &InstanceId) -> ResourceKey {
    ResourceKey::new(
        tenant_id.as_str(),
        ADMIN_STATE_KIND,
        RECORD_NAMESPACE,
        instance_id.as_str(),
    )
}

/// Key for one administrative audit event.
#[must_use]
pub fn admin_audit_key(tenant_id: &TenantId, event_id: &str) -> ResourceKey {
    ResourceKey::new(tenant_id.as_str(), ADMIN_AUDIT_KIND, RECORD_NAMESPACE, event_id)
}

/// Serialize a resource set for trusted persistence, including write-only
/// API-key hashes.
///
/// # Errors
///
/// Returns [`ResourceRecordError::UnresolvedApiKey`] when an API key still has
/// an environment/file source, [`ResourceRecordError::MissingApiKeyHash`] when
/// it has no hash, and [`ResourceRecordError::Serialization`] when JSON
/// serialization fails.
pub fn resource_set_payload(resources: &ResourceSet) -> Result<Value, ResourceRecordError> {
    let mut value =
        serde_json::to_value(resources).map_err(|error| ResourceRecordError::Serialization(error.to_string()))?;
    let Some(api_keys) = value.get_mut("api_keys").and_then(Value::as_array_mut) else {
        if resources.api_keys.is_empty() {
            return Ok(value);
        }
        return Err(ResourceRecordError::InvalidResourceSet);
    };
    if api_keys.len() != resources.api_keys.len() {
        return Err(ResourceRecordError::InvalidResourceSet);
    }
    for (payload, api_key) in api_keys.iter_mut().zip(&resources.api_keys) {
        if api_key.source.is_some() {
            return Err(ResourceRecordError::UnresolvedApiKey {
                api_key: api_key.id.clone(),
            });
        }
        let Some(key_hash) = api_key.key_hash.as_ref() else {
            return Err(ResourceRecordError::MissingApiKeyHash {
                api_key: api_key.id.clone(),
            });
        };
        let Some(object) = payload.as_object_mut() else {
            return Err(ResourceRecordError::InvalidResourceSet);
        };
        object.insert("key_hash".to_owned(), Value::String(key_hash.as_str().to_owned()));
    }
    Ok(value)
}

/// Decode a complete resource-set payload read from trusted persistence.
///
/// # Errors
///
/// Returns [`ResourceRecordError::InvalidResourceSet`] when the payload is not
/// a canonical resource set.
pub fn resource_set_from_payload(payload: &Value) -> Result<ResourceSet, ResourceRecordError> {
    serde_json::from_value(payload.clone()).map_err(|_error| ResourceRecordError::InvalidResourceSet)
}

/// Build the complete resource-set record for `resources`.
///
/// # Errors
///
/// Returns the errors documented on [`resource_set_payload`].
pub fn resource_set_record(resources: &ResourceSet) -> Result<ResourceRecord, ResourceRecordError> {
    Ok(ResourceRecord::new(
        resource_set_key(&resources.tenant_id, &resources.instance_id),
        0,
        resource_set_payload(resources)?,
    ))
}

/// Build the instance-metadata record for `resources`.
#[must_use]
pub fn instance_metadata_record(resources: &ResourceSet) -> ResourceRecord {
    let key = instance_metadata_key(&resources.tenant_id, &resources.instance_id);
    let metadata = InstanceMetadata {
        tenant_id: resources.tenant_id.clone(),
        instance_id: resources.instance_id.clone(),
        schema_version: RESOURCE_STORE_SCHEMA_VERSION,
        resource_set: RecordLocator::from(&resource_set_key(&resources.tenant_id, &resources.instance_id)),
    };
    let payload = serde_json::to_value(metadata).unwrap_or_else(|_error| Value::Object(serde_json::Map::new()));
    ResourceRecord::new(key, 0, payload)
}

/// Build the complete record set for atomic bootstrap.
///
/// # Errors
///
/// Returns the errors documented on [`resource_set_payload`].
pub fn bootstrap_records(
    resources: &ResourceSet,
    admin_state: &AdminState,
) -> Result<Vec<ResourceRecord>, ResourceRecordError> {
    let admin_payload =
        serde_json::to_value(admin_state).map_err(|error| ResourceRecordError::Serialization(error.to_string()))?;
    Ok(vec![
        resource_set_record(resources)?,
        instance_metadata_record(resources),
        ResourceRecord::new(
            admin_state_key(&resources.tenant_id, &resources.instance_id),
            0,
            admin_payload,
        ),
    ])
}

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::unwrap_used,
    reason = "tests"
)]
mod tests {
    use praxis_ai_apis::gateway::{
        ApiKey, ApiKeyHash, ApiKeyMetadata, ApiKeyStatus, AuthPolicy, InstanceId, Model, ModelKind, NamespacedId,
        Owner, Subscription, Upstream, UpstreamCredential, UpstreamEndpoint,
    };

    use super::*;

    fn resources() -> ResourceSet {
        let tenant = TenantId::new("tenant-a");
        ResourceSet {
            tenant_id: tenant.clone(),
            instance_id: InstanceId::new("gateway-a"),
            upstreams: vec![Upstream {
                id: NamespacedId::new("ns", "upstream-a"),
                tenant_id: tenant.clone(),
                endpoint: UpstreamEndpoint {
                    host: "127.0.0.1".to_owned(),
                    port: 8080,
                    tls: None,
                },
                credential: Some(NamespacedId::new("ns", "credential-a")),
                revision: 0,
            }],
            upstream_credentials: vec![UpstreamCredential {
                id: NamespacedId::new("ns", "credential-a"),
                tenant_id: tenant.clone(),
                display_name: "Local".to_owned(),
                source: praxis_ai_apis::gateway::SecretSource::env_var("UPSTREAM_TOKEN"),
                header_name: Some("Authorization".to_owned()),
                header_prefix: Some("Bearer".to_owned()),
                revision: 0,
            }],
            auth_policies: vec![AuthPolicy {
                id: NamespacedId::new("ns", "policy-a"),
                tenant_id: tenant.clone(),
                users: vec!["alice".to_owned()],
                groups: Vec::new(),
                model_refs: vec![NamespacedId::new("ns", "model-a")],
                revision: 0,
            }],
            models: vec![Model {
                id: NamespacedId::new("ns", "model-a"),
                tenant_id: tenant.clone(),
                kind: ModelKind::External,
                model_id: "model-a".to_owned(),
                aliases: vec!["alias-a".to_owned()],
                upstream: NamespacedId::new("ns", "upstream-a"),
                target_model: "provider/model-a".to_owned(),
                api_format: "openai".to_owned(),
                credential: Some(NamespacedId::new("ns", "credential-a")),
                auth_policy: Some(NamespacedId::new("ns", "policy-a")),
                revision: 0,
            }],
            subscriptions: vec![Subscription {
                id: NamespacedId::new("ns", "sub-a"),
                tenant_id: tenant.clone(),
                owner: Owner {
                    users: vec!["alice".to_owned()],
                    groups: Vec::new(),
                },
                model_refs: vec![NamespacedId::new("ns", "model-a")],
                auth_policy: Some(NamespacedId::new("ns", "policy-a")),
                priority: 0,
                revision: 0,
            }],
            api_keys: vec![ApiKey {
                id: "key-a".to_owned(),
                tenant_id: tenant,
                username: "alice".to_owned(),
                groups: vec!["ml".to_owned()],
                subscription: "sub-a".to_owned(),
                key_hash: Some(ApiKeyHash::new("0123abcd")),
                source: None,
                metadata: ApiKeyMetadata::default(),
                status: ApiKeyStatus::Active,
                revision: 0,
            }],
        }
    }

    #[test]
    fn payload_includes_write_only_key_hash_and_round_trips() {
        let resources = resources();
        let payload = resource_set_payload(&resources).expect("payload");
        assert_eq!(payload["api_keys"][0]["key_hash"], "0123abcd");
        assert!(payload["api_keys"][0].get("source").is_none());
        assert_eq!(resource_set_from_payload(&payload).expect("decode"), resources);
    }

    #[test]
    fn metadata_cannot_be_mistaken_for_an_embedded_resource_set() {
        let resources = resources();
        let record = instance_metadata_record(&resources);
        assert!(record.payload.get("tenant_id").is_none());
        assert!(record.payload.get("instance_id").is_none());
        let metadata: InstanceMetadata = serde_json::from_value(record.payload).expect("metadata payload must decode");
        assert_eq!(metadata.tenant_id, resources.tenant_id);
        assert_eq!(metadata.instance_id, resources.instance_id);
    }

    #[test]
    fn bootstrap_records_are_stable_and_atomic_inputs() {
        let resources = resources();
        let mut admin = AdminState::new(
            resources.tenant_id.clone(),
            resources.instance_id.clone(),
            "bootstrap-hash",
            "2026-01-01T00:00:00Z",
        );
        admin.revision = 1;
        let records = bootstrap_records(&resources, &admin).expect("records");
        assert_eq!(records.len(), 3);
        assert_eq!(
            records[0].key(),
            resource_set_key(&resources.tenant_id, &resources.instance_id)
        );
        assert_eq!(
            records[1].key(),
            instance_metadata_key(&resources.tenant_id, &resources.instance_id)
        );
        assert_eq!(
            records[2].key(),
            admin_state_key(&resources.tenant_id, &resources.instance_id)
        );
        assert!(
            records.iter().all(|record| record.revision == 0),
            "the store assigns the bootstrap revision"
        );
        assert_eq!(records[2].payload["tenant"], "tenant-a");
        assert!(records[2].payload.get("tenant_id").is_none());
        assert!(records[2].payload.get("instance_id").is_none());
    }

    #[test]
    fn unresolved_or_missing_key_material_is_rejected() {
        let mut unresolved = resources();
        unresolved.api_keys[0].key_hash = None;
        unresolved.api_keys[0].source = Some(praxis_ai_apis::gateway::SecretSource::env_var("KEY"));
        assert_eq!(
            resource_set_payload(&unresolved),
            Err(ResourceRecordError::UnresolvedApiKey {
                api_key: "key-a".to_owned()
            })
        );

        let mut missing = resources();
        missing.api_keys[0].key_hash = None;
        assert_eq!(
            resource_set_payload(&missing),
            Err(ResourceRecordError::MissingApiKeyHash {
                api_key: "key-a".to_owned()
            })
        );
    }
}
