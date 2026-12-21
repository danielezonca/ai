// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Serde resource types for the standalone gateway seed contract.

use std::{collections::BTreeMap, fmt};

use serde::{Deserialize, Serialize};

use super::identity::{InstanceId, NamespacedId, TenantId};

/// Default API format for a model route.
fn default_api_format() -> String {
    "openai".to_owned()
}

/// Whether a resource set carries an active or revoked API key.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApiKeyStatus {
    /// The key may authenticate requests.
    #[default]
    Active,
    /// The key is retained for audit but may not authenticate.
    Revoked,
}

/// Whether a model is hosted externally or locally.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelKind {
    /// A provider-hosted model.
    #[default]
    External,
    /// A locally served model.
    Local,
}

/// Env/file-only source for secret material.
///
/// Exactly one member must be set. The type has no plaintext-value variant,
/// and `deny_unknown_fields` rejects a `value` key at deserialization.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretSource {
    /// Name of an environment variable holding the secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_var: Option<String>,

    /// Path to a file holding the secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
}

impl SecretSource {
    /// Reference an environment variable.
    #[must_use]
    pub fn env_var(name: impl Into<String>) -> Self {
        Self {
            env_var: Some(name.into()),
            file: None,
        }
    }

    /// Reference a mounted file.
    #[must_use]
    pub fn file(path: impl Into<String>) -> Self {
        Self {
            env_var: None,
            file: Some(path.into()),
        }
    }
}

/// Environment/file source for an API key seed.
pub type ApiKeySource = SecretSource;

/// Environment/file source for an upstream credential.
pub type UpstreamCredentialSource = SecretSource;

/// Stored API-key hash.
///
/// The value is available to lookup code through [`Self::as_str`] but is
/// redacted from `Debug` output.
#[derive(Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ApiKeyHash(String);

impl ApiKeyHash {
    /// Store a hash value without validating it.
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Borrow the stored hash for a runtime lookup.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether the stored hash is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for ApiKeyHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("ApiKeyHash").field(&"[REDACTED]").finish()
    }
}

/// Non-secret metadata attached to an API key.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiKeyMetadata {
    /// Human-readable key label.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,

    /// Optional description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,

    /// Operator labels.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,

    /// Creation timestamp supplied by the managing surface.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,

    /// Expiry timestamp, if the key expires.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,

    /// Last successful use timestamp.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<String>,

    /// Whether the key is short-lived.
    #[serde(default, skip_serializing_if = "is_false")]
    pub ephemeral: bool,
}

/// Fixed upstream endpoint.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamEndpoint {
    /// Hostname or IP address.
    pub host: String,

    /// TCP port.
    pub port: u16,

    /// Optional TLS settings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<UpstreamTls>,
}

/// TLS settings for an upstream endpoint.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamTls {
    /// Whether TLS is enabled.
    #[serde(default, skip_serializing_if = "is_false")]
    pub enabled: bool,

    /// SNI/server name override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_name: Option<String>,
}

/// A routable upstream destination.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Upstream {
    /// Canonical resource identity.
    pub id: NamespacedId,

    /// Tenant that owns the upstream.
    pub tenant_id: TenantId,

    /// Fixed destination endpoint.
    pub endpoint: UpstreamEndpoint,

    /// Optional credential used to authenticate to this upstream.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<NamespacedId>,

    /// Optimistic concurrency revision.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub revision: u64,
}

/// Env/file reference to upstream authentication material.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamCredential {
    /// Canonical resource identity.
    pub id: NamespacedId,

    /// Tenant that owns the credential.
    pub tenant_id: TenantId,

    /// Human-readable credential label.
    pub display_name: String,

    /// Env/file reference; plaintext is not representable.
    pub source: SecretSource,

    /// Optional header that carries the credential.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header_name: Option<String>,

    /// Optional prefix prepended to the credential value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header_prefix: Option<String>,

    /// Optimistic concurrency revision.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub revision: u64,
}

/// Minimal subject-to-model grant set.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthPolicy {
    /// Canonical resource identity.
    pub id: NamespacedId,

    /// Tenant that owns the policy.
    pub tenant_id: TenantId,

    /// User subjects granted by this policy.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<String>,

    /// Group subjects granted by this policy.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,

    /// Models granted by this policy.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub model_refs: Vec<NamespacedId>,

    /// Optimistic concurrency revision.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub revision: u64,
}

/// A client-facing model bound to an upstream model.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Model {
    /// Canonical resource identity.
    pub id: NamespacedId,

    /// Tenant that owns the model.
    pub tenant_id: TenantId,

    /// Whether the model is external or local.
    #[serde(default)]
    pub kind: ModelKind,

    /// Client-facing model identifier.
    pub model_id: String,

    /// Additional client-facing model identifiers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,

    /// Upstream that serves the model.
    pub upstream: NamespacedId,

    /// Provider-facing model identifier.
    pub target_model: String,

    /// API format spoken at the upstream.
    #[serde(default = "default_api_format")]
    pub api_format: String,

    /// Optional credential override for this model.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<NamespacedId>,

    /// Optional auth policy associated with this model.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_policy: Option<NamespacedId>,

    /// Optimistic concurrency revision.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub revision: u64,
}

/// User/group owner set.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubjectSet {
    /// User subjects.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<String>,

    /// Group subjects.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
}

/// Owner set for a subscription.
pub type Owner = SubjectSet;

/// A subscription binding models to an owner and optional auth policy.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Subscription {
    /// Canonical resource identity.
    pub id: NamespacedId,

    /// Tenant that owns the subscription.
    pub tenant_id: TenantId,

    /// Users and groups eligible to use this subscription.
    #[serde(default)]
    pub owner: Owner,

    /// Models granted by this subscription.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub model_refs: Vec<NamespacedId>,

    /// Optional auth policy associated with this subscription.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_policy: Option<NamespacedId>,

    /// Selection priority when a principal has several subscriptions.
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub priority: i32,

    /// Optimistic concurrency revision.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub revision: u64,
}

/// API key resource with hash/metadata, never plaintext.
///
/// A seed may instead provide [`Self::source`] as an env/file reference; the
/// import surface resolves it and stores only the resulting
/// [`Self::key_hash`]. Exactly one of the two must be present.
///
/// `key_hash` is write-only to serde: it is accepted when reading a trusted
/// representation, but omitted from serialized output so REST and config
/// dumps cannot leak offline-guessing material. Trusted persistence must
/// read the field directly rather than round-tripping this document.
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiKey {
    /// Stable key identifier.
    pub id: String,

    /// Tenant that owns the key.
    pub tenant_id: TenantId,

    /// Immutable user name restored for authenticated requests.
    pub username: String,

    /// Immutable group snapshot restored for authenticated requests.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,

    /// Bare subscription name (`MaaS` compatible) or canonical
    /// `namespace/name` reference.
    pub subscription: String,

    /// Stored hash used for tenant-scoped lookup; omitted from serialized output.
    #[serde(default, skip_serializing)]
    pub key_hash: Option<ApiKeyHash>,

    /// Config-seed source for the key material.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<ApiKeySource>,

    /// Non-secret key metadata.
    #[serde(default)]
    pub metadata: ApiKeyMetadata,

    /// Whether the key is active or revoked.
    #[serde(default)]
    pub status: ApiKeyStatus,

    /// Optimistic concurrency revision.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub revision: u64,
}

impl fmt::Debug for ApiKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiKey")
            .field("id", &self.id)
            .field("tenant_id", &self.tenant_id)
            .field("username", &self.username)
            .field("groups", &self.groups)
            .field("subscription", &self.subscription)
            .field("key_hash", &self.key_hash.as_ref().map(|_| "[REDACTED]"))
            .field("source", &self.source)
            .field("metadata", &self.metadata)
            .field("status", &self.status)
            .field("revision", &self.revision)
            .finish()
    }
}


/// Complete config-seed/REST resource graph for one gateway instance.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceSet {
    /// Tenant configured for this instance.
    pub tenant_id: TenantId,

    /// Stable identity of this instance.
    pub instance_id: InstanceId,

    /// Upstream destinations.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub upstreams: Vec<Upstream>,

    /// Upstream credentials.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub upstream_credentials: Vec<UpstreamCredential>,

    /// Subject-to-model grant policies.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub auth_policies: Vec<AuthPolicy>,

    /// Published models.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub models: Vec<Model>,

    /// Consumer subscriptions.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub subscriptions: Vec<Subscription>,

    /// Consumer API keys.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub api_keys: Vec<ApiKey>,
}

/// Serde helper for `u64` zero.
#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde skip_serializing_if passes a reference"
)]
fn is_zero(value: &u64) -> bool {
    *value == 0
}

/// Serde helper for `i32` zero.
#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde skip_serializing_if passes a reference"
)]
fn is_zero_i32(value: &i32) -> bool {
    *value == 0
}

/// Serde helper for a false boolean.
#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde skip_serializing_if passes a reference"
)]
fn is_false(value: &bool) -> bool {
    !*value
}
