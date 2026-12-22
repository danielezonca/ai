// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Persistent administrative state for one gateway instance.
//!
//! Admin credentials are intentionally separate from consumer `sk-oai-` API
//! keys. Only a domain-separated verifier is persisted; plaintext admin keys
//! and bootstrap credentials are returned once by the managing surface and
//! never stored.

use std::fmt;

use serde::{Deserialize, Serialize};

use super::identity::{InstanceId, InstanceIdentity, TenantId};


/// Hydration state for the standalone aggregate status route.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GatewayHydration {
    /// The resource snapshot has not been published yet.
    Hydrating,
    /// The resource snapshot is published and current.
    Ready,
    /// Hydration or publication failed.
    Failed,
}

/// Bootstrap state in the standalone aggregate status route.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootstrapStatus {
    /// Whether the one-time bootstrap credential has been consumed.
    pub bootstrapped: bool,
    /// Whether bootstrap is still available.
    pub bootstrap_available: bool,
}

/// Aggregate status returned by `GET /admin/v1/status`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminStatusResponse {
    /// Configured tenant/instance identity of the served store.
    pub identity: InstanceIdentity,
    /// Whether the gateway is semantically ready.
    pub ready: bool,
    /// Hydration state.
    pub hydration: GatewayHydration,
    /// Active published resource revision, or `None` before publication.
    pub revision: Option<u64>,
    /// Bootstrap state.
    pub bootstrap: BootstrapStatus,
}

/// Scope required by an administrative route.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub enum AdminScope {
    /// Read gateway resources.
    #[serde(rename = "resources:read")]
    ResourcesRead,
    /// Create, update, and delete gateway resources.
    #[serde(rename = "resources:write")]
    ResourcesWrite,
    /// Read administrative audit events.
    #[serde(rename = "audit:read")]
    AuditRead,
    /// Manage administrator keys.
    #[serde(rename = "admin:keys")]
    AdminKeys,
}

impl AdminScope {
    /// Every scope granted to the bootstrap-created administrator.
    #[must_use]
    pub const fn all() -> [Self; 4] {
        [
            Self::ResourcesRead,
            Self::ResourcesWrite,
            Self::AuditRead,
            Self::AdminKeys,
        ]
    }

    /// Stable wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ResourcesRead => "resources:read",
            Self::ResourcesWrite => "resources:write",
            Self::AuditRead => "audit:read",
            Self::AdminKeys => "admin:keys",
        }
    }
}

impl fmt::Display for AdminScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Whether an administrator key may authenticate requests.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdminKeyStatus {
    /// The key is active.
    #[default]
    Active,
    /// The key is retained for audit but cannot authenticate.
    Revoked,
}

/// One-time bootstrap credential state.
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminBootstrapState {
    /// Domain-separated hash of the bootstrap credential.
    pub credential_hash: String,
    /// Whether the credential has already created the first admin key.
    #[serde(default)]
    pub consumed: bool,
    /// When the credential was consumed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consumed_at: Option<String>,
    /// Public id of the admin key created by bootstrap.
    ///
    /// This is non-secret metadata used only to recognize an idempotent
    /// client-supplied-key retry on the bootstrap route. It does not grant
    /// any post-consumption access.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_key_id: Option<String>,
}

impl fmt::Debug for AdminBootstrapState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdminBootstrapState")
            .field("credential_hash", &"[REDACTED]")
            .field("consumed", &self.consumed)
            .field("consumed_at", &self.consumed_at)
            .field("admin_key_id", &self.admin_key_id)
            .finish()
    }
}

/// Persistent administrator key material and metadata.
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminKey {
    /// Stable public key identifier embedded in the plaintext key.
    pub id: String,
    /// Domain-separated SHA-256 verifier of the key secret.
    pub secret_hash: String,
    /// Human-readable key label.
    pub name: String,
    /// Scopes granted to the key.
    pub scopes: Vec<AdminScope>,
    /// Whether the key may authenticate.
    #[serde(default)]
    pub status: AdminKeyStatus,
    /// Creation timestamp.
    pub created_at: String,
    /// Last successful use timestamp, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<String>,
    /// Optional RFC 3339 expiry timestamp.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    /// Revocation timestamp.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<String>,
    /// Optimistic revision at which this key last changed.
    #[serde(default)]
    pub revision: u64,
}

impl fmt::Debug for AdminKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdminKey")
            .field("id", &self.id)
            .field("secret_hash", &"[REDACTED]")
            .field("name", &self.name)
            .field("scopes", &self.scopes)
            .field("status", &self.status)
            .field("created_at", &self.created_at)
            .field("last_used_at", &self.last_used_at)
            .field("expires_at", &self.expires_at)
            .field("revoked_at", &self.revoked_at)
            .field("revision", &self.revision)
            .finish()
    }
}

impl AdminKey {
    /// Whether this key grants `scope`.
    #[must_use]
    pub fn has_scope(&self, scope: AdminScope) -> bool {
        self.scopes.contains(&scope)
    }
}

/// Complete persistent admin state for one tenant/instance pair.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminState {
    /// Tenant configured for the instance.
    pub tenant: TenantId,
    /// Stable instance identity.
    pub instance: InstanceId,
    /// One-time bootstrap credential state.
    pub bootstrap: AdminBootstrapState,
    /// Administrator keys, including revoked keys retained for audit.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub admin_keys: Vec<AdminKey>,
    /// Creation timestamp.
    pub created_at: String,
    /// Last mutation timestamp.
    pub updated_at: String,
    /// Store revision at which this state last changed.
    #[serde(default)]
    pub revision: u64,
}

impl AdminState {
    /// Build initial state with an unconsumed bootstrap credential hash.
    #[must_use]
    pub fn new(
        tenant: TenantId,
        instance: InstanceId,
        bootstrap_credential_hash: impl Into<String>,
        now: impl Into<String>,
    ) -> Self {
        let now = now.into();
        Self {
            tenant,
            instance,
            bootstrap: AdminBootstrapState {
                credential_hash: bootstrap_credential_hash.into(),
                consumed: false,
                consumed_at: None,
                admin_key_id: None,
            },
            admin_keys: Vec::new(),
            created_at: now.clone(),
            updated_at: now,
            revision: 0,
        }
    }

    /// Find a key by its public identifier.
    #[must_use]
    pub fn key(&self, id: &str) -> Option<&AdminKey> {
        self.admin_keys.iter().find(|key| key.id == id)
    }
}

/// One durable administrative audit event.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminAuditEvent {
    /// Stable event identifier.
    pub id: String,
    /// Tenant configured for the instance.
    pub tenant: TenantId,
    /// Stable instance identity.
    pub instance: InstanceId,
    /// RFC 3339 event timestamp.
    pub timestamp: String,
    /// Authenticated actor, or `anonymous` for rejected credentials.
    pub actor: String,
    /// Stable operation name.
    pub action: String,
    /// Canonical target resource or route.
    pub target: String,
    /// Store revision associated with the action.
    pub revision: u64,
    /// Whether the action was allowed or denied.
    pub result: String,
    /// Stable non-secret reason for a denial.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Client-supplied or generated request identifier.
    pub request_id: String,
}

/// Result value for an allowed audit event.
pub const AUDIT_RESULT_ALLOW: &str = "allow";
/// Result value for a denied audit event.
pub const AUDIT_RESULT_DENY: &str = "deny";
