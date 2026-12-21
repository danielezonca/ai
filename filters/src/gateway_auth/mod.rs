// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Phase 0 API-key and entitlement domain prototype.
//!
//! This module is a pure, testable domain layer. It is deliberately not an
//! HTTP filter and has no listener, config-watcher, or server dependency. It
//! implements the `MaaS`-compatible pieces needed by the standalone gateway:
//!
//! - `sk-oai-{key_id}_{secret}` parsing and the salted SHA-256 verifier;
//! - tenant-scoped authentication over a `ResourceSet` or adapted `ResourceSnapshot`;
//! - immutable username/group restoration and stored subscription binding;
//! - exact owner, subscription `model_refs`, and `AuthPolicy` intersection;
//! - authorization-aware alias resolution with fail-closed ambiguity;
//! - subscription/`AuthPolicy`/readiness-filtered visible models; and
//! - legacy and short rate-limit identity inputs.
//!
//! The tenant is supplied by the caller/instance configuration. It is never
//! read from a client header or inferred from a global key scan.
//!
//! ## Core identity seam
//!
//! [`GatewayPrincipal::trusted_identity_parts`] is the documented adapter
//! point for `AuthenticatedIdentity::from_trusted_parts`. The pinned
//! `praxis-filter` revision does not expose that constructor publicly, so the
//! prototype does not fake a core identity. Once the seam is available, the
//! filter layer can construct the core value from those trusted parts and
//! publish it for existing consumers such as `model_catalog` and
//! `token_rate_limit`.

mod access;
mod auth;
mod identity;
mod key;
mod rate_limit;
mod snapshot;

use std::fmt;

pub use access::{AccessError, AccessEvaluator, EntitlementEvaluator, Readiness, ResolvedModel, VisibleModel};
pub use auth::{AuthError, AuthenticationError, GatewayAuthenticator};
use chrono::{DateTime, Utc};
pub use identity::{AuthenticatedIdentityParts, GatewayPrincipal, TrustedIdentityParts, VerifiedIdentity};
pub use key::{
    API_KEY_HASH_HEX_LEN, API_KEY_PREFIX, API_KEY_SEPARATOR, ApiKeyParseError, ApiKeyParts, MaaApiKey, MaaSApiKey,
    MaaSApiKeyParts, hash_api_key, hash_api_key_parts, hash_api_key_value, is_valid_api_key_format, parse_api_key,
    verify_api_key, verify_api_key_parts,
};
use praxis_ai_apis::gateway::{ResourceSet, TenantId};
use praxis_ai_store::{ResourceSnapshot, ResourceStore};
pub use rate_limit::{
    RateLimitIdentity, RateLimitIdentityInputs, RateLimitIdentityKind, legacy_rate_limit_identity,
    model_scoped_subscription_key, rate_limit_id_for, short_rate_limit_id, uses_short_rate_limit_id,
};
pub use snapshot::{GatewaySnapshot, SnapshotError, read_gateway_snapshot};

/// Combined authenticator and access evaluator over an immutable resource graph.
///
/// This is the convenient entry point for tests and for the future filter
/// adapter. It owns the resource graph; the lower-level
/// [`GatewayAuthenticator`] and [`AccessEvaluator`] types borrow their inputs
/// when a caller already has a snapshot.
#[derive(Clone, Debug)]
pub struct GatewayAuth {
    /// Tenant-scoped authenticator.
    authenticator: GatewayAuthenticator,
    /// Immutable resource graph.
    resources: ResourceSet,
    /// Runtime readiness inputs.
    readiness: Readiness,
}

impl GatewayAuth {
    /// Build a gateway auth domain over `resources` for `tenant_id`.
    #[must_use]
    pub fn new(tenant_id: impl Into<TenantId>, resources: ResourceSet) -> Self {
        Self {
            authenticator: GatewayAuthenticator::new(tenant_id),
            resources,
            readiness: Readiness::new(),
        }
    }

    /// Build from an already-assembled resource set, taking the tenant from
    /// its `tenant_id` field.
    #[must_use]
    pub fn from_resource_set(resources: ResourceSet) -> Self {
        let tenant = resources.tenant_id.clone();
        Self::new(tenant, resources)
    }

    /// Adapt a store snapshot for the configured tenant and build the domain.
    ///
    /// # Errors
    ///
    /// Returns [`SnapshotError`] when the snapshot cannot be adapted.
    pub fn from_resource_snapshot(
        tenant_id: impl Into<TenantId>,
        snapshot: &ResourceSnapshot,
    ) -> Result<Self, SnapshotError> {
        let tenant_id = tenant_id.into();
        let snapshot = GatewaySnapshot::from_resource_snapshot(&tenant_id, snapshot)?;
        Ok(Self::new(tenant_id, snapshot.resources))
    }

    /// Build from an adapted snapshot, taking the tenant from its resources.
    #[must_use]
    pub fn from_gateway_snapshot(snapshot: GatewaySnapshot) -> Self {
        Self::from_resource_set(snapshot.resources)
    }

    /// Read one consistent resource-store snapshot and build the domain.
    ///
    /// # Errors
    ///
    /// Returns [`SnapshotError`] when the store read or adaptation fails.
    pub async fn from_resource_store(
        tenant_id: impl Into<TenantId>,
        store: &dyn ResourceStore,
    ) -> Result<Self, SnapshotError> {
        let tenant_id = tenant_id.into();
        let snapshot = read_gateway_snapshot(store, &tenant_id).await?;
        Ok(Self::new(tenant_id, snapshot.resources))
    }

    /// Tenant configured on this gateway instance.
    #[must_use]
    pub fn tenant_id(&self) -> &TenantId {
        self.authenticator.tenant_id()
    }

    /// Immutable resource graph.
    #[must_use]
    pub fn resources(&self) -> &ResourceSet {
        &self.resources
    }

    /// Current readiness view.
    #[must_use]
    pub fn readiness(&self) -> &Readiness {
        &self.readiness
    }

    /// Replace the readiness view.
    #[must_use]
    pub fn with_readiness(mut self, readiness: Readiness) -> Self {
        self.readiness = readiness;
        self
    }

    /// Use structural reference-integrity readiness for the owned resources.
    ///
    /// Runtime health is still supplied separately; this only marks models
    /// and subscriptions whose references resolve inside the tenant.
    #[must_use]
    pub fn with_structural_readiness(mut self) -> Self {
        self.readiness = Readiness::from_resources(&self.resources);
        self
    }

    /// Authenticate a key using the current time for expiry checks.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError`] for malformed, unknown, revoked, expired, or
    /// unbound keys and for missing or ambiguous bound subscriptions.
    pub fn authenticate(&self, key: &str) -> Result<GatewayPrincipal, AuthError> {
        self.authenticator.authenticate(&self.resources, key)
    }

    /// Authenticate a key at `now`.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError`] under the same conditions as
    /// [`Self::authenticate`].
    pub fn authenticate_at(&self, key: &str, now: DateTime<Utc>) -> Result<GatewayPrincipal, AuthError> {
        self.authenticator.authenticate_at(&self.resources, key, now)
    }

    /// Authorize a model for an authenticated principal.
    ///
    /// # Errors
    ///
    /// Returns [`AccessError`] when tenant, subscription, owner,
    /// subscription model refs, `AuthPolicy`, alias, or readiness checks fail.
    pub fn authorize_model(
        &self,
        principal: &GatewayPrincipal,
        requested_model: &str,
    ) -> Result<GatewayPrincipal, AccessError> {
        self.evaluator().authorize_model(principal, requested_model)
    }

    /// Resolve a model to its canonical visible representation.
    ///
    /// # Errors
    ///
    /// Returns [`AccessError`] under the same conditions as
    /// [`Self::authorize_model`].
    pub fn resolve_model(
        &self,
        principal: &GatewayPrincipal,
        requested_model: &str,
    ) -> Result<VisibleModel, AccessError> {
        self.evaluator().resolve_model(principal, requested_model)
    }

    /// List models visible to the principal.
    #[must_use]
    pub fn visible_models(&self, principal: &GatewayPrincipal) -> Vec<VisibleModel> {
        self.evaluator().visible_models(principal)
    }

    /// List models visible to the principal with an explicit readiness view.
    #[must_use]
    pub fn visible_models_with_readiness(
        &self,
        principal: &GatewayPrincipal,
        readiness: &Readiness,
    ) -> Vec<VisibleModel> {
        self.evaluator().visible_models_with_readiness(principal, readiness)
    }

    /// List visible models using a runtime readiness predicate.
    #[must_use]
    pub fn visible_models_where<F>(&self, principal: &GatewayPrincipal, is_ready: F) -> Vec<VisibleModel>
    where
        F: FnMut(&praxis_ai_apis::gateway::Model) -> bool,
    {
        self.evaluator().visible_models_where(principal, is_ready)
    }

    /// Authenticate and authorize one model in a single call.
    ///
    /// # Errors
    ///
    /// Returns [`GatewayError::Authentication`] when the key is not valid and
    /// [`GatewayError::Access`] when the model is not entitled.
    pub fn evaluate(&self, key: &str, requested_model: &str) -> Result<GatewayPrincipal, GatewayError> {
        let principal = self.authenticate(key)?;
        Ok(self.authorize_model(&principal, requested_model)?)
    }

    /// Borrow an evaluator over the owned resources.
    fn evaluator(&self) -> AccessEvaluator<'_> {
        AccessEvaluator::new(&self.resources, self.authenticator.tenant_id()).with_readiness(self.readiness.clone())
    }
}

/// Alias for the combined gateway auth entry point.
pub type AuthService = GatewayAuth;

/// Error from the combined authenticate-then-authorize operation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GatewayError {
    /// API-key authentication failed.
    Authentication(AuthError),
    /// Model access evaluation failed.
    Access(AccessError),
}

impl GatewayError {
    /// HTTP status class for the failure.
    #[must_use]
    pub const fn status_code(&self) -> u16 {
        match self {
            Self::Authentication(error) => error.status_code(),
            Self::Access(error) => error.status_code(),
        }
    }

    /// Stable, non-secret reason for the failure.
    #[must_use]
    pub const fn reason(&self) -> &'static str {
        match self {
            Self::Authentication(error) => error.reason(),
            Self::Access(error) => error.reason(),
        }
    }
}

impl fmt::Display for GatewayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.reason())
    }
}

impl std::error::Error for GatewayError {}

impl From<AuthError> for GatewayError {
    fn from(error: AuthError) -> Self {
        Self::Authentication(error)
    }
}

impl From<AccessError> for GatewayError {
    fn from(error: AccessError) -> Self {
        Self::Access(error)
    }
}

/// Authenticate `key` against `resources` for `tenant`.
///
/// # Errors
///
/// Returns [`AuthError`] under the same conditions as
/// [`GatewayAuthenticator::authenticate`].
pub fn authenticate(resources: &ResourceSet, tenant: &TenantId, key: &str) -> Result<GatewayPrincipal, AuthError> {
    GatewayAuthenticator::new(tenant.clone()).authenticate(resources, key)
}

/// Authorize `requested_model` against `resources` for `tenant`.
///
/// # Errors
///
/// Returns [`AccessError`] under the same conditions as
/// [`AccessEvaluator::authorize_model`].
pub fn authorize_model(
    resources: &ResourceSet,
    tenant: &TenantId,
    principal: &GatewayPrincipal,
    requested_model: &str,
) -> Result<GatewayPrincipal, AccessError> {
    AccessEvaluator::new(resources, tenant).authorize_model(principal, requested_model)
}

/// List models visible to `principal` against `resources` for `tenant`.
#[must_use]
pub fn visible_models(resources: &ResourceSet, tenant: &TenantId, principal: &GatewayPrincipal) -> Vec<VisibleModel> {
    AccessEvaluator::new(resources, tenant).visible_models(principal)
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
    use praxis_ai_apis::gateway::{
        ApiKey, ApiKeyHash, ApiKeyMetadata, ApiKeyStatus, AuthPolicy, InstanceId, Model, ModelKind, NamespacedId,
        Owner, ResourceSet, Subscription, Upstream, UpstreamEndpoint,
    };
    use praxis_ai_store::{InMemoryResourceStore, ResourceKey, ResourceRecord, ResourceStore as _};

    use super::*;
    use crate::gateway_auth::key::hash_api_key;

    const KEY: &str = "sk-oai-embedded_secret";

    #[expect(clippy::too_many_lines, reason = "explicit resource fixture")]
    fn resources(tenant: &str) -> ResourceSet {
        ResourceSet {
            tenant_id: TenantId::new(tenant),
            instance_id: InstanceId::new("gateway-a"),
            upstreams: Vec::new(),
            upstream_credentials: Vec::new(),
            auth_policies: vec![AuthPolicy {
                id: NamespacedId::new("ns", "policy-a"),
                tenant_id: TenantId::new(tenant),
                users: vec!["alice".to_owned()],
                groups: Vec::new(),
                model_refs: vec![NamespacedId::new("ns", "model-a")],
                revision: 0,
            }],
            models: vec![Model {
                id: NamespacedId::new("ns", "model-a"),
                tenant_id: TenantId::new(tenant),
                kind: ModelKind::External,
                model_id: "model-a".to_owned(),
                aliases: vec!["alias-a".to_owned()],
                upstream: NamespacedId::new("ns", "upstream-a"),
                target_model: "provider/model-a".to_owned(),
                api_format: "openai".to_owned(),
                credential: None,
                auth_policy: Some(NamespacedId::new("ns", "policy-a")),
                revision: 0,
            }],
            subscriptions: vec![Subscription {
                id: NamespacedId::new("ns", "sub-a"),
                tenant_id: TenantId::new(tenant),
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
                tenant_id: TenantId::new(tenant),
                username: "alice".to_owned(),
                groups: vec!["ml".to_owned()],
                subscription: "sub-a".to_owned(),
                key_hash: Some(ApiKeyHash::new(hash_api_key(KEY).expect("hash"))),
                source: None,
                metadata: ApiKeyMetadata::default(),
                status: ApiKeyStatus::Active,
                revision: 0,
            }],
        }
    }

    #[test]
    fn combined_evaluate_authenticates_and_authorizes() {
        let auth = GatewayAuth::new(TenantId::new("tenant-a"), resources("tenant-a"));
        let principal = auth.evaluate(KEY, "alias-a").expect("entitled");
        assert_eq!(principal.tenant, TenantId::new("tenant-a"));
        assert_eq!(principal.key_id, "key-a");
        assert_eq!(principal.username, "alice");
        assert_eq!(principal.groups, vec!["ml".to_owned()]);
        assert_eq!(principal.subscription, NamespacedId::new("ns", "sub-a"));
        assert_eq!(principal.canonical_model, Some(NamespacedId::new("ns", "model-a")));
    }

    #[test]
    fn combined_evaluate_separates_authentication_and_access_failures() {
        let auth = GatewayAuth::new(TenantId::new("tenant-a"), resources("tenant-a"));
        assert_eq!(
            auth.evaluate("sk-oai-unknown_secret", "model-a"),
            Err(GatewayError::Authentication(AuthError::UnknownKey))
        );
        assert_eq!(
            auth.evaluate(KEY, "missing"),
            Err(GatewayError::Access(AccessError::UnknownModel))
        );
        assert_eq!(GatewayError::Authentication(AuthError::RevokedKey).status_code(), 401);
        assert_eq!(GatewayError::Access(AccessError::OwnerMismatch).status_code(), 403);
    }

    #[test]
    fn free_functions_match_the_combined_entry_point() {
        let resources = resources("tenant-a");
        let tenant = TenantId::new("tenant-a");
        let principal = authenticate(&resources, &tenant, KEY).expect("authenticated");
        let verified = authorize_model(&resources, &tenant, &principal, "model-a").expect("authorized");
        assert_eq!(verified.canonical_model, Some(NamespacedId::new("ns", "model-a")));
        assert_eq!(
            visible_models(&resources, &tenant, &principal)
                .first()
                .map(|model| model.canonical_model.clone()),
            Some(NamespacedId::new("ns", "model-a"))
        );
    }

    #[test]
    fn trusted_identity_parts_are_the_documented_core_adapter_payload() {
        let auth = GatewayAuth::new(TenantId::new("tenant-a"), resources("tenant-a"));
        let verified = auth.evaluate(KEY, "model-a").expect("entitled");
        let parts = verified.trusted_identity_parts();
        assert_eq!(parts.subject_id, "alice");
        assert_eq!(parts.roles, vec!["ml".to_owned()]);
        assert!(parts.teams.is_empty());
        assert_eq!(parts.custom_claims.get("tenant").map(String::as_str), Some("tenant-a"));
        assert_eq!(parts.custom_claims.get("key_id").map(String::as_str), Some("key-a"));
        assert_eq!(
            parts.custom_claims.get("subscription").map(String::as_str),
            Some("ns/sub-a")
        );
        assert_eq!(
            parts.custom_claims.get("canonical_model").map(String::as_str),
            Some("ns/model-a")
        );
    }

    #[tokio::test]
    async fn resource_store_snapshot_entry_point_authenticates() {
        let mut payload = serde_json::to_value(resources("tenant-a")).expect("serialize resources");
        payload["api_keys"][0]["key_hash"] = serde_json::json!(hash_api_key(KEY).expect("hash"));
        let record = ResourceRecord::new(ResourceKey::new("tenant-a", "gateway", "ns", "snapshot"), 0, payload);
        let store = InMemoryResourceStore::new();
        store.bootstrap(&[record]).await.expect("bootstrap resource store");

        let auth = GatewayAuth::from_resource_store(TenantId::new("tenant-a"), &store)
            .await
            .expect("load resource store");
        let verified = auth.evaluate(KEY, "model-a").expect("entitled");
        assert_eq!(verified.canonical_model, Some(NamespacedId::new("ns", "model-a")));
    }

    #[test]
    fn structural_readiness_requires_references_to_resolve() {
        let mut resources = resources("tenant-a");
        let model = NamespacedId::new("ns", "model-a");
        let subscription = NamespacedId::new("ns", "sub-a");

        let readiness = Readiness::from_resources(&resources);
        assert!(!readiness.is_model_ready(&model), "missing upstream is not ready");
        assert!(
            readiness.is_subscription_ready(&subscription),
            "subscription references resolve even when the model's upstream is not ready"
        );

        resources.upstreams.push(Upstream {
            id: NamespacedId::new("ns", "upstream-a"),
            tenant_id: TenantId::new("tenant-a"),
            endpoint: UpstreamEndpoint {
                host: "127.0.0.1".to_owned(),
                port: 8080,
                tls: None,
            },
            credential: None,
            revision: 0,
        });
        let readiness = Readiness::from_resources(&resources);
        assert!(readiness.is_model_ready(&model));
        assert!(readiness.is_subscription_ready(&subscription));
    }

    #[test]
    fn resource_set_and_snapshot_entry_points_are_equivalent() {
        let resources = resources("tenant-a");
        let snapshot = GatewaySnapshot::from_resource_set(resources.clone());
        let from_snapshot = GatewayAuth::from_gateway_snapshot(snapshot);
        let direct = GatewayAuth::from_resource_set(resources);
        assert_eq!(
            from_snapshot.evaluate(KEY, "model-a").expect("snapshot"),
            direct.evaluate(KEY, "model-a").expect("direct")
        );
    }
}
