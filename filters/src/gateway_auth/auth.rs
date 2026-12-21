// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! API-key authentication over a canonical resource graph.

use std::fmt;

use chrono::{DateTime, Utc};
use praxis_ai_apis::gateway::{ApiKey, ApiKeyStatus, NamespacedId, ResourceSet, Subscription, TenantId};

use super::{
    identity::GatewayPrincipal,
    key::{constant_time_eq, hash_api_key_parts, parse_api_key},
    snapshot::GatewaySnapshot,
};

/// Why API-key authentication or bound-subscription selection failed.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum AuthError {
    /// The presented key is not a valid `sk-oai-{key_id}_{secret}` value.
    MalformedKey,
    /// No key in the configured tenant has the presented verifier.
    UnknownKey,
    /// The key exists but is revoked.
    RevokedKey,
    /// The key exists but its expiry has passed or is malformed.
    ExpiredKey,
    /// More than one key in the configured tenant has the same verifier.
    AmbiguousKey,
    /// The key has no usable stored verifier.
    InvalidKeyMaterial,
    /// The key has no subscription binding.
    NoSubscription,
    /// The bound subscription does not exist in the configured tenant.
    SubscriptionNotFound,
    /// The stored bare subscription name matches several subscriptions.
    AmbiguousSubscription,
    /// A principal from another tenant was presented to this instance.
    TenantMismatch,
}

impl AuthError {
    /// HTTP status class for the product contract.
    ///
    /// Missing, malformed, unknown, revoked, and expired credentials are
    /// `401`. A valid credential whose subscription cannot be selected is
    /// authenticated but has no applicable entitlement, so it is `403`.
    #[must_use]
    pub const fn status_code(&self) -> u16 {
        match self {
            Self::MalformedKey
            | Self::UnknownKey
            | Self::RevokedKey
            | Self::ExpiredKey
            | Self::AmbiguousKey
            | Self::InvalidKeyMaterial
            | Self::NoSubscription => 401,
            Self::SubscriptionNotFound | Self::AmbiguousSubscription | Self::TenantMismatch => 403,
        }
    }

    /// Stable, non-secret reason suitable for logs and differential fixtures.
    #[must_use]
    pub const fn reason(&self) -> &'static str {
        match self {
            Self::MalformedKey => "malformed_key",
            Self::UnknownKey => "unknown_key",
            Self::RevokedKey => "revoked_key",
            Self::ExpiredKey => "expired_key",
            Self::AmbiguousKey => "ambiguous_key",
            Self::InvalidKeyMaterial => "invalid_key_material",
            Self::NoSubscription => "no_subscription",
            Self::SubscriptionNotFound => "subscription_not_found",
            Self::AmbiguousSubscription => "ambiguous_subscription",
            Self::TenantMismatch => "tenant_mismatch",
        }
    }
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.reason())
    }
}

impl std::error::Error for AuthError {}

/// Alias for callers that name the error after the operation.
pub type AuthenticationError = AuthError;

/// Tenant-scoped API-key authenticator.
///
/// The tenant is constructor state, never a request input. A caller may
/// authenticate against a `ResourceSet` or a previously adapted
/// [`GatewaySnapshot`]; there is no header, listener, or watcher dependency.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GatewayAuthenticator {
    /// Tenant configured on this gateway instance.
    tenant_id: TenantId,
}

impl GatewayAuthenticator {
    /// Create an authenticator for the configured tenant.
    #[must_use]
    pub fn new(tenant_id: impl Into<TenantId>) -> Self {
        Self {
            tenant_id: tenant_id.into(),
        }
    }

    /// Tenant configured on this gateway instance.
    #[must_use]
    pub fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Authenticate a key using the current time for expiry checks.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError`] for malformed, unknown, revoked, expired, or
    /// unbound keys and for missing or ambiguous bound subscriptions.
    pub fn authenticate(&self, resources: &ResourceSet, key: &str) -> Result<GatewayPrincipal, AuthError> {
        self.authenticate_at(resources, key, Utc::now())
    }

    /// Authenticate a key against a resource set at `now`.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError`] under the same conditions as
    /// [`Self::authenticate`]; `now` makes expiry deterministic in tests.
    pub fn authenticate_at(
        &self,
        resources: &ResourceSet,
        key: &str,
        now: DateTime<Utc>,
    ) -> Result<GatewayPrincipal, AuthError> {
        if resources.tenant_id != self.tenant_id {
            return Err(AuthError::TenantMismatch);
        }
        let parts = parse_api_key(key).map_err(|_error| AuthError::MalformedKey)?;
        let verifier = hash_api_key_parts(parts.key_id, parts.secret);
        let api_key = self.find_key(resources, &verifier)?;

        match api_key.status {
            ApiKeyStatus::Active => {},
            ApiKeyStatus::Revoked => return Err(AuthError::RevokedKey),
        }
        if key_expired(api_key, now) {
            return Err(AuthError::ExpiredKey);
        }
        if api_key.subscription.trim().is_empty() {
            return Err(AuthError::NoSubscription);
        }

        let subscription = select_bound_subscription(resources, &self.tenant_id, &api_key.subscription)?;
        Ok(GatewayPrincipal::new(
            self.tenant_id.clone(),
            api_key.id.clone(),
            parts.key_id.to_owned(),
            api_key.username.clone(),
            api_key.groups.clone(),
            subscription.id.clone(),
        ))
    }

    /// Authenticate a key against an adapted snapshot.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError`] under the same conditions as
    /// [`Self::authenticate`].
    pub fn authenticate_snapshot(&self, snapshot: &GatewaySnapshot, key: &str) -> Result<GatewayPrincipal, AuthError> {
        self.authenticate(&snapshot.resources, key)
    }

    /// Find the single key in the configured tenant matching `verifier`.
    fn find_key<'a>(&self, resources: &'a ResourceSet, verifier: &str) -> Result<&'a ApiKey, AuthError> {
        let mut matched = None;
        for candidate in resources
            .api_keys
            .iter()
            .filter(|candidate| candidate.tenant_id == self.tenant_id)
        {
            let Some(stored) = candidate.key_hash.as_ref() else {
                continue;
            };
            if !constant_time_eq(stored.as_str().as_bytes(), verifier.as_bytes()) {
                continue;
            }
            if matched.is_some() {
                return Err(AuthError::AmbiguousKey);
            }
            matched = Some(candidate);
        }
        matched.ok_or(AuthError::UnknownKey)
    }
}

/// Resolve the key's stored subscription binding within the configured tenant.
///
/// A canonical `namespace/name` binding must match exactly. A bare binding
/// matches the subscription name and is accepted only when it is unique in
/// the tenant, so a malformed or ambiguous stored binding fails closed.
pub(crate) fn select_bound_subscription<'a>(
    resources: &'a ResourceSet,
    tenant: &TenantId,
    binding: &str,
) -> Result<&'a Subscription, AuthError> {
    let binding = binding.trim();
    if binding.is_empty() {
        return Err(AuthError::NoSubscription);
    }

    if let Ok(canonical) = NamespacedId::parse(binding) {
        let mut matches = resources
            .subscriptions
            .iter()
            .filter(|subscription| subscription.tenant_id == *tenant && subscription.id == canonical);
        let first = matches.next().ok_or(AuthError::SubscriptionNotFound)?;
        if matches.next().is_some() {
            return Err(AuthError::AmbiguousSubscription);
        }
        return Ok(first);
    }

    if binding.contains('/') {
        return Err(AuthError::SubscriptionNotFound);
    }

    let mut matches = resources
        .subscriptions
        .iter()
        .filter(|subscription| subscription.tenant_id == *tenant && subscription.id.name == binding);
    let first = matches.next().ok_or(AuthError::SubscriptionNotFound)?;
    if matches.next().is_some() {
        return Err(AuthError::AmbiguousSubscription);
    }
    Ok(first)
}

/// Whether the key is expired at `now`.
///
/// A malformed stored expiry fails closed as expired.
fn key_expired(api_key: &ApiKey, now: DateTime<Utc>) -> bool {
    let Some(raw) = api_key.metadata.expires_at.as_deref() else {
        return false;
    };
    match DateTime::parse_from_rfc3339(raw) {
        Ok(expires_at) => now >= expires_at.with_timezone(&Utc),
        Err(_error) => true,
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
    use chrono::TimeZone as _;
    use praxis_ai_apis::gateway::{
        ApiKeyHash, ApiKeyMetadata, AuthPolicy, InstanceId, Model, ModelKind, NamespacedId, Owner, ResourceSet,
        Subscription,
    };

    use super::*;
    use crate::gateway_auth::key::hash_api_key;

    const TENANT: &str = "tenant-a";
    const KEY: &str = "sk-oai-embedded_secret";

    fn key(tenant: &str, id: &str, username: &str, groups: &[&str], subscription: &str) -> ApiKey {
        ApiKey {
            id: id.to_owned(),
            tenant_id: TenantId::new(tenant),
            username: username.to_owned(),
            groups: groups.iter().map(|group| (*group).to_owned()).collect(),
            subscription: subscription.to_owned(),
            key_hash: Some(ApiKeyHash::new(hash_api_key(KEY).expect("hash"))),
            source: None,
            metadata: ApiKeyMetadata::default(),
            status: ApiKeyStatus::Active,
            revision: 0,
        }
    }

    fn subscription(namespace: &str, name: &str, tenant: &str) -> Subscription {
        Subscription {
            id: NamespacedId::new(namespace, name),
            tenant_id: TenantId::new(tenant),
            owner: Owner {
                users: vec!["alice".to_owned()],
                groups: vec!["ml".to_owned()],
            },
            model_refs: vec![NamespacedId::new("ns", "model-a")],
            auth_policy: Some(NamespacedId::new("ns", "policy-a")),
            priority: 0,
            revision: 0,
        }
    }

    fn resources(api_keys: Vec<ApiKey>, subscriptions: Vec<Subscription>) -> ResourceSet {
        ResourceSet {
            tenant_id: TenantId::new(TENANT),
            instance_id: InstanceId::new("gateway-a"),
            upstreams: Vec::new(),
            upstream_credentials: Vec::new(),
            auth_policies: vec![AuthPolicy {
                id: NamespacedId::new("ns", "policy-a"),
                tenant_id: TenantId::new(TENANT),
                users: vec!["alice".to_owned()],
                groups: Vec::new(),
                model_refs: vec![NamespacedId::new("ns", "model-a")],
                revision: 0,
            }],
            models: vec![Model {
                id: NamespacedId::new("ns", "model-a"),
                tenant_id: TenantId::new(TENANT),
                kind: ModelKind::External,
                model_id: "model-a".to_owned(),
                aliases: Vec::new(),
                upstream: NamespacedId::new("ns", "upstream-a"),
                target_model: "provider/model-a".to_owned(),
                api_format: "openai".to_owned(),
                credential: None,
                auth_policy: Some(NamespacedId::new("ns", "policy-a")),
                revision: 0,
            }],
            subscriptions,
            api_keys,
        }
    }

    fn authenticator() -> GatewayAuthenticator {
        GatewayAuthenticator::new(TenantId::new(TENANT))
    }

    #[test]
    fn valid_key_restores_the_immutable_identity_snapshot() {
        let resources = resources(
            vec![key(TENANT, "key-a", "alice", &["ml", "ops"], "sub-a")],
            vec![subscription("ns", "sub-a", TENANT)],
        );
        let principal = authenticator().authenticate(&resources, KEY).expect("authenticated");
        assert_eq!(principal.tenant, TenantId::new(TENANT));
        assert_eq!(principal.key_id, "key-a");
        assert_eq!(principal.embedded_key_id, "embedded");
        assert_eq!(principal.username, "alice");
        assert_eq!(principal.groups, vec!["ml".to_owned(), "ops".to_owned()]);
        assert_eq!(principal.subscription, NamespacedId::new("ns", "sub-a"));
        assert_eq!(principal.canonical_model, None);
    }

    #[test]
    #[expect(clippy::too_many_lines, reason = "one linear credential-outcome scenario")]
    fn malformed_unknown_revoked_and_expired_keys_are_distinct_outcomes() {
        const EXPIRED_KEY: &str = "sk-oai-expired_secret";
        let mut revoked = key(TENANT, "key-a", "alice", &["ml"], "sub-a");
        revoked.status = ApiKeyStatus::Revoked;
        let mut expired = key(TENANT, "key-b", "alice", &["ml"], "sub-a");
        expired.key_hash = Some(ApiKeyHash::new(hash_api_key(EXPIRED_KEY).expect("hash")));
        expired.metadata.expires_at = Some("2020-01-01T00:00:00Z".to_owned());
        let resources = resources(vec![revoked, expired], vec![subscription("ns", "sub-a", TENANT)]);
        let auth = authenticator();
        let now = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();

        assert_eq!(
            auth.authenticate_at(&resources, "not-a-key", now),
            Err(AuthError::MalformedKey)
        );
        assert_eq!(
            auth.authenticate_at(&resources, "sk-oai-unknown_secret", now),
            Err(AuthError::UnknownKey)
        );
        assert_eq!(auth.authenticate_at(&resources, KEY, now), Err(AuthError::RevokedKey));
        assert_eq!(
            auth.authenticate_at(&resources, EXPIRED_KEY, now),
            Err(AuthError::ExpiredKey)
        );
        assert_eq!(
            auth.authenticate_at(
                &resources,
                EXPIRED_KEY,
                Utc.with_ymd_and_hms(2019, 1, 1, 0, 0, 0).unwrap()
            )
            .expect("not expired yet")
            .username,
            "alice"
        );
    }

    #[test]
    fn malformed_expiry_fails_closed() {
        let mut api_key = key(TENANT, "key-a", "alice", &["ml"], "sub-a");
        api_key.metadata.expires_at = Some("not-a-timestamp".to_owned());
        let resources = resources(vec![api_key], vec![subscription("ns", "sub-a", TENANT)]);
        assert_eq!(
            authenticator().authenticate(&resources, KEY),
            Err(AuthError::ExpiredKey)
        );
    }

    #[test]
    fn missing_bound_subscription_is_a_credential_failure() {
        let resources = resources(
            vec![key(TENANT, "key-a", "alice", &["ml"], "")],
            vec![subscription("ns", "sub-a", TENANT)],
        );
        assert_eq!(
            authenticator().authenticate(&resources, KEY),
            Err(AuthError::NoSubscription)
        );
        assert_eq!(AuthError::NoSubscription.status_code(), 401);
    }

    #[test]
    fn unknown_bound_subscription_is_an_entitlement_failure() {
        let resources = resources(
            vec![key(TENANT, "key-a", "alice", &["ml"], "missing")],
            vec![subscription("ns", "sub-a", TENANT)],
        );
        let error = authenticator()
            .authenticate(&resources, KEY)
            .expect_err("missing binding");
        assert_eq!(error, AuthError::SubscriptionNotFound);
        assert_eq!(error.status_code(), 403);
    }

    #[test]
    fn bare_subscription_binding_must_be_unique_in_the_tenant() {
        let resources = resources(
            vec![key(TENANT, "key-a", "alice", &["ml"], "sub-a")],
            vec![
                subscription("ns-a", "sub-a", TENANT),
                subscription("ns-b", "sub-a", TENANT),
            ],
        );
        assert_eq!(
            authenticator().authenticate(&resources, KEY),
            Err(AuthError::AmbiguousSubscription)
        );

        let mut canonical = resources;
        canonical.api_keys[0].subscription = "ns-b/sub-a".to_owned();
        let principal = authenticator()
            .authenticate(&canonical, KEY)
            .expect("canonical binding");
        assert_eq!(principal.subscription, NamespacedId::new("ns-b", "sub-a"));
    }

    #[test]
    fn tenant_scope_ignores_keys_and_subscriptions_from_other_tenants() {
        let resources = resources(
            vec![
                key("tenant-b", "key-b", "mallory", &["ml"], "sub-a"),
                key(TENANT, "key-a", "alice", &["ml"], "sub-a"),
            ],
            vec![
                subscription("ns", "sub-a", "tenant-b"),
                subscription("ns", "sub-a", TENANT),
            ],
        );
        let principal = authenticator().authenticate(&resources, KEY).expect("tenant-a key");
        assert_eq!(principal.key_id, "key-a");
        assert_eq!(principal.username, "alice");

        // Each instance owns a single-tenant resource set; a key from another
        // tenant cannot be used even when it is present in the graph.
        let mut other_resources = resources.clone();
        other_resources.tenant_id = TenantId::new("tenant-b");
        let other_tenant = GatewayAuthenticator::new(TenantId::new("tenant-b"));
        let principal = other_tenant.authenticate(&other_resources, KEY).expect("tenant-b key");
        assert_eq!(principal.key_id, "key-b");
        assert_eq!(principal.username, "mallory");

        assert_eq!(
            other_tenant.authenticate(&resources, KEY),
            Err(AuthError::TenantMismatch),
            "a resource set belonging to another instance tenant is not usable"
        );
    }

    #[test]
    fn key_without_hash_material_cannot_authenticate() {
        let mut api_key = key(TENANT, "key-a", "alice", &["ml"], "sub-a");
        api_key.key_hash = None;
        let resources = resources(vec![api_key], vec![subscription("ns", "sub-a", TENANT)]);
        assert_eq!(
            authenticator().authenticate(&resources, KEY),
            Err(AuthError::UnknownKey)
        );
    }

    #[test]
    fn duplicate_verifiers_in_one_tenant_fail_closed() {
        let resources = resources(
            vec![
                key(TENANT, "key-a", "alice", &["ml"], "sub-a"),
                key(TENANT, "key-b", "alice", &["ml"], "sub-a"),
            ],
            vec![subscription("ns", "sub-a", TENANT)],
        );
        assert_eq!(
            authenticator().authenticate(&resources, KEY),
            Err(AuthError::AmbiguousKey)
        );
    }

    #[test]
    fn snapshot_authentication_uses_the_same_tenant_scope() {
        let resources = resources(
            vec![key(TENANT, "key-a", "alice", &["ml"], "sub-a")],
            vec![subscription("ns", "sub-a", TENANT)],
        );
        let snapshot = GatewaySnapshot::from_resource_set(resources);
        let principal = authenticator()
            .authenticate_snapshot(&snapshot, KEY)
            .expect("snapshot authentication");
        assert_eq!(principal.key_id, "key-a");
    }
}
