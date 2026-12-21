// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Subscription, `AuthPolicy`, and alias-aware model access evaluation.

use std::{collections::BTreeMap, fmt};

use praxis_ai_apis::gateway::{
    AuthPolicy, Model, ModelKind, NamespacedId, ResourceSet, Subscription, TenantId, UpstreamCredential,
};

use super::identity::GatewayPrincipal;

/// Explicit readiness inputs for subscriptions and models.
///
/// The canonical resource types carry desired state, not runtime health. The
/// serving runtime can therefore supply readiness separately. An absent entry
/// means ready, which keeps the pure prototype usable with a bare
/// `ResourceSet`; an explicit `false` fails closed.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Readiness {
    /// Subscription readiness by canonical identity.
    subscriptions: BTreeMap<NamespacedId, bool>,
    /// Model readiness by canonical identity.
    models: BTreeMap<NamespacedId, bool>,
}

impl Readiness {
    /// Create an empty readiness view (every resource ready).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Derive structural readiness from reference integrity.
    ///
    /// This is a pure stand-in for the runtime health cache: a model is ready
    /// when its upstream, optional credential, and optional `AuthPolicy`
    /// references resolve inside the same tenant and its client/provider
    /// identifiers are non-empty. A subscription is ready when its optional
    /// `AuthPolicy` and every model reference resolve. It deliberately does not
    /// claim to know provider health, which the serving runtime must supply.
    #[must_use]
    #[expect(clippy::too_many_lines, reason = "explicit structural readiness checks")]
    pub fn from_resources(resources: &ResourceSet) -> Self {
        let tenant = &resources.tenant_id;
        let mut readiness = Self::new();
        for model in &resources.models {
            let ready = model.tenant_id == *tenant
                && !model.model_id.trim().is_empty()
                && !model.target_model.trim().is_empty()
                && !model.api_format.trim().is_empty()
                && resources.upstreams.iter().any(|upstream| {
                    upstream.tenant_id == *tenant
                        && upstream.id == model.upstream
                        && !upstream.endpoint.host.trim().is_empty()
                        && upstream.endpoint.port != 0
                })
                && reference_exists(model.credential.as_ref(), resources.upstream_credentials.iter(), tenant)
                && reference_exists(model.auth_policy.as_ref(), resources.auth_policies.iter(), tenant);
            readiness.models.insert(model.id.clone(), ready);
        }
        for subscription in &resources.subscriptions {
            let ready = subscription.tenant_id == *tenant
                && reference_exists(
                    subscription.auth_policy.as_ref(),
                    resources.auth_policies.iter(),
                    tenant,
                )
                && subscription.model_refs.iter().all(|model_ref| {
                    resources
                        .models
                        .iter()
                        .any(|model| model.tenant_id == *tenant && model.id == *model_ref)
                });
            readiness.subscriptions.insert(subscription.id.clone(), ready);
        }
        readiness
    }

    /// Set subscription readiness.
    #[must_use]
    pub fn with_subscription_ready(mut self, subscription: NamespacedId, ready: bool) -> Self {
        self.subscriptions.insert(subscription, ready);
        self
    }

    /// Set model readiness.
    #[must_use]
    pub fn with_model_ready(mut self, model: NamespacedId, ready: bool) -> Self {
        self.models.insert(model, ready);
        self
    }

    /// Alias for [`Self::with_subscription_ready`].
    #[must_use]
    pub fn with_subscription(self, subscription: NamespacedId, ready: bool) -> Self {
        self.with_subscription_ready(subscription, ready)
    }

    /// Alias for [`Self::with_model_ready`].
    #[must_use]
    pub fn with_model(self, model: NamespacedId, ready: bool) -> Self {
        self.with_model_ready(model, ready)
    }

    /// Whether a subscription is ready.
    #[must_use]
    pub fn is_subscription_ready(&self, subscription: &NamespacedId) -> bool {
        self.subscriptions.get(subscription).copied().unwrap_or(true)
    }

    /// Whether a model is ready.
    #[must_use]
    pub fn is_model_ready(&self, model: &NamespacedId) -> bool {
        self.models.get(model).copied().unwrap_or(true)
    }
}

/// Why model access evaluation failed.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum AccessError {
    /// The principal belongs to another tenant.
    TenantMismatch,
    /// The principal's bound subscription is absent.
    SubscriptionNotFound,
    /// The principal's canonical subscription is ambiguous.
    AmbiguousSubscription,
    /// The subscription owner does not exactly match the key's user/groups.
    OwnerMismatch,
    /// The subscription does not grant the requested model.
    SubscriptionModelDenied,
    /// No applicable `AuthPolicy` grants the requested model to the subject.
    AuthPolicyDenied,
    /// The requested model does not exist or is not authorized.
    AccessDenied,
    /// The requested model identity is unknown.
    UnknownModel,
    /// Several authorized models share the requested alias.
    AmbiguousModel,
    /// The subscription is not ready.
    SubscriptionNotReady,
    /// The selected model is not ready.
    ModelNotReady,
}

impl AccessError {
    /// HTTP status class for the product contract.
    ///
    /// An unknown model is `404` so it cannot be distinguished from a model
    /// outside the caller's catalog. Authorization and health denials are
    /// `403`.
    #[must_use]
    pub const fn status_code(&self) -> u16 {
        match self {
            Self::UnknownModel => 404,
            Self::TenantMismatch
            | Self::SubscriptionNotFound
            | Self::AmbiguousSubscription
            | Self::OwnerMismatch
            | Self::SubscriptionModelDenied
            | Self::AuthPolicyDenied
            | Self::AccessDenied
            | Self::AmbiguousModel
            | Self::SubscriptionNotReady
            | Self::ModelNotReady => 403,
        }
    }

    /// Stable, non-secret reason suitable for logs and differential fixtures.
    #[must_use]
    pub const fn reason(&self) -> &'static str {
        match self {
            Self::TenantMismatch => "tenant_mismatch",
            Self::SubscriptionNotFound => "subscription_not_found",
            Self::AmbiguousSubscription => "ambiguous_subscription",
            Self::OwnerMismatch => "owner_mismatch",
            Self::SubscriptionModelDenied => "subscription_model_denied",
            Self::AuthPolicyDenied => "auth_policy_denied",
            Self::AccessDenied => "access_denied",
            Self::UnknownModel => "unknown_model",
            Self::AmbiguousModel => "ambiguous_model",
            Self::SubscriptionNotReady => "subscription_not_ready",
            Self::ModelNotReady => "model_not_ready",
        }
    }
}

impl fmt::Display for AccessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.reason())
    }
}

impl std::error::Error for AccessError {}

/// A model visible to a principal after subscription, `AuthPolicy`, and
/// readiness filtering.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VisibleModel {
    /// Canonical model resource identity.
    pub id: NamespacedId,
    /// Canonical model resource identity (explicit alias for `id`).
    pub canonical_model: NamespacedId,
    /// Client-facing model identifier.
    pub model_id: String,
    /// Additional client-facing aliases.
    pub aliases: Vec<String>,
    /// Provider-facing model identifier.
    pub target_model: String,
    /// API format spoken at the upstream.
    pub api_format: String,
    /// Upstream that serves the model.
    pub upstream: NamespacedId,
    /// Whether the model is external or local.
    pub kind: ModelKind,
}

impl VisibleModel {
    /// Canonical model resource identity.
    #[must_use]
    pub fn canonical_id(&self) -> &NamespacedId {
        &self.canonical_model
    }
}

impl From<&Model> for VisibleModel {
    fn from(model: &Model) -> Self {
        Self {
            id: model.id.clone(),
            canonical_model: model.id.clone(),
            model_id: model.model_id.clone(),
            aliases: model.aliases.clone(),
            target_model: model.target_model.clone(),
            api_format: model.api_format.clone(),
            upstream: model.upstream.clone(),
            kind: model.kind,
        }
    }
}

/// Alias emphasizing that a [`VisibleModel`] is the canonical resolution result.
pub type ResolvedModel = VisibleModel;

/// Evaluates owner, subscription, `AuthPolicy`, and alias constraints.
///
/// The evaluator borrows an immutable resource graph. It performs no I/O and
/// does not consult request headers; the caller supplies the configured
/// tenant and the authenticated [`GatewayPrincipal`].
#[derive(Clone, Debug)]
pub struct AccessEvaluator<'a> {
    /// Immutable resource graph.
    resources: &'a ResourceSet,
    /// Tenant configured on this gateway instance.
    tenant: &'a TenantId,
    /// Runtime readiness inputs.
    readiness: Readiness,
}

impl<'a> AccessEvaluator<'a> {
    /// Create an evaluator with an all-ready readiness view.
    #[must_use]
    pub fn new(resources: &'a ResourceSet, tenant: &'a TenantId) -> Self {
        Self {
            resources,
            tenant,
            readiness: Readiness::new(),
        }
    }

    /// Replace the readiness view.
    #[must_use]
    pub fn with_readiness(mut self, readiness: Readiness) -> Self {
        self.readiness = readiness;
        self
    }

    /// Current readiness view.
    #[must_use]
    pub fn readiness(&self) -> &Readiness {
        &self.readiness
    }

    /// Authorize `requested_model` for `principal`.
    ///
    /// The decision requires an exact owner match, the subscription's
    /// canonical `model_refs`, and an `AuthPolicy` grant. Alias resolution runs
    /// only over the authorized subset, so an unauthorized alias carrier
    /// cannot make an otherwise authorized alias ambiguous, and an exact
    /// canonical reference is never replaced by an alias.
    ///
    /// # Errors
    ///
    /// Returns [`AccessError`] when the tenant, subscription, owner,
    /// subscription model refs, `AuthPolicy`, alias uniqueness, or readiness
    /// check fails.
    pub fn authorize_model(
        &self,
        principal: &GatewayPrincipal,
        requested_model: &str,
    ) -> Result<GatewayPrincipal, AccessError> {
        self.authorize_model_with_readiness(principal, requested_model, &self.readiness)
    }

    /// Authorize a model with an explicit readiness view.
    ///
    /// # Errors
    ///
    /// Returns [`AccessError`] under the same conditions as
    /// [`Self::authorize_model`].
    pub fn authorize_model_with_readiness(
        &self,
        principal: &GatewayPrincipal,
        requested_model: &str,
        readiness: &Readiness,
    ) -> Result<GatewayPrincipal, AccessError> {
        let subscription = self.authorized_subscription(principal)?;
        if !readiness.is_subscription_ready(&subscription.id) {
            return Err(AccessError::SubscriptionNotReady);
        }
        let model = self.select_model(principal, subscription, requested_model)?;
        if !readiness.is_model_ready(&model.id) {
            return Err(AccessError::ModelNotReady);
        }
        Ok(principal.clone().with_canonical_model(model.id.clone()))
    }

    /// Resolve a model and return its canonical visible representation.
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
        let verified = self.authorize_model(principal, requested_model)?;
        let canonical = verified.canonical_model.as_ref().ok_or(AccessError::UnknownModel)?;
        self.resources
            .models
            .iter()
            .find(|model| model.tenant_id == *self.tenant && model.id == *canonical)
            .map(VisibleModel::from)
            .ok_or(AccessError::UnknownModel)
    }

    /// List models visible to `principal`.
    ///
    /// Visibility requires the subscription's canonical model refs, an
    /// `AuthPolicy` grant, and readiness. Models are sorted by client-facing
    /// `model_id`, then canonical identity, for deterministic output.
    #[must_use]
    pub fn visible_models(&self, principal: &GatewayPrincipal) -> Vec<VisibleModel> {
        self.visible_models_with_readiness(principal, &self.readiness)
    }

    /// List models visible to `principal` with an explicit readiness view.
    #[must_use]
    pub fn visible_models_with_readiness(
        &self,
        principal: &GatewayPrincipal,
        readiness: &Readiness,
    ) -> Vec<VisibleModel> {
        let Ok(subscription) = self.authorized_subscription(principal) else {
            return Vec::new();
        };
        if !readiness.is_subscription_ready(&subscription.id) {
            return Vec::new();
        }
        let mut visible: Vec<VisibleModel> = self
            .resources
            .models
            .iter()
            .filter(|model| model.tenant_id == *self.tenant)
            .filter(|model| subscription.model_refs.contains(&model.id))
            .filter(|model| self.policy_allows(principal, subscription, model))
            .filter(|model| readiness.is_model_ready(&model.id))
            .map(VisibleModel::from)
            .collect();
        visible.sort_by(|left, right| {
            left.model_id
                .cmp(&right.model_id)
                .then_with(|| left.canonical_model.cmp(&right.canonical_model))
        });
        visible
    }

    /// List visible models using a caller-supplied model readiness predicate.
    ///
    /// Subscription readiness still comes from the evaluator's [`Readiness`]
    /// view. This is the integration point for a runtime health cache that
    /// does not use [`Readiness`] directly.
    #[must_use]
    pub fn visible_models_where<F>(&self, principal: &GatewayPrincipal, mut is_ready: F) -> Vec<VisibleModel>
    where
        F: FnMut(&Model) -> bool,
    {
        let Ok(subscription) = self.authorized_subscription(principal) else {
            return Vec::new();
        };
        if !self.readiness.is_subscription_ready(&subscription.id) {
            return Vec::new();
        }
        let mut visible: Vec<VisibleModel> = self
            .resources
            .models
            .iter()
            .filter(|model| model.tenant_id == *self.tenant)
            .filter(|model| subscription.model_refs.contains(&model.id))
            .filter(|model| self.policy_allows(principal, subscription, model))
            .filter(|model| is_ready(model))
            .map(VisibleModel::from)
            .collect();
        visible.sort_by(|left, right| {
            left.model_id
                .cmp(&right.model_id)
                .then_with(|| left.canonical_model.cmp(&right.canonical_model))
        });
        visible
    }

    /// Resolve and authorize the principal's bound subscription.
    fn authorized_subscription(&self, principal: &GatewayPrincipal) -> Result<&'a Subscription, AccessError> {
        if self.resources.tenant_id != *self.tenant || principal.tenant != *self.tenant {
            return Err(AccessError::TenantMismatch);
        }
        let mut matches =
            self.resources.subscriptions.iter().filter(|subscription| {
                subscription.tenant_id == *self.tenant && subscription.id == principal.subscription
            });
        let subscription = matches.next().ok_or(AccessError::SubscriptionNotFound)?;
        if matches.next().is_some() {
            return Err(AccessError::AmbiguousSubscription);
        }
        if !subject_matches(&subscription.owner.users, &subscription.owner.groups, principal) {
            return Err(AccessError::OwnerMismatch);
        }
        Ok(subscription)
    }

    /// Resolve a requested model with authorization-aware alias handling.
    fn select_model(
        &self,
        principal: &GatewayPrincipal,
        subscription: &Subscription,
        requested_model: &str,
    ) -> Result<&'a Model, AccessError> {
        if requested_model.is_empty() {
            return Err(AccessError::UnknownModel);
        }

        // An exact canonical reference has precedence and is never replaced
        // by another model's alias.
        if let Ok(canonical) = NamespacedId::parse(requested_model)
            && let Some(model) = self.find_exact_model(&canonical)
        {
            self.ensure_model_access(principal, subscription, model)?;
            return Ok(model);
        }

        let candidates = self.matching_models(requested_model);
        if candidates.is_empty() {
            return Err(AccessError::UnknownModel);
        }

        let mut authorized = Vec::new();
        for candidate in &candidates {
            if self.model_access_error(principal, subscription, candidate).is_none() {
                authorized.push(*candidate);
            }
        }
        match authorized.as_slice() {
            [model] => Ok(*model),
            [] => Err(self.denial_for_candidates(principal, subscription, &candidates)),
            _ => Err(AccessError::AmbiguousModel),
        }
    }

    /// Find a model by exact canonical identity within the tenant.
    fn find_exact_model(&self, canonical: &NamespacedId) -> Option<&'a Model> {
        self.resources
            .models
            .iter()
            .find(|model| model.tenant_id == *self.tenant && model.id == *canonical)
    }

    /// Find every model whose client-facing identity matches `requested`.
    fn matching_models(&self, requested: &str) -> Vec<&'a Model> {
        self.resources
            .models
            .iter()
            .filter(|model| model.tenant_id == *self.tenant)
            .filter(|model| {
                model.model_id == requested
                    || model.id.name == requested
                    || model.aliases.iter().any(|alias| alias == requested)
            })
            .collect()
    }

    /// Return the first authorization failure for an exact model.
    fn ensure_model_access(
        &self,
        principal: &GatewayPrincipal,
        subscription: &Subscription,
        model: &Model,
    ) -> Result<(), AccessError> {
        match self.model_access_error(principal, subscription, model) {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    /// Return the authorization failure for a model, if any.
    fn model_access_error(
        &self,
        principal: &GatewayPrincipal,
        subscription: &Subscription,
        model: &Model,
    ) -> Option<AccessError> {
        if !subscription.model_refs.contains(&model.id) {
            return Some(AccessError::SubscriptionModelDenied);
        }
        if !self.policy_allows(principal, subscription, model) {
            return Some(AccessError::AuthPolicyDenied);
        }
        None
    }

    /// Choose a useful denial when no alias candidate is authorized.
    fn denial_for_candidates(
        &self,
        principal: &GatewayPrincipal,
        subscription: &Subscription,
        candidates: &[&Model],
    ) -> AccessError {
        if let [model] = candidates {
            return self
                .model_access_error(principal, subscription, model)
                .unwrap_or(AccessError::AccessDenied);
        }
        AccessError::AccessDenied
    }

    /// Whether the subscription/model `AuthPolicy` references grant access.
    ///
    /// Explicit references are enforced: when both the subscription and the
    /// model name an `AuthPolicy`, both must grant the subject and model. When
    /// neither names one, any `AuthPolicy` in the tenant may supply the grant;
    /// no grant means deny.
    fn policy_allows(&self, principal: &GatewayPrincipal, subscription: &Subscription, model: &Model) -> bool {
        let mut required: Vec<&NamespacedId> = Vec::new();
        if let Some(policy) = &subscription.auth_policy {
            required.push(policy);
        }
        if let Some(policy) = &model.auth_policy
            && !required.contains(&policy)
        {
            required.push(policy);
        }

        if required.is_empty() {
            return self
                .resources
                .auth_policies
                .iter()
                .any(|policy| self.policy_grants(policy, principal, &model.id));
        }

        required.into_iter().all(|required_id| {
            self.resources
                .auth_policies
                .iter()
                .any(|policy| policy.id == *required_id && self.policy_grants(policy, principal, &model.id))
        })
    }

    /// Whether one `AuthPolicy` grants `model` to the principal's exact subjects.
    fn policy_grants(&self, policy: &AuthPolicy, principal: &GatewayPrincipal, model: &NamespacedId) -> bool {
        policy.tenant_id == *self.tenant
            && policy.model_refs.contains(model)
            && subject_matches(&policy.users, &policy.groups, principal)
    }
}

/// Alias for the entitlement-oriented name used by the gateway design.
pub type EntitlementEvaluator<'a> = AccessEvaluator<'a>;

/// Resource types that can be referenced by canonical id within a tenant.
trait TenantResource {
    /// Canonical resource identity.
    fn resource_id(&self) -> &NamespacedId;
    /// Tenant that owns the resource.
    fn resource_tenant(&self) -> &TenantId;
}

impl TenantResource for AuthPolicy {
    fn resource_id(&self) -> &NamespacedId {
        &self.id
    }

    fn resource_tenant(&self) -> &TenantId {
        &self.tenant_id
    }
}

impl TenantResource for UpstreamCredential {
    fn resource_id(&self) -> &NamespacedId {
        &self.id
    }

    fn resource_tenant(&self) -> &TenantId {
        &self.tenant_id
    }
}

/// Whether an optional reference resolves in the same tenant.
fn reference_exists<'a, T: TenantResource + 'a>(
    reference: Option<&NamespacedId>,
    candidates: impl Iterator<Item = &'a T>,
    tenant: &TenantId,
) -> bool {
    let Some(reference) = reference else {
        return true;
    };
    candidates
        .into_iter()
        .any(|candidate| candidate.resource_tenant() == tenant && candidate.resource_id() == reference)
}

/// Exact user-or-group subject match.
fn subject_matches(users: &[String], groups: &[String], principal: &GatewayPrincipal) -> bool {
    users.iter().any(|user| user == &principal.username)
        || groups
            .iter()
            .any(|group| principal.groups.iter().any(|principal_group| principal_group == group))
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
        ApiKey, ApiKeyHash, ApiKeyMetadata, ApiKeyStatus, AuthPolicy, InstanceId, Model, ModelKind, Owner, ResourceSet,
        Subscription,
    };

    use super::*;
    use crate::gateway_auth::{auth::GatewayAuthenticator, key::hash_api_key};

    const TENANT: &str = "tenant-a";
    const KEY: &str = "sk-oai-embedded_secret";

    fn model(name: &str, model_id: &str, aliases: &[&str], policy: Option<&str>) -> Model {
        Model {
            id: NamespacedId::new("ns", name),
            tenant_id: TenantId::new(TENANT),
            kind: ModelKind::External,
            model_id: model_id.to_owned(),
            aliases: aliases.iter().map(|alias| (*alias).to_owned()).collect(),
            upstream: NamespacedId::new("ns", "upstream-a"),
            target_model: format!("provider/{model_id}"),
            api_format: "openai".to_owned(),
            credential: None,
            auth_policy: policy.map(|policy| NamespacedId::new("ns", policy)),
            revision: 0,
        }
    }

    fn policy(name: &str, users: &[&str], groups: &[&str], models: &[&str]) -> AuthPolicy {
        AuthPolicy {
            id: NamespacedId::new("ns", name),
            tenant_id: TenantId::new(TENANT),
            users: users.iter().map(|user| (*user).to_owned()).collect(),
            groups: groups.iter().map(|group| (*group).to_owned()).collect(),
            model_refs: models.iter().map(|model| NamespacedId::new("ns", *model)).collect(),
            revision: 0,
        }
    }

    #[expect(clippy::too_many_lines, reason = "explicit resource fixture")]
    fn base_resources() -> ResourceSet {
        ResourceSet {
            tenant_id: TenantId::new(TENANT),
            instance_id: InstanceId::new("gateway-a"),
            upstreams: Vec::new(),
            upstream_credentials: Vec::new(),
            auth_policies: vec![policy(
                "policy-a",
                &["alice"],
                &["ml"],
                &["model-a", "model-b", "model-c"],
            )],
            models: vec![
                model("model-a", "model-a", &["alias-a"], Some("policy-a")),
                model(
                    "model-b",
                    "meta-llama/Llama-3",
                    &["alias-b", "shared-alias"],
                    Some("policy-a"),
                ),
                model("model-c", "shared-alias", &[], Some("policy-a")),
            ],
            subscriptions: vec![Subscription {
                id: NamespacedId::new("ns", "sub-a"),
                tenant_id: TenantId::new(TENANT),
                owner: Owner {
                    users: vec!["alice".to_owned()],
                    groups: vec!["ml".to_owned()],
                },
                model_refs: vec![
                    NamespacedId::new("ns", "model-a"),
                    NamespacedId::new("ns", "model-b"),
                    NamespacedId::new("ns", "model-c"),
                ],
                auth_policy: Some(NamespacedId::new("ns", "policy-a")),
                priority: 0,
                revision: 0,
            }],
            api_keys: Vec::new(),
        }
    }

    fn principal(username: &str, groups: &[&str]) -> GatewayPrincipal {
        GatewayPrincipal::new(
            TenantId::new(TENANT),
            "key-a".to_owned(),
            "embedded".to_owned(),
            username.to_owned(),
            groups.iter().map(|group| (*group).to_owned()).collect(),
            NamespacedId::new("ns", "sub-a"),
        )
    }

    fn make_evaluator(resources: &ResourceSet) -> AccessEvaluator<'_> {
        AccessEvaluator::new(resources, &resources.tenant_id)
    }

    #[test]
    fn exact_user_or_group_owner_match_is_required() {
        let resources = base_resources();
        let evaluator = make_evaluator(&resources);

        let by_user = evaluator
            .authorize_model(&principal("alice", &[]), "model-a")
            .expect("user owner");
        assert_eq!(by_user.canonical_model, Some(NamespacedId::new("ns", "model-a")));

        let by_group = evaluator
            .authorize_model(&principal("bob", &["ml"]), "model-a")
            .expect("group owner");
        assert_eq!(by_group.username, "bob");

        assert_eq!(
            evaluator.authorize_model(&principal("mallory", &["other"]), "model-a"),
            Err(AccessError::OwnerMismatch)
        );
    }

    #[test]
    fn subscription_and_auth_policy_grants_are_both_required() {
        let mut resources = base_resources();

        // Remove the model from the AuthPolicy only: subscription still grants.
        resources.auth_policies[0].model_refs.retain(|id| id.name != "model-a");
        let evaluator = make_evaluator(&resources);
        assert_eq!(
            evaluator.authorize_model(&principal("alice", &[]), "model-a"),
            Err(AccessError::AuthPolicyDenied)
        );

        // Remove the model from the subscription only: AuthPolicy still grants.
        let mut resources = base_resources();
        resources.subscriptions[0].model_refs.retain(|id| id.name != "model-a");
        let evaluator = make_evaluator(&resources);
        assert_eq!(
            evaluator.authorize_model(&principal("alice", &[]), "model-a"),
            Err(AccessError::SubscriptionModelDenied)
        );
    }

    #[test]
    fn empty_subscription_model_refs_grant_nothing() {
        let mut resources = base_resources();
        resources.subscriptions[0].model_refs.clear();
        let evaluator = make_evaluator(&resources);
        assert_eq!(
            evaluator.authorize_model(&principal("alice", &[]), "model-a"),
            Err(AccessError::SubscriptionModelDenied)
        );
        assert!(
            evaluator.visible_models(&principal("alice", &[])).is_empty(),
            "empty model_refs grants no models"
        );
    }

    #[test]
    fn unique_alias_resolves_to_canonical_model_identity() {
        let resources = base_resources();
        let evaluator = make_evaluator(&resources);
        let verified = evaluator
            .authorize_model(&principal("alice", &[]), "alias-a")
            .expect("unique alias");
        assert_eq!(verified.canonical_model, Some(NamespacedId::new("ns", "model-a")));

        let resolved = evaluator
            .resolve_model(&principal("alice", &[]), "alias-a")
            .expect("resolved alias");
        assert_eq!(resolved.canonical_model, NamespacedId::new("ns", "model-a"));
        assert_eq!(resolved.model_id, "model-a");
    }

    #[test]
    fn ambiguous_aliases_fail_closed_unless_authorization_selects_one() {
        let mut resources = base_resources();
        let evaluator = make_evaluator(&resources);
        assert_eq!(
            evaluator.authorize_model(&principal("alice", &[]), "shared-alias"),
            Err(AccessError::AmbiguousModel)
        );

        // model-c is no longer authorized; the same alias now resolves to
        // model-b because alias selection runs over the authorized subset.
        resources.auth_policies[0].model_refs.retain(|id| id.name != "model-c");
        let evaluator = make_evaluator(&resources);
        let verified = evaluator
            .authorize_model(&principal("alice", &[]), "shared-alias")
            .expect("authorized alias carrier");
        assert_eq!(verified.canonical_model, Some(NamespacedId::new("ns", "model-b")));
    }

    #[test]
    fn exact_canonical_reference_is_not_replaced_by_an_alias() {
        let mut resources = base_resources();
        resources.models[1].aliases.push("ns/model-a".to_owned());
        resources.subscriptions[0].model_refs.retain(|id| id.name != "model-a");
        let evaluator = make_evaluator(&resources);
        assert_eq!(
            evaluator.authorize_model(&principal("alice", &[]), "ns/model-a"),
            Err(AccessError::SubscriptionModelDenied),
            "exact canonical identity must not fall back to the alias carrier"
        );
    }

    #[test]
    fn raw_model_names_may_contain_slashes() {
        let resources = base_resources();
        let evaluator = make_evaluator(&resources);
        let verified = evaluator
            .authorize_model(&principal("alice", &[]), "meta-llama/Llama-3")
            .expect("slash-containing model_id");
        assert_eq!(verified.canonical_model, Some(NamespacedId::new("ns", "model-b")));
    }

    #[test]
    fn unknown_model_is_distinct_from_an_unauthorized_model() {
        let resources = base_resources();
        let evaluator = make_evaluator(&resources);
        assert_eq!(
            evaluator.authorize_model(&principal("alice", &[]), "missing"),
            Err(AccessError::UnknownModel)
        );
        assert_eq!(AccessError::UnknownModel.status_code(), 404);
    }

    #[test]
    fn visible_models_are_the_subscription_auth_policy_intersection() {
        let mut resources = base_resources();
        let evaluator = make_evaluator(&resources);
        let visible = evaluator.visible_models(&principal("alice", &[]));
        let ids: Vec<&str> = visible.iter().map(|model| model.model_id.as_str()).collect();
        assert_eq!(ids, vec!["meta-llama/Llama-3", "model-a", "shared-alias"]);

        // Remove model-b from the AuthPolicy: it disappears from the listing.
        resources.auth_policies[0].model_refs.retain(|id| id.name != "model-b");
        let evaluator = make_evaluator(&resources);
        let visible = evaluator.visible_models(&principal("alice", &[]));
        assert!(
            visible.iter().all(|model| model.model_id != "meta-llama/Llama-3"),
            "{visible:?}"
        );
    }

    #[test]
    fn visible_models_filter_readiness() {
        let resources = base_resources();
        let readiness = Readiness::new()
            .with_model_ready(NamespacedId::new("ns", "model-a"), false)
            .with_subscription_ready(NamespacedId::new("ns", "sub-a"), true);
        let evaluator = make_evaluator(&resources).with_readiness(readiness);
        let visible = evaluator.visible_models(&principal("alice", &[]));
        assert!(
            visible.iter().all(|model| model.canonical_model.name != "model-a"),
            "{visible:?}"
        );
        assert_eq!(
            evaluator.authorize_model(&principal("alice", &[]), "model-a"),
            Err(AccessError::ModelNotReady)
        );

        let not_ready = Readiness::new().with_subscription_ready(NamespacedId::new("ns", "sub-a"), false);
        let evaluator = make_evaluator(&resources).with_readiness(not_ready);
        assert!(evaluator.visible_models(&principal("alice", &[])).is_empty());
        assert_eq!(
            evaluator.authorize_model(&principal("alice", &[]), "model-a"),
            Err(AccessError::SubscriptionNotReady)
        );
    }

    #[test]
    fn visible_models_can_use_a_runtime_readiness_predicate() {
        let resources = base_resources();
        let evaluator = make_evaluator(&resources);
        let visible = evaluator.visible_models_where(&principal("alice", &[]), |model| model.id.name != "model-b");
        assert!(
            visible.iter().all(|model| model.canonical_model.name != "model-b"),
            "{visible:?}"
        );
    }

    #[test]
    fn unreferenced_auth_policy_can_supply_the_grant_when_no_policy_is_linked() {
        let mut resources = base_resources();
        resources.models[0].auth_policy = None;
        resources.subscriptions[0].auth_policy = None;
        let evaluator = make_evaluator(&resources);
        assert!(
            evaluator.authorize_model(&principal("alice", &[]), "model-a").is_ok(),
            "an existing AuthPolicy grant is required and sufficient"
        );

        resources.auth_policies[0].model_refs.clear();
        let evaluator = make_evaluator(&resources);
        assert_eq!(
            evaluator.authorize_model(&principal("alice", &[]), "model-a"),
            Err(AccessError::AuthPolicyDenied),
            "no AuthPolicy grant means deny"
        );
    }

    #[test]
    fn explicit_auth_policy_references_are_enforced() {
        let mut resources = base_resources();
        resources
            .auth_policies
            .push(policy("policy-b", &["alice"], &[], &["model-a"]));
        resources.models[0].auth_policy = Some(NamespacedId::new("ns", "policy-b"));
        resources.subscriptions[0].auth_policy = Some(NamespacedId::new("ns", "policy-a"));
        let evaluator = make_evaluator(&resources);
        assert!(
            evaluator.authorize_model(&principal("alice", &[]), "model-a").is_ok(),
            "both referenced policies grant"
        );

        resources.auth_policies[1].users = vec!["someone-else".to_owned()];
        let evaluator = make_evaluator(&resources);
        assert_eq!(
            evaluator.authorize_model(&principal("alice", &[]), "model-a"),
            Err(AccessError::AuthPolicyDenied),
            "an explicitly referenced policy that does not grant must deny"
        );
    }

    #[test]
    fn tenant_mismatch_is_rejected() {
        let resources = base_resources();
        let evaluator = make_evaluator(&resources);
        let mut other = principal("alice", &[]);
        other.tenant = TenantId::new("tenant-b");
        assert_eq!(
            evaluator.authorize_model(&other, "model-a"),
            Err(AccessError::TenantMismatch)
        );
        assert!(evaluator.visible_models(&other).is_empty());
    }

    #[test]
    fn auth_and_access_compose_end_to_end() {
        let mut resources = base_resources();
        resources.api_keys.push(ApiKey {
            id: "key-a".to_owned(),
            tenant_id: TenantId::new(TENANT),
            username: "alice".to_owned(),
            groups: vec!["ml".to_owned()],
            subscription: "sub-a".to_owned(),
            key_hash: Some(ApiKeyHash::new(hash_api_key(KEY).expect("hash"))),
            source: None,
            metadata: ApiKeyMetadata::default(),
            status: ApiKeyStatus::Active,
            revision: 0,
        });
        let authenticator = GatewayAuthenticator::new(TenantId::new(TENANT));
        let authenticated = authenticator.authenticate(&resources, KEY).expect("authenticated");
        let evaluator = make_evaluator(&resources);
        let verified = evaluator
            .authorize_model(&authenticated, "alias-a")
            .expect("authorized");
        assert_eq!(verified.canonical_model, Some(NamespacedId::new("ns", "model-a")));
        assert_eq!(verified.key_id, "key-a");
    }
}
