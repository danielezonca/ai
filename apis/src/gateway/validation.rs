// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Whole-resource-graph validation for the standalone gateway contract.

use std::{collections::HashSet, fmt};

use thiserror::Error;

use super::{
    identity::{InstanceId, NamespacedId, TenantId},
    resources::{
        ApiKey, AuthPolicy, Model, ResourceSet, SecretSource, SubjectSet, Subscription, Upstream, UpstreamCredential,
    },
};

/// Resource family used in duplicate-identity diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResourceKind {
    /// An [`Upstream`] resource.
    Upstream,
    /// An [`UpstreamCredential`] resource.
    UpstreamCredential,
    /// An [`AuthPolicy`] resource.
    AuthPolicy,
    /// A [`Model`] resource.
    Model,
    /// A [`Subscription`] resource.
    Subscription,
    /// An [`ApiKey`] resource.
    ApiKey,
}

impl ResourceKind {
    /// Stable singular label for diagnostics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Upstream => "upstream",
            Self::UpstreamCredential => "upstream credential",
            Self::AuthPolicy => "auth policy",
            Self::Model => "model",
            Self::Subscription => "subscription",
            Self::ApiKey => "API key",
        }
    }
}

impl fmt::Display for ResourceKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A rejected resource graph.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum ValidationError {
    /// A required string was empty.
    #[error("{resource}: required field `{field}` must not be empty")]
    EmptyField {
        /// Resource or document carrying the field.
        resource: String,
        /// Field name.
        field: &'static str,
    },

    /// A required string had an invalid shape.
    #[error("{resource}: invalid field `{field}`: {reason}")]
    InvalidField {
        /// Resource or document carrying the field.
        resource: String,
        /// Field name.
        field: &'static str,
        /// Why the value was rejected.
        reason: &'static str,
    },

    /// A resource belonged to a different tenant than the instance.
    #[error("{resource}: tenant `{actual}` does not match instance tenant `{expected}`")]
    TenantMismatch {
        /// Resource carrying the tenant.
        resource: String,
        /// Instance tenant.
        expected: TenantId,
        /// Resource tenant.
        actual: TenantId,
    },

    /// Two resources of one kind shared an identity.
    #[error("duplicate {kind} identity `{id}`")]
    DuplicateIdentity {
        /// Resource family.
        kind: ResourceKind,
        /// Duplicated identity.
        id: String,
    },

    /// A reference did not resolve in this resource set.
    #[error("{from}: dangling {field} reference `{target}`")]
    DanglingReference {
        /// Resource carrying the reference.
        from: String,
        /// Reference field.
        field: &'static str,
        /// Unresolved target.
        target: String,
    },

    /// A bare reference matched more than one resource.
    #[error("{from}: ambiguous {field} reference `{target}`")]
    AmbiguousReference {
        /// Resource carrying the reference.
        from: String,
        /// Reference field.
        field: &'static str,
        /// Ambiguous target.
        target: String,
    },

    /// An env/file source did not contain exactly one non-empty reference.
    #[error("{resource}: invalid secret source: {reason}")]
    InvalidSecretSource {
        /// Resource carrying the source.
        resource: String,
        /// Why the source was rejected.
        reason: &'static str,
    },

    /// An API key had neither a hash nor a source.
    #[error("API key `{api_key}`: one of `key_hash` or `source` is required")]
    MissingApiKeyMaterial {
        /// API key identifier.
        api_key: String,
    },

    /// An API key had both a hash and a source.
    #[error("API key `{api_key}`: `key_hash` and `source` are mutually exclusive")]
    MultipleApiKeyMaterial {
        /// API key identifier.
        api_key: String,
    },
}

impl ResourceSet {
    /// Create an empty resource set for a tenant/instance pair.
    #[must_use]
    pub fn new(tenant_id: TenantId, instance_id: InstanceId) -> Self {
        Self {
            tenant_id,
            instance_id,
            upstreams: Vec::new(),
            upstream_credentials: Vec::new(),
            auth_policies: Vec::new(),
            models: Vec::new(),
            subscriptions: Vec::new(),
            api_keys: Vec::new(),
        }
    }

    /// Tenant/instance identity of this resource set.
    #[must_use]
    pub fn identity(&self) -> super::identity::InstanceIdentity {
        super::identity::InstanceIdentity {
            tenant_id: self.tenant_id.clone(),
            instance_id: self.instance_id.clone(),
        }
    }

    /// Validate the complete resource graph, returning the first error.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError`] when the instance identity, resource
    /// identity, tenant, references, or API-key material is invalid.
    pub fn validate(&self) -> Result<(), ValidationError> {
        match self.validate_all().into_iter().next() {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    /// Validate the complete resource graph and collect every error.
    #[must_use]
    pub fn validate_all(&self) -> Vec<ValidationError> {
        let mut errors = Vec::new();
        validate_instance_identity(&self.tenant_id, &self.instance_id, &mut errors);

        validate_upstreams(&self.upstreams, &self.tenant_id, &mut errors);
        validate_credentials(&self.upstream_credentials, &self.tenant_id, &mut errors);
        validate_auth_policies(&self.auth_policies, &self.tenant_id, &mut errors);
        validate_models(&self.models, &self.tenant_id, &mut errors);
        validate_subscriptions(&self.subscriptions, &self.tenant_id, &mut errors);
        validate_api_keys(&self.api_keys, &self.tenant_id, &mut errors);

        validate_references(self, &mut errors);
        errors
    }
}

/// Validate the document's tenant/instance identity.
fn validate_instance_identity(tenant_id: &TenantId, instance_id: &InstanceId, errors: &mut Vec<ValidationError>) {
    validate_identity_text("<instance>", "tenant_id", tenant_id.as_str(), errors);
    validate_identity_text("<instance>", "instance_id", instance_id.as_str(), errors);
}

/// Validate identity text that must be non-empty and free of control characters.
fn validate_identity_text(resource: &str, field: &'static str, value: &str, errors: &mut Vec<ValidationError>) {
    if value.trim().is_empty() {
        errors.push(ValidationError::EmptyField {
            resource: resource.to_owned(),
            field,
        });
    } else if value.chars().any(char::is_control) {
        errors.push(ValidationError::InvalidField {
            resource: resource.to_owned(),
            field,
            reason: "must not contain control characters",
        });
    }
}

/// Validate a namespaced resource identity.
fn validate_namespaced_id(resource: &str, id: &NamespacedId, errors: &mut Vec<ValidationError>) {
    if id.namespace.trim().is_empty() {
        errors.push(ValidationError::EmptyField {
            resource: resource.to_owned(),
            field: "id.namespace",
        });
    } else if id.namespace.contains('/') || id.namespace.chars().any(char::is_control) {
        errors.push(ValidationError::InvalidField {
            resource: resource.to_owned(),
            field: "id.namespace",
            reason: "must be a single non-control path segment",
        });
    }
    if id.name.trim().is_empty() {
        errors.push(ValidationError::EmptyField {
            resource: resource.to_owned(),
            field: "id.name",
        });
    } else if id.name.chars().any(char::is_control) {
        errors.push(ValidationError::InvalidField {
            resource: resource.to_owned(),
            field: "id.name",
            reason: "must not contain control characters",
        });
    }
}

/// Validate that a resource belongs to the configured tenant.
fn validate_tenant(resource: &str, expected: &TenantId, actual: &TenantId, errors: &mut Vec<ValidationError>) {
    if actual != expected {
        errors.push(ValidationError::TenantMismatch {
            resource: resource.to_owned(),
            expected: expected.clone(),
            actual: actual.clone(),
        });
    }
}

/// Record a duplicate when an identity was already seen.
fn check_duplicate<T, F>(kind: ResourceKind, items: &[T], id: F, errors: &mut Vec<ValidationError>)
where
    F: Fn(&T) -> String,
{
    let mut seen = HashSet::new();
    for item in items {
        let id = id(item);
        if !seen.insert(id.clone()) {
            errors.push(ValidationError::DuplicateIdentity { kind, id });
        }
    }
}

/// Validate every upstream and collect duplicate identities.
fn validate_upstreams(upstreams: &[Upstream], tenant_id: &TenantId, errors: &mut Vec<ValidationError>) {
    check_duplicate(ResourceKind::Upstream, upstreams, |item| item.id.to_string(), errors);
    for upstream in upstreams {
        let resource = format!("upstream `{}`", upstream.id);
        validate_namespaced_id(&resource, &upstream.id, errors);
        validate_tenant(&resource, tenant_id, &upstream.tenant_id, errors);
        if upstream.endpoint.host.trim().is_empty() {
            errors.push(ValidationError::EmptyField {
                resource: resource.clone(),
                field: "endpoint.host",
            });
        }
        if upstream.endpoint.port == 0 {
            errors.push(ValidationError::InvalidField {
                resource: resource.clone(),
                field: "endpoint.port",
                reason: "must be greater than zero",
            });
        }
        if let Some(tls) = &upstream.endpoint.tls
            && tls.server_name.as_deref().is_some_and(|name| name.trim().is_empty())
        {
            errors.push(ValidationError::EmptyField {
                resource: resource.clone(),
                field: "endpoint.tls.server_name",
            });
        }
        if let Some(credential) = &upstream.credential {
            validate_reference_shape(&resource, "credential", credential, errors);
        }
    }
}

/// Validate every upstream credential and collect duplicate identities.
#[expect(
    clippy::too_many_lines,
    reason = "explicit per-field validation keeps the resource contract auditable"
)]
fn validate_credentials(credentials: &[UpstreamCredential], tenant_id: &TenantId, errors: &mut Vec<ValidationError>) {
    check_duplicate(
        ResourceKind::UpstreamCredential,
        credentials,
        |item| item.id.to_string(),
        errors,
    );
    for credential in credentials {
        let resource = format!("upstream credential `{}`", credential.id);
        validate_namespaced_id(&resource, &credential.id, errors);
        validate_tenant(&resource, tenant_id, &credential.tenant_id, errors);
        if credential.display_name.trim().is_empty() {
            errors.push(ValidationError::EmptyField {
                resource: resource.clone(),
                field: "display_name",
            });
        }
        validate_secret_source(&resource, &credential.source, errors);
        if credential
            .header_name
            .as_deref()
            .is_some_and(|name| name.trim().is_empty())
        {
            errors.push(ValidationError::EmptyField {
                resource: resource.clone(),
                field: "header_name",
            });
        }
        if credential.header_prefix.as_deref().is_some_and(str::is_empty) {
            errors.push(ValidationError::EmptyField {
                resource,
                field: "header_prefix",
            });
        }
    }
}

/// Validate every auth policy and collect duplicate identities.
fn validate_auth_policies(policies: &[AuthPolicy], tenant_id: &TenantId, errors: &mut Vec<ValidationError>) {
    check_duplicate(ResourceKind::AuthPolicy, policies, |item| item.id.to_string(), errors);
    for policy in policies {
        let resource = format!("auth policy `{}`", policy.id);
        validate_namespaced_id(&resource, &policy.id, errors);
        validate_tenant(&resource, tenant_id, &policy.tenant_id, errors);
        validate_subjects(&resource, "users", &policy.users, errors);
        validate_subjects(&resource, "groups", &policy.groups, errors);
        for model_ref in &policy.model_refs {
            validate_reference_shape(&resource, "model_refs", model_ref, errors);
        }
    }
}

/// Validate every model and collect duplicate identities.
#[expect(
    clippy::too_many_lines,
    reason = "explicit per-field validation keeps the resource contract auditable"
)]
fn validate_models(models: &[Model], tenant_id: &TenantId, errors: &mut Vec<ValidationError>) {
    check_duplicate(ResourceKind::Model, models, |item| item.id.to_string(), errors);
    for model in models {
        let resource = format!("model `{}`", model.id);
        validate_namespaced_id(&resource, &model.id, errors);
        validate_tenant(&resource, tenant_id, &model.tenant_id, errors);
        if model.model_id.trim().is_empty() {
            errors.push(ValidationError::EmptyField {
                resource: resource.clone(),
                field: "model_id",
            });
        }
        if model.target_model.trim().is_empty() {
            errors.push(ValidationError::EmptyField {
                resource: resource.clone(),
                field: "target_model",
            });
        }
        if model.api_format.trim().is_empty() {
            errors.push(ValidationError::EmptyField {
                resource: resource.clone(),
                field: "api_format",
            });
        }
        for alias in &model.aliases {
            if alias.trim().is_empty() {
                errors.push(ValidationError::EmptyField {
                    resource: resource.clone(),
                    field: "aliases",
                });
            }
        }
        validate_reference_shape(&resource, "upstream", &model.upstream, errors);
        if let Some(credential) = &model.credential {
            validate_reference_shape(&resource, "credential", credential, errors);
        }
        if let Some(auth_policy) = &model.auth_policy {
            validate_reference_shape(&resource, "auth_policy", auth_policy, errors);
        }
    }
}

/// Validate every subscription and collect duplicate identities.
fn validate_subscriptions(subscriptions: &[Subscription], tenant_id: &TenantId, errors: &mut Vec<ValidationError>) {
    check_duplicate(
        ResourceKind::Subscription,
        subscriptions,
        |item| item.id.to_string(),
        errors,
    );
    for subscription in subscriptions {
        let resource = format!("subscription `{}`", subscription.id);
        validate_namespaced_id(&resource, &subscription.id, errors);
        validate_tenant(&resource, tenant_id, &subscription.tenant_id, errors);
        validate_subject_set(&resource, "owner", &subscription.owner, errors);
        for model_ref in &subscription.model_refs {
            validate_reference_shape(&resource, "model_refs", model_ref, errors);
        }
        if let Some(auth_policy) = &subscription.auth_policy {
            validate_reference_shape(&resource, "auth_policy", auth_policy, errors);
        }
    }
}

/// Validate every API key and collect duplicate identities.
#[expect(
    clippy::too_many_lines,
    reason = "explicit per-field validation keeps the resource contract auditable"
)]
fn validate_api_keys(api_keys: &[ApiKey], tenant_id: &TenantId, errors: &mut Vec<ValidationError>) {
    check_duplicate(ResourceKind::ApiKey, api_keys, |item| item.id.clone(), errors);
    for api_key in api_keys {
        let resource = format!("API key `{}`", api_key.id);
        validate_identity_text(&resource, "id", &api_key.id, errors);
        validate_tenant(&resource, tenant_id, &api_key.tenant_id, errors);
        validate_identity_text(&resource, "username", &api_key.username, errors);
        validate_subjects(&resource, "groups", &api_key.groups, errors);
        validate_identity_text(&resource, "subscription", &api_key.subscription, errors);
        match (&api_key.key_hash, &api_key.source) {
            (Some(key_hash), None) => {
                if key_hash.is_empty() {
                    errors.push(ValidationError::EmptyField {
                        resource: resource.clone(),
                        field: "key_hash",
                    });
                }
            },
            (None, Some(source)) => validate_secret_source(&resource, source, errors),
            (None, None) => errors.push(ValidationError::MissingApiKeyMaterial {
                api_key: api_key.id.clone(),
            }),
            (Some(_), Some(_)) => errors.push(ValidationError::MultipleApiKeyMaterial {
                api_key: api_key.id.clone(),
            }),
        }
        for label in api_key.metadata.labels.keys() {
            if label.trim().is_empty() {
                errors.push(ValidationError::EmptyField {
                    resource: resource.clone(),
                    field: "metadata.labels",
                });
            }
        }
    }
}

/// Validate subject names in a list.
fn validate_subjects(resource: &str, field: &'static str, subjects: &[String], errors: &mut Vec<ValidationError>) {
    for subject in subjects {
        if subject.trim().is_empty() {
            errors.push(ValidationError::EmptyField {
                resource: resource.to_owned(),
                field,
            });
        }
    }
}

/// Validate both halves of an owner/subject set.
fn validate_subject_set(resource: &str, field: &'static str, subjects: &SubjectSet, errors: &mut Vec<ValidationError>) {
    validate_subjects(resource, field, &subjects.users, errors);
    validate_subjects(resource, field, &subjects.groups, errors);
}

/// Validate the shape of a reference before resolving it.
fn validate_reference_shape(
    resource: &str,
    field: &'static str,
    target: &NamespacedId,
    errors: &mut Vec<ValidationError>,
) {
    if target.namespace.trim().is_empty() || target.name.trim().is_empty() {
        errors.push(ValidationError::EmptyField {
            resource: resource.to_owned(),
            field,
        });
    }
}

/// Validate one env/file secret source.
fn validate_secret_source(resource: &str, source: &SecretSource, errors: &mut Vec<ValidationError>) {
    match (&source.env_var, &source.file) {
        (Some(env_var), None) => {
            if env_var.trim().is_empty() {
                errors.push(ValidationError::EmptyField {
                    resource: resource.to_owned(),
                    field: "source.env_var",
                });
            }
        },
        (None, Some(file)) => {
            if file.trim().is_empty() {
                errors.push(ValidationError::EmptyField {
                    resource: resource.to_owned(),
                    field: "source.file",
                });
            }
        },
        (Some(_), Some(_)) => errors.push(ValidationError::InvalidSecretSource {
            resource: resource.to_owned(),
            reason: "set exactly one of `env_var` or `file`",
        }),
        (None, None) => errors.push(ValidationError::InvalidSecretSource {
            resource: resource.to_owned(),
            reason: "one of `env_var` or `file` is required",
        }),
    }
}

/// Validate all cross-resource references after collecting local identities.
#[expect(
    clippy::too_many_lines,
    reason = "each resource family's references are checked in one place"
)]
fn validate_references(resources: &ResourceSet, errors: &mut Vec<ValidationError>) {
    let upstreams: HashSet<&NamespacedId> = resources.upstreams.iter().map(|item| &item.id).collect();
    let credentials: HashSet<&NamespacedId> = resources.upstream_credentials.iter().map(|item| &item.id).collect();
    let auth_policies: HashSet<&NamespacedId> = resources.auth_policies.iter().map(|item| &item.id).collect();
    let models: HashSet<&NamespacedId> = resources.models.iter().map(|item| &item.id).collect();
    let subscriptions: HashSet<&NamespacedId> = resources.subscriptions.iter().map(|item| &item.id).collect();

    for upstream in &resources.upstreams {
        if let Some(credential) = &upstream.credential {
            check_reference(
                &credentials,
                &format!("upstream `{}`", upstream.id),
                "credential",
                credential,
                errors,
            );
        }
    }

    for policy in &resources.auth_policies {
        for model_ref in &policy.model_refs {
            check_reference(
                &models,
                &format!("auth policy `{}`", policy.id),
                "model_refs",
                model_ref,
                errors,
            );
        }
    }

    for model in &resources.models {
        let from = format!("model `{}`", model.id);
        check_reference(&upstreams, &from, "upstream", &model.upstream, errors);
        if let Some(credential) = &model.credential {
            check_reference(&credentials, &from, "credential", credential, errors);
        }
        if let Some(auth_policy) = &model.auth_policy {
            check_reference(&auth_policies, &from, "auth_policy", auth_policy, errors);
        }
    }

    for subscription in &resources.subscriptions {
        let from = format!("subscription `{}`", subscription.id);
        for model_ref in &subscription.model_refs {
            check_reference(&models, &from, "model_refs", model_ref, errors);
        }
        if let Some(auth_policy) = &subscription.auth_policy {
            check_reference(&auth_policies, &from, "auth_policy", auth_policy, errors);
        }
    }

    for api_key in &resources.api_keys {
        check_api_key_binding(api_key, &subscriptions, errors);
    }
}

/// Resolve one reference against a local resource-id set.
fn check_reference(
    known: &HashSet<&NamespacedId>,
    from: &str,
    field: &'static str,
    target: &NamespacedId,
    errors: &mut Vec<ValidationError>,
) {
    if target.is_empty() {
        return;
    }
    if !known.contains(target) {
        errors.push(ValidationError::DanglingReference {
            from: from.to_owned(),
            field,
            target: target.to_string(),
        });
    }
}

/// Resolve an API key's bare or canonical subscription binding.
#[expect(clippy::too_many_lines, reason = "the bare-name compatibility path is kept explicit")]
fn check_api_key_binding(api_key: &ApiKey, subscriptions: &HashSet<&NamespacedId>, errors: &mut Vec<ValidationError>) {
    let from = format!("API key `{}`", api_key.id);
    let binding = api_key.subscription.trim();
    if binding.is_empty() {
        return;
    }
    if let Ok(canonical) = NamespacedId::parse(binding) {
        check_reference(subscriptions, &from, "subscription", &canonical, errors);
        return;
    }
    if binding.contains('/') {
        errors.push(ValidationError::InvalidField {
            resource: from,
            field: "subscription",
            reason: "must be a bare subscription name or canonical `namespace/name`",
        });
        return;
    }
    let matches: Vec<&NamespacedId> = subscriptions
        .iter()
        .copied()
        .filter(|candidate| candidate.name == binding)
        .collect();
    match matches.as_slice() {
        [] => errors.push(ValidationError::DanglingReference {
            from,
            field: "subscription",
            target: binding.to_owned(),
        }),
        [_] => {},
        _ => errors.push(ValidationError::AmbiguousReference {
            from,
            field: "subscription",
            target: binding.to_owned(),
        }),
    }
}
