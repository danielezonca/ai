// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Typed `ResourceSet` seed generation for the standalone demo.

use std::path::PathBuf;

use praxis_ai_gateway_types::{
    ApiKey, AuthPolicy, InstanceId, Model, ModelKind, NamespacedId, ResourceSet, SecretSource, Subscription, TenantId,
    Upstream, UpstreamCredential, UpstreamEndpoint,
};
use serde::{Deserialize, Serialize};

use crate::error::{CliError, Result};

/// Inputs for the small standalone demo resource graph.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeedSpec {
    /// Tenant configured for the instance.
    pub tenant_id: TenantId,
    /// Stable instance identity.
    pub instance_id: InstanceId,
    /// Namespace for generated resource identities.
    pub namespace: String,
    /// Upstream hostname or IP.
    pub upstream_host: String,
    /// Upstream TCP port.
    pub upstream_port: u16,
    /// File containing the upstream credential.
    pub upstream_credential_file: PathBuf,
    /// Client-facing model id.
    pub model_id: String,
    /// Provider-facing target model.
    pub target_model: String,
    /// Demo user granted the model.
    pub user: String,
    /// Demo group granted the model.
    pub group: String,
}

impl SeedSpec {
    /// Build a spec with the documented demo defaults.
    #[must_use]
    pub fn new(tenant_id: impl Into<TenantId>, instance_id: impl Into<InstanceId>) -> Self {
        Self {
            tenant_id: tenant_id.into(),
            instance_id: instance_id.into(),
            namespace: "ns".to_owned(),
            upstream_host: "127.0.0.1".to_owned(),
            upstream_port: 8000,
            upstream_credential_file: PathBuf::from("secrets/upstream-token"),
            model_id: "model-a".to_owned(),
            target_model: "provider/model-a".to_owned(),
            user: "alice".to_owned(),
            group: "ml".to_owned(),
        }
    }

    /// Resource id in the configured namespace.
    #[must_use]
    pub fn resource_id(&self, name: &str) -> NamespacedId {
        NamespacedId::new(self.namespace.clone(), name)
    }
}

/// Build and validate the typed resource graph.
///
/// # Errors
///
/// Returns a usage error for an invalid namespace, or the graph validation
/// error when the generated resources are inconsistent.
#[expect(
    clippy::too_many_lines,
    reason = "the explicit resource graph is kept together as one fixture"
)]
pub fn build_resource_set(spec: &SeedSpec) -> Result<ResourceSet> {
    if spec.namespace.trim().is_empty() || spec.namespace.contains('/') {
        return Err(CliError::usage(
            "seed namespace must be a non-empty path-free resource namespace",
        ));
    }
    let upstream = spec.resource_id("demo-upstream");
    let credential = spec.resource_id("demo-upstream-credential");
    let policy = spec.resource_id("demo-policy");
    let model = spec.resource_id("demo-model");
    let subscription = spec.resource_id("demo-subscription");

    let resources = ResourceSet {
        tenant_id: spec.tenant_id.clone(),
        instance_id: spec.instance_id.clone(),
        upstreams: vec![Upstream {
            id: upstream.clone(),
            tenant_id: spec.tenant_id.clone(),
            endpoint: UpstreamEndpoint {
                host: spec.upstream_host.clone(),
                port: spec.upstream_port,
                tls: None,
            },
            credential: Some(credential.clone()),
            revision: 0,
        }],
        upstream_credentials: vec![UpstreamCredential {
            id: credential,
            tenant_id: spec.tenant_id.clone(),
            display_name: "Demo upstream credential".to_owned(),
            source: SecretSource::file(spec.upstream_credential_file.to_string_lossy()),
            header_name: Some("Authorization".to_owned()),
            header_prefix: Some("Bearer ".to_owned()),
            revision: 0,
        }],
        auth_policies: vec![AuthPolicy {
            id: policy.clone(),
            tenant_id: spec.tenant_id.clone(),
            users: vec![spec.user.clone()],
            groups: Vec::new(),
            model_refs: vec![model.clone()],
            revision: 0,
        }],
        models: vec![Model {
            id: model.clone(),
            tenant_id: spec.tenant_id.clone(),
            kind: ModelKind::Local,
            model_id: spec.model_id.clone(),
            aliases: vec![format!("{}-alias", spec.model_id)],
            upstream,
            target_model: spec.target_model.clone(),
            api_format: "openai".to_owned(),
            credential: None,
            auth_policy: Some(policy.clone()),
            revision: 0,
        }],
        subscriptions: vec![Subscription {
            id: subscription,
            tenant_id: spec.tenant_id.clone(),
            owner: praxis_ai_gateway_types::SubjectSet {
                users: vec![spec.user.clone()],
                groups: vec![spec.group.clone()],
            },
            model_refs: vec![model],
            auth_policy: Some(policy),
            priority: 0,
            revision: 0,
        }],
        api_keys: Vec::<ApiKey>::new(),
    };
    resources
        .validate()
        .map_err(|error| CliError::operational(format!("generated resource seed is invalid: {error}")))?;
    Ok(resources)
}

/// Build the typed resource graph and serialize it as YAML.
///
/// # Errors
///
/// Returns an error when validation or serialization fails.
pub fn render_seed_yaml(spec: &SeedSpec) -> Result<String> {
    let resources = build_resource_set(spec)?;
    serde_yaml::to_string(&resources)
        .map_err(|error| CliError::operational(format!("could not serialize resource seed: {error}")))
}

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(clippy::expect_used, clippy::indexing_slicing, clippy::unwrap_used, reason = "tests")]
mod tests {
    use super::*;

    #[test]
    fn typed_seed_validates_and_contains_no_api_key() {
        let spec = SeedSpec::new("tenant-a", "gateway-a");
        let resources = build_resource_set(&spec).expect("valid seed");
        assert_eq!(resources.tenant_id, TenantId::new("tenant-a"));
        assert_eq!(resources.instance_id, InstanceId::new("gateway-a"));
        assert!(resources.api_keys.is_empty());
        assert_eq!(resources.upstreams[0].id, NamespacedId::new("ns", "demo-upstream"));
        assert_eq!(resources.models[0].id, NamespacedId::new("ns", "demo-model"));
        assert_eq!(resources.models[0].kind, ModelKind::Local);
        assert_eq!(resources.models[0].aliases, vec!["model-a-alias".to_owned()]);
        assert_eq!(
            resources.upstream_credentials[0].source,
            SecretSource::file("secrets/upstream-token")
        );
        assert_eq!(
            resources.upstream_credentials[0].header_prefix.as_deref(),
            Some("Bearer ")
        );
    }

    #[test]
    fn seed_yaml_round_trips_through_the_typed_contract() {
        let spec = SeedSpec::new("tenant-a", "gateway-a");
        let yaml = render_seed_yaml(&spec).expect("render");
        assert!(yaml.contains("tenant_id: tenant-a"));
        assert!(!yaml.contains("key_hash"));
        let decoded: ResourceSet = serde_yaml::from_str(&yaml).expect("decode");
        decoded.validate().expect("valid");
        assert_eq!(decoded, build_resource_set(&spec).unwrap());
    }

    #[test]
    fn seed_paths_can_be_host_or_container_specific() {
        let mut host = SeedSpec::new("tenant-a", "gateway-a");
        host.upstream_credential_file = PathBuf::from("/home/user/.local/state/praxis/demo/secrets/upstream-token");
        let host_yaml = render_seed_yaml(&host).unwrap();
        assert!(host_yaml.contains("/home/user/.local/state/praxis/demo/secrets/upstream-token"));

        let mut container = SeedSpec::new("tenant-a", "gateway-a");
        container.upstream_host = "host.containers.internal".to_owned();
        container.upstream_credential_file = PathBuf::from("/var/lib/praxis/runtime-secrets/upstream-token");
        let container_set = build_resource_set(&container).unwrap();
        assert_eq!(container_set.upstreams[0].endpoint.host, "host.containers.internal");
        assert_eq!(
            container_set.upstream_credentials[0].source,
            SecretSource::file("/var/lib/praxis/runtime-secrets/upstream-token")
        );
    }

    #[test]
    fn invalid_namespace_is_rejected() {
        let mut spec = SeedSpec::new("tenant-a", "gateway-a");
        spec.namespace = "bad/namespace".to_owned();
        assert!(build_resource_set(&spec).is_err());
        spec.namespace = String::new();
        assert!(build_resource_set(&spec).is_err());
    }
}
