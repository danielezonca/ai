// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Public-contract tests for the standalone gateway resource seed.

#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "integration tests"
)]

use praxis_ai_gateway_types::{NamespacedId, ResourceSet, ValidationError};

/// Minimal seed using env/file references for every secret.
const SEED: &str = "tenant_id: tenant-a
instance_id: gateway-a
upstreams:
  - id: ns/local
    tenant_id: tenant-a
    endpoint:
      host: 127.0.0.1
      port: 8080
    credential: ns/local-credential
upstream_credentials:
  - id: ns/local-credential
    tenant_id: tenant-a
    display_name: Local credential
    source:
      env_var: LOCAL_UPSTREAM_TOKEN
auth_policies:
  - id: ns/standard
    tenant_id: tenant-a
    users: [alice]
    model_refs: [ns/model-a]
models:
  - id: ns/model-a
    tenant_id: tenant-a
    model_id: model-a
    upstream: ns/local
    target_model: provider/model-a
    auth_policy: ns/standard
subscriptions:
  - id: ns/sub-a
    tenant_id: tenant-a
    owner:
      users: [alice]
    model_refs: [ns/model-a]
    auth_policy: ns/standard
api_keys:
  - id: key-a
    tenant_id: tenant-a
    username: alice
    subscription: sub-a
    source:
      file: /var/run/secrets/key-a
";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_seed_contract_validates_and_round_trips() {
        let resources: ResourceSet = serde_yaml::from_str(SEED).expect("public seed must deserialize");
        resources.validate().expect("public seed must validate");

        let json = serde_json::to_string(&resources).expect("serialize public resource graph");
        let decoded: ResourceSet = serde_json::from_str(&json).expect("deserialize public resource graph");
        assert_eq!(decoded, resources);
    }

    #[test]
    fn public_contract_rejects_unknown_fields_and_cross_tenant_resources() {
        let unknown = format!("{SEED}\nunknown: true\n");
        assert!(serde_yaml::from_str::<ResourceSet>(&unknown).is_err());

        let mut resources: ResourceSet = serde_yaml::from_str(SEED).expect("seed");
        resources.models[0].tenant_id = praxis_ai_gateway_types::TenantId::new("tenant-b");
        assert!(matches!(
            resources.validate(),
            Err(ValidationError::TenantMismatch { .. })
        ));
    }

    #[test]
    fn public_contract_uses_canonical_namespaced_ids() {
        let resources: ResourceSet = serde_yaml::from_str(SEED).expect("seed");
        assert_eq!(
            resources.models[0].id,
            NamespacedId::new("ns", "model-a"),
            "resource ids are canonical namespace/name values"
        );
    }
}
