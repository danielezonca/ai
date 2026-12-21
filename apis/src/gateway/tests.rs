// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Focused tests for the canonical gateway resource contract.

use super::*;

/// A complete valid seed with one resource of every kind.
#[expect(clippy::too_many_lines, reason = "the fixture is intentionally explicit")]
fn valid_yaml() -> &'static str {
    "tenant_id: tenant-a
instance_id: gateway-a
upstreams:
  - id: ns/openai
    tenant_id: tenant-a
    endpoint:
      host: api.openai.com
      port: 443
      tls:
        enabled: true
        server_name: api.openai.com
    credential: ns/openai-credential
    revision: 3
upstream_credentials:
  - id: ns/openai-credential
    tenant_id: tenant-a
    display_name: OpenAI production
    source:
      env_var: OPENAI_API_KEY
    header_name: Authorization
    header_prefix: Bearer
auth_policies:
  - id: ns/standard
    tenant_id: tenant-a
    users:
      - alice
    groups:
      - ml
    model_refs:
      - ns/gpt-4o
models:
  - id: ns/gpt-4o
    tenant_id: tenant-a
    kind: external
    model_id: gpt-4o
    aliases:
      - gpt-4o-alias
    upstream: ns/openai
    target_model: openai/gpt-4o
    api_format: openai
    credential: ns/openai-credential
    auth_policy: ns/standard
subscriptions:
  - id: ns/sub-a
    tenant_id: tenant-a
    owner:
      users:
        - alice
      groups:
        - ml
    model_refs:
      - ns/gpt-4o
    auth_policy: ns/standard
    priority: 10
api_keys:
  - id: key-a
    tenant_id: tenant-a
    username: alice
    groups:
      - ml
    subscription: sub-a
    source:
      file: /var/run/secrets/api-key
    metadata:
      name: Alice key
      labels:
        env: test
    status: active
"
}

/// Deserialize the complete valid seed.
fn valid_resource_set() -> ResourceSet {
    serde_yaml::from_str(valid_yaml()).expect("valid seed must deserialize")
}

/// Assert that validation reports a matching dangling-reference field.
fn assert_dangling(field: &'static str, mutate: impl FnOnce(&mut ResourceSet)) {
    let mut resources = valid_resource_set();
    mutate(&mut resources);
    let errors = resources.validate_all();
    assert!(
        errors
            .iter()
            .any(|error| matches!(error, ValidationError::DanglingReference { field: actual, .. } if *actual == field)),
        "expected dangling `{field}` reference, got {errors:?}"
    );
}

#[test]
fn valid_seed_round_trips_through_yaml_and_json() {
    let resources = valid_resource_set();
    resources.validate().expect("valid resource graph");

    let yaml = serde_yaml::to_string(&resources).expect("serialize YAML");
    let from_yaml: ResourceSet = serde_yaml::from_str(&yaml).expect("deserialize YAML");
    assert_eq!(from_yaml, resources);

    let json = serde_json::to_string(&resources).expect("serialize JSON");
    let from_json: ResourceSet = serde_json::from_str(&json).expect("deserialize JSON");
    assert_eq!(from_json, resources);
}

#[test]
fn namespaced_ids_accept_string_and_mapping_forms() {
    let from_string: NamespacedId = serde_yaml::from_str("ns/model").expect("string id");
    assert_eq!(from_string, NamespacedId::new("ns", "model"));
    assert_eq!(
        serde_yaml::to_string(&from_string).expect("serialize id").trim(),
        "ns/model"
    );

    let from_mapping: NamespacedId = serde_yaml::from_str("namespace: ns\nname: model\n").expect("mapping id");
    assert_eq!(from_mapping, from_string);

    let provider_path: NamespacedId = serde_yaml::from_str("ns/meta-llama/Llama-3").expect("slashed name");
    assert_eq!(provider_path.namespace(), "ns");
    assert_eq!(provider_path.name(), "meta-llama/Llama-3");

    assert!(NamespacedId::parse("missing-separator").is_err());
    assert!(NamespacedId::parse("/name").is_err());
    assert!(NamespacedId::parse("namespace/").is_err());
}

#[test]
fn unknown_fields_are_rejected_at_document_and_resource_levels() {
    let top_level = format!("{}\nunknown: true\n", valid_yaml());
    assert!(serde_yaml::from_str::<ResourceSet>(&top_level).is_err());

    let nested = valid_yaml().replace(
        "    header_name: Authorization\n",
        "    header_name: Authorization\n    unknown: true\n",
    );
    assert!(serde_yaml::from_str::<ResourceSet>(&nested).is_err());

    let plaintext_source = valid_yaml().replace(
        "    source:\n      file: /var/run/secrets/api-key\n",
        "    source:\n      value: sk-oai-plaintext\n",
    );
    let error = serde_yaml::from_str::<ResourceSet>(&plaintext_source).expect_err("plaintext source must fail");
    assert!(
        error.to_string().contains("value"),
        "error should name the rejected field: {error}"
    );
}

#[test]
fn duplicate_identities_are_rejected() {
    let mut resources = valid_resource_set();
    resources.upstreams.push(resources.upstreams[0].clone());
    let errors = resources.validate_all();
    assert!(
        errors.iter().any(|error| matches!(
            error,
            ValidationError::DuplicateIdentity {
                kind: ResourceKind::Upstream,
                ..
            }
        )),
        "duplicate upstream id must fail: {errors:?}"
    );

    let mut resources = valid_resource_set();
    resources.api_keys.push(resources.api_keys[0].clone());
    let errors = resources.validate_all();
    assert!(
        errors.iter().any(|error| matches!(
            error,
            ValidationError::DuplicateIdentity {
                kind: ResourceKind::ApiKey,
                ..
            }
        )),
        "duplicate API key id must fail: {errors:?}"
    );
}

#[test]
fn dangling_upstream_and_credential_references_are_rejected() {
    assert_dangling("credential", |resources| {
        resources.upstreams[0].credential = Some(NamespacedId::new("ns", "missing"));
    });
    assert_dangling("credential", |resources| {
        resources.models[0].credential = Some(NamespacedId::new("ns", "missing"));
    });
}

#[test]
fn dangling_auth_policy_and_model_references_are_rejected() {
    assert_dangling("auth_policy", |resources| {
        resources.models[0].auth_policy = Some(NamespacedId::new("ns", "missing"));
    });
    assert_dangling("auth_policy", |resources| {
        resources.subscriptions[0].auth_policy = Some(NamespacedId::new("ns", "missing"));
    });
    assert_dangling("model_refs", |resources| {
        resources.auth_policies[0]
            .model_refs
            .push(NamespacedId::new("ns", "missing"));
    });
    assert_dangling("model_refs", |resources| {
        resources.subscriptions[0]
            .model_refs
            .push(NamespacedId::new("ns", "missing"));
    });
}

#[test]
fn dangling_subscription_binding_is_rejected() {
    assert_dangling("subscription", |resources| {
        resources.api_keys[0].subscription = "missing".to_owned();
    });
}

#[test]
fn tenant_mismatch_is_rejected() {
    let mut resources = valid_resource_set();
    resources.upstreams[0].tenant_id = TenantId::new("tenant-b");
    let errors = resources.validate_all();
    assert!(
        errors.iter().any(|error| matches!(
            error,
            ValidationError::TenantMismatch { actual, .. }
                if actual == &TenantId::new("tenant-b")
        )),
        "cross-tenant resource must fail: {errors:?}"
    );
}

#[test]
fn empty_required_fields_are_rejected() {
    let mut resources = valid_resource_set();
    resources.tenant_id = TenantId::new("  ");
    assert!(matches!(
        resources.validate(),
        Err(ValidationError::EmptyField { field: "tenant_id", .. })
    ));

    let mut resources = valid_resource_set();
    resources.upstreams[0].endpoint.host = String::new();
    assert!(matches!(
        resources.validate(),
        Err(ValidationError::EmptyField {
            field: "endpoint.host",
            ..
        })
    ));

    let mut resources = valid_resource_set();
    resources.api_keys[0].username = "  ".to_owned();
    assert!(matches!(
        resources.validate(),
        Err(ValidationError::EmptyField { field: "username", .. })
    ));

    let mut resources = valid_resource_set();
    resources.models[0].upstream = NamespacedId::new("", "missing");
    let errors = resources.validate_all();
    assert!(
        errors
            .iter()
            .any(|error| matches!(error, ValidationError::EmptyField { field: "upstream", .. })),
        "empty reference must fail: {errors:?}"
    );
}

#[test]
fn api_key_material_must_be_exactly_one_hash_or_source() {
    let mut resources = valid_resource_set();
    resources.api_keys[0].source = None;
    assert!(matches!(
        resources.validate(),
        Err(ValidationError::MissingApiKeyMaterial { .. })
    ));

    let mut resources = valid_resource_set();
    resources.api_keys[0].key_hash = Some(ApiKeyHash::new("sha256:abc123"));
    assert!(matches!(
        resources.validate(),
        Err(ValidationError::MultipleApiKeyMaterial { .. })
    ));

    let mut resources = valid_resource_set();
    resources.api_keys[0].source = Some(SecretSource {
        env_var: Some("KEY".to_owned()),
        file: Some("/tmp/key".to_owned()),
    });
    assert!(matches!(
        resources.validate(),
        Err(ValidationError::InvalidSecretSource { .. })
    ));

    let mut resources = valid_resource_set();
    resources.api_keys[0].source = Some(SecretSource::default());
    assert!(matches!(
        resources.validate(),
        Err(ValidationError::InvalidSecretSource { .. })
    ));
}

#[test]
fn api_key_binding_accepts_bare_and_canonical_subscription_names() {
    let mut resources = valid_resource_set();
    resources.api_keys[0].subscription = "ns/sub-a".to_owned();
    resources.validate().expect("canonical subscription binding");

    let mut resources = valid_resource_set();
    let mut other_namespace = resources.subscriptions[0].clone();
    other_namespace.id = NamespacedId::new("other", "sub-a");
    resources.subscriptions.push(other_namespace);
    assert!(matches!(
        resources.validate(),
        Err(ValidationError::AmbiguousReference { .. })
    ));
}

#[test]
fn debug_output_redacts_hashes_and_plaintext_cannot_be_represented() {
    let mut resources = valid_resource_set();
    resources.api_keys[0].source = None;
    resources.api_keys[0].key_hash = Some(ApiKeyHash::new("sha256:do-not-print-this-hash"));
    resources.validate().expect("hash-backed key is valid");

    let key_debug = format!("{:?}", resources.api_keys[0]);
    assert!(!key_debug.contains("do-not-print-this-hash"), "{key_debug}");
    assert!(key_debug.contains("[REDACTED]"), "{key_debug}");

    let set_debug = format!("{resources:?}");
    assert!(!set_debug.contains("do-not-print-this-hash"), "{set_debug}");
    assert!(set_debug.contains("[REDACTED]"), "{set_debug}");

    let hash_debug = format!("{:?}", resources.api_keys[0].key_hash);
    assert!(!hash_debug.contains("do-not-print-this-hash"), "{hash_debug}");

    let serialized_key = serde_json::to_string(&resources.api_keys[0]).expect("serialize API key");
    assert!(!serialized_key.contains("do-not-print-this-hash"), "{serialized_key}");
    let serialized_value: serde_json::Value = serde_json::from_str(&serialized_key).expect("JSON value");
    assert!(
        serialized_value.get("key_hash").is_none(),
        "key_hash must be write-only: {serialized_key}"
    );

    let source_debug = format!("{:?}", SecretSource::env_var("OPENAI_API_KEY"));
    assert!(source_debug.contains("OPENAI_API_KEY"), "{source_debug}");
}

#[test]
fn serialized_hash_is_write_only_and_debug_redacts_it() {
    let mut resources = valid_resource_set();
    resources.api_keys[0].source = None;
    resources.api_keys[0].key_hash = Some(ApiKeyHash::new("sha256:write-only-hash"));
    resources.validate().expect("hash-backed key is valid");

    let json = serde_json::to_string(&resources).expect("serialize");
    assert!(!json.contains("write-only-hash"), "{json}");

    let decoded: ResourceSet = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(decoded.api_keys[0].key_hash, None);
    assert!(!format!("{decoded:?}").contains("write-only-hash"));
}
