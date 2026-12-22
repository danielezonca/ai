// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Shadow differential for the `MaaS` CR adapter output.
//!
//! The fixtures in `fixtures/shadow/` are the adapter's deterministic
//! `ResourceSet` output, copied without edits from the `poc/shadow-adapter`
//! worktree (commit `3f2ec5978b597794f32cd1862043c03f6b85f30e`). The tests
//! validate those documents with the canonical resource contract and compare
//! gateway-auth decisions with the expected `MaaS` behavior recorded in the
//! accompanying differential report.
//!
//! The adapter is CR-only and emits no API keys. Decision tests therefore add
//! synthetic keys with the same `gateway_auth` key functions used by the
//! runtime. The ledger fixture separates hash/metadata-only copied rows from
//! synthetic plaintext+hash pairs, including the legacy empty-tenant shape.

#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::missing_assert_message,
    clippy::missing_docs_in_private_items,
    clippy::panic,
    clippy::tests_outside_test_module,
    clippy::too_many_lines,
    clippy::unwrap_used,
    reason = "shadow differential tests favor direct fixture assertions"
)]

use std::collections::BTreeMap;

use praxis_ai_apis::gateway::{
    ApiKey, ApiKeyHash, ApiKeyMetadata, ApiKeyStatus, NamespacedId, ResourceSet, TenantId, ValidationError,
};
use praxis_ai_filters::gateway_auth::{
    API_KEY_HASH_HEX_LEN, AccessError, AuthError, GatewayAuth, GatewayError, MaaApiKey, hash_api_key,
    hash_api_key_value, verify_api_key,
};
use serde::Deserialize;

const TENANT: &str = "tenant-a";
const SAMPLE: &str = include_str!("fixtures/shadow/maas-sample-resourceset.json");
const ALIAS: &str = include_str!("fixtures/shadow/maas-alias-resourceset.json");
const SHARED_REF: &str = include_str!("fixtures/shadow/maas-shared-ref-resourceset.json");
const AUTH_INTERSECTION: &str = include_str!("fixtures/shadow/maas-auth-intersection-resourceset.json");
const KEY_LEDGER: &str = include_str!("fixtures/shadow/key-ledger.json");
const SECRET_SENTINEL: &str = "sk-live-do-not-emit-this-value";

const ALICE_ALL_KEY: &str = "sk-oai-aliceAll_secret111";
const ALICE_SHARED_KEY: &str = "sk-oai-aliceShared_secret222";
const BOB_ALL_KEY: &str = "sk-oai-bobAll_secret333";
const AUTH_INTERSECTION_KEY: &str = "sk-oai-authIntersection_secret444";

/// One `MaaS` `api_keys` ledger row. Copied rows carry `key_hash`; synthetic
/// rows leave it empty until the test derives it from known plaintext.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LedgerRow {
    id: String,
    username: String,
    name: String,
    #[serde(default)]
    description: String,
    subscription: String,
    #[serde(default)]
    tenant: String,
    #[serde(default)]
    groups: Vec<String>,
    #[serde(default)]
    creation_date: String,
    #[serde(default)]
    expiration_date: String,
    #[serde(default)]
    status: String,
    #[serde(default)]
    last_used_at: String,
    #[serde(default)]
    ephemeral: bool,
    #[serde(default)]
    labels: BTreeMap<String, String>,
    #[serde(default, rename = "key_hash")]
    key_hash: Option<String>,
}

/// Known plaintext and independently computed verifier for live validation.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SyntheticLiveKey {
    plaintext: String,
    expected_hash: String,
    row: LedgerRow,
}

/// Hash-only copied rows plus synthetic live-validation pairs.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyLedgerFixture {
    provenance: String,
    copied_ledger_rows: Vec<LedgerRow>,
    synthetic_live_keys: Vec<SyntheticLiveKey>,
}

fn load_adapter_resources(input: &str) -> ResourceSet {
    let resources: ResourceSet = serde_json::from_str(input).expect("adapter output must deserialize");
    resources
        .validate()
        .expect("adapter output must pass canonical ResourceSet validation");
    resources
}

fn synthetic_key(id: &str, key: &str, username: &str, groups: &[&str], subscription: &str) -> ApiKey {
    ApiKey {
        id: id.to_owned(),
        tenant_id: TenantId::new(TENANT),
        username: username.to_owned(),
        groups: groups.iter().map(|group| (*group).to_owned()).collect(),
        subscription: subscription.to_owned(),
        key_hash: Some(hash_api_key_value(key).expect("synthetic key must be valid")),
        source: None,
        metadata: ApiKeyMetadata {
            name: format!("synthetic {id}"),
            ..ApiKeyMetadata::default()
        },
        status: ApiKeyStatus::Active,
        revision: 0,
    }
}

fn with_keys(mut resources: ResourceSet, api_keys: Vec<ApiKey>) -> ResourceSet {
    resources.api_keys = api_keys;
    resources
}

fn sample_auth(key: &str, username: &str, groups: &[&str], subscription: &str) -> GatewayAuth {
    let resources = with_keys(
        load_adapter_resources(SAMPLE),
        vec![synthetic_key("shadow-key", key, username, groups, subscription)],
    );
    GatewayAuth::from_resource_set(resources)
}

fn visible_model_ids(auth: &GatewayAuth, key: &str) -> Vec<String> {
    let principal = auth.authenticate(key).expect("key must authenticate");
    auth.visible_models(&principal)
        .into_iter()
        .map(|model| model.model_id)
        .collect()
}

fn ledger_fixture() -> KeyLedgerFixture {
    serde_json::from_str(KEY_LEDGER).expect("ledger fixture must deserialize")
}

/// Convert a ledger row into the canonical API-key resource, preserving the
/// supplied hash and all non-secret metadata.
fn canonical_key(row: &LedgerRow, key_hash: ApiKeyHash) -> ApiKey {
    let status = match row.status.as_str() {
        "" | "active" => ApiKeyStatus::Active,
        "revoked" => ApiKeyStatus::Revoked,
        other => panic!("unsupported ledger status {other:?}"),
    };
    ApiKey {
        id: row.id.clone(),
        tenant_id: TenantId::new(row.tenant.clone()),
        username: row.username.clone(),
        groups: row.groups.clone(),
        subscription: row.subscription.clone(),
        key_hash: Some(key_hash),
        source: None,
        metadata: ApiKeyMetadata {
            name: row.name.clone(),
            description: non_empty(&row.description),
            labels: row.labels.clone(),
            created_at: non_empty(&row.creation_date),
            expires_at: non_empty(&row.expiration_date),
            last_used_at: non_empty(&row.last_used_at),
            ephemeral: row.ephemeral,
        },
        status,
        revision: 0,
    }
}

fn non_empty(value: &str) -> Option<String> {
    if value.is_empty() { None } else { Some(value.to_owned()) }
}

#[test]
fn adapter_outputs_are_canonically_valid_and_secret_free() {
    for (name, input) in [
        ("sample", SAMPLE),
        ("alias", ALIAS),
        ("shared-ref", SHARED_REF),
        ("auth-intersection", AUTH_INTERSECTION),
    ] {
        let resources = load_adapter_resources(input);
        let errors = resources.validate_all();
        assert!(errors.is_empty(), "{name}: unexpected validation errors: {errors:?}");
        assert_eq!(resources.tenant_id, TenantId::new(TENANT), "{name}: tenant");
        assert_eq!(resources.instance_id.as_str(), "shadow-adapter", "{name}: instance");
        assert!(
            resources.api_keys.is_empty(),
            "{name}: CR-only adapter output must not contain API keys"
        );
        assert!(
            !input.contains(SECRET_SENTINEL),
            "{name}: adapter output leaked the Secret sentinel"
        );
    }
}

#[test]
fn authorized_user_and_model_decisions_match_maas() {
    let auth = sample_auth(ALICE_ALL_KEY, "alice", &["ml"], "models-as-a-service/all-models");

    let cases = [
        ("gpt-4o", "llm/gpt-4o"),
        ("llm/gpt-4o", "llm/gpt-4o"),
        ("claude", "llm/claude"),
        ("llm/claude", "llm/claude"),
        ("qwen3", "llm/qwen3"),
        ("publishers/llm/models/Qwen/Qwen3-0.6B", "llm/qwen3"),
    ];
    for (requested, expected_canonical) in cases {
        let verified = auth
            .evaluate(ALICE_ALL_KEY, requested)
            .expect("alice owns all-models and every policy grants the model");
        assert_eq!(verified.username, "alice", "requested {requested}");
        assert_eq!(
            verified.subscription,
            NamespacedId::new("models-as-a-service", "all-models"),
            "requested {requested}"
        );
        assert_eq!(
            verified.canonical_model,
            Some(NamespacedId::parse(expected_canonical).expect("canonical model id")),
            "requested {requested}"
        );
    }
}

#[test]
fn alias_resolution_matches_the_authorized_model() {
    let auth = sample_auth(ALICE_ALL_KEY, "alice", &["ml"], "models-as-a-service/all-models");
    let principal = auth.authenticate(ALICE_ALL_KEY).expect("authenticated");

    let claude = auth.resolve_model(&principal, "claude").expect("claude alias");
    assert_eq!(claude.canonical_model, NamespacedId::new("llm", "claude"));
    assert_eq!(claude.model_id, "claude-sonnet-4-5");
    assert_eq!(claude.target_model, "claude-sonnet-4-5-20250929");
    assert_eq!(claude.api_format, "messages");
    assert_eq!(claude.upstream, NamespacedId::new("llm", "claude"));

    let qwen = auth.resolve_model(&principal, "qwen3").expect("qwen3 alias");
    assert_eq!(qwen.canonical_model, NamespacedId::new("llm", "qwen3"));
    assert_eq!(qwen.target_model, "qwen3");
    assert_eq!(qwen.upstream, NamespacedId::new("llm", "qwen3"));
}

#[test]
fn model_outside_subscription_is_denied_even_when_policy_grants_it() {
    let resources = with_keys(
        load_adapter_resources(SAMPLE),
        vec![synthetic_key(
            "alice-shared",
            ALICE_SHARED_KEY,
            "alice",
            &["ml"],
            "models-as-a-service/shared-qwen",
        )],
    );
    let gpt = NamespacedId::new("llm", "gpt-4o");
    assert!(
        resources.auth_policies.iter().any(|policy| {
            policy.id == NamespacedId::new("models-as-a-service", "gpt-access")
                && policy.users.iter().any(|user| user == "alice")
                && policy.model_refs.contains(&gpt)
        }),
        "the fixture must contain a policy grant that the subscription does not carry"
    );

    let auth = GatewayAuth::from_resource_set(resources);
    let principal = auth.authenticate(ALICE_SHARED_KEY).expect("authenticated");
    assert_eq!(
        auth.authorize_model(&principal, "llm/gpt-4o"),
        Err(AccessError::SubscriptionModelDenied),
        "AuthPolicy grants alice gpt-4o but shared-qwen does not include it"
    );
}

#[test]
fn subscription_without_auth_policy_denies_ungranted_model() {
    let auth = GatewayAuth::from_resource_set(with_keys(
        load_adapter_resources(AUTH_INTERSECTION),
        vec![synthetic_key(
            "alice-auth-intersection",
            AUTH_INTERSECTION_KEY,
            "alice",
            &[],
            "tenant-a/alice-sub",
        )],
    ));
    assert!(
        auth.resources()
            .subscriptions
            .iter()
            .all(|subscription| subscription.auth_policy.is_none()),
        "this fixture exercises the no-subscription-policy path"
    );

    let principal = auth.authenticate(AUTH_INTERSECTION_KEY).expect("authenticated");
    let allowed = auth
        .authorize_model(&principal, "model-a")
        .expect("the model-level policy grants alice");
    assert_eq!(allowed.canonical_model, Some(NamespacedId::new("llm", "model-a")));

    assert_eq!(
        auth.authorize_model(&principal, "model-b"),
        Err(AccessError::AuthPolicyDenied),
        "the subscription includes model-b but no AuthPolicy grants it"
    );
    assert_eq!(visible_model_ids(&auth, AUTH_INTERSECTION_KEY), vec!["model-a"]);
}

#[test]
fn unknown_model_is_not_found() {
    let auth = sample_auth(ALICE_SHARED_KEY, "alice", &["ml"], "models-as-a-service/shared-qwen");
    assert_eq!(
        auth.evaluate(ALICE_SHARED_KEY, "not-a-model"),
        Err(GatewayError::Access(AccessError::UnknownModel))
    );
}

#[test]
fn owner_mismatch_is_denied_and_hides_models() {
    let auth = sample_auth(BOB_ALL_KEY, "bob", &["other"], "models-as-a-service/all-models");
    let principal = auth.authenticate(BOB_ALL_KEY).expect("the key itself is valid");
    assert_eq!(principal.username, "bob");
    assert_eq!(
        auth.authorize_model(&principal, "gpt-4o"),
        Err(AccessError::OwnerMismatch)
    );
    assert!(auth.visible_models(&principal).is_empty());
}

#[test]
fn visible_model_membership_matches_maas() {
    let all_models = sample_auth(ALICE_ALL_KEY, "alice", &["ml"], "models-as-a-service/all-models");
    assert_eq!(
        visible_model_ids(&all_models, ALICE_ALL_KEY),
        vec![
            "claude-sonnet-4-5".to_owned(),
            "gpt-4o".to_owned(),
            "publishers/llm/models/Qwen/Qwen3-0.6B".to_owned(),
        ]
    );

    let shared = sample_auth(ALICE_SHARED_KEY, "alice", &["ml"], "models-as-a-service/shared-qwen");
    assert_eq!(
        visible_model_ids(&shared, ALICE_SHARED_KEY),
        vec!["publishers/llm/models/Qwen/Qwen3-0.6B".to_owned()]
    );
}

#[test]
fn copied_ledger_rows_keep_hash_and_metadata() {
    let fixture = ledger_fixture();
    assert!(
        fixture.provenance.contains("Not an export"),
        "the fixture must state its provenance"
    );
    let copied = fixture
        .copied_ledger_rows
        .iter()
        .find(|row| !row.tenant.is_empty())
        .expect("current-tenant copied row");
    let hash = copied.key_hash.as_deref().expect("copied row carries its hash");
    assert_eq!(hash.len(), API_KEY_HASH_HEX_LEN);
    assert!(
        hash.bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
        "copied hash is lowercase hex"
    );

    let resources = with_keys(
        load_adapter_resources(SAMPLE),
        vec![canonical_key(copied, ApiKeyHash::new(hash))],
    );
    resources.validate().expect("copied row maps to a valid resource");
    let stored = resources.api_keys.first().expect("stored copied key");
    assert_eq!(stored.key_hash.as_ref().map(ApiKeyHash::as_str), Some(hash));
    assert!(stored.source.is_none(), "a copied hash needs no plaintext source");
    assert_eq!(stored.metadata.name, copied.name);
    assert_eq!(
        stored.metadata.description.as_deref(),
        Some(copied.description.as_str())
    );
    assert_eq!(stored.metadata.created_at.as_deref(), Some("2025-11-01T10:00:00Z"));
    assert_eq!(stored.metadata.expires_at.as_deref(), Some("2026-02-01T10:00:00Z"));
    assert_eq!(stored.metadata.last_used_at.as_deref(), Some("2025-12-01T10:00:00Z"));
    assert_eq!(stored.metadata.labels, copied.labels);
    assert_eq!(stored.groups, vec!["ml".to_owned(), "ops".to_owned()]);

    let auth = GatewayAuth::from_resource_set(resources);
    assert_eq!(
        auth.authenticate("sk-oai-unrelated_secret"),
        Err(AuthError::UnknownKey),
        "an unrelated synthetic key must not match the copied verifier"
    );
}

#[test]
fn synthetic_plaintext_hash_pair_authenticates() {
    let fixture = ledger_fixture();
    let synthetic = fixture
        .synthetic_live_keys
        .iter()
        .find(|key| key.row.tenant == TENANT)
        .expect("current-tenant synthetic key");
    assert!(
        synthetic.row.key_hash.is_none(),
        "the synthetic row starts without a stored hash"
    );

    let parsed = MaaApiKey::parse(&synthetic.plaintext).expect("synthetic key parses");
    assert_eq!(parsed.hash(), synthetic.expected_hash);
    assert_eq!(
        hash_api_key(&synthetic.plaintext).expect("hash"),
        synthetic.expected_hash
    );
    assert!(verify_api_key(&synthetic.plaintext, &synthetic.expected_hash));

    let key = canonical_key(&synthetic.row, parsed.hash_value());
    assert_eq!(key.tenant_id, TenantId::new(TENANT));
    assert_eq!(
        key.key_hash.as_ref().map(ApiKeyHash::as_str),
        Some(synthetic.expected_hash.as_str())
    );
    let resources = with_keys(load_adapter_resources(SAMPLE), vec![key]);
    resources.validate().expect("synthetic key row validates");

    let auth = GatewayAuth::from_resource_set(resources);
    let principal = auth
        .authenticate(&synthetic.plaintext)
        .expect("synthetic plaintext must authenticate against its derived hash");
    assert_eq!(principal.username, "alice");
    assert_eq!(principal.groups, vec!["ml".to_owned()]);
    assert_eq!(
        principal.subscription,
        NamespacedId::new("models-as-a-service", "all-models")
    );
    assert_eq!(
        auth.authenticate("sk-oai-shadowAlice_wrongSecret"),
        Err(AuthError::UnknownKey)
    );
}

#[test]
fn legacy_empty_tenant_rows_require_explicit_rebinding() {
    let fixture = ledger_fixture();
    let copied_legacy = fixture
        .copied_ledger_rows
        .iter()
        .find(|row| row.tenant.is_empty())
        .expect("legacy copied row");
    let copied_hash = copied_legacy.key_hash.as_deref().expect("legacy copied hash");
    let mut resources = load_adapter_resources(SAMPLE);
    resources.api_keys = vec![canonical_key(copied_legacy, ApiKeyHash::new(copied_hash))];
    assert!(
        resources
            .validate_all()
            .iter()
            .any(|error| matches!(error, ValidationError::TenantMismatch { actual, .. } if actual.is_empty())),
        "canonical validation must reject an empty-tenant key row"
    );
    let auth = GatewayAuth::from_resource_set(resources);
    assert_eq!(
        auth.authenticate("sk-oai-unrelated_secret"),
        Err(AuthError::UnknownKey),
        "tenant-scoped lookup must not fall back to the empty tenant"
    );

    let synthetic = fixture
        .synthetic_live_keys
        .iter()
        .find(|key| key.row.tenant.is_empty())
        .expect("legacy synthetic key");
    let parsed = MaaApiKey::parse(&synthetic.plaintext).expect("legacy synthetic key parses");
    assert_eq!(parsed.hash(), synthetic.expected_hash);

    let mut rebound = canonical_key(&synthetic.row, parsed.hash_value());
    rebound.tenant_id = TenantId::new(TENANT);
    let resources = with_keys(load_adapter_resources(SAMPLE), vec![rebound]);
    resources
        .validate()
        .expect("explicit tenant rebinding must preserve canonical validity");
    let stored = resources.api_keys.first().expect("rebound legacy key");
    assert_eq!(
        stored.key_hash.as_ref().map(ApiKeyHash::as_str),
        Some(synthetic.expected_hash.as_str()),
        "rebinding must not re-hash or replace the copied verifier"
    );

    let auth = GatewayAuth::from_resource_set(resources);
    let principal = auth
        .authenticate(&synthetic.plaintext)
        .expect("rebound legacy key must authenticate");
    assert_eq!(principal.username, "legacy-user");
    assert_eq!(principal.groups, vec!["ml".to_owned()]);
    assert_eq!(
        principal.subscription,
        NamespacedId::new("models-as-a-service", "all-models")
    );
}
