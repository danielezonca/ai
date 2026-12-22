// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Consumer model-list tests over in-memory and real SQLite resource stores.

use std::sync::Arc;

use http::{Method, StatusCode};
use praxis_ai_apis::gateway::{
    AdminState, ApiKey, ApiKeyHash, ApiKeyMetadata, ApiKeyStatus, AuthPolicy, InstanceId, Model, ModelKind,
    NamespacedId, Owner, ResourceSet, Subscription, TenantId, Upstream, UpstreamCredential, UpstreamEndpoint,
};
use praxis_ai_filters::gateway_auth::{Readiness, hash_api_key};
use praxis_ai_store::{InMemoryResourceStore, ResourceMutation, ResourceStore};
use serde_json::json;

use super::{ConsumerHttpApp, ConsumerHttpRequest, DEFAULT_CONSUMER_ADDR};
use crate::{
    admin::crypto::hash_bootstrap_credential,
    resources::{ResourceService, ResourceServiceConfig, bootstrap_records, resource_set_key, resource_set_payload},
    runtime::ResourceRuntime,
};

const TENANT: &str = "tenant-a";
const INSTANCE: &str = "gateway-a";
const KEY: &str = "sk-oai-embedded_secret";
const REVOKED_KEY: &str = "sk-oai-revoked_secret";
const EXPIRED_KEY: &str = "sk-oai-expired_secret";
const FOREIGN_KEY: &str = "sk-oai-foreign_secret";

fn tenant() -> TenantId {
    TenantId::new(TENANT)
}

fn instance() -> InstanceId {
    InstanceId::new(INSTANCE)
}

fn config() -> ResourceServiceConfig {
    ResourceServiceConfig::new("sqlite://unused", tenant(), instance())
}

fn admin_state() -> AdminState {
    let mut state = AdminState::new(
        tenant(),
        instance(),
        hash_bootstrap_credential("consumer-test-bootstrap"),
        "2026-01-01T00:00:00Z",
    );
    state.revision = 1;
    state
}

fn api_key(id: &str, key: &str) -> ApiKey {
    ApiKey {
        id: id.to_owned(),
        tenant_id: tenant(),
        username: "alice".to_owned(),
        groups: vec!["ml".to_owned()],
        subscription: "sub-a".to_owned(),
        key_hash: Some(ApiKeyHash::new(hash_api_key(key).expect("key hash"))),
        source: None,
        metadata: ApiKeyMetadata::default(),
        status: ApiKeyStatus::Active,
        revision: 0,
    }
}

fn model(name: &str, model_id: &str, policy: &str) -> Model {
    Model {
        id: NamespacedId::new("ns", name),
        tenant_id: tenant(),
        kind: ModelKind::External,
        model_id: model_id.to_owned(),
        aliases: vec![format!("{model_id}-alias")],
        upstream: NamespacedId::new("ns", "upstream-a"),
        target_model: format!("provider/{model_id}-target-marker"),
        api_format: "openai".to_owned(),
        credential: Some(NamespacedId::new("ns", "credential-a")),
        auth_policy: Some(NamespacedId::new("ns", policy)),
        revision: 0,
    }
}

fn base_resources() -> ResourceSet {
    ResourceSet {
        tenant_id: tenant(),
        instance_id: instance(),
        upstreams: vec![Upstream {
            id: NamespacedId::new("ns", "upstream-a"),
            tenant_id: tenant(),
            endpoint: UpstreamEndpoint {
                host: "127.0.0.1".to_owned(),
                port: 8080,
                tls: None,
            },
            credential: Some(NamespacedId::new("ns", "credential-a")),
            revision: 0,
        }],
        upstream_credentials: vec![UpstreamCredential {
            id: NamespacedId::new("ns", "credential-a"),
            tenant_id: tenant(),
            display_name: "provider credential".to_owned(),
            source: praxis_ai_apis::gateway::SecretSource::file("/var/run/secrets/provider-token-marker"),
            header_name: Some("Authorization".to_owned()),
            header_prefix: Some("Bearer ".to_owned()),
            revision: 0,
        }],
        auth_policies: vec![AuthPolicy {
            id: NamespacedId::new("ns", "policy-a"),
            tenant_id: tenant(),
            users: vec!["alice".to_owned()],
            groups: Vec::new(),
            model_refs: vec![
                NamespacedId::new("ns", "model-a"),
                NamespacedId::new("ns", "model-b"),
                NamespacedId::new("ns", "model-c"),
            ],
            revision: 0,
        }],
        models: vec![
            model("model-a", "model-a", "policy-a"),
            model("model-b", "model-b", "policy-a"),
            model("model-c", "model-c", "policy-a"),
        ],
        subscriptions: vec![Subscription {
            id: NamespacedId::new("ns", "sub-a"),
            tenant_id: tenant(),
            owner: Owner {
                users: vec!["alice".to_owned()],
                groups: Vec::new(),
            },
            model_refs: vec![NamespacedId::new("ns", "model-a"), NamespacedId::new("ns", "model-b")],
            auth_policy: Some(NamespacedId::new("ns", "policy-a")),
            priority: 0,
            revision: 0,
        }],
        api_keys: vec![api_key("key-a", KEY)],
    }
}

async fn runtime_with(resources: ResourceSet) -> Arc<ResourceRuntime> {
    let records = bootstrap_records(&resources, &admin_state()).expect("bootstrap records");
    let store = Arc::new(InMemoryResourceStore::new());
    store.bootstrap(&records).await.expect("bootstrap store");
    let store: Arc<dyn ResourceStore> = store;
    let service = Arc::new(
        ResourceService::open_with_stores(config(), Arc::clone(&store), Arc::clone(&store))
            .await
            .expect("hydrate resource service"),
    );
    let runtime = Arc::new(ResourceRuntime::new());
    runtime.set_service(service);
    runtime
}

fn make_app(runtime: Arc<ResourceRuntime>) -> ConsumerHttpApp {
    ConsumerHttpApp::new(runtime, tenant())
}

fn listed_ids(response: &super::ConsumerHttpResponse) -> Vec<String> {
    assert_eq!(
        response.status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&response.body)
    );
    let body = response.json().expect("json body");
    assert_eq!(body["object"], "list");
    body["data"]
        .as_array()
        .expect("data array")
        .iter()
        .map(|model| model["id"].as_str().expect("model id").to_owned())
        .collect()
}

#[tokio::test]
async fn bearer_and_x_api_key_authenticate() {
    let app = make_app(runtime_with(base_resources()).await);

    let bearer = app.handle(ConsumerHttpRequest::new(Method::GET, "/v1/models").with_bearer(KEY));
    assert_eq!(listed_ids(&bearer), vec!["model-a", "model-b"]);
    let body = bearer.json().expect("json body");
    let first = &body["data"][0];
    assert_eq!(first["object"], "model");
    assert_eq!(first["created"], 0);
    assert_eq!(first["owned_by"], "praxis");
    let mut fields = first
        .as_object()
        .expect("model object")
        .keys()
        .map(String::as_str)
        .collect::<Vec<_>>();
    fields.sort_unstable();
    assert_eq!(fields, vec!["created", "id", "object", "owned_by"]);

    let x_api_key = app.handle(ConsumerHttpRequest::new(Method::GET, "/v1/models/").with_api_key(KEY));
    assert_eq!(listed_ids(&x_api_key), vec!["model-a", "model-b"]);

    let lowercase_scheme = app.handle(
        ConsumerHttpRequest::new(Method::GET, "/v1/models").with_header("authorization", &format!("bearer {KEY}")),
    );
    assert_eq!(listed_ids(&lowercase_scheme), vec!["model-a", "model-b"]);
}

#[tokio::test]
async fn missing_malformed_unknown_revoked_and_expired_keys_are_401() {
    let mut resources = base_resources();
    let mut revoked = api_key("key-revoked", REVOKED_KEY);
    revoked.status = ApiKeyStatus::Revoked;
    let mut expired = api_key("key-expired", EXPIRED_KEY);
    expired.metadata.expires_at = Some("2020-01-01T00:00:00Z".to_owned());
    resources.api_keys.push(revoked);
    resources.api_keys.push(expired);
    let app = make_app(runtime_with(resources).await);

    for request in [
        ConsumerHttpRequest::new(Method::GET, "/v1/models"),
        ConsumerHttpRequest::new(Method::GET, "/v1/models").with_bearer("not-a-key"),
        ConsumerHttpRequest::new(Method::GET, "/v1/models").with_api_key("not-a-key"),
        ConsumerHttpRequest::new(Method::GET, "/v1/models").with_bearer("sk-oai-unknown_secret"),
        ConsumerHttpRequest::new(Method::GET, "/v1/models").with_bearer(REVOKED_KEY),
        ConsumerHttpRequest::new(Method::GET, "/v1/models").with_bearer(EXPIRED_KEY),
    ] {
        let response = app.handle(request);
        assert_eq!(
            response.status,
            StatusCode::UNAUTHORIZED,
            "{}",
            String::from_utf8_lossy(&response.body)
        );
        assert_eq!(response.json().expect("json")["error"]["code"], "invalid_api_key");
        assert!(response.headers.contains_key("www-authenticate"));
    }
}

#[tokio::test]
async fn tenant_comes_from_instance_configuration_not_client_input() {
    let mut tenant_b = base_resources();
    tenant_b.tenant_id = TenantId::new("tenant-b");
    tenant_b.instance_id = InstanceId::new("gateway-b");
    for resource in &mut tenant_b.upstreams {
        resource.tenant_id = TenantId::new("tenant-b");
    }
    for resource in &mut tenant_b.upstream_credentials {
        resource.tenant_id = TenantId::new("tenant-b");
    }
    for resource in &mut tenant_b.auth_policies {
        resource.tenant_id = TenantId::new("tenant-b");
    }
    for resource in &mut tenant_b.models {
        resource.tenant_id = TenantId::new("tenant-b");
        resource.model_id = "tenant-b-model".to_owned();
    }
    for resource in &mut tenant_b.subscriptions {
        resource.tenant_id = TenantId::new("tenant-b");
    }
    for resource in &mut tenant_b.api_keys {
        resource.tenant_id = TenantId::new("tenant-b");
        resource.key_hash = Some(ApiKeyHash::new(hash_api_key(FOREIGN_KEY).expect("foreign hash")));
    }

    let mut records = bootstrap_records(&base_resources(), &admin_state()).expect("tenant-a records");
    records.push(crate::resources::resource_set_record(&tenant_b).expect("tenant-b record"));
    records.push(crate::resources::instance_metadata_record(&tenant_b));
    let store = Arc::new(InMemoryResourceStore::new());
    store.bootstrap(&records).await.expect("bootstrap store");
    let store: Arc<dyn ResourceStore> = store;
    let service = Arc::new(
        ResourceService::open_with_stores(config(), Arc::clone(&store), Arc::clone(&store))
            .await
            .expect("hydrate tenant-a service"),
    );
    let runtime = Arc::new(ResourceRuntime::new());
    runtime.set_service(service);
    let app = make_app(runtime);

    let foreign = app.handle(
        ConsumerHttpRequest::new(Method::GET, "/v1/models")
            .with_bearer(FOREIGN_KEY)
            .with_header("x-tenant-id", "tenant-b"),
    );
    assert_eq!(foreign.status, StatusCode::UNAUTHORIZED);

    let response = app.handle(
        ConsumerHttpRequest::new(Method::GET, "/v1/models")
            .with_bearer(KEY)
            .with_header("x-tenant-id", "tenant-b"),
    );
    let ids = listed_ids(&response);
    assert_eq!(ids, vec!["model-a", "model-b"]);
    assert!(!String::from_utf8_lossy(&response.body).contains("tenant-b-model"));
}

#[tokio::test]
async fn subscription_and_auth_policy_intersection_controls_visibility() {
    let app = make_app(runtime_with(base_resources()).await);
    let response = app.handle(ConsumerHttpRequest::new(Method::GET, "/v1/models").with_bearer(KEY));
    assert_eq!(
        listed_ids(&response),
        vec!["model-a", "model-b"],
        "model-c is granted by policy but not by the subscription"
    );

    let mut resources = base_resources();
    resources.auth_policies[0]
        .model_refs
        .retain(|model| model.name != "model-b");
    let app = make_app(runtime_with(resources).await);
    let response = app.handle(ConsumerHttpRequest::new(Method::GET, "/v1/models").with_bearer(KEY));
    assert_eq!(
        listed_ids(&response),
        vec!["model-a"],
        "model-b is in the subscription but not in the AuthPolicy"
    );

    let mut resources = base_resources();
    resources.subscriptions[0].model_refs.clear();
    let app = make_app(runtime_with(resources).await);
    let response = app.handle(ConsumerHttpRequest::new(Method::GET, "/v1/models").with_bearer(KEY));
    assert_eq!(response.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn entitled_but_no_ready_models_is_an_empty_200_list() {
    let runtime = runtime_with(base_resources()).await;
    let readiness = Readiness::new()
        .with_model_ready(NamespacedId::new("ns", "model-a"), false)
        .with_model_ready(NamespacedId::new("ns", "model-b"), false);
    let app = make_app(runtime).with_readiness(readiness);

    let response = app.handle(ConsumerHttpRequest::new(Method::GET, "/v1/models").with_bearer(KEY));
    assert_eq!(response.status, StatusCode::OK);
    let body = response.json().expect("json body");
    assert_eq!(body, json!({"object": "list", "data": []}));

    let readiness = Readiness::new()
        .with_model_ready(NamespacedId::new("ns", "model-a"), false)
        .with_model_ready(NamespacedId::new("ns", "model-b"), true);
    let runtime = runtime_with(base_resources()).await;
    let app = make_app(runtime).with_readiness(readiness);
    let response = app.handle(ConsumerHttpRequest::new(Method::GET, "/v1/models").with_bearer(KEY));
    assert_eq!(listed_ids(&response), vec!["model-b"]);
}

#[tokio::test]
async fn unready_subscription_has_no_applicable_entitlement() {
    let runtime = runtime_with(base_resources()).await;
    let readiness = Readiness::new().with_subscription_ready(NamespacedId::new("ns", "sub-a"), false);
    let app = make_app(runtime).with_readiness(readiness);

    let response = app.handle(ConsumerHttpRequest::new(Method::GET, "/v1/models").with_bearer(KEY));
    assert_eq!(response.status, StatusCode::FORBIDDEN);
    assert_eq!(response.json().expect("json")["error"]["code"], "no_entitlement");
}

#[tokio::test]
async fn unhydrated_or_missing_resource_service_returns_503() {
    let missing = make_app(Arc::new(ResourceRuntime::new()));
    let response = missing.handle(ConsumerHttpRequest::new(Method::GET, "/v1/models").with_bearer(KEY));
    assert_eq!(response.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(response.json().expect("json")["error"]["code"], "service_unavailable");

    let records = bootstrap_records(&base_resources(), &admin_state()).expect("records");
    let store = Arc::new(InMemoryResourceStore::new());
    store.bootstrap(&records).await.expect("bootstrap store");
    let store: Arc<dyn ResourceStore> = store;
    let service = Arc::new(ResourceService::new(config(), Arc::clone(&store)));
    assert_eq!(service.status().hydration, crate::resources::HydrationState::Hydrating);
    let runtime = Arc::new(ResourceRuntime::new());
    runtime.set_service(service);
    let app = make_app(runtime);
    let response = app.handle(ConsumerHttpRequest::new(Method::GET, "/v1/models").with_bearer(KEY));
    assert_eq!(response.status, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn responses_do_not_expose_keys_hashes_credentials_or_targets() {
    let app = make_app(runtime_with(base_resources()).await);
    let response = app.handle(ConsumerHttpRequest::new(Method::GET, "/v1/models").with_bearer(KEY));
    let text = String::from_utf8_lossy(&response.body);

    assert!(!text.contains(KEY), "{text}");
    assert!(!text.contains(&hash_api_key(KEY).expect("hash")), "{text}");
    assert!(!text.contains("provider-token-marker"), "{text}");
    assert!(!text.contains("target-marker"), "{text}");
    assert!(!text.contains("credential-a"), "{text}");
    assert!(!text.contains("upstream-a"), "{text}");
    assert_eq!(listed_ids(&response), vec!["model-a", "model-b"]);
}

#[tokio::test]
async fn non_model_routes_and_methods_are_not_served() {
    let app = make_app(runtime_with(base_resources()).await);

    let missing = app.handle(ConsumerHttpRequest::new(Method::GET, "/v1/chat/completions").with_bearer(KEY));
    assert_eq!(missing.status, StatusCode::NOT_FOUND);

    let post = app.handle(ConsumerHttpRequest::new(Method::POST, "/v1/models").with_bearer(KEY));
    assert_eq!(post.status, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(post.headers.get("allow").expect("allow"), "GET");
}

#[tokio::test]
async fn seed_to_http_uses_real_sqlite_and_observes_mutations() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let key_path = directory.path().join("api-key");
    std::fs::write(&key_path, format!("{KEY}\n"))?;
    let seed_path = directory.path().join("seed.yaml");
    std::fs::write(
        &seed_path,
        format!(
            "tenant_id: tenant-a
instance_id: gateway-a
upstreams:
  - id: ns/local
    tenant_id: tenant-a
    endpoint:
      host: 127.0.0.1
      port: 8080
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
      file: {}
",
            key_path.display()
        ),
    )?;
    let url = format!("sqlite://{}?mode=rwc", directory.path().join("consumer.db").display());
    let init = crate::resources::ResourceInitConfig::new(url.clone(), &seed_path);
    crate::resources::initialize_resources_with_bootstrap_reader(&init, |_source| {
        Ok("consumer-test-bootstrap".to_owned())
    })
    .await?;

    let service = Arc::new(ResourceService::open(ResourceServiceConfig::new(url, tenant(), instance())).await?);
    let runtime = Arc::new(ResourceRuntime::new());
    runtime.set_service(Arc::clone(&service));
    let app = make_app(runtime);

    let response = app.handle(ConsumerHttpRequest::new(Method::GET, "/v1/models").with_bearer(KEY));
    assert_eq!(listed_ids(&response), vec!["model-a"]);

    let snapshot = service.snapshot().expect("snapshot");
    let mut updated = snapshot.resources.clone();
    updated.models[0].model_id = "model-a-v2".to_owned();
    let mutation = ResourceMutation::put(
        resource_set_key(&updated.tenant_id, &updated.instance_id),
        resource_set_payload(&updated)?,
    );
    service.mutate(Some(snapshot.revision), &[mutation]).await?;
    assert_eq!(service.status().revision, Some(snapshot.revision + 1));

    let response = app.handle(ConsumerHttpRequest::new(Method::GET, "/v1/models").with_bearer(KEY));
    assert_eq!(
        listed_ids(&response),
        vec!["model-a-v2"],
        "the consumer must read the same ResourceService publication as mutations"
    );

    let stored = service.snapshot().expect("updated snapshot");
    let record = stored
        .resources
        .models
        .iter()
        .find(|model| model.model_id == "model-a-v2")
        .expect("updated model");
    assert_eq!(record.target_model, "provider/model-a");
    Ok(())
}

#[test]
fn default_consumer_address_matches_the_documented_listener() {
    assert_eq!(DEFAULT_CONSUMER_ADDR, "127.0.0.1:9202");
}
