// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Consumer model-list and chat-completions tests over in-memory and real SQLite stores.

use std::{
    io::{Read as _, Write as _},
    net::TcpListener,
    sync::{Arc, mpsc},
    thread,
    time::Duration,
};

use http::{Method, StatusCode};
use praxis_ai_apis::gateway::{
    AdminState, ApiKey, ApiKeyHash, ApiKeyMetadata, ApiKeyStatus, AuthPolicy, InstanceId, Model, ModelKind,
    NamespacedId, Owner, ResourceSet, SecretSource, Subscription, TenantId, Upstream, UpstreamCredential,
    UpstreamEndpoint,
};
use praxis_ai_filters::gateway_auth::{Readiness, hash_api_key};
use praxis_ai_store::{InMemoryResourceStore, ResourceMutation, ResourceStore};
use praxis_core::subrequest::{SubRequestClient, SubRequestConnector};
use serde_json::{Value, json};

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
const UPSTREAM_TOKEN: &str = "upstream-secret-token";
const CHAT_PATH: &str = "/v1/chat/completions";
const CHAT_BODY: &str = "{\"id\":\"chatcmpl-test\",\"choices\":[]}";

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
            source: SecretSource::file("/var/run/secrets/provider-token-marker"),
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

/// One-shot local upstream that captures the raw request bytes.
struct TestUpstream {
    /// Bound port.
    port: u16,
    /// Raw request receiver.
    captured: mpsc::Receiver<Vec<u8>>,
}

impl TestUpstream {
    /// Start an upstream that replies with `response`.
    fn start(response: Vec<u8>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind upstream");
        let port = listener.local_addr().expect("upstream addr").port();
        let (sender, captured) = mpsc::channel();
        thread::spawn(move || {
            let Ok((mut stream, _peer)) = listener.accept() else {
                return;
            };
            let _result = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let mut raw = Vec::new();
            let mut expected = None;
            let mut buffer = [0_u8; 4096];
            while expected.is_none_or(|end| raw.len() < end) {
                let Ok(count) = stream.read(&mut buffer) else {
                    break;
                };
                if count == 0 {
                    break;
                }
                raw.extend_from_slice(&buffer[..count]);
                if expected.is_none()
                    && let Some(header_end) = find_bytes(&raw, b"\r\n\r\n").map(|position| position + 4)
                {
                    let head = String::from_utf8_lossy(&raw[..header_end]);
                    let content_length = head
                        .lines()
                        .find_map(|line| {
                            let (name, value) = line.split_once(':')?;
                            name.eq_ignore_ascii_case("content-length")
                                .then(|| value.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    expected = Some(header_end + content_length);
                }
            }
            let _result = sender.send(raw);
            let _result = stream.write_all(&response);
        });
        Self { port, captured }
    }

    /// Wait for the captured request.
    fn request(&self) -> String {
        let raw = self
            .captured
            .recv_timeout(Duration::from_secs(2))
            .expect("captured upstream request");
        String::from_utf8_lossy(&raw).into_owned()
    }

    /// Assert no request reached the upstream.
    fn assert_no_request(&self) {
        assert!(
            self.captured.recv_timeout(Duration::from_millis(200)).is_err(),
            "upstream must not be contacted"
        );
    }
}

/// Build a canned HTTP/1.1 response with correct framing.
fn canned_response(status: &str, body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// Find a byte substring.
fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|window| window == needle)
}

/// Build an app wired to a real sub-request client and loopback upstreams.
fn forwarding_app(runtime: Arc<ResourceRuntime>) -> ConsumerHttpApp {
    crate::install_crypto_provider();
    let client = SubRequestClient::new(SubRequestConnector::new(4, None));
    ConsumerHttpApp::new(runtime, tenant()).with_forwarding(client, true, 64 * 1024, Duration::from_secs(5))
}

/// Point the base resource graph at a local upstream and credential source.
fn chat_resources(port: u16, source: SecretSource) -> ResourceSet {
    let mut resources = base_resources();
    resources.upstreams[0].endpoint.port = port;
    resources.upstreams[0].endpoint.tls = None;
    resources.upstream_credentials[0].source = source;
    resources
}

/// Write a mounted upstream token into `directory`.
fn token_file(directory: &tempfile::TempDir, token: &str) -> String {
    let path = directory.path().join("upstream-token");
    std::fs::write(&path, format!("{token}\n")).expect("write token");
    path.to_string_lossy().into_owned()
}

/// Build an authenticated chat request with a JSON body.
fn chat_request(body: &Value) -> ConsumerHttpRequest {
    ConsumerHttpRequest::new(Method::POST, CHAT_PATH)
        .with_bearer(KEY)
        .with_header("content-type", "application/json")
        .with_body(serde_json::to_vec(body).expect("serialize chat body"))
}

/// Build an authenticated chat request with raw body bytes.
fn chat_bytes(body: Vec<u8>) -> ConsumerHttpRequest {
    ConsumerHttpRequest::new(Method::POST, CHAT_PATH)
        .with_bearer(KEY)
        .with_header("content-type", "application/json")
        .with_body(body)
}

async fn chat_fixture(source: SecretSource, response: Vec<u8>) -> (ConsumerHttpApp, TestUpstream) {
    let upstream = TestUpstream::start(response);
    let runtime = runtime_with(chat_resources(upstream.port, source)).await;
    (forwarding_app(runtime), upstream)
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

    let bearer = app
        .handle(ConsumerHttpRequest::new(Method::GET, "/v1/models").with_bearer(KEY))
        .await;
    assert_eq!(listed_ids(&bearer), vec!["model-a", "model-b"]);
    let body = bearer.json().expect("json body");
    let first = &body["data"][0];
    assert_eq!(first["object"], "model");
    assert_eq!(first["created"], 0);
    assert_eq!(first["owned_by"], "praxis");
    assert_eq!(first["ready"], true);
    let mut fields = first
        .as_object()
        .expect("model object")
        .keys()
        .map(String::as_str)
        .collect::<Vec<_>>();
    fields.sort_unstable();
    assert_eq!(fields, vec!["created", "id", "object", "owned_by", "ready"]);

    let x_api_key = app
        .handle(ConsumerHttpRequest::new(Method::GET, "/v1/models/").with_api_key(KEY))
        .await;
    assert_eq!(listed_ids(&x_api_key), vec!["model-a", "model-b"]);

    let lowercase_scheme = app
        .handle(
            ConsumerHttpRequest::new(Method::GET, "/v1/models").with_header("authorization", &format!("bearer {KEY}")),
        )
        .await;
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
        let response = app.handle(request).await;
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

    let foreign = app
        .handle(
            ConsumerHttpRequest::new(Method::GET, "/v1/models")
                .with_bearer(FOREIGN_KEY)
                .with_header("x-tenant-id", "tenant-b"),
        )
        .await;
    assert_eq!(foreign.status, StatusCode::UNAUTHORIZED);

    let response = app
        .handle(
            ConsumerHttpRequest::new(Method::GET, "/v1/models")
                .with_bearer(KEY)
                .with_header("x-tenant-id", "tenant-b"),
        )
        .await;
    let ids = listed_ids(&response);
    assert_eq!(ids, vec!["model-a", "model-b"]);
    assert!(!String::from_utf8_lossy(&response.body).contains("tenant-b-model"));

    let foreign_chat = app
        .handle(
            ConsumerHttpRequest::new(Method::POST, CHAT_PATH)
                .with_bearer(FOREIGN_KEY)
                .with_body(br#"{"model":"tenant-b-model","messages":[]}"#.to_vec()),
        )
        .await;
    assert_eq!(foreign_chat.status, StatusCode::UNAUTHORIZED);
    assert!(!String::from_utf8_lossy(&foreign_chat.body).contains("tenant-b-model"));
}

#[tokio::test]
async fn subscription_and_auth_policy_intersection_controls_visibility() {
    let app = make_app(runtime_with(base_resources()).await);
    let response = app
        .handle(ConsumerHttpRequest::new(Method::GET, "/v1/models").with_bearer(KEY))
        .await;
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
    let response = app
        .handle(ConsumerHttpRequest::new(Method::GET, "/v1/models").with_bearer(KEY))
        .await;
    assert_eq!(
        listed_ids(&response),
        vec!["model-a"],
        "model-b is in the subscription but not in the AuthPolicy"
    );

    let mut resources = base_resources();
    resources.subscriptions[0].model_refs.clear();
    let app = make_app(runtime_with(resources).await);
    let response = app
        .handle(ConsumerHttpRequest::new(Method::GET, "/v1/models").with_bearer(KEY))
        .await;
    assert_eq!(response.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn entitled_but_no_ready_models_is_an_empty_200_list() {
    let runtime = runtime_with(base_resources()).await;
    let readiness = Readiness::new()
        .with_model_ready(NamespacedId::new("ns", "model-a"), false)
        .with_model_ready(NamespacedId::new("ns", "model-b"), false);
    let app = make_app(runtime).with_readiness(readiness);

    let response = app
        .handle(ConsumerHttpRequest::new(Method::GET, "/v1/models").with_bearer(KEY))
        .await;
    assert_eq!(response.status, StatusCode::OK);
    let body = response.json().expect("json body");
    assert_eq!(body, json!({"object": "list", "data": []}));

    let readiness = Readiness::new()
        .with_model_ready(NamespacedId::new("ns", "model-a"), false)
        .with_model_ready(NamespacedId::new("ns", "model-b"), true);
    let runtime = runtime_with(base_resources()).await;
    let app = make_app(runtime).with_readiness(readiness);
    let response = app
        .handle(ConsumerHttpRequest::new(Method::GET, "/v1/models").with_bearer(KEY))
        .await;
    assert_eq!(listed_ids(&response), vec!["model-b"]);
}

#[tokio::test]
async fn unready_subscription_has_no_applicable_entitlement() {
    let runtime = runtime_with(base_resources()).await;
    let readiness = Readiness::new().with_subscription_ready(NamespacedId::new("ns", "sub-a"), false);
    let app = make_app(runtime).with_readiness(readiness);

    let response = app
        .handle(ConsumerHttpRequest::new(Method::GET, "/v1/models").with_bearer(KEY))
        .await;
    assert_eq!(response.status, StatusCode::FORBIDDEN);
    assert_eq!(response.json().expect("json")["error"]["code"], "no_entitlement");
}

#[tokio::test]
async fn unhydrated_or_missing_resource_service_returns_503() {
    let missing = make_app(Arc::new(ResourceRuntime::new()));
    let response = missing
        .handle(ConsumerHttpRequest::new(Method::GET, "/v1/models").with_bearer(KEY))
        .await;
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
    let response = app
        .handle(ConsumerHttpRequest::new(Method::GET, "/v1/models").with_bearer(KEY))
        .await;
    assert_eq!(response.status, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn responses_do_not_expose_keys_hashes_credentials_or_targets() {
    let app = make_app(runtime_with(base_resources()).await);
    let response = app
        .handle(ConsumerHttpRequest::new(Method::GET, "/v1/models").with_bearer(KEY))
        .await;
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

    let chat = app
        .handle(ConsumerHttpRequest::new(Method::GET, "/v1/chat/completions").with_bearer(KEY))
        .await;
    assert_eq!(chat.status, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(chat.headers.get("allow").expect("allow"), "POST");

    let post = app
        .handle(ConsumerHttpRequest::new(Method::POST, "/v1/models").with_bearer(KEY))
        .await;
    assert_eq!(post.status, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(post.headers.get("allow").expect("allow"), "GET");

    let missing = app
        .handle(ConsumerHttpRequest::new(Method::GET, "/v1/unknown").with_bearer(KEY))
        .await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn chat_forwards_alias_rewrites_target_and_injects_upstream_credential() {
    let directory = tempfile::tempdir().expect("tempdir");
    let source = SecretSource::file(token_file(&directory, UPSTREAM_TOKEN));
    let (app, upstream) = chat_fixture(source, canned_response("200 OK", CHAT_BODY)).await;
    let request_body = json!({
        "model": "model-a-alias",
        "messages": [{"role": "user", "content": "hello"}],
        "stream": false
    });

    let response = app
        .handle(chat_request(&request_body).with_header("x-tenant-id", "tenant-b"))
        .await;
    assert_eq!(
        response.status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&response.body)
    );
    assert_eq!(response.body, CHAT_BODY.as_bytes());
    assert_eq!(
        response.headers.get("content-type").expect("content type"),
        "application/json"
    );

    let raw = upstream.request();
    let (head, body) = raw.split_once("\r\n\r\n").expect("request head/body");
    assert!(head.starts_with("POST /v1/chat/completions HTTP/1.1\r\n"), "{head}");
    let lower = head.to_ascii_lowercase();
    assert!(lower.contains("content-type: application/json"), "{head}");
    assert!(
        lower.contains(&format!("authorization: bearer {UPSTREAM_TOKEN}")),
        "{head}"
    );
    assert!(!lower.contains("x-api-key"), "{head}");
    assert!(!lower.contains("x-tenant-id"), "{head}");
    assert!(!raw.contains(KEY), "{raw}");
    assert!(!String::from_utf8_lossy(&response.body).contains(UPSTREAM_TOKEN));

    let forwarded: Value = serde_json::from_str(body).expect("forwarded json");
    assert_eq!(forwarded["model"], "provider/model-a-target-marker");
    assert_eq!(forwarded["messages"], request_body["messages"]);
    assert_eq!(forwarded["stream"], false);
}

#[tokio::test]
async fn chat_auth_failures_are_401_without_upstream_contact() {
    let directory = tempfile::tempdir().expect("tempdir");
    let source = SecretSource::file(token_file(&directory, UPSTREAM_TOKEN));
    let upstream = TestUpstream::start(canned_response("200 OK", CHAT_BODY));
    let mut resources = chat_resources(upstream.port, source);
    let mut revoked = api_key("key-revoked", REVOKED_KEY);
    revoked.status = ApiKeyStatus::Revoked;
    let mut expired = api_key("key-expired", EXPIRED_KEY);
    expired.metadata.expires_at = Some("2020-01-01T00:00:00Z".to_owned());
    resources.api_keys.extend([revoked, expired]);
    let app = forwarding_app(runtime_with(resources).await);
    let body = serde_json::to_vec(&json!({"model": "model-a", "messages": []})).expect("body");
    let requests = [
        ConsumerHttpRequest::new(Method::POST, CHAT_PATH).with_body(body.clone()),
        ConsumerHttpRequest::new(Method::POST, CHAT_PATH)
            .with_bearer("not-a-key")
            .with_body(body.clone()),
        ConsumerHttpRequest::new(Method::POST, CHAT_PATH)
            .with_bearer(REVOKED_KEY)
            .with_body(body.clone()),
        ConsumerHttpRequest::new(Method::POST, CHAT_PATH)
            .with_bearer(EXPIRED_KEY)
            .with_body(body),
    ];

    for request in requests {
        let response = app.handle(request).await;
        assert_eq!(
            response.status,
            StatusCode::UNAUTHORIZED,
            "{}",
            String::from_utf8_lossy(&response.body)
        );
        assert_eq!(response.json().expect("json")["error"]["code"], "invalid_api_key");
    }
    upstream.assert_no_request();
}

#[tokio::test]
async fn chat_authorization_denies_unknown_unauthorized_and_unready_models() {
    let directory = tempfile::tempdir().expect("tempdir");
    let source = SecretSource::file(token_file(&directory, UPSTREAM_TOKEN));
    let (app, upstream) = chat_fixture(source.clone(), canned_response("200 OK", CHAT_BODY)).await;

    let unauthorized = app
        .handle(chat_request(&json!({"model": "model-c", "messages": []})))
        .await;
    assert_eq!(unauthorized.status, StatusCode::FORBIDDEN);

    let unknown = app
        .handle(chat_request(&json!({"model": "missing-model", "messages": []})))
        .await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
    assert_eq!(unknown.json().expect("json")["error"]["code"], "model_not_found");

    let runtime = runtime_with(chat_resources(upstream.port, source)).await;
    let unready_app = forwarding_app(runtime)
        .with_readiness(Readiness::new().with_model_ready(NamespacedId::new("ns", "model-a"), false));
    let unready = unready_app
        .handle(chat_request(&json!({"model": "model-a", "messages": []})))
        .await;
    assert_eq!(unready.status, StatusCode::FORBIDDEN);
    upstream.assert_no_request();
}

#[tokio::test]
async fn chat_passes_through_upstream_error_status_and_body() {
    let directory = tempfile::tempdir().expect("tempdir");
    let source = SecretSource::file(token_file(&directory, UPSTREAM_TOKEN));
    let body = "{\"error\":{\"message\":\"slow down\",\"code\":\"rate_limited\"}}";
    let (app, _upstream) = chat_fixture(source, canned_response("429 Too Many Requests", body)).await;

    let response = app
        .handle(chat_request(&json!({"model": "model-a", "messages": []})))
        .await;
    assert_eq!(response.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(String::from_utf8_lossy(&response.body), body);
    assert_eq!(
        response.headers.get("content-type").expect("content type"),
        "application/json"
    );
    assert_eq!(
        response.headers.get("cache-control").expect("cache control"),
        "no-store"
    );
}

#[tokio::test]
async fn chat_redacts_known_secrets_echoed_by_upstream() {
    let directory = tempfile::tempdir().expect("tempdir");
    let source = SecretSource::file(token_file(&directory, UPSTREAM_TOKEN));
    let body = format!("{{\"error\":\"{KEY} {UPSTREAM_TOKEN}\"}}");
    let (app, _upstream) = chat_fixture(source, canned_response("500 Internal Server Error", &body)).await;

    let response = app
        .handle(chat_request(&json!({"model": "model-a", "messages": []})))
        .await;
    assert_eq!(response.status, StatusCode::INTERNAL_SERVER_ERROR);
    let text = String::from_utf8_lossy(&response.body);
    assert!(!text.contains(KEY), "{text}");
    assert!(!text.contains(UPSTREAM_TOKEN), "{text}");
    assert!(text.contains("[redacted]"), "{text}");
}

#[tokio::test]
async fn chat_fails_closed_when_upstream_credential_is_unavailable() {
    let (app, upstream) = chat_fixture(
        SecretSource::file("/no/such/consumer/upstream-token"),
        canned_response("200 OK", CHAT_BODY),
    )
    .await;
    let response = app
        .handle(chat_request(&json!({"model": "model-a", "messages": []})))
        .await;
    assert_eq!(response.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        response.json().expect("json")["error"]["code"],
        "upstream_credential_unavailable"
    );
    upstream.assert_no_request();

    let upstream = TestUpstream::start(canned_response("200 OK", CHAT_BODY));
    let mut resources = chat_resources(
        upstream.port,
        SecretSource::file(token_file(&tempfile::tempdir().expect("tempdir"), UPSTREAM_TOKEN)),
    );
    resources.upstream_credentials[0].header_name = Some("Bad Header".to_owned());
    let app = forwarding_app(runtime_with(resources).await);
    let response = app
        .handle(chat_request(&json!({"model": "model-a", "messages": []})))
        .await;
    assert_eq!(response.status, StatusCode::SERVICE_UNAVAILABLE);
    upstream.assert_no_request();
}

#[tokio::test]
async fn chat_rejects_malformed_and_ambiguous_model_bodies() {
    let directory = tempfile::tempdir().expect("tempdir");
    let source = SecretSource::file(token_file(&directory, UPSTREAM_TOKEN));
    let (app, upstream) = chat_fixture(source, canned_response("200 OK", CHAT_BODY)).await;

    for body in [
        b"{".to_vec(),
        br#"{"messages":[]}"#.to_vec(),
        br#"{"model":42}"#.to_vec(),
        br#"{"model":"model-a","model":"model-b"}"#.to_vec(),
        b"[]".to_vec(),
    ] {
        let response = app.handle(chat_bytes(body)).await;
        assert_eq!(
            response.status,
            StatusCode::BAD_REQUEST,
            "{}",
            String::from_utf8_lossy(&response.body)
        );
    }
    upstream.assert_no_request();
}

#[tokio::test]
async fn chat_rejects_streaming_without_upstream_contact() {
    let directory = tempfile::tempdir().expect("tempdir");
    let source = SecretSource::file(token_file(&directory, UPSTREAM_TOKEN));
    let (app, upstream) = chat_fixture(source, canned_response("200 OK", CHAT_BODY)).await;

    let response = app
        .handle(chat_request(&json!({
            "model": "model-a",
            "messages": [],
            "stream": true
        })))
        .await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        response.json().expect("json")["error"]["code"],
        "streaming_not_supported"
    );
    upstream.assert_no_request();
}

#[tokio::test]
async fn chat_rejects_oversized_body_without_upstream_contact() {
    let directory = tempfile::tempdir().expect("tempdir");
    let source = SecretSource::file(token_file(&directory, UPSTREAM_TOKEN));
    let upstream = TestUpstream::start(canned_response("200 OK", CHAT_BODY));
    let runtime = runtime_with(chat_resources(upstream.port, source)).await;
    crate::install_crypto_provider();
    let client = SubRequestClient::new(SubRequestConnector::new(4, None));
    let app = ConsumerHttpApp::new(runtime, tenant()).with_forwarding(client, true, 8, Duration::from_secs(5));

    let response = app.handle(chat_bytes(vec![b'x'; 32])).await;
    assert_eq!(response.status, StatusCode::PAYLOAD_TOO_LARGE);
    upstream.assert_no_request();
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

    let response = app
        .handle(ConsumerHttpRequest::new(Method::GET, "/v1/models").with_bearer(KEY))
        .await;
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

    let response = app
        .handle(ConsumerHttpRequest::new(Method::GET, "/v1/models").with_bearer(KEY))
        .await;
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
