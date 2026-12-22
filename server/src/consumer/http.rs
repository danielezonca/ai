// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! HTTP adapter for the authenticated consumer API.
//!
//! The routing and authorization logic is exposed as an ordinary async
//! handler so it can be tested without constructing a Pingora session.
//! [`ConsumerHttpApp`] also implements [`ServeHttp`] for the production
//! listener. Chat Completions is served in buffered (non-streaming) mode;
//! SSE streaming requires a dedicated `HttpServerApp` adapter.

use std::{sync::Arc, time::Duration};

use async_trait::async_trait;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Response, StatusCode, header};
use pingora_core::{apps::http_app::ServeHttp, protocols::http::ServerSession};
use praxis_ai_apis::{
    credential_source::{MAX_SOURCE_LEN, MAX_TOKEN_BYTES},
    gateway::{SecretSource, TenantId, UpstreamCredential, UpstreamEndpoint, UpstreamTls},
    model_field::{self, ParseError},
};
use praxis_ai_filters::gateway_auth::{
    AccessError, AccessEvaluator, AuthError, GatewayAuthenticator, GatewayPrincipal, GatewaySnapshot, Readiness,
    VisibleModel,
};
use praxis_core::{
    connectivity::{ConnectionOptions, Upstream as CoreUpstream},
    egress::PeerSpec,
    subrequest::{SubRequest, SubRequestClient, SubRequestError, SubResponse},
};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::{resources::HydrationState, runtime::ResourceRuntime};

/// OpenAI list object type.
const LIST_OBJECT: &str = "list";
/// OpenAI model object type.
const MODEL_OBJECT: &str = "model";
/// Stable owner reported for resource-backed models.
const DEFAULT_OWNED_BY: &str = "praxis";
/// Stable creation timestamp for resource-backed models.
const UNKNOWN_CREATED: u64 = 0;
/// OpenAI chat-completions route.
const CHAT_COMPLETIONS_PATH: &str = "/v1/chat/completions";
/// Default upstream credential header.
const DEFAULT_CREDENTIAL_HEADER: &str = "Authorization";
/// Default consumer request-body cap.
const DEFAULT_REQUEST_BODY_LIMIT: usize = 10 * 1024 * 1024;
/// End-to-end upstream chat deadline.
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(30);
/// Redaction marker used when an upstream echoes a known secret.
const REDACTED: &[u8] = b"[redacted]";

/// One consumer HTTP request, independent of Pingora.
#[derive(Clone, Debug)]
pub struct ConsumerHttpRequest {
    /// HTTP method.
    pub method: Method,
    /// URL path.
    pub path: String,
    /// Request headers.
    pub headers: HeaderMap,
    /// Bounded request body. Empty for `GET`.
    pub body: Vec<u8>,
}

impl ConsumerHttpRequest {
    /// Build a request with no headers.
    #[must_use]
    pub fn new(method: Method, path: impl Into<String>) -> Self {
        Self {
            method,
            path: path.into(),
            headers: HeaderMap::new(),
            body: Vec::new(),
        }
    }

    /// Attach a request body.
    #[must_use]
    pub fn with_body(mut self, body: impl Into<Vec<u8>>) -> Self {
        self.body = body.into();
        self
    }

    /// Attach an `Authorization: Bearer` credential.
    #[must_use]
    pub fn with_bearer(mut self, credential: &str) -> Self {
        if let Ok(value) = HeaderValue::from_str(&format!("Bearer {credential}")) {
            self.headers.insert(header::AUTHORIZATION, value);
        }
        self
    }

    /// Attach an `x-api-key` credential.
    #[must_use]
    pub fn with_api_key(mut self, credential: &str) -> Self {
        if let Ok(value) = HeaderValue::from_str(credential) {
            self.headers.insert("x-api-key", value);
        }
        self
    }

    /// Attach an arbitrary header.
    #[must_use]
    pub fn with_header(mut self, name: &'static str, value: &str) -> Self {
        if let Ok(value) = HeaderValue::from_str(value) {
            self.headers.insert(name, value);
        }
        self
    }
}

/// One consumer HTTP response, independent of Pingora.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConsumerHttpResponse {
    /// HTTP status.
    pub status: StatusCode,
    /// Response headers.
    pub headers: HeaderMap,
    /// Response body. Local errors and model lists are JSON; upstream
    /// Chat Completions bodies are passed through.
    pub body: Vec<u8>,
}

impl ConsumerHttpResponse {
    /// Decode the response body as JSON.
    ///
    /// # Errors
    ///
    /// Returns the JSON error when the body is not valid JSON.
    pub fn json(&self) -> Result<Value, serde_json::Error> {
        serde_json::from_slice(&self.body)
    }
}

/// Consumer API application over the shared resource runtime.
#[derive(Clone, Debug)]
pub struct ConsumerHttpApp {
    /// Shared resource-service slot populated by the hydration service.
    resources: Arc<ResourceRuntime>,
    /// Tenant configured for this gateway instance.
    tenant_id: TenantId,
    /// Optional test/embedding override for runtime readiness.
    readiness: Option<Readiness>,
    /// Shared process-wide sub-request client for upstream chat calls.
    subrequest_client: Option<SubRequestClient>,
    /// Whether private/loopback upstream addresses may be dialed.
    allow_private_upstreams: bool,
    /// Maximum accepted consumer request body.
    request_body_limit: usize,
    /// End-to-end upstream chat deadline.
    upstream_timeout: Duration,
}

impl ConsumerHttpApp {
    /// Build a consumer application for `tenant_id`.
    #[must_use]
    pub fn new(resources: Arc<ResourceRuntime>, tenant_id: TenantId) -> Self {
        Self {
            resources,
            tenant_id,
            readiness: None,
            subrequest_client: None,
            allow_private_upstreams: false,
            request_body_limit: DEFAULT_REQUEST_BODY_LIMIT,
            upstream_timeout: UPSTREAM_TIMEOUT,
        }
    }

    /// Override the structural readiness view.
    ///
    /// Production uses [`Readiness::from_resources`] on the published
    /// snapshot. This hook lets embedders and tests supply runtime health
    /// without changing the resource graph.
    #[must_use]
    pub fn with_readiness(mut self, readiness: Readiness) -> Self {
        self.readiness = Some(readiness);
        self
    }

    /// Configure upstream forwarding.
    ///
    /// `allow_private_upstreams` mirrors the core insecure option of the same name.
    /// The request limit is the configured `body_limits.max_request_bytes`,
    /// falling back to the buffering ceiling when that limit is unbounded.
    #[must_use]
    pub fn with_forwarding(
        mut self,
        client: SubRequestClient,
        allow_private_upstreams: bool,
        request_body_limit: usize,
        upstream_timeout: Duration,
    ) -> Self {
        self.subrequest_client = Some(client);
        self.allow_private_upstreams = allow_private_upstreams;
        self.request_body_limit = request_body_limit;
        self.upstream_timeout = upstream_timeout;
        self
    }

    /// Handle one consumer request.
    pub async fn handle(&self, request: ConsumerHttpRequest) -> ConsumerHttpResponse {
        let path = normalize_path(&request.path).to_owned();
        match (request.method.clone(), path.as_str()) {
            (Method::GET, "/v1/models") => self.models_response(&request.headers),
            (Method::POST, CHAT_COMPLETIONS_PATH) => self.chat_response(request).await,
            (_method, "/v1/models") => method_not_allowed("GET"),
            (_method, CHAT_COMPLETIONS_PATH) => method_not_allowed("POST"),
            _ => not_found(),
        }
    }

    /// Return the ready shared snapshot or the same `503` used by both routes.
    #[expect(
        clippy::result_large_err,
        reason = "the error is the complete response; boxing would obscure every route branch"
    )]
    fn ready_snapshot(&self) -> Result<Arc<GatewaySnapshot>, ConsumerHttpResponse> {
        let Some(service) = self.resources.service() else {
            return Err(unavailable());
        };
        let status = service.status();
        if status.hydration != HydrationState::Ready || status.revision.is_none() {
            return Err(unavailable());
        }
        service.snapshot().ok_or_else(unavailable)
    }

    /// Authenticate one request against the supplied immutable snapshot.
    #[expect(
        clippy::result_large_err,
        reason = "the error is the complete response; boxing would obscure every route branch"
    )]
    fn authenticate(
        &self,
        snapshot: &GatewaySnapshot,
        headers: &HeaderMap,
    ) -> Result<GatewayPrincipal, ConsumerHttpResponse> {
        let Some(credential) = extract_credential(headers) else {
            return Err(unauthorized());
        };
        GatewayAuthenticator::new(self.tenant_id.clone())
            .authenticate(&snapshot.resources, credential)
            .map_err(|error| auth_error(&error))
    }

    /// Authenticate the request and render the visible model list.
    fn models_response(&self, headers: &HeaderMap) -> ConsumerHttpResponse {
        let snapshot = match self.ready_snapshot() {
            Ok(snapshot) => snapshot,
            Err(response) => return response,
        };
        let principal = match self.authenticate(&snapshot, headers) {
            Ok(principal) => principal,
            Err(response) => return response,
        };
        self.visible_models_response(&snapshot.resources, &principal)
    }

    /// Render the subscription/AuthPolicy/readiness-filtered model list.
    fn visible_models_response(
        &self,
        resources: &praxis_ai_apis::gateway::ResourceSet,
        principal: &GatewayPrincipal,
    ) -> ConsumerHttpResponse {
        let readiness = self
            .readiness
            .clone()
            .unwrap_or_else(|| Readiness::from_resources(resources));
        let evaluator = AccessEvaluator::new(resources, &self.tenant_id).with_readiness(readiness);

        // Entitlement ignores model readiness: a subscription and AuthPolicy
        // grant is an entitlement even while every granted model is unready.
        // Subscription readiness remains part of the applicable entitlement.
        if evaluator.visible_models_where(principal, |_model| true).is_empty() {
            return forbidden();
        }

        let data = evaluator
            .visible_models(principal)
            .iter()
            .map(model_json)
            .collect::<Vec<_>>();
        json_response(
            StatusCode::OK,
            json!({
                "object": LIST_OBJECT,
                "data": data,
            }),
        )
    }

    /// Authorize and forward one non-streaming Chat Completions request.
    #[expect(
        clippy::too_many_lines,
        reason = "the route is one linear authorization/resolution/exchange pipeline"
    )]
    #[expect(
        clippy::large_stack_frames,
        reason = "the buffered core client future dominates the async state size"
    )]
    async fn chat_response(&self, request: ConsumerHttpRequest) -> ConsumerHttpResponse {
        let snapshot = match self.ready_snapshot() {
            Ok(snapshot) => snapshot,
            Err(response) => return response,
        };
        let principal = match self.authenticate(&snapshot, &request.headers) {
            Ok(principal) => principal,
            Err(response) => return response,
        };
        if request.body.len() > self.request_body_limit {
            return payload_too_large();
        }
        let consumer_secret = extract_credential(&request.headers).unwrap_or_default().to_owned();
        let object = match model_field::parse_object(&request.body) {
            Ok(object) => object,
            Err(ParseError::DuplicateModel) => return invalid_body(model_field::DUPLICATE_MODEL_MESSAGE),
            Err(ParseError::Json(_)) => return invalid_body("request body is not valid JSON"),
            Err(ParseError::NotObject) => return invalid_body("request body must be a JSON object"),
        };
        let Some(requested_model) = object.get("model").and_then(Value::as_str) else {
            return invalid_body("request body must include a string 'model' field");
        };
        let requested_model = requested_model.to_owned();
        if object.get("stream").and_then(Value::as_bool) == Some(true) {
            return streaming_unsupported();
        }

        let readiness = self
            .readiness
            .clone()
            .unwrap_or_else(|| Readiness::from_resources(&snapshot.resources));
        let evaluator = AccessEvaluator::new(&snapshot.resources, &self.tenant_id).with_readiness(readiness);
        let visible = match evaluator.resolve_model(&principal, &requested_model) {
            Ok(visible) => visible,
            Err(error) => return access_error(&error),
        };
        if visible.api_format != "openai" {
            return upstream_unavailable();
        }
        let Some(client) = self.subrequest_client.as_ref() else {
            return upstream_unavailable();
        };
        let Some(model) = snapshot
            .resources
            .models
            .iter()
            .find(|model| model.tenant_id == self.tenant_id && model.id == visible.canonical_model)
        else {
            return upstream_unavailable();
        };
        let Some(upstream) = snapshot
            .resources
            .upstreams
            .iter()
            .find(|upstream| upstream.tenant_id == self.tenant_id && upstream.id == visible.upstream)
        else {
            return upstream_unavailable();
        };
        let credential_ref = model.credential.as_ref().or(upstream.credential.as_ref());
        let credential = match credential_ref {
            Some(reference) => {
                let Some(stored) = snapshot
                    .resources
                    .upstream_credentials
                    .iter()
                    .find(|credential| credential.tenant_id == self.tenant_id && credential.id == *reference)
                else {
                    return upstream_unavailable();
                };
                match outbound_credential(stored) {
                    Ok(credential) => Some(credential),
                    Err(response) => return response,
                }
            },
            None => None,
        };
        let peer = match self.upstream_peer(&upstream.endpoint).await {
            Ok(peer) => peer,
            Err(response) => return response,
        };
        let mut outbound = match outbound_headers(&request.headers, &upstream.endpoint, credential.as_ref()) {
            Ok(headers) => headers,
            Err(response) => return response,
        };
        // The upstream request must never inherit the consumer credential.
        outbound.remove(header::AUTHORIZATION);
        outbound.remove("x-api-key");
        if let Some(credential) = &credential {
            outbound.insert(credential.header_name.clone(), credential.header_value.clone());
        }
        let mut object = object;
        object.insert("model".to_owned(), Value::String(visible.target_model));
        let body = match serde_json::to_vec(&Value::Object(object)) {
            Ok(body) => body,
            Err(_error) => return upstream_unavailable(),
        };
        let outbound_request = SubRequest {
            method: Method::POST,
            uri: http::Uri::from_static(CHAT_COMPLETIONS_PATH),
            headers: outbound,
            body: body.into(),
        };
        let result = Box::pin(client.execute(
            &peer,
            &outbound_request,
            client.max_response_bytes(),
            self.upstream_timeout,
            None,
        ))
        .await;
        match result {
            Ok(response) => upstream_response(
                &response,
                consumer_secret.as_bytes(),
                credential.as_ref().map(|credential| credential.token.as_bytes()),
            ),
            Err(error) => transport_error(&error),
        }
    }

    /// Resolve a resource endpoint into a policy-checked core peer.
    async fn upstream_peer(&self, endpoint: &UpstreamEndpoint) -> Result<PeerSpec, ConsumerHttpResponse> {
        let tls = match endpoint.tls.as_ref() {
            Some(tls) if tls.enabled => Some(cached_tls(tls)?),
            Some(_tls) => None,
            None => None,
        };
        let address: Arc<str> = Arc::from(endpoint_address(&endpoint.host, endpoint.port));
        let upstream = CoreUpstream {
            address,
            authority: None,
            base_path: None,
            connection: Arc::new(ConnectionOptions::default()),
            tls,
        };
        PeerSpec::from_upstream(&upstream, self.allow_private_upstreams)
            .await
            .map_err(|_error| upstream_unavailable())
    }
}

#[async_trait]
impl ServeHttp for ConsumerHttpApp {
    async fn response(&self, http_session: &mut ServerSession) -> Response<Vec<u8>> {
        let request = http_session.req_header();
        let mut consumer_request = ConsumerHttpRequest {
            method: request.method.clone(),
            path: request.uri.path().to_owned(),
            headers: request.headers.clone(),
            body: Vec::new(),
        };
        if consumer_request.method == Method::POST && normalize_path(&consumer_request.path) == CHAT_COMPLETIONS_PATH {
            loop {
                match http_session.read_request_body().await {
                    Ok(Some(chunk)) => {
                        if consumer_request.body.len().saturating_add(chunk.len()) > self.request_body_limit {
                            return into_raw_response(payload_too_large());
                        }
                        consumer_request.body.extend_from_slice(&chunk);
                    },
                    Ok(None) => break,
                    Err(_error) => return into_raw_response(invalid_body("could not read request body")),
                }
            }
        }
        into_raw_response(self.handle(consumer_request).await)
    }
}

/// Resolved upstream credential, marked sensitive in the outbound map.
struct OutboundCredential {
    /// Header carrying the credential.
    header_name: HeaderName,
    /// Complete header value, including any configured prefix.
    header_value: HeaderValue,
    /// Raw token retained for response redaction.
    token: Zeroizing<String>,
}

impl std::fmt::Debug for OutboundCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OutboundCredential")
            .field("header_name", &self.header_name)
            .field("header_value", &"[REDACTED]")
            .field("token", &"[REDACTED]")
            .finish()
    }
}

/// Failure categories for upstream credential resolution.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SecretFailure {
    /// Source shape is invalid.
    InvalidSource,
    /// Environment variable is absent or not Unicode.
    MissingEnvironment,
    /// File could not be read or was not UTF-8.
    UnreadableFile,
    /// Token is empty, oversized, or source name is invalid.
    InvalidToken,
}

/// Resolve a resource `SecretSource` into a bounded raw token.
fn resolve_secret(source: &SecretSource) -> Result<Zeroizing<String>, SecretFailure> {
    let raw = match (&source.env_var, &source.file) {
        (Some(variable), None) => {
            if variable.is_empty() || variable.len() > MAX_SOURCE_LEN {
                return Err(SecretFailure::InvalidSource);
            }
            std::env::var(variable).map_err(|_error| SecretFailure::MissingEnvironment)?
        },
        (None, Some(path)) => {
            if path.is_empty() || path.len() > MAX_SOURCE_LEN {
                return Err(SecretFailure::InvalidSource);
            }
            read_secret_file(path)?
        },
        (Some(_), Some(_)) | (None, None) => return Err(SecretFailure::InvalidSource),
    };
    let token = raw.trim();
    if token.is_empty() || token.len() > MAX_TOKEN_BYTES {
        return Err(SecretFailure::InvalidToken);
    }
    Ok(Zeroizing::new(token.to_owned()))
}

/// Read a mounted secret file with a hard bound and UTF-8 validation.
fn read_secret_file(path: &str) -> Result<String, SecretFailure> {
    use std::io::Read as _;

    let file = std::fs::File::open(path).map_err(|_error| SecretFailure::UnreadableFile)?;
    let mut bytes = Vec::new();
    let limit = u64::try_from(MAX_TOKEN_BYTES).unwrap_or(u64::MAX).saturating_add(1);
    file.take(limit)
        .read_to_end(&mut bytes)
        .map_err(|_error| SecretFailure::UnreadableFile)?;
    if bytes.len() > MAX_TOKEN_BYTES {
        return Err(SecretFailure::InvalidToken);
    }
    String::from_utf8(bytes).map_err(|_error| SecretFailure::UnreadableFile)
}

/// Build the upstream credential header from resource configuration.
#[expect(
    clippy::result_large_err,
    reason = "the error is the complete response; boxing would obscure the caller"
)]
fn outbound_credential(credential: &UpstreamCredential) -> Result<OutboundCredential, ConsumerHttpResponse> {
    let token = resolve_secret(&credential.source).map_err(|_failure| credential_unavailable())?;
    let name = credential.header_name.as_deref().unwrap_or(DEFAULT_CREDENTIAL_HEADER);
    let header_name = HeaderName::from_bytes(name.as_bytes()).map_err(|_error| credential_unavailable())?;
    if header_name == header::HOST
        || header_name == header::CONTENT_LENGTH
        || header_name == header::TRANSFER_ENCODING
        || header_name == header::CONNECTION
    {
        return Err(credential_unavailable());
    }
    let mut value = String::new();
    if let Some(prefix) = &credential.header_prefix {
        value.push_str(prefix);
    }
    value.push_str(token.as_str());
    let mut header_value = HeaderValue::from_str(&value).map_err(|_error| credential_unavailable())?;
    header_value.set_sensitive(true);
    Ok(OutboundCredential {
        header_name,
        header_value,
        token,
    })
}

/// Build a fresh outbound header map. Consumer headers are never forwarded.
#[expect(
    clippy::result_large_err,
    reason = "the error is the complete response; boxing would obscure the caller"
)]
fn outbound_headers(
    inbound: &HeaderMap,
    endpoint: &UpstreamEndpoint,
    credential: Option<&OutboundCredential>,
) -> Result<HeaderMap, ConsumerHttpResponse> {
    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    if let Some(accept) = inbound.get(header::ACCEPT) {
        headers.insert(header::ACCEPT, accept.clone());
    }
    let host = HeaderValue::from_str(&endpoint_address(&endpoint.host, endpoint.port))
        .map_err(|_error| upstream_unavailable())?;
    headers.insert(header::HOST, host);
    if let Some(credential) = credential {
        headers.insert(credential.header_name.clone(), credential.header_value.clone());
    }
    Ok(headers)
}

/// Format `host:port`, bracketing IPv6 literals.
fn endpoint_address(host: &str, port: u16) -> String {
    let bare = host
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or(host);
    if bare.contains(':') {
        format!("[{bare}]:{port}")
    } else {
        format!("{bare}:{port}")
    }
}

/// Convert resource TLS into cached core TLS material.
#[expect(
    clippy::result_large_err,
    reason = "the error is the complete response; boxing would obscure the caller"
)]
fn cached_tls(tls: &UpstreamTls) -> Result<praxis_tls::CachedClusterTls, ConsumerHttpResponse> {
    let config = praxis_tls::ClusterTls {
        sni: tls.server_name.clone(),
        ..praxis_tls::ClusterTls::default()
    };
    config.validate().map_err(|_error| upstream_unavailable())?;
    praxis_tls::CachedClusterTls::try_from_config(&config).map_err(|_error| upstream_unavailable())
}

/// Normalize a trailing slash without accepting arbitrary path variants.
fn normalize_path(path: &str) -> &str {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() { "/" } else { trimmed }
}

/// Extract a consumer key from `Authorization: Bearer` or `x-api-key`.
///
/// The bearer form takes precedence when both headers are present. The
/// credential is borrowed and never logged.
fn extract_credential(headers: &HeaderMap) -> Option<&str> {
    if let Some(value) = headers.get(header::AUTHORIZATION).and_then(|value| value.to_str().ok())
        && let Some((scheme, token)) = value.split_once(' ')
        && scheme.eq_ignore_ascii_case("bearer")
    {
        let token = token.trim();
        if !token.is_empty() {
            return Some(token);
        }
    }
    headers
        .get("x-api-key")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

/// Serialize one visible model in the OpenAI model-object shape.
fn model_json(model: &VisibleModel) -> Value {
    json!({
        "id": model.model_id,
        "object": MODEL_OBJECT,
        "created": UNKNOWN_CREATED,
        "owned_by": DEFAULT_OWNED_BY,
        "ready": true,
    })
}

/// Map an authentication failure to its product status.
fn auth_error(error: &AuthError) -> ConsumerHttpResponse {
    if error.status_code() == StatusCode::FORBIDDEN.as_u16() {
        forbidden()
    } else {
        unauthorized()
    }
}

/// Build a JSON success response with secret-safe headers.
#[expect(
    clippy::needless_pass_by_value,
    reason = "the JSON value is consumed by serialization"
)]
fn json_response(status: StatusCode, value: Value) -> ConsumerHttpResponse {
    let body = serde_json::to_vec(&value).unwrap_or_else(|_error| b"{\"error\":{\"code\":\"internal\"}}".to_vec());
    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    ConsumerHttpResponse { status, headers, body }
}

/// Build a JSON error response.
fn error_response(
    status: StatusCode,
    error_type: &'static str,
    code: &'static str,
    message: &'static str,
) -> ConsumerHttpResponse {
    let mut response = json_response(
        status,
        json!({
            "error": {
                "message": message,
                "type": error_type,
                "param": Value::Null,
                "code": code,
            }
        }),
    );
    if status == StatusCode::UNAUTHORIZED {
        response.headers.insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Bearer realm=\"praxis\""),
        );
    }
    response
}

/// Missing, malformed, unknown, revoked, or expired credential.
fn unauthorized() -> ConsumerHttpResponse {
    error_response(
        StatusCode::UNAUTHORIZED,
        "invalid_request_error",
        "invalid_api_key",
        "missing or invalid API key",
    )
}

/// Authenticated principal with no applicable subscription/AuthPolicy grant.
fn forbidden() -> ConsumerHttpResponse {
    error_response(
        StatusCode::FORBIDDEN,
        "permission_error",
        "no_entitlement",
        "the authenticated principal has no model entitlement",
    )
}

/// Resource store has not published a usable snapshot.
fn unavailable() -> ConsumerHttpResponse {
    error_response(
        StatusCode::SERVICE_UNAVAILABLE,
        "server_error",
        "service_unavailable",
        "the resource service is not ready",
    )
}

/// Unknown route.
fn not_found() -> ConsumerHttpResponse {
    error_response(
        StatusCode::NOT_FOUND,
        "invalid_request_error",
        "not_found",
        "route not found",
    )
}

/// Map model-access denial to a non-enumerating product response.
fn access_error(error: &AccessError) -> ConsumerHttpResponse {
    if error.status_code() == StatusCode::NOT_FOUND.as_u16() {
        error_response(
            StatusCode::NOT_FOUND,
            "invalid_request_error",
            "model_not_found",
            "the requested model is not available",
        )
    } else {
        forbidden()
    }
}

/// Request body exceeded the configured ceiling.
fn payload_too_large() -> ConsumerHttpResponse {
    error_response(
        StatusCode::PAYLOAD_TOO_LARGE,
        "invalid_request_error",
        "request_too_large",
        "request body is too large",
    )
}

/// Streaming is not served by the buffered consumer adapter.
fn streaming_unsupported() -> ConsumerHttpResponse {
    error_response(
        StatusCode::BAD_REQUEST,
        "invalid_request_error",
        "streaming_not_supported",
        "stream=true is not supported on this listener; use stream=false",
    )
}

/// Invalid JSON or model field.
fn invalid_body(message: &'static str) -> ConsumerHttpResponse {
    error_response(
        StatusCode::BAD_REQUEST,
        "invalid_request_error",
        "invalid_request",
        message,
    )
}

/// Selected upstream cannot serve the request.
fn upstream_unavailable() -> ConsumerHttpResponse {
    error_response(
        StatusCode::SERVICE_UNAVAILABLE,
        "server_error",
        "upstream_unavailable",
        "the selected model is temporarily unavailable",
    )
}

/// Upstream credential reference cannot be resolved safely.
fn credential_unavailable() -> ConsumerHttpResponse {
    error_response(
        StatusCode::SERVICE_UNAVAILABLE,
        "server_error",
        "upstream_credential_unavailable",
        "the upstream credential is unavailable",
    )
}

/// Convert an upstream response into the bounded consumer response.
fn upstream_response(
    response: &SubResponse,
    consumer_secret: &[u8],
    credential_token: Option<&[u8]>,
) -> ConsumerHttpResponse {
    let status = StatusCode::from_u16(response.status).unwrap_or(StatusCode::BAD_GATEWAY);
    let mut headers = HeaderMap::new();
    if let Some(content_type) = response.headers.get(header::CONTENT_TYPE) {
        headers.insert(header::CONTENT_TYPE, content_type.clone());
    }
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    let secrets: &[&[u8]] = match credential_token {
        Some(token) => &[consumer_secret, token],
        None => &[consumer_secret],
    };
    ConsumerHttpResponse {
        status,
        headers,
        body: redact_secrets(&response.body, secrets),
    }
}

/// Replace every occurrence of a known secret with a fixed marker.
fn redact_secrets(body: &[u8], secrets: &[&[u8]]) -> Vec<u8> {
    let mut redacted = Vec::with_capacity(body.len());
    let mut position = 0;
    'scan: while let Some(remaining) = body.get(position..) {
        for secret in secrets {
            if !secret.is_empty() && remaining.starts_with(secret) {
                redacted.extend_from_slice(REDACTED);
                position += secret.len();
                continue 'scan;
            }
        }
        let Some(byte) = body.get(position) else {
            break;
        };
        redacted.push(*byte);
        position += 1;
    }
    redacted
}

/// Map transport failures to a generic, secret-safe response.
fn transport_error(error: &SubRequestError) -> ConsumerHttpResponse {
    let (status, code, message, reason) = match error {
        SubRequestError::DeadlineExceeded => (
            StatusCode::GATEWAY_TIMEOUT,
            "upstream_timeout",
            "the upstream did not respond in time",
            "deadline",
        ),
        SubRequestError::ResponseTooLarge { .. } => (
            StatusCode::BAD_GATEWAY,
            "upstream_response_too_large",
            "the upstream response was too large",
            "response_too_large",
        ),
        _ => (
            StatusCode::BAD_GATEWAY,
            "upstream_error",
            "the upstream request failed",
            "transport",
        ),
    };
    tracing::warn!(reason, "consumer chat upstream request failed");
    error_response(status, "server_error", code, message)
}

/// Route exists but the method is not supported.
fn method_not_allowed(allow: &'static str) -> ConsumerHttpResponse {
    let mut response = error_response(
        StatusCode::METHOD_NOT_ALLOWED,
        "invalid_request_error",
        "method_not_allowed",
        "method is not allowed for this consumer route",
    );
    response.headers.insert(header::ALLOW, HeaderValue::from_static(allow));
    response
}

/// Convert a consumer response into the raw Pingora response type.
fn into_raw_response(response: ConsumerHttpResponse) -> Response<Vec<u8>> {
    let mut raw = Response::new(response.body);
    *raw.status_mut() = response.status;
    *raw.headers_mut() = response.headers;
    raw
}
