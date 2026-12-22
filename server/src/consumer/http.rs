// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! HTTP adapter for the authenticated consumer model-list endpoint.
//!
//! The routing and authorization logic is exposed as an ordinary handler so
//! it can be tested without constructing a Pingora session.
//! [`ConsumerHttpApp`] also implements [`ServeHttp`] for the production
//! listener.

use std::sync::Arc;

use async_trait::async_trait;
use http::{HeaderMap, HeaderValue, Method, Response, StatusCode, header};
use pingora_core::{apps::http_app::ServeHttp, protocols::http::ServerSession};
use praxis_ai_apis::gateway::TenantId;
use praxis_ai_filters::gateway_auth::{AccessEvaluator, AuthError, GatewayAuthenticator, Readiness, VisibleModel};
use serde_json::{Value, json};

use crate::{resources::HydrationState, runtime::ResourceRuntime};

/// OpenAI list object type.
const LIST_OBJECT: &str = "list";
/// OpenAI model object type.
const MODEL_OBJECT: &str = "model";
/// Stable owner reported for resource-backed models.
const DEFAULT_OWNED_BY: &str = "praxis";
/// Stable creation timestamp for resource-backed models.
const UNKNOWN_CREATED: u64 = 0;

/// One consumer HTTP request, independent of Pingora.
#[derive(Clone, Debug)]
pub struct ConsumerHttpRequest {
    /// HTTP method.
    pub method: Method,
    /// URL path.
    pub path: String,
    /// Request headers.
    pub headers: HeaderMap,
}

impl ConsumerHttpRequest {
    /// Build a request with no headers.
    #[must_use]
    pub fn new(method: Method, path: impl Into<String>) -> Self {
        Self {
            method,
            path: path.into(),
            headers: HeaderMap::new(),
        }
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
    /// JSON response body.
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

/// Consumer model-list application over the shared resource runtime.
#[derive(Clone, Debug)]
pub struct ConsumerHttpApp {
    /// Shared resource-service slot populated by the hydration service.
    resources: Arc<ResourceRuntime>,
    /// Tenant configured for this gateway instance.
    tenant_id: TenantId,
    /// Optional test/embedding override for runtime readiness.
    readiness: Option<Readiness>,
}

impl ConsumerHttpApp {
    /// Build a consumer application for `tenant_id`.
    #[must_use]
    pub fn new(resources: Arc<ResourceRuntime>, tenant_id: TenantId) -> Self {
        Self {
            resources,
            tenant_id,
            readiness: None,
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

    /// Handle one consumer request.
    pub fn handle(&self, request: ConsumerHttpRequest) -> ConsumerHttpResponse {
        let ConsumerHttpRequest { method, path, headers } = request;
        if normalize_path(&path) != "/v1/models" {
            return not_found();
        }
        if method != Method::GET {
            return method_not_allowed();
        }
        self.models_response(&headers)
    }

    /// Authenticate the request and render the visible model list.
    fn models_response(&self, headers: &HeaderMap) -> ConsumerHttpResponse {
        let Some(service) = self.resources.service() else {
            return unavailable();
        };
        let status = service.status();
        if status.hydration != HydrationState::Ready || status.revision.is_none() {
            return unavailable();
        }
        let Some(snapshot) = service.snapshot() else {
            return unavailable();
        };

        let Some(credential) = extract_credential(headers) else {
            return unauthorized();
        };
        let principal =
            match GatewayAuthenticator::new(self.tenant_id.clone()).authenticate(&snapshot.resources, credential) {
                Ok(principal) => principal,
                Err(error) => return auth_error(&error),
            };
        self.visible_models_response(&snapshot.resources, &principal)
    }

    /// Render the subscription/AuthPolicy/readiness-filtered model list.
    fn visible_models_response(
        &self,
        resources: &praxis_ai_apis::gateway::ResourceSet,
        principal: &praxis_ai_filters::gateway_auth::GatewayPrincipal,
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
}

#[async_trait]
impl ServeHttp for ConsumerHttpApp {
    async fn response(&self, http_session: &mut ServerSession) -> Response<Vec<u8>> {
        let request = http_session.req_header();
        let request = ConsumerHttpRequest {
            method: request.method.clone(),
            path: request.uri.path().to_owned(),
            headers: request.headers.clone(),
        };
        into_raw_response(self.handle(request))
    }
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

/// Route exists but the method is not supported.
fn method_not_allowed() -> ConsumerHttpResponse {
    let mut response = error_response(
        StatusCode::METHOD_NOT_ALLOWED,
        "invalid_request_error",
        "method_not_allowed",
        "method is not allowed for this consumer route",
    );
    response.headers.insert(header::ALLOW, HeaderValue::from_static("GET"));
    response
}

/// Convert a consumer response into the raw Pingora response type.
fn into_raw_response(response: ConsumerHttpResponse) -> Response<Vec<u8>> {
    let mut raw = Response::new(response.body);
    *raw.status_mut() = response.status;
    *raw.headers_mut() = response.headers;
    raw
}
