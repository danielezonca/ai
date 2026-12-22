// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! HTTP adapter for the dedicated AI admin listener.
//!
//! The routing/authentication logic is exposed as an ordinary async handler so
//! it can be tested without constructing a Pingora session. [`AdminHttpApp`]
//! also implements [`ServeHttp`] for the production listener.

use std::{collections::BTreeMap, sync::Arc};

use async_trait::async_trait;
use http::{HeaderMap, Method, Response, StatusCode, header};
use pingora_core::{apps::http_app::ServeHttp, protocols::http::ServerSession};
use praxis_ai_apis::gateway::AdminScope;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use super::{
    DEFAULT_PAGE_LIMIT, MAX_ADMIN_BODY_BYTES, MAX_PAGE_LIMIT,
    service::{AdminError, AdminPrincipal, AdminService, ApiKeyCreateSpec, BootstrapAdminKey, ResourceCollection},
};

/// Shared admin-service slot populated by the hydration background service.
#[derive(Debug, Default)]
pub struct AdminRuntime {
    /// Current admin service, or `None` while the store is opening.
    service: std::sync::RwLock<Option<Arc<AdminService>>>,
}

impl AdminRuntime {
    /// Publish the admin service for request handling.
    pub fn set_service(&self, service: Arc<AdminService>) {
        let mut slot = self.service.write().unwrap_or_else(std::sync::PoisonError::into_inner);
        *slot = Some(service);
    }

    /// Read the current admin service.
    #[must_use]
    pub fn service(&self) -> Option<Arc<AdminService>> {
        self.service
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

/// One admin HTTP request, independent of Pingora.
#[derive(Clone, Debug)]
pub struct AdminHttpRequest {
    /// HTTP method.
    pub method: Method,
    /// URL path.
    pub path: String,
    /// Raw query string, without `?"`.
    pub query: Option<String>,
    /// Request headers.
    pub headers: HeaderMap,
    /// Bounded request body.
    pub body: Vec<u8>,
}

impl AdminHttpRequest {
    /// Build a request with no headers or query.
    #[must_use]
    pub fn new(method: Method, path: impl Into<String>, body: impl Into<Vec<u8>>) -> Self {
        Self {
            method,
            path: path.into(),
            query: None,
            headers: HeaderMap::new(),
            body: body.into(),
        }
    }

    /// Attach a bearer credential.
    #[must_use]
    pub fn with_bearer(mut self, credential: &str) -> Self {
        if let Ok(value) = header::HeaderValue::from_str(&format!("Bearer {credential}")) {
            self.headers.insert(header::AUTHORIZATION, value);
        }
        self
    }

    /// Attach an optimistic revision through `If-Match`.
    #[must_use]
    pub fn with_revision(mut self, revision: u64) -> Self {
        if let Ok(value) = header::HeaderValue::from_str(&format!("\"{revision}\"")) {
            self.headers.insert(header::IF_MATCH, value);
        }
        self
    }

    /// Attach a raw query string.
    #[must_use]
    pub fn with_query(mut self, query: impl Into<String>) -> Self {
        self.query = Some(query.into());
        self
    }
}

/// One admin HTTP response, independent of Pingora.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdminHttpResponse {
    /// HTTP status.
    pub status: StatusCode,
    /// Response headers.
    pub headers: HeaderMap,
    /// JSON response body.
    pub body: Vec<u8>,
}

impl AdminHttpResponse {
    /// Decode the response body as JSON.
    ///
    /// # Errors
    ///
    /// Returns the JSON error when the body is not valid JSON.
    pub fn json(&self) -> Result<Value, serde_json::Error> {
        serde_json::from_slice(&self.body)
    }
}

/// Admin HTTP application with a swappable service handle.
#[derive(Clone, Debug)]
pub struct AdminHttpApp {
    /// Shared admin-service slot.
    runtime: Arc<AdminRuntime>,
    /// Maximum accepted request body size.
    max_body_bytes: usize,
}

impl AdminHttpApp {
    /// Build an admin HTTP application over `runtime`.
    #[must_use]
    pub fn new(runtime: Arc<AdminRuntime>) -> Self {
        Self {
            runtime,
            max_body_bytes: MAX_ADMIN_BODY_BYTES,
        }
    }

    /// Use a smaller body bound for tests.
    #[must_use]
    pub fn with_max_body_bytes(mut self, max_body_bytes: usize) -> Self {
        self.max_body_bytes = max_body_bytes;
        self
    }

    /// Handle one admin request.
    #[expect(
        clippy::too_many_lines,
        clippy::large_stack_frames,
        reason = "route setup and auth share one bounded request path"
    )]
    pub async fn handle(&self, request: AdminHttpRequest) -> AdminHttpResponse {
        let request_id = request_id(&request.headers);
        if request.body.len() > self.max_body_bytes {
            return error_response(StatusCode::PAYLOAD_TOO_LARGE, &AdminError::BodyTooLarge, &request_id);
        }
        let Some(service) = self.runtime.service() else {
            return error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                &AdminError::Unavailable {
                    hydration: crate::resources::HydrationState::Hydrating,
                },
                &request_id,
            );
        };
        let path = request.path.trim_end_matches('/').to_owned();
        let segments = path
            .split('/')
            .filter(|segment| !segment.is_empty())
            .collect::<Vec<_>>();
        if segments.first() != Some(&"admin") || segments.get(1) != Some(&"v1") {
            return error_response(StatusCode::NOT_FOUND, &AdminError::NotFound, &request_id);
        }
        let route = segments.get(2..).unwrap_or_default();
        let action = route_action(&request.method, route);
        let target = route_target(route);

        if route.first() == Some(&"bootstrap") {
            return self
                .handle_bootstrap(&service, &request, route, &request_id, &action, &target)
                .await;
        }
        if route.first() == Some(&"status") {
            return self.handle_status(&service, &request, route, &request_id).await;
        }

        let required_scope = required_scope(&request.method, route);
        let principal = match self
            .authorize(&service, &request, &request_id, &action, &target, required_scope)
            .await
        {
            Ok(principal) => principal,
            Err(response) => return response,
        };
        self.dispatch(&service, &principal, &request, route, &request_id).await
    }

    /// Handle the one-time bootstrap status/initialization routes.
    #[expect(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        clippy::large_stack_frames,
        reason = "bootstrap routing is kept together"
    )]
    async fn handle_bootstrap(
        &self,
        service: &Arc<AdminService>,
        request: &AdminHttpRequest,
        route: &[&str],
        request_id: &str,
        action: &str,
        target: &str,
    ) -> AdminHttpResponse {
        if route.len() != 1 {
            return error_response(StatusCode::NOT_FOUND, &AdminError::NotFound, request_id);
        }
        let Some(credential) = bearer_token(&request.headers) else {
            service
                .audit_denied("anonymous", action, target, "missing_credential", request_id)
                .await;
            return error_response(StatusCode::UNAUTHORIZED, &AdminError::Unauthorized, request_id);
        };
        match request.method {
            Method::GET => match service.bootstrap_status(credential).await {
                Ok(value) => json_response(StatusCode::OK, value, request_id),
                Err(error) => {
                    self.audit_failure(service, "bootstrap", action, target, &error, request_id)
                        .await;
                    error_for(error, request_id)
                },
            },
            Method::POST => {
                let spec: BootstrapSpec = match parse_optional_json(&request.body) {
                    Ok(spec) => spec,
                    Err(error) => return error_for(error, request_id),
                };
                let client_key = match (spec.key_id, spec.key_hash) {
                    (Some(key_id), Some(key_hash)) => match BootstrapAdminKey::new(key_id, key_hash) {
                        Ok(key) => Some(key),
                        Err(error) => return error_for(error, request_id),
                    },
                    (None, None) => None,
                    _ => {
                        return error_for(
                            invalid_query("key_pair", "key_id and key_hash must be supplied together"),
                            request_id,
                        );
                    },
                };
                let expected = match expected_revision(&request.headers) {
                    Ok(expected) => expected,
                    Err(error) => return error_for(error, request_id),
                };
                match service
                    .bootstrap_with_client_key(credential, request_id, spec.name, client_key, expected)
                    .await
                {
                    Ok(result) => {
                        let mut body = json!({
                            "revision": result.revision,
                            "admin_key": result.metadata,
                        });
                        if let Some(plaintext) = result.plaintext
                            && let Some(object) = body.as_object_mut()
                        {
                            object.insert("plaintext".to_owned(), json!(plaintext));
                        }
                        json_response(StatusCode::OK, body, request_id)
                    },
                    Err(error) => {
                        if !matches!(error, AdminError::AlreadyExists | AdminError::BootstrapKeyConflict) {
                            self.audit_failure(service, "bootstrap", action, target, &error, request_id)
                                .await;
                        }
                        error_for(error, request_id)
                    },
                }
            },
            _ => method_not_allowed(request_id, "GET, POST"),
        }
    }

    /// Handle the aggregate status route without writing audit events.
    async fn handle_status(
        &self,
        service: &Arc<AdminService>,
        request: &AdminHttpRequest,
        route: &[&str],
        request_id: &str,
    ) -> AdminHttpResponse {
        if route != ["status"] {
            return error_response(StatusCode::NOT_FOUND, &AdminError::NotFound, request_id);
        }
        if request.method != Method::GET {
            return method_not_allowed(request_id, "GET");
        }
        let Some(credential) = bearer_token(&request.headers) else {
            return error_response(StatusCode::UNAUTHORIZED, &AdminError::Unauthorized, request_id);
        };
        if let Err(error) = service.authorize_status(credential).await {
            return error_for(error, request_id);
        }
        match service.status_snapshot().await {
            Ok(value) => json_response(StatusCode::OK, value, request_id),
            Err(error) => error_for(error, request_id),
        }
    }

    /// Authenticate and authorize one request.
    #[expect(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "authorization inputs mirror the request context"
    )]
    async fn authorize(
        &self,
        service: &Arc<AdminService>,
        request: &AdminHttpRequest,
        request_id: &str,
        action: &str,
        target: &str,
        required_scope: Option<AdminScope>,
    ) -> Result<AdminPrincipal, AdminHttpResponse> {
        let Some(credential) = bearer_token(&request.headers) else {
            service
                .audit_denied("anonymous", action, target, "missing_credential", request_id)
                .await;
            return Err(error_response(
                StatusCode::UNAUTHORIZED,
                &AdminError::Unauthorized,
                request_id,
            ));
        };
        let principal = match service.authenticate(credential).await {
            Ok(principal) => principal,
            Err(AdminError::StoreUnavailable) => {
                return Err(error_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    &AdminError::StoreUnavailable,
                    request_id,
                ));
            },
            Err(_error) => {
                service
                    .audit_denied("anonymous", action, target, "invalid_credential", request_id)
                    .await;
                return Err(error_response(
                    StatusCode::UNAUTHORIZED,
                    &AdminError::Unauthorized,
                    request_id,
                ));
            },
        };
        if let Some(required) = required_scope
            && !principal.has_scope(required)
        {
            service
                .audit_denied(&principal.actor(), action, target, "missing_scope", request_id)
                .await;
            return Err(error_response(
                StatusCode::FORBIDDEN,
                &AdminError::Forbidden { required },
                request_id,
            ));
        }
        Ok(principal)
    }

    /// Dispatch an authenticated route.
    #[expect(
        clippy::too_many_arguments,
        clippy::large_stack_frames,
        reason = "the authenticated route table receives the request context"
    )]
    async fn dispatch(
        &self,
        service: &Arc<AdminService>,
        principal: &AdminPrincipal,
        request: &AdminHttpRequest,
        route: &[&str],
        request_id: &str,
    ) -> AdminHttpResponse {
        if let Some(collection) = route
            .first()
            .and_then(|segment| ResourceCollection::from_segment(segment))
        {
            return self
                .dispatch_resource(service, principal, request, route, collection, request_id)
                .await;
        }
        match route.first().copied() {
            Some("admin-keys") => {
                self.dispatch_admin_keys(service, principal, request, route, request_id)
                    .await
            },
            Some("api-keys") => {
                self.dispatch_api_keys(service, principal, request, route, request_id)
                    .await
            },
            Some("audit") => self.dispatch_audit(service, request, route, request_id).await,
            _ => error_response(StatusCode::NOT_FOUND, &AdminError::NotFound, request_id),
        }
    }

    /// Dispatch resource CRUD routes.
    #[expect(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        clippy::large_stack_frames,
        reason = "resource CRUD routes share one match"
    )]
    async fn dispatch_resource(
        &self,
        service: &Arc<AdminService>,
        principal: &AdminPrincipal,
        request: &AdminHttpRequest,
        route: &[&str],
        collection: ResourceCollection,
        request_id: &str,
    ) -> AdminHttpResponse {
        match route {
            [_collection] if request.method == Method::GET => {
                let query = match parse_query(request.query.as_deref()) {
                    Ok(query) => query,
                    Err(error) => return error_for(error, request_id),
                };
                match service
                    .list_resources(collection, query.limit, query.cursor.as_deref())
                    .await
                {
                    Ok(page) => json_response(
                        StatusCode::OK,
                        json!({
                            "revision": page.revision,
                            "items": page.items,
                            "next_cursor": page.next_cursor,
                        }),
                        request_id,
                    ),
                    Err(error) => error_for(error, request_id),
                }
            },
            [_collection] if request.method == Method::POST => {
                let body = match parse_json_value(&request.body) {
                    Ok(body) => body,
                    Err(error) => return error_for(error, request_id),
                };
                let expected = match expected_revision(&request.headers) {
                    Ok(expected) => expected,
                    Err(error) => return error_for(error, request_id),
                };
                match service
                    .create_resource(principal, request_id, collection, body, expected)
                    .await
                {
                    Ok(view) => json_response(
                        StatusCode::CREATED,
                        json!({"revision": view.revision, "resource": view.resource}),
                        request_id,
                    ),
                    Err(error) => {
                        self.audit_failure(
                            service,
                            &principal.actor(),
                            &format!("{}.create", collection.action()),
                            &format!("{}/", collection.segment()),
                            &error,
                            request_id,
                        )
                        .await;
                        error_for(error, request_id)
                    },
                }
            },
            [_collection, namespace, name @ ..] if !name.is_empty() => {
                let name = name.join("/");
                match request.method {
                    Method::GET => match service.get_resource(collection, namespace, &name).await {
                        Ok(view) => json_response(
                            StatusCode::OK,
                            json!({"revision": view.revision, "resource": view.resource}),
                            request_id,
                        ),
                        Err(error) => error_for(error, request_id),
                    },
                    Method::PUT => {
                        let expected = match required_revision(&request.headers) {
                            Ok(expected) => expected,
                            Err(error) => return error_for(error, request_id),
                        };
                        let body = match parse_json_value(&request.body) {
                            Ok(body) => body,
                            Err(error) => return error_for(error, request_id),
                        };
                        match service
                            .update_resource(principal, request_id, collection, namespace, &name, body, expected)
                            .await
                        {
                            Ok(view) => json_response(
                                StatusCode::OK,
                                json!({"revision": view.revision, "resource": view.resource}),
                                request_id,
                            ),
                            Err(error) => {
                                self.audit_failure(
                                    service,
                                    &principal.actor(),
                                    &format!("{}.update", collection.action()),
                                    &format!("{}/{namespace}/{name}", collection.segment()),
                                    &error,
                                    request_id,
                                )
                                .await;
                                error_for(error, request_id)
                            },
                        }
                    },
                    Method::DELETE => {
                        let expected = match required_revision(&request.headers) {
                            Ok(expected) => expected,
                            Err(error) => return error_for(error, request_id),
                        };
                        match service
                            .delete_resource(principal, request_id, collection, namespace, &name, expected)
                            .await
                        {
                            Ok(revision) => json_response(
                                StatusCode::OK,
                                json!({"revision": revision, "deleted": true}),
                                request_id,
                            ),
                            Err(error) => {
                                self.audit_failure(
                                    service,
                                    &principal.actor(),
                                    &format!("{}.delete", collection.action()),
                                    &format!("{}/{namespace}/{name}", collection.segment()),
                                    &error,
                                    request_id,
                                )
                                .await;
                                error_for(error, request_id)
                            },
                        }
                    },
                    _ => method_not_allowed(request_id, "GET, PUT, DELETE"),
                }
            },
            _ => error_response(StatusCode::NOT_FOUND, &AdminError::NotFound, request_id),
        }
    }

    /// Dispatch administrator-key routes.
    #[expect(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        clippy::large_stack_frames,
        reason = "admin-key routes share one match"
    )]
    async fn dispatch_admin_keys(
        &self,
        service: &Arc<AdminService>,
        principal: &AdminPrincipal,
        request: &AdminHttpRequest,
        route: &[&str],
        request_id: &str,
    ) -> AdminHttpResponse {
        match route {
            ["admin-keys"] if request.method == Method::GET => match service.list_admin_keys().await {
                Ok((keys, revision)) => {
                    json_response(StatusCode::OK, json!({"revision": revision, "items": keys}), request_id)
                },
                Err(error) => error_for(error, request_id),
            },
            ["admin-keys"] if request.method == Method::POST => {
                let spec: AdminKeyCreateSpec = match parse_json(&request.body) {
                    Ok(spec) => spec,
                    Err(error) => return error_for(error, request_id),
                };
                let scopes = if spec.scopes.is_empty() {
                    vec![AdminScope::ResourcesRead]
                } else {
                    spec.scopes
                };
                let expected = match expected_revision(&request.headers) {
                    Ok(expected) => expected,
                    Err(error) => return error_for(error, request_id),
                };
                match service
                    .create_admin_key(principal, request_id, spec.name, scopes, expected, spec.expires_at)
                    .await
                {
                    Ok(created) => json_response(
                        StatusCode::CREATED,
                        json!({
                            "revision": created.revision,
                            "admin_key": created.metadata,
                            "plaintext": created.plaintext,
                        }),
                        request_id,
                    ),
                    Err(error) => {
                        self.audit_failure(
                            service,
                            &principal.actor(),
                            "admin_key.create",
                            "admin-key/",
                            &error,
                            request_id,
                        )
                        .await;
                        error_for(error, request_id)
                    },
                }
            },
            ["admin-keys", key_id, "revoke"] if request.method == Method::POST => {
                let expected = match required_revision(&request.headers) {
                    Ok(expected) => expected,
                    Err(error) => return error_for(error, request_id),
                };
                match service.revoke_admin_key(principal, request_id, key_id, expected).await {
                    Ok(revision) => json_response(
                        StatusCode::OK,
                        json!({"revision": revision, "revoked": true}),
                        request_id,
                    ),
                    Err(error) => {
                        self.audit_failure(
                            service,
                            &principal.actor(),
                            "admin_key.revoke",
                            &format!("admin-key/{key_id}"),
                            &error,
                            request_id,
                        )
                        .await;
                        error_for(error, request_id)
                    },
                }
            },
            ["admin-keys", key_id] if request.method == Method::DELETE => {
                let expected = match required_revision(&request.headers) {
                    Ok(expected) => expected,
                    Err(error) => return error_for(error, request_id),
                };
                match service.revoke_admin_key(principal, request_id, key_id, expected).await {
                    Ok(revision) => json_response(
                        StatusCode::OK,
                        json!({"revision": revision, "revoked": true}),
                        request_id,
                    ),
                    Err(error) => {
                        self.audit_failure(
                            service,
                            &principal.actor(),
                            "admin_key.revoke",
                            &format!("admin-key/{key_id}"),
                            &error,
                            request_id,
                        )
                        .await;
                        error_for(error, request_id)
                    },
                }
            },
            ["admin-keys"] => method_not_allowed(request_id, "GET, POST"),
            ["admin-keys", _key_id] => method_not_allowed(request_id, "DELETE"),
            ["admin-keys", _key_id, "revoke"] => method_not_allowed(request_id, "POST"),
            _ => error_response(StatusCode::NOT_FOUND, &AdminError::NotFound, request_id),
        }
    }

    /// Dispatch consumer API-key routes.
    #[expect(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        clippy::large_stack_frames,
        clippy::cognitive_complexity,
        reason = "API-key routes share one match"
    )]
    async fn dispatch_api_keys(
        &self,
        service: &Arc<AdminService>,
        principal: &AdminPrincipal,
        request: &AdminHttpRequest,
        route: &[&str],
        request_id: &str,
    ) -> AdminHttpResponse {
        match route {
            ["api-keys"] if request.method == Method::GET => {
                let query = match parse_query(request.query.as_deref()) {
                    Ok(query) => query,
                    Err(error) => return error_for(error, request_id),
                };
                match service.list_api_keys(query.limit, query.cursor.as_deref()).await {
                    Ok(page) => json_response(
                        StatusCode::OK,
                        json!({
                            "revision": page.revision,
                            "items": page.items,
                            "next_cursor": page.next_cursor,
                        }),
                        request_id,
                    ),
                    Err(error) => error_for(error, request_id),
                }
            },
            ["api-keys"] if request.method == Method::POST => {
                let spec: ApiKeyCreateSpec = match parse_json(&request.body) {
                    Ok(spec) => spec,
                    Err(error) => return error_for(error, request_id),
                };
                let expected = match expected_revision(&request.headers) {
                    Ok(expected) => expected,
                    Err(error) => return error_for(error, request_id),
                };
                match service.create_api_key(principal, request_id, spec, expected).await {
                    Ok(created) => json_response(
                        StatusCode::CREATED,
                        json!({
                            "revision": created.revision,
                            "api_key": created.metadata,
                            "plaintext": created.plaintext,
                        }),
                        request_id,
                    ),
                    Err(error) => {
                        self.audit_failure(
                            service,
                            &principal.actor(),
                            "api_key.create",
                            "api-key/",
                            &error,
                            request_id,
                        )
                        .await;
                        error_for(error, request_id)
                    },
                }
            },
            ["api-keys", "validate"] if request.method == Method::POST => {
                let spec: ApiKeyValidateSpec = match parse_json(&request.body) {
                    Ok(spec) => spec,
                    Err(error) => return error_for(error, request_id),
                };
                match service.validate_api_key(&spec.key).await {
                    Ok(validation) => json_response(
                        StatusCode::OK,
                        json!({
                            "valid": validation.valid,
                            "reason": validation.reason,
                            "api_key": validation.api_key,
                            "revision": validation.revision,
                        }),
                        request_id,
                    ),
                    Err(error) => error_for(error, request_id),
                }
            },
            ["api-keys", key_id, "revoke"] if request.method == Method::POST => {
                let expected = match required_revision(&request.headers) {
                    Ok(expected) => expected,
                    Err(error) => return error_for(error, request_id),
                };
                match service.revoke_api_key(principal, request_id, key_id, expected).await {
                    Ok(revision) => json_response(
                        StatusCode::OK,
                        json!({"revision": revision, "revoked": true}),
                        request_id,
                    ),
                    Err(error) => {
                        self.audit_failure(
                            service,
                            &principal.actor(),
                            "api_key.revoke",
                            &format!("api-key/{key_id}"),
                            &error,
                            request_id,
                        )
                        .await;
                        error_for(error, request_id)
                    },
                }
            },
            ["api-keys", key_id] if request.method == Method::GET => match service.get_api_key(key_id).await {
                Ok(view) => json_response(
                    StatusCode::OK,
                    json!({"revision": view.revision, "api_key": view.resource}),
                    request_id,
                ),
                Err(error) => error_for(error, request_id),
            },
            ["api-keys", key_id] if request.method == Method::DELETE => {
                let expected = match required_revision(&request.headers) {
                    Ok(expected) => expected,
                    Err(error) => return error_for(error, request_id),
                };
                match service.revoke_api_key(principal, request_id, key_id, expected).await {
                    Ok(revision) => json_response(
                        StatusCode::OK,
                        json!({"revision": revision, "revoked": true}),
                        request_id,
                    ),
                    Err(error) => {
                        self.audit_failure(
                            service,
                            &principal.actor(),
                            "api_key.revoke",
                            &format!("api-key/{key_id}"),
                            &error,
                            request_id,
                        )
                        .await;
                        error_for(error, request_id)
                    },
                }
            },
            ["api-keys"] => method_not_allowed(request_id, "GET, POST"),
            ["api-keys", "validate"] => method_not_allowed(request_id, "POST"),
            ["api-keys", _key_id] => method_not_allowed(request_id, "GET, DELETE"),
            ["api-keys", _key_id, "revoke"] => method_not_allowed(request_id, "POST"),
            _ => error_response(StatusCode::NOT_FOUND, &AdminError::NotFound, request_id),
        }
    }

    /// Dispatch audit read routes.
    async fn dispatch_audit(
        &self,
        service: &Arc<AdminService>,
        request: &AdminHttpRequest,
        route: &[&str],
        request_id: &str,
    ) -> AdminHttpResponse {
        if route != ["audit"] {
            return error_response(StatusCode::NOT_FOUND, &AdminError::NotFound, request_id);
        }
        if request.method != Method::GET {
            return method_not_allowed(request_id, "GET");
        }
        let query = match parse_query(request.query.as_deref()) {
            Ok(query) => query,
            Err(error) => return error_for(error, request_id),
        };
        match service
            .list_audit(
                query.limit,
                query.cursor.as_deref(),
                query.actor.as_deref(),
                query.action.as_deref(),
                query.target.as_deref(),
            )
            .await
        {
            Ok((items, revision, next_cursor)) => json_response(
                StatusCode::OK,
                json!({"revision": revision, "items": items, "next_cursor": next_cursor}),
                request_id,
            ),
            Err(error) => error_for(error, request_id),
        }
    }

    /// Record a failed mutation without changing the response.
    #[expect(
        clippy::too_many_arguments,
        reason = "deny auditing mirrors the durable event fields"
    )]
    async fn audit_failure(
        &self,
        service: &Arc<AdminService>,
        actor: &str,
        action: &str,
        target: &str,
        error: &AdminError,
        request_id: &str,
    ) {
        if matches!(
            error,
            AdminError::Unavailable { .. } | AdminError::StoreUnavailable | AdminError::PublicationFailed
        ) {
            return;
        }
        service
            .audit_denied(actor, action, target, error.code(), request_id)
            .await;
    }
}

#[async_trait]
impl ServeHttp for AdminHttpApp {
    #[expect(
        clippy::too_many_lines,
        reason = "bounded body reading and response conversion share the adapter"
    )]
    async fn response(&self, http_session: &mut ServerSession) -> Response<Vec<u8>> {
        let request = http_session.req_header();
        let method = request.method.clone();
        let path = request.uri.path().to_owned();
        let query = request.uri.query().map(str::to_owned);
        let headers = request.headers.clone();
        let mut body = Vec::new();
        let mut too_large = false;
        loop {
            match http_session.read_request_body().await {
                Ok(Some(chunk)) => {
                    if body.len().saturating_add(chunk.len()) > self.max_body_bytes {
                        too_large = true;
                        break;
                    }
                    body.extend_from_slice(&chunk);
                },
                Ok(None) => break,
                Err(_error) => {
                    return raw_response(
                        StatusCode::BAD_REQUEST,
                        br#"{"error":{"code":"invalid_body","message":"request body could not be read"}}"#,
                    );
                },
            }
        }
        if too_large {
            let _drained = http_session.drain_request_body().await;
            let request_id = request_id(&headers);
            return into_raw_response(error_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                &AdminError::BodyTooLarge,
                &request_id,
            ));
        }
        let response = self
            .handle(AdminHttpRequest {
                method,
                path,
                query,
                headers,
                body,
            })
            .await;
        into_raw_response(response)
    }
}

/// Bootstrap request body.
#[derive(Clone, Debug, Default, Eq, PartialEq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct BootstrapSpec {
    /// Optional label for the first admin key.
    #[serde(default)]
    name: Option<String>,
    /// Optional public id for a client-generated admin key.
    #[serde(default)]
    key_id: Option<String>,
    /// Optional verifier for a client-generated admin key.
    #[serde(default)]
    key_hash: Option<String>,
}

/// Admin-key creation request body.
#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct AdminKeyCreateSpec {
    /// Human-readable key label.
    name: String,
    /// Scopes to grant; defaults to read-only resource access.
    #[serde(default)]
    scopes: Vec<AdminScope>,
    /// Optional RFC 3339 expiry timestamp.
    #[serde(default)]
    expires_at: Option<String>,
}

/// API-key validation request body.
#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ApiKeyValidateSpec {
    /// Plaintext consumer key to validate.
    #[serde(alias = "plaintext")]
    key: String,
}

/// Parsed bounded list query.
#[derive(Clone, Debug, Eq, PartialEq)]
struct ListQuery {
    /// Page size.
    limit: usize,
    /// Opaque cursor.
    cursor: Option<String>,
    /// Audit actor filter.
    actor: Option<String>,
    /// Audit action filter.
    action: Option<String>,
    /// Audit target filter.
    target: Option<String>,
}

/// Determine the scope required by a route and method.
fn required_scope(method: &Method, route: &[&str]) -> Option<AdminScope> {
    match route.first().copied() {
        Some("admin-keys") => Some(AdminScope::AdminKeys),
        Some("audit") => Some(AdminScope::AuditRead),
        Some("api-keys") => Some(if method == Method::GET || route.get(1) == Some(&"validate") {
            AdminScope::ResourcesRead
        } else {
            AdminScope::ResourcesWrite
        }),
        Some("upstreams" | "upstream-credentials" | "auth-policies" | "models" | "subscriptions") => {
            Some(if method == Method::GET {
                AdminScope::ResourcesRead
            } else {
                AdminScope::ResourcesWrite
            })
        },
        _ => None,
    }
}

/// Stable action label for audit records.
fn route_action(method: &Method, route: &[&str]) -> String {
    let prefix = route.first().copied().unwrap_or("unknown");
    let suffix = match *method {
        Method::GET => "read",
        Method::POST => "create",
        Method::PUT => "update",
        Method::DELETE => "delete",
        _ => "other",
    };
    format!("{prefix}.{suffix}")
}

/// Stable, bounded audit target for a route.
fn route_target(route: &[&str]) -> String {
    let target = route.join("/");
    if target.chars().count() > 512 {
        return target.chars().take(512).collect();
    }
    target
}

/// Parse a bounded query string.
#[expect(clippy::too_many_lines, reason = "bounded query parsing stays explicit")]
fn parse_query(query: Option<&str>) -> Result<ListQuery, AdminError> {
    let mut values = BTreeMap::new();
    if let Some(query) = query {
        if query.len() > 4096 {
            return Err(invalid_query("query", "query string is too long"));
        }
        for pair in query.split('&').filter(|pair| !pair.is_empty()) {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            let name = percent_decode(name)?;
            let value = percent_decode(value)?;
            if name.len() > 64 || value.len() > 512 {
                return Err(invalid_query("query", "query parameter is too long"));
            }
            values.insert(name, value);
        }
    }
    let limit = match values.get("limit") {
        Some(value) => value
            .parse::<usize>()
            .map_err(|_error| invalid_query("limit", "limit must be an integer"))?,
        None => DEFAULT_PAGE_LIMIT,
    };
    if limit == 0 || limit > MAX_PAGE_LIMIT {
        return Err(invalid_query("limit", "limit is outside the allowed range"));
    }
    Ok(ListQuery {
        limit,
        cursor: values.get("cursor").cloned(),
        actor: values.get("actor").cloned(),
        action: values.get("action").cloned(),
        target: values.get("target").cloned(),
    })
}

/// Percent-decode one query component.
fn percent_decode(value: &str) -> Result<String, AdminError> {
    let value = value.replace('+', " ");
    percent_encoding::percent_decode_str(&value)
        .decode_utf8()
        .map(std::borrow::Cow::into_owned)
        .map_err(|_error| invalid_query("query", "query is not valid UTF-8"))
}

/// Parse JSON with location-only diagnostics.
fn parse_json<T: DeserializeOwned>(body: &[u8]) -> Result<T, AdminError> {
    serde_json::from_slice(body).map_err(|error| AdminError::Invalid {
        code: "invalid_json",
        message: format!("invalid JSON at line {} column {}", error.line(), error.column()),
    })
}

/// Parse an optional JSON body, treating an empty body as the default value.
fn parse_optional_json<T: DeserializeOwned + Default>(body: &[u8]) -> Result<T, AdminError> {
    if body.is_empty() {
        return Ok(T::default());
    }
    parse_json(body)
}

/// Parse a resource JSON document.
fn parse_json_value(body: &[u8]) -> Result<Value, AdminError> {
    parse_json(body)
}

/// Extract an optional optimistic revision from `If-Match`.
fn expected_revision(headers: &HeaderMap) -> Result<Option<u64>, AdminError> {
    let Some(value) = headers.get(header::IF_MATCH) else {
        return Ok(None);
    };
    let value = value
        .to_str()
        .map_err(|_error| invalid_query("if_match", "If-Match must be a revision"))?;
    let value = value.trim().trim_start_matches("W/").trim_matches('"');
    if value == "*" {
        return Err(invalid_query("if_match", "If-Match must be one revision"));
    }
    value
        .parse::<u64>()
        .map(Some)
        .map_err(|_error| invalid_query("if_match", "If-Match must be a revision"))
}

/// Require an optimistic revision for a mutation.
fn required_revision(headers: &HeaderMap) -> Result<u64, AdminError> {
    expected_revision(headers)?.ok_or(AdminError::RevisionRequired)
}

/// Extract a bearer credential without retaining it in logs.
fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    scheme
        .eq_ignore_ascii_case("bearer")
        .then_some(token.trim())
        .filter(|token| !token.is_empty())
}

/// Read a bounded request id from headers or generate one.
fn request_id(headers: &HeaderMap) -> String {
    headers
        .get("x-request-id")
        .and_then(|value| value.to_str().ok())
        .filter(|value| {
            !value.is_empty()
                && value.len() <= 128
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        })
        .map_or_else(
            || {
                format!(
                    "req-{}",
                    super::crypto::generate_key_id().unwrap_or_else(|_error| "unknown".to_owned())
                )
            },
            str::to_owned,
        )
}

/// Build a JSON success response with secret-safe headers.
#[expect(
    clippy::needless_pass_by_value,
    reason = "the JSON value is consumed by serialization"
)]
fn json_response(status: StatusCode, value: Value, request_id: &str) -> AdminHttpResponse {
    let body = serde_json::to_vec(&value).unwrap_or_else(|_error| b"{\"error\":{\"code\":\"internal\"}}".to_vec());
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/json"),
    );
    headers.insert(header::CACHE_CONTROL, header::HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        header::HeaderValue::from_static("nosniff"),
    );
    if let Ok(value) = header::HeaderValue::from_str(request_id) {
        headers.insert("x-request-id", value);
    }
    AdminHttpResponse { status, headers, body }
}

/// Build a JSON error response.
fn error_response(status: StatusCode, error: &AdminError, request_id: &str) -> AdminHttpResponse {
    let mut response = json_response(
        status,
        json!({
            "error": {
                "code": error.code(),
                "message": error.message(),
                "request_id": request_id,
            }
        }),
        request_id,
    );
    if status == StatusCode::UNAUTHORIZED {
        response.headers.insert(
            header::WWW_AUTHENTICATE,
            header::HeaderValue::from_static("Bearer realm=\"praxis-admin\""),
        );
    }
    response
}

/// Map an [`AdminError`] to its HTTP status.
#[expect(clippy::needless_pass_by_value, reason = "the error is consumed into the response")]
fn error_for(error: AdminError, request_id: &str) -> AdminHttpResponse {
    let status = match error {
        AdminError::Unauthorized | AdminError::BootstrapInvalid => StatusCode::UNAUTHORIZED,
        AdminError::Forbidden { .. } => StatusCode::FORBIDDEN,
        AdminError::NotFound => StatusCode::NOT_FOUND,
        AdminError::AlreadyExists
        | AdminError::AlreadyBootstrapped
        | AdminError::BootstrapKeyConflict
        | AdminError::RevisionConflict { .. } => StatusCode::CONFLICT,
        AdminError::RevisionRequired => StatusCode::PRECONDITION_REQUIRED,
        AdminError::BodyTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
        AdminError::Unavailable { .. } | AdminError::StoreUnavailable | AdminError::PublicationFailed => {
            StatusCode::SERVICE_UNAVAILABLE
        },
        AdminError::Invalid { .. } => StatusCode::BAD_REQUEST,
        AdminError::Internal => StatusCode::INTERNAL_SERVER_ERROR,
    };
    error_response(status, &error, request_id)
}

/// Build a 405 response.
fn method_not_allowed(request_id: &str, allow: &'static str) -> AdminHttpResponse {
    let mut response = error_response(
        StatusCode::METHOD_NOT_ALLOWED,
        &AdminError::Invalid {
            code: "method_not_allowed",
            message: "method is not allowed for this admin route".to_owned(),
        },
        request_id,
    );
    if let Ok(value) = header::HeaderValue::from_str(allow) {
        response.headers.insert(header::ALLOW, value);
    }
    response
}

/// Build an invalid-query error.
fn invalid_query(code: &'static str, message: impl Into<String>) -> AdminError {
    AdminError::Invalid {
        code,
        message: message.into(),
    }
}

/// Convert an admin response into the raw Pingora response type.
fn into_raw_response(response: AdminHttpResponse) -> Response<Vec<u8>> {
    let mut raw = Response::new(response.body);
    *raw.status_mut() = response.status;
    *raw.headers_mut() = response.headers;
    raw
}

/// Build a response for errors that happen before the admin app is available.
fn raw_response(status: StatusCode, body: &'static [u8]) -> Response<Vec<u8>> {
    let mut response = Response::new(body.to_vec());
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/json"),
    );
    response
}
#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::too_many_lines,
    clippy::unwrap_used,
    reason = "tests"
)]
mod tests {
    use std::sync::Arc;

    use http::{Method, StatusCode};
    use praxis_ai_apis::gateway::{AdminKeyStatus, AdminScope, AdminState, InstanceId, ResourceSet, TenantId};
    use praxis_ai_store::{InMemoryResourceStore, ResourceStore};
    use serde_json::{Value, json};

    use super::*;
    use crate::resources::{ResourceService, ResourceServiceConfig, bootstrap_records, resource_set_from_payload};

    const TENANT: &str = "tenant-a";
    const INSTANCE: &str = "gateway-a";
    const BOOTSTRAP: &str = "http-test-bootstrap-credential";

    fn tenant() -> TenantId {
        TenantId::new(TENANT)
    }

    fn instance() -> InstanceId {
        InstanceId::new(INSTANCE)
    }

    fn config() -> ResourceServiceConfig {
        ResourceServiceConfig::new("sqlite://unused", tenant(), instance())
    }

    async fn app() -> (AdminHttpApp, Arc<AdminRuntime>, Arc<dyn ResourceStore>) {
        let resources = ResourceSet::new(tenant(), instance());
        let mut admin_state = AdminState::new(
            tenant(),
            instance(),
            super::super::crypto::hash_bootstrap_credential(BOOTSTRAP),
            "2026-01-01T00:00:00Z",
        );
        admin_state.revision = 1;
        let records = bootstrap_records(&resources, &admin_state).expect("records");
        let store = Arc::new(InMemoryResourceStore::new());
        store.bootstrap(&records).await.expect("bootstrap store");
        let store_trait: Arc<dyn ResourceStore> = store;
        let service = Arc::new(
            ResourceService::open_with_stores(config(), Arc::clone(&store_trait), Arc::clone(&store_trait))
                .await
                .expect("hydrate"),
        );
        let admin = Arc::new(AdminService::new(
            service,
            Arc::clone(&store_trait),
            tenant(),
            instance(),
        ));
        let runtime = Arc::new(AdminRuntime::default());
        runtime.set_service(admin);
        (AdminHttpApp::new(Arc::clone(&runtime)), runtime, store_trait)
    }

    fn json_body(response: &AdminHttpResponse) -> Value {
        response.json().expect("json response")
    }

    async fn bootstrap_key(app: &AdminHttpApp) -> String {
        let response = app
            .handle(
                AdminHttpRequest::new(Method::POST, "/admin/v1/bootstrap", br#"{"name":"root"}"#.to_vec())
                    .with_bearer(BOOTSTRAP),
            )
            .await;
        assert_eq!(
            response.status,
            StatusCode::OK,
            "{}",
            String::from_utf8_lossy(&response.body)
        );
        let body = json_body(&response);
        let plaintext = body["plaintext"].as_str().expect("plaintext").to_owned();
        assert!(plaintext.starts_with("padmin-"));
        assert_eq!(body["admin_key"]["name"], "root");
        assert_eq!(body["admin_key"]["scopes"], json!(AdminScope::all()));
        plaintext
    }

    fn upstream(id: &str) -> Value {
        json!({
            "id": id,
            "tenant_id": TENANT,
            "endpoint": {"host": "127.0.0.1", "port": 8080}
        })
    }

    #[tokio::test]
    async fn http_bootstrap_auth_crud_and_secret_redaction() {
        let (app, _runtime, store) = app().await;

        let missing = app
            .handle(AdminHttpRequest::new(Method::GET, "/admin/v1/upstreams", Vec::new()))
            .await;
        assert_eq!(missing.status, StatusCode::UNAUTHORIZED);
        assert_eq!(json_body(&missing)["error"]["code"], "unauthorized");
        assert!(missing.headers.contains_key("x-request-id"));

        let unauthenticated_bootstrap = app
            .handle(AdminHttpRequest::new(Method::POST, "/admin/v1/bootstrap", Vec::new()))
            .await;
        assert_eq!(unauthenticated_bootstrap.status, StatusCode::UNAUTHORIZED);

        let root = bootstrap_key(&app).await;
        let reused = app
            .handle(AdminHttpRequest::new(Method::POST, "/admin/v1/bootstrap", Vec::new()).with_bearer(BOOTSTRAP))
            .await;
        assert_eq!(reused.status, StatusCode::UNAUTHORIZED);
        assert_eq!(json_body(&reused)["error"]["code"], "bootstrap_invalid");

        let list = app
            .handle(AdminHttpRequest::new(Method::GET, "/admin/v1/upstreams", Vec::new()).with_bearer(&root))
            .await;
        assert_eq!(list.status, StatusCode::OK);
        assert_eq!(json_body(&list)["items"], json!([]));

        let created = app
            .handle(
                AdminHttpRequest::new(
                    Method::POST,
                    "/admin/v1/upstreams",
                    serde_json::to_vec(&upstream("ns/up-a")).expect("body"),
                )
                .with_bearer(&root),
            )
            .await;
        assert_eq!(
            created.status,
            StatusCode::CREATED,
            "{}",
            String::from_utf8_lossy(&created.body)
        );
        let created_body = json_body(&created);
        assert_eq!(created_body["resource"]["id"], "ns/up-a");
        let revision = created_body["revision"].as_u64().expect("revision");
        assert_eq!(created_body["resource"]["revision"].as_u64(), Some(revision));

        let read_key = app
            .handle(
                AdminHttpRequest::new(
                    Method::POST,
                    "/admin/v1/admin-keys",
                    br#"{"name":"reader","scopes":["resources:read"]}"#.to_vec(),
                )
                .with_bearer(&root),
            )
            .await;
        assert_eq!(read_key.status, StatusCode::CREATED);
        let read_body = json_body(&read_key);
        let reader = read_body["plaintext"].as_str().expect("reader plaintext").to_owned();
        assert!(read_body.get("key_hash").is_none());

        let read_list = app
            .handle(AdminHttpRequest::new(Method::GET, "/admin/v1/upstreams", Vec::new()).with_bearer(&reader))
            .await;
        assert_eq!(read_list.status, StatusCode::OK);
        let denied_write = app
            .handle(
                AdminHttpRequest::new(
                    Method::POST,
                    "/admin/v1/upstreams",
                    serde_json::to_vec(&upstream("ns/up-b")).expect("body"),
                )
                .with_bearer(&reader),
            )
            .await;
        assert_eq!(denied_write.status, StatusCode::FORBIDDEN);
        assert_eq!(json_body(&denied_write)["error"]["code"], "forbidden");

        let missing_revision = app
            .handle(
                AdminHttpRequest::new(
                    Method::PUT,
                    "/admin/v1/upstreams/ns/up-a",
                    serde_json::to_vec(&upstream("ns/up-a")).expect("body"),
                )
                .with_bearer(&root),
            )
            .await;
        assert_eq!(missing_revision.status, StatusCode::PRECONDITION_REQUIRED);

        let stale = app
            .handle(
                AdminHttpRequest::new(
                    Method::PUT,
                    "/admin/v1/upstreams/ns/up-a",
                    serde_json::to_vec(&upstream("ns/up-a")).expect("body"),
                )
                .with_bearer(&root)
                .with_revision(1),
            )
            .await;
        assert_eq!(stale.status, StatusCode::CONFLICT);

        let subscription = app
            .handle(
                AdminHttpRequest::new(
                    Method::POST,
                    "/admin/v1/subscriptions",
                    serde_json::to_vec(&json!({
                        "id": "ns/sub-a",
                        "tenant_id": TENANT,
                        "owner": {"users": ["alice"]},
                        "model_refs": []
                    }))
                    .expect("body"),
                )
                .with_bearer(&root),
            )
            .await;
        assert_eq!(subscription.status, StatusCode::CREATED);
        let api_key = app
            .handle(
                AdminHttpRequest::new(
                    Method::POST,
                    "/admin/v1/api-keys",
                    serde_json::to_vec(&json!({
                        "id": "keyA",
                        "username": "alice",
                        "groups": ["ml"],
                        "subscription": "sub-a",
                        "name": "test key"
                    }))
                    .expect("body"),
                )
                .with_bearer(&root),
            )
            .await;
        assert_eq!(
            api_key.status,
            StatusCode::CREATED,
            "{}",
            String::from_utf8_lossy(&api_key.body)
        );
        let api_body = json_body(&api_key);
        let api_plaintext = api_body["plaintext"].as_str().expect("api plaintext").to_owned();
        assert!(api_plaintext.starts_with("sk-oai-keyA_"));
        assert!(api_body["api_key"].get("key_hash").is_none());

        let metadata = app
            .handle(AdminHttpRequest::new(Method::GET, "/admin/v1/api-keys/keyA", Vec::new()).with_bearer(&root))
            .await;
        assert_eq!(metadata.status, StatusCode::OK);
        let metadata_text = String::from_utf8_lossy(&metadata.body);
        assert!(!metadata_text.contains("key_hash"));
        assert!(!metadata_text.contains(&api_plaintext));

        let validation = app
            .handle(
                AdminHttpRequest::new(
                    Method::POST,
                    "/admin/v1/api-keys/validate",
                    serde_json::to_vec(&json!({"key": api_plaintext})).expect("body"),
                )
                .with_bearer(&root),
            )
            .await;
        assert_eq!(validation.status, StatusCode::OK);
        assert_eq!(json_body(&validation)["valid"], true);

        let snapshot = store.read_snapshot().await.expect("snapshot");
        let record = snapshot
            .records
            .iter()
            .find(|record| record.kind == crate::resources::RESOURCE_SET_KIND)
            .expect("resource set");
        let resources = resource_set_from_payload(&record.payload).expect("resources");
        let stored = resources
            .api_keys
            .iter()
            .find(|key| key.id == "keyA")
            .expect("stored key");
        assert!(stored.key_hash.is_some());
        assert_eq!(stored.status, praxis_ai_apis::gateway::ApiKeyStatus::Active);
        let payloads = snapshot
            .records
            .iter()
            .map(|record| &record.payload)
            .collect::<Vec<_>>();
        let serialized = serde_json::to_string(&payloads).expect("serialize");
        assert!(!serialized.contains(&api_plaintext));
        assert!(!serialized.contains(&root));
    }

    #[tokio::test]
    async fn http_rejects_bad_pagination_and_secret_echoing_json_errors() {
        let (app, _runtime, _store) = app().await;
        let root = bootstrap_key(&app).await;

        for query in ["limit=0", "limit=201", "limit=nope", "cursor=nope"] {
            let response = app
                .handle(
                    AdminHttpRequest::new(Method::GET, "/admin/v1/upstreams", Vec::new())
                        .with_bearer(&root)
                        .with_query(query),
                )
                .await;
            assert_eq!(response.status, StatusCode::BAD_REQUEST, "{query}");
            assert_eq!(
                json_body(&response)["error"]["code"],
                if query.starts_with("cursor") { "cursor" } else { "limit" }
            );
        }

        let secret = "sk-oai-superSecretMarker_value";
        let malformed = format!("{{\"key\":\"{secret}\"");
        let response = app
            .handle(
                AdminHttpRequest::new(Method::POST, "/admin/v1/api-keys", malformed.into_bytes()).with_bearer(&root),
            )
            .await;
        assert_eq!(response.status, StatusCode::BAD_REQUEST);
        let text = String::from_utf8_lossy(&response.body);
        assert!(!text.contains(secret), "{text}");
        assert_eq!(json_body(&response)["error"]["code"], "invalid_json");

        let wrong_type = format!(
            "{{\"id\":\"ns/x\",\"tenant_id\":\"tenant-a\",\"endpoint\":{{\"host\":\"{secret}\",\"port\":\"bad\"}}}}"
        );
        let response = app
            .handle(
                AdminHttpRequest::new(Method::POST, "/admin/v1/upstreams", wrong_type.into_bytes()).with_bearer(&root),
            )
            .await;
        assert_eq!(response.status, StatusCode::BAD_REQUEST);
        let text = String::from_utf8_lossy(&response.body);
        assert!(!text.contains(secret), "{text}");

        let bounded = AdminHttpApp::new(Arc::new(AdminRuntime::default())).with_max_body_bytes(16);
        let runtime = Arc::new(AdminRuntime::default());
        let store = Arc::new(InMemoryResourceStore::new());
        let resources = ResourceSet::new(tenant(), instance());
        let mut admin_state = AdminState::new(
            tenant(),
            instance(),
            super::super::crypto::hash_bootstrap_credential(BOOTSTRAP),
            "2026-01-01T00:00:00Z",
        );
        admin_state.revision = 1;
        let records = bootstrap_records(&resources, &admin_state).expect("records");
        store.bootstrap(&records).await.expect("bootstrap");
        let store_trait: Arc<dyn ResourceStore> = store;
        let service = Arc::new(
            ResourceService::open_with_stores(config(), Arc::clone(&store_trait), Arc::clone(&store_trait))
                .await
                .expect("hydrate"),
        );
        runtime.set_service(Arc::new(AdminService::new(service, store_trait, tenant(), instance())));
        let bounded = AdminHttpApp {
            runtime,
            max_body_bytes: bounded.max_body_bytes,
        };
        let response = bounded
            .handle(AdminHttpRequest::new(Method::POST, "/admin/v1/upstreams", vec![b'x'; 17]).with_bearer(&root))
            .await;
        assert_eq!(response.status, StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test]
    async fn http_audit_contains_allow_and_deny() {
        let (app, _runtime, _store) = app().await;
        let root = bootstrap_key(&app).await;

        let denied = app
            .handle(
                AdminHttpRequest::new(Method::GET, "/admin/v1/upstreams", Vec::new())
                    .with_bearer("padmin-invalid_secret"),
            )
            .await;
        assert_eq!(denied.status, StatusCode::UNAUTHORIZED);

        let audit = app
            .handle(AdminHttpRequest::new(Method::GET, "/admin/v1/audit", Vec::new()).with_bearer(&root))
            .await;
        assert_eq!(audit.status, StatusCode::OK, "{}", String::from_utf8_lossy(&audit.body));
        let body = json_body(&audit);
        let items = body["items"].as_array().expect("items");
        assert!(items.iter().any(|event| event["result"] == "allow"));
        let deny = items
            .iter()
            .find(|event| event["result"] == "deny")
            .expect("deny event");
        assert_eq!(deny["reason"], "invalid_credential");
        assert_eq!(deny["action"], "upstreams.read");
        let serialized = serde_json::to_string(&body).expect("serialize");
        assert!(!serialized.contains(&root));
        assert!(!serialized.contains(BOOTSTRAP));
    }

    #[tokio::test]
    async fn http_mutations_return_503_before_hydration() {
        let resources = ResourceSet::new(tenant(), instance());
        let mut admin_state = AdminState::new(
            tenant(),
            instance(),
            super::super::crypto::hash_bootstrap_credential(BOOTSTRAP),
            "2026-01-01T00:00:00Z",
        );
        admin_state.revision = 1;
        let records = bootstrap_records(&resources, &admin_state).expect("records");
        let store = Arc::new(InMemoryResourceStore::new());
        store.bootstrap(&records).await.expect("bootstrap");
        let store_trait: Arc<dyn ResourceStore> = store;
        let service = Arc::new(ResourceService::new(config(), Arc::clone(&store_trait)));
        let admin = Arc::new(AdminService::new(
            Arc::clone(&service),
            Arc::clone(&store_trait),
            tenant(),
            instance(),
        ));
        let runtime = Arc::new(AdminRuntime::default());
        runtime.set_service(admin);
        let app = AdminHttpApp::new(runtime);

        let response = app
            .handle(
                AdminHttpRequest::new(Method::POST, "/admin/v1/bootstrap", br#"{"name":"root"}"#.to_vec())
                    .with_bearer(BOOTSTRAP),
            )
            .await;
        assert_eq!(response.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(json_body(&response)["error"]["code"], "unavailable");

        let status = app
            .handle(AdminHttpRequest::new(Method::GET, "/admin/v1/bootstrap", Vec::new()).with_bearer(BOOTSTRAP))
            .await;
        assert_eq!(status.status, StatusCode::OK);
        assert_eq!(json_body(&status)["bootstrapped"], false);
    }

    #[test]
    fn admin_key_status_type_is_stable() {
        assert_eq!(AdminKeyStatus::default(), AdminKeyStatus::Active);
        assert_eq!(AdminScope::ResourcesRead.as_str(), "resources:read");
    }
    fn status_request(credential: &str) -> AdminHttpRequest {
        AdminHttpRequest::new(Method::GET, "/admin/v1/status", Vec::new()).with_bearer(credential)
    }

    fn stored_admin_state(snapshot: &praxis_ai_store::ResourceSnapshot) -> AdminState {
        let record = snapshot
            .records
            .iter()
            .find(|record| record.key() == crate::resources::admin_state_key(&tenant(), &instance()))
            .expect("admin state record");
        serde_json::from_value(record.payload.clone()).expect("admin state")
    }

    fn audit_count(snapshot: &praxis_ai_store::ResourceSnapshot) -> usize {
        snapshot
            .records
            .iter()
            .filter(|record| record.kind == crate::resources::ADMIN_AUDIT_KIND)
            .count()
    }

    async fn create_admin_key_with_scopes(app: &AdminHttpApp, root: &str, name: &str, scopes: Value) -> String {
        let response = app
            .handle(
                AdminHttpRequest::new(
                    Method::POST,
                    "/admin/v1/admin-keys",
                    serde_json::to_vec(&json!({"name": name, "scopes": scopes})).expect("body"),
                )
                .with_bearer(root),
            )
            .await;
        assert_eq!(
            response.status,
            StatusCode::CREATED,
            "{}",
            String::from_utf8_lossy(&response.body)
        );
        json_body(&response)["plaintext"]
            .as_str()
            .expect("plaintext")
            .to_owned()
    }

    #[tokio::test]
    async fn http_status_auth_shape_and_no_audit() {
        let (app, _runtime, store) = app().await;
        let before = store.read_snapshot().await.expect("snapshot").revision;
        let response = app.handle(status_request(BOOTSTRAP)).await;
        assert_eq!(
            response.status,
            StatusCode::OK,
            "{}",
            String::from_utf8_lossy(&response.body)
        );
        let body = json_body(&response);
        let mut fields = body
            .as_object()
            .expect("status object")
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>();
        fields.sort_unstable();
        assert_eq!(
            fields,
            vec![
                "bootstrap_consumed",
                "checks",
                "hydration",
                "instance_id",
                "ready",
                "revision",
                "server_version",
                "status",
                "tenant_id",
            ]
        );
        assert_eq!(body["status"], "ok");
        assert_eq!(body["server_version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(body["tenant_id"], TENANT);
        assert_eq!(body["instance_id"], INSTANCE);
        assert_eq!(body["hydration"], "ready");
        assert_eq!(body["revision"], 1);
        assert_eq!(body["ready"], true);
        assert_eq!(body["bootstrap_consumed"], false);
        assert!(body["checks"].is_object());
        let after = store.read_snapshot().await.expect("snapshot").revision;
        assert_eq!(before, after, "status must not mutate the store");

        let missing = app
            .handle(AdminHttpRequest::new(Method::GET, "/admin/v1/status", Vec::new()))
            .await;
        assert_eq!(missing.status, StatusCode::UNAUTHORIZED);
        let malformed = app.handle(status_request("not-a-key")).await;
        assert_eq!(malformed.status, StatusCode::UNAUTHORIZED);
        let consumer = app.handle(status_request("sk-oai-key_secret")).await;
        assert_eq!(consumer.status, StatusCode::UNAUTHORIZED);
        let after_failures = store.read_snapshot().await.expect("snapshot").revision;
        assert_eq!(before, after_failures, "status auth failures must not audit");
        let method = app
            .handle(AdminHttpRequest::new(Method::POST, "/admin/v1/status", Vec::new()).with_bearer(BOOTSTRAP))
            .await;
        assert_eq!(method.status, StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(
            method.headers.get("allow").and_then(|value| value.to_str().ok()),
            Some("GET")
        );

        let root = bootstrap_key(&app).await;
        let after_bootstrap = store.read_snapshot().await.expect("snapshot").revision;
        let consumed = app.handle(status_request(BOOTSTRAP)).await;
        assert_eq!(consumed.status, StatusCode::UNAUTHORIZED);
        let root_status = app.handle(status_request(&root)).await;
        assert_eq!(root_status.status, StatusCode::OK);
        assert_eq!(json_body(&root_status)["bootstrap_consumed"], true);
        let after_status = store.read_snapshot().await.expect("snapshot").revision;
        assert_eq!(after_bootstrap, after_status, "status must not write audit");

        let reader = create_admin_key_with_scopes(&app, &root, "reader", json!(["resources:read"])).await;
        let reader_status = app.handle(status_request(&reader)).await;
        assert_eq!(reader_status.status, StatusCode::OK);
        let reader_bootstrap = app
            .handle(AdminHttpRequest::new(Method::GET, "/admin/v1/bootstrap", Vec::new()).with_bearer(&reader))
            .await;
        assert_eq!(reader_bootstrap.status, StatusCode::FORBIDDEN);

        let auditor = create_admin_key_with_scopes(&app, &root, "auditor", json!(["audit:read"])).await;
        let auditor_status = app.handle(status_request(&auditor)).await;
        assert_eq!(auditor_status.status, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn http_status_is_available_before_hydration_and_503_without_service() {
        let resources = ResourceSet::new(tenant(), instance());
        let mut admin_state = AdminState::new(
            tenant(),
            instance(),
            super::super::crypto::hash_bootstrap_credential(BOOTSTRAP),
            "2026-01-01T00:00:00Z",
        );
        admin_state.revision = 1;
        let records = bootstrap_records(&resources, &admin_state).expect("records");
        let store = Arc::new(InMemoryResourceStore::new());
        store.bootstrap(&records).await.expect("bootstrap");
        let store_trait: Arc<dyn ResourceStore> = store;
        let service = Arc::new(ResourceService::new(config(), Arc::clone(&store_trait)));
        let admin = Arc::new(AdminService::new(
            Arc::clone(&service),
            Arc::clone(&store_trait),
            tenant(),
            instance(),
        ));
        let runtime = Arc::new(AdminRuntime::default());
        runtime.set_service(admin);
        let app = AdminHttpApp::new(runtime);

        let response = app.handle(status_request(BOOTSTRAP)).await;
        assert_eq!(response.status, StatusCode::OK);
        let body = json_body(&response);
        assert_eq!(body["ready"], false);
        assert_eq!(body["hydration"], "hydrating");
        assert_eq!(body["revision"], Value::Null);
        assert_eq!(body["bootstrap_consumed"], false);
        assert_eq!(body["checks"]["snapshot"], "pending");

        let mutation = app
            .handle(
                AdminHttpRequest::new(Method::POST, "/admin/v1/bootstrap", br#"{"name":"root"}"#.to_vec())
                    .with_bearer(BOOTSTRAP),
            )
            .await;
        assert_eq!(mutation.status, StatusCode::SERVICE_UNAVAILABLE);

        let unavailable = AdminHttpApp::new(Arc::new(AdminRuntime::default()));
        let response = unavailable.handle(status_request(BOOTSTRAP)).await;
        assert_eq!(response.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(json_body(&response)["error"]["code"], "unavailable");
    }

    #[tokio::test]
    async fn http_bootstrap_client_key_and_idempotent_retry() {
        let (app, _runtime, store) = app().await;
        let key_id = "0123456789ABCDEFGHIJ";
        let secret = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ";
        assert_eq!(key_id.len(), 20);
        assert_eq!(secret.len(), 43);
        let key_hash = super::super::crypto::hash_admin_key_parts(key_id, secret);
        let request = |name: &str, id: &str, hash: &str| {
            AdminHttpRequest::new(
                Method::POST,
                "/admin/v1/bootstrap",
                serde_json::to_vec(&json!({"name": name, "key_id": id, "key_hash": hash})).expect("body"),
            )
            .with_bearer(BOOTSTRAP)
        };

        let response = app.handle(request("client-admin", key_id, &key_hash)).await;
        assert_eq!(
            response.status,
            StatusCode::OK,
            "{}",
            String::from_utf8_lossy(&response.body)
        );
        let body = json_body(&response);
        assert!(body.get("plaintext").is_none());
        assert_eq!(body["admin_key"]["id"], key_id);
        assert_eq!(body["admin_key"]["name"], "client-admin");
        assert_eq!(body["admin_key"]["scopes"], json!(AdminScope::all()));
        assert_eq!(body["revision"], 2);
        let text = String::from_utf8_lossy(&response.body);
        assert!(!text.contains(&key_hash));
        assert!(!text.contains(secret));

        let snapshot = store.read_snapshot().await.expect("snapshot");
        let state = stored_admin_state(&snapshot);
        assert!(state.bootstrap.consumed);
        assert_eq!(state.bootstrap.admin_key_id.as_deref(), Some(key_id));
        let stored = state.key(key_id).expect("stored key");
        assert_eq!(stored.secret_hash, key_hash);
        assert_eq!(state.admin_keys.len(), 1);
        let after_first = snapshot.revision;
        let audits = audit_count(&snapshot);

        let retry = app.handle(request("renamed", key_id, &key_hash)).await;
        assert_eq!(retry.status, StatusCode::OK);
        assert_eq!(json_body(&retry), body, "replay must return the original metadata");
        let retry_with_stale_revision = app
            .handle(
                AdminHttpRequest::new(
                    Method::POST,
                    "/admin/v1/bootstrap",
                    serde_json::to_vec(&json!({
                        "name": "renamed-again",
                        "key_id": key_id,
                        "key_hash": key_hash,
                    }))
                    .expect("body"),
                )
                .with_bearer(BOOTSTRAP)
                .with_revision(1),
            )
            .await;
        assert_eq!(retry_with_stale_revision.status, StatusCode::OK);
        assert_eq!(json_body(&retry_with_stale_revision), body);
        let snapshot = store.read_snapshot().await.expect("snapshot");
        assert_eq!(snapshot.revision, after_first, "replay must not mutate");
        assert_eq!(audit_count(&snapshot), audits, "replay must not audit");
        assert_eq!(stored_admin_state(&snapshot).admin_keys.len(), 1);

        let other_id = "JIHGFEDCBA0123456789";
        assert_eq!(other_id.len(), 20);
        let conflict = app.handle(request("other", other_id, &key_hash)).await;
        assert_eq!(conflict.status, StatusCode::CONFLICT);
        assert_eq!(json_body(&conflict)["error"]["code"], "bootstrap_key_conflict");
        let snapshot = store.read_snapshot().await.expect("snapshot");
        assert_eq!(snapshot.revision, after_first, "conflict must not mutate");
        assert_eq!(audit_count(&snapshot), audits, "conflict must not audit");

        let other_hash = "a".repeat(64);
        let conflict_hash = app.handle(request("other", key_id, &other_hash)).await;
        assert_eq!(conflict_hash.status, StatusCode::CONFLICT);
        assert_eq!(json_body(&conflict_hash)["error"]["code"], "bootstrap_key_conflict");
        let snapshot = store.read_snapshot().await.expect("snapshot");
        assert_eq!(snapshot.revision, after_first);

        let legacy_retry = app
            .handle(
                AdminHttpRequest::new(Method::POST, "/admin/v1/bootstrap", br#"{"name":"legacy"}"#.to_vec())
                    .with_bearer(BOOTSTRAP),
            )
            .await;
        assert_eq!(legacy_retry.status, StatusCode::UNAUTHORIZED);
        assert_eq!(json_body(&legacy_retry)["error"]["code"], "bootstrap_invalid");

        let wrong_credential = app
            .handle(
                AdminHttpRequest::new(
                    Method::POST,
                    "/admin/v1/bootstrap",
                    serde_json::to_vec(&json!({"name": "x", "key_id": key_id, "key_hash": key_hash})).expect("body"),
                )
                .with_bearer("wrong-bootstrap"),
            )
            .await;
        assert_eq!(wrong_credential.status, StatusCode::UNAUTHORIZED);
        assert_eq!(json_body(&wrong_credential)["error"]["code"], "bootstrap_invalid");
    }

    #[tokio::test]
    async fn http_bootstrap_client_key_validation_has_no_mutation() {
        let (app, _runtime, store) = app().await;
        let before = store.read_snapshot().await.expect("snapshot");
        let valid_id = "0123456789ABCDEFGHIJ";
        let valid_hash = "a".repeat(64);
        let secret_marker = "client-secret-marker";
        let bodies = vec![
            json!({"key_id": valid_id}),
            json!({"key_hash": valid_hash}),
            json!({"key_id": "short", "key_hash": valid_hash}),
            json!({"key_id": "0123456789ABCDEFGHI-", "key_hash": valid_hash}),
            json!({"key_id": valid_id, "key_hash": "ABC"}),
            json!({"key_id": valid_id, "key_hash": "A".repeat(64)}),
            json!({"key_id": valid_id, "key_hash": valid_hash, "plaintext": secret_marker}),
            json!({"key_id": valid_id, "key_hash": valid_hash, "key": secret_marker}),
        ];
        for body in bodies {
            let response = app
                .handle(
                    AdminHttpRequest::new(
                        Method::POST,
                        "/admin/v1/bootstrap",
                        serde_json::to_vec(&body).expect("body"),
                    )
                    .with_bearer(BOOTSTRAP),
                )
                .await;
            assert_eq!(response.status, StatusCode::BAD_REQUEST, "{body}");
            let text = String::from_utf8_lossy(&response.body);
            assert!(!text.contains(secret_marker));
        }
        let after = store.read_snapshot().await.expect("snapshot");
        assert_eq!(before.revision, after.revision);
        let state = stored_admin_state(&after);
        assert!(state.admin_keys.is_empty());
        assert!(!state.bootstrap.consumed);
    }

    #[tokio::test]
    async fn http_bootstrap_client_key_duplicate_id_conflicts_without_mutation() {
        let key_id = "0123456789ABCDEFGHIJ";
        let resources = ResourceSet::new(tenant(), instance());
        let mut admin_state = AdminState::new(
            tenant(),
            instance(),
            super::super::crypto::hash_bootstrap_credential(BOOTSTRAP),
            "2026-01-01T00:00:00Z",
        );
        admin_state.revision = 1;
        admin_state.admin_keys.push(praxis_ai_apis::gateway::AdminKey {
            id: key_id.to_owned(),
            secret_hash: "b".repeat(64),
            name: "existing".to_owned(),
            scopes: AdminScope::all().to_vec(),
            status: AdminKeyStatus::Active,
            created_at: "2026-01-01T00:00:00Z".to_owned(),
            last_used_at: None,
            expires_at: None,
            revoked_at: None,
            revision: 1,
        });
        let records = bootstrap_records(&resources, &admin_state).expect("records");
        let store = Arc::new(InMemoryResourceStore::new());
        store.bootstrap(&records).await.expect("bootstrap");
        let store_trait: Arc<dyn ResourceStore> = store;
        let service = Arc::new(
            ResourceService::open_with_stores(config(), Arc::clone(&store_trait), Arc::clone(&store_trait))
                .await
                .expect("hydrate"),
        );
        let admin = Arc::new(AdminService::new(
            service,
            Arc::clone(&store_trait),
            tenant(),
            instance(),
        ));
        let runtime = Arc::new(AdminRuntime::default());
        runtime.set_service(admin);
        let app = AdminHttpApp::new(runtime);

        let before = store_trait.read_snapshot().await.expect("snapshot").revision;
        let response = app
            .handle(
                AdminHttpRequest::new(
                    Method::POST,
                    "/admin/v1/bootstrap",
                    serde_json::to_vec(&json!({
                        "name": "duplicate",
                        "key_id": key_id,
                        "key_hash": "a".repeat(64),
                    }))
                    .expect("body"),
                )
                .with_bearer(BOOTSTRAP),
            )
            .await;
        assert_eq!(response.status, StatusCode::CONFLICT);
        assert_eq!(json_body(&response)["error"]["code"], "already_exists");
        let after = store_trait.read_snapshot().await.expect("snapshot").revision;
        assert_eq!(before, after, "duplicate key id must not mutate");
        let state = stored_admin_state(&store_trait.read_snapshot().await.expect("snapshot"));
        assert_eq!(state.admin_keys.len(), 1);
        assert!(!state.bootstrap.consumed);
    }
}
