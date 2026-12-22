// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Serving-runtime wiring for the dedicated consumer listener.

use std::{sync::Arc, time::Duration};

use pingora_core::services::listening::Service;
use praxis_core::subrequest::SubRequestClient;
use tracing::info;

use super::{config::ConsumerListenerConfig, http::ConsumerHttpApp};
use crate::runtime::ResourceRuntime;

/// End-to-end deadline for a buffered consumer chat request.
const CONSUMER_CHAT_TIMEOUT: Duration = Duration::from_secs(30);

/// Register the consumer listener over the shared resource runtime.
///
/// The listener binds immediately. Until the shared resource service has
/// completed hydration, every request returns `503`.
#[expect(
    clippy::too_many_arguments,
    reason = "explicit dependencies keep listener wiring auditable at the bootstrap call site"
)]
pub fn register(
    server: &mut praxis_core::PingoraServerRuntime,
    config: &ConsumerListenerConfig,
    resources: Arc<ResourceRuntime>,
    subrequest_client: SubRequestClient,
    allow_private_upstreams: bool,
    request_body_limit: usize,
) {
    let app = ConsumerHttpApp::new(resources, config.resource.tenant_id.clone()).with_forwarding(
        subrequest_client,
        allow_private_upstreams,
        request_body_limit,
        CONSUMER_CHAT_TIMEOUT,
    );
    let mut listener = Service::new("ai-consumer".to_owned(), app);
    listener.add_tcp(&config.listen_addr);
    server.server_mut().add_service(listener);
    info!(
        address = %config.listen_addr,
        models_path = "/v1/models",
        chat_path = "/v1/chat/completions",
        "AI consumer listener enabled"
    );
}
