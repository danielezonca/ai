// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Serving-runtime wiring for the dedicated consumer listener.

use std::sync::Arc;

use pingora_core::services::listening::Service;
use tracing::info;

use super::{config::ConsumerListenerConfig, http::ConsumerHttpApp};
use crate::runtime::ResourceRuntime;

/// Register the consumer listener over the shared resource runtime.
///
/// The listener binds immediately. Until the shared resource service has
/// completed hydration, every model-list request returns `503`.
pub fn register(
    server: &mut praxis_core::PingoraServerRuntime,
    config: &ConsumerListenerConfig,
    resources: Arc<ResourceRuntime>,
) {
    let app = ConsumerHttpApp::new(resources, config.resource.tenant_id.clone());
    let mut listener = Service::new("ai-consumer".to_owned(), app);
    listener.add_tcp(&config.listen_addr);
    server.server_mut().add_service(listener);
    info!(
        address = %config.listen_addr,
        path = "/v1/models",
        "AI consumer listener enabled"
    );
}
