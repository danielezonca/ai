// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Serving-runtime wiring for the dedicated AI admin listener.
//!
//! The listener binds immediately. The shared resource hydration service in
//! [`crate::runtime`] installs the admin service; until hydration completes,
//! admin mutations return 503.

use std::sync::Arc;

use pingora_core::services::listening::Service;
use tracing::info;

use super::{
    config::AdminListenerConfig,
    http::{AdminHttpApp, AdminRuntime},
};

/// Register the AI admin listener over a shared admin runtime.
pub fn register(
    server: &mut praxis_core::PingoraServerRuntime,
    config: &AdminListenerConfig,
    runtime: Arc<AdminRuntime>,
) {
    let app = AdminHttpApp::new(runtime);
    let mut listener = Service::new("ai-admin".to_owned(), app);
    listener.add_tcp(&config.listen_addr);
    server.server_mut().add_service(listener);
    info!(
        address = %config.listen_addr,
        path = "/admin/v1",
        "AI admin listener enabled"
    );
}
