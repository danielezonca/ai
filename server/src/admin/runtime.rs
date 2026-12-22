// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Serving-runtime wiring for the dedicated AI admin listener.
//!
//! The listener binds immediately. A background service opens the independent
//! resource store, installs the admin service, and hydrates the resource
//! snapshot. Until hydration completes, admin mutations return 503; after a
//! post-boot publication failure the same service exposes the recovery path.

use std::sync::Arc;

use async_trait::async_trait;
use pingora_core::{
    server::ShutdownWatch,
    services::{background::background_service, listening::Service},
};
use praxis_ai_store::ResourceStore;
use praxis_ai_store_backends::SqliteResourceStore;
use tracing::{info, warn};

use super::{
    config::AdminListenerConfig,
    http::{AdminHttpApp, AdminRuntime},
    service::AdminService,
};
use crate::resources::ResourceService;

/// Register the AI admin listener and its resource hydration service.
pub fn register(server: &mut praxis_core::PingoraServerRuntime, config: &AdminListenerConfig) {
    let runtime = Arc::new(AdminRuntime::default());
    let app = AdminHttpApp::new(Arc::clone(&runtime));
    let mut listener = Service::new("ai-admin".to_owned(), app);
    listener.add_tcp(&config.listen_addr);
    server.server_mut().add_service(listener);
    info!(
        address = %config.listen_addr,
        path = "/admin/v1",
        "AI admin listener enabled"
    );

    let hydration = AdminHydrationService {
        runtime,
        config: config.resource.clone(),
    };
    server
        .server_mut()
        .add_service(background_service("ai-admin-resource", hydration));
}

/// Background service that opens the store and installs the admin service.
struct AdminHydrationService {
    /// Shared admin-service slot read by the listener.
    runtime: Arc<AdminRuntime>,
    /// Independent resource store configuration.
    config: crate::resources::ResourceServiceConfig,
}

#[async_trait]
impl pingora_core::services::background::BackgroundService for AdminHydrationService {
    #[expect(
        clippy::too_many_lines,
        clippy::large_stack_frames,
        reason = "the hydration lifecycle is kept in one linear task"
    )]
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let store = match SqliteResourceStore::new(&self.config.database_url, &self.config.table_prefix, None).await {
            Ok(store) => Arc::new(store),
            Err(_error) => {
                warn!("AI admin resource store could not be opened; admin API is unavailable");
                let _changed = shutdown.changed().await;
                return;
            },
        };
        let recovery_store =
            match SqliteResourceStore::new(&self.config.database_url, &self.config.table_prefix, None).await {
                Ok(store) => Arc::new(store),
                Err(_error) => {
                    warn!("AI admin recovery store could not be opened; admin API is unavailable");
                    let _changed = shutdown.changed().await;
                    return;
                },
            };
        let store: Arc<dyn ResourceStore> = store;
        let recovery: Arc<dyn ResourceStore> = recovery_store;
        let resources = Arc::new(ResourceService::new_with_recovery_store(
            self.config.clone(),
            Arc::clone(&store),
            Arc::clone(&recovery),
        ));
        let admin = Arc::new(AdminService::new(
            Arc::clone(&resources),
            recovery,
            self.config.tenant_id.clone(),
            self.config.instance_id.clone(),
        ));
        self.runtime.set_service(admin);
        if resources.hydrate().await.is_err() {
            warn!(
                hydration = ?resources.status().hydration,
                "AI admin resource hydration did not complete; mutations remain gated"
            );
        } else {
            info!(
                revision = ?resources.status().revision,
                "AI admin resource snapshot hydrated"
            );
        }
        let _changed = shutdown.changed().await;
    }
}
