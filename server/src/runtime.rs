// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Shared serving-runtime services for the AI-owned listeners.
//!
//! The admin and consumer listeners must observe the same
//! [`ResourceService`] snapshot. The admin surface mutates the resource store
//! through that service; the consumer surface reads the resulting immutable
//! publication. A single hydration background service opens the independent
//! store, installs the shared service, and optionally builds the admin service
//! over the same instance.

use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};

use async_trait::async_trait;
use pingora_core::{
    server::ShutdownWatch,
    services::background::{BackgroundService, background_service},
};
use praxis_ai_store::ResourceStore;
use praxis_ai_store_backends::SqliteResourceStore;
use tracing::{info, warn};

use crate::{
    admin::{AdminRuntime, AdminService},
    resources::{HydrationState, ResourceService, ResourceServiceConfig, ResourceServiceStatus},
};

/// Shared slot for the serving resource service.
///
/// The slot is empty until the hydration background service has opened the
/// store. A published service may still be hydrating or failed; readers must
/// check [`ResourceService::status`] before using its snapshot.
#[derive(Debug, Default)]
pub struct ResourceRuntime {
    /// Current resource service, or `None` while the store is opening.
    service: RwLock<Option<Arc<ResourceService>>>,
}

impl ResourceRuntime {
    /// Create an empty runtime slot.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Publish the shared resource service.
    pub fn set_service(&self, service: Arc<ResourceService>) {
        *self.write_state() = Some(service);
    }

    /// Read the shared resource service.
    #[must_use]
    pub fn service(&self) -> Option<Arc<ResourceService>> {
        self.read_state().clone()
    }

    /// Current resource-service status.
    ///
    /// A missing service reports `Hydrating` with no revision, matching the
    /// state before the first publication.
    #[must_use]
    pub fn status(&self) -> ResourceServiceStatus {
        self.service().map_or(
            ResourceServiceStatus {
                hydration: HydrationState::Hydrating,
                revision: None,
            },
            |service| service.status(),
        )
    }

    /// Acquire the read lock, recovering from a poisoned lock.
    fn read_state(&self) -> RwLockReadGuard<'_, Option<Arc<ResourceService>>> {
        self.service.read().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Acquire the write lock, recovering from a poisoned lock.
    fn write_state(&self) -> RwLockWriteGuard<'_, Option<Arc<ResourceService>>> {
        self.service.write().unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// Register the shared resource hydration service.
///
/// The service opens two independent store handles, builds the
/// [`ResourceService`] used by both listeners, and optionally installs the
/// admin service over the same instance. It performs no config watching,
/// response-store provisioning, or response-registry work.
pub fn register_resource_hydration(
    server: &mut praxis_core::PingoraServerRuntime,
    config: ResourceServiceConfig,
    runtime: Arc<ResourceRuntime>,
    admin_runtime: Option<Arc<AdminRuntime>>,
) {
    let hydration = ResourceHydrationService {
        config,
        runtime,
        admin_runtime,
    };
    server
        .server_mut()
        .add_service(background_service("ai-resource-runtime", hydration));
}

/// Background service that opens the store and installs the shared services.
struct ResourceHydrationService {
    /// Resource-service configuration.
    config: ResourceServiceConfig,
    /// Shared resource-service slot read by the consumer listener.
    runtime: Arc<ResourceRuntime>,
    /// Admin runtime populated when the admin listener is enabled.
    admin_runtime: Option<Arc<AdminRuntime>>,
}

#[async_trait]
impl BackgroundService for ResourceHydrationService {
    #[expect(
        clippy::too_many_lines,
        clippy::large_stack_frames,
        reason = "the hydration lifecycle is kept in one linear task"
    )]
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let store = match SqliteResourceStore::new(&self.config.database_url, &self.config.table_prefix, None).await {
            Ok(store) => Arc::new(store),
            Err(_error) => {
                warn!("AI resource store could not be opened; consumer and admin APIs are unavailable");
                let _changed = shutdown.changed().await;
                return;
            },
        };
        let recovery_store =
            match SqliteResourceStore::new(&self.config.database_url, &self.config.table_prefix, None).await {
                Ok(store) => Arc::new(store),
                Err(_error) => {
                    warn!("AI resource recovery store could not be opened; consumer and admin APIs are unavailable");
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
        self.runtime.set_service(Arc::clone(&resources));
        if let Some(admin_runtime) = &self.admin_runtime {
            admin_runtime.set_service(Arc::new(AdminService::new(
                Arc::clone(&resources),
                Arc::clone(&recovery),
                self.config.tenant_id.clone(),
                self.config.instance_id.clone(),
            )));
        }
        if let Err(_error) = resources.hydrate().await {
            warn!(
                hydration = ?resources.status().hydration,
                "AI resource hydration did not complete; consumer reads fail closed and admin mutations remain gated"
            );
        } else {
            info!(
                revision = ?resources.status().revision,
                tenant = %self.config.tenant_id,
                instance = %self.config.instance_id,
                "AI resource snapshot hydrated"
            );
        }
        let _changed = shutdown.changed().await;
    }
}
