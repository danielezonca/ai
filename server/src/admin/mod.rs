// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Dedicated administrative HTTP surface for the standalone gateway.
//!
//! The admin listener is separate from consumer and core admin listeners. It
//! authenticates persistent admin keys (or the one-time bootstrap credential),
//! enforces tenant-scoped scopes, and persists admin state in the independent
//! resource store. Consumer catalog and inference routes are not part of this
//! module.

pub mod config;
pub mod crypto;
pub mod http;
pub mod runtime;
pub mod service;

pub use config::{AdminListenerConfig, admin_listener_config};
pub use http::{AdminHttpApp, AdminHttpRequest, AdminHttpResponse, AdminRuntime};
pub use runtime::register as register_admin_listener;
pub use service::{AdminError, AdminPrincipal, AdminService, BootstrapAdminKey, BootstrapResult};

/// Environment variable selecting the admin listen address.
pub const ADMIN_ADDR_ENV: &str = "PRAXIS_AI_ADMIN_ADDR";
/// Environment variable allowing a non-loopback admin bind.
pub const ADMIN_ALLOW_PUBLIC_ENV: &str = "PRAXIS_AI_ADMIN_ALLOW_PUBLIC";
/// Environment variable selecting the independent resource database.
pub const RESOURCE_DB_ENV: &str = "PRAXIS_AI_RESOURCE_DB";
/// Environment variable selecting the configured tenant.
pub const TENANT_ID_ENV: &str = "PRAXIS_AI_TENANT_ID";
/// Environment variable selecting the stable instance identity.
pub const INSTANCE_ID_ENV: &str = "PRAXIS_AI_INSTANCE_ID";
/// Environment variable selecting the resource table prefix.
pub const TABLE_PREFIX_ENV: &str = "PRAXIS_AI_RESOURCE_TABLE_PREFIX";
/// Default loopback admin listen address.
pub const DEFAULT_ADMIN_ADDR: &str = "127.0.0.1:9201";
/// Maximum accepted admin request body size.
pub const MAX_ADMIN_BODY_BYTES: usize = 64 * 1024;
/// Maximum page size for admin list endpoints.
pub const MAX_PAGE_LIMIT: usize = 200;
/// Default page size for admin list endpoints.
pub const DEFAULT_PAGE_LIMIT: usize = 50;
