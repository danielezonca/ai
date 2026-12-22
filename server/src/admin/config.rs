// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! AI admin listener configuration.
//!
//! The listener is AI-owned and configured separately from core listeners.
//! It is enabled when the independent resource database is configured. The
//! default bind is loopback; exposing it on another interface requires an
//! explicit acknowledgement that a TLS-terminating boundary protects it.

use std::net::{IpAddr, SocketAddr};

use praxis_ai_store_backends::DEFAULT_RESOURCE_TABLE_PREFIX;

use super::{
    ADMIN_ADDR_ENV, ADMIN_ALLOW_PUBLIC_ENV, DEFAULT_ADMIN_ADDR, INSTANCE_ID_ENV, RESOURCE_DB_ENV, TABLE_PREFIX_ENV,
    TENANT_ID_ENV,
};
use crate::resources::ResourceServiceConfig;

/// Configuration needed to run the AI admin listener and resource service.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdminListenerConfig {
    /// Address bound by the dedicated admin listener.
    pub listen_addr: String,
    /// Resource-service configuration for the same independent store.
    pub resource: ResourceServiceConfig,
}

/// Resolve the shared resource-service configuration from the environment.
///
/// Returns `Ok(None)` when no resource database is configured. Tenant and
/// instance identity are required whenever the database is set.
///
/// # Errors
///
/// Returns a non-secret configuration message when a required identity is
/// missing.
pub(crate) fn resource_service_config_from_env() -> Result<Option<ResourceServiceConfig>, String> {
    let Some(database_url) = non_empty_env(RESOURCE_DB_ENV) else {
        return Ok(None);
    };
    let tenant_id = non_empty_env(TENANT_ID_ENV)
        .ok_or_else(|| format!("{TENANT_ID_ENV} is required when {RESOURCE_DB_ENV} is set"))?;
    let instance_id = non_empty_env(INSTANCE_ID_ENV)
        .ok_or_else(|| format!("{INSTANCE_ID_ENV} is required when {RESOURCE_DB_ENV} is set"))?;
    let table_prefix = non_empty_env(TABLE_PREFIX_ENV).unwrap_or_else(|| DEFAULT_RESOURCE_TABLE_PREFIX.to_owned());
    Ok(Some(
        ResourceServiceConfig::new(database_url, tenant_id, instance_id).with_table_prefix(table_prefix),
    ))
}

/// Resolve admin listener configuration from the process environment.
///
/// Returns `Ok(None)` when no resource database is configured, or when
/// `PRAXIS_AI_ADMIN_ADDR=off` explicitly disables the listener. Tenant and
/// instance identity are required whenever the listener is enabled.
///
/// # Errors
///
/// Returns a non-secret configuration message when an address, boolean, or
/// required identity is invalid.
pub fn admin_listener_config() -> Result<Option<AdminListenerConfig>, String> {
    if non_empty_env(RESOURCE_DB_ENV).is_none() {
        return Ok(None);
    }
    let listen_addr = non_empty_env(ADMIN_ADDR_ENV).unwrap_or_else(|| DEFAULT_ADMIN_ADDR.to_owned());
    if listen_addr.eq_ignore_ascii_case("off") {
        return Ok(None);
    }
    let Some(resource) = resource_service_config_from_env()? else {
        return Ok(None);
    };

    let address: SocketAddr = listen_addr
        .parse()
        .map_err(|_error| format!("{ADMIN_ADDR_ENV} must be a TCP socket address"))?;
    if !is_loopback(address.ip()) && !public_bind_acknowledged() {
        return Err(format!(
            "{ADMIN_ADDR_ENV} may only bind loopback unless {ADMIN_ALLOW_PUBLIC_ENV}=1 acknowledges a TLS-protected \
             exposure boundary"
        ));
    }

    Ok(Some(AdminListenerConfig { listen_addr, resource }))
}

/// Read one non-empty environment value.
fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.trim().is_empty())
}

/// Whether the operator acknowledged a non-loopback admin exposure boundary.
fn public_bind_acknowledged() -> bool {
    std::env::var(ADMIN_ALLOW_PUBLIC_ENV)
        .ok()
        .is_some_and(|value| value == "1" || value.eq_ignore_ascii_case("true"))
}

/// Whether an address is loopback.
fn is_loopback(address: IpAddr) -> bool {
    address.is_loopback()
}

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(clippy::expect_used, clippy::unwrap_used, reason = "tests")]
mod tests {
    use super::*;

    #[test]
    fn public_bind_requires_an_explicit_acknowledgement() {
        let public: SocketAddr = "0.0.0.0:9201".parse().expect("address");
        let loopback: SocketAddr = "127.0.0.1:9201".parse().expect("address");
        assert!(!is_loopback(public.ip()));
        assert!(is_loopback(loopback.ip()));
    }

    #[test]
    fn default_admin_address_is_loopback() {
        let address: SocketAddr = DEFAULT_ADMIN_ADDR.parse().expect("default address");
        assert!(address.ip().is_loopback());
    }
}
