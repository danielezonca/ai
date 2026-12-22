// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Consumer listener configuration.
//!
//! The consumer listener is AI-owned and configured separately from core
//! listeners. It is enabled when the independent resource database is
//! configured. The default bind is loopback; exposing it on another interface
//! requires an explicit acknowledgement that a TLS-terminating boundary
//! protects it.

use std::net::{IpAddr, SocketAddr};

use super::{CONSUMER_ADDR_ENV, CONSUMER_ALLOW_PUBLIC_ENV, DEFAULT_CONSUMER_ADDR};
use crate::{
    admin::{RESOURCE_DB_ENV, config::resource_service_config_from_env},
    resources::ResourceServiceConfig,
};

/// Configuration needed to run the AI consumer listener.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConsumerListenerConfig {
    /// Address bound by the dedicated consumer listener.
    pub listen_addr: String,
    /// Resource-service configuration for the same independent store.
    pub resource: ResourceServiceConfig,
}

/// Resolve consumer listener configuration from the process environment.
///
/// Returns `Ok(None)` when no resource database is configured, or when
/// `PRAXIS_AI_CONSUMER_ADDR=off` explicitly disables the listener. Tenant and
/// instance identity are required whenever the listener is enabled.
///
/// # Errors
///
/// Returns a non-secret configuration message when an address or required
/// identity is invalid.
pub fn consumer_listener_config() -> Result<Option<ConsumerListenerConfig>, String> {
    if non_empty_env(RESOURCE_DB_ENV).is_none() {
        return Ok(None);
    }
    let listen_addr = non_empty_env(CONSUMER_ADDR_ENV).unwrap_or_else(|| DEFAULT_CONSUMER_ADDR.to_owned());
    if listen_addr.eq_ignore_ascii_case("off") {
        return Ok(None);
    }
    let Some(resource) = resource_service_config_from_env()? else {
        return Ok(None);
    };

    let address: SocketAddr = listen_addr
        .parse()
        .map_err(|_error| format!("{CONSUMER_ADDR_ENV} must be a TCP socket address"))?;
    if !is_loopback(address.ip()) && !public_bind_acknowledged() {
        return Err(format!(
            "{CONSUMER_ADDR_ENV} may only bind loopback unless {CONSUMER_ALLOW_PUBLIC_ENV}=1 acknowledges a \
             TLS-protected exposure boundary"
        ));
    }

    Ok(Some(ConsumerListenerConfig { listen_addr, resource }))
}

/// Read one non-empty environment value.
fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.trim().is_empty())
}

/// Whether the operator acknowledged a non-loopback consumer exposure boundary.
fn public_bind_acknowledged() -> bool {
    std::env::var(CONSUMER_ALLOW_PUBLIC_ENV)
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
    fn default_consumer_address_is_loopback() {
        let address: SocketAddr = DEFAULT_CONSUMER_ADDR.parse().expect("default address");
        assert!(address.ip().is_loopback());
    }

    #[test]
    fn public_bind_detection_matches_loopback_rules() {
        let public: SocketAddr = "0.0.0.0:9202".parse().expect("address");
        let loopback: SocketAddr = "127.0.0.1:9202".parse().expect("address");
        assert!(!is_loopback(public.ip()));
        assert!(is_loopback(loopback.ip()));
    }
}
