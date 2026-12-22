// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Shared aggregate status representation used by lifecycle and probes.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    context::Context,
    error::{CliError, Result},
    http::{ApiOrigin, Credential, HttpClient, SecretValue},
};

/// Hydration state reported by the admin status route.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GatewayHydration {
    /// The resource snapshot has not been published yet.
    Hydrating,
    /// The resource snapshot is published and current.
    Ready,
    /// Hydration or publication failed.
    Failed,
}

impl GatewayHydration {
    /// Parse the server's stable string representation.
    ///
    /// # Errors
    ///
    /// Returns an operational error for an unknown value.
    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "hydrating" => Ok(Self::Hydrating),
            "ready" => Ok(Self::Ready),
            "failed" => Ok(Self::Failed),
            _ => Err(CliError::operational("server returned an unknown hydration state")),
        }
    }

    /// Stable non-secret label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hydrating => "hydrating",
            Self::Ready => "ready",
            Self::Failed => "failed",
        }
    }
}

/// Tenant/instance identity served by a gateway.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatusIdentity {
    /// Configured tenant identifier.
    pub tenant_id: String,
    /// Configured instance identifier.
    pub instance_id: String,
}

/// Bootstrap state embedded in the aggregate status.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatusBootstrap {
    /// Whether the one-time bootstrap credential has been consumed.
    pub bootstrapped: bool,
    /// Whether bootstrap is still available.
    pub bootstrap_available: bool,
}

/// The CLI's stable, non-secret aggregate status document.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatusDocument {
    /// Configured tenant/instance identity.
    pub identity: StatusIdentity,
    /// Whether the gateway is semantically ready.
    pub ready: bool,
    /// Hydration state.
    pub hydration: GatewayHydration,
    /// Active published resource revision, if any.
    pub revision: Option<u64>,
    /// Bootstrap state.
    pub bootstrap: StatusBootstrap,
}

impl StatusDocument {
    /// Decode the server status shape.
    ///
    /// The current server returns flat `tenant_id`/`instance_id` and
    /// `bootstrap_consumed` fields. The CLI emits the stable nested shape
    /// required by the standalone contract, so both representations are
    /// accepted here.
    ///
    /// # Errors
    ///
    /// Returns an operational error when required fields are missing or
    /// malformed. Raw response bodies are never included.
    #[expect(clippy::too_many_lines, reason = "flat and nested wire shapes are decoded together")]
    pub fn from_server(value: &Value) -> Result<Self> {
        let identity = if let Some(identity) = value.get("identity") {
            StatusIdentity {
                tenant_id: text_field(identity, "tenant_id")?,
                instance_id: text_field(identity, "instance_id")?,
            }
        } else {
            StatusIdentity {
                tenant_id: text_field(value, "tenant_id")?,
                instance_id: text_field(value, "instance_id")?,
            }
        };
        let hydration = GatewayHydration::parse(
            value
                .get("hydration")
                .and_then(Value::as_str)
                .ok_or_else(|| CliError::operational("server status is missing hydration"))?,
        )?;
        let revision = match value.get("revision") {
            Some(Value::Null) | None => None,
            Some(value) => Some(
                value
                    .as_u64()
                    .ok_or_else(|| CliError::operational("server status revision is invalid"))?,
            ),
        };
        let ready = value
            .get("ready")
            .and_then(Value::as_bool)
            .ok_or_else(|| CliError::operational("server status is missing ready"))?;
        let bootstrap = if let Some(bootstrap) = value.get("bootstrap") {
            StatusBootstrap {
                bootstrapped: bootstrap
                    .get("bootstrapped")
                    .and_then(Value::as_bool)
                    .ok_or_else(|| CliError::operational("server bootstrap status is invalid"))?,
                bootstrap_available: bootstrap
                    .get("bootstrap_available")
                    .and_then(Value::as_bool)
                    .ok_or_else(|| CliError::operational("server bootstrap availability is invalid"))?,
            }
        } else {
            let consumed = value
                .get("bootstrap_consumed")
                .and_then(Value::as_bool)
                .ok_or_else(|| CliError::operational("server status is missing bootstrap state"))?;
            StatusBootstrap {
                bootstrapped: consumed,
                bootstrap_available: !consumed,
            }
        };
        Ok(Self {
            identity,
            ready,
            hydration,
            revision,
            bootstrap,
        })
    }

    /// Whether this status belongs to the expected tenant/instance.
    #[must_use]
    pub fn has_identity(&self, tenant_id: &str, instance_id: &str) -> bool {
        self.identity.tenant_id == tenant_id && self.identity.instance_id == instance_id
    }

    /// Whether this status is a fully hydrated, ready instance.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.ready && self.hydration == GatewayHydration::Ready && self.revision.is_some()
    }
}

/// Read a required string field without echoing the containing document.
fn text_field(value: &Value, field: &str) -> Result<String> {
    value
        .get(field)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| CliError::operational(format!("server status is missing {field}")))
}


/// Fetch aggregate status with an explicit credential.
///
/// # Errors
///
/// Returns a bounded, non-secret transport, HTTP, or decoding error.
pub fn fetch_status(context: &Context, credential: Credential) -> Result<StatusDocument> {
    let client = HttpClient::with_timeout(context, credential, ApiOrigin::Admin, crate::http::REQUEST_TIMEOUT)?;
    let response = client.get("/admin/v1/status", &[], None)?;
    StatusDocument::from_server(&response.body)
}

/// Fetch aggregate status with a bootstrap token.
///
/// # Errors
///
/// Returns a bounded, non-secret transport, HTTP, or decoding error.
pub fn fetch_status_with_token(context: &Context, token: &str) -> Result<StatusDocument> {
    fetch_status(context, Credential::BootstrapToken(SecretValue::new(token.to_owned())))
}

/// Fetch aggregate status with a local admin key.
///
/// # Errors
///
/// Returns a bounded, non-secret transport, HTTP, or decoding error.
pub fn fetch_status_with_key(context: &Context, key: &str) -> Result<StatusDocument> {
    fetch_status(context, Credential::AdminKey(SecretValue::new(key.to_owned())))
}

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(clippy::unwrap_used, reason = "tests")]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn flat_server_status_is_normalized_for_the_cli_contract() {
        let status = StatusDocument::from_server(&json!({
            "status": "ok",
            "tenant_id": "tenant-a",
            "instance_id": "gateway-a",
            "hydration": "ready",
            "revision": 3,
            "ready": true,
            "bootstrap_consumed": false,
            "checks": {}
        }))
        .unwrap();
        assert_eq!(status.identity.tenant_id, "tenant-a");
        assert!(!status.bootstrap.bootstrapped);
        assert!(status.bootstrap.bootstrap_available);
        assert!(status.is_ready());
    }

    #[test]
    fn nested_status_is_accepted_without_a_raw_body_error() {
        let status = StatusDocument::from_server(&json!({
            "identity": {"tenant_id": "tenant-a", "instance_id": "gateway-a"},
            "hydration": "hydrating",
            "revision": null,
            "ready": false,
            "bootstrap": {"bootstrapped": true, "bootstrap_available": false}
        }))
        .unwrap();
        assert!(!status.is_ready());
        assert_eq!(status.revision, None);
        let rendered = serde_json::to_value(&status).unwrap();
        assert!(rendered.get("tenant_id").is_none());
        assert_eq!(
            rendered
                .get("identity")
                .and_then(|identity| identity.get("instance_id"))
                .and_then(Value::as_str),
            Some("gateway-a")
        );
        assert!(!rendered.to_string().contains("bootstrap_consumed"));
    }

    #[test]
    fn malformed_status_does_not_echo_the_body() {
        let error = StatusDocument::from_server(&json!({"secret": "do-not-echo"})).unwrap_err();
        assert!(!error.to_string().contains("do-not-echo"));
    }
}
