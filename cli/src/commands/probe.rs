// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! `praxis ready` semantic probe and `praxis health` reachability probe.

use std::{
    thread,
    time::{Duration, Instant},
};

use serde_json::{Value, json};

use crate::{
    args::{HealthArgs, ReadyArgs},
    commands::load_credential,
    context::Context,
    error::{CliError, EXIT_OK, Result},
    http::{ApiOrigin, Credential, HttpClient},
    output::Output,
    status::{StatusDocument, fetch_status},
};

/// Run `praxis ready`.
///
/// # Errors
///
/// Returns an operational error when the gateway does not become ready before
/// the deadline or a terminal status error occurs.
#[expect(
    clippy::too_many_lines,
    reason = "the polling loop keeps terminal and retryable cases together"
)]
pub(crate) fn ready(args: &ReadyArgs, context: &Context, output: Output) -> Result<u8> {
    let timeout = crate::run::parse_duration(&args.timeout)?;
    let interval = crate::run::parse_duration(&args.interval)?;
    let deadline = Instant::now() + timeout;
    loop {
        let credential = load_credential(&context.credential)?;
        match fetch_status(context, credential) {
            Ok(status) if status.is_ready() => {
                emit_status(output, &status)?;
                return Ok(EXIT_OK);
            },
            Ok(status) if args.once => {
                emit_status(output, &status)?;
                return Err(CliError::operational(format!(
                    "gateway is not ready (hydration: {})",
                    status.hydration.as_str()
                )));
            },
            Ok(status) if status.hydration == crate::status::GatewayHydration::Failed => {
                return Err(CliError::operational("gateway hydration failed"));
            },
            Ok(_status) => {},
            Err(error) if args.once => return Err(error),
            Err(error) if error.http_status().is_some_and(|status| status == 401 || status == 403) => {
                return Err(error);
            },
            Err(_error) => {},
        }
        if Instant::now() >= deadline {
            return Err(CliError::operational(
                "timed out waiting for gateway readiness; the gateway is reachable but not ready",
            ));
        }
        sleep_for(interval.min(Duration::from_secs(5)));
    }
}

/// Sleep in the synchronous CLI.
#[expect(
    clippy::disallowed_methods,
    reason = "the CLI is synchronous; no async runtime exists"
)]
fn sleep_for(duration: Duration) {
    thread::sleep(duration);
}

/// Emit the normalized status document.
fn emit_status(output: Output, status: &StatusDocument) -> Result<()> {
    let value = serde_json::to_value(status)
        .map_err(|error| CliError::operational(format!("could not encode status output: {error}")))?;
    let human = format!(
        "ready: {}\nhydration: {}\nrevision: {}\nbootstrapped: {}",
        status.ready,
        status.hydration.as_str(),
        status
            .revision
            .map_or_else(|| "none".to_owned(), |revision| revision.to_string()),
        status.bootstrap.bootstrapped
    );
    output.emit(&value, &human)
}

/// Run `praxis health`.
///
/// # Errors
///
/// Returns an operational error only when output fails; the command itself
/// exits nonzero when either listener is unreachable.
pub(crate) fn health(args: &HealthArgs, context: &Context, output: Output) -> Result<u8> {
    let timeout = crate::run::parse_duration(&args.timeout)?;
    let (credential, credential_error) = match load_credential(&context.credential) {
        Ok(credential) => (credential, None),
        Err(error) => (Credential::None, Some(error.to_string())),
    };
    let admin_url = context.admin_url.clone();
    let admin = probe_listener(context, credential, ApiOrigin::Admin, timeout, &admin_url)?;
    let consumer_url = context.consumer_url.clone();
    let consumer = probe_listener(context, Credential::None, ApiOrigin::Consumer, timeout, &consumer_url)?;
    let reachable = admin.get("reachable").and_then(Value::as_bool).unwrap_or_default()
        && consumer.get("reachable").and_then(Value::as_bool).unwrap_or_default();
    let mut value = json!({
        "admin": admin,
        "consumer": consumer,
    });
    if let Some(error) = credential_error
        && let Some(object) = value.as_object_mut()
    {
        object.insert("credential_error".to_owned(), json!(error));
    }
    if output.is_json() {
        Output::json(&value)?;
    } else {
        Output::human(&format!(
            "admin: {}\nconsumer: {}",
            listener_line(value.get("admin").unwrap_or(&Value::Null)),
            listener_line(value.get("consumer").unwrap_or(&Value::Null))
        ))?;
    }
    Ok(if reachable { EXIT_OK } else { 1 })
}

/// Probe one listener and build its JSON status.
fn probe_listener(
    context: &Context,
    credential: Credential,
    origin: ApiOrigin,
    timeout: Duration,
    url: &str,
) -> Result<Value> {
    let path = match origin {
        ApiOrigin::Admin => "/admin/v1/status",
        ApiOrigin::Consumer => "/v1/models",
    };
    let client = HttpClient::with_timeout(context, credential, origin, timeout)?;
    Ok(match client.probe(path) {
        Ok(status) => json!({
            "url": url,
            "reachable": true,
            "http_status": status,
        }),
        Err(error) => json!({
            "url": url,
            "reachable": false,
            "http_status": Value::Null,
            "error": error.to_string(),
        }),
    })
}

/// Render one human listener line.
fn listener_line(value: &Value) -> String {
    let url = value.get("url").and_then(Value::as_str).unwrap_or("-");
    let reachable = value.get("reachable").and_then(Value::as_bool).unwrap_or_default();
    let status = value
        .get("http_status")
        .and_then(Value::as_u64)
        .map_or_else(|| "unreachable".to_owned(), |status| format!("HTTP {status}"));
    format!("{url} reachable={reachable} {status}")
}

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(clippy::unwrap_used, reason = "tests")]
mod tests {
    use super::*;

    #[test]
    fn human_listener_line_reports_actual_status() {
        let value = json!({"url": "http://127.0.0.1:1", "reachable": true, "http_status": 401});
        let line = listener_line(&value);
        assert!(line.contains("reachable=true"));
        assert!(line.contains("401"));
    }
}
