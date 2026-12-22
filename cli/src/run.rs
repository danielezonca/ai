// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! `praxis run`: one-shot initialization and host/container supervision.

use std::{
    process::Child,
    thread,
    time::{Duration, Instant},
};

use serde_json::{Value, json};

use crate::{
    args::RunArgs,
    bootstrap::{LocalAdminKey, load_marker},
    commands::load_credential,
    context::{Context, ContextStore, CredentialRef},
    error::{CliError, EXIT_OK, Result},
    http::Credential,
    output::Output,
    paths::{Env, StatePaths},
    runtime::{RuntimeMode, RuntimeState, StateLock, load_runtime},
    status::{StatusDocument, fetch_status},
};

pub(crate) mod container;
pub(crate) mod host;

/// Result of a successful start/adoption, including an optional attached child.
pub(crate) struct RunReport {
    /// Stable non-secret JSON document.
    pub(crate) value: Value,
    /// Attached server child for `--foreground`.
    pub(crate) child: Option<Child>,
}

/// Run `praxis run`.
///
/// # Errors
///
/// Returns usage errors for mode/flag mismatches and operational errors for
/// lock, runtime, initialization, and readiness failures.
#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "run keeps lock, mode, recovery, and output ordering explicit"
)]
pub(crate) fn run(
    args: &RunArgs,
    context_name: &str,
    context: &Context,
    store: &ContextStore,
    env: &Env,
    output: Output,
) -> Result<u8> {
    if args.config.is_some() {
        return Err(CliError::usage(
            "`praxis run -c/--config` is not supported; use the generated core config/state instead",
        ));
    }
    let state = state_paths(context_name, context, env)?;
    let runtime = load_runtime(&state.root)?;
    let mode = args.mode.unwrap_or(runtime.mode);
    if mode != runtime.mode {
        return Err(CliError::operational(format!(
            "requested mode {} does not match initialized mode {}; re-run init with the same mode or use a fresh state directory",
            mode.as_str(),
            runtime.mode.as_str()
        )));
    }
    let timeout = parse_duration(&args.timeout)?;
    if args.dry_run {
        return dry_run(&runtime, &state, args.mode, output);
    }
    let lock_timeout = parse_duration(&args.lock_timeout)?;
    let lock = StateLock::acquire(&state.root, lock_timeout)?;
    let report = match mode {
        RuntimeMode::Host => host::start(context_name, context, &state, &runtime, args, timeout),
        RuntimeMode::Container => container::start(context_name, context, &state, &runtime, args, timeout),
    };
    let report = match report {
        Ok(report) => report,
        Err(error) => {
            if load_marker(&state)?.is_some() {
                return match crate::bootstrap::recover_pending_for_run(context_name, context, store, &state) {
                    Ok(()) => Err(error),
                    Err(recovery) => Err(recovery),
                };
            }
            return Err(error);
        },
    };
    let pending = load_marker(&state)?.is_some();
    if pending {
        return crate::bootstrap::recover_pending_for_run(context_name, context, store, &state).map(|()| EXIT_OK);
    }
    lock.release()?;
    if output.is_json() {
        Output::json(&report.value)?;
    } else {
        Output::human(&human_report(&report.value))?;
    }
    if args.foreground {
        wait_for_child(report.child)?;
    }
    Ok(EXIT_OK)
}

/// Resolve state for the selected context.
fn state_paths(context_name: &str, context: &Context, env: &Env) -> Result<StatePaths> {
    if let Some(state_dir) = &context.state_dir {
        Ok(StatePaths::new(state_dir))
    } else {
        StatePaths::for_context(env, context_name)
    }
}


/// Load the credential for readiness, preferring a pending local admin key
/// when the context still references the bootstrap token.
///
/// # Errors
///
/// Returns an operational error when no readable credential exists.
pub(crate) fn readiness_credential(context: &Context, state: &StatePaths) -> Result<Credential> {
    if let CredentialRef::AdminKey { path } = &context.credential {
        return load_credential(&CredentialRef::AdminKey { path: path.clone() });
    }
    if let Some(marker) = load_marker(state)?
        && let Ok(key) = LocalAdminKey::read(&marker.destination)
        && key.matches_hash(&marker.key_id, &marker.key_hash)
    {
        return Ok(key.credential());
    }
    load_credential(&context.credential)
}

/// Poll the aggregate status endpoint until the gateway is ready.
///
/// # Errors
///
/// Returns an operational error on terminal authentication/identity failures
/// or when the deadline expires.
#[expect(clippy::too_many_lines, reason = "the polling state machine stays in one loop")]
pub(crate) fn wait_until_ready(context: &Context, state: &StatePaths, timeout: Duration) -> Result<StatusDocument> {
    let deadline = Instant::now() + timeout;
    let mut last_error;
    loop {
        let credential = readiness_credential(context, state)?;
        match fetch_status(context, credential) {
            Ok(status) if status.is_ready() => return Ok(status),
            Ok(status) if status.hydration == crate::status::GatewayHydration::Failed => {
                return Err(CliError::operational(
                    "gateway hydration failed; inspect the server log",
                ));
            },
            Ok(status) => {
                last_error = format!(
                    "gateway is {} (hydration: {})",
                    if status.ready { "ready" } else { "not ready" },
                    status.hydration.as_str()
                );
            },
            Err(error) => {
                if matches!(error.http_status(), Some(401 | 403)) {
                    if let Some(token) = bootstrap_fallback(context, state)? {
                        match fetch_status(context, token) {
                            Ok(status) if status.is_ready() => return Ok(status),
                            Ok(status) => {
                                last_error = format!("gateway is not ready (hydration: {})", status.hydration.as_str());
                            },
                            Err(fallback_error) => {
                                return Err(fallback_error);
                            },
                        }
                    } else {
                        return Err(error);
                    }
                } else {
                    last_error = error.to_string();
                }
            },
        }
        if Instant::now() >= deadline {
            return Err(CliError::operational(format!(
                "timed out waiting for gateway readiness: {last_error}"
            )));
        }
        sleep_for(Duration::from_millis(100));
    }
}

/// Build a bootstrap-token fallback when a pending admin key is not accepted.
fn bootstrap_fallback(context: &Context, state: &StatePaths) -> Result<Option<Credential>> {
    if load_marker(state)?.is_none() {
        return Ok(None);
    }
    let path = match &context.credential {
        CredentialRef::BootstrapToken { path } => path.clone(),
        _ => state.bootstrap_token(),
    };
    if !path.is_file() {
        return Ok(None);
    }
    Ok(Some(Credential::BootstrapToken(crate::http::SecretValue::new(
        crate::secure_fs::read_secret(&path)?,
    ))))
}

/// Parse a short duration such as `250ms`, `10s`, or `2m`.
///
/// # Errors
///
/// Returns a usage error for an unsupported or zero-length duration.
pub(crate) fn parse_duration(value: &str) -> Result<Duration> {
    let split = value
        .find(|character: char| !character.is_ascii_digit())
        .unwrap_or(value.len());
    let (number, suffix) = value.split_at(split);
    let amount: u64 = number
        .parse()
        .map_err(|_error| CliError::usage(format!("invalid duration {value:?}; use e.g. 250ms, 10s, or 2m")))?;
    if amount == 0 {
        return Ok(Duration::from_millis(0));
    }
    let duration = match suffix {
        "ms" => Duration::from_millis(amount),
        "s" | "" => Duration::from_secs(amount),
        "m" => Duration::from_secs(amount.saturating_mul(60)),
        _ => {
            return Err(CliError::usage(format!(
                "invalid duration {value:?}; use e.g. 250ms, 10s, or 2m"
            )));
        },
    };
    Ok(duration)
}

/// Render the non-secret human run summary.
fn human_report(value: &Value) -> String {
    let mode = value.get("mode").and_then(Value::as_str).unwrap_or("-");
    let admin = value.get("admin_url").and_then(Value::as_str).unwrap_or("-");
    let consumer = value.get("consumer_url").and_then(Value::as_str).unwrap_or("-");
    let ready = value.get("ready").and_then(Value::as_bool).unwrap_or_default();
    let already = value
        .get("already_running")
        .and_then(Value::as_bool)
        .unwrap_or_default();
    format!("mode: {mode}\nready: {ready}\nalready_running: {already}\nadmin: {admin}\nconsumer: {consumer}")
}

/// Wait for an attached server child.
fn wait_for_child(child: Option<Child>) -> Result<()> {
    let Some(mut child) = child else {
        return Ok(());
    };
    child
        .wait()
        .map_err(|error| CliError::operational(format!("could not wait for the server: {error}")))?;
    Ok(())
}

/// Print a non-secret execution plan without changing state.
#[expect(clippy::too_many_lines, reason = "host and container plan shapes are explicit")]
fn dry_run(
    runtime: &RuntimeState,
    state: &StatePaths,
    requested_mode: Option<RuntimeMode>,
    output: Output,
) -> Result<u8> {
    let mode = requested_mode.unwrap_or(runtime.mode);
    let value = match mode {
        RuntimeMode::Host => json!({
            "mode": "host",
            "state_dir": state.root,
            "initialized": state.initialized_file().exists(),
            "server": {
                "binary": runtime.host.as_ref().map(|host| &host.binary),
                "argv": ["--config", state.config_dir().join("praxis.yaml").to_string_lossy()],
                "pid_file": state.pid_file(),
                "log_file": state.server_log(),
            },
            "init": {
                "argv": [
                    "--init-resources", state.init_dir().join("resources.yaml").to_string_lossy(),
                    "--resource-db", RuntimeState::database_url(&state.root),
                    "--admin-bootstrap-file", state.bootstrap_token().to_string_lossy(),
                ],
                "log_file": state.init_log(),
            }
        }),
        RuntimeMode::Container => {
            let container = runtime.container.as_ref();
            json!({
                "mode": "container",
                "state_dir": state.root,
                "initialized": state.initialized_file().exists(),
                "runtime": container.map(|value| &value.runtime),
                "image": container.map(|value| &value.image),
                "container": container.map(|value| &value.name),
                "volume": container.map(|value| &value.volume),
                "mount": "/var/lib/praxis",
                "init_archive_entries": if state.initialized_file().exists() {
                    json!(["praxis.yaml", "upstream-token"])
                } else {
                    json!(["praxis.yaml", "upstream-token", "resources.yaml", "bootstrap-token"])
                },
                "server_argv": ["--config", "/var/lib/praxis/runtime-config/praxis.yaml"],
            })
        },
    };
    if output.is_json() {
        Output::json(&value)?;
    } else {
        Output::human(&serde_json::to_string_pretty(&value).unwrap_or_default())?;
    }
    Ok(EXIT_OK)
}

/// Sleep in the synchronous CLI.
#[expect(
    clippy::disallowed_methods,
    reason = "the CLI is synchronous; no async runtime exists"
)]
fn sleep_for(duration: Duration) {
    thread::sleep(duration);
}

/// Build a non-secret initialized marker.
pub(crate) fn initialized_marker(
    context_name: &str,
    runtime: &RuntimeState,
    store: String,
) -> Result<crate::runtime::InitializedState> {
    Ok(crate::runtime::InitializedState {
        version: crate::runtime::INITIALIZED_STATE_VERSION,
        context: context_name.to_owned(),
        mode: runtime.mode,
        tenant_id: runtime.tenant_id.clone(),
        instance_id: runtime.instance_id.clone(),
        runtime_id: runtime.runtime_id.clone(),
        store,
        init_id: random_hex(8)?,
    })
}

/// Generate a random lowercase hex identifier.
pub(crate) fn random_hex(bytes: usize) -> Result<String> {
    let mut buffer = vec![0_u8; bytes];
    getrandom::fill(&mut buffer).map_err(|_error| CliError::operational("could not generate a random identifier"))?;
    let mut output = String::with_capacity(bytes * 2);
    for byte in buffer {
        output.push(char::from_digit(u32::from(byte >> 4), 16).unwrap_or('0'));
        output.push(char::from_digit(u32::from(byte & 0x0F), 16).unwrap_or('0'));
    }
    Ok(output)
}

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(clippy::unwrap_used, reason = "tests")]
mod tests {
    use super::*;

    #[test]
    fn durations_accept_supported_suffixes() {
        assert_eq!(parse_duration("250ms").unwrap(), Duration::from_millis(250));
        assert_eq!(parse_duration("10s").unwrap(), Duration::from_secs(10));
        assert_eq!(parse_duration("2m").unwrap(), Duration::from_secs(120));
        assert_eq!(parse_duration("0").unwrap(), Duration::from_millis(0));
        assert!(parse_duration("10h").is_err());
        assert!(parse_duration("soon").is_err());
    }

    #[test]
    fn human_report_is_secret_free() {
        let value = json!({
            "mode": "host",
            "ready": true,
            "already_running": false,
            "admin_url": "http://127.0.0.1:1",
            "consumer_url": "http://127.0.0.1:2"
        });
        let text = human_report(&value);
        assert!(text.contains("host"));
        assert!(!text.contains("token"));
        assert!(!text.contains("key"));
    }
}
