// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! `praxis admin bootstrap` and administrator-key commands.

use chrono::DateTime;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::{
    args::{AdminBootstrapArgs, AdminCommand, AdminKeyCreateArgs, AdminKeyRevokeArgs, AdminKeysCommand},
    bootstrap,
    commands::{authenticated_client, preflight_new_output},
    context::{Context, ContextStore},
    error::{CliError, EXIT_OK, Result},
    output::{Output, strip_secret_fields},
    paths::{Env, StatePaths},
    secure_fs::write_new_secret,
};

/// Run one admin command.
///
/// # Errors
///
/// Returns usage, HTTP, filesystem, or lock errors without exposing key
/// material.
#[expect(
    clippy::too_many_arguments,
    reason = "admin commands share one resolved context bundle"
)]
pub(crate) fn run(
    command: AdminCommand,
    context_name: &str,
    context: &Context,
    store: &ContextStore,
    env: &Env,
    output: Output,
) -> Result<u8> {
    match command {
        AdminCommand::Bootstrap(args) => bootstrap_command(&args, context_name, context, store, env, output),
        AdminCommand::Keys(command) => keys(command, context, output),
    }
}

/// Resolve state and run the bootstrap transaction.
#[expect(
    clippy::too_many_arguments,
    reason = "bootstrap needs the resolved context and state"
)]
fn bootstrap_command(
    args: &AdminBootstrapArgs,
    context_name: &str,
    context: &Context,
    store: &ContextStore,
    env: &Env,
    output: Output,
) -> Result<u8> {
    let state = state_paths(context_name, context, env)?;
    bootstrap::run(args, context_name, context, store, &state, output)
}

/// Dispatch administrator-key commands.
fn keys(command: AdminKeysCommand, context: &Context, output: Output) -> Result<u8> {
    match command {
        AdminKeysCommand::List => list(context, output),
        AdminKeysCommand::Create(args) => create(&args, context, output),
        AdminKeysCommand::Revoke(args) => revoke(&args, context, output),
        AdminKeysCommand::External(args) => Err(CliError::usage(format!(
            "unknown admin keys subcommand {:?}; use list, create, or revoke",
            args.first().map_or("", String::as_str)
        ))),
    }
}

/// List administrator-key metadata.
#[expect(
    clippy::too_many_lines,
    reason = "list rendering keeps the JSON and table shapes explicit"
)]
fn list(context: &Context, output: Output) -> Result<u8> {
    let client = authenticated_client(context)?;
    let response = client.get("/admin/v1/admin-keys", &[], None)?;
    let mut body = response.body;
    strip_secret_fields(&mut body);
    client.redact_json(&mut body, None);
    let revision = body.get("revision").cloned().unwrap_or(Value::Null);
    let items = body
        .get("items")
        .cloned()
        .filter(Value::is_array)
        .ok_or_else(|| CliError::operational("server admin-key response is missing an items array"))?;
    let value = json!({"revision": revision, "items": items});
    if output.is_json() {
        Output::json(&value)?;
    } else {
        let mut lines = vec!["ID  NAME  SCOPES  STATUS".to_owned()];
        for item in value.get("items").and_then(Value::as_array).into_iter().flatten() {
            lines.push(format!(
                "{}  {}  {}  {}",
                text(item, "id"),
                text(item, "name"),
                item.get("scopes")
                    .and_then(Value::as_array)
                    .map(|scopes| { scopes.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(",") })
                    .unwrap_or_default(),
                text(item, "status")
            ));
        }
        Output::human(&lines.join("\n"))?;
    }
    Ok(EXIT_OK)
}

/// Create one administrator key and write its one-time plaintext.
#[expect(clippy::too_many_lines, reason = "one-time key handling stays in one function")]
fn create(args: &AdminKeyCreateArgs, context: &Context, output: Output) -> Result<u8> {
    let scopes = parse_scopes(&args.scopes)?;
    if let Some(expires_at) = &args.expires_at {
        DateTime::parse_from_rfc3339(expires_at)
            .map_err(|_error| CliError::usage("--expires-at must be an absolute RFC 3339 timestamp"))?;
    }
    preflight_new_output(&args.output)?;
    let mut body = json!({"name": args.name, "scopes": scopes});
    if let Some(expires_at) = &args.expires_at
        && let Some(object) = body.as_object_mut()
    {
        object.insert("expires_at".to_owned(), json!(expires_at));
    }
    let client = authenticated_client(context)?;
    let response = client.post("/admin/v1/admin-keys", Some(&body), None, None)?;
    let mut response_body = response.body;
    let plaintext = Zeroizing::new(
        response_body
            .get("plaintext")
            .and_then(Value::as_str)
            .ok_or_else(|| CliError::operational("server create response is missing one-time key material"))?
            .to_owned(),
    );
    if !plaintext.starts_with("padmin-") || plaintext.chars().any(char::is_control) {
        return Err(CliError::operational(
            "server returned malformed one-time admin key material; it was not written",
        ));
    }
    let line = Zeroizing::new(format!("{}\n", plaintext.as_str()));
    write_new_secret(&args.output, line.as_str())?;
    strip_secret_fields(&mut response_body);
    let metadata = response_body.get("admin_key").cloned().unwrap_or(Value::Null);
    let revision = response_body.get("revision").cloned().unwrap_or(Value::Null);
    let value = json!({
        "revision": revision,
        "admin_key": metadata,
        "credential_file": args.output,
    });
    let human = format!(
        "created admin key {}\ncredential file: {}",
        text(&metadata, "id"),
        args.output.display()
    );
    output.emit(&value, &human)?;
    Ok(EXIT_OK)
}

/// Revoke one admin key, fetching the current revision when omitted.
fn revoke(args: &AdminKeyRevokeArgs, context: &Context, output: Output) -> Result<u8> {
    let client = authenticated_client(context)?;
    let revision = if let Some(revision) = args.revision {
        revision
    } else {
        let response = client.get("/admin/v1/admin-keys", &[], None)?;
        response
            .body
            .get("revision")
            .and_then(Value::as_u64)
            .ok_or_else(|| CliError::operational("server admin-key response is missing a revision"))?
    };
    let path = format!("/admin/v1/admin-keys/{}/revoke", args.id);
    let response = client.post(&path, None, Some(revision), None)?;
    let mut body = response.body;
    strip_secret_fields(&mut body);
    let value = json!({
        "revision": body.get("revision").cloned().unwrap_or(Value::Null),
        "revoked": body.get("revoked").cloned().unwrap_or(Value::Bool(true)),
    });
    output.emit(&value, &format!("revoked admin key {} (revision {revision})", args.id))?;
    Ok(EXIT_OK)
}

/// Validate and default the requested scope list.
fn parse_scopes(scopes: &[String]) -> Result<Vec<String>> {
    if scopes.is_empty() {
        return Ok(vec!["resources:read".to_owned()]);
    }
    for scope in scopes {
        if !matches!(
            scope.as_str(),
            "resources:read" | "resources:write" | "audit:read" | "admin:keys"
        ) {
            return Err(CliError::usage(format!(
                "unknown admin scope {scope:?}; use resources:read, resources:write, audit:read, or admin:keys"
            )));
        }
    }
    Ok(scopes.to_vec())
}

/// Resolve the state directory from context or the environment.
fn state_paths(context_name: &str, context: &Context, env: &Env) -> Result<StatePaths> {
    if let Some(state_dir) = &context.state_dir {
        Ok(StatePaths::new(state_dir))
    } else {
        StatePaths::for_context(env, context_name)
    }
}

/// Read a text field for human output.
fn text<'a>(value: &'a Value, field: &str) -> &'a str {
    value.get(field).and_then(Value::as_str).unwrap_or("-")
}

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(clippy::unwrap_used, reason = "tests")]
mod tests {
    use super::*;

    #[test]
    fn scopes_default_and_validate() {
        assert_eq!(parse_scopes(&[]).unwrap(), vec!["resources:read".to_owned()]);
        assert!(parse_scopes(&["admin:keys".to_owned()]).is_ok());
        let error = parse_scopes(&["root".to_owned()]).unwrap_err();
        assert!(error.to_string().contains("unknown admin scope"));
    }

    #[test]
    fn rejected_admin_key_subcommands_are_usage_errors() {
        let context = Context::new("http://127.0.0.1:9201", None).unwrap();
        let error = keys(
            AdminKeysCommand::External(vec!["rotate".to_owned()]),
            &context,
            Output::new(false),
        )
        .unwrap_err();
        assert_eq!(error.kind(), crate::error::ErrorKind::Usage);
    }
}
