// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Consumer API-key commands.

use std::{collections::BTreeMap, path::PathBuf};

use chrono::DateTime;
use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use crate::{
    args::{KeyCreateArgs, KeyRevokeArgs, KeyValidateArgs, KeysCommand, ListArgs},
    commands::{authenticated_client, credentials_dir, page_envelope, preflight_new_output},
    context::Context,
    error::{CliError, EXIT_INVALID_KEY, EXIT_OK, Result},
    output::{Output, strip_secret_fields},
    paths::Env,
    secure_fs::{ensure_directory, ensure_private_directory, write_new_secret},
};

/// Run one consumer-key command.
///
/// # Errors
///
/// Returns a usage, HTTP, or filesystem error without printing key material.
pub(crate) fn run(
    command: KeysCommand,
    context_name: &str,
    context: &Context,
    env: &Env,
    output: Output,
) -> Result<u8> {
    match command {
        KeysCommand::List(args) => list(&args, context, output),
        KeysCommand::Create(args) => create(&args, context_name, context, env, output),
        KeysCommand::Revoke(args) => revoke(&args, context, output),
        KeysCommand::Validate(args) => validate(&args, context, output),
        KeysCommand::External(args) => Err(crate::commands::reject::keys(&args)),
    }
}

/// Validate all local `keys create` arguments before any network access.
///
/// # Errors
///
/// Returns a usage error for rejected quickstart flags or malformed local
/// arguments.
pub(crate) fn validate_create_args(args: &KeyCreateArgs) -> Result<()> {
    if args.owner.is_some() {
        return Err(CliError::usage(
            "`keys create --owner` is not supported; use --username, repeated --group, and --subscription",
        ));
    }
    if args.expires_in.is_some() {
        return Err(CliError::usage(
            "`keys create --expires-in` is not supported; use absolute --expires-at <RFC3339>",
        ));
    }
    if args.token_limit.is_some() {
        return Err(CliError::usage(
            "token limits are not supported; use subscription/model entitlements instead",
        ));
    }
    if let Some(id) = &args.id {
        validate_key_id(id)?;
    }
    if let Some(expires_at) = &args.expires_at {
        DateTime::parse_from_rfc3339(expires_at)
            .map_err(|_error| CliError::usage("--expires-at must be an absolute RFC 3339 timestamp"))?;
    }
    parse_labels(&args.label)?;
    Ok(())
}

/// List one page of consumer keys.
fn list(args: &ListArgs, context: &Context, output: Output) -> Result<u8> {
    let client = authenticated_client(context)?;
    let mut query = Vec::new();
    args.append_query(&mut query);
    let response = client.get("/admin/v1/api-keys", &query, None)?;
    let mut page = page_envelope(response.body)?;
    client.redact_json(&mut page, None);
    if output.is_json() {
        Output::json(&page)?;
    } else {
        let mut lines = vec!["ID  USERNAME  SUBSCRIPTION  STATUS".to_owned()];
        for item in page.get("items").and_then(Value::as_array).into_iter().flatten() {
            lines.push(format!(
                "{}  {}  {}  {}",
                text_field(item, "id"),
                text_field(item, "username"),
                text_field(item, "subscription"),
                text_field(item, "status")
            ));
        }
        Output::human(&lines.join("\n"))?;
    }
    Ok(EXIT_OK)
}

/// Create one consumer key and persist its one-time plaintext.
#[expect(
    clippy::too_many_lines,
    reason = "creation validates, writes, and renders one one-time credential"
)]
fn create(args: &KeyCreateArgs, context_name: &str, context: &Context, env: &Env, output: Output) -> Result<u8> {
    validate_create_args(args)?;
    let labels = parse_labels(&args.label)?;
    let destination_dir = match &args.output {
        Some(path) => path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .map_or_else(|| PathBuf::from("."), std::path::Path::to_path_buf),
        None => credentials_dir(env, context_name, context)?,
    };
    if args.output.is_some() {
        ensure_directory(&destination_dir)?;
    } else {
        ensure_private_directory(&destination_dir)?;
    }
    if let Some(path) = &args.output {
        preflight_new_output(path)?;
    } else if let Some(id) = &args.id {
        preflight_new_output(&destination_dir.join(format!("{id}.key")))?;
    }

    let mut body = Map::new();
    if let Some(id) = &args.id {
        body.insert("id".to_owned(), json!(id));
    }
    body.insert("username".to_owned(), json!(args.username));
    body.insert("groups".to_owned(), json!(args.group));
    body.insert("subscription".to_owned(), json!(args.subscription));
    if let Some(name) = &args.name {
        body.insert("name".to_owned(), json!(name));
    }
    if let Some(description) = &args.description {
        body.insert("description".to_owned(), json!(description));
    }
    body.insert("labels".to_owned(), json!(labels));
    if let Some(expires_at) = &args.expires_at {
        body.insert("expires_at".to_owned(), json!(expires_at));
    }
    body.insert("ephemeral".to_owned(), json!(args.ephemeral));

    let client = authenticated_client(context)?;
    let response = client.post("/admin/v1/api-keys", Some(&Value::Object(body)), None, None)?;
    let mut response_body = response.body;
    let key_id = response_body
        .get("api_key")
        .and_then(|value| value.get("id"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| CliError::operational("server create response is missing api_key.id"))?;
    validate_key_id(&key_id)?;
    let plaintext = Zeroizing::new(
        response_body
            .get("plaintext")
            .and_then(Value::as_str)
            .ok_or_else(|| CliError::operational("server create response is missing one-time key material"))?
            .to_owned(),
    );
    if !plaintext.starts_with("sk-oai-") || plaintext.chars().any(char::is_control) {
        return Err(CliError::operational(
            "server returned malformed one-time key material; it was not written",
        ));
    }
    strip_secret_fields(&mut response_body);
    let destination = args
        .output
        .clone()
        .unwrap_or_else(|| destination_dir.join(format!("{key_id}.key")));
    if args.output.is_none() && args.id.is_none() {
        preflight_new_output(&destination)?;
    }
    let line = Zeroizing::new(format!("{}\n", plaintext.as_str()));
    write_new_secret(&destination, line.as_str())?;

    let api_key = response_body.get("api_key").cloned().unwrap_or(Value::Null);
    let revision = response_body.get("revision").cloned().unwrap_or(Value::Null);
    let value = json!({
        "revision": revision,
        "api_key": api_key,
        "credential_file": destination,
    });
    let human = format!(
        "created API key {}\ncredential file: {}",
        text_field(&api_key, "id"),
        destination.display()
    );
    output.emit(&value, &human)?;
    Ok(EXIT_OK)
}

/// Revoke one consumer key, fetching the current revision when omitted.
fn revoke(args: &KeyRevokeArgs, context: &Context, output: Output) -> Result<u8> {
    validate_key_path_id(&args.id)?;
    let client = authenticated_client(context)?;
    let revision = if let Some(revision) = args.revision {
        revision
    } else {
        let path = format!("/admin/v1/api-keys/{}", args.id);
        let response = client.get(&path, &[], None)?;
        response
            .body
            .get("revision")
            .and_then(Value::as_u64)
            .ok_or_else(|| CliError::operational("server key response is missing a revision"))?
    };
    let path = format!("/admin/v1/api-keys/{}/revoke", args.id);
    let response = client.post(&path, None, Some(revision), None)?;
    let mut body = response.body;
    strip_secret_fields(&mut body);
    client.redact_json(&mut body, None);
    let value = json!({
        "revision": body.get("revision").cloned().unwrap_or(Value::Null),
        "revoked": body.get("revoked").cloned().unwrap_or(Value::Bool(true)),
    });
    output.emit(&value, &format!("revoked API key {} (revision {revision})", args.id))?;
    Ok(EXIT_OK)
}

/// Validate one consumer key read from an owner-only file.
fn validate(args: &KeyValidateArgs, context: &Context, output: Output) -> Result<u8> {
    let key = Zeroizing::new(crate::secure_fs::read_secret(&args.key_file)?);
    let client = authenticated_client(context)?;
    let body = json!({"key": key.as_str()});
    let response = client.post("/admin/v1/api-keys/validate", Some(&body), None, Some(key.as_str()))?;
    let mut response_body = response.body;
    client.redact_json(&mut response_body, Some(key.as_str()));
    strip_secret_fields(&mut response_body);
    let valid = response_body
        .get("valid")
        .and_then(Value::as_bool)
        .ok_or_else(|| CliError::operational("server validation response is missing valid"))?;
    let reason = response_body.get("reason").cloned().unwrap_or(Value::Null);
    let api_key = response_body.get("api_key").cloned().unwrap_or(Value::Null);
    let revision = response_body.get("revision").cloned().unwrap_or(Value::Null);
    let value = json!({
        "valid": valid,
        "reason": reason,
        "api_key": api_key,
        "revision": revision,
    });
    let human = if valid {
        "valid: true".to_owned()
    } else {
        format!("valid: false (reason: {})", reason.as_str().unwrap_or("unknown"))
    };
    output.emit(&value, &human)?;
    Ok(if valid { EXIT_OK } else { EXIT_INVALID_KEY })
}

/// Parse and validate a public consumer key id.
fn validate_key_id(id: &str) -> Result<()> {
    if id.is_empty() || id.len() > 64 || !id.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
        return Err(CliError::usage(
            "--id must be a non-empty base62 string of at most 64 characters",
        ));
    }
    Ok(())
}

/// Validate a key id used in a URL path.
fn validate_key_path_id(id: &str) -> Result<()> {
    if id.is_empty() || id.len() > 512 || !id.bytes().all(|byte| byte.is_ascii_graphic() && byte != b'/') {
        return Err(CliError::usage("API key id is not a valid path identifier"));
    }
    Ok(())
}

/// Parse repeated `KEY=VALUE` labels.
fn parse_labels(labels: &[String]) -> Result<BTreeMap<String, String>> {
    let mut parsed = BTreeMap::new();
    for label in labels {
        let (key, value) = label
            .split_once('=')
            .ok_or_else(|| CliError::usage(format!("invalid --label {label:?}; expected KEY=VALUE")))?;
        if key.is_empty() {
            return Err(CliError::usage("--label key must not be empty"));
        }
        if parsed.insert(key.to_owned(), value.to_owned()).is_some() {
            return Err(CliError::usage(format!("duplicate --label key {key:?}")));
        }
    }
    Ok(parsed)
}

/// Read a text field from a JSON object for human tables.
fn text_field<'a>(value: &'a Value, field: &str) -> &'a str {
    value.get(field).and_then(Value::as_str).unwrap_or("-")
}

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(clippy::expect_used, clippy::too_many_lines, clippy::unwrap_used, reason = "tests")]
mod tests {
    use super::*;

    #[test]
    fn labels_require_key_value_and_unique_keys() {
        let labels = parse_labels(&["env=test".to_owned(), "team=ml=platform".to_owned()]).unwrap();
        assert_eq!(labels.get("env").map(String::as_str), Some("test"));
        assert_eq!(labels.get("team").map(String::as_str), Some("ml=platform"));
        assert!(parse_labels(&["missing-separator".to_owned()]).is_err());
        assert!(parse_labels(&["=value".to_owned()]).is_err());
        assert!(parse_labels(&["a=1".to_owned(), "a=2".to_owned()]).is_err());
    }

    #[test]
    fn key_ids_used_in_paths_and_filenames_are_restricted() {
        assert!(validate_key_id("demokey").is_ok());
        assert!(validate_key_id("Key123").is_ok());
        for invalid in ["", "has/slash", "../escape", "white space", "üñí", &"a".repeat(65)] {
            assert!(validate_key_id(invalid).is_err(), "{invalid:?} must be rejected");
        }
        assert!(validate_key_path_id("demokey").is_ok());
        assert!(validate_key_path_id("key-a").is_ok());
        assert!(validate_key_path_id("ns/key").is_err());
        assert!(validate_key_path_id("").is_err());
    }

    #[test]
    fn quickstart_create_flags_have_actionable_messages() {
        let base = KeyCreateArgs {
            username: "alice".to_owned(),
            subscription: "sub-a".to_owned(),
            id: None,
            group: Vec::new(),
            name: None,
            description: None,
            label: Vec::new(),
            expires_at: None,
            ephemeral: false,
            output: None,
            owner: Some("alice".to_owned()),
            expires_in: None,
            token_limit: None,
        };
        let message = validate_create_args(&base).unwrap_err().to_string();
        assert!(message.contains("--username"));
        assert!(message.contains("--subscription"));
    }
}
