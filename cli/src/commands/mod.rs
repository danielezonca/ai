// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Command implementations.

pub(crate) mod admin;
pub(crate) mod catalog;
pub(crate) mod config;
pub(crate) mod keys;
pub(crate) mod probe;
pub(crate) mod reject;
pub(crate) mod version;

use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use crate::{
    context::{Context, CredentialRef},
    error::{CliError, Result},
    http::{Credential, HttpClient, SecretValue},
    paths::{Env, StatePaths},
    secure_fs::read_secret,
};

/// Build an authenticated client for a resolved context.
///
/// # Errors
///
/// Returns an error when the context has no credential, the credential file
/// is unsafe, or the client cannot be constructed.
pub(crate) fn authenticated_client(context: &Context) -> Result<HttpClient> {
    let credential = load_credential(&context.credential)?;
    HttpClient::new(context, credential)
}

/// Load the credential referenced by a context.
///
/// # Errors
///
/// Returns an error when no credential is configured or the file is unsafe.
pub(crate) fn load_credential(reference: &CredentialRef) -> Result<Credential> {
    match reference {
        CredentialRef::None => Err(CliError::usage(
            "no credential is configured for this context; use `praxis config set-context` with \
             --admin-key-file or --bootstrap-token-file",
        )),
        CredentialRef::AdminKey { path } => Ok(Credential::AdminKey(SecretValue::new(read_secret(path)?))),
        CredentialRef::BootstrapToken { path } => Ok(Credential::BootstrapToken(SecretValue::new(read_secret(path)?))),
    }
}

/// Resolve the credential directory for a context.
///
/// # Errors
///
/// Returns an error when the default state root cannot be resolved.
pub(crate) fn credentials_dir(env: &Env, context_name: &str, context: &Context) -> Result<PathBuf> {
    if let Some(state_dir) = &context.state_dir {
        Ok(state_dir.join("credentials"))
    } else {
        Ok(StatePaths::for_context(env, context_name)?.credentials_dir())
    }
}

/// Extract the stable list envelope from a server response.
///
/// The returned document always has exactly `revision`, `items`, and
/// `next_cursor`, with secret-bearing fields removed recursively.
///
/// # Errors
///
/// Returns an operational error when `items` is missing or not an array.
pub(crate) fn page_envelope(mut body: Value) -> Result<Value> {
    crate::output::strip_secret_fields(&mut body);
    let revision = body.get("revision").cloned().unwrap_or(Value::Null);
    let items = body
        .get("items")
        .cloned()
        .filter(Value::is_array)
        .ok_or_else(|| CliError::operational("server list response is missing an items array"))?;
    let next_cursor = body.get("next_cursor").cloned().unwrap_or(Value::Null);
    Ok(json!({"revision": revision, "items": items, "next_cursor": next_cursor}))
}

/// Ensure an output path does not name an existing object.
///
/// # Errors
///
/// Returns an operational error when the path already exists.
pub(crate) fn preflight_new_output(path: &Path) -> Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Err(CliError::operational(format!(
            "refusing to overwrite existing credential file {}",
            path.display()
        ))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(CliError::operational(format!(
            "could not inspect credential destination {}: {error}",
            path.display()
        ))),
    }
}
