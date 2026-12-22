// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Locally generated administrator keys and bootstrap marker reconciliation.

use std::{
    fmt, fs,
    path::{Path, PathBuf},
    thread,
    time::Duration,
};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use crate::{
    args::AdminBootstrapArgs,
    context::{Context, ContextStore, CredentialRef},
    error::{CliError, EXIT_OK, Result},
    http::{ApiOrigin, Credential, HttpClient, SecretValue},
    output::{Output, strip_secret_fields},
    paths::StatePaths,
    runtime::{StateLock, read_json, write_json_atomic},
    secure_fs::{ensure_private_directory, read_secret, remove_file_durable, write_new_secret},
    status::StatusDocument,
};

/// Domain separator used by the server's admin-key verifier.
const ADMIN_KEY_DOMAIN: &[u8] = b"praxis-admin-key\0";
/// Admin key prefix.
pub(crate) const ADMIN_KEY_PREFIX: &str = "padmin-";
/// Generated public id length.
pub(crate) const ADMIN_KEY_ID_CHARS: usize = 20;
/// Generated secret length.
pub(crate) const ADMIN_SECRET_CHARS: usize = 43;
/// Maximum ambiguous-POST attempts.
const MAX_POST_ATTEMPTS: u8 = 3;

/// Bootstrap pending-marker phase.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum BootstrapPhase {
    /// Key and marker are durable; no POST has been sent.
    Prepared,
    /// The POST may have reached the server.
    PostInFlight,
    /// The server confirmed this exact key.
    Published,
}

/// Durable bootstrap attempt state. Contains no secret material.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BootstrapMarker {
    /// Schema version.
    pub(crate) version: u32,
    /// Current phase.
    pub(crate) phase: BootstrapPhase,
    /// Context name.
    pub(crate) context: String,
    /// Canonical state directory.
    pub(crate) state_dir: PathBuf,
    /// Final admin-key destination.
    pub(crate) destination: PathBuf,
    /// Public admin key id.
    pub(crate) key_id: String,
    /// Admin key verifier.
    pub(crate) key_hash: String,
}

impl BootstrapMarker {
    /// Whether this marker belongs to the requested context/state/destination.
    #[must_use]
    pub(crate) fn matches(&self, context: &str, state_dir: &Path, destination: &Path) -> bool {
        self.context == context && self.state_dir == state_dir && self.destination == destination
    }
}

/// One locally generated or reused admin key.
pub(crate) struct LocalAdminKey {
    /// Public key id.
    pub(crate) key_id: String,
    /// Complete plaintext key.
    pub(crate) plaintext: Zeroizing<String>,
    /// Server verifier.
    pub(crate) key_hash: String,
    /// Destination file.
    pub(crate) path: PathBuf,
}

impl fmt::Debug for LocalAdminKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalAdminKey")
            .field("key_id", &self.key_id)
            .field("key_hash", &"[REDACTED]")
            .field("path", &self.path)
            .finish()
    }
}

impl LocalAdminKey {
    /// Generate a fresh admin key and verifier.
    ///
    /// # Errors
    ///
    /// Returns an operational error when the system CSPRNG fails.
    pub(crate) fn generate(path: PathBuf) -> Result<Self> {
        let key_id = random_base62(ADMIN_KEY_ID_CHARS)?;
        let secret = random_base62(ADMIN_SECRET_CHARS)?;
        Ok(Self::from_parts(path, &key_id, &secret))
    }

    /// Build a key from generated parts.
    fn from_parts(path: PathBuf, key_id: &str, secret: &str) -> Self {
        let key_hash = hash_admin_key_parts(key_id, secret);
        let plaintext = Zeroizing::new(format!("{ADMIN_KEY_PREFIX}{key_id}_{secret}"));
        Self {
            key_id: key_id.to_owned(),
            plaintext,
            key_hash,
            path,
        }
    }

    /// Read and validate a `padmin-{id}_{secret}` file.
    ///
    /// # Errors
    ///
    /// Returns an operational error when the file is unsafe or malformed.
    pub(crate) fn read(path: &Path) -> Result<Self> {
        let plaintext = Zeroizing::new(read_secret(path)?);
        let body = plaintext
            .strip_prefix(ADMIN_KEY_PREFIX)
            .ok_or_else(|| CliError::operational("admin key file does not contain a padmin key"))?;
        let (key_id, secret) = body
            .split_once('_')
            .ok_or_else(|| CliError::operational("admin key file is missing the id/secret separator"))?;
        if key_id.len() != ADMIN_KEY_ID_CHARS
            || secret.len() != ADMIN_SECRET_CHARS
            || !key_id.bytes().all(|byte| byte.is_ascii_alphanumeric())
            || !secret.bytes().all(|byte| byte.is_ascii_alphanumeric())
        {
            return Err(CliError::operational("admin key file is malformed"));
        }
        Ok(Self::from_parts(path.to_path_buf(), key_id, secret))
    }

    /// Whether a presented verifier matches this key.
    #[must_use]
    pub(crate) fn matches_hash(&self, key_id: &str, key_hash: &str) -> bool {
        self.key_id == key_id && constant_time_eq(self.key_hash.as_bytes(), key_hash.as_bytes())
    }

    /// Persist the plaintext key without replacing an existing object.
    ///
    /// # Errors
    ///
    /// Returns an operational error when the destination exists or cannot be
    /// written safely.
    pub(crate) fn write_new(&self) -> Result<()> {
        if let Some(parent) = self.path.parent() {
            ensure_private_directory(parent)?;
        }
        let line = Zeroizing::new(format!("{}\n", self.plaintext.as_str()));
        write_new_secret(&self.path, line.as_str())
    }

    /// Admin credential for HTTP requests.
    #[must_use]
    pub(crate) fn credential(&self) -> Credential {
        Credential::AdminKey(SecretValue::new(self.plaintext.as_str().to_owned()))
    }
}

/// Compute the server-compatible admin-key verifier.
#[must_use]
pub(crate) fn hash_admin_key_parts(key_id: &str, secret: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(ADMIN_KEY_DOMAIN);
    hasher.update(key_id.as_bytes());
    hasher.update([0]);
    hasher.update(secret.as_bytes());
    hex_lower(&hasher.finalize())
}

/// Lowercase hexadecimal encoding.
fn hex_lower(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(char::from_digit(u32::from(byte >> 4), 16).unwrap_or('0'));
        output.push(char::from_digit(u32::from(byte & 0x0F), 16).unwrap_or('0'));
    }
    output
}

/// Generate one base62 string with the same rejection sampling as the server.
fn random_base62(length: usize) -> Result<String> {
    const ALPHABET: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    const ACCEPT_BELOW: u8 = 248;

    let mut output = String::with_capacity(length);
    let mut buffer = [0_u8; 64];
    while output.len() < length {
        getrandom::fill(&mut buffer)
            .map_err(|_error| CliError::operational("could not generate admin key material"))?;
        for byte in buffer {
            if byte >= ACCEPT_BELOW {
                continue;
            }
            let index = usize::from(byte % 62);
            if let Some(character) = ALPHABET.get(index) {
                output.push(char::from(*character));
            }
            if output.len() == length {
                break;
            }
        }
    }
    Ok(output)
}

/// Sleep in the synchronous CLI.
#[expect(
    clippy::disallowed_methods,
    reason = "the CLI is synchronous; no async runtime exists"
)]
fn sleep_for(duration: Duration) {
    thread::sleep(duration);
}

/// Compare two byte strings without an early exit.
fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0_u8;
    for (left, right) in left.iter().zip(right) {
        difference |= left ^ right;
    }
    difference == 0
}

/// Load the pending marker, returning `None` when absent.
///
/// # Errors
///
/// Returns an operational error when the marker is corrupt.
pub(crate) fn load_marker(state: &StatePaths) -> Result<Option<BootstrapMarker>> {
    let path = state.bootstrap_pending_file();
    if !path.exists() {
        return Ok(None);
    }
    read_json(&path).map(Some)
}

/// Write the pending marker atomically.
///
/// # Errors
///
/// Returns an operational error when the marker cannot be persisted.
pub(crate) fn write_marker(state: &StatePaths, marker: &BootstrapMarker) -> Result<()> {
    write_json_atomic(&state.bootstrap_pending_file(), marker)
}

/// Remove the pending marker durably.
///
/// # Errors
///
/// Returns an operational error when the marker cannot be removed.
pub(crate) fn clear_marker(state: &StatePaths) -> Result<()> {
    remove_file_durable(&state.bootstrap_pending_file())
}

/// Read the marker and require it to match the current context/state/destination.
///
/// # Errors
///
/// Returns an operational error when the marker is corrupt or belongs to a
/// different context/state/destination.
pub(crate) fn read_matching_marker(
    state: &StatePaths,
    context_name: &str,
    destination: &Path,
) -> Result<Option<BootstrapMarker>> {
    let Some(marker) = load_marker(state)? else {
        return Ok(None);
    };
    if !marker.matches(context_name, &state.root, destination) {
        return Err(CliError::operational(
            "bootstrap marker belongs to a different context, state, or destination; preserve it and use the original context",
        ));
    }
    Ok(Some(marker))
}

/// Run `praxis admin bootstrap`.
///
/// # Errors
///
/// Returns an operational error for lock, filesystem, HTTP, or reconciliation
/// failures. Secret material is never included in the error.
#[expect(
    clippy::large_stack_frames,
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "the bootstrap transaction keeps reconciliation, POST, context, and marker steps explicit"
)]
pub(crate) fn run(
    args: &AdminBootstrapArgs,
    context_name: &str,
    context: &Context,
    store: &ContextStore,
    state: &StatePaths,
    output: Output,
) -> Result<u8> {
    let timeout = crate::run::parse_duration(&args.lock_timeout)?;
    let lock = StateLock::acquire(&state.root, timeout)?;
    let destination = args.output.clone().unwrap_or_else(|| state.admin_key());
    let destination = absolute(&destination)?;
    let bootstrap_path = resolve_bootstrap_token(args, context, state)?;
    let bootstrap_token = Zeroizing::new(read_secret(&bootstrap_path)?);

    let mut marker = read_matching_marker(state, context_name, &destination)?;
    let mut key = match load_existing_key(&destination)? {
        Some(key) => Some(key),
        None if marker
            .as_ref()
            .is_some_and(|marker| marker.phase != BootstrapPhase::Prepared) =>
        {
            return Err(CliError::operational(
                "bootstrap_key_missing: the pending key file is missing after a bootstrap attempt; restore the original key file or use fresh state",
            ));
        },
        None => None,
    };

    if let Some(existing_marker) = &marker {
        let Some(existing_key) = key.as_ref() else {
            return Err(CliError::operational(
                "bootstrap_key_missing: restore the original admin key file or use fresh state",
            ));
        };
        if !existing_key.matches_hash(&existing_marker.key_id, &existing_marker.key_hash) {
            return Err(CliError::operational(
                "bootstrap_state_conflict: the pending marker and local admin key id/hash differ; both files were preserved",
            ));
        }
    }

    if key.is_none() {
        let new_key = LocalAdminKey::generate(destination.clone())?;
        let new_marker = BootstrapMarker {
            version: 1,
            phase: BootstrapPhase::Prepared,
            context: context_name.to_owned(),
            state_dir: state.root.clone(),
            destination: destination.clone(),
            key_id: new_key.key_id.clone(),
            key_hash: new_key.key_hash.clone(),
        };
        write_marker(state, &new_marker)?;
        if let Err(error) = new_key.write_new() {
            drop(clear_marker(state));
            return Err(error);
        }
        marker = Some(new_marker);
        key = Some(new_key);
    } else if marker.is_none() {
        let existing_key = key
            .as_ref()
            .ok_or_else(|| CliError::operational("admin key is unavailable"))?;
        match fetch_status(context, existing_key.credential()) {
            Ok(status) if status.is_ready() && status_matches_runtime(&status, state) => {
                let metadata = admin_key_metadata(context, existing_key)?;
                finalize_context(store, context_name, context, state, existing_key)?;
                return emit_success(output, status.revision, metadata, existing_key);
            },
            Ok(status) if status.is_ready() => {
                return Err(CliError::operational(
                    "admin key authenticates a different gateway identity",
                ));
            },
            _ => {},
        }
        let new_marker = BootstrapMarker {
            version: 1,
            phase: BootstrapPhase::Prepared,
            context: context_name.to_owned(),
            state_dir: state.root.clone(),
            destination: destination.clone(),
            key_id: existing_key.key_id.clone(),
            key_hash: existing_key.key_hash.clone(),
        };
        write_marker(state, &new_marker)?;
        marker = Some(new_marker);
    }

    let mut marker = marker.ok_or_else(|| CliError::operational("bootstrap marker is unavailable"))?;
    let key = key.ok_or_else(|| CliError::operational("bootstrap key is unavailable"))?;

    if marker.phase == BootstrapPhase::Published {
        let status = fetch_status(context, key.credential())?;
        if !status.is_ready() {
            return Err(CliError::operational(
                "the published bootstrap key does not authenticate a ready gateway; marker and key were preserved",
            ));
        }
        finalize_context(store, context_name, context, state, &key)?;
        clear_marker(state)?;
        let metadata = admin_key_metadata(context, &key)?;
        return emit_success(output, status.revision, metadata, &key);
    }

    if marker.phase == BootstrapPhase::PostInFlight {
        match recover_post_in_flight(context, state, store, context_name, &key, &mut marker)? {
            Recovery::Finalized { revision, metadata } => {
                return emit_success(output, revision, metadata, &key);
            },
            Recovery::Retry => {},
        }
    }

    marker.phase = BootstrapPhase::PostInFlight;
    write_marker(state, &marker)?;
    let body = json!({
        "name": args.name.clone(),
        "key_id": key.key_id,
        "key_hash": key.key_hash,
    });
    let response = post_with_retries(context, &bootstrap_token, &body)?;
    let response_body = response.body;
    if response_body.get("plaintext").is_some() {
        return Err(CliError::operational(
            "bootstrap response unexpectedly contained plaintext; marker and key were preserved",
        ));
    }
    let returned_id = response_body
        .get("admin_key")
        .and_then(|value| value.get("id"))
        .and_then(Value::as_str)
        .ok_or_else(|| CliError::operational("bootstrap response is missing admin_key.id"))?;
    if returned_id != key.key_id {
        return Err(CliError::operational(
            "bootstrap response key id did not match the local key; marker and key were preserved",
        ));
    }
    let revision = response_body
        .get("revision")
        .and_then(Value::as_u64)
        .ok_or_else(|| CliError::operational("bootstrap response is missing a revision"))?;
    let mut metadata = response_body.get("admin_key").cloned().unwrap_or(Value::Null);
    strip_secret_fields(&mut metadata);
    marker.phase = BootstrapPhase::Published;
    write_marker(state, &marker)?;
    finalize_context(store, context_name, context, state, &key)?;
    clear_marker(state)?;
    lock.release()?;
    emit_success(output, Some(revision), metadata, &key)
}

/// Recovery decision for a `post_in_flight` marker.
enum Recovery {
    /// The local key was confirmed and context finalized.
    Finalized {
        /// Active revision.
        revision: Option<u64>,
        /// Admin-key metadata.
        metadata: Value,
    },
    /// The same idempotent POST may be retried.
    Retry,
}

/// Resolve a post-in-flight marker against server state.
#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "recovery branches are kept together for the marker state machine"
)]
fn recover_post_in_flight(
    context: &Context,
    state: &StatePaths,
    store: &ContextStore,
    context_name: &str,
    key: &LocalAdminKey,
    marker: &mut BootstrapMarker,
) -> Result<Recovery> {
    match fetch_status(context, key.credential()) {
        Ok(status) if status.is_ready() => {
            marker.phase = BootstrapPhase::Published;
            write_marker(state, marker)?;
            finalize_context(store, context_name, context, state, key)?;
            clear_marker(state)?;
            let metadata = admin_key_metadata(context, key)?;
            return Ok(Recovery::Finalized {
                revision: status.revision,
                metadata,
            });
        },
        Ok(status) => {
            return Err(CliError::operational(format!(
                "bootstrap key reached a gateway that is not ready ({}); marker and key were preserved",
                status.hydration.as_str()
            )));
        },
        Err(_error) => {},
    }

    let bootstrap_path = context_bootstrap_path(context, state)?;
    let bootstrap_token = Zeroizing::new(read_secret(&bootstrap_path)?);
    match fetch_status_with_token(context, &bootstrap_token) {
        Ok(status) if status.bootstrap.bootstrap_available && !status.bootstrap.bootstrapped => Ok(Recovery::Retry),
        Ok(status) if status.bootstrap.bootstrapped => Ok(Recovery::Retry),
        Ok(_status) => Err(CliError::operational(
            "bootstrap status did not establish non-consumption; marker and key were preserved",
        )),
        Err(error) if error.http_status() == Some(401) => Ok(Recovery::Retry),
        Err(_error) => Err(CliError::operational(
            "bootstrap outcome is indeterminate because status is unavailable; start the gateway with `praxis run` and retry; marker and key were preserved",
        )),
    }
}

/// POST the identical bootstrap body with bounded retries for ambiguous errors.
fn post_with_retries(context: &Context, bootstrap_token: &str, body: &Value) -> Result<crate::http::ApiResponse> {
    let credential = Credential::BootstrapToken(SecretValue::new(bootstrap_token.to_owned()));
    let client = HttpClient::with_timeout(context, credential, ApiOrigin::Admin, crate::http::REQUEST_TIMEOUT)?;
    let mut attempt = 0_u8;
    loop {
        attempt = attempt.saturating_add(1);
        match client.post("/admin/v1/bootstrap", Some(body), None, Some(bootstrap_token)) {
            Ok(response) => return Ok(response),
            Err(error) if error.server_code() == Some("bootstrap_key_conflict") => {
                return Err(CliError::operational(
                    "bootstrap_key_conflict: bootstrap was consumed with a different admin key; restore the original admin key or use fresh state; marker and key were preserved",
                ));
            },
            Err(error)
                if attempt < MAX_POST_ATTEMPTS
                    && (error.http_status().is_none() || error.http_status().is_some_and(|status| status >= 500)) =>
            {
                sleep_for(Duration::from_millis(200_u64.saturating_mul(u64::from(attempt))));
            },
            Err(error) => return Err(error),
        }
    }
}

/// Fetch and normalize admin status with an explicit credential.
fn fetch_status(context: &Context, credential: Credential) -> Result<StatusDocument> {
    let client = HttpClient::with_timeout(context, credential, ApiOrigin::Admin, crate::http::REQUEST_TIMEOUT)?;
    let response = client.get("/admin/v1/status", &[], None)?;
    StatusDocument::from_server(&response.body)
}

/// Fetch status using the bootstrap token.
fn fetch_status_with_token(context: &Context, token: &str) -> Result<StatusDocument> {
    fetch_status(context, Credential::BootstrapToken(SecretValue::new(token.to_owned())))
}

/// Fetch admin-key metadata from the admin list route.
fn admin_key_metadata(context: &Context, key: &LocalAdminKey) -> Result<Value> {
    let client = HttpClient::with_timeout(
        context,
        key.credential(),
        ApiOrigin::Admin,
        crate::http::REQUEST_TIMEOUT,
    )?;
    let response = client.get("/admin/v1/admin-keys", &[], None)?;
    let mut body = response.body;
    strip_secret_fields(&mut body);
    body.get("items")
        .and_then(Value::as_array)
        .and_then(|items| {
            items
                .iter()
                .find(|item| item.get("id").and_then(Value::as_str) == Some(key.key_id.as_str()))
                .cloned()
        })
        .ok_or_else(|| CliError::operational("admin key metadata was not found"))
}

/// Update the context to use the already-written admin key.
fn finalize_context(
    store: &ContextStore,
    context_name: &str,
    context: &Context,
    state: &StatePaths,
    key: &LocalAdminKey,
) -> Result<()> {
    let mut updated = context.clone();
    updated.credential = CredentialRef::AdminKey { path: key.path.clone() };
    updated.state_dir = Some(state.root.clone());
    store.set_context(context_name, &updated)
}

/// Emit metadata and the credential path, never key material.
fn emit_success(_output: Output, revision: Option<u64>, mut metadata: Value, key: &LocalAdminKey) -> Result<u8> {
    strip_secret_fields(&mut metadata);
    let value = json!({
        "revision": revision,
        "admin_key": metadata,
        "credential_file": key.path,
    });
    // The standalone demo consumes bootstrap output as JSON even without a
    // `--json` flag. Keep one stable, non-secret machine shape for both modes.
    Output::json(&value)?;
    Ok(EXIT_OK)
}

/// Resolve the bootstrap token file.
fn resolve_bootstrap_token(args: &AdminBootstrapArgs, context: &Context, state: &StatePaths) -> Result<PathBuf> {
    if let Some(path) = &args.bootstrap_token_file {
        return Ok(path.clone());
    }
    if let CredentialRef::BootstrapToken { path } = &context.credential {
        return Ok(path.clone());
    }
    let default = state.bootstrap_token();
    if default.is_file() {
        return Ok(default);
    }
    Err(CliError::usage(
        "no bootstrap token is configured; pass --bootstrap-token-file",
    ))
}

/// Resolve the context bootstrap token for recovery.
fn context_bootstrap_path(context: &Context, state: &StatePaths) -> Result<PathBuf> {
    if let CredentialRef::BootstrapToken { path } = &context.credential {
        return Ok(path.clone());
    }
    let default = state.bootstrap_token();
    if default.is_file() {
        return Ok(default);
    }
    Err(CliError::operational(
        "bootstrap token is unavailable for recovery; pass --bootstrap-token-file",
    ))
}

/// Load an existing destination key, if any.
fn load_existing_key(path: &Path) -> Result<Option<LocalAdminKey>> {
    match fs::symlink_metadata(path) {
        Ok(_) => LocalAdminKey::read(path).map(Some),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(CliError::operational(format!(
            "could not inspect admin key destination {}: {error}",
            path.display()
        ))),
    }
}

/// Make a path absolute without requiring it to exist.
fn absolute(path: &Path) -> Result<PathBuf> {
    if path.is_absolute() {
        return Ok(path.to_path_buf());
    }
    std::env::current_dir()
        .map(|directory| directory.join(path))
        .map_err(|error| CliError::operational(format!("could not resolve {}: {error}", path.display())))
}

/// Recover a pending bootstrap during `praxis run` without `POSTing`.
///
/// # Errors
///
/// Returns an actionable operational error. The caller leaves the verified
/// server running.
#[expect(
    clippy::too_many_lines,
    reason = "the recovery decision tree mirrors the marker contract"
)]
pub(crate) fn recover_pending_for_run(
    context_name: &str,
    context: &Context,
    store: &ContextStore,
    state: &StatePaths,
) -> Result<()> {
    let Some(mut marker) = load_marker(state)? else {
        return Ok(());
    };
    if marker.context != context_name || marker.state_dir != state.root {
        return Err(CliError::operational(
            "bootstrap-pending.json belongs to a different state; preserve it and use the original context",
        ));
    }
    let key = LocalAdminKey::read(&marker.destination).map_err(|_error| {
        CliError::operational(
            "bootstrap_key_missing: restore the original admin key file or use fresh state; the marker was preserved",
        )
    })?;
    if !key.matches_hash(&marker.key_id, &marker.key_hash) {
        return Err(CliError::operational(
            "bootstrap_state_conflict: the pending marker and local admin key id/hash differ; both files were preserved",
        ));
    }
    match fetch_status(context, key.credential()) {
        Ok(status) if status.is_ready() && status_matches_runtime(&status, state) => {
            marker.phase = BootstrapPhase::Published;
            write_marker(state, &marker)?;
            finalize_context(store, context_name, context, state, &key)?;
            clear_marker(state)?;
            Err(CliError::operational(format!(
                "bootstrap was already committed for the local admin key; context was updated. Resume with `praxis ready` (credential file: {})",
                key.path.display()
            )))
        },
        Ok(status) if status.is_ready() => Err(CliError::operational(
            "the pending admin key authenticates a different gateway identity; marker and key were preserved",
        )),
        Ok(_status) => Err(CliError::operational(
            "the pending admin key is not ready; marker and key were preserved",
        )),
        Err(_error) => {
            let bootstrap_path = context_bootstrap_path(context, state)?;
            let token = Zeroizing::new(read_secret(&bootstrap_path)?);
            match fetch_status_with_token(context, &token) {
                Ok(status) if status.bootstrap.bootstrap_available && !status.bootstrap.bootstrapped => {
                    Err(CliError::operational(
                        "bootstrap is still pending and has not been consumed; resume with `praxis admin bootstrap`",
                    ))
                },
                Ok(status) if status.bootstrap.bootstrapped => Err(CliError::operational(
                    "bootstrap was consumed with a different admin key; restore the original admin key or use fresh state",
                )),
                Ok(_status) => Err(CliError::operational(
                    "bootstrap non-consumption could not be established; marker and key were preserved",
                )),
                Err(error) if error.http_status() == Some(401) => Err(CliError::operational(
                    "bootstrap credential is no longer accepted and the local admin key is not published; restore the original admin key or use fresh state",
                )),
                Err(_error) => Err(CliError::operational(
                    "bootstrap outcome is indeterminate; marker and key were preserved",
                )),
            }
        },
    }
}

/// Whether a status document matches the runtime state on disk.
fn status_matches_runtime(status: &StatusDocument, state: &StatePaths) -> bool {
    let Ok(runtime) = crate::runtime::load_runtime(&state.root) else {
        return false;
    };
    status.has_identity(&runtime.tenant_id, &runtime.instance_id)
}

/// Write a non-secret marker snapshot for diagnostics.
///
/// # Errors
///
/// Returns an operational error when serialization fails.
#[cfg(test)]
pub(crate) fn marker_json(marker: &BootstrapMarker) -> Result<Value> {
    serde_json::to_value(marker)
        .map_err(|error| CliError::operational(format!("could not encode bootstrap marker: {error}")))
}

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(clippy::expect_used, clippy::indexing_slicing, clippy::unwrap_used, reason = "tests")]
mod tests {
    use super::*;

    #[test]
    fn verifier_matches_server_test_vector() {
        assert_eq!(
            hash_admin_key_parts("0123456789ABCDEFGHIJ", "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ"),
            "b9f1a76f5b57b7043782faccf47ca451e40b56c46069a911eea4dccd8bcec18a"
        );
        assert_eq!(
            hash_admin_key_parts("id", "secret"),
            "99c93d3516e282e5501936d85d5ee94d7817ad1698da19a59346310a70ab036f"
        );
    }

    #[test]
    fn generated_keys_have_server_shape_and_verifiers() {
        let key = LocalAdminKey::generate(PathBuf::from("/tmp/admin.key")).unwrap();
        assert_eq!(key.key_id.len(), ADMIN_KEY_ID_CHARS);
        assert!(key.plaintext.starts_with("padmin-"));
        assert!(key.key_id.bytes().all(|byte| byte.is_ascii_alphanumeric()));
        assert!(
            key.plaintext
                .strip_prefix("padmin-")
                .and_then(|body| body.split_once('_'))
                .is_some_and(|(_id, secret)| secret.len() == ADMIN_SECRET_CHARS
                    && secret.bytes().all(|byte| byte.is_ascii_alphanumeric()))
        );
        assert!(key.matches_hash(&key.key_id, &key.key_hash));
        assert!(!format!("{key:?}").contains("padmin-"));
    }

    #[test]
    fn marker_round_trips_and_never_contains_key_material() {
        let temp = tempfile::tempdir().unwrap();
        let state = StatePaths::new(temp.path());
        let marker = BootstrapMarker {
            version: 1,
            phase: BootstrapPhase::Prepared,
            context: "demo".to_owned(),
            state_dir: temp.path().to_path_buf(),
            destination: temp.path().join("credentials/admin.key"),
            key_id: "0123456789ABCDEFGHIJ".to_owned(),
            key_hash: "a".repeat(64),
        };
        write_marker(&state, &marker).unwrap();
        let loaded = load_marker(&state).unwrap().unwrap();
        assert_eq!(loaded, marker);
        let rendered = marker_json(&loaded).unwrap().to_string();
        assert!(!rendered.contains("padmin-"));
        assert!(!rendered.contains("secret"));
        assert!(rendered.contains("prepared"));
    }

    #[test]
    fn key_file_permissions_and_reuse_are_enforced() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("credentials/admin.key");
        let key = LocalAdminKey::generate(path.clone()).unwrap();
        key.write_new().unwrap();
        assert!(LocalAdminKey::read(&path).is_ok());
        let error = key.write_new().unwrap_err();
        assert!(error.to_string().contains("refusing to overwrite"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
    }

    #[test]
    fn mismatched_marker_and_key_are_distinct() {
        let key = LocalAdminKey::generate(PathBuf::from("/tmp/admin.key")).unwrap();
        assert!(!key.matches_hash("different-id", &key.key_hash));
        assert!(!key.matches_hash(&key.key_id, &"0".repeat(64)));
    }
}
