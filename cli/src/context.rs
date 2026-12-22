// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Secure named-context persistence and URL validation.

use std::{
    collections::BTreeMap,
    fs::{self, File},
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use url::Url;

use crate::{
    error::{CliError, Result},
    paths::{ConfigPaths, validate_context_name},
    secure_fs::{ensure_private_directory, write_atomic},
};

/// Current context-file schema version.
pub const CONTEXT_FILE_VERSION: u32 = 1;

/// One named CLI context.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Context {
    /// Admin API origin.
    pub admin_url: String,
    /// Consumer API origin.
    pub consumer_url: String,
    /// Credential source used for authenticated requests.
    #[serde(default)]
    pub credential: CredentialRef,
    /// Optional PEM root added to the HTTP client.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_file: Option<PathBuf>,
    /// Optional state directory recorded by `praxis init`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_dir: Option<PathBuf>,
}

impl Context {
    /// Build a context, normalizing the admin and consumer origins.
    ///
    /// # Errors
    ///
    /// Returns a usage error when either origin is invalid.
    pub fn new(admin_url: &str, consumer_url: Option<&str>) -> Result<Self> {
        let admin_url = normalize_origin(admin_url)?;
        let consumer_url = match consumer_url {
            Some(value) => normalize_origin(value)?,
            None => admin_url.clone(),
        };
        Ok(Self {
            admin_url,
            consumer_url,
            credential: CredentialRef::None,
            ca_file: None,
            state_dir: None,
        })
    }

    /// Validate structural invariants that do not require network access.
    ///
    /// # Errors
    ///
    /// Returns a usage error for malformed URLs or credential paths.
    pub fn validate(&self) -> Result<()> {
        normalize_origin(&self.admin_url)?;
        normalize_origin(&self.consumer_url)?;
        self.credential.validate()?;
        if self.ca_file.as_ref().is_some_and(|path| path.as_os_str().is_empty()) {
            return Err(CliError::usage("CA file path must not be empty"));
        }
        if self.state_dir.as_ref().is_some_and(|path| path.as_os_str().is_empty()) {
            return Err(CliError::usage("state directory path must not be empty"));
        }
        Ok(())
    }

    /// Revalidate that credentials may be sent to the configured origins.
    ///
    /// Cleartext HTTP is allowed only for loopback IP literals, even when a
    /// hand-edited context file bypassed `set-context`.
    ///
    /// # Errors
    ///
    /// Returns a usage error for an unsafe cleartext origin.
    pub fn validate_transport(&self) -> Result<()> {
        validate_transport_url(&self.admin_url)?;
        validate_transport_url(&self.consumer_url)?;
        Ok(())
    }

    /// Stable non-secret credential kind label.
    #[must_use]
    pub const fn credential_kind(&self) -> &'static str {
        self.credential.kind()
    }
}

/// Credential reference stored in a context; never contains the secret.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum CredentialRef {
    /// No credential configured.
    #[default]
    None,
    /// Owner-only file containing a `padmin-...` key.
    AdminKey {
        /// Path to the credential file.
        path: PathBuf,
    },
    /// Owner-only file containing the one-time bootstrap token.
    BootstrapToken {
        /// Path to the credential file.
        path: PathBuf,
    },
}

impl CredentialRef {
    /// Validate that a referenced path is non-empty.
    ///
    /// # Errors
    ///
    /// Returns a usage error for an empty path.
    pub fn validate(&self) -> Result<()> {
        let path = match self {
            Self::None => None,
            Self::AdminKey { path } | Self::BootstrapToken { path } => Some(path),
        };
        if path.is_some_and(|path| path.as_os_str().is_empty()) {
            return Err(CliError::usage("credential file path must not be empty"));
        }
        Ok(())
    }

    /// Stable non-secret credential kind label.
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::AdminKey { .. } => "admin_key",
            Self::BootstrapToken { .. } => "bootstrap_token",
        }
    }

    /// Referenced credential path, when configured.
    #[must_use]
    pub fn path(&self) -> Option<&Path> {
        match self {
            Self::None => None,
            Self::AdminKey { path } | Self::BootstrapToken { path } => Some(path.as_path()),
        }
    }
}

/// Complete context file.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextFile {
    /// Schema version.
    #[serde(default = "context_file_version")]
    pub version: u32,
    /// Currently selected context name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_context: Option<String>,
    /// Named contexts.
    #[serde(default)]
    pub contexts: BTreeMap<String, Context>,
}

impl Default for ContextFile {
    fn default() -> Self {
        Self {
            version: CONTEXT_FILE_VERSION,
            current_context: None,
            contexts: BTreeMap::new(),
        }
    }
}

/// Default schema version for deserialization.
const fn context_file_version() -> u32 {
    CONTEXT_FILE_VERSION
}

impl ContextFile {
    /// Validate every context name and context document.
    ///
    /// # Errors
    ///
    /// Returns a usage error for an unsupported version or invalid context.
    pub fn validate(&self) -> Result<()> {
        if self.version != CONTEXT_FILE_VERSION {
            return Err(CliError::usage(format!(
                "unsupported context file version {} (expected {CONTEXT_FILE_VERSION})",
                self.version
            )));
        }
        for (name, context) in &self.contexts {
            validate_context_name(name)?;
            context.validate()?;
        }
        if let Some(current) = &self.current_context {
            validate_context_name(current)?;
        }
        Ok(())
    }
}

/// Context file store with atomic writes and advisory-lock transactions.
#[derive(Clone, Debug)]
pub struct ContextStore {
    /// Resolved context file paths.
    paths: ConfigPaths,
}

impl ContextStore {
    /// Build a store from resolved paths.
    #[must_use]
    pub const fn new(paths: ConfigPaths) -> Self {
        Self { paths }
    }

    /// Resolved context file path.
    #[must_use]
    pub const fn paths(&self) -> &ConfigPaths {
        &self.paths
    }

    /// Load and validate the context file, returning an empty file when absent.
    ///
    /// # Errors
    ///
    /// Returns an operational error when the file cannot be read or parsed.
    pub fn load(&self) -> Result<ContextFile> {
        let bytes = match fs::read(&self.paths.file) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(ContextFile::default()),
            Err(error) => {
                return Err(CliError::operational(format!(
                    "could not read context file {}: {error}",
                    self.paths.file.display()
                )));
            },
        };
        if bytes.is_empty() {
            return Err(CliError::operational(format!(
                "context file {} is empty",
                self.paths.file.display()
            )));
        }
        let file: ContextFile = serde_yaml::from_slice(&bytes).map_err(|error| {
            CliError::operational(format!(
                "could not parse context file {}: {error}",
                self.paths.file.display()
            ))
        })?;
        file.validate()?;
        Ok(file)
    }

    /// Persist the context file atomically with mode `0600`.
    ///
    /// # Errors
    ///
    /// Returns an operational error when validation or writing fails.
    pub fn save(&self, file: &ContextFile) -> Result<()> {
        file.validate()?;
        ensure_private_directory(&self.paths.dir)?;
        let serialized = serde_yaml::to_string(file)
            .map_err(|error| CliError::operational(format!("could not encode context file: {error}")))?;
        write_atomic(&self.paths.file, serialized.as_bytes())
    }

    /// Run a read-modify-write transaction under the context lock.
    ///
    /// # Errors
    ///
    /// Returns an operational error when the lock cannot be acquired or the
    /// context file cannot be read or written.
    pub fn mutate<F>(&self, mutate: F) -> Result<()>
    where
        F: FnOnce(&mut ContextFile) -> Result<bool>,
    {
        ensure_private_directory(&self.paths.dir)?;
        let lock_file = self.open_lock()?;
        lock_file.lock().map_err(|error| {
            CliError::operational(format!(
                "could not lock context file {}: {error}",
                self.paths.lock.display()
            ))
        })?;
        let mut file = self.load()?;
        if mutate(&mut file)? {
            self.save(&file)?;
        }
        drop(lock_file);
        Ok(())
    }

    /// Insert or replace a named context.
    ///
    /// # Errors
    ///
    /// Returns a usage error for an invalid name or an operational error when
    /// the context file cannot be written.
    pub fn set_context(&self, name: &str, context: &Context) -> Result<()> {
        validate_context_name(name)?;
        context.validate()?;
        let name = name.to_owned();
        self.mutate(|file| {
            file.contexts.insert(name.clone(), context.clone());
            Ok(true)
        })
    }

    /// Select an existing context.
    ///
    /// # Errors
    ///
    /// Returns a usage error when the context does not exist.
    pub fn use_context(&self, name: &str) -> Result<()> {
        validate_context_name(name)?;
        self.mutate(|file| {
            if !file.contexts.contains_key(name) {
                return Err(CliError::usage(format!("context {name:?} does not exist")));
            }
            file.current_context = Some(name.to_owned());
            Ok(true)
        })
    }

    /// Delete a context entry and clear a matching current pointer.
    ///
    /// State directories and credential files are deliberately untouched.
    ///
    /// # Errors
    ///
    /// Returns a usage error when the context does not exist.
    pub fn delete_context(&self, name: &str) -> Result<bool> {
        validate_context_name(name)?;
        let mut cleared_current = false;
        self.mutate(|file| {
            if file.contexts.remove(name).is_none() {
                return Err(CliError::usage(format!("context {name:?} does not exist")));
            }
            if file.current_context.as_deref() == Some(name) {
                file.current_context = None;
                cleared_current = true;
            }
            Ok(true)
        })?;
        Ok(cleared_current)
    }

    /// Resolve the requested or current context.
    ///
    /// # Errors
    ///
    /// Returns a usage error when no context is selected or the named context
    /// does not exist.
    pub fn selected(&self, requested: Option<&str>) -> Result<(String, Context)> {
        let file = self.load()?;
        let name = match requested {
            Some(name) => {
                validate_context_name(name)?;
                name.to_owned()
            },
            None => file.current_context.clone().ok_or_else(|| {
                CliError::usage("no current context; run `praxis config set-context <NAME> --server <URL>` first")
            })?,
        };
        let context = file
            .contexts
            .get(&name)
            .cloned()
            .ok_or_else(|| CliError::usage(format!("context {name:?} does not exist")))?;
        Ok((name, context))
    }

    /// Open or create the context lock file with owner-only permissions.
    fn open_lock(&self) -> Result<File> {
        use std::fs::OpenOptions;

        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let file = options.open(&self.paths.lock).map_err(|error| {
            CliError::operational(format!(
                "could not open context lock {}: {error}",
                self.paths.lock.display()
            ))
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|error| {
                    CliError::operational(format!(
                        "could not secure context lock {}: {error}",
                        self.paths.lock.display()
                    ))
                })?;
        }
        Ok(file)
    }
}

/// Normalize an HTTP(S) origin, rejecting paths, userinfo, query, or fragment.
///
/// # Errors
///
/// Returns a usage error for a non-HTTP scheme or a non-origin URL.
pub fn normalize_origin(value: &str) -> Result<String> {
    let parsed = Url::parse(value).map_err(|error| CliError::usage(format!("invalid server URL: {error}")))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(CliError::usage("server URL must use http or https"));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(CliError::usage(
            "server URL must not contain userinfo; use a credential file instead",
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(CliError::usage("server URL must not contain a query or fragment"));
    }
    if !matches!(parsed.path(), "" | "/") {
        return Err(CliError::usage("server URL must be an origin without a path"));
    }
    parsed
        .host_str()
        .ok_or_else(|| CliError::usage("server URL must include a host"))?;
    Ok(parsed.origin().ascii_serialization())
}

/// Enforce loopback-only cleartext HTTP for one stored URL.
fn validate_transport_url(value: &str) -> Result<()> {
    let parsed = Url::parse(value).map_err(|_error| CliError::usage("invalid server URL in context"))?;
    if parsed.scheme() == "https" {
        return Ok(());
    }
    if parsed.scheme() != "http" {
        return Err(CliError::usage("server URL must use http or https"));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| CliError::usage("server URL must include a host"))?;
    let host = host
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or(host);
    let address = host
        .parse::<std::net::IpAddr>()
        .map_err(|_error| CliError::usage("cleartext HTTP is allowed only for loopback IP literals"))?;
    if !address.is_loopback() {
        return Err(CliError::usage(
            "cleartext HTTP is allowed only for loopback IPs; use https:// for remote servers",
        ));
    }
    Ok(())
}

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(clippy::expect_used, clippy::too_many_lines, clippy::unwrap_used, reason = "tests")]
mod tests {
    use super::*;

    #[test]
    fn origins_are_normalized_and_reject_non_origin_urls() {
        assert_eq!(
            normalize_origin("http://127.0.0.1:9201").unwrap(),
            "http://127.0.0.1:9201"
        );
        assert_eq!(
            normalize_origin("https://gateway.example.com/").unwrap(),
            "https://gateway.example.com"
        );
        for invalid in [
            "ftp://127.0.0.1",
            "http://user:pass@127.0.0.1:9201",
            "http://127.0.0.1:9201/path",
            "http://127.0.0.1:9201?query=1",
            "http://127.0.0.1:9201/#fragment",
            "not a url",
        ] {
            assert!(normalize_origin(invalid).is_err(), "{invalid} must be rejected");
        }
    }

    #[test]
    fn cleartext_http_requires_a_loopback_ip_literal() {
        for valid in ["http://127.0.0.1:9201", "http://127.8.9.10:1", "http://[::1]:9201"] {
            validate_transport_url(valid).unwrap();
        }
        for invalid in [
            "http://localhost:9201",
            "http://192.168.1.10:9201",
            "http://10.0.0.1",
            "http://[2001:db8::1]:9201",
        ] {
            assert!(validate_transport_url(invalid).is_err(), "{invalid} must be rejected");
        }
        validate_transport_url("https://gateway.example.com").unwrap();
    }

    #[test]
    fn context_round_trips_and_switches_current_context() {
        let temp = tempfile::tempdir().expect("tempdir");
        let store = ContextStore::new(ConfigPaths::new(temp.path()));
        let mut first = Context::new("http://127.0.0.1:9201", None).unwrap();
        first.credential = CredentialRef::BootstrapToken {
            path: PathBuf::from("/state/demo/secrets/bootstrap-token"),
        };
        let mut second = Context::new("http://127.0.0.1:9301", Some("http://127.0.0.1:9302")).unwrap();
        second.credential = CredentialRef::AdminKey {
            path: PathBuf::from("/state/other/credentials/admin.key"),
        };
        store.set_context("demo", &first).unwrap();
        store.set_context("other", &second).unwrap();
        assert_eq!(store.load().unwrap().current_context, None);

        store.use_context("demo").unwrap();
        let (name, selected) = store.selected(None).unwrap();
        assert_eq!(name, "demo");
        assert_eq!(selected, first);

        let (name, _) = store.selected(Some("other")).unwrap();
        assert_eq!(name, "other");

        assert!(!store.delete_context("other").unwrap());
        assert!(store.delete_context("demo").unwrap());
        let file = store.load().unwrap();
        assert!(file.contexts.is_empty());
        assert_eq!(file.current_context, None);
    }

    #[test]
    fn context_file_uses_owner_only_permissions() {
        use std::os::unix::fs::PermissionsExt as _;

        let temp = tempfile::tempdir().expect("tempdir");
        let store = ContextStore::new(ConfigPaths::new(temp.path().join("config")));
        store
            .set_context("demo", &Context::new("http://127.0.0.1:9201", None).unwrap())
            .unwrap();
        let metadata = fs::metadata(&store.paths().file).unwrap();
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        let directory = fs::metadata(&store.paths().dir).unwrap();
        assert_eq!(directory.permissions().mode() & 0o777, 0o700);
    }

    #[test]
    fn missing_or_dangling_current_context_is_an_error() {
        let temp = tempfile::tempdir().expect("tempdir");
        let store = ContextStore::new(ConfigPaths::new(temp.path()));
        assert!(store.selected(None).is_err());
        store
            .set_context("demo", &Context::new("http://127.0.0.1:9201", None).unwrap())
            .unwrap();
        store.use_context("demo").unwrap();
        let mut file = store.load().unwrap();
        file.contexts.clear();
        store.save(&file).unwrap();
        assert!(store.selected(None).is_err());
    }

    #[test]
    fn credential_references_are_tagged_and_never_hold_secrets() {
        let mut context = Context::new("http://127.0.0.1:9201", None).unwrap();
        context.credential = CredentialRef::AdminKey {
            path: PathBuf::from("/tmp/admin.key"),
        };
        let yaml = serde_yaml::to_string(&context).unwrap();
        assert!(yaml.contains("kind: admin_key"));
        assert!(yaml.contains("path: /tmp/admin.key"));
        let decoded: Context = serde_yaml::from_str(&yaml).unwrap();
        assert_eq!(decoded.credential.kind(), "admin_key");
        assert_eq!(decoded.credential.path(), Some(Path::new("/tmp/admin.key")));
    }

    #[test]
    fn concurrent_context_updates_do_not_lose_entries() {
        let temp = tempfile::tempdir().expect("tempdir");
        let store = ContextStore::new(ConfigPaths::new(temp.path()));
        let mut threads = Vec::new();
        for index in 0..4_u8 {
            let store = store.clone();
            threads.push(std::thread::spawn(move || {
                let name = format!("context-{index}");
                let context = Context::new("http://127.0.0.1:9201", None).unwrap();
                store.set_context(&name, &context).unwrap();
            }));
        }
        for thread in threads {
            thread.join().unwrap();
        }
        let file = store.load().unwrap();
        assert_eq!(file.contexts.len(), 4);
        for index in 0..4_u8 {
            assert!(file.contexts.contains_key(&format!("context-{index}")));
        }
    }
}
