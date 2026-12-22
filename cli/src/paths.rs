// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Configuration/state directory resolution and context-name validation.

use std::path::{Path, PathBuf};

use crate::error::{CliError, Result};

/// Environment inputs used to resolve CLI paths.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Env {
    /// `PRAXIS_CONFIG_DIR`.
    pub config_dir: Option<PathBuf>,
    /// `PRAXIS_STATE_DIR`.
    pub state_dir: Option<PathBuf>,
    /// `XDG_CONFIG_HOME`.
    pub xdg_config_home: Option<PathBuf>,
    /// `XDG_STATE_HOME`.
    pub xdg_state_home: Option<PathBuf>,
    /// `HOME`.
    pub home: Option<PathBuf>,
}

impl Env {
    /// Read path-related environment variables from the current process.
    #[must_use]
    pub fn from_process() -> Self {
        Self {
            config_dir: non_empty_path("PRAXIS_CONFIG_DIR"),
            state_dir: non_empty_path("PRAXIS_STATE_DIR"),
            xdg_config_home: non_empty_path("XDG_CONFIG_HOME"),
            xdg_state_home: non_empty_path("XDG_STATE_HOME"),
            home: non_empty_path("HOME"),
        }
    }
}

/// Resolve a non-empty path environment variable.
fn non_empty_path(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

/// Resolved context-file paths.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConfigPaths {
    /// Configuration directory.
    pub dir: PathBuf,
    /// Context file.
    pub file: PathBuf,
    /// Advisory lock used for read-modify-write transactions.
    pub lock: PathBuf,
}

impl ConfigPaths {
    /// Build paths rooted at `dir`.
    #[must_use]
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        let dir = dir.into();
        Self {
            file: dir.join("config.yaml"),
            lock: dir.join("config.lock"),
            dir,
        }
    }

    /// Resolve the configuration directory from CLI override and environment.
    ///
    /// # Errors
    ///
    /// Returns a usage error when no home directory is available.
    pub fn resolve(override_dir: Option<&Path>, env: &Env) -> Result<Self> {
        let dir = if let Some(dir) = override_dir {
            dir.to_path_buf()
        } else if let Some(dir) = &env.config_dir {
            dir.clone()
        } else if let Some(dir) = &env.xdg_config_home {
            dir.join("praxis")
        } else if let Some(home) = &env.home {
            home.join(".config").join("praxis")
        } else {
            return Err(CliError::operational(
                "cannot resolve the configuration directory: set --config-dir, PRAXIS_CONFIG_DIR, \
                 XDG_CONFIG_HOME, or HOME",
            ));
        };
        Ok(Self::new(dir))
    }
}

/// Resolved state paths for one context.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StatePaths {
    /// State root for the context.
    pub root: PathBuf,
}

impl StatePaths {
    /// Build state paths rooted at `root`.
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// Resolve the default state root from the environment.
    ///
    /// # Errors
    ///
    /// Returns an operational error when no home directory is available.
    pub fn resolve_root(env: &Env) -> Result<PathBuf> {
        if let Some(dir) = &env.state_dir {
            Ok(dir.clone())
        } else if let Some(dir) = &env.xdg_state_home {
            Ok(dir.join("praxis"))
        } else if let Some(home) = &env.home {
            Ok(home.join(".local").join("state").join("praxis"))
        } else {
            Err(CliError::operational(
                "cannot resolve the state directory: set PRAXIS_STATE_DIR, XDG_STATE_HOME, or HOME",
            ))
        }
    }

    /// Resolve one context's state directory.
    ///
    /// # Errors
    ///
    /// Returns a usage error for an invalid context name or an operational
    /// error when no state root is available.
    pub fn for_context(env: &Env, context_name: &str) -> Result<Self> {
        validate_context_name(context_name)?;
        Ok(Self::new(Self::resolve_root(env)?.join(context_name)))
    }

    /// Generated core config directory.
    #[must_use]
    pub fn config_dir(&self) -> PathBuf {
        self.root.join("config")
    }

    /// Generated resource-seed directory.
    #[must_use]
    pub fn init_dir(&self) -> PathBuf {
        self.root.join("init")
    }

    /// Runtime state file.
    #[must_use]
    pub fn runtime_file(&self) -> PathBuf {
        self.root.join("runtime.json")
    }

    /// Initialized-store marker.
    #[must_use]
    pub fn initialized_file(&self) -> PathBuf {
        self.root.join("initialized.json")
    }

    /// Bootstrap pending marker.
    #[must_use]
    pub fn bootstrap_pending_file(&self) -> PathBuf {
        self.root.join("bootstrap-pending.json")
    }

    /// Kernel state lock file.
    #[must_use]
    pub fn run_lock(&self) -> PathBuf {
        self.root.join("run.lock")
    }

    /// Launcher-written PID record.
    #[must_use]
    pub fn pid_file(&self) -> PathBuf {
        self.run_dir().join("praxis-ai.pid")
    }

    /// Host server log.
    #[must_use]
    pub fn server_log(&self) -> PathBuf {
        self.logs_dir().join("praxis-ai.log")
    }

    /// One-shot init log.
    #[must_use]
    pub fn init_log(&self) -> PathBuf {
        self.logs_dir().join("init.log")
    }

    /// Generated secret directory.
    #[must_use]
    pub fn secrets_dir(&self) -> PathBuf {
        self.root.join("secrets")
    }

    /// One-time credential directory.
    #[must_use]
    pub fn credentials_dir(&self) -> PathBuf {
        self.root.join("credentials")
    }

    /// Persistent data directory.
    #[must_use]
    pub fn data_dir(&self) -> PathBuf {
        self.root.join("data")
    }

    /// Runtime PID directory.
    #[must_use]
    pub fn run_dir(&self) -> PathBuf {
        self.root.join("run")
    }

    /// Log directory.
    #[must_use]
    pub fn logs_dir(&self) -> PathBuf {
        self.root.join("logs")
    }

    /// Bootstrap credential path.
    #[must_use]
    pub fn bootstrap_token(&self) -> PathBuf {
        self.secrets_dir().join("bootstrap-token")
    }

    /// Upstream credential path.
    #[must_use]
    pub fn upstream_token(&self) -> PathBuf {
        self.secrets_dir().join("upstream-token")
    }

    /// Default admin credential path.
    #[must_use]
    pub fn admin_key(&self) -> PathBuf {
        self.credentials_dir().join("admin.key")
    }

    /// Default consumer credential path for `key_id`.
    #[must_use]
    pub fn consumer_key(&self, key_id: &str) -> PathBuf {
        self.credentials_dir().join(format!("{key_id}.key"))
    }
}

/// Validate a context name before using it in a path or container name.
///
/// # Errors
///
/// Returns a usage error unless the name matches
/// `[A-Za-z0-9][A-Za-z0-9_.-]{0,63}`.
pub fn validate_context_name(name: &str) -> Result<()> {
    let mut bytes = name.bytes();
    let valid_first = bytes.next().is_some_and(|byte| byte.is_ascii_alphanumeric());
    let valid_rest = bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'));
    if !valid_first || !valid_rest || name.len() > 64 {
        return Err(CliError::usage(format!(
            "invalid context name {name:?}: use 1-64 ASCII letters, digits, '.', '_' or '-', starting with a letter or digit"
        )));
    }
    Ok(())
}

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(clippy::too_many_lines, clippy::unwrap_used, reason = "tests")]
mod tests {
    use super::*;

    #[test]
    fn context_names_are_bounded_and_path_safe() {
        for valid in ["default", "A", "a_b.c-d", "0context", &"a".repeat(64)] {
            validate_context_name(valid).unwrap();
        }
        for invalid in [
            "",
            "-leading",
            ".leading",
            "has/slash",
            "has space",
            "../escape",
            "üñí",
            &"a".repeat(65),
        ] {
            assert!(validate_context_name(invalid).is_err(), "{invalid:?} must be rejected");
        }
    }

    #[test]
    fn config_dir_precedence_is_explicit() {
        let env = Env {
            config_dir: Some(PathBuf::from("/env/config")),
            xdg_config_home: Some(PathBuf::from("/xdg/config")),
            home: Some(PathBuf::from("/home/user")),
            ..Env::default()
        };
        assert_eq!(
            ConfigPaths::resolve(Some(Path::new("/flag")), &env).unwrap().dir,
            PathBuf::from("/flag")
        );
        assert_eq!(
            ConfigPaths::resolve(None, &env).unwrap().dir,
            PathBuf::from("/env/config")
        );
        let env_without_override = Env {
            config_dir: None,
            ..env.clone()
        };
        assert_eq!(
            ConfigPaths::resolve(None, &env_without_override).unwrap().dir,
            PathBuf::from("/xdg/config/praxis")
        );
        let home_only = Env {
            config_dir: None,
            xdg_config_home: None,
            home: Some(PathBuf::from("/home/user")),
            ..Env::default()
        };
        assert_eq!(
            ConfigPaths::resolve(None, &home_only).unwrap().dir,
            PathBuf::from("/home/user/.config/praxis")
        );
    }

    #[test]
    fn state_paths_follow_the_documented_layout() {
        let env = Env {
            state_dir: Some(PathBuf::from("/state")),
            ..Env::default()
        };
        let paths = StatePaths::for_context(&env, "demo").unwrap();
        assert_eq!(paths.root, PathBuf::from("/state/demo"));
        assert_eq!(paths.config_dir(), PathBuf::from("/state/demo/config"));
        assert_eq!(paths.runtime_file(), PathBuf::from("/state/demo/runtime.json"));
        assert_eq!(paths.initialized_file(), PathBuf::from("/state/demo/initialized.json"));
        assert_eq!(
            paths.bootstrap_pending_file(),
            PathBuf::from("/state/demo/bootstrap-pending.json")
        );
        assert_eq!(paths.run_lock(), PathBuf::from("/state/demo/run.lock"));
        assert_eq!(paths.pid_file(), PathBuf::from("/state/demo/run/praxis-ai.pid"));
        assert_eq!(paths.server_log(), PathBuf::from("/state/demo/logs/praxis-ai.log"));
        assert_eq!(paths.init_log(), PathBuf::from("/state/demo/logs/init.log"));
        assert_eq!(paths.init_dir(), PathBuf::from("/state/demo/init"));
        assert_eq!(paths.secrets_dir(), PathBuf::from("/state/demo/secrets"));
        assert_eq!(paths.credentials_dir(), PathBuf::from("/state/demo/credentials"));
        assert_eq!(paths.data_dir(), PathBuf::from("/state/demo/data"));
        assert_eq!(paths.run_dir(), PathBuf::from("/state/demo/run"));
        assert_eq!(paths.logs_dir(), PathBuf::from("/state/demo/logs"));
        assert_eq!(
            paths.bootstrap_token(),
            PathBuf::from("/state/demo/secrets/bootstrap-token")
        );
        assert_eq!(
            paths.upstream_token(),
            PathBuf::from("/state/demo/secrets/upstream-token")
        );
        assert_eq!(paths.admin_key(), PathBuf::from("/state/demo/credentials/admin.key"));
        assert_eq!(
            paths.consumer_key("demokey"),
            PathBuf::from("/state/demo/credentials/demokey.key")
        );
    }
}
