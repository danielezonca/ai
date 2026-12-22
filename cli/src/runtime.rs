// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Runtime state, kernel locking, and process-identity primitives.

use std::{
    fs::{self, File, OpenOptions},
    path::{Path, PathBuf},
    process::Command,
    thread,
    time::{Duration, Instant},
};

use clap::ValueEnum;
use serde::{Deserialize, Serialize};

use crate::{
    error::{CliError, Result},
    secure_fs::{ensure_private_directory, set_directory_mode, write_atomic},
};

/// Current runtime-state schema version.
pub const RUNTIME_STATE_VERSION: u32 = 1;
/// Current initialized-marker schema version.
pub const INITIALIZED_STATE_VERSION: u32 = 1;

/// Gateway execution mode.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeMode {
    /// A host `praxis-ai` child process.
    Host,
    /// A container engine running the server image.
    #[default]
    Container,
}

impl RuntimeMode {
    /// Stable non-secret label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Host => "host",
            Self::Container => "container",
        }
    }
}

/// Container engine selection.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeEngine {
    /// Select an installed engine.
    #[default]
    Auto,
    /// Podman.
    Podman,
    /// Docker.
    Docker,
}

impl RuntimeEngine {
    /// Resolve the configured engine to an executable name.
    ///
    /// # Errors
    ///
    /// Returns an operational error when no engine is installed.
    pub fn resolve(self) -> Result<&'static str> {
        match self {
            Self::Podman => Ok("podman"),
            Self::Docker => Ok("docker"),
            Self::Auto => {
                if command_exists("podman") {
                    Ok("podman")
                } else if command_exists("docker") {
                    Ok("docker")
                } else {
                    Err(CliError::operational(
                        "no container runtime found; install podman or docker, or pass --runtime",
                    ))
                }
            },
        }
    }

    /// Stable non-secret label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Podman => "podman",
            Self::Docker => "docker",
        }
    }
}

/// Loopback ports allocated by `init`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimePorts {
    /// Admin API port.
    pub admin: u16,
    /// Consumer API port.
    pub consumer: u16,
    /// Core placeholder listener port.
    pub core: u16,
    /// Core health/metrics port.
    pub metrics: u16,
}

/// Upstream location stored in runtime state.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeUpstream {
    /// Upstream hostname or host-gateway alias.
    pub host: String,
    /// Upstream TCP port.
    pub port: u16,
}

/// Host-mode runtime metadata.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostRuntime {
    /// Absolute path to the server binary.
    pub binary: PathBuf,
}

/// Container-mode runtime metadata.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContainerRuntime {
    /// Selected engine executable or name.
    pub runtime: String,
    /// Serving container name.
    pub name: String,
    /// Named data volume.
    pub volume: String,
    /// Image reference.
    pub image: String,
}

/// Non-secret `runtime.json` document.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeState {
    /// Schema version.
    pub version: u32,
    /// Context that owns this state.
    pub context: String,
    /// Random per-state runtime identifier.
    pub runtime_id: String,
    /// Execution mode.
    pub mode: RuntimeMode,
    /// Configured tenant id.
    pub tenant_id: String,
    /// Configured instance id.
    pub instance_id: String,
    /// Resource namespace.
    pub namespace: String,
    /// Allocated loopback ports.
    pub ports: RuntimePorts,
    /// Upstream location.
    pub upstream: RuntimeUpstream,
    /// Host-mode metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<HostRuntime>,
    /// Container-mode metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container: Option<ContainerRuntime>,
}

impl RuntimeState {
    /// Admin origin on the host loopback.
    #[must_use]
    pub fn admin_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.ports.admin)
    }

    /// Consumer origin on the host loopback.
    #[must_use]
    pub fn consumer_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.ports.consumer)
    }

    /// SQLite URL for the managed resource store.
    #[must_use]
    pub fn database_url(state_dir: &Path) -> String {
        format!("sqlite://{}?mode=rwc", state_dir.join("data/resources.db").display())
    }

    /// Validate mode-specific fields.
    ///
    /// # Errors
    ///
    /// Returns an operational error when mode-specific metadata is missing.
    pub fn validate(&self) -> Result<()> {
        if self.version != RUNTIME_STATE_VERSION {
            return Err(CliError::operational("unsupported runtime.json version"));
        }
        match self.mode {
            RuntimeMode::Host if self.host.is_none() => {
                Err(CliError::operational("runtime.json is missing host metadata"))
            },
            RuntimeMode::Container if self.container.is_none() => {
                Err(CliError::operational("runtime.json is missing container metadata"))
            },
            _ => Ok(()),
        }
    }
}

/// Non-secret `initialized.json` marker.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InitializedState {
    /// Schema version.
    pub version: u32,
    /// Context that owns this state.
    pub context: String,
    /// Runtime mode used for initialization.
    pub mode: RuntimeMode,
    /// Configured tenant id.
    pub tenant_id: String,
    /// Configured instance id.
    pub instance_id: String,
    /// Runtime identifier from `runtime.json`.
    pub runtime_id: String,
    /// Store location or container volume.
    pub store: String,
    /// Generated initialization identifier.
    pub init_id: String,
}

/// Launcher-written host PID record.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PidRecord {
    /// Recorded process id.
    pub pid: u32,
    /// Kernel process-start identity token.
    pub start_time: String,
    /// Canonical state directory.
    pub state_dir: PathBuf,
    /// Canonical core config path.
    pub config_path: PathBuf,
    /// Runtime identifier from `runtime.json`.
    pub runtime_id: String,
    /// Configured tenant id.
    pub tenant_id: String,
    /// Configured instance id.
    pub instance_id: String,
}

impl PidRecord {
    /// Whether this record belongs to the supplied runtime state.
    #[must_use]
    pub fn matches_state(&self, state_dir: &Path, runtime: &RuntimeState) -> bool {
        self.state_dir == state_dir
            && self.runtime_id == runtime.runtime_id
            && self.tenant_id == runtime.tenant_id
            && self.instance_id == runtime.instance_id
    }
}

/// Kernel advisory lock on `state/run.lock`.
#[derive(Debug)]
pub struct StateLock {
    /// Open locked file. Dropping it releases the kernel lock.
    file: File,
}

impl StateLock {
    /// Acquire the exclusive state lock, waiting up to `timeout`.
    ///
    /// The lock file is intentionally left in place. The kernel releases the
    /// lock on process exit, including crashes.
    ///
    /// # Errors
    ///
    /// Returns `state_lock_timeout` when the deadline expires, or an
    /// operational error when the lock file cannot be opened.
    #[expect(
        clippy::too_many_lines,
        reason = "lock acquisition and timeout diagnostics stay together"
    )]
    pub fn acquire(state_dir: &Path, timeout: Duration) -> Result<Self> {
        ensure_private_directory(state_dir)?;
        let path = state_dir.join("run.lock");
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let file = options
            .open(&path)
            .map_err(|error| CliError::operational(format!("could not open state lock {}: {error}", path.display())))?;
        set_lock_mode(&file, &path)?;
        let deadline = Instant::now() + timeout;
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(Self { file }),
                Err(fs::TryLockError::WouldBlock) => {
                    if Instant::now() >= deadline {
                        return Err(CliError::operational(format!(
                            "state_lock_timeout: timed out waiting for {}; another run or admin bootstrap holds it",
                            path.display()
                        )));
                    }
                    sleep_for(Duration::from_millis(25));
                },
                Err(fs::TryLockError::Error(error)) => {
                    return Err(CliError::operational(format!(
                        "could not lock state lock {}: {error}",
                        path.display()
                    )));
                },
            }
        }
    }

    /// Release the lock explicitly.
    ///
    /// # Errors
    ///
    /// Returns an operational error when the kernel cannot release it.
    pub fn release(self) -> Result<()> {
        self.file
            .unlock()
            .map_err(|error| CliError::operational(format!("could not release state lock: {error}")))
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

/// Set owner-only permissions on the open lock file.
fn set_lock_mode(file: &File, path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|error| {
                CliError::operational(format!("could not secure state lock {}: {error}", path.display()))
            })?;
    }
    #[cfg(not(unix))]
    {
        let _ = (file, path);
    }
    Ok(())
}

/// Serialize and atomically write a non-secret JSON file.
///
/// # Errors
///
/// Returns an operational error when serialization or publication fails.
pub fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(value)
        .map_err(|error| CliError::operational(format!("could not encode {}: {error}", path.display())))?;
    write_atomic(path, &bytes)
}

/// Read and decode a JSON file without echoing its contents.
///
/// # Errors
///
/// Returns an operational error when the file cannot be read or parsed.
pub fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T> {
    let bytes =
        fs::read(path).map_err(|error| CliError::operational(format!("could not read {}: {error}", path.display())))?;
    serde_json::from_slice(&bytes)
        .map_err(|_error| CliError::operational(format!("could not parse {}; it is corrupt", path.display())))
}

/// Read runtime state from the state directory.
///
/// # Errors
///
/// Returns an operational error when `runtime.json` is missing or invalid.
pub fn load_runtime(state_dir: &Path) -> Result<RuntimeState> {
    let runtime: RuntimeState = read_json(&state_dir.join("runtime.json"))?;
    runtime.validate()?;
    Ok(runtime)
}

/// Whether an executable exists on `PATH`.
fn command_exists(name: &str) -> bool {
    std::env::var_os("PATH")
        .is_some_and(|paths| std::env::split_paths(&paths).any(|directory| directory.join(name).is_file()))
}

/// Current process-start token for `pid`.
///
/// Linux uses the kernel start ticks (plus boot id in a companion value);
/// other Unix systems use `ps -o lstart=`. Both are stable for one process
/// and change when a PID is reused.
#[must_use]
pub fn process_start_token(pid: u32) -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let end = stat.rfind(')')?;
        let fields = stat.get(end + 2..)?.split_whitespace().collect::<Vec<_>>();
        let ticks = fields.get(19)?;
        let boot_id = fs::read_to_string("/proc/sys/kernel/random/boot_id").ok();
        return Some(match boot_id {
            Some(boot_id) => format!("{}:{ticks}", boot_id.trim()),
            None => (*ticks).to_owned(),
        });
    }
    #[cfg(not(target_os = "linux"))]
    {
        let output = Command::new("ps")
            .args(["-p", &pid.to_string(), "-o", "lstart="])
            .env("LC_ALL", "C")
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let text = String::from_utf8(output.stdout).ok()?;
        let token = text.trim();
        if token.is_empty() { None } else { Some(token.to_owned()) }
    }
}

/// Whether `pid` currently exists and is not a zombie.
#[must_use]
pub fn process_alive(pid: u32) -> bool {
    if pid <= 1 {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) else {
            return false;
        };
        let Some(end) = stat.rfind(')') else {
            return false;
        };
        let fields = stat
            .get(end + 2..)
            .unwrap_or_default()
            .split_whitespace()
            .collect::<Vec<_>>();
        if fields.first().is_some_and(|state| *state == "Z") {
            return false;
        }
        return true;
    }
    #[cfg(not(target_os = "linux"))]
    {
        Command::new("kill")
            .args(["-0", &pid.to_string()])
            .status()
            .is_ok_and(|status| status.success())
    }
}

/// Read a live process's command line for ownership checks.
#[must_use]
pub fn process_command(pid: u32) -> Option<String> {
    let output = Command::new("ps")
        .args(["-p", &pid.to_string(), "-o", "command="])
        .env("LC_ALL", "C")
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8(output.stdout).ok()
}

/// Verify a PID record against the live process and expected state.
///
/// A live process is accepted only when its start token, state directory,
/// config path, runtime id, tenant, and instance all match.
#[must_use]
pub fn pid_record_is_live(record: &PidRecord, state_dir: &Path, runtime: &RuntimeState) -> bool {
    let canonical_state = fs::canonicalize(state_dir).unwrap_or_else(|_| state_dir.to_path_buf());
    if !record.matches_state(&canonical_state, runtime) || !process_alive(record.pid) {
        return false;
    }
    if process_start_token(record.pid).as_deref() != Some(record.start_time.as_str()) {
        return false;
    }
    let Some(command) = process_command(record.pid) else {
        return false;
    };
    let config = record.config_path.to_string_lossy();
    let state = record.state_dir.to_string_lossy();
    command.contains(config.as_ref()) || command.contains(state.as_ref())
}

/// Allocate one free loopback port.
///
/// # Errors
///
/// Returns an operational error when no ephemeral port can be bound.
pub fn allocate_loopback_port() -> Result<u16> {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0))
        .map_err(|error| CliError::operational(format!("could not allocate a loopback port: {error}")))?;
    listener
        .local_addr()
        .map(|address| address.port())
        .map_err(|error| CliError::operational(format!("could not read an allocated loopback port: {error}")))
}

/// Whether a loopback TCP port can currently be bound.
#[must_use]
pub fn loopback_port_is_free(port: u16) -> bool {
    std::net::TcpListener::bind(("127.0.0.1", port)).is_ok()
}

/// Build a sanitized per-state container/volume name prefix.
#[must_use]
pub fn container_prefix(context: &str, runtime_id: &str) -> String {
    let mut sanitized = String::with_capacity(context.len());
    for character in context.chars() {
        if character.is_ascii_alphanumeric() || matches!(character, '_' | '.' | '-') {
            sanitized.push(character.to_ascii_lowercase());
        } else {
            sanitized.push('-');
        }
    }
    format!("praxis-{sanitized}-{runtime_id}")
}

/// Create a private parent directory for a runtime file.
///
/// # Errors
///
/// Returns an operational error when the directory cannot be secured.
pub fn ensure_state_directory(path: &Path) -> Result<()> {
    ensure_private_directory(path)?;
    set_directory_mode(path)
}

/// Write text to a file without following a symlink at the destination.
///
/// # Errors
///
/// Returns an operational error when the file cannot be written.
pub fn write_private_text(path: &Path, text: &str) -> Result<()> {
    write_atomic(path, text.as_bytes())
}

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(clippy::unwrap_used, reason = "tests")]
mod tests {
    use super::*;

    #[test]
    fn runtime_state_round_trips_and_validates_modes() {
        let runtime = RuntimeState {
            version: RUNTIME_STATE_VERSION,
            context: "demo".to_owned(),
            runtime_id: "abc123".to_owned(),
            mode: RuntimeMode::Host,
            tenant_id: "tenant-a".to_owned(),
            instance_id: "gateway-a".to_owned(),
            namespace: "ns".to_owned(),
            ports: RuntimePorts {
                admin: 1,
                consumer: 2,
                core: 3,
                metrics: 4,
            },
            upstream: RuntimeUpstream {
                host: "127.0.0.1".to_owned(),
                port: 8000,
            },
            host: Some(HostRuntime {
                binary: PathBuf::from("/bin/praxis-ai"),
            }),
            container: None,
        };
        runtime.validate().unwrap();
        let json = serde_json::to_string(&runtime).unwrap();
        assert!(!json.contains("token"));
        let decoded: RuntimeState = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, runtime);
    }

    #[test]
    fn container_names_are_per_state_and_path_safe() {
        let first = container_prefix("default", "aaa111");
        let second = container_prefix("default", "bbb222");
        assert_ne!(first, second);
        assert!(first.starts_with("praxis-default-"));
        assert!(!container_prefix("bad/name", "id").contains('/'));
    }

    #[test]
    fn state_lock_is_exclusive_and_does_not_use_a_sentinel() {
        let temp = tempfile::tempdir().unwrap();
        let first = StateLock::acquire(temp.path(), Duration::from_millis(0)).unwrap();
        let error = StateLock::acquire(temp.path(), Duration::from_millis(0)).unwrap_err();
        assert!(error.to_string().contains("state_lock_timeout"), "{error}");
        assert!(temp.path().join("run.lock").exists());
        first.release().unwrap();
        let second = StateLock::acquire(temp.path(), Duration::from_millis(10)).unwrap();
        second.release().unwrap();
    }

    #[test]
    fn allocated_ports_are_distinct_loopback_ports() {
        let first = allocate_loopback_port().unwrap();
        let second = allocate_loopback_port().unwrap();
        assert_ne!(first, second);
        assert!(loopback_port_is_free(first));
    }
}
