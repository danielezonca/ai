// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Host-mode launcher and fail-closed process adoption.

use std::{
    fs::{self, OpenOptions},
    path::Path,
    process::{Command, Stdio},
};

use serde_json::{Value, json};

use crate::{
    args::{LauncherArgs, RunArgs},
    error::{CliError, Result},
    http::{ApiOrigin, Credential, HttpClient},
    paths::StatePaths,
    run::{RunReport, initialized_marker, wait_until_ready},
    runtime::{
        PidRecord, RuntimeState, load_runtime, loopback_port_is_free, pid_record_is_live, process_start_token,
        write_json_atomic,
    },
    secure_fs::ensure_private_directory,
};

/// Start or adopt the host server.
///
/// # Errors
///
/// Returns an operational error for initialization, launcher, identity, or
/// readiness failures.
#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "host startup keeps init, adoption, launch, and readiness in one sequence"
)]
pub(crate) fn start(
    context_name: &str,
    context: &crate::context::Context,
    state: &StatePaths,
    runtime: &RuntimeState,
    args: &RunArgs,
    timeout: std::time::Duration,
) -> Result<RunReport> {
    let mut runtime = runtime.clone();
    if let Some(binary) = &args.binary {
        let binary = crate::init::resolve_binary_pub(binary)?;
        if let Some(host) = runtime.host.as_mut() {
            host.binary.clone_from(&binary);
        }
        write_json_atomic(&state.runtime_file(), &runtime)?;
    }
    let binary = runtime
        .host
        .as_ref()
        .map(|host| host.binary.clone())
        .ok_or_else(|| CliError::operational("runtime.json is missing host metadata"))?;
    let initialized = state.initialized_file().exists();
    let store_present = store_has_data(state);
    if initialized && !store_present {
        return Err(CliError::operational(
            "initialized.json exists but the resource store is missing or blank; restore the store or use a fresh state directory",
        ));
    }

    if let Some(record) = read_pid_record(state)
        && pid_record_is_live(&record, &state.root, &runtime)
    {
        let status = wait_until_ready(context, state, timeout)?;
        ensure_identity(&status, &runtime)?;
        if !state.initialized_file().exists() {
            write_initialized(context_name, state, &runtime)?;
        }
        return Ok(report(
            context_name,
            &runtime,
            state,
            true,
            Some(record.pid),
            status.revision,
            None,
        ));
    }

    let admin_free = loopback_port_is_free(runtime.ports.admin);
    let consumer_free = loopback_port_is_free(runtime.ports.consumer);
    if !admin_free || !consumer_free {
        let status = probe_existing(context, state, &runtime)?;
        if !state.initialized_file().exists() {
            write_initialized(context_name, state, &runtime)?;
        }
        return Ok(report(context_name, &runtime, state, true, None, status.revision, None));
    }

    if !initialized && !store_present {
        run_initializer(state, &binary)?;
    }
    let spawned = spawn_launcher(&state.root)?;
    let pid = spawned.id();
    let mut child = Some(spawned);
    let status = match wait_until_ready(context, state, timeout) {
        Ok(status) => status,
        Err(error) => {
            terminate_started_child(state, &runtime, pid);
            return Err(error);
        },
    };
    if let Err(error) = ensure_identity(&status, &runtime) {
        terminate_started_child(state, &runtime, pid);
        return Err(error);
    }
    if !state.initialized_file().exists() {
        write_initialized(context_name, state, &runtime)?;
    }
    let record = read_pid_record(state)
        .ok_or_else(|| CliError::operational("the host launcher did not publish a PID record before serving"))?;
    if record.pid != pid || !pid_record_is_live(&record, &state.root, &runtime) {
        return Err(CliError::operational(
            "the host launcher PID record does not match the started server; refusing to claim ownership",
        ));
    }
    Ok(report(
        context_name,
        &runtime,
        state,
        false,
        Some(record.pid),
        status.revision,
        if args.foreground { child.take() } else { None },
    ))
}

/// Write the initialized marker after a verified adoption.
fn write_initialized(context_name: &str, state: &StatePaths, runtime: &RuntimeState) -> Result<()> {
    let marker = initialized_marker(
        context_name,
        runtime,
        state.data_dir().join("resources.db").display().to_string(),
    )?;
    write_json_atomic(&state.initialized_file(), &marker)
}

/// Run the internal host launcher: publish the PID record, then exec.
///
/// # Errors
///
/// Returns an operational error before exec when state, logging, or PID
/// publication fails. The parent never writes this record.
#[expect(clippy::too_many_lines, reason = "launcher ordering is deliberately linear")]
pub(crate) fn launcher(args: &LauncherArgs) -> Result<()> {
    let state = StatePaths::new(&args.state_dir);
    let runtime = load_runtime(&state.root)?;
    let host = runtime
        .host
        .as_ref()
        .ok_or_else(|| CliError::operational("runtime.json is missing host metadata"))?;
    let state_dir = fs::canonicalize(&state.root).unwrap_or_else(|_| state.root.clone());
    let config_path = fs::canonicalize(state.config_dir().join("praxis.yaml"))
        .unwrap_or_else(|_| state.config_dir().join("praxis.yaml"));
    let pid = std::process::id();
    let start_time = process_start_token(pid)
        .ok_or_else(|| CliError::operational("could not read the launcher process-start identity"))?;
    ensure_private_directory(&state.run_dir())?;
    ensure_private_directory(&state.logs_dir())?;
    let record = PidRecord {
        pid,
        start_time,
        state_dir,
        config_path: config_path.clone(),
        runtime_id: runtime.runtime_id.clone(),
        tenant_id: runtime.tenant_id.clone(),
        instance_id: runtime.instance_id.clone(),
    };
    write_json_atomic(&state.pid_file(), &record)?;

    let log = open_log(&state.server_log())?;
    let mut command = Command::new(&host.binary);
    command
        .arg("--config")
        .arg(&config_path)
        .env("PRAXIS_AI_RESOURCE_DB", RuntimeState::database_url(&state.root))
        .env("PRAXIS_AI_TENANT_ID", &runtime.tenant_id)
        .env("PRAXIS_AI_INSTANCE_ID", &runtime.instance_id)
        .env("PRAXIS_AI_ADMIN_ADDR", format!("127.0.0.1:{}", runtime.ports.admin))
        .env(
            "PRAXIS_AI_CONSUMER_ADDR",
            format!("127.0.0.1:{}", runtime.ports.consumer),
        )
        .env_remove("PRAXIS_AI_ADMIN_ALLOW_PUBLIC")
        .env_remove("PRAXIS_AI_CONSUMER_ALLOW_PUBLIC")
        .stdin(Stdio::null())
        .stdout(log.try_clone().map_err(log_error)?)
        .stderr(log);
    exec(command)
}

/// Exec the server on Unix, or wait for it on other platforms.
#[cfg(unix)]
fn exec(mut command: Command) -> Result<()> {
    use std::os::unix::process::CommandExt as _;
    let error = command.exec();
    Err(CliError::operational(format!(
        "could not exec the host server: {error}"
    )))
}

/// Non-Unix fallback.
#[cfg(not(unix))]
fn exec(mut command: Command) -> Result<()> {
    let status = command
        .status()
        .map_err(|error| CliError::operational(format!("could not start the host server: {error}")))?;
    if status.success() {
        Ok(())
    } else {
        Err(CliError::operational("the host server exited"))
    }
}

/// Build an open append-mode log error.
#[expect(clippy::needless_pass_by_value, reason = "used as a map_err adapter")]
fn log_error(error: std::io::Error) -> CliError {
    CliError::operational(format!("could not prepare the server log: {error}"))
}

/// Open an owner-only append log.
fn open_log(path: &Path) -> Result<fs::File> {
    if let Some(parent) = path.parent() {
        ensure_private_directory(parent)?;
    }
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let file = options
        .open(path)
        .map_err(|error| CliError::operational(format!("could not open log {}: {error}", path.display())))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|error| CliError::operational(format!("could not secure log {}: {error}", path.display())))?;
    }
    Ok(file)
}

/// Run the one-shot resource initializer and capture its log.
fn run_initializer(state: &StatePaths, binary: &Path) -> Result<()> {
    ensure_private_directory(&state.logs_dir())?;
    let log = open_log(&state.init_log())?;
    let database_url = format!("sqlite://{}?mode=rwc", state.data_dir().join("resources.db").display());
    let status = Command::new(binary)
        .arg("--init-resources")
        .arg(state.init_dir().join("resources.yaml"))
        .arg("--resource-db")
        .arg(database_url)
        .arg("--admin-bootstrap-file")
        .arg(state.bootstrap_token())
        .stdin(Stdio::null())
        .stdout(log.try_clone().map_err(log_error)?)
        .stderr(log)
        .status()
        .map_err(|error| CliError::operational(format!("could not run the one-shot initializer: {error}")))?;
    if !status.success() {
        return Err(CliError::operational(format!(
            "one-shot resource initialization failed; inspect {}",
            state.init_log().display()
        )));
    }
    Ok(())
}

/// Spawn the internal launcher.
fn spawn_launcher(state_dir: &Path) -> Result<std::process::Child> {
    let executable = std::env::current_exe()
        .map_err(|error| CliError::operational(format!("could not locate the CLI executable: {error}")))?;
    Command::new(executable)
        .arg("launcher")
        .arg("--state-dir")
        .arg(state_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| CliError::operational(format!("could not start the host launcher: {error}")))
}

/// Probe an existing listener set and adopt only a matching healthy instance.
fn probe_existing(
    context: &crate::context::Context,
    state: &StatePaths,
    runtime: &RuntimeState,
) -> Result<crate::status::StatusDocument> {
    let credential = crate::run::readiness_credential(context, state)?;
    let status = crate::status::fetch_status(context, credential)?;
    ensure_identity(&status, runtime)?;
    if !status.is_ready() {
        return Err(CliError::operational(format!(
            "an existing listener is present but not ready (hydration: {}); refusing to start a second writer",
            status.hydration.as_str()
        )));
    }
    let consumer = HttpClient::with_timeout(
        context,
        Credential::None,
        ApiOrigin::Consumer,
        std::time::Duration::from_secs(5),
    )?;
    let consumer_status = consumer.probe("/v1/models")?;
    if consumer_status != 401 {
        return Err(CliError::operational(format!(
            "consumer port returned HTTP {consumer_status} instead of the expected 401; refusing to adopt it"
        )));
    }
    Ok(status)
}

/// Require the expected tenant/instance identity.
fn ensure_identity(status: &crate::status::StatusDocument, runtime: &RuntimeState) -> Result<()> {
    if status.has_identity(&runtime.tenant_id, &runtime.instance_id) {
        Ok(())
    } else {
        Err(CliError::operational(
            "the gateway status identity does not match runtime.json; refusing to adopt or overwrite it",
        ))
    }
}

/// Read the launcher PID record, treating absence/corruption as no record.
fn read_pid_record(state: &StatePaths) -> Option<PidRecord> {
    let path = state.pid_file();
    if !path.exists() {
        return None;
    }
    crate::runtime::read_json(&path).ok()
}

/// Build the stable run JSON document.
#[expect(clippy::too_many_arguments, reason = "run metadata mirrors the stable JSON shape")]
fn report(
    context_name: &str,
    runtime: &RuntimeState,
    state: &StatePaths,
    already_running: bool,
    pid: Option<u32>,
    revision: Option<u64>,
    child: Option<std::process::Child>,
) -> RunReport {
    let value = json!({
        "context": context_name,
        "mode": "host",
        "ready": true,
        "already_running": already_running,
        "revision": revision,
        "admin_url": runtime.admin_url(),
        "consumer_url": runtime.consumer_url(),
        "host": {
            "pid": pid,
            "pid_file": state.pid_file(),
            "log_file": state.server_log(),
        },
        "container": Value::Null,
    });
    RunReport { value, child }
}

/// Whether the managed SQLite store contains data.
fn store_has_data(state: &StatePaths) -> bool {
    fs::metadata(state.data_dir().join("resources.db")).is_ok_and(|metadata| metadata.is_file() && metadata.len() > 0)
}

/// Terminate only a child this invocation started, after identity checks.
fn terminate_started_child(state: &StatePaths, runtime: &RuntimeState, pid: u32) {
    let Some(record) = read_pid_record(state) else {
        return;
    };
    if record.pid != pid || !pid_record_is_live(&record, &state.root, runtime) {
        return;
    }
    let _status = Command::new("kill").args(["-TERM", &pid.to_string()]).status();
}

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(clippy::unwrap_used, reason = "tests")]
mod tests {
    use std::path::PathBuf;

    use super::*;

    #[test]
    fn store_presence_requires_a_nonempty_file() {
        let temp = tempfile::tempdir().unwrap();
        let state = StatePaths::new(temp.path());
        ensure_private_directory(&state.data_dir()).unwrap();
        assert!(!store_has_data(&state));
        fs::write(state.data_dir().join("resources.db"), b"").unwrap();
        assert!(!store_has_data(&state));
        fs::write(state.data_dir().join("resources.db"), b"sqlite").unwrap();
        assert!(store_has_data(&state));
    }

    #[test]
    #[expect(clippy::too_many_lines, reason = "the launcher fixture builds a complete runtime")]
    fn launcher_writes_pid_before_exec_boundary() {
        let temp = tempfile::tempdir().unwrap();
        let state = StatePaths::new(temp.path());
        ensure_private_directory(&state.run_dir()).unwrap();
        let runtime = RuntimeState {
            version: crate::runtime::RUNTIME_STATE_VERSION,
            context: "demo".to_owned(),
            runtime_id: "runtime".to_owned(),
            mode: crate::runtime::RuntimeMode::Host,
            tenant_id: "tenant-a".to_owned(),
            instance_id: "gateway-a".to_owned(),
            namespace: "ns".to_owned(),
            ports: crate::runtime::RuntimePorts {
                admin: 1,
                consumer: 2,
                core: 3,
                metrics: 4,
            },
            upstream: crate::runtime::RuntimeUpstream {
                host: "127.0.0.1".to_owned(),
                port: 8000,
            },
            host: Some(crate::runtime::HostRuntime {
                binary: PathBuf::from("/bin/echo"),
            }),
            container: None,
        };
        write_json_atomic(&state.runtime_file(), &runtime).unwrap();
        let record = PidRecord {
            pid: 123,
            start_time: "1".to_owned(),
            state_dir: temp.path().to_path_buf(),
            config_path: state.config_dir().join("praxis.yaml"),
            runtime_id: "runtime".to_owned(),
            tenant_id: "tenant-a".to_owned(),
            instance_id: "gateway-a".to_owned(),
        };
        write_json_atomic(&state.pid_file(), &record).unwrap();
        let loaded: PidRecord = crate::runtime::read_json(&state.pid_file()).unwrap();
        assert_eq!(loaded.pid, 123);
        assert!(loaded.matches_state(temp.path(), &runtime));
    }
}
