// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Container-mode volume, init/sync, and serving-container management.

use std::{
    fs::{self, OpenOptions},
    io::Write as _,
    path::Path,
    process::{Command, Stdio},
};

use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::{
    args::RunArgs,
    error::{CliError, Result},
    paths::StatePaths,
    run::{RunReport, initialized_marker, wait_until_ready},
    runtime::{RuntimeState, write_json_atomic},
    secure_fs::ensure_private_directory,
};

/// Container path of the managed volume.
const VOLUME_MOUNT: &str = "/var/lib/praxis";
/// Admin listener port inside the container.
const ADMIN_CONTAINER_PORT: u16 = 9201;
/// Consumer listener port inside the container.
const CONSUMER_CONTAINER_PORT: u16 = 9202;

/// Start or adopt the containerized server.
///
/// # Errors
///
/// Returns an operational error for runtime, volume, init, or readiness
/// failures.
#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "container startup keeps volume, init, serving, and readiness explicit"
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
    if let Some(container) = runtime.container.as_mut() {
        if let Some(engine) = args.runtime {
            engine.resolve()?.clone_into(&mut container.runtime);
        }
        if let Some(image) = &args.image {
            container.image.clone_from(image);
        }
    }
    write_json_atomic(&state.runtime_file(), &runtime)?;
    let container = runtime
        .container
        .as_ref()
        .ok_or_else(|| CliError::operational("runtime.json is missing container metadata"))?;
    let engine = container.runtime.clone();
    let initialized = state.initialized_file().exists();

    if let Some(inspect) = inspect_container(&engine, &container.name)? {
        ensure_container_identity(&inspect, container)?;
        if container_running(&inspect) {
            let status = wait_until_ready(context, state, timeout)?;
            ensure_ready_identity(&status, &runtime)?;
            if !state.initialized_file().exists() {
                let marker = initialized_marker(context_name, &runtime, format!("volume:{}", container.volume))?;
                write_json_atomic(&state.initialized_file(), &marker)?;
            }
            return Ok(report(context_name, &runtime, container, true, status.revision));
        }
    }

    let volume_exists = volume_exists(&engine, &container.volume)?;
    if initialized && !volume_exists {
        return Err(CliError::operational(
            "initialized.json exists but the container volume is missing; restore the volume or use a fresh state directory",
        ));
    }
    if !volume_exists {
        run_checked(&engine, &["volume", "create", &container.volume])?;
    }
    let initialize_store = !initialized && !volume_has_store(&engine, container)?;
    let init_entries = archive_entries(state, initialize_store)?;
    run_init_container(&engine, container, state, initialize_store, &init_entries)?;

    let mut started_here = false;
    let already_running = if let Some(inspect) = inspect_container(&engine, &container.name)? {
        ensure_container_identity(&inspect, container)?;
        if container_running(&inspect) {
            true
        } else {
            run_checked(&engine, &["start", &container.name])?;
            started_here = true;
            false
        }
    } else {
        create_server_container(&engine, container, &runtime)?;
        started_here = true;
        false
    };

    let status = match wait_until_ready(context, state, timeout) {
        Ok(status) => status,
        Err(error) => {
            if started_here {
                stop_container(&engine, &container.name);
            }
            return Err(error);
        },
    };
    if let Err(error) = ensure_ready_identity(&status, &runtime) {
        if started_here {
            stop_container(&engine, &container.name);
        }
        return Err(error);
    }
    if !state.initialized_file().exists() {
        let marker = initialized_marker(context_name, &runtime, format!("volume:{}", container.volume))?;
        write_json_atomic(&state.initialized_file(), &marker)?;
    }
    Ok(report(
        context_name,
        &runtime,
        container,
        already_running,
        status.revision,
    ))
}

/// Require the expected tenant/instance identity.
fn ensure_ready_identity(status: &crate::status::StatusDocument, runtime: &RuntimeState) -> Result<()> {
    if status.has_identity(&runtime.tenant_id, &runtime.instance_id) {
        Ok(())
    } else {
        Err(CliError::operational(
            "the container gateway identity does not match runtime.json; refusing to adopt it",
        ))
    }
}

/// Build the stable container run output.
fn report(
    context_name: &str,
    runtime: &RuntimeState,
    container: &crate::runtime::ContainerRuntime,
    already_running: bool,
    revision: Option<u64>,
) -> RunReport {
    let value = json!({
        "context": context_name,
        "mode": "container",
        "ready": true,
        "already_running": already_running,
        "revision": revision,
        "admin_url": runtime.admin_url(),
        "consumer_url": runtime.consumer_url(),
        "host": Value::Null,
        "container": {
            "runtime": container.runtime,
            "name": container.name,
            "volume": container.volume,
            "image": container.image,
        },
    });
    RunReport { value, child: None }
}

/// Build the init/sync archive entries.
fn archive_entries(state: &StatePaths, first_run: bool) -> Result<Vec<TarEntry>> {
    let mut entries = vec![
        TarEntry::from_file("praxis.yaml", &state.config_dir().join("praxis.yaml"))?,
        TarEntry::from_file("upstream-token", &state.upstream_token())?,
    ];
    if first_run {
        entries.push(TarEntry::from_file(
            "resources.yaml",
            &state.init_dir().join("resources.yaml"),
        )?);
        entries.push(TarEntry::from_file("bootstrap-token", &state.bootstrap_token())?);
    }
    Ok(entries)
}

/// Whether the named volume already contains a non-empty resource store.
fn volume_has_store(engine: &str, container: &crate::runtime::ContainerRuntime) -> Result<bool> {
    let probe_name = format!("{}-probe", container.name);
    let _status = Command::new(engine)
        .args(["rm", "-f", &probe_name])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let output = Command::new(engine)
        .arg("run")
        .arg("--rm")
        .arg("--name")
        .arg(&probe_name)
        .arg("--network")
        .arg("none")
        .arg("--mount")
        .arg(format!("type=volume,src={},dst={VOLUME_MOUNT}", container.volume))
        .arg("--entrypoint")
        .arg("/bin/sh")
        .arg(&container.image)
        .arg("-c")
        .arg("test -s /var/lib/praxis/resources.db")
        .output()
        .map_err(|error| CliError::operational(format!("could not inspect the resource volume: {error}")))?;
    match output.status.code() {
        Some(0) => Ok(true),
        Some(1) => Ok(false),
        _ => Err(CliError::operational(
            "could not determine whether the resource volume is initialized",
        )),
    }
}

/// Run the one-shot init or sync container.
#[expect(
    clippy::too_many_lines,
    reason = "the init container command and archive stay together"
)]
fn run_init_container(
    engine: &str,
    container: &crate::runtime::ContainerRuntime,
    state: &StatePaths,
    first_run: bool,
    entries: &[TarEntry],
) -> Result<()> {
    ensure_private_directory(&state.logs_dir())?;
    let log = open_log(&state.init_log())?;
    let init_name = format!("{}-init", container.name);
    let _status = Command::new(engine)
        .args(["rm", "-f", &init_name])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let script = r#"
set -eu
umask 077
tmp=/tmp/praxis-init
trap 'rm -rf "$tmp"' EXIT INT TERM
rm -rf "$tmp"
mkdir -p -m 0700 "$tmp" /var/lib/praxis/runtime-config /var/lib/praxis/runtime-secrets
tar -xof - -C "$tmp"
cp "$tmp/praxis.yaml" /var/lib/praxis/runtime-config/praxis.yaml
cp "$tmp/upstream-token" /var/lib/praxis/runtime-secrets/upstream-token
chmod 0600 /var/lib/praxis/runtime-config/praxis.yaml /var/lib/praxis/runtime-secrets/upstream-token
if [ "$PRAXIS_INIT_STORE" = 1 ]; then
  if [ -s /var/lib/praxis/resources.db ]; then
    echo "existing resource store detected; skipping one-shot init" >&2
  else
    praxis-ai --init-resources "$tmp/resources.yaml" \
      --resource-db "sqlite:///var/lib/praxis/resources.db?mode=rwc" \
      --admin-bootstrap-file "$tmp/bootstrap-token"
  fi
fi
"#;
    let init_store = if first_run { "1" } else { "0" };
    let mut command = Command::new(engine);
    command
        .arg("run")
        .arg("--rm")
        .arg("-i")
        .arg("--name")
        .arg(&init_name)
        .arg("--network")
        .arg("none")
        .arg("--mount")
        .arg(format!("type=volume,src={},dst={VOLUME_MOUNT}", container.volume))
        .arg("-e")
        .arg(format!("PRAXIS_INIT_STORE={init_store}"))
        .arg("--entrypoint")
        .arg("/bin/sh")
        .arg(&container.image)
        .arg("-c")
        .arg(script)
        .stdin(Stdio::piped())
        .stdout(log.try_clone().map_err(log_error)?)
        .stderr(log);
    let mut child = command
        .spawn()
        .map_err(|error| CliError::operational(format!("could not start the init container: {error}")))?;
    let archive = Zeroizing::new(build_tar(entries)?);
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(archive.as_slice())
            .map_err(|error| CliError::operational(format!("could not stream the init archive: {error}")))?;
    }
    let status = child
        .wait()
        .map_err(|error| CliError::operational(format!("could not wait for the init container: {error}")))?;
    if !status.success() {
        return Err(CliError::operational(format!(
            "container initialization failed; inspect {}",
            state.init_log().display()
        )));
    }
    Ok(())
}

/// Create the serving container with exactly one volume mount.
#[expect(clippy::too_many_lines, reason = "the serving container contract is explicit")]
fn create_server_container(
    engine: &str,
    container: &crate::runtime::ContainerRuntime,
    runtime: &RuntimeState,
) -> Result<()> {
    let mut command = Command::new(engine);
    command
        .arg("run")
        .arg("-d")
        .arg("--name")
        .arg(&container.name)
        .arg("--mount")
        .arg(format!("type=volume,src={},dst={VOLUME_MOUNT}", container.volume));
    if engine.ends_with("docker") || cfg!(target_os = "linux") {
        command.arg("--add-host").arg("host.docker.internal:host-gateway");
    }
    command
        .arg("-e")
        .arg("PRAXIS_AI_RESOURCE_DB=sqlite:///var/lib/praxis/resources.db?mode=rwc")
        .arg("-e")
        .arg(format!("PRAXIS_AI_TENANT_ID={}", runtime.tenant_id))
        .arg("-e")
        .arg(format!("PRAXIS_AI_INSTANCE_ID={}", runtime.instance_id))
        .arg("-e")
        .arg(format!("PRAXIS_AI_ADMIN_ADDR=0.0.0.0:{ADMIN_CONTAINER_PORT}"))
        .arg("-e")
        .arg("PRAXIS_AI_ADMIN_ALLOW_PUBLIC=1")
        .arg("-e")
        .arg(format!("PRAXIS_AI_CONSUMER_ADDR=0.0.0.0:{CONSUMER_CONTAINER_PORT}"))
        .arg("-e")
        .arg("PRAXIS_AI_CONSUMER_ALLOW_PUBLIC=1")
        .arg("-p")
        .arg(format!("127.0.0.1:{}:{ADMIN_CONTAINER_PORT}", runtime.ports.admin))
        .arg("-p")
        .arg(format!(
            "127.0.0.1:{}:{CONSUMER_CONTAINER_PORT}",
            runtime.ports.consumer
        ))
        .arg(&container.image)
        .arg("--config")
        .arg("/var/lib/praxis/runtime-config/praxis.yaml");
    run_checked_command(command, "could not create the serving container")
}

/// Inspect a container, returning `None` when absent.
fn inspect_container(engine: &str, name: &str) -> Result<Option<Value>> {
    let output = Command::new(engine)
        .args(["inspect", name])
        .output()
        .map_err(|error| CliError::operational(format!("could not inspect container {name}: {error}")))?;
    if !output.status.success() {
        return Ok(None);
    }
    let value: Value = serde_json::from_slice(&output.stdout)
        .map_err(|_error| CliError::operational("container inspect returned invalid JSON"))?;
    Ok(value.as_array().and_then(|items| items.first()).cloned())
}

/// Whether the named volume exists.
fn volume_exists(engine: &str, name: &str) -> Result<bool> {
    let status = Command::new(engine)
        .args(["volume", "inspect", name])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|error| CliError::operational(format!("could not inspect volume {name}: {error}")))?;
    Ok(status.success())
}

/// Whether inspect output reports a running container.
fn container_running(inspect: &Value) -> bool {
    inspect
        .get("State")
        .and_then(|state| state.get("Running"))
        .and_then(Value::as_bool)
        .unwrap_or_default()
}

/// Verify the serving container has exactly the expected volume.
fn ensure_container_identity(inspect: &Value, container: &crate::runtime::ContainerRuntime) -> Result<()> {
    let mounts = inspect
        .get("Mounts")
        .and_then(Value::as_array)
        .ok_or_else(|| CliError::operational("container inspect is missing mounts"))?;
    let matching = mounts.iter().any(|mount| {
        mount.get("Type").and_then(Value::as_str) == Some("volume")
            && mount.get("Name").and_then(Value::as_str) == Some(container.volume.as_str())
            && mount.get("Destination").and_then(Value::as_str) == Some(VOLUME_MOUNT)
    });
    if matching {
        Ok(())
    } else {
        Err(CliError::operational(
            "the existing serving container does not use the recorded volume; refusing to replace it",
        ))
    }
}

/// Stop a container this invocation started.
fn stop_container(engine: &str, name: &str) {
    let _status = Command::new(engine)
        .args(["stop", name])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

/// Run an engine command and require success without echoing output.
fn run_checked(engine: &str, args: &[&str]) -> Result<()> {
    let mut command = Command::new(engine);
    command.args(args);
    run_checked_command(command, "container runtime command failed")
}

/// Run a prepared engine command and require success.
fn run_checked_command(mut command: Command, message: &str) -> Result<()> {
    let output = command
        .output()
        .map_err(|error| CliError::operational(format!("{message}: {error}")))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(CliError::operational(format!(
            "{message} (exit {})",
            output
                .status
                .code()
                .map_or_else(|| "signal".to_owned(), |code| code.to_string())
        )))
    }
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

/// Build a log error.
#[expect(clippy::needless_pass_by_value, reason = "used as a map_err adapter")]
fn log_error(error: std::io::Error) -> CliError {
    CliError::operational(format!("could not prepare the init log: {error}"))
}

/// One flat tar entry.
struct TarEntry {
    /// Entry name.
    name: String,
    /// Entry bytes.
    data: Zeroizing<Vec<u8>>,
}

impl TarEntry {
    /// Read an entry from a file.
    fn from_file(name: &str, path: &Path) -> Result<Self> {
        let data = fs::read(path)
            .map_err(|error| CliError::operational(format!("could not read {}: {error}", path.display())))?;
        Ok(Self {
            name: name.to_owned(),
            data: Zeroizing::new(data),
        })
    }
}

/// Build a minimal ustar archive with flat, owner-only file entries.
fn build_tar(entries: &[TarEntry]) -> Result<Vec<u8>> {
    let mut archive = Vec::new();
    for entry in entries {
        if entry.name.is_empty() || entry.name.len() > 100 || entry.name.contains('/') {
            return Err(CliError::operational("invalid init archive entry name"));
        }
        let mut header = [0_u8; 512];
        let name_field = header
            .get_mut(..entry.name.len())
            .ok_or_else(|| CliError::operational("invalid init archive entry name"))?;
        name_field.copy_from_slice(entry.name.as_bytes());
        write_octal(&mut header[100..108], 0o600)?;
        write_octal(&mut header[108..116], 0)?;
        write_octal(&mut header[116..124], 0)?;
        write_octal(&mut header[124..136], entry.data.len() as u64)?;
        write_octal(&mut header[136..148], 0)?;
        header[148..156].fill(b' ');
        header[156] = b'0';
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        let checksum: u64 = header.iter().map(|byte| u64::from(*byte)).sum();
        write_octal(&mut header[148..156], checksum)?;
        archive.extend_from_slice(&header);
        archive.extend_from_slice(entry.data.as_slice());
        let padding = (512 - (entry.data.len() % 512)) % 512;
        archive.resize(archive.len() + padding, 0);
    }
    archive.resize(archive.len() + 1024, 0);
    Ok(archive)
}

/// Write an octal tar header field.
fn write_octal(field: &mut [u8], value: u64) -> Result<()> {
    let width = field.len();
    let text = format!("{value:0width$o}", width = width.saturating_sub(1));
    let bytes = text.as_bytes();
    let start = width.saturating_sub(bytes.len()).saturating_sub(1);
    field.fill(b'0');
    let target = field
        .get_mut(start..start + bytes.len())
        .ok_or_else(|| CliError::operational("invalid tar header field"))?;
    target.copy_from_slice(bytes);
    if let Some(last) = field.last_mut() {
        *last = b' ';
    } else {
        field.fill(b'0');
    }
    Ok(())
}

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(clippy::indexing_slicing, clippy::unwrap_used, reason = "tests")]
mod tests {
    use super::*;

    #[test]
    fn container_archive_contains_only_expected_entries_and_modes() {
        let entries = vec![
            TarEntry {
                name: "praxis.yaml".to_owned(),
                data: Zeroizing::new(b"config".to_vec()),
            },
            TarEntry {
                name: "bootstrap-token".to_owned(),
                data: Zeroizing::new(b"token".to_vec()),
            },
        ];
        let archive = build_tar(&entries).unwrap();
        assert_eq!(&archive[0..11], b"praxis.yaml");
        assert_eq!(&archive[257..262], b"ustar");
        let mode = std::str::from_utf8(&archive[100..108]).unwrap();
        assert!(mode.starts_with("0000600"), "{mode}");
        let second_header = &archive[1024..1536];
        assert_eq!(&second_header[0..15], b"bootstrap-token");
        assert_eq!(archive.len() % 512, 0);
        assert!(archive.ends_with(&[0_u8; 1024]));
    }

    #[test]
    fn container_archive_rejects_nested_or_long_names() {
        let entries = vec![TarEntry {
            name: "nested/secret".to_owned(),
            data: Zeroizing::new(Vec::new()),
        }];
        assert!(build_tar(&entries).is_err());
    }

    #[test]
    fn serving_identity_requires_the_recorded_volume() {
        let container = crate::runtime::ContainerRuntime {
            runtime: "podman".to_owned(),
            name: "praxis-demo-abc".to_owned(),
            volume: "praxis-demo-abc-data".to_owned(),
            image: "praxis-ai:demo".to_owned(),
        };
        let inspect = json!({
            "Mounts": [{
                "Type": "volume",
                "Name": "praxis-demo-abc-data",
                "Destination": "/var/lib/praxis"
            }]
        });
        ensure_container_identity(&inspect, &container).unwrap();
        let wrong = json!({"Mounts": [{"Type": "volume", "Name": "other", "Destination": "/var/lib/praxis"}]});
        assert!(ensure_container_identity(&wrong, &container).is_err());
    }
}
