// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! `praxis init`: secure local state, typed seed, and runtime scaffolding.

use std::{
    fs,
    path::{Path, PathBuf},
};

use serde_json::json;
use zeroize::Zeroizing;

use crate::{
    args::InitArgs,
    context::{Context, ContextStore, CredentialRef},
    error::{CliError, EXIT_OK, Result},
    output::Output,
    paths::{Env, StatePaths, validate_context_name},
    runtime::{
        ContainerRuntime, HostRuntime, RUNTIME_STATE_VERSION, RuntimeEngine, RuntimeMode, RuntimePorts, RuntimeState,
        RuntimeUpstream, allocate_loopback_port, container_prefix, write_json_atomic,
    },
    secure_fs::{ensure_private_directory, read_secret, write_atomic},
    seed::{SeedSpec, render_seed_yaml},
};

/// Default container image used when `init` does not receive `--image`.
const DEFAULT_IMAGE: &str = concat!("ghcr.io/praxis-proxy/ai:", env!("CARGO_PKG_VERSION"), "-experimental");

/// Run `praxis init`.
///
/// # Errors
///
/// Returns usage errors for conflicting context/state inputs and operational
/// errors for filesystem or generation failures. No secret is written to
/// stdout.
#[expect(
    clippy::too_many_lines,
    reason = "init keeps generation and persistence in one linear path"
)]
pub(crate) fn run(
    args: &InitArgs,
    requested_context: Option<&str>,
    store: &ContextStore,
    env: &Env,
    output: Output,
) -> Result<u8> {
    if args.agentic {
        return Err(CliError::usage(
            "`praxis init --agentic` is not supported in the standalone demo",
        ));
    }
    let context_name = resolve_context_name(args.context.as_deref(), requested_context)?;
    validate_context_name(&context_name)?;
    let mode = args.mode.unwrap_or_default();
    let existing_file = store.load()?;
    let existing_context = existing_file.contexts.get(&context_name);
    let state_dir = match &args.state_dir {
        Some(_) => resolve_state_dir(args, env, &context_name)?,
        None => match existing_context.and_then(|context| context.state_dir.clone()) {
            Some(state_dir) => state_dir,
            None => resolve_state_dir(args, env, &context_name)?,
        },
    };
    if let Some(existing) = existing_context
        && !args.force
        && existing.state_dir.as_ref() != Some(&state_dir)
    {
        return Err(CliError::usage(format!(
            "context {context_name:?} already uses a different state directory; pass --force to replace it"
        )));
    }
    let state = StatePaths::new(&state_dir);
    if state.initialized_file().exists() {
        return Err(CliError::operational(
            "this state is already initialized; refusing to regenerate seed or bootstrap material",
        ));
    }

    let existing_runtime = if state.runtime_file().is_file() && !args.force {
        Some(crate::runtime::load_runtime(&state_dir)?)
    } else {
        None
    };
    if let Some(runtime) = &existing_runtime {
        if runtime.context != context_name {
            return Err(CliError::operational(
                "runtime.json belongs to a different context; pass --force to replace it",
            ));
        }
        if runtime.mode != mode {
            return Err(CliError::operational(
                "runtime.json uses a different mode; pass --force or use the initialized mode",
            ));
        }
    }

    create_state_tree(&state)?;
    let runtime = build_runtime(args, &context_name, mode, existing_runtime.as_ref())?;
    write_tokens(&state, args)?;
    write_seed(&state, args, &runtime)?;
    write_core_config(&state, &runtime)?;
    write_json_atomic(&state.runtime_file(), &runtime)?;
    write_context(store, &context_name, &state, &runtime)?;

    let value = json!({
        "context": context_name,
        "mode": runtime.mode.as_str(),
        "state_dir": state_dir,
        "runtime_id": runtime.runtime_id,
        "admin_url": runtime.admin_url(),
        "consumer_url": runtime.consumer_url(),
        "ports": runtime.ports,
        "tenant_id": runtime.tenant_id,
        "instance_id": runtime.instance_id,
        "namespace": runtime.namespace,
        "bootstrap_token_file": state.bootstrap_token(),
        "upstream_token_file": state.upstream_token(),
        "seed_file": state.init_dir().join("resources.yaml"),
        "config_file": state.config_dir().join("praxis.yaml"),
        "runtime_file": state.runtime_file(),
        "initialized": false,
    });
    let human = format!(
        "initialized context {context_name:?} ({})\nstate: {}\nadmin: {}\nconsumer: {}",
        runtime.mode.as_str(),
        state_dir.display(),
        runtime.admin_url(),
        runtime.consumer_url()
    );
    output.emit(&value, &human)?;
    Ok(EXIT_OK)
}

/// Resolve the context name from positional and global arguments.
fn resolve_context_name(positional: Option<&str>, global: Option<&str>) -> Result<String> {
    match (positional, global) {
        (Some(positional), Some(global)) if positional != global => Err(CliError::usage(
            "the positional init context and --context must name the same context",
        )),
        (Some(positional), _) => Ok(positional.to_owned()),
        (None, Some(global)) => Ok(global.to_owned()),
        (None, None) => Ok("default".to_owned()),
    }
}

/// Resolve and absolutize the state directory.
fn resolve_state_dir(args: &InitArgs, env: &Env, context_name: &str) -> Result<PathBuf> {
    let path = match &args.state_dir {
        Some(path) => path.clone(),
        None => StatePaths::for_context(env, context_name)?.root,
    };
    if path.is_absolute() {
        Ok(path)
    } else {
        std::env::current_dir()
            .map(|directory| directory.join(path))
            .map_err(|error| CliError::operational(format!("could not resolve the state directory: {error}")))
    }
}

/// Create the complete owner-only state tree.
fn create_state_tree(state: &StatePaths) -> Result<()> {
    for directory in [
        state.root.clone(),
        state.config_dir(),
        state.init_dir(),
        state.secrets_dir(),
        state.credentials_dir(),
        state.data_dir(),
        state.run_dir(),
        state.logs_dir(),
    ] {
        ensure_private_directory(&directory)?;
    }
    Ok(())
}

/// Build runtime state, reusing an existing uninitialized runtime when safe.
#[expect(
    clippy::too_many_lines,
    reason = "host/container runtime construction stays explicit"
)]
fn build_runtime(
    args: &InitArgs,
    context_name: &str,
    mode: RuntimeMode,
    existing: Option<&RuntimeState>,
) -> Result<RuntimeState> {
    let runtime_id = existing.map_or_else(random_runtime_id, |runtime| Ok(runtime.runtime_id.clone()))?;
    let ports = if let Some(runtime) = existing {
        runtime.ports
    } else {
        allocate_ports(args)?
    };
    let host = match mode {
        RuntimeMode::Host => {
            let binary = match &args.binary {
                Some(path) => resolve_binary(path)?,
                None => match existing.and_then(|runtime| runtime.host.as_ref()) {
                    Some(host) => host.binary.clone(),
                    None => default_binary()?,
                },
            };
            Some(HostRuntime { binary })
        },
        RuntimeMode::Container => None,
    };
    let container = match mode {
        RuntimeMode::Container => {
            let engine = match args.runtime {
                RuntimeEngine::Auto => existing
                    .and_then(|runtime| runtime.container.as_ref())
                    .and_then(|container| match container.runtime.as_str() {
                        "podman" => Some(RuntimeEngine::Podman),
                        "docker" => Some(RuntimeEngine::Docker),
                        _ => None,
                    })
                    .unwrap_or(RuntimeEngine::Auto)
                    .resolve()?,
                explicit => explicit.resolve()?,
            };
            let prefix = container_prefix(context_name, &runtime_id);
            let image = args
                .image
                .clone()
                .or_else(|| {
                    existing
                        .and_then(|runtime| runtime.container.as_ref())
                        .map(|container| container.image.clone())
                })
                .unwrap_or_else(|| DEFAULT_IMAGE.to_owned());
            Some(ContainerRuntime {
                runtime: engine.to_owned(),
                name: prefix.clone(),
                volume: format!("{prefix}-data"),
                image,
            })
        },
        RuntimeMode::Host => None,
    };
    let upstream_host = args.upstream_host.clone().unwrap_or_else(|| match mode {
        RuntimeMode::Host => "127.0.0.1".to_owned(),
        RuntimeMode::Container => match container.as_ref().map(|value| value.runtime.as_str()) {
            Some("podman") => "host.containers.internal".to_owned(),
            _ => "host.docker.internal".to_owned(),
        },
    });
    Ok(RuntimeState {
        version: RUNTIME_STATE_VERSION,
        context: context_name.to_owned(),
        runtime_id,
        mode,
        tenant_id: args.tenant_id.clone(),
        instance_id: args.instance_id.clone(),
        namespace: args.namespace.clone(),
        ports,
        upstream: RuntimeUpstream {
            host: upstream_host,
            port: args.upstream_port,
        },
        host,
        container,
    })
}

/// Allocate distinct loopback ports, honoring explicit values.
fn allocate_ports(args: &InitArgs) -> Result<RuntimePorts> {
    let mut ports = RuntimePorts {
        admin: nonzero_or(args.admin_port, allocate_loopback_port()?),
        consumer: nonzero_or(args.consumer_port, allocate_loopback_port()?),
        core: nonzero_or(args.core_port, allocate_loopback_port()?),
        metrics: nonzero_or(args.metrics_port, allocate_loopback_port()?),
    };
    let mut attempts = 0_u8;
    while !ports_are_distinct(ports) && attempts < 32 {
        if args.admin_port == 0 {
            ports.admin = allocate_loopback_port()?;
        }
        if args.consumer_port == 0 {
            ports.consumer = allocate_loopback_port()?;
        }
        if args.core_port == 0 {
            ports.core = allocate_loopback_port()?;
        }
        if args.metrics_port == 0 {
            ports.metrics = allocate_loopback_port()?;
        }
        attempts = attempts.saturating_add(1);
    }
    if !ports_are_distinct(ports) {
        return Err(CliError::operational(
            "could not allocate distinct loopback ports; retry init with a fresh state directory",
        ));
    }
    Ok(ports)
}

/// Return `value` when non-zero, otherwise `allocated`.
const fn nonzero_or(value: u16, allocated: u16) -> u16 {
    if value == 0 { allocated } else { value }
}

/// Whether all four runtime ports are distinct.
const fn ports_are_distinct(ports: RuntimePorts) -> bool {
    ports.admin != ports.consumer
        && ports.admin != ports.core
        && ports.admin != ports.metrics
        && ports.consumer != ports.core
        && ports.consumer != ports.metrics
        && ports.core != ports.metrics
}

/// Resolve a user-supplied server binary.
pub(crate) fn resolve_binary(path: &Path) -> Result<PathBuf> {
    if !path.is_file() {
        return Err(CliError::operational(format!(
            "server binary {} is not a file",
            path.display()
        )));
    }
    canonical_or_absolute(path)
}

/// Resolve a runtime binary override from `praxis run`.
///
/// # Errors
///
/// Returns an operational error when the binary is not a file.
pub(crate) fn resolve_binary_pub(path: &Path) -> Result<PathBuf> {
    resolve_binary(path)
}

/// Find the sibling `praxis-ai` binary or one on `PATH`.
pub(crate) fn default_binary() -> Result<PathBuf> {
    let executable = std::env::current_exe()
        .map_err(|error| CliError::operational(format!("could not locate the CLI executable: {error}")))?;
    if let Some(directory) = executable.parent() {
        let sibling = directory.join("praxis-ai");
        if sibling.is_file() {
            return canonical_or_absolute(&sibling);
        }
    }
    let path = std::env::var_os("PATH").ok_or_else(|| {
        CliError::operational("praxis-ai was not found beside the CLI and PATH is unset; pass --binary")
    })?;
    for directory in std::env::split_paths(&path) {
        let candidate = directory.join("praxis-ai");
        if candidate.is_file() {
            return canonical_or_absolute(&candidate);
        }
    }
    Err(CliError::operational(
        "praxis-ai was not found beside the CLI or on PATH; pass --binary",
    ))
}

/// Canonicalize a path, falling back to an absolute path.
fn canonical_or_absolute(path: &Path) -> Result<PathBuf> {
    match fs::canonicalize(path) {
        Ok(path) => Ok(path),
        Err(_error) if path.is_absolute() => Ok(path.to_path_buf()),
        Err(error) => Err(CliError::operational(format!(
            "could not resolve {}: {error}",
            path.display()
        ))),
    }
}

/// Generate a short random runtime identifier.
fn random_runtime_id() -> Result<String> {
    let mut bytes = [0_u8; 4];
    getrandom::fill(&mut bytes).map_err(|_error| CliError::operational("could not generate a runtime identifier"))?;
    Ok(hex_lower(&bytes))
}

/// Write or reuse the managed bootstrap and upstream tokens.
fn write_tokens(state: &StatePaths, args: &InitArgs) -> Result<()> {
    let bootstrap_path = state.bootstrap_token();
    if args.force || !bootstrap_path.exists() {
        let token = random_token()?;
        write_atomic(&bootstrap_path, format!("{}\n", token.as_str()).as_bytes())?;
    } else {
        drop(read_secret(&bootstrap_path)?);
    }
    let upstream_path = state.upstream_token();
    if let Some(source) = &args.upstream_token_file {
        let token = read_secret(source)?;
        write_atomic(&upstream_path, format!("{token}\n").as_bytes())?;
    } else if args.force || !upstream_path.exists() {
        let token = random_token()?;
        write_atomic(&upstream_path, format!("{}\n", token.as_str()).as_bytes())?;
    } else {
        drop(read_secret(&upstream_path)?);
    }
    Ok(())
}

/// Write the typed resource seed with mode-specific secret paths.
fn write_seed(state: &StatePaths, args: &InitArgs, runtime: &RuntimeState) -> Result<()> {
    let mut spec = SeedSpec::new(runtime.tenant_id.clone(), runtime.instance_id.clone());
    spec.namespace.clone_from(&runtime.namespace);
    spec.upstream_host.clone_from(&runtime.upstream.host);
    spec.upstream_port = runtime.upstream.port;
    spec.model_id.clone_from(&args.model_id);
    spec.target_model.clone_from(&args.target_model);
    spec.upstream_credential_file = match runtime.mode {
        RuntimeMode::Host => state.upstream_token(),
        RuntimeMode::Container => PathBuf::from("/var/lib/praxis/runtime-secrets/upstream-token"),
    };
    let seed = render_seed_yaml(&spec)?;
    write_atomic(&state.init_dir().join("resources.yaml"), seed.as_bytes())
}

/// Render and write the core placeholder configuration.
fn write_core_config(state: &StatePaths, runtime: &RuntimeState) -> Result<()> {
    let config = render_core_config(runtime);
    write_atomic(&state.config_dir().join("praxis.yaml"), config.as_bytes())
}

/// Render the core placeholder config for host or container mode.
#[must_use]
pub(crate) fn render_core_config(runtime: &RuntimeState) -> String {
    let (metrics, core) = match runtime.mode {
        RuntimeMode::Host => (
            format!("127.0.0.1:{}", runtime.ports.metrics),
            format!("127.0.0.1:{}", runtime.ports.core),
        ),
        RuntimeMode::Container => ("127.0.0.1:9901".to_owned(), "127.0.0.1:8080".to_owned()),
    };
    format!(
        "admin:\n  metrics_address: \"{metrics}\"\n\
         listeners:\n  - name: core-placeholder\n    address: \"{core}\"\n    filter_chains: [core-placeholder]\n\
         filter_chains:\n  - name: core-placeholder\n    filters:\n      - filter: static_response\n        status: 404\n        headers:\n          - name: Content-Type\n            value: application/json\n        body: '{{\"error\":{{\"code\":\"not_found\",\"message\":\"use the consumer API listener\"}}}}'\n\
         insecure_options:\n  allow_private_upstreams: true\n"
    )
}

/// Create or update the context and select it.
fn write_context(store: &ContextStore, context_name: &str, state: &StatePaths, runtime: &RuntimeState) -> Result<()> {
    let mut context = Context::new(&runtime.admin_url(), Some(&runtime.consumer_url()))?;
    context.credential = CredentialRef::BootstrapToken {
        path: state.bootstrap_token(),
    };
    context.state_dir = Some(state.root.clone());
    store.set_context(context_name, &context)?;
    store.use_context(context_name)
}

/// Generate at least 32 random bytes encoded as unpadded base64url.
fn random_token() -> Result<Zeroizing<String>> {
    let mut bytes = Zeroizing::new([0_u8; 32]);
    getrandom::fill(bytes.as_mut())
        .map_err(|_error| CliError::operational("could not generate a secure random token"))?;
    Ok(Zeroizing::new(base64url(bytes.as_ref())))
}

/// Encode bytes as unpadded base64url.
fn base64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut output = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let first = chunk.first().copied().unwrap_or_default();
        let second = chunk.get(1).copied().unwrap_or_default();
        let third = chunk.get(2).copied().unwrap_or_default();
        let combined = (u32::from(first) << 16) | (u32::from(second) << 8) | u32::from(third);
        for index in 0_usize..4 {
            if index > chunk.len() {
                break;
            }
            let shift = 18_u32.saturating_sub(u32::try_from(index * 6).unwrap_or(u32::MAX));
            let alphabet_index = ((combined >> shift) & 0x3F) as usize;
            if let Some(character) = ALPHABET.get(alphabet_index) {
                output.push(char::from(*character));
            }
        }
    }
    output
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

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(clippy::expect_used, clippy::indexing_slicing, clippy::unwrap_used, reason = "tests")]
mod tests {
    use super::*;

    #[test]
    fn base64url_matches_standard_vectors() {
        assert_eq!(base64url(b""), "");
        assert_eq!(base64url(b"f"), "Zg");
        assert_eq!(base64url(b"fo"), "Zm8");
        assert_eq!(base64url(b"foo"), "Zm9v");
        assert_eq!(base64url(b"foob"), "Zm9vYg");
        assert_eq!(base64url(b"fooba"), "Zm9vYmE");
        assert_eq!(base64url(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn generated_tokens_are_random_and_url_safe() {
        let first = random_token().unwrap();
        let second = random_token().unwrap();
        assert_ne!(first, second);
        assert!(first.len() >= 43);
        assert!(
            first
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        );
    }

    #[test]
    #[expect(clippy::too_many_lines, reason = "one test exercises both rendering modes")]
    fn host_and_container_core_configs_use_their_own_paths_and_ports() {
        let mut runtime = RuntimeState {
            version: RUNTIME_STATE_VERSION,
            context: "demo".to_owned(),
            runtime_id: "abc123".to_owned(),
            mode: RuntimeMode::Host,
            tenant_id: "tenant-a".to_owned(),
            instance_id: "gateway-a".to_owned(),
            namespace: "ns".to_owned(),
            ports: RuntimePorts {
                admin: 43101,
                consumer: 43102,
                core: 43103,
                metrics: 43104,
            },
            upstream: RuntimeUpstream {
                host: "127.0.0.1".to_owned(),
                port: 43200,
            },
            host: Some(HostRuntime {
                binary: PathBuf::from("/bin/praxis-ai"),
            }),
            container: None,
        };
        let host = render_core_config(&runtime);
        assert!(host.contains("127.0.0.1:43103"));
        assert!(host.contains("127.0.0.1:43104"));
        assert!(host.contains("allow_private_upstreams: true"));
        runtime.mode = RuntimeMode::Container;
        let container = render_core_config(&runtime);
        assert!(container.contains("127.0.0.1:8080"));
        assert!(container.contains("127.0.0.1:9901"));
        assert!(!container.contains("43103"));
    }

    #[test]
    fn explicit_ports_must_be_distinct() {
        let args = InitArgs {
            admin_port: 9000,
            consumer_port: 9000,
            core_port: 9001,
            metrics_port: 9002,
            ..InitArgs::default()
        };
        let error = allocate_ports(&args).unwrap_err();
        assert!(error.to_string().contains("distinct"));
    }
}
