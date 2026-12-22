// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Standalone administration CLI for the Praxis AI gateway.
//!
//! It provides version/context commands, secure context and credential
//! storage, the bounded admin HTTP client, typed init/seed generation,
//! host/container supervision, readiness/health probes, bootstrap, and the
//! consumer/admin key and catalog surfaces.

pub mod bootstrap;
pub mod context;
pub mod error;
pub mod http;
pub mod init;
pub mod output;
pub mod paths;
pub mod run;
pub mod runtime;
pub mod secure_fs;
pub mod seed;
pub mod status;

mod args;
mod commands;

use std::ffi::OsString;

use clap::Parser as _;
pub use error::{CliError, Result};
use paths::{ConfigPaths, Env};

use crate::{
    args::{AuditCommand, Cli, Command, KeysCommand, ModelsCommand, SubscriptionsCommand},
    commands::{admin, catalog, config, keys, probe, reject, version},
    context::ContextStore,
    error::{EXIT_FAILURE, EXIT_OK, EXIT_USAGE},
    http::ensure_crypto_provider,
    output::Output,
};

/// Run the CLI using the process arguments.
#[must_use]
pub fn run() -> u8 {
    run_from(std::env::args_os())
}

/// Run the CLI from an explicit argument vector.
///
/// This entry point is useful for embedding and deterministic tests; it uses
/// the process environment for path resolution.
#[must_use]
pub fn run_from<I, T>(args: I) -> u8
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    match Cli::try_parse_from(args) {
        Ok(cli) => match dispatch(cli) {
            Ok(code) => code,
            Err(error) => {
                Output::diagnostic(&format!("error: {error}"));
                error.exit_code()
            },
        },
        Err(error) => {
            let code = match error.kind() {
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion => EXIT_OK,
                _ => EXIT_USAGE,
            };
            if let Err(print_error) = error.print() {
                Output::diagnostic(&format!(
                    "error: could not render command-line diagnostics: {print_error}"
                ));
                return EXIT_FAILURE;
            }
            code
        },
    }
}

/// Dispatch one parsed command.
#[expect(
    clippy::large_stack_frames,
    clippy::too_many_lines,
    reason = "top-level dispatch keeps command-specific setup explicit"
)]
fn dispatch(cli: Cli) -> Result<u8> {
    let output = Output::new(cli.json);
    match cli.command {
        Command::Version => version::run(output),
        Command::Config(command) => {
            let env = Env::from_process();
            let store = ContextStore::new(ConfigPaths::resolve(cli.config_dir.as_deref(), &env)?);
            config::run(command, &store, output)
        },
        Command::Keys(command) => {
            match &command {
                KeysCommand::Create(args) => keys::validate_create_args(args)?,
                KeysCommand::External(args) => return Err(reject::keys(args)),
                _ => {},
            }
            let env = Env::from_process();
            let store = ContextStore::new(ConfigPaths::resolve(cli.config_dir.as_deref(), &env)?);
            let (context_name, context) = store.selected(cli.context.as_deref())?;
            ensure_crypto_provider()?;
            keys::run(command, &context_name, &context, &env, output)
        },
        Command::Models(command) => {
            if let ModelsCommand::External(args) = &command {
                return Err(reject::models(args));
            }
            let env = Env::from_process();
            let store = ContextStore::new(ConfigPaths::resolve(cli.config_dir.as_deref(), &env)?);
            let (_context_name, context) = store.selected(cli.context.as_deref())?;
            ensure_crypto_provider()?;
            catalog::models(command, &context, output)
        },
        Command::Subscriptions(command) => {
            if let SubscriptionsCommand::External(args) = &command {
                return Err(reject::subscriptions(args));
            }
            let env = Env::from_process();
            let store = ContextStore::new(ConfigPaths::resolve(cli.config_dir.as_deref(), &env)?);
            let (_context_name, context) = store.selected(cli.context.as_deref())?;
            ensure_crypto_provider()?;
            catalog::subscriptions(command, &context, output)
        },
        Command::Audit(command) => {
            if let AuditCommand::External(args) = &command {
                return Err(reject::audit(args));
            }
            let env = Env::from_process();
            let store = ContextStore::new(ConfigPaths::resolve(cli.config_dir.as_deref(), &env)?);
            let (_context_name, context) = store.selected(cli.context.as_deref())?;
            ensure_crypto_provider()?;
            catalog::audit(command, &context, output)
        },
        Command::Init(args) => {
            let env = Env::from_process();
            let store = ContextStore::new(ConfigPaths::resolve(cli.config_dir.as_deref(), &env)?);
            init::run(&args, cli.context.as_deref(), &store, &env, output)
        },
        Command::Run(args) => {
            if args.config.is_some() {
                return Err(CliError::usage(
                    "`praxis run -c/--config` is not supported; use the generated core config/state instead",
                ));
            }
            let env = Env::from_process();
            let store = ContextStore::new(ConfigPaths::resolve(cli.config_dir.as_deref(), &env)?);
            let (context_name, context) = store.selected(cli.context.as_deref())?;
            ensure_crypto_provider()?;
            run::run(&args, &context_name, &context, &store, &env, output)
        },
        Command::Ready(args) => {
            let env = Env::from_process();
            let store = ContextStore::new(ConfigPaths::resolve(cli.config_dir.as_deref(), &env)?);
            let (_context_name, context) = store.selected(cli.context.as_deref())?;
            ensure_crypto_provider()?;
            probe::ready(&args, &context, output)
        },
        Command::Health(args) => {
            let env = Env::from_process();
            let store = ContextStore::new(ConfigPaths::resolve(cli.config_dir.as_deref(), &env)?);
            let (_context_name, context) = store.selected(cli.context.as_deref())?;
            ensure_crypto_provider()?;
            probe::health(&args, &context, output)
        },
        Command::Admin(command) => {
            let env = Env::from_process();
            let store = ContextStore::new(ConfigPaths::resolve(cli.config_dir.as_deref(), &env)?);
            let (context_name, context) = store.selected(cli.context.as_deref())?;
            ensure_crypto_provider()?;
            admin::run(command, &context_name, &context, &store, &env, output)
        },
        Command::Launcher(args) => run::host::launcher(&args).map(|()| EXIT_OK),
        Command::External(args) => Err(reject::top_level(&args)),
    }
}

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(clippy::unwrap_used, reason = "tests")]
mod tests {
    use super::*;

    #[test]
    fn cli_startup_installs_the_praxis_tls_provider() {
        ensure_crypto_provider().unwrap();
        assert!(praxis_tls::provider::installed());
        assert_eq!(praxis_tls::provider::name(), "openssl");
    }

    #[test]
    fn version_is_network_and_filesystem_free() {
        assert_eq!(run_from(["praxis", "version"]), EXIT_OK);
        assert_eq!(run_from(["praxis", "version", "--json"]), EXIT_OK);
    }

    #[test]
    fn unsupported_commands_exit_with_usage_status() {
        for args in [
            vec!["praxis", "models", "register", "model-a"],
            vec!["praxis", "subscriptions", "create", "--token-limit", "10"],
            vec!["praxis", "tenants", "list"],
            vec!["praxis", "metering"],
            vec!["praxis", "budget"],
            vec!["praxis", "quota"],
            vec!["praxis", "guardrails"],
            vec!["praxis", "mcp"],
            vec!["praxis", "deploy"],
            vec!["praxis", "init", "--agentic"],
            vec!["praxis", "run", "-c", "/tmp/praxis.yaml"],
        ] {
            assert_eq!(run_from(args.clone()), EXIT_USAGE, "{args:?}");
        }
    }

    #[test]
    fn unsupported_key_create_flags_fail_before_context_resolution() {
        for flag in ["--owner", "--expires-in", "--token-limit"] {
            let args = [
                "praxis",
                "keys",
                "create",
                "--username",
                "alice",
                "--subscription",
                "sub-a",
                flag,
                "value",
            ];
            assert_eq!(run_from(args), EXIT_USAGE, "{flag}");
        }
    }
}
