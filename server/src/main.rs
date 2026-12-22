// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Praxis server entry point.
//!
//! Loads configuration, initializes tracing (with optional JSON output and
//! per-module log level overrides), and delegates to [`praxis_ai::run_server`].
//!
//! [`praxis_ai::run_server`]: praxis_ai::run_server

/// Jemalloc global allocator is used by default on unix platforms.
///
/// Reduces allocator contention under concurrent load.
#[cfg(unix)]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

mod commands;
mod dump;

use std::path::Path;

use clap::Parser;
use praxis_core::config::{Config, ConfigFile, DeprecationWarnings};
use tracing::info;

// -----------------------------------------------------------------------------
// CLI
// -----------------------------------------------------------------------------

/// AI-native proxy server built on Praxis.
#[derive(Parser)]
#[command(name = "praxis-ai")]
struct Cli {
    /// Path to the YAML configuration file.
    #[arg(short = 'c', long = "config")]
    config: Option<String>,

    /// Dump effective configuration as YAML and exit.
    #[arg(short = 'T', long = "dump", conflicts_with = "validate")]
    dump: bool,

    /// Validate configuration and exit.
    #[arg(short = 't', long = "validate")]
    validate: bool,

    /// Initialize an empty resource store from a YAML/JSON seed and exit.
    #[cfg(feature = "store-sqlite")]
    #[arg(
        long = "init-resources",
        value_name = "FILE",
        conflicts_with_all = ["validate", "dump"]
    )]
    init_resources: Option<String>,

    /// SQLite URL for `--init-resources`.
    #[cfg(feature = "store-sqlite")]
    #[arg(
        long = "resource-db",
        visible_alias = "resource-database-url",
        value_name = "URL",
        requires = "init_resources"
    )]
    resource_db: Option<String>,
}

// -----------------------------------------------------------------------------
// Main
// -----------------------------------------------------------------------------

/// Entry point.
#[expect(clippy::print_stderr, reason = "fatal error output")]
fn main() {
    // Before anything that might build a TLS config. `--validate` and `--dump`
    // return without reaching `run_server`, and both construct a sub-request
    // connector, so installing only on the serving path would leave those two
    // subcommands panicking inside rustls.
    praxis_ai::install_crypto_provider();

    let cli = Cli::parse();
    let explicit = cli.config.or_else(|| std::env::var("PRAXIS_CONFIG").ok());

    if cli.validate {
        if let Err(e) = commands::load_and_validate_for_cli(explicit.as_deref()) {
            eprintln!("invalid configuration: {e}");
            std::process::exit(1);
        }
        return;
    }

    if cli.dump {
        if let Err(e) = commands::run_dump(explicit.as_deref()) {
            eprintln!("dump failed: {e}");
            std::process::exit(1);
        }
        return;
    }

    #[cfg(feature = "store-sqlite")]
    if initialize_resources_if_requested(cli.init_resources.as_deref(), cli.resource_db.as_deref()) {
        return;
    }

    let config_path = praxis_ai::resolve_config_path(explicit.as_deref());
    let (config, warnings) = load_serving_config(config_path.as_deref());
    let _tracing_guard = praxis_ai::init_tracing(&config).unwrap_or_else(|e| praxis_ai::fatal(&e));
    warnings.emit();
    info!("starting server");
    praxis_ai::run_server(config, config_path)
}

/// Run the one-shot initializer when `--init-resources` was supplied.
#[cfg(feature = "store-sqlite")]
#[expect(
    clippy::exit,
    clippy::print_stderr,
    reason = "CLI bootstrap failures exit with distinct status codes"
)]
fn initialize_resources_if_requested(init_resources: Option<&str>, resource_db: Option<&str>) -> bool {
    let Some(seed_path) = init_resources else {
        return false;
    };
    let database_url = resource_db
        .map(str::to_owned)
        .or_else(|| std::env::var("PRAXIS_AI_RESOURCE_DB").ok())
        .unwrap_or_else(|| {
            eprintln!("--init-resources requires --resource-db <URL> or PRAXIS_AI_RESOURCE_DB");
            std::process::exit(2);
        });
    if let Err(error) = run_init_resources(seed_path, &database_url) {
        eprintln!("resource initialization failed: {error}");
        std::process::exit(1);
    }
    true
}

/// Run the one-shot resource initialization on a short-lived runtime.
#[cfg(feature = "store-sqlite")]
#[expect(clippy::print_stderr, reason = "CLI confirmation output")]
fn run_init_resources(seed_path: &str, database_url: &str) -> Result<(), String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("create init runtime: {error}"))?;
    let report = runtime
        .block_on(praxis_ai::resources::initialize_resources_from_path(
            database_url,
            seed_path,
        ))
        .map_err(|error| error.to_string())?;
    eprintln!(
        "resource store initialized: tenant={} instance={} revision={} records={} resolved_keys={}",
        report.tenant_id, report.instance_id, report.revision, report.resource_records, report.resolved_api_keys
    );
    Ok(())
}

/// Load the serving config and retain deprecations for the configured subscriber.
fn load_serving_config(path: Option<&Path>) -> (Config, DeprecationWarnings) {
    let file = path
        .map(ConfigFile::read)
        .transpose()
        .unwrap_or_else(|e| praxis_ai::fatal(&e));
    praxis_core::logging::with_bootstrap_logging(|| {
        let yaml = file
            .as_ref()
            .map_or(include_str!("default.yaml"), |file| file.content.as_str());
        Config::from_yaml_with_deprecations(yaml)
    })
    .unwrap_or_else(|e| praxis_ai::fatal(&e))
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, reason = "tests")]
mod tests {
    use clap::Parser as _;

    use super::Cli;

    // -------------------------------------------------------------------------
    // --validate CLI parsing
    // -------------------------------------------------------------------------

    #[test]
    fn cli_validate_short_flag() {
        let cli = Cli::parse_from(["praxis", "-t"]);
        assert!(cli.validate, "-t should set validate to true");
        assert!(cli.config.is_none(), "config should be None");
    }

    #[test]
    fn cli_validate_long_flag() {
        let cli = Cli::parse_from(["praxis", "--validate"]);
        assert!(cli.validate, "--validate should set validate to true");
    }

    #[test]
    fn cli_validate_with_config() {
        let cli = Cli::parse_from(["praxis", "-t", "-c", "custom.yaml"]);
        assert!(cli.validate, "-t should set validate to true");
        assert_eq!(cli.config.as_deref(), Some("custom.yaml"), "-c should set config path");
    }

    #[test]
    fn cli_default_no_validate() {
        let cli = Cli::parse_from(["praxis"]);
        assert!(!cli.validate, "validate should default to false");
        assert!(!cli.dump, "dump should default to false");
    }

    #[cfg(feature = "store-sqlite")]
    #[test]
    fn cli_init_resources_flags() {
        let cli = Cli::parse_from([
            "praxis",
            "--init-resources",
            "seed.yaml",
            "--resource-db",
            "sqlite://resources.db?mode=rwc",
        ]);
        assert_eq!(cli.init_resources.as_deref(), Some("seed.yaml"));
        assert_eq!(cli.resource_db.as_deref(), Some("sqlite://resources.db?mode=rwc"));
        assert!(!cli.validate);
        assert!(!cli.dump);
    }

    #[cfg(feature = "store-sqlite")]
    #[test]
    fn cli_init_resources_accepts_database_url_alias() {
        let cli = Cli::parse_from([
            "praxis",
            "--init-resources",
            "seed.yaml",
            "--resource-database-url",
            "sqlite://resources.db?mode=rwc",
        ]);
        assert_eq!(cli.resource_db.as_deref(), Some("sqlite://resources.db?mode=rwc"));
    }

    #[cfg(feature = "store-sqlite")]
    #[test]
    fn cli_init_resources_conflicts_with_check_modes() {
        for flag in ["--validate", "--dump"] {
            let result = Cli::try_parse_from(["praxis", "--init-resources", "seed.yaml", flag]);
            assert!(result.is_err(), "--init-resources must conflict with {flag}");
        }
    }

    // -------------------------------------------------------------------------
    // --dump CLI parsing
    // -------------------------------------------------------------------------

    #[test]
    fn cli_dump_short_flag() {
        let cli = Cli::parse_from(["praxis", "-T"]);
        assert!(cli.dump, "-T should set dump to true");
        assert!(!cli.validate, "validate should remain false");
    }

    #[test]
    fn cli_dump_long_flag() {
        let cli = Cli::parse_from(["praxis", "--dump"]);
        assert!(cli.dump, "--dump should set dump to true");
    }

    #[test]
    fn cli_dump_with_config() {
        let cli = Cli::parse_from(["praxis", "-T", "-c", "custom.yaml"]);
        assert!(cli.dump, "-T should set dump to true");
        assert_eq!(cli.config.as_deref(), Some("custom.yaml"), "-c should set config path");
    }

    #[test]
    fn cli_dump_conflicts_with_validate() {
        let result = Cli::try_parse_from(["praxis", "--dump", "--validate"]);
        assert!(result.is_err(), "--dump and --validate should conflict");
    }

    #[test]
    fn cli_dump_short_conflicts_with_validate_short() {
        let result = Cli::try_parse_from(["praxis", "-T", "-t"]);
        assert!(result.is_err(), "-T and -t should conflict");
    }
}
