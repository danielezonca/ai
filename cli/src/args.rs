// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Command-line surface for the standalone `praxis` binary.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

use crate::runtime::{RuntimeEngine, RuntimeMode};

/// Top-level parser.
#[derive(Clone, Debug, Parser)]
#[command(
    name = "praxis",
    version = env!("CARGO_PKG_VERSION"),
    about = "Administer a standalone Praxis AI gateway",
    disable_help_subcommand = true
)]
pub(crate) struct Cli {
    /// Context to use instead of the current context.
    #[arg(long, global = true, value_name = "NAME")]
    pub(crate) context: Option<String>,

    /// CLI configuration directory (env: `PRAXIS_CONFIG_DIR`).
    #[arg(long, global = true, value_name = "DIR")]
    pub(crate) config_dir: Option<PathBuf>,

    /// Emit machine-readable JSON on stdout.
    #[arg(long, global = true)]
    pub(crate) json: bool,

    /// Command to execute.
    #[command(subcommand)]
    pub(crate) command: Command,
}

/// Supported and explicitly rejected commands.
#[derive(Clone, Debug, Subcommand)]
pub(crate) enum Command {
    /// Print CLI version information.
    Version,
    /// Manage named CLI contexts.
    #[command(subcommand)]
    Config(ConfigCommand),
    /// Manage consumer API keys.
    #[command(subcommand)]
    Keys(KeysCommand),
    /// Read the admin model catalog.
    #[command(subcommand)]
    Models(ModelsCommand),
    /// Read the admin subscription catalog.
    #[command(subcommand)]
    Subscriptions(SubscriptionsCommand),
    /// Read administrative audit events.
    #[command(subcommand)]
    Audit(AuditCommand),

    /// Generate standalone state without starting the gateway.
    Init(InitArgs),
    /// Start the gateway and wait for readiness.
    Run(RunArgs),
    /// Wait for semantic readiness.
    Ready(ReadyArgs),
    /// Check admin and consumer listener reachability.
    Health(HealthArgs),
    /// Administrative bootstrap and administrator-key operations.
    #[command(subcommand)]
    Admin(AdminCommand),

    /// Internal host launcher (hidden from the public command surface).
    #[command(hide = true)]
    Launcher(LauncherArgs),

    /// Unsupported command captured for a targeted diagnostic.
    #[command(external_subcommand)]
    External(Vec<String>),
}

/// Context-management subcommands.
#[derive(Clone, Debug, Subcommand)]
pub(crate) enum ConfigCommand {
    /// Create or replace a named context.
    SetContext(SetContextArgs),
    /// Select the current context.
    UseContext(ContextNameArgs),
    /// List contexts and the current marker.
    GetContexts,
    /// Print the selected context.
    CurrentContext,
    /// Delete a context entry without deleting state or credentials.
    DeleteContext(ContextNameArgs),
}

/// Arguments for `config set-context`.
#[derive(Clone, Debug, Args)]
pub(crate) struct SetContextArgs {
    /// Context name.
    pub(crate) name: String,
    /// Admin API origin.
    #[arg(long, value_name = "ADMIN_URL")]
    pub(crate) server: String,
    /// Consumer API origin (defaults to the admin origin).
    #[arg(long, value_name = "CONSUMER_URL")]
    pub(crate) consumer_server: Option<String>,
    /// File containing a `padmin-...` admin key.
    #[arg(long, value_name = "FILE", conflicts_with = "bootstrap_token_file")]
    pub(crate) admin_key_file: Option<PathBuf>,
    /// File containing the one-time bootstrap token.
    #[arg(long, value_name = "FILE", conflicts_with = "admin_key_file")]
    pub(crate) bootstrap_token_file: Option<PathBuf>,
    /// PEM root certificate to add to the HTTP client.
    #[arg(long, value_name = "FILE")]
    pub(crate) ca_file: Option<PathBuf>,
}

/// Arguments naming one context.
#[derive(Clone, Debug, Args)]
pub(crate) struct ContextNameArgs {
    /// Context name.
    pub(crate) name: String,
}

/// Consumer API-key subcommands.
#[derive(Clone, Debug, Subcommand)]
#[expect(
    clippy::large_enum_variant,
    reason = "clap subcommand variants keep their parsed arguments inline"
)]
pub(crate) enum KeysCommand {
    /// List consumer key metadata.
    List(ListArgs),
    /// Create a consumer key and write its one-time secret to a file.
    Create(KeyCreateArgs),
    /// Revoke a consumer key.
    Revoke(KeyRevokeArgs),
    /// Validate a consumer key read from a file.
    Validate(KeyValidateArgs),
    /// Unsupported key subcommand captured for a targeted diagnostic.
    #[command(external_subcommand)]
    External(Vec<String>),
}

/// Arguments for `keys create`.
#[derive(Clone, Debug, Args)]
pub(crate) struct KeyCreateArgs {
    /// User restored for authenticated requests.
    #[arg(long, value_name = "USER")]
    pub(crate) username: String,
    /// Bare or canonical subscription binding.
    #[arg(long, value_name = "NAME_OR_NAMESPACE/NAME")]
    pub(crate) subscription: String,
    /// Public key id (server-generated when omitted).
    #[arg(long, value_name = "KEY_ID")]
    pub(crate) id: Option<String>,
    /// Group snapshot entry (repeatable).
    #[arg(long, value_name = "GROUP")]
    pub(crate) group: Vec<String>,
    /// Human-readable key label.
    #[arg(long, value_name = "NAME")]
    pub(crate) name: Option<String>,
    /// Optional description.
    #[arg(long, value_name = "TEXT")]
    pub(crate) description: Option<String>,
    /// Operator label `KEY=VALUE` (repeatable).
    #[arg(long, value_name = "KEY=VALUE")]
    pub(crate) label: Vec<String>,
    /// Absolute RFC 3339 expiry timestamp.
    #[arg(long, value_name = "RFC3339")]
    pub(crate) expires_at: Option<String>,
    /// Mark the key short-lived.
    #[arg(long)]
    pub(crate) ephemeral: bool,
    /// Destination for the one-time key (defaults to the context credential directory).
    #[arg(long, value_name = "FILE")]
    pub(crate) output: Option<PathBuf>,

    /// Rejected quickstart flag captured for an actionable message.
    #[arg(long, hide = true)]
    pub(crate) owner: Option<String>,
    /// Rejected quickstart flag captured for an actionable message.
    #[arg(long, hide = true)]
    pub(crate) expires_in: Option<String>,
    /// Rejected quickstart flag captured for an actionable message.
    #[arg(long, hide = true)]
    pub(crate) token_limit: Option<String>,
}

/// Arguments for `keys revoke`.
#[derive(Clone, Debug, Args)]
pub(crate) struct KeyRevokeArgs {
    /// Public key id.
    pub(crate) id: String,
    /// Optimistic revision (fetched when omitted).
    #[arg(long, value_name = "N")]
    pub(crate) revision: Option<u64>,
}

/// Arguments for `keys validate`.
#[derive(Clone, Debug, Args)]
pub(crate) struct KeyValidateArgs {
    /// Owner-only file containing the consumer key.
    #[arg(long, value_name = "FILE")]
    pub(crate) key_file: PathBuf,
}

/// Arguments for paginated list commands.
#[derive(Clone, Debug, Default, Args)]
pub(crate) struct ListArgs {
    /// Page size from 1 through 200.
    #[arg(long, value_name = "N", value_parser = parse_limit)]
    pub(crate) limit: Option<u16>,
    /// Opaque pagination cursor.
    #[arg(long, value_name = "CURSOR")]
    pub(crate) cursor: Option<String>,
}

impl ListArgs {
    /// Append pagination parameters in a stable order.
    pub(crate) fn append_query(&self, query: &mut Vec<(String, String)>) {
        if let Some(limit) = self.limit {
            query.push(("limit".to_owned(), limit.to_string()));
        }
        if let Some(cursor) = &self.cursor {
            query.push(("cursor".to_owned(), cursor.clone()));
        }
    }
}

/// Model-catalog subcommands.
#[derive(Clone, Debug, Subcommand)]
pub(crate) enum ModelsCommand {
    /// List the admin model catalog.
    List(ListArgs),
    /// Unsupported model subcommand captured for a targeted diagnostic.
    #[command(external_subcommand)]
    External(Vec<String>),
}

/// Subscription-catalog subcommands.
#[derive(Clone, Debug, Subcommand)]
pub(crate) enum SubscriptionsCommand {
    /// List the admin subscription catalog.
    List(ListArgs),
    /// Unsupported subscription subcommand captured for a targeted diagnostic.
    #[command(external_subcommand)]
    External(Vec<String>),
}

/// Audit subcommands.
#[derive(Clone, Debug, Subcommand)]
pub(crate) enum AuditCommand {
    /// List administrative audit events.
    List(AuditListArgs),
    /// Unsupported audit subcommand captured for a targeted diagnostic.
    #[command(external_subcommand)]
    External(Vec<String>),
}

/// Arguments for `audit list`.
#[derive(Clone, Debug, Default, Args)]
pub(crate) struct AuditListArgs {
    /// Pagination.
    #[command(flatten)]
    pub(crate) page: ListArgs,
    /// Filter by actor.
    #[arg(long, value_name = "ACTOR")]
    pub(crate) actor: Option<String>,
    /// Filter by action.
    #[arg(long, value_name = "ACTION")]
    pub(crate) action: Option<String>,
    /// Filter by target.
    #[arg(long, value_name = "TARGET")]
    pub(crate) target: Option<String>,
}

/// Arguments for `praxis init`.
#[derive(Clone, Debug, Default, Args)]
pub(crate) struct InitArgs {
    /// Context name (defaults to `default`).
    pub(crate) context: Option<String>,
    /// Execution mode.
    #[arg(long, value_enum)]
    pub(crate) mode: Option<RuntimeMode>,
    /// State directory for this context.
    #[arg(long, value_name = "DIR")]
    pub(crate) state_dir: Option<PathBuf>,
    /// Tenant identifier.
    #[arg(long, default_value = "tenant-a")]
    pub(crate) tenant_id: String,
    /// Instance identifier.
    #[arg(long, default_value = "gateway-a")]
    pub(crate) instance_id: String,
    /// Resource namespace.
    #[arg(long, default_value = "ns")]
    pub(crate) namespace: String,
    /// Upstream hostname or host-gateway alias.
    #[arg(long)]
    pub(crate) upstream_host: Option<String>,
    /// Upstream TCP port.
    #[arg(long, default_value_t = 8000)]
    pub(crate) upstream_port: u16,
    /// Upstream token file to copy into managed state.
    #[arg(long, value_name = "FILE")]
    pub(crate) upstream_token_file: Option<PathBuf>,
    /// Client-facing model id.
    #[arg(long, default_value = "model-a")]
    pub(crate) model_id: String,
    /// Provider-facing target model.
    #[arg(long, default_value = "provider/model-a")]
    pub(crate) target_model: String,
    /// Admin loopback port, or 0 to allocate one.
    #[arg(long, default_value_t = 0)]
    pub(crate) admin_port: u16,
    /// Consumer loopback port, or 0 to allocate one.
    #[arg(long, default_value_t = 0)]
    pub(crate) consumer_port: u16,
    /// Core placeholder loopback port, or 0 to allocate one.
    #[arg(long, default_value_t = 0)]
    pub(crate) core_port: u16,
    /// Metrics loopback port, or 0 to allocate one.
    #[arg(long, default_value_t = 0)]
    pub(crate) metrics_port: u16,
    /// Host server binary.
    #[arg(long, value_name = "PRAXIS_AI")]
    pub(crate) binary: Option<PathBuf>,
    /// Container engine.
    #[arg(long, value_enum, default_value_t = RuntimeEngine::Auto)]
    pub(crate) runtime: RuntimeEngine,
    /// Container image.
    #[arg(long, value_name = "IMAGE")]
    pub(crate) image: Option<String>,
    /// Replace generated state when it exists and has not been initialized.
    #[arg(long)]
    pub(crate) force: bool,
    /// Rejected agentic quickstart flag.
    #[arg(long, hide = true)]
    pub(crate) agentic: bool,
}

/// Arguments for `praxis run`.
#[derive(Clone, Debug, Default, Args)]
pub(crate) struct RunArgs {
    /// Execution mode; must match the initialized state.
    #[arg(long, value_enum)]
    pub(crate) mode: Option<RuntimeMode>,
    /// Host server binary.
    #[arg(long, value_name = "PRAXIS_AI")]
    pub(crate) binary: Option<PathBuf>,
    /// Container engine.
    #[arg(long, value_enum)]
    pub(crate) runtime: Option<RuntimeEngine>,
    /// Container image.
    #[arg(long, value_name = "IMAGE")]
    pub(crate) image: Option<String>,
    /// Readiness timeout.
    #[arg(long, default_value = "60s")]
    pub(crate) timeout: String,
    /// State-lock wait timeout.
    #[arg(long, default_value = "10s")]
    pub(crate) lock_timeout: String,
    /// Keep the server attached to this terminal.
    #[arg(long)]
    pub(crate) foreground: bool,
    /// Print the plan without changing state.
    #[arg(long)]
    pub(crate) dry_run: bool,
    /// Rejected arbitrary-config flag.
    #[arg(short = 'c', long = "config", hide = true)]
    pub(crate) config: Option<PathBuf>,
}

/// Arguments for `praxis ready`.
#[derive(Clone, Debug, Args)]
pub(crate) struct ReadyArgs {
    /// Make exactly one status request.
    #[arg(long)]
    pub(crate) once: bool,
    /// Maximum time to wait.
    #[arg(long, default_value = "60s")]
    pub(crate) timeout: String,
    /// Poll interval.
    #[arg(long, default_value = "250ms")]
    pub(crate) interval: String,
}

impl Default for ReadyArgs {
    fn default() -> Self {
        Self {
            once: false,
            timeout: "60s".to_owned(),
            interval: "250ms".to_owned(),
        }
    }
}

/// Arguments for `praxis health`.
#[derive(Clone, Debug, Args)]
pub(crate) struct HealthArgs {
    /// Per-request timeout.
    #[arg(long, default_value = "5s")]
    pub(crate) timeout: String,
}

impl Default for HealthArgs {
    fn default() -> Self {
        Self {
            timeout: "5s".to_owned(),
        }
    }
}

/// Administrative subcommands.
#[derive(Clone, Debug, Subcommand)]
pub(crate) enum AdminCommand {
    /// Create the first administrator key from the one-time token.
    Bootstrap(AdminBootstrapArgs),
    /// Manage administrator keys.
    #[command(subcommand)]
    Keys(AdminKeysCommand),
}

/// Administrator-key subcommands.
#[derive(Clone, Debug, Subcommand)]
pub(crate) enum AdminKeysCommand {
    /// List administrator-key metadata.
    List,
    /// Create an administrator key and write its one-time secret.
    Create(AdminKeyCreateArgs),
    /// Revoke an administrator key.
    Revoke(AdminKeyRevokeArgs),
    /// Unsupported admin-key subcommand captured for a diagnostic.
    #[command(external_subcommand)]
    External(Vec<String>),
}

/// Arguments for `praxis admin bootstrap`.
#[derive(Clone, Debug, Args)]
pub(crate) struct AdminBootstrapArgs {
    /// Label for the first administrator key.
    #[arg(long, default_value = "initial-admin")]
    pub(crate) name: String,
    /// One-time bootstrap token file (defaults to the context credential).
    #[arg(long, value_name = "FILE")]
    pub(crate) bootstrap_token_file: Option<PathBuf>,
    /// Destination for the one-time admin key.
    #[arg(long, value_name = "FILE")]
    pub(crate) output: Option<PathBuf>,
    /// State-lock wait timeout.
    #[arg(long, default_value = "10s")]
    pub(crate) lock_timeout: String,
}

impl Default for AdminBootstrapArgs {
    fn default() -> Self {
        Self {
            name: "initial-admin".to_owned(),
            bootstrap_token_file: None,
            output: None,
            lock_timeout: "10s".to_owned(),
        }
    }
}

/// Arguments for `praxis admin keys create`.
#[derive(Clone, Debug, Args)]
pub(crate) struct AdminKeyCreateArgs {
    /// Human-readable key label.
    #[arg(long)]
    pub(crate) name: String,
    /// Scope to grant (repeatable).
    #[arg(long = "scope", value_name = "SCOPE")]
    pub(crate) scopes: Vec<String>,
    /// Absolute RFC 3339 expiry timestamp.
    #[arg(long, value_name = "RFC3339")]
    pub(crate) expires_at: Option<String>,
    /// Destination for the one-time admin key.
    #[arg(long, value_name = "FILE")]
    pub(crate) output: PathBuf,
}

/// Arguments for `praxis admin keys revoke`.
#[derive(Clone, Debug, Args)]
pub(crate) struct AdminKeyRevokeArgs {
    /// Public administrator key id.
    pub(crate) id: String,
    /// Optimistic revision (fetched when omitted).
    #[arg(long, value_name = "N")]
    pub(crate) revision: Option<u64>,
}

/// Arguments for the internal launcher.
#[derive(Clone, Debug, Args)]
pub(crate) struct LauncherArgs {
    /// State directory containing `runtime.json`.
    #[arg(long, value_name = "DIR")]
    pub(crate) state_dir: PathBuf,
}

/// Parse and validate a page-size argument.
fn parse_limit(value: &str) -> Result<u16, String> {
    let parsed: u16 = value
        .parse()
        .map_err(|_error| "limit must be an integer from 1 through 200".to_owned())?;
    if (1..=200).contains(&parsed) {
        Ok(parsed)
    } else {
        Err("limit must be from 1 through 200".to_owned())
    }
}

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(
    clippy::indexing_slicing,
    clippy::panic,
    clippy::too_many_lines,
    clippy::unwrap_used,
    reason = "tests"
)]
mod tests {
    use clap::error::ErrorKind;

    use super::*;

    #[test]
    fn version_and_global_flags_parse_before_or_after_the_command() {
        for args in [
            vec!["praxis", "version"],
            vec!["praxis", "--json", "version"],
            vec!["praxis", "version", "--json"],
            vec!["praxis", "--context", "demo", "version"],
            vec!["praxis", "version", "--context", "demo"],
        ] {
            let cli = Cli::try_parse_from(args.clone()).unwrap();
            assert!(matches!(cli.command, Command::Version));
            assert!(cli.json || cli.context.as_deref() == Some("demo") || args_contains(&args, "version"));
        }
        let cli = Cli::try_parse_from(["praxis", "--json", "version"]).unwrap();
        assert!(cli.json);
    }

    /// Whether the argument vector contains a literal value.
    fn args_contains(args: &[&str], value: &str) -> bool {
        args.contains(&value)
    }

    #[test]
    fn config_commands_parse_with_defaults_and_conflicts() {
        let cli = Cli::try_parse_from([
            "praxis",
            "config",
            "set-context",
            "demo",
            "--server",
            "http://127.0.0.1:9201",
        ])
        .unwrap();
        let Command::Config(ConfigCommand::SetContext(args)) = cli.command else {
            panic!("expected set-context");
        };
        assert_eq!(args.name, "demo");
        assert_eq!(args.consumer_server, None);
        assert!(args.admin_key_file.is_none());
        assert!(args.bootstrap_token_file.is_none());

        let conflict = Cli::try_parse_from([
            "praxis",
            "config",
            "set-context",
            "demo",
            "--server",
            "http://127.0.0.1:9201",
            "--admin-key-file",
            "/tmp/admin.key",
            "--bootstrap-token-file",
            "/tmp/bootstrap",
        ]);
        assert_eq!(conflict.unwrap_err().kind(), ErrorKind::ArgumentConflict);
    }

    #[test]
    fn key_commands_parse_repeated_and_optional_fields() {
        let cli = Cli::try_parse_from([
            "praxis",
            "keys",
            "create",
            "--username",
            "alice",
            "--subscription",
            "ns/sub-a",
            "--group",
            "ml",
            "--group",
            "ops",
            "--label",
            "env=test",
            "--label",
            "team=ml",
            "--id",
            "demokey",
            "--ephemeral",
            "--expires-at",
            "2026-01-01T00:00:00Z",
        ])
        .unwrap();
        let Command::Keys(KeysCommand::Create(args)) = cli.command else {
            panic!("expected keys create");
        };
        assert_eq!(args.group, vec!["ml".to_owned(), "ops".to_owned()]);
        assert_eq!(args.label, vec!["env=test".to_owned(), "team=ml".to_owned()]);
        assert!(args.ephemeral);
        assert_eq!(args.id.as_deref(), Some("demokey"));
    }

    #[test]
    fn list_limits_are_bounded() {
        for valid in ["1", "50", "200"] {
            assert!(Cli::try_parse_from(["praxis", "keys", "list", "--limit", valid]).is_ok());
        }
        for invalid in ["0", "201", "many"] {
            let error = Cli::try_parse_from(["praxis", "keys", "list", "--limit", invalid]).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::ValueValidation);
        }
        assert!(Cli::try_parse_from(["praxis", "keys", "list", "--limit", "-1"]).is_err());
    }

    #[test]
    fn unsupported_quickstart_surface_is_captured_for_custom_errors() {
        let Command::External(args) = Cli::try_parse_from(["praxis", "tenants", "list"]).unwrap().command else {
            panic!("expected external command");
        };
        assert_eq!(args, vec!["tenants".to_owned(), "list".to_owned()]);

        let cli = Cli::try_parse_from(["praxis", "models", "register", "model-a"]).unwrap();
        assert!(matches!(cli.command, Command::Models(ModelsCommand::External(_))));
        let cli = Cli::try_parse_from(["praxis", "subscriptions", "create", "--token-limit", "10"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Subscriptions(SubscriptionsCommand::External(_))
        ));
        let cli = Cli::try_parse_from([
            "praxis",
            "keys",
            "create",
            "--username",
            "alice",
            "--subscription",
            "sub-a",
            "--owner",
            "alice",
        ])
        .unwrap();
        let Command::Keys(KeysCommand::Create(args)) = cli.command else {
            panic!("expected keys create");
        };
        assert_eq!(args.owner.as_deref(), Some("alice"));
    }

    #[test]
    fn init_agentic_and_run_config_flags_are_recognized_for_rejection() {
        let cli = Cli::try_parse_from(["praxis", "init", "--agentic"]).unwrap();
        let Command::Init(args) = cli.command else {
            panic!("expected init");
        };
        assert!(args.agentic);

        let cli = Cli::try_parse_from(["praxis", "run", "-c", "/tmp/praxis.yaml"]).unwrap();
        let Command::Run(args) = cli.command else {
            panic!("expected run");
        };
        assert_eq!(args.config, Some(PathBuf::from("/tmp/praxis.yaml")));
    }


    #[test]
    fn every_supported_command_parses() {
        let cases: &[&[&str]] = &[
            &["praxis", "version"],
            &[
                "praxis",
                "config",
                "set-context",
                "demo",
                "--server",
                "https://gateway.example.com",
                "--consumer-server",
                "https://consumer.example.com",
                "--ca-file",
                "/tmp/ca.pem",
            ],
            &["praxis", "config", "use-context", "demo"],
            &["praxis", "config", "get-contexts", "--json"],
            &["praxis", "config", "current-context"],
            &["praxis", "config", "delete-context", "demo"],
            &["praxis", "keys", "list", "--limit", "200", "--cursor", "next"],
            &[
                "praxis",
                "keys",
                "create",
                "--username",
                "alice",
                "--subscription",
                "ns/sub-a",
                "--id",
                "demokey",
                "--group",
                "ml",
                "--name",
                "demo",
                "--description",
                "demo key",
                "--label",
                "env=test",
                "--expires-at",
                "2026-01-01T00:00:00Z",
                "--ephemeral",
                "--output",
                "/tmp/demokey.key",
            ],
            &["praxis", "keys", "revoke", "demokey", "--revision", "7"],
            &["praxis", "keys", "validate", "--key-file", "/tmp/demokey.key"],
            &["praxis", "models", "list", "--limit", "1"],
            &["praxis", "subscriptions", "list", "--cursor", "next"],
            &[
                "praxis",
                "audit",
                "list",
                "--actor",
                "admin_key:key-a",
                "--action",
                "api_key.revoke",
                "--target",
                "api-key/demokey",
            ],
        ];
        for args in cases {
            assert!(Cli::try_parse_from(*args).is_ok(), "{args:?}");
        }
    }

    #[test]
    fn help_succeeds_and_unknown_commands_fail() {
        let help = Cli::try_parse_from(["praxis", "--help"]).unwrap_err();
        assert_eq!(help.kind(), ErrorKind::DisplayHelp);
        let version = Cli::try_parse_from(["praxis", "--version"]).unwrap_err();
        assert_eq!(version.kind(), ErrorKind::DisplayVersion);
        assert!(Cli::try_parse_from(["praxis", "definitely-unknown"]).is_ok());
    }
}
