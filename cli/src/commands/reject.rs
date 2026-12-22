// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Actionable usage errors for unsupported quickstart surface.

use crate::error::CliError;

/// Reject a top-level command that is not part of the standalone surface.
#[must_use]
pub(crate) fn top_level(args: &[String]) -> CliError {
    let command = args.first().map_or("", String::as_str);
    let message = match command {
        "tenants" => "`praxis tenants` is not supported: one configured tenant per instance; no tenant CRUD",
        "metering" => "`praxis metering` is not supported in the standalone demo",
        "budget" => "`praxis budget` is not supported in the standalone demo",
        "quota" => "`praxis quota` is not supported in the standalone demo",
        "guardrails" => "`praxis guardrails` is not supported in the standalone demo",
        "mcp" => "`praxis mcp` is not supported in the standalone demo",
        "deploy" => "`praxis deploy` is not supported: no Kubernetes or deployment command",
        "models" => "unknown models subcommand; use `praxis models list`",
        "subscriptions" => "unknown subscriptions subcommand; use `praxis subscriptions list`",
        "keys" => "unknown keys subcommand; use `praxis keys list|create|revoke|validate`",
        "config" => {
            "unknown config subcommand; use set-context, use-context, get-contexts, current-context, or delete-context"
        },
        "audit" => "unknown audit subcommand; use `praxis audit list`",
        _ => {
            return CliError::usage(format!(
                "unrecognized command {command:?}; run `praxis --help` for the supported surface"
            ));
        },
    };
    CliError::usage(message)
}

/// Reject `models register`.
#[must_use]
pub(crate) fn models(args: &[String]) -> CliError {
    if args.first().map(String::as_str) == Some("register") {
        CliError::usage(
            "`praxis models register` is not supported; `praxis models list` is read-only, and seed/admin REST owns provisioning",
        )
    } else {
        CliError::usage("unknown models subcommand; use `praxis models list`")
    }
}

/// Reject `subscriptions create` and token-limit flags.
#[must_use]
pub(crate) fn subscriptions(args: &[String]) -> CliError {
    if args.first().map(String::as_str) == Some("create") {
        CliError::usage(
            "`praxis subscriptions create` is not supported; `praxis subscriptions list` is read-only, and token limits are not implemented",
        )
    } else {
        CliError::usage("unknown subscriptions subcommand; use `praxis subscriptions list`")
    }
}

/// Reject `keys` subcommands outside this slice.
#[must_use]
pub(crate) fn keys(args: &[String]) -> CliError {
    let subcommand = args.first().map_or("", String::as_str);
    CliError::usage(format!(
        "unknown keys subcommand {subcommand:?}; use `praxis keys list|create|revoke|validate`"
    ))
}

/// Reject `audit` subcommands outside this slice.
#[must_use]
pub(crate) fn audit(args: &[String]) -> CliError {
    let subcommand = args.first().map_or("", String::as_str);
    CliError::usage(format!(
        "unknown audit subcommand {subcommand:?}; use `praxis audit list`"
    ))
}

/// Reject the not-yet-implemented `init` command, including `--agentic`.
#[must_use]
pub(crate) fn init(agentic: bool) -> CliError {
    if agentic {
        CliError::usage("`praxis init --agentic` is not supported in the standalone demo")
    } else {
        CliError::usage("`praxis init` is not implemented in this build")
    }
}

/// Reject the not-yet-implemented `run` command, including `-c/--config`.
#[must_use]
pub(crate) fn run(config: bool) -> CliError {
    if config {
        CliError::usage("`praxis run -c/--config` is not supported; use the generated core config/state instead")
    } else {
        CliError::usage("`praxis run` is not implemented in this build")
    }
}

/// Reject a recognized but not-yet-implemented command.
#[must_use]
pub(crate) fn not_implemented(command: &str) -> CliError {
    CliError::usage(format!("`praxis {command}` is not implemented in this build"))
}

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(clippy::unwrap_used, reason = "tests")]
mod tests {
    use super::*;

    #[test]
    fn every_rejected_top_level_command_has_a_specific_message() {
        for command in ["tenants", "metering", "budget", "quota", "guardrails", "mcp", "deploy"] {
            let error = top_level(&[command.to_owned()]);
            assert!(error.to_string().contains(command), "{command}: {error}");
            assert!(error.message().contains("not supported"));
        }
    }

    #[test]
    fn nested_rejections_name_the_supported_alternative() {
        let register = models(&["register".to_owned()]).to_string();
        assert!(register.contains("models list"));
        let create = subscriptions(&["create".to_owned(), "--token-limit".to_owned(), "10".to_owned()]).to_string();
        assert!(create.contains("subscriptions list"));
        assert!(create.contains("token limits"));
    }

    #[test]
    fn init_and_run_have_specific_unsupported_flag_messages() {
        assert!(init(true).to_string().contains("--agentic"));
        assert!(init(false).to_string().contains("not implemented"));
        assert!(run(true).to_string().contains("generated core config/state"));
        assert!(run(false).to_string().contains("not implemented"));
    }
}
