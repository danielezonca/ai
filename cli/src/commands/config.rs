// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! `praxis config` context-management commands.

use serde_json::{Value, json};

use crate::{
    args::{ConfigCommand, ContextNameArgs, SetContextArgs},
    context::{Context, ContextStore, CredentialRef},
    error::{CliError, EXIT_OK, Result},
    output::Output,
    paths::validate_context_name,
};

/// Run one context-management command.
///
/// # Errors
///
/// Returns a usage error for invalid input or an operational error when the
/// context file cannot be read or written.
pub(crate) fn run(command: ConfigCommand, store: &ContextStore, output: Output) -> Result<u8> {
    match command {
        ConfigCommand::SetContext(args) => set_context(&args, store, output),
        ConfigCommand::UseContext(args) => use_context(&args, store, output),
        ConfigCommand::GetContexts => get_contexts(store, output),
        ConfigCommand::CurrentContext => current_context(store, output),
        ConfigCommand::DeleteContext(args) => delete_context(&args, store, output),
    }
}

/// Create or replace a context.
fn set_context(args: &SetContextArgs, store: &ContextStore, output: Output) -> Result<u8> {
    validate_context_name(&args.name)?;
    let mut context = Context::new(&args.server, args.consumer_server.as_deref())?;
    context.credential = match (&args.admin_key_file, &args.bootstrap_token_file) {
        (Some(path), None) => CredentialRef::AdminKey { path: path.clone() },
        (None, Some(path)) => CredentialRef::BootstrapToken { path: path.clone() },
        (None, None) => CredentialRef::None,
        (Some(_), Some(_)) => {
            return Err(CliError::usage(
                "--admin-key-file and --bootstrap-token-file are mutually exclusive",
            ));
        },
    };
    context.ca_file.clone_from(&args.ca_file);
    context.validate()?;
    context.validate_transport()?;
    store.set_context(&args.name, &context)?;

    let value = context_json(&args.name, &context, false);
    output.emit(&value, &format!("context {:?} set", args.name))?;
    Ok(EXIT_OK)
}

/// Select the current context.
fn use_context(args: &ContextNameArgs, store: &ContextStore, output: Output) -> Result<u8> {
    store.use_context(&args.name)?;
    output.emit(
        &json!({"current_context": args.name}),
        &format!("switched to context {:?}", args.name),
    )?;
    Ok(EXIT_OK)
}

/// List contexts.
fn get_contexts(store: &ContextStore, output: Output) -> Result<u8> {
    let file = store.load()?;
    let contexts = file
        .contexts
        .iter()
        .map(|(name, context)| context_json(name, context, file.current_context.as_deref() == Some(name)))
        .collect::<Vec<_>>();
    let value = json!({"contexts": contexts});
    if output.is_json() {
        Output::json(&value)?;
    } else {
        let mut lines = vec!["CURRENT  NAME  ADMIN_URL  CONSUMER_URL  CREDENTIAL".to_owned()];
        for (name, context) in &file.contexts {
            let marker = if file.current_context.as_deref() == Some(name) {
                "*"
            } else {
                ""
            };
            lines.push(format!(
                "{marker}  {name}  {}  {}  {}",
                context.admin_url,
                context.consumer_url,
                context.credential_kind()
            ));
        }
        Output::human(&lines.join("\n"))?;
    }
    Ok(EXIT_OK)
}

/// Print the current context.
fn current_context(store: &ContextStore, output: Output) -> Result<u8> {
    let file = store.load()?;
    let name = file
        .current_context
        .clone()
        .ok_or_else(|| CliError::usage("no current context; run `praxis config use-context <NAME>` to select one"))?;
    let context = file
        .contexts
        .get(&name)
        .ok_or_else(|| CliError::usage(format!("current context {name:?} does not exist")))?;
    let value = context_json(&name, context, true);
    output.emit(&value, &name)?;
    Ok(EXIT_OK)
}

/// Delete a context entry.
fn delete_context(args: &ContextNameArgs, store: &ContextStore, output: Output) -> Result<u8> {
    let cleared = store.delete_context(&args.name)?;
    let value = json!({
        "deleted": args.name,
        "current_context": if cleared { Value::Null } else { store.load()?.current_context.into() },
    });
    output.emit(&value, &format!("context {:?} deleted", args.name))?;
    Ok(EXIT_OK)
}

/// Non-secret context metadata used by JSON output.
fn context_json(name: &str, context: &Context, current: bool) -> Value {
    json!({
        "name": name,
        "admin_url": context.admin_url,
        "consumer_url": context.consumer_url,
        "credential_kind": context.credential_kind(),
        "current": current,
    })
}

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(clippy::expect_used, clippy::unwrap_used, reason = "tests")]
mod tests {
    use super::*;

    #[test]
    fn context_json_never_contains_credential_paths_or_material() {
        let mut context = Context::new("http://127.0.0.1:9201", None).unwrap();
        context.credential = CredentialRef::AdminKey {
            path: "/tmp/admin.key".into(),
        };
        let value = context_json("demo", &context, true);
        let rendered = serde_json::to_string(&value).unwrap();
        assert!(rendered.contains("admin_key"));
        assert!(!rendered.contains("/tmp/admin.key"));
        assert!(!rendered.contains("padmin"));
        assert!(!rendered.contains("secret"));
    }
}
