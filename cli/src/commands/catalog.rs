// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Thin read-only model, subscription, and audit commands.

use serde_json::Value;

use crate::{
    args::{AuditCommand, AuditListArgs, ListArgs, ModelsCommand, SubscriptionsCommand},
    commands::{authenticated_client, page_envelope},
    context::Context,
    error::{EXIT_OK, Result},
    output::Output,
};

/// Run `models`.
///
/// # Errors
///
/// Returns a usage, HTTP, or output error.
pub(crate) fn models(command: ModelsCommand, context: &Context, output: Output) -> Result<u8> {
    match command {
        ModelsCommand::List(args) => list_models(&args, context, output),
        ModelsCommand::External(args) => Err(crate::commands::reject::models(&args)),
    }
}

/// Run `subscriptions`.
///
/// # Errors
///
/// Returns a usage, HTTP, or output error.
pub(crate) fn subscriptions(command: SubscriptionsCommand, context: &Context, output: Output) -> Result<u8> {
    match command {
        SubscriptionsCommand::List(args) => list_subscriptions(&args, context, output),
        SubscriptionsCommand::External(args) => Err(crate::commands::reject::subscriptions(&args)),
    }
}

/// Run `audit`.
///
/// # Errors
///
/// Returns a usage, HTTP, or output error.
pub(crate) fn audit(command: AuditCommand, context: &Context, output: Output) -> Result<u8> {
    match command {
        AuditCommand::List(args) => list_audit(&args, context, output),
        AuditCommand::External(args) => Err(crate::commands::reject::audit(&args)),
    }
}

/// List the admin model catalog.
fn list_models(args: &ListArgs, context: &Context, output: Output) -> Result<u8> {
    let client = authenticated_client(context)?;
    let mut query = Vec::new();
    args.append_query(&mut query);
    let response = client.get("/admin/v1/models", &query, None)?;
    let mut page = page_envelope(response.body)?;
    client.redact_json(&mut page, None);
    if output.is_json() {
        Output::json(&page)?;
    } else {
        let mut lines = vec!["ID  MODEL_ID  TARGET_MODEL  KIND".to_owned()];
        for item in page.get("items").and_then(Value::as_array).into_iter().flatten() {
            lines.push(format!(
                "{}  {}  {}  {}",
                text_field(item, "id"),
                text_field(item, "model_id"),
                text_field(item, "target_model"),
                text_field(item, "kind")
            ));
        }
        Output::human(&lines.join("\n"))?;
    }
    Ok(EXIT_OK)
}

/// List the admin subscription catalog.
fn list_subscriptions(args: &ListArgs, context: &Context, output: Output) -> Result<u8> {
    let client = authenticated_client(context)?;
    let mut query = Vec::new();
    args.append_query(&mut query);
    let response = client.get("/admin/v1/subscriptions", &query, None)?;
    let mut page = page_envelope(response.body)?;
    client.redact_json(&mut page, None);
    if output.is_json() {
        Output::json(&page)?;
    } else {
        let mut lines = vec!["ID  PRIORITY".to_owned()];
        for item in page.get("items").and_then(Value::as_array).into_iter().flatten() {
            lines.push(format!(
                "{}  {}",
                text_field(item, "id"),
                item.get("priority").and_then(Value::as_i64).unwrap_or_default()
            ));
        }
        Output::human(&lines.join("\n"))?;
    }
    Ok(EXIT_OK)
}

/// List administrative audit events.
#[expect(
    clippy::too_many_lines,
    reason = "audit filtering and rendering share one bounded query path"
)]
fn list_audit(args: &AuditListArgs, context: &Context, output: Output) -> Result<u8> {
    let client = authenticated_client(context)?;
    let mut query = Vec::new();
    args.page.append_query(&mut query);
    for (name, value) in [
        ("actor", &args.actor),
        ("action", &args.action),
        ("target", &args.target),
    ] {
        if let Some(value) = value {
            query.push((name.to_owned(), value.clone()));
        }
    }
    let response = client.get("/admin/v1/audit", &query, None)?;
    let mut page = page_envelope(response.body)?;
    client.redact_json(&mut page, None);
    if output.is_json() {
        Output::json(&page)?;
    } else {
        let mut lines = vec!["TIMESTAMP  ACTOR  ACTION  TARGET  RESULT".to_owned()];
        for item in page.get("items").and_then(Value::as_array).into_iter().flatten() {
            lines.push(format!(
                "{}  {}  {}  {}  {}",
                text_field(item, "timestamp"),
                text_field(item, "actor"),
                text_field(item, "action"),
                text_field(item, "target"),
                text_field(item, "result")
            ));
        }
        Output::human(&lines.join("\n"))?;
    }
    Ok(EXIT_OK)
}

/// Read a text field from a JSON object for human tables.
fn text_field<'a>(value: &'a Value, field: &str) -> &'a str {
    value.get(field).and_then(Value::as_str).unwrap_or("-")
}

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(clippy::indexing_slicing, clippy::unwrap_used, reason = "tests")]
mod tests {
    use super::*;

    #[test]
    fn page_envelope_preserves_only_the_documented_shape() {
        let body = serde_json::json!({
            "revision": 9,
            "items": [{"id": "ns/model-a", "source": {"file": "/secret"}, "key_hash": "hash"}],
            "next_cursor": null,
            "extra": "dropped"
        });
        let page = page_envelope(body).unwrap();
        assert_eq!(page.get("revision").and_then(Value::as_u64), Some(9));
        assert_eq!(page.get("next_cursor"), Some(&Value::Null));
        assert!(page.get("extra").is_none());
        let item = page.get("items").and_then(|items| items.get(0)).unwrap();
        assert!(item.get("source").is_none());
        assert!(item.get("key_hash").is_none());
        assert_eq!(item.get("id").and_then(Value::as_str), Some("ns/model-a"));
    }

    #[test]
    fn audit_query_includes_only_supplied_filters() {
        let args = AuditListArgs {
            page: ListArgs {
                limit: Some(25),
                cursor: Some("next".to_owned()),
            },
            actor: Some("admin_key:key-a".to_owned()),
            action: Some("api_key.revoke".to_owned()),
            target: None,
        };
        let mut query = Vec::new();
        args.page.append_query(&mut query);
        for (name, value) in [
            ("actor", &args.actor),
            ("action", &args.action),
            ("target", &args.target),
        ] {
            if let Some(value) = value {
                query.push((name.to_owned(), value.clone()));
            }
        }
        assert_eq!(
            query,
            vec![
                ("limit".to_owned(), "25".to_owned()),
                ("cursor".to_owned(), "next".to_owned()),
                ("actor".to_owned(), "admin_key:key-a".to_owned()),
                ("action".to_owned(), "api_key.revoke".to_owned()),
            ]
        );
    }
}
