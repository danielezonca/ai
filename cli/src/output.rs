// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Stdout/stderr rendering with secret-redaction helpers.

use std::io::Write as _;

use serde::Serialize;

use crate::error::{CliError, Result};

/// Maximum server-provided text copied into an error or diagnostic.
const MAX_SERVER_TEXT_CHARS: usize = 512;

/// Output mode for one command invocation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Output {
    /// Whether machine-readable JSON was requested.
    json: bool,
}

impl Output {
    /// Build an output mode.
    #[must_use]
    pub const fn new(json: bool) -> Self {
        Self { json }
    }

    /// Whether JSON output was requested.
    #[must_use]
    pub const fn is_json(self) -> bool {
        self.json
    }

    /// Write one successful JSON document to stdout.
    ///
    /// # Errors
    ///
    /// Returns an operational error when serialization or stdout fails.
    pub fn json<T: Serialize>(value: &T) -> Result<()> {
        let stdout = std::io::stdout();
        let mut writer = stdout.lock();
        serde_json::to_writer(&mut writer, value)
            .map_err(|error| CliError::operational(format!("could not encode JSON output: {error}")))?;
        writeln!(writer).map_err(|error| CliError::operational(format!("could not write stdout: {error}")))
    }

    /// Write one human-readable line to stdout.
    ///
    /// # Errors
    ///
    /// Returns an operational error when stdout fails.
    pub fn human(text: &str) -> Result<()> {
        let stdout = std::io::stdout();
        let mut writer = stdout.lock();
        writeln!(writer, "{text}").map_err(|error| CliError::operational(format!("could not write stdout: {error}")))
    }

    /// Write a non-secret diagnostic to stderr.
    pub fn diagnostic(text: &str) {
        let stderr = std::io::stderr();
        let mut writer = stderr.lock();
        if writeln!(writer, "{text}").is_err() {
            // There is no useful recovery when stderr itself is unavailable.
        }
    }

    /// Emit JSON when requested, otherwise the supplied human text.
    ///
    /// # Errors
    ///
    /// Returns an operational error when output fails.
    pub fn emit<T: Serialize>(self, value: &T, human_text: &str) -> Result<()> {
        if self.json {
            Self::json(value)
        } else {
            Self::human(human_text)
        }
    }
}

/// Replace every occurrence of each non-empty secret with `[REDACTED]`.
#[must_use]
pub fn redact(text: &str, secrets: &[&str]) -> String {
    let mut redacted = text.to_owned();
    for secret in secrets.iter().filter(|secret| !secret.is_empty()) {
        redacted = redacted.replace(secret, "[REDACTED]");
    }
    redacted
}

/// Bound and redact text received from a server before displaying it.
#[must_use]
pub fn sanitize_server_text(text: &str, secrets: &[&str]) -> String {
    let redacted = redact(text, secrets);
    redacted
        .chars()
        .map(|character| if character.is_control() { ' ' } else { character })
        .take(MAX_SERVER_TEXT_CHARS)
        .collect()
}

/// Recursively remove fields that must never appear in CLI output.
pub fn strip_secret_fields(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(map) => {
            for field in ["key_hash", "source", "plaintext", "key", "secret"] {
                map.remove(field);
            }
            for nested in map.values_mut() {
                strip_secret_fields(nested);
            }
        },
        serde_json::Value::Array(items) => {
            for item in items {
                strip_secret_fields(item);
            }
        },
        _ => {},
    }
}

/// Recursively redact secret values from JSON strings.
///
/// This is a defense-in-depth measure for server-provided metadata: even if a
/// server echoes submitted material in an unexpected field, the CLI does not
/// print it.
pub fn redact_json_secrets(value: &mut serde_json::Value, secrets: &[&str]) {
    match value {
        serde_json::Value::String(text) => *text = redact(text, secrets),
        serde_json::Value::Array(items) => {
            for item in items {
                redact_json_secrets(item, secrets);
            }
        },
        serde_json::Value::Object(map) => {
            let old = std::mem::take(map);
            for (key, mut nested) in old {
                redact_json_secrets(&mut nested, secrets);
                map.insert(redact(&key, secrets), nested);
            }
        },
        _ => {},
    }
}

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(clippy::unwrap_used, reason = "tests")]
mod tests {
    use super::*;

    #[test]
    fn redaction_replaces_each_non_empty_secret() {
        let text = "token=abc key=xyz abc";
        assert_eq!(
            redact(text, &["abc", "xyz", ""]),
            "token=[REDACTED] key=[REDACTED] [REDACTED]"
        );
    }

    #[test]
    fn server_text_is_bounded_and_control_free() {
        let long = "x".repeat(MAX_SERVER_TEXT_CHARS + 20);
        let sanitized = sanitize_server_text(&format!("line1\n{long}\u{0}"), &[]);
        assert!(!sanitized.contains('\n'));
        assert!(!sanitized.contains('\u{0}'));
        assert_eq!(sanitized.chars().count(), MAX_SERVER_TEXT_CHARS);
    }

    #[test]
    fn json_strings_are_redacted_without_changing_shape() {
        let mut value = serde_json::json!({
            "id": "key-a",
            "note": "prefix sk-oai-id_secret suffix",
            "nested": ["sk-oai-id_secret"]
        });
        redact_json_secrets(&mut value, &["sk-oai-id_secret"]);
        let rendered = serde_json::to_string(&value).unwrap();
        assert!(!rendered.contains("sk-oai-id_secret"));
        assert!(rendered.contains("[REDACTED]"));
        assert!(rendered.contains("key-a"));
    }

    #[test]
    fn secret_fields_are_removed_recursively_from_json() {
        let mut value = serde_json::json!({
            "id": "key-a",
            "key_hash": "hash",
            "source": {"file": "/tmp/key"},
            "nested": {"plaintext": "secret", "keep": true},
            "items": [{"key": "secret", "id": "key-b"}]
        });
        strip_secret_fields(&mut value);
        let rendered = serde_json::to_string(&value).unwrap();
        assert!(!rendered.contains("hash"));
        assert!(!rendered.contains("secret"));
        assert!(!rendered.contains("source"));
        assert!(rendered.contains("key-a"));
        assert!(rendered.contains("key-b"));
        assert!(rendered.contains("keep"));
    }
}
