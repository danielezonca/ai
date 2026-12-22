// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Secret-safe CLI error types and process exit codes.

use std::fmt;

/// Exit code for a successful command.
pub const EXIT_OK: u8 = 0;
/// Exit code for an operational failure.
pub const EXIT_FAILURE: u8 = 1;
/// Exit code for a command-line usage error.
pub const EXIT_USAGE: u8 = 2;
/// Exit code for a successfully completed, negative key validation.
pub const EXIT_INVALID_KEY: u8 = 3;

/// Whether an error is a usage error or an operational failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ErrorKind {
    /// The invocation was invalid or explicitly unsupported.
    Usage,
    /// The command could not be completed.
    Operational,
}

/// A CLI failure whose rendered text is safe to print.
///
/// Constructors accept only text that has already been classified as
/// non-secret. HTTP response bodies, credential values, and key material must
/// never be placed in this type.
#[derive(Clone, Eq, PartialEq)]
pub struct CliError {
    /// Error category.
    kind: ErrorKind,
    /// Rendered non-secret message.
    message: String,
}

impl CliError {
    /// Build a usage error.
    #[must_use]
    pub fn usage(message: impl Into<String>) -> Self {
        Self {
            kind: ErrorKind::Usage,
            message: message.into(),
        }
    }

    /// Build an operational error.
    #[must_use]
    pub fn operational(message: impl Into<String>) -> Self {
        Self {
            kind: ErrorKind::Operational,
            message: message.into(),
        }
    }

    /// Error category.
    #[must_use]
    pub const fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// Process exit code for this error.
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        match self.kind {
            ErrorKind::Usage => EXIT_USAGE,
            ErrorKind::Operational => EXIT_FAILURE,
        }
    }

    /// Non-secret rendered message.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Debug for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CliError")
            .field("kind", &self.kind)
            .field("message", &self.message)
            .finish()
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for CliError {}

/// Result alias used by the CLI.
pub type Result<T> = std::result::Result<T, CliError>;
