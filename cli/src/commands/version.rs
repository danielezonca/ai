// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! `praxis version`.

use serde_json::json;

use crate::{
    error::{EXIT_OK, Result},
    output::Output,
};

/// Print the CLI package version without touching the network or filesystem.
///
/// # Errors
///
/// Returns an operational error when stdout cannot be written.
pub(crate) fn run(output: Output) -> Result<u8> {
    let version = env!("CARGO_PKG_VERSION");
    output.emit(
        &json!({"name": "praxis", "version": version}),
        &format!("praxis {version}"),
    )?;
    Ok(EXIT_OK)
}
