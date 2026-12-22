// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! `praxis` binary entry point.

use std::process::ExitCode;

fn main() -> ExitCode {
    ExitCode::from(praxis_ai_cli::run())
}
