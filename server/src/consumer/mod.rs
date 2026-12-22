// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Authenticated consumer API surface for the standalone gateway.
//!
//! This module serves `GET /v1/models` and buffered non-streaming
//! `POST /v1/chat/completions` from the shared
//! [`crate::resources::ResourceService`] snapshot. It is deliberately separate
//! from the admin listener and from the core `:8080` consumer pipeline.
//! Streaming responses and dynamic inference routing are not part of this
//! module.

pub mod config;
pub mod http;
pub mod runtime;
#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::too_many_lines,
    clippy::unwrap_used,
    reason = "tests"
)]
mod tests;

pub use config::{ConsumerListenerConfig, consumer_listener_config};
pub use http::{ConsumerHttpApp, ConsumerHttpRequest, ConsumerHttpResponse};
pub use runtime::register as register_consumer_listener;

/// Environment variable selecting the consumer listen address.
pub const CONSUMER_ADDR_ENV: &str = "PRAXIS_AI_CONSUMER_ADDR";
/// Environment variable allowing a non-loopback consumer bind.
pub const CONSUMER_ALLOW_PUBLIC_ENV: &str = "PRAXIS_AI_CONSUMER_ALLOW_PUBLIC";
/// Default loopback consumer listen address.
pub const DEFAULT_CONSUMER_ADDR: &str = "127.0.0.1:9202";
