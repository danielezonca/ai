// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! `MaaS`-compatible legacy and short rate-limit identity inputs.
//!
//! `MaaS` `TokenRateLimitPolicy` predicates use one of two identities:
//!
//! - legacy: `{subscription_namespace}/{subscription_name}@{model_namespace}/{model_name}`;
//! - short: the first 16 lowercase hex characters of SHA-256(legacy identity).
//!
//! These helpers are pure. They preserve both forms for migration and
//! differential fixtures; token `QoS` itself is outside this prototype.

use praxis_ai_apis::{
    gateway::NamespacedId,
    hash::{SHA256_LEN, Sha256, hex},
};

/// Which `MaaS` rate-limit identity form a subscription uses.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RateLimitIdentity {
    /// Human-readable `subscription@model` identity.
    Legacy,
    /// Short 16-hex-character digest of the legacy identity.
    Short,
}

impl RateLimitIdentity {
    /// Parse the `MaaS` `rateLimitIdentity` value.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "legacy" => Some(Self::Legacy),
            "short" => Some(Self::Short),
            _ => None,
        }
    }

    /// Stable `MaaS` spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Legacy => "legacy",
            Self::Short => "short",
        }
    }

    /// Whether this is the short identity form.
    #[must_use]
    pub const fn uses_short(self) -> bool {
        matches!(self, Self::Short)
    }
}

/// Alias emphasizing that [`RateLimitIdentity`] is the selected identity kind.
pub type RateLimitIdentityKind = RateLimitIdentity;

/// Canonical subscription and model identities used to derive rate-limit keys.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RateLimitIdentityInputs<'a> {
    /// Canonical subscription resource identity.
    pub subscription: &'a NamespacedId,
    /// Canonical model resource identity.
    pub model: &'a NamespacedId,
}

impl<'a> RateLimitIdentityInputs<'a> {
    /// Pair the canonical subscription and model identities.
    #[must_use]
    pub const fn new(subscription: &'a NamespacedId, model: &'a NamespacedId) -> Self {
        Self { subscription, model }
    }

    /// Legacy `subscription_namespace/subscription_name@model_namespace/model_name` key.
    #[must_use]
    pub fn legacy_key(self) -> String {
        model_scoped_subscription_key(self.subscription, self.model)
    }

    /// Short 16-hex-character rate-limit id.
    #[must_use]
    pub fn short_id(self) -> String {
        short_rate_limit_id(&self.legacy_key())
    }

    /// The identity selected by `mode`.
    #[must_use]
    pub fn for_mode(self, mode: RateLimitIdentity) -> String {
        match mode {
            RateLimitIdentity::Legacy => self.legacy_key(),
            RateLimitIdentity::Short => self.short_id(),
        }
    }

    /// The identity selected by a `MaaS` `rateLimitIdentity` value.
    ///
    /// Returns `None` for an unknown or empty value, matching `MaaS`'s
    /// `UsesShortRateLimitID` behavior: only the explicit `short` value opts
    /// into the short form.
    #[must_use]
    pub fn for_identity_value(self, value: &str) -> Option<String> {
        RateLimitIdentity::parse(value).map(|mode| self.for_mode(mode))
    }
}

/// Build the `MaaS` model-scoped subscription key.
///
/// This is `{subNamespace}/{subName}@{modelNamespace}/{modelName}` and must
/// match `maas-controller`'s `ModelScopedSubscriptionKey`.
#[must_use]
pub fn model_scoped_subscription_key(subscription: &NamespacedId, model: &NamespacedId) -> String {
    format!(
        "{}/{}@{}/{}",
        subscription.namespace, subscription.name, model.namespace, model.name
    )
}

/// Build the legacy rate-limit identity for a subscription and model.
#[must_use]
pub fn legacy_rate_limit_identity(subscription: &NamespacedId, model: &NamespacedId) -> String {
    model_scoped_subscription_key(subscription, model)
}

/// Return the first 16 lowercase hex characters of SHA-256(`model_scoped_key`).
///
/// An empty input yields an empty id, matching the `MaaS` helper.
#[must_use]
pub fn short_rate_limit_id(model_scoped_key: &str) -> String {
    if model_scoped_key.is_empty() {
        return String::new();
    }
    let digest = Sha256::digest(model_scoped_key.as_bytes());
    hex(digest.get(..SHA256_LEN / 4).unwrap_or_default())
}

/// Convenience wrapper around [`short_rate_limit_id`] for canonical inputs.
///
/// Returns an empty id if any namespace/name component is empty, matching
/// `MaaS`'s `RateLimitIDFor`.
#[must_use]
pub fn rate_limit_id_for(subscription: &NamespacedId, model: &NamespacedId) -> String {
    if subscription.namespace.is_empty()
        || subscription.name.is_empty()
        || model.namespace.is_empty()
        || model.name.is_empty()
    {
        return String::new();
    }
    short_rate_limit_id(&model_scoped_subscription_key(subscription, model))
}

/// Whether a `MaaS` `rateLimitIdentity` value selects the short form.
///
/// Missing and legacy values both return `false` so pre-upgrade subscriptions
/// keep their existing quota identity.
#[must_use]
pub fn uses_short_rate_limit_id(value: &str) -> bool {
    value == "short"
}

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(clippy::expect_used, clippy::unwrap_used, reason = "tests")]
mod tests {
    use super::*;

    fn subscription_id() -> NamespacedId {
        NamespacedId::new("models-as-a-service", "demo-sub")
    }

    fn model_id() -> NamespacedId {
        NamespacedId::new("llm", "sim-chat")
    }

    #[test]
    fn legacy_identity_matches_maas_model_scoped_key() {
        let subscription = subscription_id();
        let model = model_id();
        let inputs = RateLimitIdentityInputs::new(&subscription, &model);
        assert_eq!(inputs.legacy_key(), "models-as-a-service/demo-sub@llm/sim-chat");
        assert_eq!(
            legacy_rate_limit_identity(&subscription, &model),
            "models-as-a-service/demo-sub@llm/sim-chat"
        );
    }

    #[test]
    fn short_identity_matches_the_maas_known_vector() {
        // From maas-api/internal/subscription/ratelimit_id_test.go and
        // maas-controller/pkg/controller/maas/subscription_ratelimit_id_test.go.
        let subscription = subscription_id();
        let model = model_id();
        let inputs = RateLimitIdentityInputs::new(&subscription, &model);
        assert_eq!(inputs.short_id(), "15d4c0904b3ebaf9");
        assert_eq!(rate_limit_id_for(&subscription, &model), "15d4c0904b3ebaf9");
        assert_eq!(
            short_rate_limit_id("models-as-a-service/demo-sub@llm/sim-chat"),
            "15d4c0904b3ebaf9"
        );
        assert_eq!(short_rate_limit_id(""), "", "empty input matches MaaS");
    }

    #[test]
    fn legacy_and_short_selection_match_maas_semantics() {
        let subscription = subscription_id();
        let model = model_id();
        let inputs = RateLimitIdentityInputs::new(&subscription, &model);
        assert_eq!(
            inputs.for_mode(RateLimitIdentity::Legacy),
            "models-as-a-service/demo-sub@llm/sim-chat"
        );
        assert_eq!(inputs.for_mode(RateLimitIdentity::Short), "15d4c0904b3ebaf9");

        assert!(!uses_short_rate_limit_id(""));
        assert!(!uses_short_rate_limit_id("legacy"));
        assert!(uses_short_rate_limit_id("short"));
        assert_eq!(RateLimitIdentity::parse("short"), Some(RateLimitIdentity::Short));
        assert_eq!(RateLimitIdentity::parse("legacy"), Some(RateLimitIdentity::Legacy));
        assert_eq!(RateLimitIdentity::parse("unknown"), None);
        assert_eq!(inputs.for_identity_value(""), None);
    }

    #[test]
    fn short_ids_are_stable_distinct_and_16_lowercase_hex_characters() {
        let subscription = subscription_id();
        let model = model_id();
        let first = RateLimitIdentityInputs::new(&subscription, &model).short_id();
        let repeated = RateLimitIdentityInputs::new(&subscription, &model).short_id();
        let other = RateLimitIdentityInputs::new(&subscription, &NamespacedId::new("llm", "other-model")).short_id();
        assert_eq!(first, repeated);
        assert_ne!(first, other);
        assert_eq!(first.len(), 16);
        assert!(
            first
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
            "{first}"
        );
    }
}
