// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Verified gateway identity output and the core-identity adapter seam.

use std::collections::BTreeMap;

use praxis_ai_apis::gateway::{NamespacedId, TenantId};

/// Authenticated principal restored from an API key and its bound
/// subscription.
///
/// This is the domain output of API-key authentication. It contains no
/// plaintext key material and no client-supplied tenant or group claims:
/// `username` and `groups` are the immutable snapshot stored on the key.
///
/// `canonical_model` is `None` after authentication. Access evaluation fills
/// it with the canonical model resource identity selected for the request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GatewayPrincipal {
    /// Tenant configured on this gateway instance.
    pub tenant: TenantId,
    /// Stable API-key resource identifier (`ApiKey::id`).
    pub key_id: String,
    /// Embedded `sk-oai-{key_id}_{secret}` salt.
    pub embedded_key_id: String,
    /// Immutable user name restored from the key.
    pub username: String,
    /// Immutable group snapshot restored from the key.
    pub groups: Vec<String>,
    /// Canonical subscription selected from the key's stored binding.
    pub subscription: NamespacedId,
    /// Canonical model selected by access evaluation, when one was requested.
    pub canonical_model: Option<NamespacedId>,
}

impl GatewayPrincipal {
    /// Build a principal without a selected model.
    #[must_use]
    #[expect(
        clippy::too_many_arguments,
        reason = "principal fields mirror the canonical identity contract"
    )]
    pub fn new(
        tenant: TenantId,
        key_id: String,
        embedded_key_id: String,
        username: String,
        groups: Vec<String>,
        subscription: NamespacedId,
    ) -> Self {
        Self {
            tenant,
            key_id,
            embedded_key_id,
            username,
            groups,
            subscription,
            canonical_model: None,
        }
    }

    /// Return a copy with the canonical model selected by access evaluation.
    #[must_use]
    pub fn with_canonical_model(mut self, model: NamespacedId) -> Self {
        self.canonical_model = Some(model);
        self
    }

    /// Tenant configured on this gateway instance.
    #[must_use]
    pub fn tenant_id(&self) -> &TenantId {
        &self.tenant
    }

    /// Stable API-key resource identifier.
    #[must_use]
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Embedded `MaaS` key id (the per-key salt).
    #[must_use]
    pub fn embedded_key_id(&self) -> &str {
        &self.embedded_key_id
    }

    /// Stable API-key resource identifier (alias for [`Self::key_id`]).
    #[must_use]
    pub fn api_key_id(&self) -> &str {
        &self.key_id
    }

    /// Stable API-key resource identifier (alias for [`Self::key_id`]).
    #[must_use]
    pub fn resource_key_id(&self) -> &str {
        &self.key_id
    }

    /// Embedded `MaaS` key id (alias for [`Self::embedded_key_id`]).
    #[must_use]
    pub fn maas_key_id(&self) -> &str {
        &self.embedded_key_id
    }

    /// Immutable user name restored from the key.
    #[must_use]
    pub fn username(&self) -> &str {
        &self.username
    }

    /// Immutable group snapshot restored from the key.
    #[must_use]
    pub fn groups(&self) -> &[String] {
        &self.groups
    }

    /// Canonical subscription selected from the key's stored binding.
    #[must_use]
    pub fn subscription_id(&self) -> &NamespacedId {
        &self.subscription
    }

    /// Canonical model selected by access evaluation.
    #[must_use]
    pub fn canonical_model(&self) -> Option<&NamespacedId> {
        self.canonical_model.as_ref()
    }

    /// Build the trusted parts needed by the core identity adapter.
    ///
    /// The pinned `praxis-filter` dependency does not expose
    /// `AuthenticatedIdentity::from_trusted_parts`, so this method
    /// intentionally returns plain data instead of fabricating a core
    /// identity. When the seam is available, the adapter is:
    ///
    /// ```ignore
    /// let parts = principal.trusted_identity_parts();
    /// let identity = praxis_filter::AuthenticatedIdentity::from_trusted_parts(
    ///     parts.subject_id,
    ///     parts.roles,
    ///     parts.teams,
    ///     parts.custom_claims,
    /// );
    /// ```
    ///
    /// The subject is the immutable username, groups become roles, and the
    /// tenant/subscription/key/model facts travel as custom claims. The
    /// caller must only use this after successful authentication and, for a
    /// model-scoped identity, successful access evaluation.
    #[must_use]
    pub fn trusted_identity_parts(&self) -> TrustedIdentityParts {
        let mut custom_claims = BTreeMap::new();
        custom_claims.insert("tenant".to_owned(), self.tenant.as_str().to_owned());
        custom_claims.insert("key_id".to_owned(), self.key_id.clone());
        custom_claims.insert("embedded_key_id".to_owned(), self.embedded_key_id.clone());
        custom_claims.insert("subscription".to_owned(), self.subscription.to_string());
        if let Some(model) = &self.canonical_model {
            custom_claims.insert("canonical_model".to_owned(), model.to_string());
        }
        TrustedIdentityParts {
            subject_id: self.username.clone(),
            roles: self.groups.clone(),
            teams: Vec::new(),
            custom_claims,
        }
    }
}

/// Alias emphasizing that a [`GatewayPrincipal`] is a verified identity.
pub type VerifiedIdentity = GatewayPrincipal;

/// Plain data for the core `AuthenticatedIdentity::from_trusted_parts` seam.
///
/// This type exists so the adapter point is explicit and testable while the
/// pinned core constructor is unavailable. It is not itself a verified
/// identity; only construct it from an authenticated [`GatewayPrincipal`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TrustedIdentityParts {
    /// Stable authenticated subject (the immutable username).
    pub subject_id: String,
    /// Roles assigned to the subject (the immutable group snapshot).
    pub roles: Vec<String>,
    /// Teams assigned to the subject. Empty for API-key identities.
    pub teams: Vec<String>,
    /// Non-secret tenant, key, subscription, and model facts.
    pub custom_claims: BTreeMap<String, String>,
}

/// Alias matching the core type name for the adapter payload.
pub type AuthenticatedIdentityParts = TrustedIdentityParts;
