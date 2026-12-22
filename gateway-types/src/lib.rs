// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Canonical gateway resource contract for the standalone `PoC`.
//!
//! These types are the shared config-seed/REST-facing resource model for a
//! single-tenant gateway instance. They intentionally contain no server,
//! database, HTTP, or runtime behavior: a caller can deserialize a seed
//! document, validate the complete resource graph, and serialize it without
//! opening a listener or store.
//!
//! Secret material is represented only by environment-variable or file
//! references. No type in this module can hold a plaintext upstream
//! credential or API key. [`ApiKey`] stores a hash for runtime lookup and a
//! separate seed source may point at the original key; its `Debug` output
//! redacts the hash, and serialization omits it.

mod admin;
mod identity;
mod resources;
mod validation;

pub use admin::{
    AUDIT_RESULT_ALLOW, AUDIT_RESULT_DENY, AdminAuditEvent, AdminBootstrapState, AdminKey, AdminKeyStatus, AdminScope,
    AdminState, AdminStatusResponse, BootstrapStatus, GatewayHydration,
};
pub use identity::{
    GatewayIdentity, Instance, InstanceId, InstanceIdentity, NamespacedId, ParseNamespacedIdError, Tenant, TenantId,
    TenantInstance,
};
pub use resources::{
    ApiKey, ApiKeyHash, ApiKeyMetadata, ApiKeySource, ApiKeyStatus, AuthPolicy, Model, ModelKind, Owner, ResourceSet,
    SecretSource, SubjectSet, Subscription, Upstream, UpstreamCredential, UpstreamCredentialSource, UpstreamEndpoint,
    UpstreamTls,
};
pub use validation::{ResourceKind, ValidationError};

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    reason = "tests"
)]
mod tests;
