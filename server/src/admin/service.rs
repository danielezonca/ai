// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Tenant-scoped administrative operations over the independent resource store.
//!
//! Authentication reads committed admin state through the recovery store so it
//! remains available after a post-boot publication failure. Resource and admin
//! mutations use [`ResourceService`] with optimistic revisions, transactional
//! audit records, and revision-fenced snapshot publication.

use std::{fmt, sync::Arc};

use chrono::{DateTime, Utc};
use praxis_ai_apis::gateway::{
    AUDIT_RESULT_ALLOW, AUDIT_RESULT_DENY, AdminAuditEvent, AdminKey, AdminKeyStatus, AdminScope, AdminState, ApiKey,
    ApiKeyMetadata, ApiKeyStatus, AuthPolicy, InstanceId, Model, ResourceSet, Subscription, TenantId, Upstream,
    UpstreamCredential, ValidationError,
};
use praxis_ai_filters::gateway_auth::{hash_api_key_value, parse_api_key, verify_api_key};
use praxis_ai_store::{
    ResourceKey, ResourceMutation, ResourceRecord, ResourceSnapshot, ResourceStore, ResourceStoreError,
};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use super::crypto::{
    generate_key_id, generate_secret, hash_admin_key_parts, hash_bootstrap_credential, parse_admin_key, verify_hash,
};
use crate::resources::{
    ADMIN_AUDIT_KIND, HydrationState, RECORD_NAMESPACE, ResourceService, ResourceServiceError, admin_state_key,
    resource_set_key, resource_set_payload,
};

/// Maximum resources retained in one collection by the admin surface.
const MAX_COLLECTION_ITEMS: usize = 1_000;
/// Maximum entries in one repeated identity/reference field.
const MAX_REPEATED_FIELDS: usize = 256;
/// Maximum canonical identity length.
const MAX_IDENTITY_CHARS: usize = 512;
/// Maximum admin keys retained for one instance.
const MAX_ADMIN_KEYS: usize = 64;

/// Authenticated administrator identity.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdminPrincipal {
    /// Public admin key identifier.
    pub key_id: String,
    /// Human-readable key label.
    pub name: String,
    /// Scopes granted to the key.
    pub scopes: Vec<AdminScope>,
}

impl AdminPrincipal {
    /// Stable audit actor name.
    #[must_use]
    pub fn actor(&self) -> String {
        format!("admin_key:{}", self.key_id)
    }

    /// Whether the principal grants `scope`.
    #[must_use]
    pub fn has_scope(&self, scope: AdminScope) -> bool {
        self.scopes.contains(&scope)
    }
}

/// Why an administrative operation failed.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum AdminError {
    /// The admin credential is missing, malformed, unknown, or revoked.
    Unauthorized,
    /// The authenticated key lacks the required scope.
    Forbidden {
        /// Scope required by the route.
        required: AdminScope,
    },
    /// The bootstrap credential was already consumed or is invalid.
    BootstrapInvalid,
    /// Bootstrap was already consumed with a different client-supplied key.
    BootstrapKeyConflict,
    /// The one-time bootstrap has already completed.
    AlreadyBootstrapped,
    /// The resource was not found.
    NotFound,
    /// A resource with the same identity already exists.
    AlreadyExists,
    /// The client did not supply an optimistic revision.
    RevisionRequired,
    /// The optimistic revision does not match the committed revision.
    RevisionConflict {
        /// Revision supplied by the client.
        expected: u64,
        /// Revision currently committed.
        actual: u64,
    },
    /// The request body or resource is invalid.
    Invalid {
        /// Stable machine-readable reason.
        code: &'static str,
        /// Non-secret human-readable explanation.
        message: String,
    },
    /// The request body exceeds the configured bound.
    BodyTooLarge,
    /// Admin state or hydration is not ready for this operation.
    Unavailable {
        /// Current hydration state.
        hydration: HydrationState,
    },
    /// The store could not complete the operation.
    StoreUnavailable,
    /// A committed mutation could not be published.
    PublicationFailed,
    /// An internal invariant failed.
    Internal,
}

impl AdminError {
    /// Stable machine-readable error code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Unauthorized => "unauthorized",
            Self::Forbidden { .. } => "forbidden",
            Self::BootstrapInvalid => "bootstrap_invalid",
            Self::BootstrapKeyConflict => "bootstrap_key_conflict",
            Self::AlreadyBootstrapped => "already_bootstrapped",
            Self::NotFound => "not_found",
            Self::AlreadyExists => "already_exists",
            Self::RevisionRequired => "revision_required",
            Self::RevisionConflict { .. } => "revision_conflict",
            Self::Invalid { code, .. } => code,
            Self::BodyTooLarge => "body_too_large",
            Self::Unavailable { .. } => "unavailable",
            Self::StoreUnavailable => "store_unavailable",
            Self::PublicationFailed => "publication_failed",
            Self::Internal => "internal",
        }
    }

    /// Non-secret human-readable message.
    #[must_use]
    pub fn message(&self) -> String {
        match self {
            Self::Unauthorized => "missing, malformed, revoked, or unknown admin credential".to_owned(),
            Self::Forbidden { required } => format!("admin key requires scope `{required}`"),
            Self::BootstrapInvalid => "bootstrap credential is invalid or has already been used".to_owned(),
            Self::BootstrapKeyConflict => "bootstrap was already consumed with a different admin key".to_owned(),
            Self::AlreadyBootstrapped => "the first admin key has already been created".to_owned(),
            Self::NotFound => "resource not found".to_owned(),
            Self::AlreadyExists => "a resource with that identity already exists".to_owned(),
            Self::RevisionRequired => "an optimistic revision is required in If-Match".to_owned(),
            Self::RevisionConflict { expected, actual } => {
                format!("resource revision conflict: expected {expected}, current {actual}")
            },
            Self::Invalid { message, .. } => message.clone(),
            Self::BodyTooLarge => "request body exceeds the admin size limit".to_owned(),
            Self::Unavailable { .. } => "resource service has not completed hydration".to_owned(),
            Self::StoreUnavailable => "resource store is unavailable".to_owned(),
            Self::PublicationFailed => "the committed resource revision could not be published".to_owned(),
            Self::Internal => "internal admin error".to_owned(),
        }
    }
}

impl fmt::Display for AdminError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message())
    }
}

impl std::error::Error for AdminError {}

/// Resource collections exposed by the admin CRUD surface.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResourceCollection {
    /// Upstream destinations.
    Upstreams,
    /// Upstream credential references.
    UpstreamCredentials,
    /// Subject-to-model grant policies.
    AuthPolicies,
    /// Client-facing models.
    Models,
    /// Consumer subscriptions.
    Subscriptions,
}

impl ResourceCollection {
    /// Parse a URL path segment.
    #[must_use]
    pub fn from_segment(segment: &str) -> Option<Self> {
        match segment {
            "upstreams" => Some(Self::Upstreams),
            "upstream-credentials" => Some(Self::UpstreamCredentials),
            "auth-policies" => Some(Self::AuthPolicies),
            "models" => Some(Self::Models),
            "subscriptions" => Some(Self::Subscriptions),
            _ => None,
        }
    }

    /// Stable URL path segment.
    #[must_use]
    pub const fn segment(self) -> &'static str {
        match self {
            Self::Upstreams => "upstreams",
            Self::UpstreamCredentials => "upstream-credentials",
            Self::AuthPolicies => "auth-policies",
            Self::Models => "models",
            Self::Subscriptions => "subscriptions",
        }
    }

    /// Stable audit action prefix.
    #[must_use]
    pub const fn action(self) -> &'static str {
        match self {
            Self::Upstreams => "upstream",
            Self::UpstreamCredentials => "upstream_credential",
            Self::AuthPolicies => "auth_policy",
            Self::Models => "model",
            Self::Subscriptions => "subscription",
        }
    }
}

/// One resource read response.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResourceView {
    /// Store revision at which the resource was read.
    pub revision: u64,
    /// Serialized resource, with write-only fields omitted.
    pub resource: Value,
}

/// One page of resources.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResourcePage {
    /// Store revision at which the page was read.
    pub revision: u64,
    /// Serialized resources.
    pub items: Vec<Value>,
    /// Opaque cursor for the next page.
    pub next_cursor: Option<String>,
}

/// A newly created admin key, including its one-time plaintext.
#[derive(Clone, Eq, PartialEq)]
pub struct AdminKeyCreated {
    /// Public metadata for the created key.
    pub metadata: Value,
    /// Plaintext key returned exactly once.
    pub plaintext: String,
    /// Store revision after creation.
    pub revision: u64,
}

impl fmt::Debug for AdminKeyCreated {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdminKeyCreated")
            .field("metadata", &self.metadata)
            .field("plaintext", &"[REDACTED]")
            .field("revision", &self.revision)
            .finish()
    }
}

/// Client-supplied public admin key material for bootstrap.
///
/// The caller keeps the plaintext key and sends only its public id and
/// domain-separated verifier. The server never sees the secret component.
#[derive(Clone, Eq, PartialEq)]
pub struct BootstrapAdminKey {
    /// Public admin key id, exactly 20 base62 characters.
    pub key_id: String,
    /// Lowercase hexadecimal verifier for the caller-held secret.
    pub key_hash: String,
}

impl BootstrapAdminKey {
    /// Validate and build a client-supplied bootstrap key.
    ///
    /// # Errors
    ///
    /// Returns [`AdminError::Invalid`] when the id is not exactly 20 base62
    /// characters or the hash is not exactly 64 lowercase hex characters.
    pub fn new(key_id: impl Into<String>, key_hash: impl Into<String>) -> Result<Self, AdminError> {
        let key = Self {
            key_id: key_id.into(),
            key_hash: key_hash.into(),
        };
        validate_bootstrap_key_id(&key.key_id)?;
        validate_bootstrap_key_hash(&key.key_hash)?;
        Ok(key)
    }
}

impl fmt::Debug for BootstrapAdminKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BootstrapAdminKey")
            .field("key_id", &self.key_id)
            .field("key_hash", &"[REDACTED]")
            .finish()
    }
}

/// Result of a bootstrap call.
///
/// Client-supplied-key and idempotent replay results deliberately carry no
/// plaintext; only the legacy server-generated path returns it.
#[derive(Clone, Eq, PartialEq)]
pub struct BootstrapResult {
    /// Public metadata for the created admin key.
    pub metadata: Value,
    /// One-time plaintext, present only for legacy server-generated keys.
    pub plaintext: Option<String>,
    /// Store revision at which bootstrap completed.
    pub revision: u64,
}

impl fmt::Debug for BootstrapResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BootstrapResult")
            .field("metadata", &self.metadata)
            .field("plaintext", &self.plaintext.as_ref().map(|_secret| "[REDACTED]"))
            .field("revision", &self.revision)
            .finish()
    }
}

/// A newly created consumer API key, including its one-time plaintext.
#[derive(Clone, Eq, PartialEq)]
pub struct ApiKeyCreated {
    /// Public metadata for the created key.
    pub metadata: Value,
    /// Plaintext `sk-oai-` key returned exactly once.
    pub plaintext: String,
    /// Store revision after creation.
    pub revision: u64,
}

impl fmt::Debug for ApiKeyCreated {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiKeyCreated")
            .field("metadata", &self.metadata)
            .field("plaintext", &"[REDACTED]")
            .field("revision", &self.revision)
            .finish()
    }
}

/// Result of validating one consumer API key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ApiKeyValidation {
    /// Whether the key is active, unexpired, and matches the stored verifier.
    pub valid: bool,
    /// Stable non-secret reason when invalid.
    pub reason: Option<String>,
    /// Public key metadata when the key exists.
    pub api_key: Option<Value>,
    /// Store revision at which validation ran.
    pub revision: u64,
}

/// Persistent administrative operations for one gateway instance.
pub struct AdminService {
    /// Resource service used for mutation gating and publication.
    resources: Arc<ResourceService>,
    /// Recovery store used for authentication and committed reads.
    store: Arc<dyn ResourceStore>,
    /// Tenant configured for this instance.
    tenant_id: TenantId,
    /// Stable instance identity.
    instance_id: InstanceId,
}

impl fmt::Debug for AdminService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdminService")
            .field("tenant_id", &self.tenant_id)
            .field("instance_id", &self.instance_id)
            .field("status", &self.resources.status())
            .finish_non_exhaustive()
    }
}

impl AdminService {
    /// Build an admin service over a resource service and recovery store.
    #[must_use]
    pub fn new(
        resources: Arc<ResourceService>,
        store: Arc<dyn ResourceStore>,
        tenant_id: TenantId,
        instance_id: InstanceId,
    ) -> Self {
        Self {
            resources,
            store,
            tenant_id,
            instance_id,
        }
    }

    /// Tenant configured for this instance.
    #[must_use]
    pub fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Current resource-service hydration state.
    #[must_use]
    pub fn status(&self) -> crate::resources::ResourceServiceStatus {
        self.resources.status()
    }

    /// Authenticate a `padmin-` key against committed admin state.
    ///
    /// # Errors
    ///
    /// Returns [`AdminError::Unauthorized`] for a missing, malformed, unknown,
    /// or revoked key, and [`AdminError::StoreUnavailable`] when admin state
    /// cannot be read.
    pub async fn authenticate(&self, credential: &str) -> Result<AdminPrincipal, AdminError> {
        let state = self.admin_state().await?;
        let parts = parse_admin_key(credential).map_err(|_error| AdminError::Unauthorized)?;
        let candidate = hash_admin_key_parts(parts.key_id, parts.secret);
        let Some(key) = state.key(parts.key_id) else {
            return Err(AdminError::Unauthorized);
        };
        if key.status != AdminKeyStatus::Active || !verify_hash(&candidate, &key.secret_hash) {
            return Err(AdminError::Unauthorized);
        }
        if let Some(expires_at) = key.expires_at.as_deref() {
            let expires_at = parse_timestamp(expires_at).map_err(|_error| AdminError::Unauthorized)?;
            if expires_at <= Utc::now() {
                return Err(AdminError::Unauthorized);
            }
        }
        Ok(AdminPrincipal {
            key_id: key.id.clone(),
            name: key.name.clone(),
            scopes: key.scopes.clone(),
        })
    }

    /// Return bootstrap status for a valid bootstrap credential or admin key.
    ///
    /// # Errors
    ///
    /// Returns [`AdminError::BootstrapInvalid`] when the one-time credential
    /// was already consumed and [`AdminError::Unauthorized`] for an invalid
    /// admin key.
    pub async fn bootstrap_status(&self, credential: &str) -> Result<Value, AdminError> {
        let snapshot = self.read_snapshot().await?;
        let state = self.admin_state_from_snapshot(&snapshot)?;
        if !state.bootstrap.consumed {
            let candidate = hash_bootstrap_credential(credential);
            if verify_hash(&candidate, &state.bootstrap.credential_hash) {
                return Ok(json!({
                    "bootstrapped": false,
                    "bootstrap_available": true,
                    "revision": snapshot.revision,
                }));
            }
        }
        let principal = self.authenticate(credential).await?;
        if !principal.has_scope(AdminScope::AdminKeys) {
            return Err(AdminError::Forbidden {
                required: AdminScope::AdminKeys,
            });
        }
        Ok(json!({
            "bootstrapped": true,
            "bootstrap_available": false,
            "revision": snapshot.revision,
        }))
    }

    /// Authorize a read of the aggregate status document.
    ///
    /// The dedicated status path accepts only the valid unconsumed bootstrap
    /// credential or an active admin key with [`AdminScope::ResourcesRead`].
    /// A consumed bootstrap credential is not a recovery credential.
    ///
    /// # Errors
    ///
    /// Returns [`AdminError::Unauthorized`] for a missing, malformed, consumed,
    /// or unknown credential, [`AdminError::Forbidden`] when an active key
    /// lacks `resources:read`, and [`AdminError::StoreUnavailable`] when admin
    /// state cannot be read.
    pub async fn authorize_status(&self, credential: &str) -> Result<(), AdminError> {
        let state = self.admin_state().await?;
        if !state.bootstrap.consumed {
            let candidate = hash_bootstrap_credential(credential);
            if verify_hash(&candidate, &state.bootstrap.credential_hash) {
                return Ok(());
            }
        }
        let principal = self.authenticate(credential).await?;
        if !principal.has_scope(AdminScope::ResourcesRead) {
            return Err(AdminError::Forbidden {
                required: AdminScope::ResourcesRead,
            });
        }
        Ok(())
    }

    /// Build the aggregate status document for the standalone CLI.
    ///
    /// # Errors
    ///
    /// Returns [`AdminError::StoreUnavailable`] when admin state cannot be
    /// read. Hydration failure is reported in the returned document rather
    /// than as an error so long as committed admin state remains readable.
    pub async fn status_snapshot(&self) -> Result<Value, AdminError> {
        let status = self.resources.status();
        let state = self.admin_state().await?;
        let ready = status.hydration == HydrationState::Ready && status.revision.is_some();
        Ok(json!({
            "status": "ok",
            "server_version": env!("CARGO_PKG_VERSION"),
            "tenant_id": self.tenant_id.as_str(),
            "instance_id": self.instance_id.as_str(),
            "hydration": hydration_label(status.hydration),
            "revision": status.revision,
            "ready": ready,
            "bootstrap_consumed": state.bootstrap.consumed,
            "checks": status_checks(status.hydration, state.bootstrap.consumed),
        }))
    }

    /// Consume the one-time bootstrap credential and create the first admin key.
    ///
    /// This compatibility entry point preserves the server-generated-key
    /// response. Use [`Self::bootstrap_with_client_key`] for the
    /// client-supplied-key flow.
    ///
    /// # Errors
    ///
    /// Returns [`AdminError::BootstrapInvalid`] when the credential is invalid
    /// or already consumed, [`AdminError::Unavailable`] before hydration, or a
    /// revision/store error when the state cannot be committed.
    pub async fn bootstrap(
        &self,
        credential: &str,
        request_id: &str,
        name: Option<String>,
        expected_revision: Option<u64>,
    ) -> Result<AdminKeyCreated, AdminError> {
        let result = self
            .bootstrap_with_client_key(credential, request_id, name, None, expected_revision)
            .await?;
        match result.plaintext {
            Some(plaintext) => Ok(AdminKeyCreated {
                metadata: result.metadata,
                plaintext,
                revision: result.revision,
            }),
            None => Err(AdminError::Internal),
        }
    }

    /// Consume bootstrap and create the first admin key, optionally from
    /// caller-supplied public key material.
    ///
    /// A client-supplied key returns no plaintext. Repeating the same request
    /// after consumption returns the original metadata without a duplicate
    /// key or audit event; a different key returns
    /// [`AdminError::BootstrapKeyConflict`].
    ///
    /// # Errors
    ///
    /// Returns [`AdminError::BootstrapInvalid`] for an invalid credential or a
    /// legacy retry without the client pair,
    /// [`AdminError::BootstrapKeyConflict`] for a different client key after
    /// consumption, [`AdminError::AlreadyExists`] when the supplied key id is
    /// already present, [`AdminError::Unavailable`] before hydration, or a
    /// revision/store error when the state cannot be committed.
    #[expect(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "bootstrap consumes the credential and mints one key atomically"
    )]
    pub async fn bootstrap_with_client_key(
        &self,
        credential: &str,
        request_id: &str,
        name: Option<String>,
        client_key: Option<BootstrapAdminKey>,
        expected_revision: Option<u64>,
    ) -> Result<BootstrapResult, AdminError> {
        if let Some(key) = client_key.as_ref() {
            validate_bootstrap_key_id(&key.key_id)?;
            validate_bootstrap_key_hash(&key.key_hash)?;
        }
        let snapshot = self.read_snapshot().await?;
        let mut state = self.admin_state_from_snapshot(&snapshot)?;
        if state.bootstrap.consumed {
            return Self::replay_bootstrap(&state, credential, client_key.as_ref());
        }
        self.ensure_mutation_available()?;
        let candidate = hash_bootstrap_credential(credential);
        if !verify_hash(&candidate, &state.bootstrap.credential_hash) {
            return Err(AdminError::BootstrapInvalid);
        }
        if let Some(expected) = expected_revision {
            ensure_expected_revision(expected, snapshot.revision)?;
        }
        let revision = snapshot.revision;
        let new_revision = next_revision(revision)?;
        let name = name.unwrap_or_else(|| "bootstrap-admin".to_owned());
        let (key, metadata, plaintext) = if let Some(client) = client_key.as_ref() {
            if state.key(&client.key_id).is_some() {
                return Err(AdminError::AlreadyExists);
            }
            let key = AdminKey {
                id: client.key_id.clone(),
                secret_hash: client.key_hash.clone(),
                name,
                scopes: AdminScope::all().to_vec(),
                status: AdminKeyStatus::Active,
                created_at: now(),
                last_used_at: None,
                expires_at: None,
                revoked_at: None,
                revision: new_revision,
            };
            let metadata = admin_key_metadata(&key);
            (key, metadata, None)
        } else {
            let created = Self::new_admin_key(name, AdminScope::all().to_vec(), new_revision, None)?;
            (created.key, created.metadata, Some(created.plaintext))
        };
        let key_id = key.id.clone();
        state.bootstrap.consumed = true;
        state.bootstrap.consumed_at = Some(now());
        state.bootstrap.admin_key_id = Some(key_id.clone());
        state.updated_at = now();
        state.revision = new_revision;
        state.admin_keys.push(key);
        let actor = "bootstrap".to_owned();
        let audit = self.audit_mutation(
            &actor,
            "admin_key.bootstrap",
            &format!("admin-key/{key_id}"),
            new_revision,
            AUDIT_RESULT_ALLOW,
            None,
            request_id,
        )?;
        let mutations = vec![self.admin_state_mutation(&state)?, audit];
        match self.execute_mutation(revision, &mutations).await {
            Ok(committed) => Ok(BootstrapResult {
                metadata,
                plaintext,
                revision: committed,
            }),
            Err(error) => {
                if matches!(error, AdminError::RevisionConflict { .. }) && client_key.is_some() {
                    match self
                        .replay_bootstrap_after_conflict(credential, client_key.as_ref())
                        .await
                    {
                        Ok(Some(result)) => return Ok(result),
                        Ok(None) => {},
                        Err(replay_error) => return Err(replay_error),
                    }
                }
                Err(error)
            },
        }
    }

    /// Re-read committed state after a revision race and apply idempotent
    /// replay when the winning request used the same client key.
    async fn replay_bootstrap_after_conflict(
        &self,
        credential: &str,
        client_key: Option<&BootstrapAdminKey>,
    ) -> Result<Option<BootstrapResult>, AdminError> {
        let snapshot = self.read_snapshot().await?;
        let state = self.admin_state_from_snapshot(&snapshot)?;
        if !state.bootstrap.consumed {
            return Ok(None);
        }
        Self::replay_bootstrap(&state, credential, client_key).map(Some)
    }

    /// Build the non-mutating idempotent replay result for consumed bootstrap.
    fn replay_bootstrap(
        state: &AdminState,
        credential: &str,
        client_key: Option<&BootstrapAdminKey>,
    ) -> Result<BootstrapResult, AdminError> {
        let candidate = hash_bootstrap_credential(credential);
        if !verify_hash(&candidate, &state.bootstrap.credential_hash) {
            return Err(AdminError::BootstrapInvalid);
        }
        let Some(client_key) = client_key else {
            return Err(AdminError::BootstrapInvalid);
        };
        let Some(stored_id) = state.bootstrap.admin_key_id.as_deref() else {
            return Err(AdminError::BootstrapKeyConflict);
        };
        if client_key.key_id != stored_id {
            return Err(AdminError::BootstrapKeyConflict);
        }
        let Some(key) = state.key(stored_id) else {
            return Err(AdminError::BootstrapKeyConflict);
        };
        if !verify_hash(&client_key.key_hash, &key.secret_hash) {
            return Err(AdminError::BootstrapKeyConflict);
        }
        Ok(BootstrapResult {
            metadata: admin_key_metadata(key),
            plaintext: None,
            revision: key.revision,
        })
    }

    /// Create an administrator key.
    ///
    /// # Errors
    ///
    /// Returns [`AdminError::Unavailable`] before hydration, or a validation,
    /// revision, or store error when the state cannot be committed.
    #[expect(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "admin-key creation validates and persists one complete record"
    )]
    pub async fn create_admin_key(
        &self,
        principal: &AdminPrincipal,
        request_id: &str,
        name: String,
        scopes: Vec<AdminScope>,
        expected_revision: Option<u64>,
        expires_at: Option<String>,
    ) -> Result<AdminKeyCreated, AdminError> {
        self.ensure_mutation_available()?;
        let name = bounded_text("name", &name, 1, 256)?;
        if scopes.is_empty() {
            return Err(invalid("scopes", "at least one scope is required"));
        }
        if let Some(expires_at) = expires_at.as_deref() {
            parse_timestamp(expires_at).map_err(|_error| invalid("expires_at", "expected an RFC 3339 timestamp"))?;
        }
        let snapshot = self.read_snapshot().await?;
        if let Some(expected) = expected_revision {
            ensure_expected_revision(expected, snapshot.revision)?;
        }
        let mut state = self.admin_state_from_snapshot(&snapshot)?;
        if state.admin_keys.len() >= MAX_ADMIN_KEYS {
            return Err(invalid("admin_keys", "the admin key limit has been reached"));
        }
        let new_revision = next_revision(snapshot.revision)?;
        let created = Self::new_admin_key(name, scopes, new_revision, expires_at)?;
        if state.key(&created.key.id).is_some() {
            return Err(AdminError::AlreadyExists);
        }
        let key_id = created.key.id.clone();
        touch_admin_key(&mut state, &principal.key_id);
        state.updated_at = now();
        state.revision = new_revision;
        state.admin_keys.push(created.key.clone());
        let audit = self.audit_mutation(
            &principal.actor(),
            "admin_key.create",
            &format!("admin-key/{key_id}"),
            new_revision,
            AUDIT_RESULT_ALLOW,
            None,
            request_id,
        )?;
        let committed = self
            .execute_mutation(snapshot.revision, &[self.admin_state_mutation(&state)?, audit])
            .await?;
        Ok(created.into_response(committed))
    }

    /// List administrator key metadata without verifiers.
    ///
    /// # Errors
    ///
    /// Returns [`AdminError::StoreUnavailable`] when admin state cannot be read.
    pub async fn list_admin_keys(&self) -> Result<(Vec<Value>, u64), AdminError> {
        let snapshot = self.read_snapshot().await?;
        let state = self.admin_state_from_snapshot(&snapshot)?;
        let keys = state.admin_keys.iter().map(admin_key_metadata).collect();
        Ok((keys, snapshot.revision))
    }

    /// Revoke an administrator key.
    ///
    /// # Errors
    ///
    /// Returns [`AdminError::NotFound`] when the key does not exist,
    /// [`AdminError::RevisionConflict`] when `expected_revision` is stale, or
    /// [`AdminError::Unavailable`] before hydration.
    pub async fn revoke_admin_key(
        &self,
        principal: &AdminPrincipal,
        request_id: &str,
        key_id: &str,
        expected_revision: u64,
    ) -> Result<u64, AdminError> {
        self.ensure_mutation_available()?;
        let snapshot = self.read_snapshot().await?;
        ensure_expected_revision(expected_revision, snapshot.revision)?;
        let mut state = self.admin_state_from_snapshot(&snapshot)?;
        touch_admin_key(&mut state, &principal.key_id);
        let Some(key) = state.admin_keys.iter_mut().find(|key| key.id == key_id) else {
            return Err(AdminError::NotFound);
        };
        if key.status == AdminKeyStatus::Revoked {
            return Err(invalid("admin_key", "the admin key is already revoked"));
        }
        let new_revision = next_revision(snapshot.revision)?;
        key.status = AdminKeyStatus::Revoked;
        key.revoked_at = Some(now());
        key.revision = new_revision;
        state.updated_at = now();
        state.revision = new_revision;
        let audit = self.audit_mutation(
            &principal.actor(),
            "admin_key.revoke",
            &format!("admin-key/{key_id}"),
            new_revision,
            AUDIT_RESULT_ALLOW,
            None,
            request_id,
        )?;
        self.execute_mutation(snapshot.revision, &[self.admin_state_mutation(&state)?, audit])
            .await
    }

    /// Read one resource by canonical `namespace/name`.
    ///
    /// # Errors
    ///
    /// Returns [`AdminError::NotFound`] when the resource does not exist.
    pub async fn get_resource(
        &self,
        collection: ResourceCollection,
        namespace: &str,
        name: &str,
    ) -> Result<ResourceView, AdminError> {
        let snapshot = self.read_snapshot().await?;
        let resources = self.resources_from_snapshot(&snapshot)?;
        let id = canonical_id(namespace, name)?;
        let resource = collection_get(&resources, collection, &id).ok_or(AdminError::NotFound)?;
        Ok(ResourceView {
            revision: snapshot.revision,
            resource,
        })
    }

    /// List one page of resources.
    ///
    /// # Errors
    ///
    /// Returns [`AdminError::Invalid`] when pagination is invalid.
    pub async fn list_resources(
        &self,
        collection: ResourceCollection,
        limit: usize,
        cursor: Option<&str>,
    ) -> Result<ResourcePage, AdminError> {
        let snapshot = self.read_snapshot().await?;
        let resources = self.resources_from_snapshot(&snapshot)?;
        let (items, next_cursor) = collection_page(&resources, collection, limit, cursor)?;
        Ok(ResourcePage {
            revision: snapshot.revision,
            items,
            next_cursor,
        })
    }

    /// Create one resource.
    ///
    /// # Errors
    ///
    /// Returns [`AdminError::AlreadyExists`] for a duplicate identity and
    /// validation errors for dangling references or cross-tenant writes.
    #[expect(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "resource identity and optimistic revision are explicit inputs"
    )]
    pub async fn create_resource(
        &self,
        principal: &AdminPrincipal,
        request_id: &str,
        collection: ResourceCollection,
        body: Value,
        expected_revision: Option<u64>,
    ) -> Result<ResourceView, AdminError> {
        self.ensure_mutation_available()?;
        let snapshot = self.read_snapshot().await?;
        if let Some(expected) = expected_revision {
            ensure_expected_revision(expected, snapshot.revision)?;
        }
        let mut resources = self.resources_from_snapshot(&snapshot)?;
        let admin_state = self.admin_state_from_snapshot(&snapshot)?;
        let new_revision = next_revision(snapshot.revision)?;
        let id = collection_upsert(&mut resources, collection, body, new_revision, None, &self.tenant_id)?;
        let committed = self
            .commit_resources(
                principal,
                request_id,
                &format!("{}.create", collection.action()),
                &format!("{}/{id}", collection.segment()),
                snapshot.revision,
                resources,
                Some(admin_state),
            )
            .await?;
        let resource = collection_get(
            &self.resources_from_snapshot(&self.read_snapshot().await?)?,
            collection,
            &id,
        )
        .ok_or(AdminError::Internal)?;
        Ok(ResourceView {
            revision: committed,
            resource,
        })
    }

    /// Replace one resource.
    ///
    /// # Errors
    ///
    /// Returns [`AdminError::NotFound`] when the resource does not exist and
    /// [`AdminError::RevisionConflict`] when `expected_revision` is stale.
    #[expect(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "resource identity, revision, and body are explicit inputs"
    )]
    pub async fn update_resource(
        &self,
        principal: &AdminPrincipal,
        request_id: &str,
        collection: ResourceCollection,
        namespace: &str,
        name: &str,
        body: Value,
        expected_revision: u64,
    ) -> Result<ResourceView, AdminError> {
        self.ensure_mutation_available()?;
        let snapshot = self.read_snapshot().await?;
        ensure_expected_revision(expected_revision, snapshot.revision)?;
        let mut resources = self.resources_from_snapshot(&snapshot)?;
        let admin_state = self.admin_state_from_snapshot(&snapshot)?;
        let id = canonical_id(namespace, name)?;
        let new_revision = next_revision(snapshot.revision)?;
        collection_upsert(
            &mut resources,
            collection,
            body,
            new_revision,
            Some(&id),
            &self.tenant_id,
        )?;
        let committed = self
            .commit_resources(
                principal,
                request_id,
                &format!("{}.update", collection.action()),
                &format!("{}/{id}", collection.segment()),
                snapshot.revision,
                resources,
                Some(admin_state),
            )
            .await?;
        let resource = collection_get(
            &self.resources_from_snapshot(&self.read_snapshot().await?)?,
            collection,
            &id,
        )
        .ok_or(AdminError::Internal)?;
        Ok(ResourceView {
            revision: committed,
            resource,
        })
    }

    /// Delete one resource, rejecting dangling references.
    ///
    /// # Errors
    ///
    /// Returns [`AdminError::NotFound`] when the resource does not exist and
    /// validation errors when another resource still references it.
    #[expect(
        clippy::too_many_arguments,
        reason = "resource identity and optimistic revision are explicit inputs"
    )]
    pub async fn delete_resource(
        &self,
        principal: &AdminPrincipal,
        request_id: &str,
        collection: ResourceCollection,
        namespace: &str,
        name: &str,
        expected_revision: u64,
    ) -> Result<u64, AdminError> {
        self.ensure_mutation_available()?;
        let snapshot = self.read_snapshot().await?;
        ensure_expected_revision(expected_revision, snapshot.revision)?;
        let mut resources = self.resources_from_snapshot(&snapshot)?;
        let admin_state = self.admin_state_from_snapshot(&snapshot)?;
        let id = canonical_id(namespace, name)?;
        if !collection_remove(&mut resources, collection, &id) {
            return Err(AdminError::NotFound);
        }
        resources.validate().map_err(|error| map_validation(&error))?;
        self.commit_resources(
            principal,
            request_id,
            &format!("{}.delete", collection.action()),
            &format!("{}/{id}", collection.segment()),
            snapshot.revision,
            resources,
            Some(admin_state),
        )
        .await
    }

    /// Read consumer API-key metadata.
    ///
    /// # Errors
    ///
    /// Returns [`AdminError::NotFound`] when the key does not exist.
    pub async fn get_api_key(&self, key_id: &str) -> Result<ResourceView, AdminError> {
        let snapshot = self.read_snapshot().await?;
        let resources = self.resources_from_snapshot(&snapshot)?;
        let key = resources
            .api_keys
            .iter()
            .find(|key| key.id == key_id)
            .ok_or(AdminError::NotFound)?;
        Ok(ResourceView {
            revision: snapshot.revision,
            resource: api_key_metadata(key)?,
        })
    }

    /// List one page of consumer API-key metadata.
    ///
    /// # Errors
    ///
    /// Returns [`AdminError::Invalid`] when pagination is invalid.
    pub async fn list_api_keys(&self, limit: usize, cursor: Option<&str>) -> Result<ResourcePage, AdminError> {
        let snapshot = self.read_snapshot().await?;
        let resources = self.resources_from_snapshot(&snapshot)?;
        let mut keys = resources
            .api_keys
            .iter()
            .map(api_key_metadata)
            .collect::<Result<Vec<_>, _>>()?;
        sort_values_by_id(&mut keys);
        let (items, next_cursor) = paginate(&keys, limit, cursor)?;
        Ok(ResourcePage {
            revision: snapshot.revision,
            items,
            next_cursor,
        })
    }

    /// Create a consumer API key and return its plaintext exactly once.
    ///
    /// # Errors
    ///
    /// Returns validation errors for duplicate identities, dangling
    /// subscriptions, or malformed fields.
    #[expect(
        clippy::too_many_lines,
        reason = "API-key creation validates and mints one complete credential"
    )]
    pub async fn create_api_key(
        &self,
        principal: &AdminPrincipal,
        request_id: &str,
        spec: ApiKeyCreateSpec,
        expected_revision: Option<u64>,
    ) -> Result<ApiKeyCreated, AdminError> {
        self.ensure_mutation_available()?;
        let snapshot = self.read_snapshot().await?;
        if let Some(expected) = expected_revision {
            ensure_expected_revision(expected, snapshot.revision)?;
        }
        let mut resources = self.resources_from_snapshot(&snapshot)?;
        let admin_state = self.admin_state_from_snapshot(&snapshot)?;
        if resources.api_keys.len() >= MAX_COLLECTION_ITEMS {
            return Err(invalid("api_keys", "the API key limit has been reached"));
        }
        let key_id = match spec.id {
            Some(id) => {
                validate_key_id(&id)?;
                id
            },
            None => generate_key_id().map_err(|_error| AdminError::Internal)?,
        };
        if resources.api_keys.iter().any(|key| key.id == key_id) {
            return Err(AdminError::AlreadyExists);
        }
        let username = bounded_text("username", &spec.username, 1, 256)?;
        let subscription = bounded_text("subscription", &spec.subscription, 1, MAX_IDENTITY_CHARS)?;
        if spec.groups.len() > MAX_REPEATED_FIELDS {
            return Err(invalid("groups", "too many groups"));
        }
        for group in &spec.groups {
            bounded_text("groups", group, 1, 256)?;
        }
        if let Some(expires_at) = spec.expires_at.as_deref() {
            parse_timestamp(expires_at).map_err(|_error| invalid("expires_at", "expected an RFC 3339 timestamp"))?;
        }
        let secret = generate_secret().map_err(|_error| AdminError::Internal)?;
        let plaintext = format!("sk-oai-{key_id}_{secret}");
        let key_hash = hash_api_key_value(&plaintext).map_err(|_error| AdminError::Internal)?;
        let new_revision = next_revision(snapshot.revision)?;
        let metadata = ApiKeyMetadata {
            name: spec.name.unwrap_or_default(),
            description: spec.description,
            labels: spec.labels,
            created_at: Some(now()),
            expires_at: spec.expires_at,
            last_used_at: None,
            ephemeral: spec.ephemeral,
        };
        resources.api_keys.push(ApiKey {
            id: key_id.clone(),
            tenant_id: self.tenant_id.clone(),
            username,
            groups: spec.groups,
            subscription,
            key_hash: Some(key_hash),
            source: None,
            metadata,
            status: ApiKeyStatus::Active,
            revision: new_revision,
        });
        resources.validate().map_err(|error| map_validation(&error))?;
        let committed = self
            .commit_resources(
                principal,
                request_id,
                "api_key.create",
                &format!("api-key/{key_id}"),
                snapshot.revision,
                resources,
                Some(admin_state),
            )
            .await?;
        let snapshot = self.read_snapshot().await?;
        let resources = self.resources_from_snapshot(&snapshot)?;
        let metadata = resources
            .api_keys
            .iter()
            .find(|key| key.id == key_id)
            .map(api_key_metadata)
            .ok_or(AdminError::Internal)??;
        Ok(ApiKeyCreated {
            metadata,
            plaintext,
            revision: committed,
        })
    }

    /// Revoke a consumer API key without deleting its audit metadata.
    ///
    /// # Errors
    ///
    /// Returns [`AdminError::NotFound`] when the key does not exist.
    pub async fn revoke_api_key(
        &self,
        principal: &AdminPrincipal,
        request_id: &str,
        key_id: &str,
        expected_revision: u64,
    ) -> Result<u64, AdminError> {
        self.ensure_mutation_available()?;
        let snapshot = self.read_snapshot().await?;
        ensure_expected_revision(expected_revision, snapshot.revision)?;
        let mut resources = self.resources_from_snapshot(&snapshot)?;
        let admin_state = self.admin_state_from_snapshot(&snapshot)?;
        let Some(key) = resources.api_keys.iter_mut().find(|key| key.id == key_id) else {
            return Err(AdminError::NotFound);
        };
        if key.status == ApiKeyStatus::Revoked {
            return Err(invalid("api_key", "the API key is already revoked"));
        }
        let new_revision = next_revision(snapshot.revision)?;
        key.status = ApiKeyStatus::Revoked;
        key.revision = new_revision;
        self.commit_resources(
            principal,
            request_id,
            "api_key.revoke",
            &format!("api-key/{key_id}"),
            snapshot.revision,
            resources,
            Some(admin_state),
        )
        .await
    }

    /// Validate a consumer API key without persisting or returning plaintext.
    ///
    /// # Errors
    ///
    /// Returns [`AdminError::StoreUnavailable`] when committed resources cannot
    /// be read.
    #[expect(
        clippy::too_many_lines,
        reason = "validation checks status, verifier, and expiry in order"
    )]
    pub async fn validate_api_key(&self, plaintext: &str) -> Result<ApiKeyValidation, AdminError> {
        let snapshot = self.read_snapshot().await?;
        let resources = self.resources_from_snapshot(&snapshot)?;
        let Ok(parts) = parse_api_key(plaintext) else {
            return Ok(ApiKeyValidation {
                valid: false,
                reason: Some("malformed".to_owned()),
                api_key: None,
                revision: snapshot.revision,
            });
        };
        let Some(key) = resources.api_keys.iter().find(|key| key.id == parts.key_id) else {
            return Ok(ApiKeyValidation {
                valid: false,
                reason: Some("unknown".to_owned()),
                api_key: None,
                revision: snapshot.revision,
            });
        };
        let metadata = Some(api_key_metadata(key)?);
        if key.status != ApiKeyStatus::Active {
            return Ok(ApiKeyValidation {
                valid: false,
                reason: Some("revoked".to_owned()),
                api_key: metadata,
                revision: snapshot.revision,
            });
        }
        let Some(stored_hash) = key.key_hash.as_ref() else {
            return Ok(ApiKeyValidation {
                valid: false,
                reason: Some("no_verifier".to_owned()),
                api_key: metadata,
                revision: snapshot.revision,
            });
        };
        if !verify_api_key(plaintext, stored_hash.as_str()) {
            return Ok(ApiKeyValidation {
                valid: false,
                reason: Some("mismatch".to_owned()),
                api_key: metadata,
                revision: snapshot.revision,
            });
        }
        if let Some(expires_at) = key.metadata.expires_at.as_deref() {
            match parse_timestamp(expires_at) {
                Ok(expires_at) if expires_at <= Utc::now() => {
                    return Ok(ApiKeyValidation {
                        valid: false,
                        reason: Some("expired".to_owned()),
                        api_key: metadata,
                        revision: snapshot.revision,
                    });
                },
                Ok(_) => {},
                Err(_error) => {
                    return Ok(ApiKeyValidation {
                        valid: false,
                        reason: Some("invalid_expiry".to_owned()),
                        api_key: metadata,
                        revision: snapshot.revision,
                    });
                },
            }
        }
        Ok(ApiKeyValidation {
            valid: true,
            reason: None,
            api_key: metadata,
            revision: snapshot.revision,
        })
    }

    /// Read one page of audit events.
    ///
    /// # Errors
    ///
    /// Returns [`AdminError::Invalid`] when pagination or filters are invalid.
    #[expect(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "audit filters and pagination share one read"
    )]
    pub async fn list_audit(
        &self,
        limit: usize,
        cursor: Option<&str>,
        actor: Option<&str>,
        action: Option<&str>,
        target: Option<&str>,
    ) -> Result<(Vec<Value>, u64, Option<String>), AdminError> {
        let snapshot = self.read_snapshot().await?;
        let mut events = Vec::new();
        for record in snapshot
            .records
            .iter()
            .filter(|record| record.tenant == self.tenant_id.as_str() && record.kind == AUDIT_KIND)
        {
            let event: AdminAuditEvent =
                serde_json::from_value(record.payload.clone()).map_err(|_error| AdminError::StoreUnavailable)?;
            if actor.is_some_and(|expected| event.actor != expected)
                || action.is_some_and(|expected| event.action != expected)
                || target.is_some_and(|expected| event.target != expected)
            {
                continue;
            }
            events.push(event);
        }
        events.sort_by(|left, right| {
            right
                .timestamp
                .cmp(&left.timestamp)
                .then_with(|| right.id.cmp(&left.id))
        });
        let values = events
            .iter()
            .map(|event| serde_json::to_value(event).map_err(|_error| AdminError::Internal))
            .collect::<Result<Vec<_>, _>>()?;
        let (items, next_cursor) = paginate(&values, limit, cursor)?;
        Ok((items, snapshot.revision, next_cursor))
    }

    /// Write a denied-action audit event on a best-effort basis.
    ///
    /// The response to the denied request must not depend on audit I/O. The
    /// event never contains the credential or request body.
    #[expect(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "deny audit fields mirror the durable event"
    )]
    pub async fn audit_denied(&self, actor: &str, action: &str, target: &str, reason: &str, request_id: &str) {
        let Ok(snapshot) = self.read_snapshot().await else {
            return;
        };
        if snapshot.revision == 0 {
            return;
        }
        let Ok(new_revision) = next_revision(snapshot.revision) else {
            return;
        };
        let event = self.audit_event(
            actor,
            action,
            target,
            new_revision,
            AUDIT_RESULT_DENY,
            Some(reason),
            request_id,
        );
        let record = match audit_record(&self.tenant_id, &self.instance_id, &event) {
            Ok(record) => record,
            Err(_error) => return,
        };
        if self
            .store
            .mutate(
                Some(snapshot.revision),
                &[ResourceMutation::put(record.key(), record.payload)],
            )
            .await
            .is_ok()
            && self.resources.status().hydration != HydrationState::Hydrating
        {
            let _published = self.resources.refresh().await;
        }
    }

    /// Build one new admin key and its persistent representation.
    fn new_admin_key(
        name: String,
        scopes: Vec<AdminScope>,
        revision: u64,
        expires_at: Option<String>,
    ) -> Result<NewAdminKey, AdminError> {
        let key_id = generate_key_id().map_err(|_error| AdminError::Internal)?;
        let secret = generate_secret().map_err(|_error| AdminError::Internal)?;
        let plaintext = format!("padmin-{key_id}_{secret}");
        let key = AdminKey {
            id: key_id.clone(),
            secret_hash: hash_admin_key_parts(&key_id, &secret),
            name,
            scopes,
            status: AdminKeyStatus::Active,
            created_at: now(),
            last_used_at: None,
            expires_at,
            revoked_at: None,
            revision,
        };
        let metadata = admin_key_metadata(&key);
        Ok(NewAdminKey {
            key,
            metadata,
            plaintext,
        })
    }

    /// Read a consistent committed snapshot through the recovery store.
    async fn read_snapshot(&self) -> Result<ResourceSnapshot, AdminError> {
        let snapshot = self
            .store
            .read_snapshot()
            .await
            .map_err(|_error| AdminError::StoreUnavailable)?;
        if snapshot.revision == 0 {
            return Err(AdminError::StoreUnavailable);
        }
        Ok(snapshot)
    }

    /// Decode admin state from one committed snapshot.
    fn admin_state_from_snapshot(&self, snapshot: &ResourceSnapshot) -> Result<AdminState, AdminError> {
        let key = service_admin_state_key(&self.tenant_id, &self.instance_id);
        let record = snapshot
            .records
            .iter()
            .find(|record| record.key() == key)
            .ok_or(AdminError::StoreUnavailable)?;
        let state: AdminState =
            serde_json::from_value(record.payload.clone()).map_err(|_error| AdminError::StoreUnavailable)?;
        if state.tenant != self.tenant_id || state.instance != self.instance_id {
            return Err(AdminError::StoreUnavailable);
        }
        Ok(state)
    }

    /// Read and decode admin state through the recovery store.
    async fn admin_state(&self) -> Result<AdminState, AdminError> {
        let snapshot = self.read_snapshot().await?;
        self.admin_state_from_snapshot(&snapshot)
    }

    /// Decode the resource graph from one committed snapshot.
    fn resources_from_snapshot(&self, snapshot: &ResourceSnapshot) -> Result<ResourceSet, AdminError> {
        let key = resource_set_key(&self.tenant_id, &self.instance_id);
        let record = snapshot
            .records
            .iter()
            .find(|record| record.key() == key)
            .ok_or(AdminError::StoreUnavailable)?;
        let resources: ResourceSet =
            serde_json::from_value(record.payload.clone()).map_err(|_error| AdminError::StoreUnavailable)?;
        if resources.tenant_id != self.tenant_id || resources.instance_id != self.instance_id {
            return Err(AdminError::StoreUnavailable);
        }
        Ok(resources)
    }

    /// Serialize admin state for trusted persistence.
    fn admin_state_mutation(&self, state: &AdminState) -> Result<ResourceMutation, AdminError> {
        let key = service_admin_state_key(&self.tenant_id, &self.instance_id);
        let payload = serde_json::to_value(state).map_err(|_error| AdminError::Internal)?;
        Ok(ResourceMutation::put(key, payload))
    }

    /// Commit a resource graph and its allow audit record.
    #[expect(clippy::too_many_arguments, reason = "the mutation and audit context are explicit")]
    async fn commit_resources(
        &self,
        principal: &AdminPrincipal,
        request_id: &str,
        action: &str,
        target: &str,
        expected_revision: u64,
        resources: ResourceSet,
        mut admin_state: Option<AdminState>,
    ) -> Result<u64, AdminError> {
        let payload = resource_set_payload(&resources).map_err(|_error| AdminError::Internal)?;
        let key = resource_set_key(&self.tenant_id, &self.instance_id);
        let new_revision = next_revision(expected_revision)?;
        let audit = self.audit_mutation(
            &principal.actor(),
            action,
            target,
            new_revision,
            AUDIT_RESULT_ALLOW,
            None,
            request_id,
        )?;
        let mut mutations = vec![ResourceMutation::put(key, payload), audit];
        if let Some(state) = admin_state.as_mut() {
            touch_admin_key(state, &principal.key_id);
            state.revision = new_revision;
            state.updated_at = now();
            mutations.push(self.admin_state_mutation(state)?);
        }
        self.execute_mutation(expected_revision, &mutations).await
    }

    /// Apply a mutation through the ordinary or post-failure recovery path.
    async fn execute_mutation(
        &self,
        expected_revision: u64,
        mutations: &[ResourceMutation],
    ) -> Result<u64, AdminError> {
        let status = self.resources.status();
        let result = match status.hydration {
            HydrationState::Ready if status.revision.is_some() => {
                self.resources.mutate(Some(expected_revision), mutations).await
            },
            HydrationState::Failed if status.revision.is_some() => {
                self.resources.recovery_mutate(Some(expected_revision), mutations).await
            },
            _ => {
                return Err(AdminError::Unavailable {
                    hydration: status.hydration,
                });
            },
        };
        match result {
            Ok(outcome) => Ok(outcome.commit.revision),
            Err(ResourceServiceError::Store(ResourceStoreError::RevisionConflict { expected, actual })) => {
                Err(AdminError::RevisionConflict { expected, actual })
            },
            Err(ResourceServiceError::Store(_error)) => Err(AdminError::StoreUnavailable),
            Err(ResourceServiceError::MutationUnavailable { hydration }) => Err(AdminError::Unavailable { hydration }),
            Err(_error) => Err(AdminError::PublicationFailed),
        }
    }

    /// Check whether ordinary or recovery mutations are available.
    ///
    /// # Errors
    ///
    /// Returns [`AdminError::Unavailable`] until initial hydration completes.
    pub fn check_mutation_available(&self) -> Result<(), AdminError> {
        self.ensure_mutation_available()
    }

    /// Reject ordinary mutations until initial hydration completes.
    fn ensure_mutation_available(&self) -> Result<(), AdminError> {
        let status = self.resources.status();
        match status.hydration {
            HydrationState::Ready | HydrationState::Failed if status.revision.is_some() => Ok(()),
            _ => Err(AdminError::Unavailable {
                hydration: status.hydration,
            }),
        }
    }

    /// Build one allow/deny audit mutation.
    #[expect(
        clippy::too_many_arguments,
        reason = "audit fields mirror the durable event contract"
    )]
    fn audit_mutation(
        &self,
        actor: &str,
        action: &str,
        target: &str,
        revision: u64,
        result: &str,
        reason: Option<&str>,
        request_id: &str,
    ) -> Result<ResourceMutation, AdminError> {
        let event = self.audit_event(actor, action, target, revision, result, reason, request_id);
        let record = audit_record(&self.tenant_id, &self.instance_id, &event)?;
        Ok(ResourceMutation::put(record.key(), record.payload))
    }

    /// Build one audit event with current timestamps.
    #[expect(
        clippy::too_many_arguments,
        reason = "audit fields mirror the durable event contract"
    )]
    fn audit_event(
        &self,
        actor: &str,
        action: &str,
        target: &str,
        revision: u64,
        result: &str,
        reason: Option<&str>,
        request_id: &str,
    ) -> AdminAuditEvent {
        let timestamp = now();
        let id = format!(
            "{}-{}",
            Utc::now().timestamp_millis(),
            generate_key_id().unwrap_or_else(|_error| "audit".to_owned())
        );
        AdminAuditEvent {
            id,
            tenant: self.tenant_id.clone(),
            instance: self.instance_id.clone(),
            timestamp,
            actor: actor.to_owned(),
            action: action.to_owned(),
            target: target.to_owned(),
            revision,
            result: result.to_owned(),
            reason: reason.map(str::to_owned),
            request_id: request_id.to_owned(),
        }
    }
}

/// Audit-event record kind in the independent resource store.
pub const AUDIT_KIND: &str = ADMIN_AUDIT_KIND;

/// Key for the complete admin-state record.
#[must_use]
pub fn service_admin_state_key(tenant: &TenantId, instance: &InstanceId) -> ResourceKey {
    admin_state_key(tenant, instance)
}

/// Input for creating a consumer API key.
#[derive(Clone, Debug, Default, Eq, PartialEq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiKeyCreateSpec {
    /// Optional public key id; generated when omitted.
    #[serde(default)]
    pub id: Option<String>,
    /// User restored for authenticated requests.
    pub username: String,
    /// Immutable group snapshot.
    #[serde(default)]
    pub groups: Vec<String>,
    /// Bare or canonical subscription binding.
    pub subscription: String,
    /// Human-readable key label.
    #[serde(default)]
    pub name: Option<String>,
    /// Optional description.
    #[serde(default)]
    pub description: Option<String>,
    /// Operator labels.
    #[serde(default)]
    pub labels: std::collections::BTreeMap<String, String>,
    /// Optional RFC 3339 expiry.
    #[serde(default)]
    pub expires_at: Option<String>,
    /// Whether the key is short-lived.
    #[serde(default)]
    pub ephemeral: bool,
}

/// Newly generated admin key material before persistence.
struct NewAdminKey {
    /// Persistent key record.
    key: AdminKey,
    /// Public metadata returned to the caller.
    metadata: Value,
    /// One-time plaintext key.
    plaintext: String,
}

impl NewAdminKey {
    /// Build the one-time response using the committed revision.
    fn into_response(self, revision: u64) -> AdminKeyCreated {
        AdminKeyCreated {
            metadata: self.metadata,
            plaintext: self.plaintext,
            revision,
        }
    }
}

/// Record a successful use of an admin key in persistent state.
fn touch_admin_key(state: &mut AdminState, key_id: &str) {
    if let Some(key) = state.admin_keys.iter_mut().find(|key| key.id == key_id) {
        key.last_used_at = Some(now());
    }
}

/// Serialize admin-key metadata without the verifier.
fn admin_key_metadata(key: &AdminKey) -> Value {
    json!({
        "id": key.id,
        "name": key.name,
        "scopes": key.scopes,
        "status": key.status,
        "created_at": key.created_at,
        "last_used_at": key.last_used_at,
        "expires_at": key.expires_at,
        "revoked_at": key.revoked_at,
        "revision": key.revision,
    })
}

/// Serialize consumer API-key metadata without hash or source.
fn api_key_metadata(key: &ApiKey) -> Result<Value, AdminError> {
    serde_json::to_value(key).map_err(|_error| AdminError::Internal)
}

/// Build one audit record.
fn audit_record(
    tenant: &TenantId,
    _instance: &InstanceId,
    event: &AdminAuditEvent,
) -> Result<ResourceRecord, AdminError> {
    let key = ResourceKey::new(tenant.as_str(), AUDIT_KIND, RECORD_NAMESPACE, event.id.clone());
    let payload = serde_json::to_value(event).map_err(|_error| AdminError::Internal)?;
    Ok(ResourceRecord::new(key, event.revision, payload))
}

/// Decode a resource from JSON.
fn decode<T: DeserializeOwned>(value: Value) -> Result<T, AdminError> {
    serde_json::from_value(value).map_err(|_error| invalid("resource", "invalid resource document"))
}

/// Insert or replace a resource in the canonical graph.
#[expect(
    clippy::too_many_arguments,
    reason = "resource identity and optimistic revision are explicit inputs"
)]
fn collection_upsert(
    resources: &mut ResourceSet,
    collection: ResourceCollection,
    body: Value,
    revision: u64,
    expected_id: Option<&str>,
    tenant: &TenantId,
) -> Result<String, AdminError> {
    macro_rules! upsert {
        ($field:ident, $type:ty) => {{
            let mut item: $type = decode(body)?;
            ensure_tenant(&item.tenant_id, tenant)?;
            let id = item.id.to_string();
            validate_identity(&id)?;
            if let Some(expected) = expected_id {
                if expected != id {
                    return Err(invalid("id", "body id must match the request path"));
                }
            }
            item.revision = revision;
            upsert_item(&mut resources.$field, item, expected_id.is_some(), |value| {
                value.id.to_string()
            })?;
            id
        }};
    }

    let id = match collection {
        ResourceCollection::Upstreams => upsert!(upstreams, Upstream),
        ResourceCollection::UpstreamCredentials => upsert!(upstream_credentials, UpstreamCredential),
        ResourceCollection::AuthPolicies => upsert!(auth_policies, AuthPolicy),
        ResourceCollection::Models => upsert!(models, Model),
        ResourceCollection::Subscriptions => upsert!(subscriptions, Subscription),
    };
    validate_collection_bounds(resources, collection)?;
    resources.validate().map_err(|error| map_validation(&error))?;
    Ok(id)
}

/// Insert or replace one typed resource.
fn upsert_item<T>(items: &mut Vec<T>, item: T, update: bool, id: impl Fn(&T) -> String) -> Result<(), AdminError> {
    let item_id = id(&item);
    let position = items.iter().position(|candidate| id(candidate) == item_id);
    match (update, position) {
        (false, Some(_)) => Err(AdminError::AlreadyExists),
        (false, None) => {
            items.push(item);
            Ok(())
        },
        (true, Some(index)) => {
            if let Some(slot) = items.get_mut(index) {
                *slot = item;
            }
            Ok(())
        },
        (true, None) => Err(AdminError::NotFound),
    }
}

/// Remove one typed resource by canonical id.
fn remove_item<T>(items: &mut Vec<T>, id: &str, key: impl Fn(&T) -> String) -> bool {
    let Some(index) = items.iter().position(|candidate| key(candidate) == id) else {
        return false;
    };
    items.remove(index);
    true
}

/// Serialize one typed resource collection.
fn serialize_items<T: serde::Serialize>(items: &[T]) -> Result<Vec<Value>, AdminError> {
    let mut values = items
        .iter()
        .map(|item| serde_json::to_value(item).map_err(|_error| AdminError::Internal))
        .collect::<Result<Vec<_>, _>>()?;
    sort_values_by_id(&mut values);
    Ok(values)
}

/// Get one serialized resource by canonical id.
fn collection_get(resources: &ResourceSet, collection: ResourceCollection, id: &str) -> Option<Value> {
    macro_rules! get {
        ($field:ident) => {
            resources
                .$field
                .iter()
                .find(|item| item.id.to_string() == id)
                .and_then(|item| serde_json::to_value(item).ok())
        };
    }
    match collection {
        ResourceCollection::Upstreams => get!(upstreams),
        ResourceCollection::UpstreamCredentials => get!(upstream_credentials),
        ResourceCollection::AuthPolicies => get!(auth_policies),
        ResourceCollection::Models => get!(models),
        ResourceCollection::Subscriptions => get!(subscriptions),
    }
}

/// Remove one resource by canonical id.
fn collection_remove(resources: &mut ResourceSet, collection: ResourceCollection, id: &str) -> bool {
    match collection {
        ResourceCollection::Upstreams => remove_item(&mut resources.upstreams, id, |item| item.id.to_string()),
        ResourceCollection::UpstreamCredentials => {
            remove_item(&mut resources.upstream_credentials, id, |item| item.id.to_string())
        },
        ResourceCollection::AuthPolicies => remove_item(&mut resources.auth_policies, id, |item| item.id.to_string()),
        ResourceCollection::Models => remove_item(&mut resources.models, id, |item| item.id.to_string()),
        ResourceCollection::Subscriptions => remove_item(&mut resources.subscriptions, id, |item| item.id.to_string()),
    }
}

/// Serialize one page of a resource collection.
fn collection_page(
    resources: &ResourceSet,
    collection: ResourceCollection,
    limit: usize,
    cursor: Option<&str>,
) -> Result<(Vec<Value>, Option<String>), AdminError> {
    let values = match collection {
        ResourceCollection::Upstreams => serialize_items(&resources.upstreams)?,
        ResourceCollection::UpstreamCredentials => serialize_items(&resources.upstream_credentials)?,
        ResourceCollection::AuthPolicies => serialize_items(&resources.auth_policies)?,
        ResourceCollection::Models => serialize_items(&resources.models)?,
        ResourceCollection::Subscriptions => serialize_items(&resources.subscriptions)?,
    };
    paginate(&values, limit, cursor)
}

/// Validate per-collection bounds after a mutation.
#[expect(
    clippy::too_many_lines,
    reason = "one explicit arm per resource family keeps bounds local"
)]
fn validate_collection_bounds(resources: &ResourceSet, collection: ResourceCollection) -> Result<(), AdminError> {
    let count = match collection {
        ResourceCollection::Upstreams => resources.upstreams.len(),
        ResourceCollection::UpstreamCredentials => resources.upstream_credentials.len(),
        ResourceCollection::AuthPolicies => resources.auth_policies.len(),
        ResourceCollection::Models => resources.models.len(),
        ResourceCollection::Subscriptions => resources.subscriptions.len(),
    };
    if count > MAX_COLLECTION_ITEMS {
        return Err(invalid("resource", "the collection limit has been reached"));
    }
    match collection {
        ResourceCollection::Upstreams => {
            for item in &resources.upstreams {
                validate_identity(&item.id.to_string())?;
            }
        },
        ResourceCollection::UpstreamCredentials => {
            for item in &resources.upstream_credentials {
                validate_identity(&item.id.to_string())?;
                bounded_text("display_name", &item.display_name, 1, 256)?;
            }
        },
        ResourceCollection::AuthPolicies => {
            for item in &resources.auth_policies {
                validate_identity(&item.id.to_string())?;
                validate_repeated("users", &item.users)?;
                validate_repeated("groups", &item.groups)?;
                validate_repeated("model_refs", &item.model_refs)?;
            }
        },
        ResourceCollection::Models => {
            for item in &resources.models {
                validate_identity(&item.id.to_string())?;
                bounded_text("model_id", &item.model_id, 1, 512)?;
                bounded_text("target_model", &item.target_model, 1, 512)?;
                validate_repeated("aliases", &item.aliases)?;
            }
        },
        ResourceCollection::Subscriptions => {
            for item in &resources.subscriptions {
                validate_identity(&item.id.to_string())?;
                validate_repeated("owner.users", &item.owner.users)?;
                validate_repeated("owner.groups", &item.owner.groups)?;
                validate_repeated("model_refs", &item.model_refs)?;
            }
        },
    }
    Ok(())
}

/// Validate a repeated field count.
fn validate_repeated<T>(field: &'static str, values: &[T]) -> Result<(), AdminError> {
    if values.len() > MAX_REPEATED_FIELDS {
        return Err(invalid(field, "too many entries"));
    }
    Ok(())
}

/// Validate a canonical identity length.
fn validate_identity(value: &str) -> Result<(), AdminError> {
    if value.is_empty() || value.chars().count() > MAX_IDENTITY_CHARS {
        return Err(invalid("id", "identity is empty or too long"));
    }
    Ok(())
}

/// Validate a bounded text field.
fn bounded_text(field: &'static str, value: &str, min_chars: usize, max_chars: usize) -> Result<String, AdminError> {
    let length = value.chars().count();
    if length < min_chars || length > max_chars {
        return Err(invalid(field, "value is empty or too long"));
    }
    Ok(value.to_owned())
}

/// Validate a consumer API key id embedded in `sk-oai-{id}_{secret}`.
fn validate_key_id(value: &str) -> Result<(), AdminError> {
    if value.is_empty() || value.len() > 64 || !value.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
        return Err(invalid(
            "id",
            "API key id must be a non-empty base62 string of at most 64 characters",
        ));
    }
    Ok(())
}

/// Reject a body that declares another tenant.
fn ensure_tenant(actual: &TenantId, expected: &TenantId) -> Result<(), AdminError> {
    if actual != expected {
        return Err(AdminError::Invalid {
            code: "tenant_mismatch",
            message: "resource tenant does not match this gateway instance".to_owned(),
        });
    }
    Ok(())
}

/// Parse a canonical `namespace/name` identity from path segments.
fn canonical_id(namespace: &str, name: &str) -> Result<String, AdminError> {
    if namespace.is_empty() || name.is_empty() || namespace.contains('/') {
        return Err(invalid("id", "expected canonical namespace/name"));
    }
    validate_identity(&format!("{namespace}/{name}"))?;
    Ok(format!("{namespace}/{name}"))
}

/// Map whole-graph validation failures to non-secret error details.
#[expect(
    clippy::too_many_lines,
    reason = "validation variants map to stable non-secret diagnostics"
)]
fn map_validation(error: &ValidationError) -> AdminError {
    match error {
        ValidationError::TenantMismatch { .. } => AdminError::Invalid {
            code: "tenant_mismatch",
            message: "resource tenant does not match this gateway instance".to_owned(),
        },
        ValidationError::DuplicateIdentity { .. } => AdminError::Invalid {
            code: "duplicate_identity",
            message: "duplicate resource identity".to_owned(),
        },
        ValidationError::DanglingReference { field, .. } => AdminError::Invalid {
            code: "dangling_reference",
            message: format!("field `{field}` references a resource that does not exist"),
        },
        ValidationError::AmbiguousReference { field, .. } => AdminError::Invalid {
            code: "ambiguous_reference",
            message: format!("field `{field}` matches more than one resource"),
        },
        ValidationError::EmptyField { field, .. } => AdminError::Invalid {
            code: "empty_field",
            message: format!("field `{field}` must not be empty"),
        },
        ValidationError::InvalidField { field, reason, .. } => AdminError::Invalid {
            code: "invalid_field",
            message: format!("field `{field}` is invalid: {reason}"),
        },
        ValidationError::InvalidSecretSource { reason, .. } => AdminError::Invalid {
            code: "invalid_secret_source",
            message: format!("secret source is invalid: {reason}"),
        },
        ValidationError::MissingApiKeyMaterial { .. } => AdminError::Invalid {
            code: "missing_api_key_material",
            message: "API key requires key material".to_owned(),
        },
        ValidationError::MultipleApiKeyMaterial { .. } => AdminError::Invalid {
            code: "multiple_api_key_material",
            message: "API key key material is ambiguous".to_owned(),
        },
    }
}

/// Sort serialized resources by their public `id`.
fn sort_values_by_id(values: &mut [Value]) {
    values.sort_by(|left, right| {
        let left = left.get("id").and_then(Value::as_str).unwrap_or_default();
        let right = right.get("id").and_then(Value::as_str).unwrap_or_default();
        left.cmp(right)
    });
}

/// Bound and paginate a sorted value list.
fn paginate(values: &[Value], limit: usize, cursor: Option<&str>) -> Result<(Vec<Value>, Option<String>), AdminError> {
    if limit == 0 || limit > super::MAX_PAGE_LIMIT {
        return Err(invalid("limit", "limit must be between 1 and the configured maximum"));
    }
    let start = match cursor {
        Some(cursor) => cursor
            .parse::<usize>()
            .map_err(|_error| invalid("cursor", "cursor is invalid"))?,
        None => 0,
    };
    if start > values.len() {
        return Err(invalid("cursor", "cursor is past the end of the collection"));
    }
    let end = start.saturating_add(limit).min(values.len());
    let page = values.get(start..end).unwrap_or_default().to_vec();
    let next_cursor = (end < values.len()).then(|| end.to_string());
    Ok((page, next_cursor))
}

/// Stable wire label for a hydration state.
fn hydration_label(hydration: HydrationState) -> &'static str {
    match hydration {
        HydrationState::Hydrating => "hydrating",
        HydrationState::Ready => "ready",
        HydrationState::Failed => "failed",
    }
}

/// Component checks for the aggregate status document.
fn status_checks(hydration: HydrationState, bootstrap_consumed: bool) -> Value {
    json!({
        "store": "ok",
        "snapshot": match hydration {
            HydrationState::Hydrating => "pending",
            HydrationState::Ready => "ok",
            HydrationState::Failed => "failed",
        },
        "bootstrap": if bootstrap_consumed { "consumed" } else { "available" },
    })
}

/// Validate the public id of a client-supplied bootstrap admin key.
fn validate_bootstrap_key_id(value: &str) -> Result<(), AdminError> {
    if value.len() != 20 || !value.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
        return Err(invalid("key_id", "key_id must be exactly 20 base62 characters"));
    }
    Ok(())
}

/// Validate the verifier of a client-supplied bootstrap admin key.
fn validate_bootstrap_key_hash(value: &str) -> Result<(), AdminError> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
    {
        return Err(invalid(
            "key_hash",
            "key_hash must be exactly 64 lowercase hexadecimal characters",
        ));
    }
    Ok(())
}

/// Require a client revision to match the committed revision.
fn ensure_expected_revision(expected: u64, actual: u64) -> Result<(), AdminError> {
    if expected == actual {
        Ok(())
    } else {
        Err(AdminError::RevisionConflict { expected, actual })
    }
}

/// Compute the next store revision.
fn next_revision(revision: u64) -> Result<u64, AdminError> {
    revision.checked_add(1).ok_or(AdminError::Internal)
}

/// Parse an RFC 3339 timestamp.
fn parse_timestamp(value: &str) -> Result<DateTime<Utc>, AdminError> {
    DateTime::parse_from_rfc3339(value)
        .map(|timestamp| timestamp.with_timezone(&Utc))
        .map_err(|_error| invalid("timestamp", "expected an RFC 3339 timestamp"))
}

/// Build an invalid-input error.
fn invalid(code: &'static str, message: impl Into<String>) -> AdminError {
    AdminError::Invalid {
        code,
        message: message.into(),
    }
}

/// Current RFC 3339 timestamp.
fn now() -> String {
    Utc::now().to_rfc3339()
}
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
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use async_trait::async_trait;
    use praxis_ai_apis::gateway::{AdminKey, AdminKeyStatus, AdminScope, InstanceId, ResourceSet, TenantId};
    use praxis_ai_store::{
        InMemoryResourceStore, ResourceCommit, ResourceMutation, ResourceRecord, ResourceSnapshot, ResourceStore,
        ResourceStoreError, ResourceStoreMetadata,
    };
    use serde_json::json;

    use super::*;
    use crate::resources::{ResourceServiceConfig, admin_state_key, bootstrap_records, resource_set_from_payload};

    const TENANT: &str = "tenant-a";
    const INSTANCE: &str = "gateway-a";
    const BOOTSTRAP: &str = "test-bootstrap-credential";

    struct TestContext {
        admin: AdminService,
        store: Arc<dyn ResourceStore>,
    }

    fn tenant() -> TenantId {
        TenantId::new(TENANT)
    }

    fn instance() -> InstanceId {
        InstanceId::new(INSTANCE)
    }

    fn empty_resources() -> ResourceSet {
        ResourceSet::new(tenant(), instance())
    }

    fn initial_admin_state() -> AdminState {
        let mut state = AdminState::new(
            tenant(),
            instance(),
            hash_bootstrap_credential(BOOTSTRAP),
            "2026-01-01T00:00:00Z",
        );
        state.revision = 1;
        state
    }

    fn config() -> ResourceServiceConfig {
        ResourceServiceConfig::new("sqlite://unused", tenant(), instance())
    }

    async fn seeded_store() -> Arc<dyn ResourceStore> {
        let resources = empty_resources();
        let records = bootstrap_records(&resources, &initial_admin_state()).expect("bootstrap records");
        let store = Arc::new(InMemoryResourceStore::new());
        store.bootstrap(&records).await.expect("bootstrap store");
        store
    }

    async fn context() -> TestContext {
        let store = seeded_store().await;
        let service = Arc::new(
            ResourceService::open_with_stores(config(), Arc::clone(&store), Arc::clone(&store))
                .await
                .expect("hydrate"),
        );
        let admin = AdminService::new(Arc::clone(&service), Arc::clone(&store), tenant(), instance());
        TestContext { admin, store }
    }

    async fn root_key(admin: &AdminService) -> (AdminPrincipal, String) {
        let created = admin
            .bootstrap(BOOTSTRAP, "req-bootstrap", Some("root".to_owned()), None)
            .await
            .expect("bootstrap");
        let principal = admin.authenticate(&created.plaintext).await.expect("authenticate");
        (principal, created.plaintext)
    }

    fn upstream(id: &str, tenant_id: &str) -> Value {
        json!({
            "id": id,
            "tenant_id": tenant_id,
            "endpoint": {"host": "127.0.0.1", "port": 8080}
        })
    }

    fn model(id: &str, upstream_id: &str) -> Value {
        json!({
            "id": id,
            "tenant_id": TENANT,
            "model_id": "client-model",
            "upstream": upstream_id,
            "target_model": "provider/model"
        })
    }

    fn subscription(id: &str) -> Value {
        json!({
            "id": id,
            "tenant_id": TENANT,
            "owner": {"users": ["alice"]},
            "model_refs": []
        })
    }

    #[tokio::test]
    async fn bootstrap_succeeds_once_and_only_hashes_are_persisted() {
        let context = context().await;
        let created = context
            .admin
            .bootstrap(BOOTSTRAP, "req-bootstrap", Some("root".to_owned()), None)
            .await
            .expect("bootstrap");
        assert!(created.plaintext.starts_with("padmin-"));
        assert!(!created.plaintext.starts_with("sk-oai-"));
        assert_eq!(created.metadata["scopes"], json!(AdminScope::all()));
        assert_eq!(created.metadata["revision"], json!(2));

        let principal = context
            .admin
            .authenticate(&created.plaintext)
            .await
            .expect("created key authenticates");
        assert_eq!(principal.name, "root");
        assert!(principal.has_scope(AdminScope::AdminKeys));

        let error = context
            .admin
            .bootstrap(BOOTSTRAP, "req-reuse", None, None)
            .await
            .expect_err("bootstrap credential must be one-time");
        assert_eq!(error, AdminError::BootstrapInvalid);

        let snapshot = context.store.read_snapshot().await.expect("snapshot");
        let admin_record = snapshot
            .records
            .iter()
            .find(|record| record.key() == admin_state_key(&tenant(), &instance()))
            .expect("admin state record");
        let state: AdminState = serde_json::from_value(admin_record.payload.clone()).expect("admin state");
        assert!(state.bootstrap.consumed);
        assert_eq!(state.admin_keys.len(), 1);
        assert_ne!(state.admin_keys[0].secret_hash, created.plaintext);
        let payloads = snapshot
            .records
            .iter()
            .map(|record| &record.payload)
            .collect::<Vec<_>>();
        let serialized = serde_json::to_string(&payloads).expect("serialize");
        assert!(!serialized.contains(&created.plaintext));
        assert!(!serialized.contains(BOOTSTRAP));
    }

    #[tokio::test]
    async fn admin_keys_are_scoped_and_tenant_bound() {
        let context = context().await;
        let (root, _) = root_key(&context.admin).await;
        let read_only = context
            .admin
            .create_admin_key(
                &root,
                "req-create-admin",
                "reader".to_owned(),
                vec![AdminScope::ResourcesRead],
                None,
                None,
            )
            .await
            .expect("create read-only key");
        let principal = context
            .admin
            .authenticate(&read_only.plaintext)
            .await
            .expect("read-only key");
        assert!(principal.has_scope(AdminScope::ResourcesRead));
        assert!(!principal.has_scope(AdminScope::ResourcesWrite));
        assert_eq!(
            context
                .admin
                .authenticate("sk-oai-notAnAdmin_secret")
                .await
                .expect_err("consumer key must not authenticate"),
            AdminError::Unauthorized
        );

        let (listed, _) = context.admin.list_admin_keys().await.expect("list");
        let serialized = serde_json::to_string(&listed).expect("serialize");
        assert!(!serialized.contains("secret_hash"));
        assert!(!serialized.contains(&read_only.plaintext));

        // A store with a different tenant state must not authenticate the key.
        let mut other_state = AdminState::new(
            TenantId::new("tenant-b"),
            InstanceId::new("gateway-b"),
            hash_bootstrap_credential("other-bootstrap"),
            "2026-01-01T00:00:00Z",
        );
        other_state.revision = 1;
        let other_resources = ResourceSet::new(TenantId::new("tenant-b"), InstanceId::new("gateway-b"));
        let other_records = bootstrap_records(&other_resources, &other_state).expect("other records");
        let other_store = Arc::new(InMemoryResourceStore::new());
        other_store.bootstrap(&other_records).await.expect("other bootstrap");
        let other_store_trait: Arc<dyn ResourceStore> = Arc::<InMemoryResourceStore>::clone(&other_store);
        let other_service = Arc::new(
            ResourceService::open_with_stores(
                ResourceServiceConfig::new("sqlite://unused", "tenant-b", "gateway-b"),
                Arc::clone(&other_store_trait),
                other_store_trait,
            )
            .await
            .expect("other hydrate"),
        );
        let other_admin = AdminService::new(
            other_service,
            other_store,
            TenantId::new("tenant-b"),
            InstanceId::new("gateway-b"),
        );
        assert_eq!(
            other_admin
                .authenticate(&read_only.plaintext)
                .await
                .expect_err("cross-tenant key must fail"),
            AdminError::Unauthorized
        );
    }

    #[tokio::test]
    async fn resource_crud_uses_revisions_and_rejects_bad_references() {
        let context = context().await;
        let (principal, _) = root_key(&context.admin).await;

        let created = context
            .admin
            .create_resource(
                &principal,
                "req-up-create",
                ResourceCollection::Upstreams,
                upstream("ns/up-a", TENANT),
                None,
            )
            .await
            .expect("create upstream");
        assert_eq!(created.revision, 3);
        assert_eq!(created.resource["revision"], json!(3));

        let model = context
            .admin
            .create_resource(
                &principal,
                "req-model-create",
                ResourceCollection::Models,
                model("ns/model-a", "ns/up-a"),
                None,
            )
            .await
            .expect("create model");
        assert_eq!(model.revision, 4);

        let stale = context
            .admin
            .update_resource(
                &principal,
                "req-stale",
                ResourceCollection::Upstreams,
                "ns",
                "up-a",
                upstream("ns/up-a", TENANT),
                3,
            )
            .await
            .expect_err("stale revision must fail");
        assert!(matches!(stale, AdminError::RevisionConflict { .. }), "{stale:?}");

        let updated = context
            .admin
            .update_resource(
                &principal,
                "req-update",
                ResourceCollection::Upstreams,
                "ns",
                "up-a",
                upstream("ns/up-a", TENANT),
                4,
            )
            .await
            .expect("update upstream");
        assert_eq!(updated.revision, 5);

        let dangling = context
            .admin
            .delete_resource(
                &principal,
                "req-delete-referenced",
                ResourceCollection::Upstreams,
                "ns",
                "up-a",
                5,
            )
            .await
            .expect_err("referenced upstream must not be deleted");
        assert_eq!(dangling.code(), "dangling_reference");

        let cross_tenant = context
            .admin
            .create_resource(
                &principal,
                "req-cross-tenant",
                ResourceCollection::Upstreams,
                upstream("ns/up-b", "tenant-b"),
                None,
            )
            .await
            .expect_err("cross-tenant write must fail");
        assert_eq!(cross_tenant.code(), "tenant_mismatch");

        let deleted_model = context
            .admin
            .delete_resource(
                &principal,
                "req-delete-model",
                ResourceCollection::Models,
                "ns",
                "model-a",
                5,
            )
            .await
            .expect("delete model");
        assert_eq!(deleted_model, 6);
        let deleted_upstream = context
            .admin
            .delete_resource(
                &principal,
                "req-delete-upstream",
                ResourceCollection::Upstreams,
                "ns",
                "up-a",
                deleted_model,
            )
            .await
            .expect("delete upstream");
        assert_eq!(deleted_upstream, 7);
        assert_eq!(
            context
                .admin
                .get_resource(ResourceCollection::Upstreams, "ns", "up-a")
                .await
                .expect_err("deleted upstream must be gone"),
            AdminError::NotFound
        );
    }

    #[tokio::test]
    async fn api_key_plaintext_is_one_time_and_hash_is_persisted() {
        let context = context().await;
        let (principal, _) = root_key(&context.admin).await;
        context
            .admin
            .create_resource(
                &principal,
                "req-sub",
                ResourceCollection::Subscriptions,
                subscription("ns/sub-a"),
                None,
            )
            .await
            .expect("create subscription");

        let created = context
            .admin
            .create_api_key(
                &principal,
                "req-api-key",
                ApiKeyCreateSpec {
                    id: Some("keyA".to_owned()),
                    username: "alice".to_owned(),
                    groups: vec!["ml".to_owned()],
                    subscription: "sub-a".to_owned(),
                    name: Some("test key".to_owned()),
                    ..ApiKeyCreateSpec::default()
                },
                None,
            )
            .await
            .expect("create API key");
        assert!(created.plaintext.starts_with("sk-oai-keyA_"));
        assert_eq!(created.metadata["id"], "keyA");
        assert!(created.metadata.get("key_hash").is_none());

        let snapshot = context.store.read_snapshot().await.expect("snapshot");
        let record = snapshot
            .records
            .iter()
            .find(|record| record.kind == crate::resources::RESOURCE_SET_KIND)
            .expect("resource set");
        let resources = resource_set_from_payload(&record.payload).expect("resources");
        let stored = resources
            .api_keys
            .iter()
            .find(|key| key.id == "keyA")
            .expect("stored key");
        let hash = stored.key_hash.as_ref().expect("hash");
        assert_eq!(hash.as_str().len(), 64);
        assert!(stored.source.is_none());
        let payloads = snapshot
            .records
            .iter()
            .map(|record| &record.payload)
            .collect::<Vec<_>>();
        let serialized = serde_json::to_string(&payloads).expect("serialize");
        assert!(!serialized.contains(&created.plaintext));
        assert!(!serialized.contains("sk-oai-keyA_"));

        let validation = context
            .admin
            .validate_api_key(&created.plaintext)
            .await
            .expect("validate");
        assert!(validation.valid);
        assert!(validation.api_key.is_some());
        let wrong = context
            .admin
            .validate_api_key("sk-oai-keyA_wrongSecret")
            .await
            .expect("validate wrong");
        assert!(!wrong.valid);
        assert_eq!(wrong.reason.as_deref(), Some("mismatch"));

        let listed_page = context.admin.list_api_keys(50, None).await.expect("list keys");
        let listed_text = serde_json::to_string(&listed_page.items).expect("serialize list");
        assert!(!listed_text.contains("key_hash"));
        assert!(!listed_text.contains(&created.plaintext));

        let revoked = context
            .admin
            .revoke_api_key(&principal, "req-revoke-key", "keyA", created.revision)
            .await
            .expect("revoke key");
        assert!(revoked > created.revision);
        let validation = context
            .admin
            .validate_api_key(&created.plaintext)
            .await
            .expect("validate revoked");
        assert!(!validation.valid);
        assert_eq!(validation.reason.as_deref(), Some("revoked"));
    }

    #[tokio::test]
    async fn mutations_are_gated_until_hydration_completes() {
        let store = seeded_store().await;
        let service = Arc::new(ResourceService::new(config(), Arc::clone(&store)));
        let admin = AdminService::new(Arc::clone(&service), Arc::clone(&store), tenant(), instance());
        let principal = AdminPrincipal {
            key_id: "root".to_owned(),
            name: "root".to_owned(),
            scopes: AdminScope::all().to_vec(),
        };

        assert!(matches!(
            admin.bootstrap(BOOTSTRAP, "req", None, None).await,
            Err(AdminError::Unavailable {
                hydration: HydrationState::Hydrating
            })
        ));
        assert!(matches!(
            admin
                .create_admin_key(
                    &principal,
                    "req",
                    "second".to_owned(),
                    vec![AdminScope::ResourcesRead],
                    None,
                    None,
                )
                .await,
            Err(AdminError::Unavailable {
                hydration: HydrationState::Hydrating
            })
        ));
        assert!(matches!(
            admin
                .create_resource(
                    &principal,
                    "req",
                    ResourceCollection::Upstreams,
                    upstream("ns/up-a", TENANT),
                    None,
                )
                .await,
            Err(AdminError::Unavailable {
                hydration: HydrationState::Hydrating
            })
        ));
        let (keys, _) = admin.list_admin_keys().await.expect("read is available");
        assert!(keys.is_empty());
    }

    /// Store wrapper that can fail snapshot reads after a successful commit.
    struct FailingReadStore {
        inner: Arc<dyn ResourceStore>,
        fail: AtomicBool,
    }

    #[async_trait]
    impl ResourceStore for FailingReadStore {
        async fn initialize(&self) -> Result<ResourceStoreMetadata, ResourceStoreError> {
            self.inner.initialize().await
        }

        async fn instance_metadata(&self) -> Result<ResourceStoreMetadata, ResourceStoreError> {
            self.inner.instance_metadata().await
        }

        async fn current_revision(&self) -> Result<u64, ResourceStoreError> {
            self.inner.current_revision().await
        }

        async fn read_snapshot(&self) -> Result<ResourceSnapshot, ResourceStoreError> {
            if self.fail.load(Ordering::SeqCst) {
                return Err(ResourceStoreError::Database("injected read failure".to_owned()));
            }
            self.inner.read_snapshot().await
        }

        async fn mutate(
            &self,
            expected_revision: Option<u64>,
            mutations: &[ResourceMutation],
        ) -> Result<ResourceCommit, ResourceStoreError> {
            self.inner.mutate(expected_revision, mutations).await
        }

        async fn bootstrap(&self, records: &[ResourceRecord]) -> Result<ResourceCommit, ResourceStoreError> {
            self.inner.bootstrap(records).await
        }
    }

    #[tokio::test]
    async fn recovery_admin_mutation_survives_post_boot_publication_failure() {
        let store = seeded_store().await;
        let failing = Arc::new(FailingReadStore {
            inner: Arc::clone(&store),
            fail: AtomicBool::new(false),
        });
        let failing_reader: Arc<dyn ResourceStore> = Arc::<FailingReadStore>::clone(&failing);
        let service = Arc::new(ResourceService::new_with_recovery_store(
            config(),
            failing_reader,
            Arc::clone(&store),
        ));
        service.hydrate().await.expect("initial hydrate");
        let admin = AdminService::new(Arc::clone(&service), Arc::clone(&store), tenant(), instance());
        let (principal, root_plaintext) = root_key(&admin).await;
        assert_eq!(service.status().hydration, HydrationState::Ready);

        failing.fail.store(true, Ordering::SeqCst);
        let error = admin
            .create_resource(
                &principal,
                "req-fail",
                ResourceCollection::Upstreams,
                upstream("ns/up-a", TENANT),
                None,
            )
            .await
            .expect_err("publication failure must fail the request");
        assert_eq!(error, AdminError::StoreUnavailable);
        assert_eq!(service.status().hydration, HydrationState::Failed);
        assert!(service.status().revision.is_some());

        // Authentication and the recovery mutation use the independent store.
        let authenticated = admin
            .authenticate(&root_plaintext)
            .await
            .expect("admin auth must survive publication failure");
        assert_eq!(authenticated.key_id, principal.key_id);
        failing.fail.store(false, Ordering::SeqCst);
        let recovered = admin
            .create_resource(
                &principal,
                "req-recover",
                ResourceCollection::Upstreams,
                upstream("ns/up-b", TENANT),
                None,
            )
            .await
            .expect("recovery mutation must publish");
        assert_eq!(recovered.revision, 4);
        assert_eq!(service.status().hydration, HydrationState::Ready);
        let snapshot = service.snapshot().expect("published snapshot");
        assert_eq!(snapshot.resources.upstreams.len(), 2);
    }

    #[tokio::test]
    async fn expired_admin_keys_cannot_authenticate() {
        let context = context().await;
        let (root, _) = root_key(&context.admin).await;
        let expired = context
            .admin
            .create_admin_key(
                &root,
                "req-expired",
                "expired".to_owned(),
                vec![AdminScope::ResourcesRead],
                None,
                Some("2000-01-01T00:00:00Z".to_owned()),
            )
            .await
            .expect("create expired key");
        assert_eq!(expired.metadata["expires_at"], "2000-01-01T00:00:00Z");
        assert_eq!(
            context
                .admin
                .authenticate(&expired.plaintext)
                .await
                .expect_err("expired key must fail"),
            AdminError::Unauthorized
        );
    }

    #[tokio::test]
    async fn admin_key_revocation_blocks_authentication() {
        let context = context().await;
        let (root, _) = root_key(&context.admin).await;
        let created = context
            .admin
            .create_admin_key(
                &root,
                "req-create",
                "temporary".to_owned(),
                vec![AdminScope::ResourcesRead],
                None,
                None,
            )
            .await
            .expect("create key");
        let revoked = context
            .admin
            .revoke_admin_key(
                &root,
                "req-revoke",
                created.metadata["id"].as_str().expect("id"),
                created.revision,
            )
            .await
            .expect("revoke");
        assert!(revoked > created.revision);
        assert_eq!(
            context
                .admin
                .authenticate(&created.plaintext)
                .await
                .expect_err("revoked key must fail"),
            AdminError::Unauthorized
        );
        let (keys, _) = context.admin.list_admin_keys().await.expect("list");
        let metadata = keys
            .iter()
            .find(|key| key["id"] == created.metadata["id"])
            .expect("revoked metadata");
        assert_eq!(metadata["status"], json!(AdminKeyStatus::Revoked));
        assert!(!metadata.to_string().contains("secret_hash"));
    }

    #[tokio::test]
    async fn credential_and_auth_policy_crud_use_the_same_revision_path() {
        let context = context().await;
        let (principal, _) = root_key(&context.admin).await;
        let credential = context
            .admin
            .create_resource(
                &principal,
                "req-credential",
                ResourceCollection::UpstreamCredentials,
                json!({
                    "id": "ns/credential-a",
                    "tenant_id": TENANT,
                    "display_name": "Provider token",
                    "source": {"env_var": "PROVIDER_TOKEN"},
                    "header_name": "Authorization",
                    "header_prefix": "Bearer"
                }),
                None,
            )
            .await
            .expect("create credential");
        assert_eq!(credential.resource["source"]["env_var"], "PROVIDER_TOKEN");
        assert!(credential.resource.get("value").is_none());
        let (keys, _) = context.admin.list_admin_keys().await.expect("list admin keys");
        let root_metadata = keys
            .iter()
            .find(|key| key["id"] == principal.key_id)
            .expect("root metadata");
        assert!(root_metadata["last_used_at"].is_string());

        let policy = context
            .admin
            .create_resource(
                &principal,
                "req-policy",
                ResourceCollection::AuthPolicies,
                json!({
                    "id": "ns/policy-a",
                    "tenant_id": TENANT,
                    "users": ["alice"],
                    "groups": [],
                    "model_refs": []
                }),
                None,
            )
            .await
            .expect("create policy");
        assert_eq!(policy.resource["users"], json!(["alice"]));

        let page = context
            .admin
            .list_resources(ResourceCollection::AuthPolicies, 50, None)
            .await
            .expect("list policies");
        assert_eq!(page.items.len(), 1);
        let updated = context
            .admin
            .update_resource(
                &principal,
                "req-policy-update",
                ResourceCollection::AuthPolicies,
                "ns",
                "policy-a",
                json!({
                    "id": "ns/policy-a",
                    "tenant_id": TENANT,
                    "users": ["alice", "bob"],
                    "groups": [],
                    "model_refs": []
                }),
                policy.revision,
            )
            .await
            .expect("update policy");
        assert_eq!(updated.resource["users"], json!(["alice", "bob"]));
        let deleted = context
            .admin
            .delete_resource(
                &principal,
                "req-credential-delete",
                ResourceCollection::UpstreamCredentials,
                "ns",
                "credential-a",
                updated.revision,
            )
            .await
            .expect("delete credential");
        assert!(deleted > updated.revision);
        assert_eq!(
            context
                .admin
                .get_resource(ResourceCollection::UpstreamCredentials, "ns", "credential-a")
                .await
                .expect_err("deleted credential must be gone"),
            AdminError::NotFound
        );
    }

    #[tokio::test]
    async fn audit_records_allow_and_deny_without_secret_material() {
        let context = context().await;
        let (_principal, plaintext) = root_key(&context.admin).await;
        context
            .admin
            .audit_denied(
                "anonymous",
                "upstream.create",
                "upstreams/ns/up-a",
                "invalid_credential",
                "req-deny",
            )
            .await;

        let (events, ..) = context
            .admin
            .list_audit(50, None, None, None, None)
            .await
            .expect("audit");
        assert!(events.iter().any(|event| event["result"] == AUDIT_RESULT_ALLOW));
        let denied = events
            .iter()
            .find(|event| event["result"] == AUDIT_RESULT_DENY)
            .expect("deny event");
        assert_eq!(denied["actor"], "anonymous");
        assert_eq!(denied["action"], "upstream.create");
        assert_eq!(denied["reason"], "invalid_credential");
        assert_eq!(denied["request_id"], "req-deny");
        let serialized = serde_json::to_string(&events).expect("serialize audit");
        assert!(!serialized.contains(&plaintext));
        assert!(!serialized.contains(BOOTSTRAP));

        let (page, _, next) = context
            .admin
            .list_audit(1, None, None, None, None)
            .await
            .expect("paged audit");
        assert_eq!(page.len(), 1);
        assert_eq!(next.as_deref(), Some("1"));
        assert_eq!(
            context
                .admin
                .list_audit(0, None, None, None, None)
                .await
                .expect_err("zero limit must fail")
                .code(),
            "limit"
        );
        assert_eq!(
            context
                .admin
                .list_audit(50, Some("999"), None, None, None)
                .await
                .expect_err("bad cursor must fail")
                .code(),
            "cursor"
        );
    }

    #[test]
    fn admin_key_records_redact_verifiers_in_debug() {
        let key = AdminKey {
            id: "key-id".to_owned(),
            secret_hash: "super-secret-hash".to_owned(),
            name: "test".to_owned(),
            scopes: vec![AdminScope::ResourcesRead],
            status: AdminKeyStatus::Active,
            created_at: "now".to_owned(),
            last_used_at: None,
            expires_at: None,
            revoked_at: None,
            revision: 1,
        };
        let debug = format!("{key:?}");
        assert!(!debug.contains("super-secret-hash"), "{debug}");
        assert!(debug.contains("[REDACTED]"), "{debug}");
    }
    fn stored_admin_state(snapshot: &ResourceSnapshot) -> AdminState {
        let record = snapshot
            .records
            .iter()
            .find(|record| record.key() == admin_state_key(&tenant(), &instance()))
            .expect("admin state record");
        serde_json::from_value(record.payload.clone()).expect("admin state")
    }

    fn audit_count(snapshot: &ResourceSnapshot) -> usize {
        snapshot
            .records
            .iter()
            .filter(|record| record.kind == ADMIN_AUDIT_KIND)
            .count()
    }

    #[tokio::test]
    async fn status_authorization_uses_a_dedicated_path() {
        let context = context().await;
        assert_eq!(context.admin.authorize_status(BOOTSTRAP).await, Ok(()));

        let created = context
            .admin
            .bootstrap(BOOTSTRAP, "req-bootstrap", Some("root".to_owned()), None)
            .await
            .expect("bootstrap");
        assert_eq!(
            context.admin.authorize_status(BOOTSTRAP).await,
            Err(AdminError::Unauthorized),
            "consumed bootstrap credential must not read status"
        );
        assert_eq!(context.admin.authorize_status(&created.plaintext).await, Ok(()));

        let root = context
            .admin
            .authenticate(&created.plaintext)
            .await
            .expect("root principal");
        let reader = context
            .admin
            .create_admin_key(
                &root,
                "req-reader",
                "reader".to_owned(),
                vec![AdminScope::ResourcesRead],
                None,
                None,
            )
            .await
            .expect("reader");
        assert_eq!(context.admin.authorize_status(&reader.plaintext).await, Ok(()));
        assert_eq!(
            context.admin.bootstrap_status(&reader.plaintext).await,
            Err(AdminError::Forbidden {
                required: AdminScope::AdminKeys
            }),
            "status scope must not relax bootstrap authorization"
        );

        let auditor = context
            .admin
            .create_admin_key(
                &root,
                "req-auditor",
                "auditor".to_owned(),
                vec![AdminScope::AuditRead],
                None,
                None,
            )
            .await
            .expect("auditor");
        assert_eq!(
            context.admin.authorize_status(&auditor.plaintext).await,
            Err(AdminError::Forbidden {
                required: AdminScope::ResourcesRead
            })
        );
        assert_eq!(
            context.admin.authorize_status("sk-oai-key_secret").await,
            Err(AdminError::Unauthorized)
        );
    }

    #[tokio::test]
    async fn client_bootstrap_persists_verifier_and_replays_without_mutation() {
        let context = context().await;
        let key_id = "0123456789ABCDEFGHIJ";
        let secret = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ";
        let key_hash = hash_admin_key_parts(key_id, secret);
        let key = BootstrapAdminKey::new(key_id, &key_hash).expect("client key");
        let created = context
            .admin
            .bootstrap_with_client_key(
                BOOTSTRAP,
                "req-client",
                Some("client-admin".to_owned()),
                Some(key.clone()),
                None,
            )
            .await
            .expect("client bootstrap");
        assert!(created.plaintext.is_none());
        assert_eq!(created.metadata["id"], key_id);
        assert_eq!(created.metadata["name"], "client-admin");

        let snapshot = context.store.read_snapshot().await.expect("snapshot");
        let state = stored_admin_state(&snapshot);
        assert!(state.bootstrap.consumed);
        assert_eq!(state.bootstrap.admin_key_id.as_deref(), Some(key_id));
        assert_eq!(state.key(key_id).expect("key").secret_hash, key_hash);
        let revision = snapshot.revision;
        let audits = audit_count(&snapshot);

        let replay = context
            .admin
            .bootstrap_with_client_key(BOOTSTRAP, "req-replay", Some("renamed".to_owned()), Some(key), None)
            .await
            .expect("idempotent replay");
        assert_eq!(replay, created);
        let snapshot = context.store.read_snapshot().await.expect("snapshot");
        assert_eq!(snapshot.revision, revision);
        assert_eq!(audit_count(&snapshot), audits);
        assert_eq!(stored_admin_state(&snapshot).admin_keys.len(), 1);

        let other_id = BootstrapAdminKey::new("JIHGFEDCBA0123456789", key_hash).expect("other id");
        assert_eq!(
            context
                .admin
                .bootstrap_with_client_key(BOOTSTRAP, "req-conflict", None, Some(other_id), None)
                .await,
            Err(AdminError::BootstrapKeyConflict)
        );
        let other_hash = BootstrapAdminKey::new(key_id, "a".repeat(64)).expect("other hash");
        assert_eq!(
            context
                .admin
                .bootstrap_with_client_key(BOOTSTRAP, "req-conflict", None, Some(other_hash), None)
                .await,
            Err(AdminError::BootstrapKeyConflict)
        );
        let snapshot = context.store.read_snapshot().await.expect("snapshot");
        assert_eq!(snapshot.revision, revision);
        assert_eq!(audit_count(&snapshot), audits);
    }

    #[tokio::test]
    async fn client_bootstrap_rejects_malformed_pairs_without_mutation() {
        let context = context().await;
        let before = context.store.read_snapshot().await.expect("snapshot");
        let invalid_id = BootstrapAdminKey::new("short", "a".repeat(64));
        assert!(matches!(invalid_id, Err(AdminError::Invalid { code: "key_id", .. })));
        let invalid_hash = BootstrapAdminKey::new("0123456789ABCDEFGHIJ", "A".repeat(64));
        assert!(matches!(
            invalid_hash,
            Err(AdminError::Invalid { code: "key_hash", .. })
        ));
        let after = context.store.read_snapshot().await.expect("snapshot");
        assert_eq!(before.revision, after.revision);
        assert!(!stored_admin_state(&after).bootstrap.consumed);
    }
    #[tokio::test]
    async fn status_snapshot_reports_failed_hydration_with_last_revision() {
        let store = seeded_store().await;
        let failing = Arc::new(FailingReadStore {
            inner: Arc::clone(&store),
            fail: AtomicBool::new(false),
        });
        let reader: Arc<dyn ResourceStore> = Arc::<FailingReadStore>::clone(&failing);
        let service = Arc::new(ResourceService::new_with_recovery_store(
            config(),
            reader,
            Arc::clone(&store),
        ));
        service.hydrate().await.expect("initial hydrate");
        assert_eq!(service.status().hydration, HydrationState::Ready);

        failing.fail.store(true, Ordering::SeqCst);
        assert!(service.refresh().await.is_err());
        assert_eq!(service.status().hydration, HydrationState::Failed);
        assert_eq!(service.status().revision, Some(1));

        let admin = AdminService::new(Arc::clone(&service), Arc::clone(&store), tenant(), instance());
        let body = admin.status_snapshot().await.expect("status");
        assert_eq!(body["hydration"], "failed");
        assert_eq!(body["ready"], false);
        assert_eq!(body["revision"], 1);
        assert_eq!(body["checks"]["snapshot"], "failed");
    }
}
