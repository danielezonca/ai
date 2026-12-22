// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! AI-owned resource bootstrap and serving-runtime publication.
//!
//! The seed path parses the canonical gateway resource contract, resolves
//! API-key source references into `MaaS`-compatible verifiers, and imports the
//! resulting graph into the independent resource store. The serving path opens
//! an already-initialized store, adapts a consistent snapshot, and publishes
//! immutable revisions to readers. Neither path depends on the response-store
//! registry, the store reaper, or the configuration watcher.

pub mod seed;

#[cfg(feature = "store-sqlite")]
pub mod init;
#[cfg(feature = "store-sqlite")]
pub mod publisher;
#[cfg(feature = "store-sqlite")]
pub mod records;
#[cfg(feature = "store-sqlite")]
pub mod service;

#[cfg(feature = "store-sqlite")]
pub use init::{
    ADMIN_BOOTSTRAP_ENV, BootstrapCredentialError, InitError, MAX_BOOTSTRAP_CREDENTIAL_BYTES, ResourceInitConfig,
    ResourceInitReport, initialize_resources, initialize_resources_from_path,
    initialize_resources_with_bootstrap_reader,
};
#[cfg(feature = "store-sqlite")]
pub use publisher::{HydrationState, PublishStatus, PublishedSnapshot, ResourceServiceStatus, SnapshotPublisher};
#[cfg(feature = "store-sqlite")]
pub use records::{
    ADMIN_AUDIT_KIND, ADMIN_STATE_KIND, INSTANCE_METADATA_KIND, InstanceMetadata, RECORD_NAMESPACE, RESOURCE_SET_KIND,
    RecordLocator, ResourceRecordError, admin_audit_key, admin_state_key, bootstrap_records, instance_metadata_key,
    instance_metadata_record, resource_set_from_payload, resource_set_key, resource_set_payload, resource_set_record,
};
pub use seed::{
    ApiKeyResolutionError, ApiKeySourceError, MAX_API_KEY_SECRET_BYTES, MAX_RESOURCE_SEED_BYTES, PreparedResourceSeed,
    SeedError, load_resource_seed, parse_resource_seed, parse_resource_seed_bytes, prepare_resource_seed,
    prepare_resource_seed_bytes, read_resource_seed, resolve_api_key_source, resolve_api_key_sources,
};
#[cfg(feature = "store-sqlite")]
pub use service::{ResourceMutationOutcome, ResourceService, ResourceServiceConfig, ResourceServiceError};
