// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Independent SQLite resource store.
//!
//! This module implements the storage-level
//! [`ResourceStore`](praxis_ai_store::ResourceStore) contract without
//! depending on the Responses/Conversations schema or API resource types.

mod schema;
mod sqlite;

pub use sqlite::SqliteResourceStore;

/// Default table-name prefix for the resource store.
pub const DEFAULT_RESOURCE_TABLE_PREFIX: &str = "praxis_resource_store";

/// Convert a revision read from SQLite into the contract's unsigned form.
pub(crate) fn revision_from_sql(value: i64) -> Result<u64, praxis_ai_store::ResourceStoreError> {
    u64::try_from(value).map_err(|_err| {
        praxis_ai_store::ResourceStoreError::Database(format!("negative resource revision in database: {value}"))
    })
}

/// Convert a contract revision into SQLite's signed integer.
pub(crate) fn revision_to_sql(value: u64) -> Result<i64, praxis_ai_store::ResourceStoreError> {
    i64::try_from(value).map_err(|_err| {
        praxis_ai_store::ResourceStoreError::Database(format!("resource revision exceeds SQLite INTEGER: {value}"))
    })
}

/// Build a database error with operation context.
pub(crate) fn database_error(context: &str, error: impl std::fmt::Display) -> praxis_ai_store::ResourceStoreError {
    praxis_ai_store::ResourceStoreError::Database(format!("{context}: {error}"))
}
