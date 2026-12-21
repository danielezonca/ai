// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Schema creation and additive migrations for the resource store.

use praxis_ai_store::{RESOURCE_STORE_SCHEMA_VERSION, ResourceStoreError, ResourceStoreMetadata};
use sqlx::{AssertSqlSafe, SqliteConnection, SqlitePool};

use super::{database_error, revision_from_sql, revision_to_sql};

/// Schema version written by the additive migration path.
const RESOURCE_SCHEMA_V1: i64 = 1;

/// Suffix for the records table.
const RECORDS_SUFFIX: &str = "_records";
/// Suffix for the singleton revision state table.
const STATE_SUFFIX: &str = "_state";
/// Suffix for the schema-version table.
const VERSION_SUFFIX: &str = "_schema_version";
/// Suffix for the revision index.
const REVISION_INDEX_SUFFIX: &str = "_revision";

/// Validated table names for one resource-store instance.
pub(crate) struct ResourceTables {
    /// Resource records table.
    pub(crate) records: String,
    /// Singleton revision state table.
    pub(crate) state: String,
    /// Schema-version table.
    pub(crate) schema_version: String,
    /// Index over record revisions.
    revision_index: String,
}

impl ResourceTables {
    /// Derive and validate all SQL object names from a caller-supplied prefix.
    pub(crate) fn new(prefix: &str) -> Result<Self, ResourceStoreError> {
        let tables = Self {
            records: format!("{prefix}{RECORDS_SUFFIX}"),
            state: format!("{prefix}{STATE_SUFFIX}"),
            schema_version: format!("{prefix}{VERSION_SUFFIX}"),
            revision_index: format!("idx_{prefix}{RECORDS_SUFFIX}{REVISION_INDEX_SUFFIX}"),
        };
        for name in [
            prefix,
            &tables.records,
            &tables.state,
            &tables.schema_version,
            &tables.revision_index,
        ] {
            praxis_ai_store::validate_table_identifier(name)
                .map_err(|err| ResourceStoreError::InvalidInput(err.to_string()))?;
        }
        Ok(tables)
    }
}

/// Create or migrate the resource schema, returning current metadata.
///
/// The schema lives in tables derived from an independent prefix. Version 1
/// had only the records and schema-version tables; version 2 adds the
/// singleton revision state, the `payload_format` column, and the revision
/// index. Version 1 rows are preserved in place.
#[expect(clippy::too_many_lines, reason = "linear schema-version dispatch")]
pub(crate) async fn ensure_schema(
    pool: &SqlitePool,
    tables: &ResourceTables,
) -> Result<ResourceStoreMetadata, ResourceStoreError> {
    let mut tx = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|err| database_error("begin resource schema transaction", err))?;

    let records_existed = table_exists(&mut tx, &tables.records).await?;
    let version_existed = table_exists(&mut tx, &tables.schema_version).await?;
    let version = if version_existed {
        read_schema_version(&mut tx, tables).await?
    } else {
        None
    };

    if version.is_none() && records_existed {
        return Err(ResourceStoreError::Database(format!(
            "resource table '{}' exists without a schema version; explicit migration required",
            tables.records
        )));
    }

    match version {
        None => create_current_schema(&mut tx, tables).await?,
        Some(RESOURCE_SCHEMA_V1) => migrate_v1_to_current(&mut tx, tables).await?,
        Some(version) if version == i64::from(RESOURCE_STORE_SCHEMA_VERSION) => {
            ensure_current_objects(&mut tx, tables).await?;
        },
        Some(version) => {
            return Err(ResourceStoreError::Database(format!(
                "unsupported resource schema version {version} in '{}'; expected {}",
                tables.schema_version, RESOURCE_STORE_SCHEMA_VERSION
            )));
        },
    }

    let metadata = read_metadata_tx(&mut tx, tables).await?;
    tx.commit()
        .await
        .map_err(|err| database_error("commit resource schema transaction", err))?;
    Ok(metadata)
}

/// Read metadata for an already initialized store.
pub(crate) async fn read_metadata(
    pool: &SqlitePool,
    tables: &ResourceTables,
) -> Result<ResourceStoreMetadata, ResourceStoreError> {
    let mut conn = pool
        .acquire()
        .await
        .map_err(|err| database_error("acquire resource metadata connection", err))?;
    read_metadata_tx(&mut conn, tables).await
}

/// Read the current revision for an initialized store.
pub(crate) async fn read_revision(pool: &SqlitePool, tables: &ResourceTables) -> Result<u64, ResourceStoreError> {
    let sql = format!("SELECT revision FROM {} WHERE singleton = 1", tables.state);
    let revision = sqlx::query_scalar::<_, i64>(AssertSqlSafe(sql.as_str()))
        .fetch_optional(pool)
        .await
        .map_err(|err| database_error("read resource revision", err))?;
    match revision {
        Some(revision) => revision_from_sql(revision),
        None => Err(ResourceStoreError::NotInitialized),
    }
}

/// Read metadata inside a transaction or connection.
async fn read_metadata_tx(
    conn: &mut SqliteConnection,
    tables: &ResourceTables,
) -> Result<ResourceStoreMetadata, ResourceStoreError> {
    let version_sql = format!("SELECT version FROM {} LIMIT 1", tables.schema_version);
    let version = sqlx::query_scalar::<_, i64>(AssertSqlSafe(version_sql.as_str()))
        .fetch_optional(&mut *conn)
        .await
        .map_err(|err| database_error("read resource schema version", err))?;
    let Some(version) = version else {
        return Err(ResourceStoreError::NotInitialized);
    };
    let state_sql = format!("SELECT revision FROM {} WHERE singleton = 1", tables.state);
    let revision = sqlx::query_scalar::<_, i64>(AssertSqlSafe(state_sql.as_str()))
        .fetch_optional(&mut *conn)
        .await
        .map_err(|err| database_error("read resource metadata revision", err))?;
    let Some(revision) = revision else {
        return Err(ResourceStoreError::NotInitialized);
    };
    Ok(ResourceStoreMetadata {
        schema_version: u32::try_from(version)
            .map_err(|_err| ResourceStoreError::Database(format!("resource schema version out of range: {version}")))?,
        revision: revision_from_sql(revision)?,
    })
}

/// Check whether a table exists in the SQLite schema.
async fn table_exists(conn: &mut SqliteConnection, table: &str) -> Result<bool, ResourceStoreError> {
    let exists = sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?")
        .bind(table)
        .fetch_one(conn)
        .await
        .map_err(|err| database_error("inspect resource schema", err))?;
    Ok(exists > 0)
}

/// Read the stored schema version, if the table has a row.
async fn read_schema_version(
    conn: &mut SqliteConnection,
    tables: &ResourceTables,
) -> Result<Option<i64>, ResourceStoreError> {
    let sql = format!("SELECT version FROM {} LIMIT 1", tables.schema_version);
    sqlx::query_scalar::<_, i64>(AssertSqlSafe(sql.as_str()))
        .fetch_optional(conn)
        .await
        .map_err(|err| database_error("read resource schema version", err))
}

/// Create the current schema for a fresh database.
async fn create_current_schema(conn: &mut SqliteConnection, tables: &ResourceTables) -> Result<(), ResourceStoreError> {
    create_records_table(conn, tables).await?;
    create_state_table(conn, tables).await?;
    create_version_table(conn, tables).await?;
    create_revision_index(conn, tables).await?;
    set_schema_version(conn, tables).await?;
    let revision = revision_to_sql(0)?;
    let sql = format!(
        "INSERT INTO {} (singleton, revision) VALUES (1, ?) ON CONFLICT(singleton) DO NOTHING",
        tables.state
    );
    sqlx::query(AssertSqlSafe(sql.as_str()))
        .bind(revision)
        .execute(conn)
        .await
        .map_err(|err| database_error("initialize resource revision", err))?;
    Ok(())
}

/// Ensure every current object exists without resetting an established revision.
async fn ensure_current_objects(
    conn: &mut SqliteConnection,
    tables: &ResourceTables,
) -> Result<(), ResourceStoreError> {
    create_records_table(conn, tables).await?;
    create_state_table(conn, tables).await?;
    create_revision_index(conn, tables).await?;
    let sql = format!(
        "INSERT INTO {state} (singleton, revision) \
         VALUES (1, COALESCE((SELECT MAX(revision) FROM {records}), 0)) \
         ON CONFLICT(singleton) DO NOTHING",
        state = tables.state,
        records = tables.records
    );
    sqlx::query(AssertSqlSafe(sql.as_str()))
        .execute(conn)
        .await
        .map_err(|err| database_error("ensure resource revision state", err))?;
    Ok(())
}

/// Migrate the version-1 schema additively, preserving every record row.
async fn migrate_v1_to_current(conn: &mut SqliteConnection, tables: &ResourceTables) -> Result<(), ResourceStoreError> {
    create_records_table(conn, tables).await?;
    if !column_exists(conn, &tables.records, "payload_format").await? {
        let sql = format!(
            "ALTER TABLE {} ADD COLUMN payload_format TEXT NOT NULL DEFAULT 'json'",
            tables.records
        );
        sqlx::query(AssertSqlSafe(sql.as_str()))
            .execute(&mut *conn)
            .await
            .map_err(|err| database_error("add resource payload_format column", err))?;
    }
    create_state_table(conn, tables).await?;
    create_revision_index(conn, tables).await?;

    let sql = format!(
        "INSERT INTO {state} (singleton, revision) \
         VALUES (1, COALESCE((SELECT MAX(revision) FROM {records}), 0)) \
         ON CONFLICT(singleton) DO UPDATE SET revision = MAX({state}.revision, excluded.revision)",
        state = tables.state,
        records = tables.records
    );
    sqlx::query(AssertSqlSafe(sql.as_str()))
        .execute(&mut *conn)
        .await
        .map_err(|err| database_error("initialize migrated resource revision", err))?;
    set_schema_version(conn, tables).await
}

/// Create the records table if it does not exist.
async fn create_records_table(conn: &mut SqliteConnection, tables: &ResourceTables) -> Result<(), ResourceStoreError> {
    let sql = format!(
        "CREATE TABLE IF NOT EXISTS {records} (\
             tenant TEXT NOT NULL,\
             kind TEXT NOT NULL,\
             namespace TEXT NOT NULL,\
             name TEXT NOT NULL,\
             revision INTEGER NOT NULL CHECK (revision >= 0),\
             payload TEXT NOT NULL,\
             payload_format TEXT NOT NULL DEFAULT 'json',\
             PRIMARY KEY (tenant, kind, namespace, name)\
         ) WITHOUT ROWID",
        records = tables.records
    );
    sqlx::query(AssertSqlSafe(sql.as_str()))
        .execute(conn)
        .await
        .map_err(|err| database_error("create resource records table", err))?;
    Ok(())
}

/// Create the singleton state table if it does not exist.
async fn create_state_table(conn: &mut SqliteConnection, tables: &ResourceTables) -> Result<(), ResourceStoreError> {
    let sql = format!(
        "CREATE TABLE IF NOT EXISTS {state} (\
             singleton INTEGER PRIMARY KEY CHECK (singleton = 1),\
             revision INTEGER NOT NULL CHECK (revision >= 0)\
         )",
        state = tables.state
    );
    sqlx::query(AssertSqlSafe(sql.as_str()))
        .execute(conn)
        .await
        .map_err(|err| database_error("create resource state table", err))?;
    Ok(())
}

/// Create the schema-version table if it does not exist.
async fn create_version_table(conn: &mut SqliteConnection, tables: &ResourceTables) -> Result<(), ResourceStoreError> {
    let sql = format!(
        "CREATE TABLE IF NOT EXISTS {} (version INTEGER NOT NULL)",
        tables.schema_version
    );
    sqlx::query(AssertSqlSafe(sql.as_str()))
        .execute(conn)
        .await
        .map_err(|err| database_error("create resource schema-version table", err))?;
    Ok(())
}

/// Create the revision index if it does not exist.
async fn create_revision_index(conn: &mut SqliteConnection, tables: &ResourceTables) -> Result<(), ResourceStoreError> {
    let sql = format!(
        "CREATE INDEX IF NOT EXISTS {index} ON {records}(revision)",
        index = tables.revision_index,
        records = tables.records
    );
    sqlx::query(AssertSqlSafe(sql.as_str()))
        .execute(conn)
        .await
        .map_err(|err| database_error("create resource revision index", err))?;
    Ok(())
}

/// Replace the version table contents with the current schema version.
async fn set_schema_version(conn: &mut SqliteConnection, tables: &ResourceTables) -> Result<(), ResourceStoreError> {
    let delete = format!("DELETE FROM {}", tables.schema_version);
    sqlx::query(AssertSqlSafe(delete.as_str()))
        .execute(&mut *conn)
        .await
        .map_err(|err| database_error("clear resource schema version", err))?;
    let insert = format!("INSERT INTO {} (version) VALUES (?)", tables.schema_version);
    sqlx::query(AssertSqlSafe(insert.as_str()))
        .bind(i64::from(RESOURCE_STORE_SCHEMA_VERSION))
        .execute(conn)
        .await
        .map_err(|err| database_error("write resource schema version", err))?;
    Ok(())
}

/// Check whether a column exists on a table.
async fn column_exists(conn: &mut SqliteConnection, table: &str, column: &str) -> Result<bool, ResourceStoreError> {
    let count = sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM pragma_table_info(?) WHERE name = ?")
        .bind(table)
        .bind(column)
        .fetch_one(conn)
        .await
        .map_err(|err| database_error("inspect resource table columns", err))?;
    Ok(count > 0)
}
