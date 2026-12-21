// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! SQLite implementation of the independent resource store.

use std::{collections::BTreeSet, time::Duration};

use async_trait::async_trait;
use praxis_ai_store::{
    PoolConfig, ResourceCommit, ResourceKey, ResourceMutation, ResourceRecord, ResourceSnapshot, ResourceStore,
    ResourceStoreError, ResourceStoreMetadata,
};
use sqlx::{
    AssertSqlSafe, Row as _, SqliteConnection, SqlitePool,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteRow},
};
use tracing::info;

use super::{
    DEFAULT_RESOURCE_TABLE_PREFIX, database_error, revision_from_sql, revision_to_sql,
    schema::{ResourceTables, ensure_schema, read_metadata, read_revision},
};
use crate::{pool::apply_pool_config, sqlite::is_memory_database_url};

/// Production busy timeout for writer/reader lock contention.
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// One validated mutation with its payload serialized before the write transaction.
type PreparedMutation<'a> = (&'a ResourceKey, Option<String>);

/// Read and write pools for a file-backed store, or one shared pool for memory.
enum ResourcePools {
    /// One connection shared by reads and writes for an in-memory database.
    Shared(SqlitePool),
    /// Independent pools so a held snapshot reader cannot starve writers.
    Split {
        /// Pool used by snapshot and revision reads.
        read: SqlitePool,
        /// Pool used by schema changes and mutations.
        write: SqlitePool,
    },
}

impl ResourcePools {
    /// Return the read pool.
    fn read(&self) -> &SqlitePool {
        match self {
            Self::Shared(pool) => pool,
            Self::Split { read, .. } => read,
        }
    }

    /// Return the write pool.
    fn write(&self) -> &SqlitePool {
        match self {
            Self::Shared(pool) => pool,
            Self::Split { write, .. } => write,
        }
    }

    /// Close all pools.
    async fn close(&self) {
        match self {
            Self::Shared(pool) => pool.close().await,
            Self::Split { read, write } => {
                read.close().await;
                write.close().await;
            },
        }
    }
}

/// SQLite-backed independent resource store.
///
/// File-backed stores use WAL mode and separate read and write pools. Write
/// transactions contain only the mutation statements: payload serialization
/// happens before `BEGIN IMMEDIATE`, and snapshot construction happens after
/// the read transaction closes.
pub struct SqliteResourceStore {
    /// Read and write connection pools.
    pools: ResourcePools,
    /// Validated table names.
    tables: ResourceTables,
}

impl SqliteResourceStore {
    /// Open a resource store with the default table prefix.
    ///
    /// # Errors
    ///
    /// Returns [`ResourceStoreError`] if the URL is invalid, the database
    /// cannot be opened, or the schema cannot be created or migrated.
    pub async fn open(database_url: &str) -> Result<Self, ResourceStoreError> {
        Self::new(database_url, DEFAULT_RESOURCE_TABLE_PREFIX, None).await
    }

    /// Open a resource store with a caller-selected table prefix.
    ///
    /// `pool_config` tunes the read pool. The write pool is capped at one
    /// connection because SQLite serializes writers, and uses the same
    /// timeouts. In-memory databases use one shared connection so the read and
    /// write paths observe the same database.
    ///
    /// # Errors
    ///
    /// Returns [`ResourceStoreError`] if the pool configuration or table prefix
    /// is invalid, the database cannot be opened, or the schema cannot be
    /// created or migrated.
    #[expect(
        clippy::too_many_lines,
        clippy::large_stack_frames,
        reason = "constructor wires separate read/write pools and runs schema initialization"
    )]
    pub async fn new(
        database_url: &str,
        table_prefix: &str,
        pool_config: Option<&PoolConfig>,
    ) -> Result<Self, ResourceStoreError> {
        if let Some(config) = pool_config {
            config.validate().map_err(ResourceStoreError::InvalidInput)?;
        }
        let tables = ResourceTables::new(table_prefix)?;
        let options = connection_options(database_url)?;
        let pools = if is_memory_database_url(database_url) {
            let pool = SqlitePoolOptions::new()
                .max_connections(1)
                .min_connections(1)
                .idle_timeout(None)
                .max_lifetime(None)
                .connect_with(options)
                .await
                .map_err(|err| database_error("connect in-memory resource store", err))?;
            ensure_schema(&pool, &tables).await?;
            ResourcePools::Shared(pool)
        } else {
            let write = apply_pool_config(SqlitePoolOptions::new(), pool_config)
                .max_connections(1)
                .min_connections(1)
                .connect_with(options.clone())
                .await
                .map_err(|err| database_error("connect resource write pool", err))?;
            ensure_schema(&write, &tables).await?;
            let read = apply_pool_config(SqlitePoolOptions::new(), pool_config)
                .connect_with(options)
                .await
                .map_err(|err| database_error("connect resource read pool", err))?;
            ResourcePools::Split { read, write }
        };
        info!(
            table_prefix,
            schema_version = praxis_ai_store::RESOURCE_STORE_SCHEMA_VERSION,
            "resource store initialized"
        );
        Ok(Self { pools, tables })
    }

    /// Close the underlying connection pools.
    pub async fn close(&self) {
        self.pools.close().await;
    }

    /// Return the read pool for diagnostics and snapshot-isolation tests.
    #[must_use]
    pub fn read_pool(&self) -> &SqlitePool {
        self.pools.read()
    }

    /// Return the write pool for diagnostics and checkpoint tests.
    #[must_use]
    pub fn write_pool(&self) -> &SqlitePool {
        self.pools.write()
    }

    /// Checkpoint the WAL into the main database and truncate the WAL file.
    ///
    /// # Errors
    ///
    /// Returns [`ResourceStoreError`] if the checkpoint fails or remains busy.
    pub async fn checkpoint(&self) -> Result<(), ResourceStoreError> {
        let row = sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)")
            .fetch_one(self.pools.write())
            .await
            .map_err(|err| database_error("checkpoint resource store", err))?;
        let busy: i64 = row
            .try_get(0)
            .map_err(|err| database_error("read checkpoint busy result", err))?;
        let log_frames: i64 = row
            .try_get(1)
            .map_err(|err| database_error("read checkpoint log result", err))?;
        let checkpointed_frames: i64 = row
            .try_get(2)
            .map_err(|err| database_error("read checkpoint frame result", err))?;
        if busy != 0 {
            return Err(ResourceStoreError::Database(format!(
                "resource checkpoint incomplete: busy={busy}, log_frames={log_frames}, \
                 checkpointed_frames={checkpointed_frames}"
            )));
        }
        Ok(())
    }
}

/// Build SQLite connection options for the production resource-store path.
fn connection_options(database_url: &str) -> Result<SqliteConnectOptions, ResourceStoreError> {
    let options: SqliteConnectOptions = database_url
        .parse()
        .map_err(|err: sqlx::Error| ResourceStoreError::Database(format!("parse resource database url: {err}")))?;
    let options = if is_memory_database_url(database_url) {
        options
    } else {
        options.journal_mode(SqliteJournalMode::Wal).busy_timeout(BUSY_TIMEOUT)
    };
    Ok(options.create_if_missing(true))
}

/// Verify an expected revision against the current revision.
fn check_expected(expected: Option<u64>, actual: u64) -> Result<(), ResourceStoreError> {
    if let Some(expected) = expected
        && expected != actual
    {
        return Err(ResourceStoreError::RevisionConflict { expected, actual });
    }
    Ok(())
}

/// Serialize and validate a mutation batch before opening a write transaction.
fn prepare_mutations(mutations: &[ResourceMutation]) -> Result<Vec<PreparedMutation<'_>>, ResourceStoreError> {
    let mut seen = BTreeSet::new();
    let mut prepared = Vec::with_capacity(mutations.len());
    for mutation in mutations {
        let key = mutation.key();
        key.validate()?;
        if !seen.insert(key) {
            return Err(ResourceStoreError::InvalidInput(format!(
                "duplicate resource key in mutation batch: {}/{}/{}/{}",
                key.tenant, key.kind, key.namespace, key.name
            )));
        }
        let payload = match mutation {
            ResourceMutation::Put { payload, .. } => {
                Some(serde_json::to_string(payload).map_err(|err| ResourceStoreError::Serialization(err.to_string()))?)
            },
            ResourceMutation::Delete { .. } => None,
        };
        prepared.push((key, payload));
    }
    Ok(prepared)
}

/// Read the current revision inside an open transaction.
async fn read_revision_tx(conn: &mut SqliteConnection, tables: &ResourceTables) -> Result<u64, ResourceStoreError> {
    let sql = format!("SELECT revision FROM {} WHERE singleton = 1", tables.state);
    let revision = sqlx::query_scalar::<_, i64>(AssertSqlSafe(sql.as_str()))
        .fetch_optional(conn)
        .await
        .map_err(|err| database_error("read resource revision", err))?;
    match revision {
        Some(revision) => revision_from_sql(revision),
        None => Err(ResourceStoreError::NotInitialized),
    }
}

/// Convert one SQLite row into a storage-level record.
#[expect(clippy::too_many_lines, reason = "linear column decoding with contextual errors")]
fn row_to_record(row: &SqliteRow) -> Result<ResourceRecord, ResourceStoreError> {
    let tenant: String = row
        .try_get("tenant")
        .map_err(|err| database_error("decode resource tenant", err))?;
    let kind: String = row
        .try_get("kind")
        .map_err(|err| database_error("decode resource kind", err))?;
    let namespace: String = row
        .try_get("namespace")
        .map_err(|err| database_error("decode resource namespace", err))?;
    let name: String = row
        .try_get("name")
        .map_err(|err| database_error("decode resource name", err))?;
    let revision = revision_from_sql(
        row.try_get("revision")
            .map_err(|err| database_error("decode resource revision", err))?,
    )?;
    let payload_format: String = row
        .try_get("payload_format")
        .map_err(|err| database_error("decode resource payload format", err))?;
    if payload_format != "json" {
        return Err(ResourceStoreError::Serialization(format!(
            "unsupported payload format '{payload_format}' for {tenant}/{kind}/{namespace}/{name}"
        )));
    }
    let payload: String = row
        .try_get("payload")
        .map_err(|err| database_error("decode resource payload", err))?;
    let payload = serde_json::from_str(&payload).map_err(|err| {
        ResourceStoreError::Serialization(format!(
            "decode resource payload for {tenant}/{kind}/{namespace}/{name}: {err}"
        ))
    })?;
    Ok(ResourceRecord {
        tenant,
        kind,
        namespace,
        name,
        revision,
        payload,
    })
}

#[async_trait]
#[expect(
    clippy::too_many_lines,
    reason = "the SQLite contract implementation is kept together so its transaction boundaries stay visible"
)]
impl ResourceStore for SqliteResourceStore {
    async fn initialize(&self) -> Result<ResourceStoreMetadata, ResourceStoreError> {
        ensure_schema(self.pools.write(), &self.tables).await
    }

    async fn instance_metadata(&self) -> Result<ResourceStoreMetadata, ResourceStoreError> {
        read_metadata(self.pools.read(), &self.tables).await
    }

    async fn current_revision(&self) -> Result<u64, ResourceStoreError> {
        read_revision(self.pools.read(), &self.tables).await
    }

    async fn read_snapshot(&self) -> Result<ResourceSnapshot, ResourceStoreError> {
        let mut tx = self
            .pools
            .read()
            .begin()
            .await
            .map_err(|err| database_error("begin resource snapshot", err))?;
        let revision = read_revision_tx(&mut tx, &self.tables).await?;
        let sql = format!(
            "SELECT tenant, kind, namespace, name, revision, payload_format, payload \
             FROM {} ORDER BY tenant, kind, namespace, name",
            self.tables.records
        );
        let rows = sqlx::query(AssertSqlSafe(sql.as_str()))
            .fetch_all(&mut *tx)
            .await
            .map_err(|err| database_error("read resource snapshot rows", err))?;
        tx.commit()
            .await
            .map_err(|err| database_error("finish resource snapshot", err))?;

        let mut records = Vec::with_capacity(rows.len());
        for row in rows {
            let record = row_to_record(&row)?;
            if record.revision > revision {
                return Err(ResourceStoreError::Database(format!(
                    "resource {}/{}/{}/{} revision {} exceeds store revision {revision}",
                    record.tenant, record.kind, record.namespace, record.name, record.revision
                )));
            }
            records.push(record);
        }
        Ok(ResourceSnapshot { revision, records })
    }

    async fn mutate(
        &self,
        expected_revision: Option<u64>,
        mutations: &[ResourceMutation],
    ) -> Result<ResourceCommit, ResourceStoreError> {
        let prepared = prepare_mutations(mutations)?;
        if prepared.is_empty() {
            let actual = self.current_revision().await?;
            check_expected(expected_revision, actual)?;
            return Ok(ResourceCommit {
                revision: actual,
                mutated: 0,
            });
        }

        let mut tx = self
            .pools
            .write()
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(|err| database_error("begin resource mutation", err))?;
        let actual = read_revision_tx(&mut tx, &self.tables).await?;
        check_expected(expected_revision, actual)?;
        let next_revision = actual
            .checked_add(1)
            .ok_or_else(|| ResourceStoreError::Database("resource revision overflow".to_owned()))?;

        let mut mutated = 0;
        for (key, payload) in &prepared {
            match payload {
                Some(payload) => {
                    upsert_record(&mut tx, &self.tables, key, payload, next_revision).await?;
                    mutated += 1;
                },
                None => {
                    if delete_record(&mut tx, &self.tables, key).await? {
                        mutated += 1;
                    }
                },
            }
        }
        if mutated == 0 {
            tx.rollback()
                .await
                .map_err(|err| database_error("roll back empty resource mutation", err))?;
            return Ok(ResourceCommit {
                revision: actual,
                mutated: 0,
            });
        }
        write_revision(&mut tx, &self.tables, next_revision).await?;
        tx.commit()
            .await
            .map_err(|err| database_error("commit resource mutation", err))?;
        Ok(ResourceCommit {
            revision: next_revision,
            mutated,
        })
    }

    async fn bootstrap(&self, records: &[ResourceRecord]) -> Result<ResourceCommit, ResourceStoreError> {
        if records.is_empty() {
            return Err(ResourceStoreError::InvalidInput(
                "bootstrap requires at least one resource".to_owned(),
            ));
        }
        let mut seen = BTreeSet::new();
        let mut prepared = Vec::with_capacity(records.len());
        for record in records {
            let key = record.key();
            key.validate()?;
            if !seen.insert(key.clone()) {
                return Err(ResourceStoreError::InvalidInput(format!(
                    "duplicate resource key in bootstrap: {}/{}/{}/{}",
                    record.tenant, record.kind, record.namespace, record.name
                )));
            }
            let payload = serde_json::to_string(&record.payload)
                .map_err(|err| ResourceStoreError::Serialization(err.to_string()))?;
            prepared.push((key, payload));
        }

        let mut tx = self
            .pools
            .write()
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(|err| database_error("begin resource bootstrap", err))?;
        let revision = read_revision_tx(&mut tx, &self.tables).await?;
        let count_sql = format!("SELECT COUNT(*) FROM {}", self.tables.records);
        let existing: i64 = sqlx::query_scalar(AssertSqlSafe(count_sql.as_str()))
            .fetch_one(&mut *tx)
            .await
            .map_err(|err| database_error("count bootstrap resource rows", err))?;
        if revision != 0 || existing != 0 {
            return Err(ResourceStoreError::AlreadyInitialized);
        }
        for (key, payload) in &prepared {
            insert_record(&mut tx, &self.tables, key, payload, 1).await?;
        }
        write_revision(&mut tx, &self.tables, 1).await?;
        tx.commit()
            .await
            .map_err(|err| database_error("commit resource bootstrap", err))?;
        Ok(ResourceCommit {
            revision: 1,
            mutated: prepared.len(),
        })
    }
}

/// Insert a record during bootstrap.
async fn insert_record(
    conn: &mut SqliteConnection,
    tables: &ResourceTables,
    key: &ResourceKey,
    payload: &str,
    revision: u64,
) -> Result<(), ResourceStoreError> {
    let sql = format!(
        "INSERT INTO {records} \
         (tenant, kind, namespace, name, revision, payload, payload_format) \
         VALUES (?, ?, ?, ?, ?, ?, 'json')",
        records = tables.records
    );
    sqlx::query(AssertSqlSafe(sql.as_str()))
        .bind(&key.tenant)
        .bind(&key.kind)
        .bind(&key.namespace)
        .bind(&key.name)
        .bind(revision_to_sql(revision)?)
        .bind(payload)
        .execute(conn)
        .await
        .map_err(|err| database_error("insert bootstrap resource", err))?;
    Ok(())
}

/// Upsert one record inside a mutation transaction.
async fn upsert_record(
    conn: &mut SqliteConnection,
    tables: &ResourceTables,
    key: &ResourceKey,
    payload: &str,
    revision: u64,
) -> Result<(), ResourceStoreError> {
    let sql = format!(
        "INSERT INTO {records} \
         (tenant, kind, namespace, name, revision, payload, payload_format) \
         VALUES (?, ?, ?, ?, ?, ?, 'json') \
         ON CONFLICT(tenant, kind, namespace, name) DO UPDATE SET \
             revision = excluded.revision, \
             payload = excluded.payload, \
             payload_format = excluded.payload_format",
        records = tables.records
    );
    sqlx::query(AssertSqlSafe(sql.as_str()))
        .bind(&key.tenant)
        .bind(&key.kind)
        .bind(&key.namespace)
        .bind(&key.name)
        .bind(revision_to_sql(revision)?)
        .bind(payload)
        .execute(conn)
        .await
        .map_err(|err| database_error("upsert resource", err))?;
    Ok(())
}

/// Delete one record inside a mutation transaction.
async fn delete_record(
    conn: &mut SqliteConnection,
    tables: &ResourceTables,
    key: &ResourceKey,
) -> Result<bool, ResourceStoreError> {
    let sql = format!(
        "DELETE FROM {} WHERE tenant = ? AND kind = ? AND namespace = ? AND name = ?",
        tables.records
    );
    let result = sqlx::query(AssertSqlSafe(sql.as_str()))
        .bind(&key.tenant)
        .bind(&key.kind)
        .bind(&key.namespace)
        .bind(&key.name)
        .execute(conn)
        .await
        .map_err(|err| database_error("delete resource", err))?;
    Ok(result.rows_affected() > 0)
}

/// Store the new revision inside a mutation transaction.
async fn write_revision(
    conn: &mut SqliteConnection,
    tables: &ResourceTables,
    revision: u64,
) -> Result<(), ResourceStoreError> {
    let sql = format!("UPDATE {} SET revision = ? WHERE singleton = 1", tables.state);
    let result = sqlx::query(AssertSqlSafe(sql.as_str()))
        .bind(revision_to_sql(revision)?)
        .execute(conn)
        .await
        .map_err(|err| database_error("advance resource revision", err))?;
    if result.rows_affected() == 0 {
        return Err(ResourceStoreError::NotInitialized);
    }
    Ok(())
}
