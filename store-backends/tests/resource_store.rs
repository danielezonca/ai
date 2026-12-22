// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Integration tests for the independent SQLite resource store.

#![cfg(feature = "sqlite")]

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[expect(clippy::too_many_lines, reason = "integration scenarios are linear")]
#[allow(clippy::unwrap_used, clippy::expect_used, reason = "tests")]
mod tests {
    use std::time::{Duration, Instant};

    use praxis_ai_store::{
        PoolConfig, ResourceCommit, ResourceKey, ResourceMutation, ResourceRecord, ResourceSnapshot,
        ResourceStore as _, ResourceStoreError,
    };
    use praxis_ai_store_backends::SqliteResourceStore;
    use serde_json::json;

    /// Table prefix used by the tests.
    const TEST_PREFIX: &str = "test_resources";

    /// Build a database URL for a file inside a temporary directory.
    fn database_url(directory: &tempfile::TempDir, name: &str) -> String {
        format!("sqlite://{}?mode=rwc", directory.path().join(name).display())
    }

    /// Build a resource key.
    fn key(tenant: &str, kind: &str, namespace: &str, name: &str) -> ResourceKey {
        ResourceKey::new(tenant, kind, namespace, name)
    }

    /// Build a storage record.
    fn record(tenant: &str, kind: &str, namespace: &str, name: &str, payload: serde_json::Value) -> ResourceRecord {
        ResourceRecord::new(key(tenant, kind, namespace, name), 0, payload)
    }

    /// Build an upsert mutation.
    fn put(key: ResourceKey, payload: serde_json::Value) -> ResourceMutation {
        ResourceMutation::put(key, payload)
    }

    #[tokio::test]
    async fn sqlite_crud_revisions_and_key_uniqueness() -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let store = SqliteResourceStore::new(&database_url(&directory, "crud.db"), TEST_PREFIX, None).await?;

        let metadata = store.instance_metadata().await?;
        assert_eq!(metadata.schema_version, 2);
        assert_eq!(metadata.revision, 0);
        assert_eq!(store.current_revision().await?, 0);
        assert_eq!(
            store.read_snapshot().await?,
            ResourceSnapshot {
                revision: 0,
                records: Vec::new()
            }
        );

        let base = key("tenant-a", "config", "ns", "main");
        let commit = store.mutate(None, &[put(base.clone(), json!({"version": 1}))]).await?;
        assert_eq!(
            commit,
            ResourceCommit {
                revision: 1,
                mutated: 1
            }
        );

        let other_keys = [
            key("tenant-b", "config", "ns", "main"),
            key("tenant-a", "other", "ns", "main"),
            key("tenant-a", "config", "other", "main"),
        ];
        let mutations: Vec<ResourceMutation> = other_keys
            .iter()
            .cloned()
            .map(|key| put(key, json!({"scope": "other"})))
            .collect();
        let commit = store.mutate(Some(1), &mutations).await?;
        assert_eq!(commit.revision, 2);
        assert_eq!(store.read_snapshot().await?.records.len(), 4);

        let commit = store
            .mutate(Some(2), &[put(base.clone(), json!({"version": 2}))])
            .await?;
        assert_eq!(
            commit,
            ResourceCommit {
                revision: 3,
                mutated: 1
            }
        );
        let snapshot = store.read_snapshot().await?;
        assert_eq!(snapshot.revision, 3);
        assert_eq!(snapshot.records.len(), 4, "an exact key updates one row");
        let stored = snapshot
            .records
            .iter()
            .find(|record| {
                record.tenant == "tenant-a"
                    && record.kind == "config"
                    && record.namespace == "ns"
                    && record.name == "main"
            })
            .ok_or("updated record missing")?;
        assert_eq!(stored.revision, 3);
        assert_eq!(stored.payload, json!({"version": 2}));

        let commit = store.mutate(None, &[ResourceMutation::delete(base)]).await?;
        assert_eq!(
            commit,
            ResourceCommit {
                revision: 4,
                mutated: 1
            }
        );
        assert_eq!(store.read_snapshot().await?.records.len(), 3);

        let commit = store
            .mutate(
                None,
                &[ResourceMutation::delete(key("tenant-a", "config", "ns", "absent"))],
            )
            .await?;
        assert_eq!(
            commit,
            ResourceCommit {
                revision: 4,
                mutated: 0
            },
            "deleting an absent key does not advance the revision"
        );

        let err = store
            .mutate(
                Some(3),
                &[put(key("tenant-a", "config", "ns", "main"), json!({"stale": true}))],
            )
            .await
            .expect_err("stale expected revision must fail");
        assert_eq!(err, ResourceStoreError::RevisionConflict { expected: 3, actual: 4 });
        assert_eq!(store.current_revision().await?, 4);
        store.close().await;
        Ok(())
    }

    #[tokio::test]
    async fn sqlite_bootstrap_is_atomic_and_unique() -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let store = SqliteResourceStore::new(&database_url(&directory, "bootstrap.db"), TEST_PREFIX, None).await?;
        let duplicate = record("tenant-a", "config", "ns", "main", json!({"seed": 1}));
        let err = store
            .bootstrap(&[duplicate.clone(), duplicate])
            .await
            .expect_err("duplicate bootstrap keys must fail");
        assert!(matches!(err, ResourceStoreError::InvalidInput(_)));
        assert_eq!(store.current_revision().await?, 0);
        assert!(store.read_snapshot().await?.records.is_empty());

        let commit = store
            .bootstrap(&[
                record("tenant-a", "config", "ns", "main", json!({"seed": 1})),
                record("tenant-b", "config", "ns", "main", json!({"seed": 2})),
            ])
            .await?;
        assert_eq!(
            commit,
            ResourceCommit {
                revision: 1,
                mutated: 2
            }
        );
        let snapshot = store.read_snapshot().await?;
        assert_eq!(snapshot.revision, 1);
        assert_eq!(snapshot.records.len(), 2);
        assert!(
            snapshot.records.iter().all(|record| record.revision == 1),
            "bootstrap assigns one revision to every record"
        );

        let err = store
            .bootstrap(&[record("tenant-c", "config", "ns", "main", json!({}))])
            .await
            .expect_err("a second bootstrap must fail");
        assert_eq!(err, ResourceStoreError::AlreadyInitialized);
        assert_eq!(store.read_snapshot().await?.records.len(), 2);
        store.close().await;
        Ok(())
    }

    #[tokio::test]
    async fn sqlite_additive_migration_preserves_v1_rows() -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let url = database_url(&directory, "migrate.db");
        let pool = sqlx::SqlitePool::connect(&url).await?;
        sqlx::query(
            "CREATE TABLE test_resources_records (\
             tenant TEXT NOT NULL,\
             kind TEXT NOT NULL,\
             namespace TEXT NOT NULL,\
             name TEXT NOT NULL,\
             revision INTEGER NOT NULL,\
             payload TEXT NOT NULL,\
             PRIMARY KEY (tenant, kind, namespace, name)\
         ) WITHOUT ROWID",
        )
        .execute(&pool)
        .await?;
        sqlx::query("CREATE TABLE test_resources_schema_version (version INTEGER NOT NULL)")
            .execute(&pool)
            .await?;
        sqlx::query("INSERT INTO test_resources_schema_version (version) VALUES (1)")
            .execute(&pool)
            .await?;
        sqlx::query(
            "INSERT INTO test_resources_records \
         (tenant, kind, namespace, name, revision, payload) VALUES \
         ('tenant-a', 'legacy', 'ns', 'first', 3, '{\"legacy\":1}'),\
         ('tenant-b', 'legacy', 'ns', 'second', 7, '{\"legacy\":2}')",
        )
        .execute(&pool)
        .await?;
        pool.close().await;

        let store = SqliteResourceStore::new(&url, TEST_PREFIX, None).await?;
        let metadata = store.instance_metadata().await?;
        assert_eq!(metadata.schema_version, 2);
        assert_eq!(metadata.revision, 7, "migration resumes at the highest stored revision");
        let snapshot = store.read_snapshot().await?;
        assert_eq!(snapshot.revision, 7);
        assert_eq!(snapshot.records.len(), 2);
        let first = snapshot.records.first().ok_or("first legacy row missing")?;
        assert_eq!(first.revision, 3);
        assert_eq!(first.payload, json!({"legacy": 1}));
        let second = snapshot.records.get(1).ok_or("second legacy row missing")?;
        assert_eq!(second.revision, 7);
        assert_eq!(second.payload, json!({"legacy": 2}));

        let columns: Vec<String> = sqlx::query_scalar("SELECT name FROM pragma_table_info(?) ORDER BY cid")
            .bind("test_resources_records")
            .fetch_all(store.read_pool())
            .await?;
        assert!(
            columns.iter().any(|column| column == "payload_format"),
            "migration must add the payload_format column"
        );
        let formats: Vec<String> =
            sqlx::query_scalar("SELECT payload_format FROM test_resources_records ORDER BY tenant")
                .fetch_all(store.read_pool())
                .await?;
        assert_eq!(formats, vec!["json".to_owned(), "json".to_owned()]);
        let version: i64 = sqlx::query_scalar("SELECT version FROM test_resources_schema_version LIMIT 1")
            .fetch_one(store.read_pool())
            .await?;
        assert_eq!(version, 2);

        let commit = store
            .mutate(
                None,
                &[put(key("tenant-a", "legacy", "ns", "third"), json!({"new": true}))],
            )
            .await?;
        assert_eq!(commit.revision, 8);
        store.close().await;
        Ok(())
    }

    #[tokio::test]
    async fn sqlite_restart_persistence_resumes_revision() -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let url = database_url(&directory, "restart.db");
        let store = SqliteResourceStore::new(&url, TEST_PREFIX, None).await?;
        store
            .bootstrap(&[
                record("tenant-a", "config", "ns", "one", json!({"value": 1})),
                record("tenant-a", "config", "ns", "two", json!({"value": 2})),
            ])
            .await?;
        let commit = store
            .mutate(
                Some(1),
                &[put(key("tenant-a", "config", "ns", "one"), json!({"value": 10}))],
            )
            .await?;
        assert_eq!(commit.revision, 2);
        store.close().await;

        let reopened = SqliteResourceStore::new(&url, TEST_PREFIX, None).await?;
        assert_eq!(reopened.current_revision().await?, 2);
        let snapshot = reopened.read_snapshot().await?;
        assert_eq!(snapshot.revision, 2);
        assert_eq!(snapshot.records.len(), 2);
        let stored = snapshot.records.first().ok_or("first record missing")?;
        assert_eq!(stored.payload, json!({"value": 10}));
        assert_eq!(stored.revision, 2);
        let commit = reopened
            .mutate(
                Some(2),
                &[put(key("tenant-a", "config", "ns", "three"), json!({"value": 3}))],
            )
            .await?;
        assert_eq!(commit.revision, 3);
        reopened.close().await;
        Ok(())
    }

    #[tokio::test]
    async fn sqlite_b15_default_production_config_hung_reader_does_not_block_recovery()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let store = SqliteResourceStore::new(&database_url(&directory, "b15-default.db"), TEST_PREFIX, None).await?;
        assert_hung_reader_does_not_block_recovery(&store).await?;
        store.close().await;
        Ok(())
    }

    #[tokio::test]
    async fn sqlite_b15_single_read_connection_hung_reader_does_not_block_recovery()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let pool = PoolConfig {
            max_connections: Some(1),
            min_connections: Some(1),
            idle_timeout_secs: Some(0),
            acquire_timeout_secs: Some(1),
        };
        let store =
            SqliteResourceStore::new(&database_url(&directory, "b15-single.db"), TEST_PREFIX, Some(&pool)).await?;
        assert_hung_reader_does_not_block_recovery(&store).await?;
        store.close().await;
        Ok(())
    }

    /// Hold a read transaction on the production read pool while the recovery
    /// writer must commit on the independent write pool.
    async fn assert_hung_reader_does_not_block_recovery(
        store: &SqliteResourceStore,
    ) -> Result<(), Box<dyn std::error::Error>> {
        store
            .bootstrap(&[record("tenant-a", "config", "ns", "root", json!({"version": 1}))])
            .await?;
        assert!(
            !std::ptr::eq(store.read_pool(), store.write_pool()),
            "file-backed stores must use independent read and write pools"
        );

        let mut reader = store.read_pool().acquire().await?;
        let mode: String = sqlx::query_scalar("PRAGMA journal_mode")
            .fetch_one(&mut *reader)
            .await?;
        assert_eq!(mode.to_ascii_lowercase(), "wal");
        sqlx::query("BEGIN").execute(&mut *reader).await?;
        let observed: i64 = sqlx::query_scalar("SELECT revision FROM test_resources_state WHERE singleton = 1")
            .fetch_one(&mut *reader)
            .await?;
        assert_eq!(observed, 1, "the reader establishes its snapshot");

        let started = Instant::now();
        let commit = tokio::time::timeout(
            Duration::from_secs(5),
            store.mutate(
                Some(1),
                &[put(
                    key("tenant-a", "recovery", "ns", "writer"),
                    json!({"recovered": true}),
                )],
            ),
        )
        .await
        .map_err(|err| format!("recovery writer timed out behind hung snapshot reader: {err}"))??;
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "recovery writer must commit within the bounded wait"
        );
        assert_eq!(commit.revision, 2);

        let observed_after: i64 = sqlx::query_scalar("SELECT revision FROM test_resources_state WHERE singleton = 1")
            .fetch_one(&mut *reader)
            .await?;
        assert_eq!(observed_after, 1, "the held reader retains its original snapshot");
        sqlx::query("ROLLBACK").execute(&mut *reader).await?;
        drop(reader);

        let snapshot = store.read_snapshot().await?;
        assert_eq!(snapshot.revision, 2);
        assert!(
            snapshot
                .records
                .iter()
                .any(|record| record.kind == "recovery" && record.payload == json!({"recovered": true})),
            "the recovery commit is visible after the reader releases"
        );
        Ok(())
    }

    #[tokio::test]
    async fn sqlite_restore_from_checkpointed_file_copy_resumes() -> Result<(), Box<dyn std::error::Error>> {
        let source_dir = tempfile::tempdir()?;
        let restore_dir = tempfile::tempdir()?;
        let source_path = source_dir.path().join("restore.db");
        let source_url = format!("sqlite://{}?mode=rwc", source_path.display());
        let store = SqliteResourceStore::new(&source_url, TEST_PREFIX, None).await?;
        store
            .bootstrap(&[
                record("tenant-a", "config", "ns", "one", json!({"value": 1})),
                record("tenant-a", "config", "ns", "two", json!({"value": 2})),
            ])
            .await?;
        store
            .mutate(
                Some(1),
                &[put(key("tenant-a", "config", "ns", "two"), json!({"value": 20}))],
            )
            .await?;
        let expected_snapshot = store.read_snapshot().await?;
        store.checkpoint().await?;

        for suffix in ["", "-wal", "-shm"] {
            let source = std::path::PathBuf::from(format!("{}{suffix}", source_path.display()));
            if source.exists() {
                let destination = restore_dir.path().join(format!("restore.db{suffix}"));
                std::fs::copy(&source, &destination)?;
            }
        }

        let restored_url = format!("sqlite://{}?mode=rwc", restore_dir.path().join("restore.db").display());
        let restored = SqliteResourceStore::new(&restored_url, TEST_PREFIX, None).await?;
        assert_eq!(restored.current_revision().await?, 2);
        assert_eq!(restored.read_snapshot().await?, expected_snapshot);
        let commit = restored
            .mutate(
                Some(2),
                &[put(key("tenant-a", "config", "ns", "three"), json!({"value": 3}))],
            )
            .await?;
        assert_eq!(commit.revision, 3);
        assert_eq!(restored.current_revision().await?, 3);
        assert_eq!(restored.read_snapshot().await?.records.len(), 3);

        restored.close().await;
        store.close().await;
        Ok(())
    }
}
