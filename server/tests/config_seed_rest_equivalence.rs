// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Config-seed versus admin-REST equivalence on two real gateway instances.
//!
//! Each instance uses the same tenant but a distinct instance identity and an
//! independent SQLite store. The first is initialized from a complete seed;
//! the second starts empty and receives the same graph through admin REST. The
//! exported comparison includes only tenant-visible resource collections.
//!
//! Intentionally ignored metadata:
//! - serving instance identity, admin state, bootstrap records, audit records, and instance metadata;
//! - store revisions and per-resource optimistic revisions;
//! - API-key `created_at` and `last_used_at` timestamps;
//! - API-key verifiers/source material and all plaintext credentials.

#![cfg(feature = "store-sqlite")]
#![allow(
    clippy::indexing_slicing,
    clippy::missing_assert_message,
    clippy::too_many_lines,
    clippy::unwrap_used,
    reason = "end-to-end acceptance favors direct assertions"
)]

mod support;

use std::{fs, path::Path};

use serde_json::{Value, json};
use support::{
    TestResult, admin_json, bootstrap_admin, export_resource_graph, free_port, graph_text, run_init, sqlite_url,
    start_gateway, wait_for_admin_key, wait_for_bootstrap, wait_for_core_marker, write_core_config,
};

/// Build the complete seed graph used by the config-seed instance.
fn seed_text(upstream_port: u16, upstream_token: &Path, api_key: &Path) -> String {
    format!(
        r#"tenant_id: tenant-a
instance_id: gateway-seed
upstreams:
  - id: ns/local
    tenant_id: tenant-a
    endpoint:
      host: 127.0.0.1
      port: {upstream_port}
    credential: ns/local-credential
upstream_credentials:
  - id: ns/local-credential
    tenant_id: tenant-a
    display_name: Local provider credential
    source:
      file: {upstream_token}
    header_name: Authorization
    header_prefix: "Bearer "
auth_policies:
  - id: ns/standard
    tenant_id: tenant-a
    users: [alice]
    groups: [ml]
    model_refs: [ns/model-a]
models:
  - id: ns/model-a
    tenant_id: tenant-a
    kind: external
    model_id: model-a
    aliases: [model-a-alias]
    upstream: ns/local
    target_model: provider/model-a-target
    api_format: openai
    auth_policy: ns/standard
subscriptions:
  - id: ns/sub-a
    tenant_id: tenant-a
    owner:
      users: [alice]
      groups: [ml]
    model_refs: [ns/model-a]
    auth_policy: ns/standard
api_keys:
  - id: keya
    tenant_id: tenant-a
    username: alice
    groups: [ml]
    subscription: sub-a
    source:
      file: {api_key}
"#,
        upstream_token = upstream_token.display(),
        api_key = api_key.display()
    )
}

/// Build the empty seed used before REST creates the second graph.
fn empty_seed_text() -> String {
    "tenant_id: tenant-a
instance_id: gateway-rest
upstreams: []
upstream_credentials: []
auth_policies: []
models: []
subscriptions: []
api_keys: []
"
    .to_owned()
}

/// Create one resource through admin REST and return its response.
fn create_resource(admin_port: u16, admin_key: &str, collection: &str, body: &Value) -> TestResult<Value> {
    let (status, response) = admin_json(
        admin_port,
        "POST",
        &format!("/admin/v1/{collection}"),
        admin_key,
        None,
        Some(body),
    )?;
    assert_eq!(status, 201, "create {collection}: {response}");
    Ok(response)
}

/// Populate the second instance through admin REST.
#[expect(
    clippy::large_stack_frames,
    reason = "JSON fixture construction dominates this helper"
)]
fn create_equivalent_graph(
    admin_port: u16,
    admin_key: &str,
    upstream_port: u16,
    upstream_token: &Path,
) -> TestResult<String> {
    let tenant = "tenant-a";
    create_resource(
        admin_port,
        admin_key,
        "upstream-credentials",
        &json!({
            "id": "ns/local-credential",
            "tenant_id": tenant,
            "display_name": "Local provider credential",
            "source": {"file": upstream_token.display().to_string()},
            "header_name": "Authorization",
            "header_prefix": "Bearer "
        }),
    )?;
    create_resource(
        admin_port,
        admin_key,
        "upstreams",
        &json!({
            "id": "ns/local",
            "tenant_id": tenant,
            "endpoint": {"host": "127.0.0.1", "port": upstream_port},
            "credential": "ns/local-credential"
        }),
    )?;

    // The policy and model reference one another, so create the policy empty,
    // create the model, then update the policy with its model grant.
    create_resource(
        admin_port,
        admin_key,
        "auth-policies",
        &json!({
            "id": "ns/standard",
            "tenant_id": tenant,
            "users": ["alice"],
            "groups": ["ml"],
            "model_refs": []
        }),
    )?;
    let model = create_resource(
        admin_port,
        admin_key,
        "models",
        &json!({
            "id": "ns/model-a",
            "tenant_id": tenant,
            "kind": "external",
            "model_id": "model-a",
            "aliases": ["model-a-alias"],
            "upstream": "ns/local",
            "target_model": "provider/model-a-target",
            "api_format": "openai",
            "auth_policy": "ns/standard"
        }),
    )?;
    let model_revision = model
        .get("revision")
        .and_then(Value::as_u64)
        .ok_or("created model missing revision")?;
    let (status, updated_policy) = admin_json(
        admin_port,
        "PUT",
        "/admin/v1/auth-policies/ns/standard",
        admin_key,
        Some(model_revision),
        Some(&json!({
            "id": "ns/standard",
            "tenant_id": tenant,
            "users": ["alice"],
            "groups": ["ml"],
            "model_refs": ["ns/model-a"]
        })),
    )?;
    assert_eq!(status, 200, "update auth policy: {updated_policy}");

    create_resource(
        admin_port,
        admin_key,
        "subscriptions",
        &json!({
            "id": "ns/sub-a",
            "tenant_id": tenant,
            "owner": {"users": ["alice"], "groups": ["ml"]},
            "model_refs": ["ns/model-a"],
            "auth_policy": "ns/standard"
        }),
    )?;
    let (status, key) = admin_json(
        admin_port,
        "POST",
        "/admin/v1/api-keys",
        admin_key,
        None,
        Some(&json!({
            "id": "keya",
            "username": "alice",
            "groups": ["ml"],
            "subscription": "sub-a"
        })),
    )?;
    assert_eq!(status, 201, "create API key: {key}");
    Ok(key
        .get("plaintext")
        .and_then(Value::as_str)
        .ok_or("API-key response missing plaintext")?
        .to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seed_and_rest_graphs_match_and_survive_unrelated_restarts() -> TestResult<()> {
        let directory = tempfile::tempdir()?;
        let upstream_token_path = directory.path().join("upstream-token");
        fs::write(&upstream_token_path, "equivalence-upstream-token\n")?;
        let seed_key_path = directory.path().join("seed-api-key");
        let seed_api_key = "sk-oai-keya_seedEquivalentSecret";
        fs::write(&seed_key_path, format!("{seed_api_key}\n"))?;
        let upstream_port = free_port()?;
        let seed_path = directory.path().join("seed.yaml");
        let original_seed = seed_text(upstream_port, &upstream_token_path, &seed_key_path);
        fs::write(&seed_path, &original_seed)?;
        let empty_seed_path = directory.path().join("empty-seed.yaml");
        fs::write(&empty_seed_path, empty_seed_text())?;

        let seed_db = sqlite_url(&directory.path().join("seed.db"));
        let rest_db = sqlite_url(&directory.path().join("rest.db"));
        let seed_bootstrap_path = directory.path().join("seed-bootstrap-token");
        let rest_bootstrap_path = directory.path().join("rest-bootstrap-token");
        let seed_bootstrap = "seed-instance-bootstrap-credential";
        let rest_bootstrap = "rest-instance-bootstrap-credential";
        fs::write(&seed_bootstrap_path, format!("{seed_bootstrap}\n"))?;
        fs::write(&rest_bootstrap_path, format!("{rest_bootstrap}\n"))?;

        let binary = env!("CARGO_BIN_EXE_praxis-ai");
        let seed_init = run_init(binary, &seed_path, &seed_db, &seed_bootstrap_path)?;
        assert!(
            seed_init.status.success(),
            "seed init failed: {}",
            String::from_utf8_lossy(&seed_init.stderr)
        );
        let rest_init = run_init(binary, &empty_seed_path, &rest_db, &rest_bootstrap_path)?;
        assert!(
            rest_init.status.success(),
            "REST-instance init failed: {}",
            String::from_utf8_lossy(&rest_init.stderr)
        );

        // Boot both stores and create the equivalent graph through admin REST on one.
        let seed_core = free_port()?;
        let seed_admin = free_port()?;
        let seed_consumer = free_port()?;
        let seed_config = directory.path().join("seed-praxis.yaml");
        write_core_config(&seed_config, seed_core, "seed-core")?;
        let seed_log = directory.path().join("seed-server.log");
        let mut seed_child = start_gateway(
            binary,
            &seed_config,
            &seed_db,
            "tenant-a",
            "gateway-seed",
            seed_admin,
            seed_consumer,
            &seed_log,
        )?;
        wait_for_bootstrap(seed_admin, seed_bootstrap, &seed_log)?;
        let seed_admin_key = bootstrap_admin(seed_admin, seed_bootstrap)?;

        let rest_core = free_port()?;
        let rest_admin = free_port()?;
        let rest_consumer = free_port()?;
        let rest_config = directory.path().join("rest-praxis.yaml");
        write_core_config(&rest_config, rest_core, "rest-core")?;
        let rest_log = directory.path().join("rest-server.log");
        let mut rest_child = start_gateway(
            binary,
            &rest_config,
            &rest_db,
            "tenant-a",
            "gateway-rest",
            rest_admin,
            rest_consumer,
            &rest_log,
        )?;
        wait_for_bootstrap(rest_admin, rest_bootstrap, &rest_log)?;
        let rest_admin_key = bootstrap_admin(rest_admin, rest_bootstrap)?;
        let rest_consumer_key =
            create_equivalent_graph(rest_admin, &rest_admin_key, upstream_port, &upstream_token_path)?;

        let expected_seed = export_resource_graph(seed_admin, &seed_admin_key, "tenant-a")?;
        let expected_rest = export_resource_graph(rest_admin, &rest_admin_key, "tenant-a")?;
        let seed_text_export = graph_text(&expected_seed)?;
        let rest_text_export = graph_text(&expected_rest)?;
        assert_eq!(
            expected_rest, expected_seed,
            "REST graph:\n{rest_text_export}\nseed graph:\n{seed_text_export}"
        );
        for secret in [
            seed_api_key,
            seed_bootstrap,
            seed_admin_key.as_str(),
            rest_consumer_key.as_str(),
            rest_bootstrap,
            rest_admin_key.as_str(),
        ] {
            assert!(!seed_text_export.contains(secret), "seed export leaked a secret");
            assert!(!rest_text_export.contains(secret), "REST export leaked a secret");
        }
        assert!(!seed_text_export.contains("key_hash"), "{seed_text_export}");
        assert!(!rest_text_export.contains("key_hash"), "{rest_text_export}");

        // The serving process has no seed argument. Editing the seed cannot change
        // a restart, and the only import path rejects an already-initialized store.
        seed_child.stop();
        let changed_seed = original_seed.replace("provider/model-a-target", "provider/model-a-target-changed-on-disk");
        assert_ne!(changed_seed, original_seed);
        fs::write(&seed_path, changed_seed)?;
        let reinit = run_init(binary, &seed_path, &seed_db, &seed_bootstrap_path)?;
        assert!(!reinit.status.success(), "second init unexpectedly succeeded");
        assert!(
            String::from_utf8_lossy(&reinit.stderr).contains("already initialized"),
            "{}",
            String::from_utf8_lossy(&reinit.stderr)
        );

        let seed_core_after = free_port()?;
        let seed_admin_after = free_port()?;
        let seed_consumer_after = free_port()?;
        let seed_config_after = directory.path().join("seed-praxis-after.yaml");
        write_core_config(&seed_config_after, seed_core_after, "seed-core-after")?;
        let seed_log_after = directory.path().join("seed-server-after.log");
        let mut seed_restarted = start_gateway(
            binary,
            &seed_config_after,
            &seed_db,
            "tenant-a",
            "gateway-seed",
            seed_admin_after,
            seed_consumer_after,
            &seed_log_after,
        )?;
        wait_for_admin_key(seed_admin_after, &seed_admin_key, &seed_log_after)?;
        let seed_after = export_resource_graph(seed_admin_after, &seed_admin_key, "tenant-a")?;
        assert_eq!(seed_after, expected_seed, "seed edit mutated an initialized store");

        // An unrelated core-only config edit must not rewrite REST-managed resources.
        // First prove it across a live core-pipeline reload, then across a restart.
        write_core_config(&rest_config, rest_core, "rest-core-live-edit")?;
        wait_for_core_marker(rest_core, "rest-core-live-edit", &rest_log)?;
        let rest_after_live_edit = export_resource_graph(rest_admin, &rest_admin_key, "tenant-a")?;
        assert_eq!(
            rest_after_live_edit, expected_rest,
            "core config reload changed REST-managed resources"
        );

        rest_child.stop();
        let rest_core_after = free_port()?;
        let rest_admin_after = free_port()?;
        let rest_consumer_after = free_port()?;
        let rest_config_after = directory.path().join("rest-praxis-after.yaml");
        write_core_config(&rest_config_after, rest_core_after, "rest-core-edited")?;
        let rest_log_after = directory.path().join("rest-server-after.log");
        let mut rest_restarted = start_gateway(
            binary,
            &rest_config_after,
            &rest_db,
            "tenant-a",
            "gateway-rest",
            rest_admin_after,
            rest_consumer_after,
            &rest_log_after,
        )?;
        wait_for_admin_key(rest_admin_after, &rest_admin_key, &rest_log_after)?;
        let rest_after = export_resource_graph(rest_admin_after, &rest_admin_key, "tenant-a")?;
        assert_eq!(
            rest_after, expected_rest,
            "core config edit changed REST-managed resources"
        );

        seed_restarted.stop();
        rest_restarted.stop();
        Ok(())
    }
}
