// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Real-binary coverage for aggregate admin status and client-supplied
//! bootstrap keys over the dedicated admin listener.

#![cfg(feature = "store-sqlite")]
#![allow(
    clippy::cognitive_complexity,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::missing_assert_message,
    clippy::too_many_lines,
    clippy::unwrap_used,
    reason = "end-to-end acceptance favors direct assertions"
)]

mod support;

use std::{fs, path::Path};

use praxis_ai::admin::crypto::hash_admin_key_parts;
use serde_json::{Value, json};
use support::{
    TestResult, admin_json, free_port, run_init, sqlite_url, start_gateway, wait_for_bootstrap, write_core_config,
};

/// Write a minimal valid resource seed.
fn write_seed(path: &Path) -> TestResult<()> {
    fs::write(path, "tenant_id: tenant-a\ninstance_id: gateway-a\n")?;
    Ok(())
}

/// Assert the documented top-level status fields are present.
fn assert_status_shape(body: &Value) {
    let mut fields = body
        .as_object()
        .expect("status object")
        .keys()
        .map(String::as_str)
        .collect::<Vec<_>>();
    fields.sort_unstable();
    assert_eq!(
        fields,
        vec![
            "bootstrap_consumed",
            "checks",
            "hydration",
            "instance_id",
            "ready",
            "revision",
            "server_version",
            "status",
            "tenant_id",
        ]
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_and_client_supplied_bootstrap_over_http() -> TestResult<()> {
        let directory = tempfile::tempdir()?;
        let seed_path = directory.path().join("seed.yaml");
        write_seed(&seed_path)?;
        let database_url = sqlite_url(&directory.path().join("resources.db"));
        let bootstrap_credential = "status-e2e-bootstrap-credential";
        let bootstrap_path = directory.path().join("bootstrap-token");
        fs::write(&bootstrap_path, format!("{bootstrap_credential}\n"))?;

        let binary = env!("CARGO_BIN_EXE_praxis-ai");
        let init = run_init(binary, &seed_path, &database_url, &bootstrap_path)?;
        assert!(
            init.status.success(),
            "init failed: {}",
            String::from_utf8_lossy(&init.stderr)
        );

        let core_port = free_port()?;
        let admin_port = free_port()?;
        let consumer_port = free_port()?;
        let config_path = directory.path().join("praxis.yaml");
        write_core_config(&config_path, core_port, "status-e2e")?;
        let server_log = directory.path().join("server.log");
        let mut child = start_gateway(
            binary,
            &config_path,
            &database_url,
            "tenant-a",
            "gateway-a",
            admin_port,
            consumer_port,
            &server_log,
        )?;
        wait_for_bootstrap(admin_port, bootstrap_credential, &server_log)?;

        // Pre-bootstrap status uses the unconsumed bootstrap credential.
        let (status, body) = admin_json(admin_port, "GET", "/admin/v1/status", bootstrap_credential, None, None)?;
        assert_eq!(status, 200, "{body}");
        assert_status_shape(&body);
        assert_eq!(body["status"], "ok");
        assert_eq!(body["server_version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(body["tenant_id"], "tenant-a");
        assert_eq!(body["instance_id"], "gateway-a");
        assert_eq!(body["hydration"], "ready");
        assert_eq!(body["ready"], true);
        assert_eq!(body["bootstrap_consumed"], false);
        assert!(body["revision"].is_u64());

        let (status, _body) = admin_json(admin_port, "POST", "/admin/v1/status", bootstrap_credential, None, None)?;
        assert_eq!(status, 405);

        // Client-supplied key bootstrap: no plaintext in the response.
        let key_id = "0123456789ABCDEFGHIJ";
        let secret = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ";
        let key_hash = hash_admin_key_parts(key_id, secret);
        let client_key = format!("padmin-{key_id}_{secret}");
        let (status, body) = admin_json(
            admin_port,
            "POST",
            "/admin/v1/bootstrap",
            bootstrap_credential,
            None,
            Some(&json!({"name": "client-admin", "key_id": key_id, "key_hash": key_hash})),
        )?;
        assert_eq!(status, 200, "{body}");
        assert!(body.get("plaintext").is_none(), "{body}");
        assert_eq!(body["admin_key"]["id"], key_id);
        assert_eq!(body["admin_key"]["name"], "client-admin");
        let text = body.to_string();
        assert!(!text.contains(&key_hash), "{text}");
        assert!(!text.contains(secret), "{text}");

        // The consumed bootstrap credential has no status access.
        let (status, _body) = admin_json(admin_port, "GET", "/admin/v1/status", bootstrap_credential, None, None)?;
        assert_eq!(status, 401);

        // The client-generated admin key authenticates status.
        let (status, body) = admin_json(admin_port, "GET", "/admin/v1/status", &client_key, None, None)?;
        assert_eq!(status, 200, "{body}");
        assert_status_shape(&body);
        assert_eq!(body["bootstrap_consumed"], true);
        assert_eq!(body["ready"], true);

        // A resources:read key can read status but not the bootstrap route.
        let (status, reader_body) = admin_json(
            admin_port,
            "POST",
            "/admin/v1/admin-keys",
            &client_key,
            None,
            Some(&json!({"name": "reader", "scopes": ["resources:read"]})),
        )?;
        assert_eq!(status, 201, "{reader_body}");
        let reader = reader_body["plaintext"].as_str().ok_or("reader plaintext")?;
        let (status, _) = admin_json(admin_port, "GET", "/admin/v1/status", reader, None, None)?;
        assert_eq!(status, 200);
        let (status, _) = admin_json(admin_port, "GET", "/admin/v1/bootstrap", reader, None, None)?;
        assert_eq!(status, 403);

        // A key without resources:read is forbidden from status.
        let (status, auditor_body) = admin_json(
            admin_port,
            "POST",
            "/admin/v1/admin-keys",
            &client_key,
            None,
            Some(&json!({"name": "auditor", "scopes": ["audit:read"]})),
        )?;
        assert_eq!(status, 201, "{auditor_body}");
        let auditor = auditor_body["plaintext"].as_str().ok_or("auditor plaintext")?;
        let (status, _) = admin_json(admin_port, "GET", "/admin/v1/status", auditor, None, None)?;
        assert_eq!(status, 403);

        let (status, audit) = admin_json(admin_port, "GET", "/admin/v1/audit", &client_key, None, None)?;
        assert_eq!(status, 200, "{audit}");
        let audit_text = audit.to_string();
        assert!(!audit_text.contains(secret), "{audit_text}");
        assert!(!audit_text.contains(&key_hash), "{audit_text}");

        child.stop();
        let logs = fs::read_to_string(&server_log)?;
        assert!(!logs.contains(secret), "server log leaked the client secret");
        assert!(!logs.contains(&key_hash), "server log leaked the client verifier");
        assert!(
            !logs.contains(bootstrap_credential),
            "server log leaked the bootstrap credential"
        );
        Ok(())
    }
}
