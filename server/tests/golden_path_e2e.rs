// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Real-binary acceptance for the Phase 2 golden path.
//!
//! One scenario starts a local OpenAI-compatible upstream, initializes a real
//! SQLite resource store, bootstraps the admin API, creates a consumer key,
//! verifies model discovery and buffered chat forwarding, restarts the binary
//! against the same store, and revokes the key through the admin API.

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

use serde_json::Value;
use support::{
    TestResult, TestUpstream, admin_json, bootstrap_admin, create_consumer_key, free_port, http_request, run_init,
    sqlite_url, start_gateway, wait_for_bootstrap, wait_for_models, write_core_config,
};

/// Write the resource seed used by the golden-path scenario.
fn write_seed(path: &Path, upstream_port: u16, upstream_token: &Path) -> TestResult<()> {
    fs::write(
        path,
        format!(
            r#"tenant_id: tenant-a
instance_id: gateway-a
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
    model_refs: [ns/model-a]
models:
  - id: ns/model-a
    tenant_id: tenant-a
    kind: external
    model_id: model-a
    aliases: [model-a-alias]
    upstream: ns/local
    target_model: provider/model-a-target-marker
    api_format: openai
    auth_policy: ns/standard
subscriptions:
  - id: ns/sub-a
    tenant_id: tenant-a
    owner:
      users: [alice]
    model_refs: [ns/model-a]
    auth_policy: ns/standard
api_keys: []
"#,
            upstream_token = upstream_token.display()
        ),
    )?;
    Ok(())
}

/// Read a consumer response body.
fn response_text(response: &support::HttpResponse) -> String {
    response.body_text()
}

/// Verify model rewrite and credential isolation on an upstream request.
fn assert_upstream_request(request: &str, upstream_token: &str, consumer_key: &str) {
    let lower = request.to_ascii_lowercase();
    assert!(
        request.starts_with("POST /v1/chat/completions HTTP/1.1\r\n"),
        "{request}"
    );
    assert!(
        lower.contains(&format!("authorization: bearer {upstream_token}")),
        "{request}"
    );
    assert!(request.contains("provider/model-a-target-marker"), "{request}");
    assert!(!request.contains("model-a-alias"), "{request}");
    assert!(!request.contains(consumer_key), "{request}");
    assert!(!lower.contains("x-api-key"), "{request}");
}

/// Assert that captured process logs do not contain known secret values.
fn assert_no_secrets(log_path: &Path, secrets: &[&str]) -> TestResult<()> {
    let logs = fs::read_to_string(log_path)?;
    for secret in secrets {
        assert!(!logs.contains(*secret), "{} leaked a secret", log_path.display());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admin_bootstrap_consumer_key_persistence_and_revocation() -> TestResult<()> {
        let directory = tempfile::tempdir()?;
        let upstream_token = "upstream-secret-token-golden-path";
        let upstream_token_path = directory.path().join("upstream-token");
        fs::write(&upstream_token_path, format!("{upstream_token}\n"))?;

        let upstream_body = r#"{"id":"chatcmpl-golden","choices":[]}"#;
        let upstream = TestUpstream::start(upstream_body)?;
        let seed_path = directory.path().join("seed.yaml");
        write_seed(&seed_path, upstream.port, &upstream_token_path)?;

        let database_url = sqlite_url(&directory.path().join("resources.db"));
        let bootstrap_path = directory.path().join("admin-bootstrap-token");
        let bootstrap_credential = "golden-path-bootstrap-credential";
        fs::write(&bootstrap_path, format!("{bootstrap_credential}\n"))?;

        let binary = env!("CARGO_BIN_EXE_praxis-ai");
        let init = run_init(binary, &seed_path, &database_url, &bootstrap_path)?;
        assert!(
            init.status.success(),
            "init failed: {}",
            String::from_utf8_lossy(&init.stderr)
        );

        // First boot: bootstrap an admin key and create the consumer key via REST.
        let core_port = free_port()?;
        let admin_port = free_port()?;
        let consumer_port = free_port()?;
        let config_path = directory.path().join("praxis.yaml");
        write_core_config(&config_path, core_port, "first-boot")?;
        let server_log = directory.path().join("server-first.log");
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
        let admin_key = bootstrap_admin(admin_port, bootstrap_credential)?;
        assert!(admin_key.starts_with("padmin-"), "{admin_key}");
        let consumer_key = create_consumer_key(admin_port, &admin_key, "keye2e", "alice", &["ml"], "sub-a")?;
        assert!(consumer_key.starts_with("sk-oai-keye2e_"), "{consumer_key}");
        wait_for_models(consumer_port, &consumer_key, &server_log)?;

        // Model discovery and buffered chat use the resource-defined target and credential.
        let authorization = format!("Bearer {consumer_key}");
        let models = http_request(
            consumer_port,
            "GET",
            "/v1/models",
            &[("Authorization", authorization.as_str())],
            &[],
        )?;
        assert_eq!(models.status, 200, "{}", response_text(&models));
        assert!(models.body_text().contains("\"id\":\"model-a\""));
        assert!(!models.body_text().contains(&consumer_key));

        let request_body =
            br#"{"model":"model-a-alias","messages":[{"role":"user","content":"hello"}],"stream":false}"#;
        let chat = http_request(
            consumer_port,
            "POST",
            "/v1/chat/completions",
            &[
                ("Authorization", authorization.as_str()),
                ("Content-Type", "application/json"),
            ],
            request_body,
        )?;
        assert_eq!(chat.status, 200, "{}\n{}", chat.head, chat.body_text());
        assert_eq!(chat.body.as_slice(), upstream_body.as_bytes());

        let captured = upstream.wait_for_requests(1)?;
        let first_upstream = captured.first().ok_or("missing first upstream request")?;
        assert_upstream_request(first_upstream, upstream_token, &consumer_key);
        assert!(!chat.head.contains(upstream_token), "{}", chat.head);
        assert!(!chat.body_text().contains(upstream_token));

        // Restart against the same store. The REST-created key and admin key must survive.
        child.stop();
        let restart_core_port = free_port()?;
        let restart_admin_port = free_port()?;
        let restart_consumer_port = free_port()?;
        let restart_config = directory.path().join("praxis-restart.yaml");
        write_core_config(&restart_config, restart_core_port, "after-restart")?;
        let restart_log = directory.path().join("server-restart.log");
        let mut restarted = start_gateway(
            binary,
            &restart_config,
            &database_url,
            "tenant-a",
            "gateway-a",
            restart_admin_port,
            restart_consumer_port,
            &restart_log,
        )?;
        wait_for_models(restart_consumer_port, &consumer_key, &restart_log)?;

        let restarted_models = http_request(
            restart_consumer_port,
            "GET",
            "/v1/models",
            &[("Authorization", authorization.as_str())],
            &[],
        )?;
        assert_eq!(restarted_models.status, 200, "{}", restarted_models.body_text());

        let restarted_chat = http_request(
            restart_consumer_port,
            "POST",
            "/v1/chat/completions",
            &[
                ("Authorization", authorization.as_str()),
                ("Content-Type", "application/json"),
            ],
            request_body,
        )?;
        assert_eq!(
            restarted_chat.status,
            200,
            "{}\n{}",
            restarted_chat.head,
            restarted_chat.body_text()
        );
        let captured = upstream.wait_for_requests(2)?;
        let second_upstream = captured.get(1).ok_or("missing restarted upstream request")?;
        assert_upstream_request(second_upstream, upstream_token, &consumer_key);

        // Revoke through the admin API; the next consumer call must fail closed.
        let (status, key_view) = admin_json(
            restart_admin_port,
            "GET",
            "/admin/v1/api-keys/keye2e",
            &admin_key,
            None,
            None,
        )?;
        assert_eq!(status, 200, "{key_view}");
        let revision = key_view
            .get("revision")
            .and_then(Value::as_u64)
            .ok_or("API-key view missing revision")?;
        let (status, revoked) = admin_json(
            restart_admin_port,
            "POST",
            "/admin/v1/api-keys/keye2e/revoke",
            &admin_key,
            Some(revision),
            None,
        )?;
        assert_eq!(status, 200, "{revoked}");
        assert_eq!(revoked.get("revoked").and_then(Value::as_bool), Some(true));

        for path in ["/v1/models", "/v1/chat/completions"] {
            let response = if path == "/v1/models" {
                http_request(
                    restart_consumer_port,
                    "GET",
                    path,
                    &[("Authorization", authorization.as_str())],
                    &[],
                )?
            } else {
                http_request(
                    restart_consumer_port,
                    "POST",
                    path,
                    &[
                        ("Authorization", authorization.as_str()),
                        ("Content-Type", "application/json"),
                    ],
                    request_body,
                )?
            };
            assert_eq!(response.status, 401, "{path}: {}", response.body_text());
        }

        restarted.stop();
        assert_no_secrets(
            &server_log,
            &[bootstrap_credential, &admin_key, &consumer_key, upstream_token],
        )?;
        assert_no_secrets(
            &restart_log,
            &[bootstrap_credential, &admin_key, &consumer_key, upstream_token],
        )?;
        Ok(())
    }
}
