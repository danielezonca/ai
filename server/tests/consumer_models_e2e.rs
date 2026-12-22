// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! End-to-end coverage for the dedicated consumer model-list listener.
//!
//! The test initializes a real SQLite resource store through the CLI, starts
//! the real binary with the consumer listener enabled, and exercises both
//! accepted authentication headers over HTTP.

#![cfg(feature = "store-sqlite")]

use std::{
    error::Error,
    fs::File,
    io::{Read as _, Write as _},
    net::{TcpListener, TcpStream},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

/// Kill the child when the test exits, including on assertion failure.
struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _result = self.0.kill();
        let _result = self.0.wait();
    }
}

/// Reserve an ephemeral loopback port.
fn free_port() -> Result<u16, Box<dyn Error>> {
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    Ok(listener.local_addr()?.port())
}

/// Send one HTTP/1.1 GET and return the status and body.
fn http_get(port: u16, path: &str, headers: &[(&str, &str)]) -> Result<(u16, String), Box<dyn Error>> {
    let mut stream = TcpStream::connect(("127.0.0.1", port))?;
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    let mut request = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n");
    for (name, value) in headers {
        request.push_str(name);
        request.push_str(": ");
        request.push_str(value);
        request.push_str("\r\n");
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes())?;
    let mut response = String::new();
    stream.read_to_string(&mut response)?;
    let status = response
        .split_whitespace()
        .nth(1)
        .and_then(|value| value.parse::<u16>().ok())
        .ok_or("missing HTTP status")?;
    let body = response
        .split_once("\r\n\r\n")
        .map_or("", |(_headers, body)| body)
        .to_owned();
    Ok((status, body))
}

/// Wait until the consumer listener returns a successful model list.
#[expect(
    clippy::disallowed_methods,
    reason = "a synchronous subprocess test waits for the child listener"
)]
fn wait_for_models(port: u16, key: &str, log_path: &std::path::Path) -> Result<(), Box<dyn Error>> {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Ok((status, _body)) = http_get(port, "/v1/models", &[("Authorization", &format!("Bearer {key}"))])
            && status == 200
        {
            return Ok(());
        }
        if Instant::now() >= deadline {
            let logs = std::fs::read_to_string(log_path).unwrap_or_default();
            return Err(format!("consumer listener did not become ready:\n{logs}").into());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[expect(clippy::too_many_lines, reason = "one end-to-end CLI/HTTP scenario")]
    fn cli_seed_starts_the_consumer_listener_and_serves_models() -> Result<(), Box<dyn Error>> {
        let directory = tempfile::tempdir()?;
        let key = "sk-oai-e2eKeyID123_e2eSecretValue456";
        let key_path = directory.path().join("api-key");
        std::fs::write(&key_path, format!("{key}\n"))?;
        let seed_path = directory.path().join("seed.yaml");
        std::fs::write(
            &seed_path,
            format!(
                "tenant_id: tenant-a
instance_id: gateway-a
upstreams:
  - id: ns/local
    tenant_id: tenant-a
    endpoint:
      host: 127.0.0.1
      port: 8080
auth_policies:
  - id: ns/standard
    tenant_id: tenant-a
    users: [alice]
    model_refs: [ns/model-a]
models:
  - id: ns/model-a
    tenant_id: tenant-a
    model_id: model-a
    upstream: ns/local
    target_model: provider/model-a
    auth_policy: ns/standard
subscriptions:
  - id: ns/sub-a
    tenant_id: tenant-a
    owner:
      users: [alice]
    model_refs: [ns/model-a]
    auth_policy: ns/standard
api_keys:
  - id: key-a
    tenant_id: tenant-a
    username: alice
    subscription: sub-a
    source:
      file: {}
",
                key_path.display()
            ),
        )?;
        let database_url = format!("sqlite://{}?mode=rwc", directory.path().join("resources.db").display());
        let binary = env!("CARGO_BIN_EXE_praxis-ai");
        let init = Command::new(binary)
            .args([
                "--init-resources",
                seed_path.to_str().ok_or("seed path")?,
                "--resource-db",
                &database_url,
                "--admin-bootstrap-env",
                "PRAXIS_TEST_BOOTSTRAP",
            ])
            .env("PRAXIS_TEST_BOOTSTRAP", "consumer-e2e-bootstrap")
            .output()?;
        assert!(
            init.status.success(),
            "init failed: {}",
            String::from_utf8_lossy(&init.stderr)
        );

        let core_port = free_port()?;
        let consumer_port = free_port()?;
        let config_path = directory.path().join("praxis.yaml");
        std::fs::write(
            &config_path,
            format!(
                "listeners:
  - name: default
    address: \"127.0.0.1:{core_port}\"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 404
        body: '{{\"error\":\"not found\"}}'
"
            ),
        )?;
        let server_log = directory.path().join("server.log");
        let stdout = File::create(&server_log)?;
        let stderr = stdout.try_clone()?;
        let child = Command::new(binary)
            .args(["--config", config_path.to_str().ok_or("config path")?])
            .env("PRAXIS_AI_RESOURCE_DB", &database_url)
            .env("PRAXIS_AI_TENANT_ID", "tenant-a")
            .env("PRAXIS_AI_INSTANCE_ID", "gateway-a")
            .env("PRAXIS_AI_ADMIN_ADDR", "off")
            .env("PRAXIS_AI_CONSUMER_ADDR", format!("127.0.0.1:{consumer_port}"))
            .stdin(Stdio::null())
            .stdout(Stdio::from(stdout))
            .stderr(Stdio::from(stderr))
            .spawn()?;
        let _guard = ChildGuard(child);
        wait_for_models(consumer_port, key, &server_log)?;

        let (status, body) = http_get(
            consumer_port,
            "/v1/models",
            &[("Authorization", &format!("Bearer {key}"))],
        )?;
        assert_eq!(status, 200, "{body}");
        assert!(body.contains("\"id\":\"model-a\""), "{body}");
        assert!(body.contains("\"ready\":true"), "{body}");
        assert!(!body.contains(key), "{body}");
        assert!(!body.contains("key_hash"), "{body}");

        let (status, x_api_body) = http_get(consumer_port, "/v1/models", &[("x-api-key", key)])?;
        assert_eq!(status, 200, "{x_api_body}");
        assert_eq!(
            body, x_api_body,
            "both authentication methods must return the same list"
        );

        let (status, _body) = http_get(
            consumer_port,
            "/v1/models",
            &[("Authorization", "Bearer sk-oai-unknown_secret")],
        )?;
        assert_eq!(status, 401);

        let (status, _body) = http_get(core_port, "/v1/models", &[("Authorization", &format!("Bearer {key}"))])?;
        assert_eq!(status, 404, "the core :8080 contract is unchanged");
        Ok(())
    }
}
