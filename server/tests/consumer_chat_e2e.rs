// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! End-to-end coverage for buffered consumer Chat Completions.
//!
//! The test seeds a real SQLite resource store, starts the real binary with
//! the consumer listener, and verifies that a request reaches a local
//! OpenAI-compatible upstream with the resource-defined model and credential.

#![cfg(feature = "store-sqlite")]

use std::{
    error::Error,
    fs::File,
    io::{Read as _, Write as _},
    net::{TcpListener, TcpStream},
    process::{Child, Command, Stdio},
    sync::mpsc,
    thread,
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

/// Start a one-shot upstream and return its port and captured request.
#[expect(
    clippy::too_many_lines,
    clippy::type_complexity,
    clippy::indexing_slicing,
    reason = "a one-shot raw TCP fixture is intentionally compact"
)]
fn start_upstream(body: &'static str) -> Result<(u16, mpsc::Receiver<String>), Box<dyn Error>> {
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let port = listener.local_addr()?.port();
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let Ok((mut stream, _peer)) = listener.accept() else {
            return;
        };
        let _result = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let mut raw = Vec::new();
        let mut expected = None;
        let mut buffer = [0_u8; 4096];
        while expected.is_none_or(|end| raw.len() < end) {
            let Ok(count) = stream.read(&mut buffer) else {
                break;
            };
            if count == 0 {
                break;
            }
            raw.extend_from_slice(&buffer[..count]);
            if expected.is_none()
                && let Some(header_end) = find_bytes(&raw, b"\r\n\r\n").map(|position| position + 4)
            {
                let head = String::from_utf8_lossy(&raw[..header_end]);
                let content_length = head
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse::<usize>().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                expected = Some(header_end + content_length);
            }
        }
        let _result = sender.send(String::from_utf8_lossy(&raw).into_owned());
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _result = stream.write_all(response.as_bytes());
    });
    Ok((port, receiver))
}

/// Find a byte substring.
fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|window| window == needle)
}

/// Send one HTTP/1.1 request and return status, headers, and body.
fn http_request(
    port: u16,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Result<(u16, String, String), Box<dyn Error>> {
    let mut stream = TcpStream::connect(("127.0.0.1", port))?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (name, value) in headers {
        request.push_str(name);
        request.push_str(": ");
        request.push_str(value);
        request.push_str("\r\n");
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes())?;
    stream.write_all(body)?;
    let mut response = Vec::new();
    stream.read_to_end(&mut response)?;
    let text = String::from_utf8_lossy(&response).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").ok_or("missing response body")?;
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|value| value.parse::<u16>().ok())
        .ok_or("missing HTTP status")?;
    Ok((status, head.to_owned(), body.to_owned()))
}

/// Wait until the consumer listener returns a successful model list.
#[expect(
    clippy::disallowed_methods,
    reason = "a synchronous subprocess test waits for the child listener"
)]
fn wait_for_models(port: u16, key: &str, log_path: &std::path::Path) -> Result<(), Box<dyn Error>> {
    let deadline = Instant::now() + Duration::from_secs(15);
    let authorization = format!("Bearer {key}");
    loop {
        if let Ok((status, _head, _body)) =
            http_request(port, "GET", "/v1/models", &[("Authorization", &authorization)], &[])
            && status == 200
        {
            return Ok(());
        }
        if Instant::now() >= deadline {
            let logs = std::fs::read_to_string(log_path).unwrap_or_default();
            return Err(format!("consumer listener did not become ready:\n{logs}").into());
        }
        thread::sleep(Duration::from_millis(100));
    }
}

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(clippy::expect_used, clippy::too_many_lines, reason = "end-to-end test")]
mod tests {
    use super::*;

    #[test]
    fn consumer_chat_reaches_resource_defined_upstream() -> Result<(), Box<dyn Error>> {
        let directory = tempfile::tempdir()?;
        let consumer_key = "sk-oai-e2eKeyID123_e2eSecretValue456";
        let revoked_key = "sk-oai-e2eRevoked123_e2eRevokedSecret456";
        let key_path = directory.path().join("api-key");
        let revoked_path = directory.path().join("revoked-api-key");
        let upstream_token = "upstream-secret-token-e2e";
        let token_path = directory.path().join("upstream-token");
        std::fs::write(&key_path, format!("{consumer_key}\n"))?;
        std::fs::write(&revoked_path, format!("{revoked_key}\n"))?;
        std::fs::write(&token_path, format!("{upstream_token}\n"))?;

        let upstream_body = "{\"id\":\"chatcmpl-e2e\",\"choices\":[]}";
        let (upstream_port, captured) = start_upstream(upstream_body)?;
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
      port: {upstream_port}
    credential: ns/local-credential
upstream_credentials:
  - id: ns/local-credential
    tenant_id: tenant-a
    display_name: Local provider credential
    source:
      file: {token_path}
    header_name: Authorization
    header_prefix: \"Bearer \"
auth_policies:
  - id: ns/standard
    tenant_id: tenant-a
    users: [alice]
    model_refs: [ns/model-a]
models:
  - id: ns/model-a
    tenant_id: tenant-a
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
api_keys:
  - id: key-a
    tenant_id: tenant-a
    username: alice
    subscription: sub-a
    source:
      file: {key_path}
  - id: key-revoked
    tenant_id: tenant-a
    username: alice
    subscription: sub-a
    status: revoked
    source:
      file: {revoked_path}
",
                token_path = token_path.display(),
                key_path = key_path.display(),
                revoked_path = revoked_path.display(),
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
            .env("PRAXIS_TEST_BOOTSTRAP", "consumer-chat-e2e-bootstrap")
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
insecure_options:
  allow_private_upstreams: true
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
        wait_for_models(consumer_port, consumer_key, &server_log)?;

        let request_body =
            br#"{"model":"model-a-alias","messages":[{"role":"user","content":"hello"}],"stream":false}"#;
        let authorization = format!("Bearer {consumer_key}");
        let (status, head, body) = http_request(
            consumer_port,
            "POST",
            "/v1/chat/completions",
            &[("Authorization", &authorization), ("Content-Type", "application/json")],
            request_body,
        )?;
        assert_eq!(status, 200, "{head}\n{body}");
        assert_eq!(body, upstream_body);

        let upstream_request = captured.recv_timeout(Duration::from_secs(2)).expect("upstream request");
        let lower = upstream_request.to_ascii_lowercase();
        assert!(
            upstream_request.starts_with("POST /v1/chat/completions HTTP/1.1\r\n"),
            "{upstream_request}"
        );
        assert!(
            lower.contains(&format!("authorization: bearer {upstream_token}")),
            "{upstream_request}"
        );
        assert!(
            upstream_request.contains("provider/model-a-target-marker"),
            "{upstream_request}"
        );
        assert!(!upstream_request.contains(consumer_key), "{upstream_request}");
        assert!(!upstream_request.contains("x-api-key"), "{upstream_request}");
        assert!(!head.contains(consumer_key), "{head}");
        assert!(!body.contains(consumer_key), "{body}");
        assert!(!head.contains(upstream_token), "{head}");
        assert!(!body.contains(upstream_token), "{body}");

        let (status, _head, _body) = http_request(
            consumer_port,
            "POST",
            "/v1/chat/completions",
            &[
                ("Authorization", &format!("Bearer {revoked_key}")),
                ("Content-Type", "application/json"),
            ],
            request_body,
        )?;
        assert_eq!(status, 401);

        let (status, _head, _body) = http_request(
            core_port,
            "POST",
            "/v1/chat/completions",
            &[("Authorization", &authorization), ("Content-Type", "application/json")],
            request_body,
        )?;
        assert_eq!(status, 404, "the core :8080 contract is unchanged");
        Ok(())
    }
}
