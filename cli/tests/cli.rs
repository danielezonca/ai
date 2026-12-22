// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Process-level contract tests for the `praxis` binary.

#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::missing_assert_message,
    clippy::needless_pass_by_value,
    clippy::panic,
    clippy::too_many_lines,
    clippy::unwrap_used,
    reason = "CLI integration tests favor direct process and JSON assertions"
)]

use std::{
    fs,
    io::{Read as _, Write as _},
    net::{TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use serde_json::{Value, json};

/// Path to the built CLI binary.
const PRAXIS: &str = env!("CARGO_BIN_EXE_praxis");

/// One recorded HTTP request.
#[derive(Clone, Debug, Default)]
struct RecordedRequest {
    /// Request line.
    request_line: String,
    /// Raw header block.
    headers: String,
    /// Request body.
    body: String,
}

/// A canned HTTP response.
#[derive(Clone, Debug)]
struct CannedResponse {
    /// HTTP status line.
    status: &'static str,
    /// JSON response body.
    body: String,
}

impl CannedResponse {
    /// Build a `200 OK` response.
    fn ok(body: Value) -> Self {
        Self {
            status: "200 OK",
            body: body.to_string(),
        }
    }

    /// Build a `201 Created` response.
    fn created(body: Value) -> Self {
        Self {
            status: "201 Created",
            body: body.to_string(),
        }
    }
}

/// A loopback HTTP fixture that records requests and returns canned replies.
struct FakeAdmin {
    /// Base URL.
    url: String,
    /// Recorded requests.
    requests: Arc<Mutex<Vec<RecordedRequest>>>,
    /// Stop flag for the accept loop.
    stop: Arc<AtomicBool>,
}

impl FakeAdmin {
    /// Start a fixture that serves `responses.len()` requests.
    fn start(responses: Vec<CannedResponse>) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind fake admin");
        listener.set_nonblocking(true).expect("nonblocking");
        let address = listener.local_addr().expect("address");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let thread_requests = Arc::clone(&requests);
        let thread_stop = Arc::clone(&stop);
        thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(30);
            let mut served = 0_usize;
            while !thread_stop.load(Ordering::Relaxed) && served < responses.len() && Instant::now() < deadline {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let response = responses.get(served).cloned();
                        if let Some(response) = response {
                            let recorded = read_request(&mut stream);
                            thread_requests.lock().expect("requests").push(recorded);
                            respond(&mut stream, response);
                        }
                        served = served.saturating_add(1);
                    },
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::yield_now();
                    },
                    Err(_) => break,
                }
            }
        });
        Self {
            url: format!("http://{address}"),
            requests,
            stop,
        }
    }

    /// Snapshot recorded requests.
    fn requests(&self) -> Vec<RecordedRequest> {
        self.requests.lock().expect("requests").clone()
    }
}

impl Drop for FakeAdmin {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

/// Read one HTTP request from a blocking stream.
fn read_request(stream: &mut TcpStream) -> RecordedRequest {
    stream.set_nonblocking(false).expect("blocking stream");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("read timeout");
    let mut bytes = Vec::new();
    let mut chunk = [0_u8; 4096];
    let header_end = loop {
        let read = stream.read(&mut chunk).expect("read request");
        if read == 0 {
            break bytes.len();
        }
        bytes.extend_from_slice(&chunk[..read]);
        if let Some(position) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
            break position + 4;
        }
    };
    let header_text = String::from_utf8_lossy(&bytes[..header_end]).into_owned();
    let mut lines = header_text.split("\r\n");
    let request_line = lines.next().unwrap_or_default().to_owned();
    let headers = lines.collect::<Vec<_>>().join("\r\n");
    let content_length = headers
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or_default();
    while bytes.len() < header_end.saturating_add(content_length) {
        let read = stream.read(&mut chunk).expect("read body");
        if read == 0 {
            break;
        }
        bytes.extend_from_slice(&chunk[..read]);
    }
    let body = String::from_utf8_lossy(&bytes[header_end..]).into_owned();
    RecordedRequest {
        request_line,
        headers,
        body,
    }
}

/// Write a canned response on the accepted connection.
fn respond(stream: &mut TcpStream, response: CannedResponse) {
    let raw = format!(
        "HTTP/1.1 {}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nx-request-id: req-test\r\nconnection: close\r\n\r\n{}",
        response.status,
        response.body.len(),
        response.body
    );
    stream.write_all(raw.as_bytes()).expect("write response");
    stream.flush().expect("flush response");
}

/// Run the CLI with an isolated config/state environment.
fn run_cli(config_dir: &Path, state_dir: &Path, args: &[&str]) -> Output {
    Command::new(PRAXIS)
        .env("PRAXIS_CONFIG_DIR", config_dir)
        .env("PRAXIS_STATE_DIR", state_dir)
        .args(args)
        .output()
        .expect("run praxis")
}

/// Write an owner-only credential file.
fn write_secret(path: &Path, contents: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create credential parent");
    }
    fs::write(path, contents).expect("write secret");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("chmod secret");
    }
}

/// Configure a context with an admin key.
fn configure_admin_context(config_dir: &Path, state_dir: &Path, admin_url: &str) -> PathBuf {
    let key_file = state_dir.join("credentials/admin.key");
    write_secret(
        &key_file,
        "padmin-0123456789ABCDEFGHIJ_abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG\n",
    );
    let output = run_cli(
        config_dir,
        state_dir,
        &[
            "config",
            "set-context",
            "demo",
            "--server",
            admin_url,
            "--admin-key-file",
            key_file.to_str().expect("utf-8 key path"),
        ],
    );
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let output = run_cli(config_dir, state_dir, &["config", "use-context", "demo"]);
    assert_eq!(output.status.code(), Some(0));
    key_file
}

/// Parse JSON stdout.
fn stdout_json(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).expect("JSON stdout")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_is_standalone_and_json_shaped() {
        let output = Command::new(PRAXIS)
            .env_clear()
            .args(["version"])
            .output()
            .expect("version");
        assert_eq!(output.status.code(), Some(0));
        assert_eq!(String::from_utf8_lossy(&output.stdout), "praxis 0.15.1\n");
        assert!(output.stderr.is_empty());

        let output = Command::new(PRAXIS)
            .env_clear()
            .args(["version", "--json"])
            .output()
            .expect("version json");
        assert_eq!(output.status.code(), Some(0));
        let value: Value = serde_json::from_slice(&output.stdout).expect("json");
        assert_eq!(value, json!({"name": "praxis", "version": "0.15.1"}));
    }

    #[test]
    fn context_lifecycle_is_secure_and_metadata_only() {
        let temp = tempfile::tempdir().expect("tempdir");
        let config_dir = temp.path().join("config");
        let state_dir = temp.path().join("state");
        let key_file = state_dir.join("credentials/admin.key");
        write_secret(&key_file, "padmin-id_secret\n");

        let output = run_cli(
            &config_dir,
            &state_dir,
            &[
                "config",
                "set-context",
                "demo",
                "--server",
                "http://127.0.0.1:9201",
                "--admin-key-file",
                key_file.to_str().unwrap(),
            ],
        );
        assert_eq!(
            output.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let config_file = fs::metadata(config_dir.join("config.yaml")).unwrap();
            assert_eq!(config_file.permissions().mode() & 0o777, 0o600);
            let config_dir_meta = fs::metadata(&config_dir).unwrap();
            assert_eq!(config_dir_meta.permissions().mode() & 0o777, 0o700);
        }

        let output = run_cli(&config_dir, &state_dir, &["config", "use-context", "demo"]);
        assert_eq!(output.status.code(), Some(0));

        let output = run_cli(&config_dir, &state_dir, &["config", "get-contexts", "--json"]);
        assert_eq!(output.status.code(), Some(0));
        let value = stdout_json(&output);
        let context = &value["contexts"][0];
        assert_eq!(context["name"], "demo");
        assert_eq!(context["credential_kind"], "admin_key");
        assert_eq!(context["current"], true);
        let rendered = value.to_string();
        assert!(!rendered.contains("admin.key"));
        assert!(!rendered.contains("padmin"));
        assert!(!rendered.contains("secret"));

        let output = run_cli(&config_dir, &state_dir, &["config", "current-context"]);
        assert_eq!(String::from_utf8_lossy(&output.stdout), "demo\n");

        let output = run_cli(&config_dir, &state_dir, &["config", "current-context", "--json"]);
        let value = stdout_json(&output);
        assert_eq!(value["name"], "demo");
        assert_eq!(value["credential_kind"], "admin_key");
        assert_eq!(value["current"], true);

        let output = run_cli(&config_dir, &state_dir, &["config", "delete-context", "demo"]);
        assert_eq!(output.status.code(), Some(0));
        let output = run_cli(&config_dir, &state_dir, &["config", "current-context"]);
        assert_eq!(output.status.code(), Some(2));
        assert!(key_file.exists(), "deleting a context must not delete credentials");
    }

    #[test]
    fn non_loopback_cleartext_context_is_rejected_before_writing() {
        let temp = tempfile::tempdir().expect("tempdir");
        let config_dir = temp.path().join("config");
        let output = run_cli(
            &config_dir,
            &temp.path().join("state"),
            &["config", "set-context", "remote", "--server", "http://192.0.2.10:9201"],
        );
        assert_eq!(output.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&output.stderr).contains("loopback"));
        assert!(!config_dir.join("config.yaml").exists());

        let output = run_cli(
            &config_dir,
            &temp.path().join("state"),
            &[
                "config",
                "set-context",
                "remote",
                "--server",
                "https://gateway.example.com",
            ],
        );
        assert_eq!(
            output.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn unsupported_quickstart_commands_and_flags_exit_two() {
        let temp = tempfile::tempdir().expect("tempdir");
        let config_dir = temp.path().join("config");
        let state_dir = temp.path().join("state");
        for (args, expected) in [
            (vec!["models", "register", "model-a"], "models list"),
            (
                vec!["subscriptions", "create", "--token-limit", "10"],
                "subscriptions list",
            ),
            (vec!["tenants", "list"], "tenants"),
            (vec!["metering"], "metering"),
            (vec!["budget"], "budget"),
            (vec!["quota"], "quota"),
            (vec!["guardrails"], "guardrails"),
            (vec!["mcp"], "mcp"),
            (vec!["deploy"], "deploy"),
            (vec!["init", "--agentic"], "agentic"),
            (vec!["run", "-c", "/tmp/praxis.yaml"], "generated core config/state"),
        ] {
            let output = run_cli(&config_dir, &state_dir, &args);
            assert_eq!(output.status.code(), Some(2), "{args:?}");
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(stderr.contains(expected), "{args:?}: {stderr}");
        }
        for flag in ["--owner", "--expires-in", "--token-limit"] {
            let output = run_cli(
                &config_dir,
                &state_dir,
                &[
                    "keys",
                    "create",
                    "--username",
                    "alice",
                    "--subscription",
                    "sub-a",
                    flag,
                    "value",
                ],
            );
            assert_eq!(output.status.code(), Some(2), "{flag}");
            assert!(String::from_utf8_lossy(&output.stderr).contains("not supported"));
        }
    }

    #[test]
    fn help_and_version_flags_succeed() {
        let output = Command::new(PRAXIS).arg("--help").output().expect("help");
        assert_eq!(output.status.code(), Some(0));
        let help = String::from_utf8_lossy(&output.stdout);
        assert!(help.contains("keys"));
        assert!(help.contains("config"));
        let output = Command::new(PRAXIS).arg("--version").output().expect("-V");
        assert_eq!(output.status.code(), Some(0));
        assert!(String::from_utf8_lossy(&output.stdout).contains("praxis 0.15.1"));
    }

    #[test]
    fn key_list_requires_context_and_a_secure_credential() {
        let temp = tempfile::tempdir().expect("tempdir");
        let config_dir = temp.path().join("config");
        let state_dir = temp.path().join("state");
        let output = run_cli(&config_dir, &state_dir, &["keys", "list"]);
        assert_eq!(output.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&output.stderr).contains("no current context"));

        let output = run_cli(
            &config_dir,
            &state_dir,
            &["config", "set-context", "demo", "--server", "http://127.0.0.1:9201"],
        );
        assert_eq!(output.status.code(), Some(0));
        let output = run_cli(&config_dir, &state_dir, &["keys", "list", "--context", "demo"]);
        assert_eq!(output.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&output.stderr).contains("no credential"));
    }

    #[test]
    fn key_create_writes_only_to_an_owner_only_file() {
        let temp = tempfile::tempdir().expect("tempdir");
        let config_dir = temp.path().join("config");
        let state_dir = temp.path().join("state");
        let secret = "sk-oai-demokey_supersecret";
        let fake = FakeAdmin::start(vec![CannedResponse::created(json!({
            "revision": 8,
            "api_key": {
                "id": "demokey",
                "username": "alice",
                "groups": ["ml"],
                "subscription": "sub-a",
                "status": "active",
                "key_hash": "must-not-leak",
                "source": {"file": "/tmp/must-not-leak"}
            },
            "plaintext": secret,
        }))]);
        configure_admin_context(&config_dir, &state_dir, &fake.url);
        let output_path = state_dir.join("credentials/demokey.key");

        let output = run_cli(
            &config_dir,
            &state_dir,
            &[
                "keys",
                "create",
                "--username",
                "alice",
                "--subscription",
                "sub-a",
                "--group",
                "ml",
                "--id",
                "demokey",
                "--output",
                output_path.to_str().unwrap(),
                "--json",
            ],
        );
        assert_eq!(
            output.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(!stdout.contains(secret), "{stdout}");
        assert!(!stdout.contains("must-not-leak"), "{stdout}");
        assert!(!stdout.contains("plaintext"), "{stdout}");
        assert!(!stdout.contains("key_hash"), "{stdout}");
        assert!(!stdout.contains("source"), "{stdout}");
        let value: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(value["api_key"]["id"], "demokey");
        assert_eq!(value["credential_file"], output_path.to_str().unwrap());
        assert_eq!(fs::read_to_string(&output_path).unwrap(), format!("{secret}\n"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(fs::metadata(&output_path).unwrap().permissions().mode() & 0o777, 0o600);
        }

        let requests = fake.requests();
        assert_eq!(requests.len(), 1);
        let request = &requests[0];
        assert!(request.request_line.starts_with("POST /admin/v1/api-keys HTTP/1.1"));
        assert!(
            request
                .headers
                .to_ascii_lowercase()
                .contains("authorization: bearer padmin-")
        );
        let body: Value = serde_json::from_str(&request.body).unwrap();
        assert_eq!(body["username"], "alice");
        assert_eq!(body["subscription"], "sub-a");
        assert_eq!(body["groups"], json!(["ml"]));
        assert_eq!(body["id"], "demokey");
        assert!(body.get("plaintext").is_none());
        assert!(body.get("key").is_none());
    }

    #[test]
    fn key_validation_reports_negative_results_without_echoing_the_key() {
        let temp = tempfile::tempdir().expect("tempdir");
        let config_dir = temp.path().join("config");
        let state_dir = temp.path().join("state");
        let key_file = state_dir.join("credentials/demokey.key");
        let submitted = "sk-oai-demokey_supersecret";
        write_secret(&key_file, &format!("{submitted}\n"));
        let fake = FakeAdmin::start(vec![CannedResponse::ok(json!({
            "valid": false,
            "reason": "revoked",
            "api_key": {
                "id": "demokey",
                "username": "alice",
                "key_hash": "must-not-leak",
                "source": {"file": "/tmp/must-not-leak"}
            },
            "revision": 9
        }))]);
        configure_admin_context(&config_dir, &state_dir, &fake.url);

        let output = run_cli(
            &config_dir,
            &state_dir,
            &["keys", "validate", "--key-file", key_file.to_str().unwrap(), "--json"],
        );
        assert_eq!(
            output.status.code(),
            Some(3),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(!stdout.contains(submitted), "{stdout}");
        assert!(!stdout.contains("must-not-leak"), "{stdout}");
        assert!(!stdout.contains("key_hash"), "{stdout}");
        assert!(!stdout.contains("source"), "{stdout}");
        let value: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(value["valid"], false);
        assert_eq!(value["reason"], "revoked");
        assert_eq!(value["api_key"]["id"], "demokey");
        assert!(value["api_key"].get("key_hash").is_none());
        assert!(value["api_key"].get("source").is_none());

        let requests = fake.requests();
        assert_eq!(requests.len(), 1);
        assert!(
            requests[0]
                .request_line
                .starts_with("POST /admin/v1/api-keys/validate HTTP/1.1")
        );
        let body: Value = serde_json::from_str(&requests[0].body).unwrap();
        assert_eq!(body["key"], submitted);
    }

    #[test]
    fn key_revoke_fetches_revision_and_sends_if_match() {
        let temp = tempfile::tempdir().expect("tempdir");
        let config_dir = temp.path().join("config");
        let state_dir = temp.path().join("state");
        let fake = FakeAdmin::start(vec![
            CannedResponse::ok(json!({"revision": 7, "api_key": {"id": "demokey"}})),
            CannedResponse::ok(json!({"revision": 8, "revoked": true})),
        ]);
        configure_admin_context(&config_dir, &state_dir, &fake.url);

        let output = run_cli(&config_dir, &state_dir, &["keys", "revoke", "demokey", "--json"]);
        assert_eq!(
            output.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let value = stdout_json(&output);
        assert_eq!(value, json!({"revision": 8, "revoked": true}));
        let requests = fake.requests();
        assert_eq!(requests.len(), 2);
        assert!(
            requests[0]
                .request_line
                .starts_with("GET /admin/v1/api-keys/demokey HTTP/1.1")
        );
        assert!(
            requests[1]
                .request_line
                .starts_with("POST /admin/v1/api-keys/demokey/revoke HTTP/1.1")
        );
        assert!(requests[1].headers.to_ascii_lowercase().contains("if-match: \"7\""));
    }

    #[test]
    fn catalog_and_audit_commands_preserve_envelopes_and_queries() {
        let temp = tempfile::tempdir().expect("tempdir");
        let config_dir = temp.path().join("config");
        let state_dir = temp.path().join("state");
        let fake = FakeAdmin::start(vec![
            CannedResponse::ok(json!({
                "revision": 3,
                "items": [{"id": "ns/model-a", "model_id": "model-a", "key_hash": "leak"}],
                "next_cursor": "next"
            })),
            CannedResponse::ok(json!({
                "revision": 3,
                "items": [{"id": "ns/sub-a", "priority": 0}],
                "next_cursor": null
            })),
            CannedResponse::ok(json!({
                "revision": 4,
                "items": [{"id": "event-a", "action": "api_key.revoke", "result": "allow"}],
                "next_cursor": null
            })),
        ]);
        configure_admin_context(&config_dir, &state_dir, &fake.url);

        let output = run_cli(&config_dir, &state_dir, &["models", "list", "--limit", "1", "--json"]);
        assert_eq!(output.status.code(), Some(0));
        let value = stdout_json(&output);
        assert_eq!(value["revision"], 3);
        assert_eq!(value["next_cursor"], "next");
        assert_eq!(value["items"][0]["id"], "ns/model-a");
        assert!(value["items"][0].get("key_hash").is_none());

        let output = run_cli(&config_dir, &state_dir, &["subscriptions", "list", "--json"]);
        assert_eq!(output.status.code(), Some(0));
        assert_eq!(stdout_json(&output)["items"][0]["id"], "ns/sub-a");

        let output = run_cli(
            &config_dir,
            &state_dir,
            &[
                "audit",
                "list",
                "--limit",
                "25",
                "--cursor",
                "cur",
                "--actor",
                "admin_key:key-a",
                "--action",
                "api_key.revoke",
                "--target",
                "api-key/demokey",
                "--json",
            ],
        );
        assert_eq!(output.status.code(), Some(0));
        assert_eq!(stdout_json(&output)["items"][0]["action"], "api_key.revoke");
        let requests = fake.requests();
        assert!(
            requests[0]
                .request_line
                .starts_with("GET /admin/v1/models?limit=1 HTTP/1.1")
        );
        assert!(
            requests[1]
                .request_line
                .starts_with("GET /admin/v1/subscriptions HTTP/1.1")
        );
        let audit_line = &requests[2].request_line;
        assert!(audit_line.starts_with("GET /admin/v1/audit?limit=25&cursor=cur&actor=admin_key%3Akey-a&action=api_key.revoke&target=api-key%2Fdemokey HTTP/1.1"), "{audit_line}");
    }

    #[test]
    fn unsafe_credential_file_is_refused_with_chmod_guidance() {
        let temp = tempfile::tempdir().expect("tempdir");
        let config_dir = temp.path().join("config");
        let state_dir = temp.path().join("state");
        let key_file = state_dir.join("credentials/admin.key");
        write_secret(&key_file, "padmin-id_secret\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&key_file, fs::Permissions::from_mode(0o644)).unwrap();
        }
        let output = run_cli(
            &config_dir,
            &state_dir,
            &[
                "config",
                "set-context",
                "demo",
                "--server",
                "http://127.0.0.1:9201",
                "--admin-key-file",
                key_file.to_str().unwrap(),
            ],
        );
        assert_eq!(output.status.code(), Some(0));
        let output = run_cli(&config_dir, &state_dir, &["keys", "list", "--context", "demo"]);
        assert_eq!(output.status.code(), Some(1));
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("chmod 0600"), "{stderr}");
        assert!(!stderr.contains("padmin-id_secret"), "{stderr}");
    }
}
