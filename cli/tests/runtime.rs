// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Lifecycle, locking, and bootstrap reconciliation contract tests.

#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::missing_assert_message,
    clippy::panic,
    clippy::too_many_lines,
    clippy::unwrap_used,
    reason = "integration tests favor direct process and JSON assertions"
)]

use std::{
    fs::{self, File},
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
use sha2::{Digest as _, Sha256};

/// Path to the built CLI binary.
const PRAXIS: &str = env!("CARGO_BIN_EXE_praxis");

/// One recorded HTTP request.
#[derive(Clone, Debug, Default)]
struct RecordedRequest {
    /// Request line.
    request_line: String,
    /// Request body.
    body: String,
}

/// A loopback HTTP fixture that records requests and returns canned replies.
struct FakeServer {
    /// Base URL.
    url: String,
    /// Recorded requests.
    requests: Arc<Mutex<Vec<RecordedRequest>>>,
    /// Stop flag.
    stop: Arc<AtomicBool>,
}

impl FakeServer {
    /// Serve `responses.len()` requests.
    fn start(responses: Vec<(&'static str, Value)>) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind fake server");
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
                        let recorded = read_request(&mut stream);
                        thread_requests.lock().expect("requests").push(recorded);
                        if let Some((status, body)) = responses.get(served) {
                            respond(&mut stream, status, body);
                        }
                        served = served.saturating_add(1);
                    },
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => thread::yield_now(),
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

impl Drop for FakeServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

/// Read one HTTP request.
fn read_request(stream: &mut TcpStream) -> RecordedRequest {
    stream.set_nonblocking(false).expect("blocking");
    stream.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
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
    RecordedRequest { request_line, body }
}

/// Write one canned response.
fn respond(stream: &mut TcpStream, status: &str, body: &Value) {
    let body = body.to_string();
    let raw = format!(
        "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(raw.as_bytes()).expect("write response");
    stream.flush().expect("flush response");
}

/// Run the CLI with an isolated config/state environment.
fn run_cli(config_dir: &Path, state_root: &Path, args: &[&str]) -> Output {
    Command::new(PRAXIS)
        .env("PRAXIS_CONFIG_DIR", config_dir)
        .env("PRAXIS_STATE_DIR", state_root)
        .args(args)
        .output()
        .expect("run praxis")
}

/// Write an owner-only file.
fn write_secret(path: &Path, contents: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("parent");
    }
    fs::write(path, contents).expect("write");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("chmod");
    }
}

/// Parse JSON stdout.
fn stdout_json(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).expect("JSON stdout")
}

/// Compute the server-compatible verifier.
fn key_hash(key_id: &str, secret: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"praxis-admin-key\0");
    hasher.update(key_id.as_bytes());
    hasher.update([0]);
    hasher.update(secret.as_bytes());
    let digest = hasher.finalize();
    let mut output = String::new();
    for byte in digest {
        output.push(char::from_digit(u32::from(byte >> 4), 16).unwrap());
        output.push(char::from_digit(u32::from(byte & 0x0F), 16).unwrap());
    }
    output
}

/// Initialize an isolated host state directory.
fn init_state(temp: &Path) -> (PathBuf, PathBuf) {
    let config_dir = temp.join("config");
    let state_root = temp.join("state-root");
    let upstream = temp.join("upstream-token");
    write_secret(&upstream, "upstream-token\n");
    let output = run_cli(
        &config_dir,
        &state_root,
        &[
            "init",
            "demo",
            "--mode",
            "host",
            "--binary",
            "/bin/echo",
            "--upstream-token-file",
            upstream.to_str().unwrap(),
        ],
    );
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let state = state_root.join("demo");
    (state, config_dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn init_is_idempotent_and_enforces_state_force_rules() {
        let temp = tempfile::tempdir().unwrap();
        let (state, config_dir) = init_state(temp.path());
        let runtime_path = state.join("runtime.json");
        let first: Value = serde_json::from_slice(&fs::read(&runtime_path).unwrap()).unwrap();
        let output = run_cli(
            &config_dir,
            &temp.path().join("state-root"),
            &["init", "demo", "--mode", "host", "--binary", "/bin/echo"],
        );
        assert_eq!(
            output.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let second: Value = serde_json::from_slice(&fs::read(&runtime_path).unwrap()).unwrap();
        assert_eq!(first, second, "same state must be reused, not reallocated");
        assert!(!state.join("initialized.json").exists());

        let other = temp.path().join("other-state");
        let output = run_cli(
            &config_dir,
            &temp.path().join("state-root"),
            &[
                "init",
                "demo",
                "--mode",
                "host",
                "--state-dir",
                other.to_str().unwrap(),
                "--binary",
                "/bin/echo",
            ],
        );
        assert_eq!(output.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&output.stderr).contains("--force"));

        let output = run_cli(
            &config_dir,
            &temp.path().join("state-root"),
            &[
                "init",
                "demo",
                "--mode",
                "host",
                "--state-dir",
                other.to_str().unwrap(),
                "--binary",
                "/bin/echo",
                "--force",
            ],
        );
        assert_eq!(
            output.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(other.join("runtime.json").is_file());
    }

    #[test]
    fn init_refuses_to_regenerate_an_initialized_store() {
        let temp = tempfile::tempdir().unwrap();
        let (state, config_dir) = init_state(temp.path());
        fs::write(state.join("initialized.json"), b"{}").unwrap();
        let output = run_cli(
            &config_dir,
            &temp.path().join("state-root"),
            &["init", "demo", "--mode", "host", "--binary", "/bin/echo", "--force"],
        );
        assert_eq!(output.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&output.stderr).contains("already initialized"));
    }

    #[test]
    fn ready_and_health_normalize_status_and_reachability() {
        let temp = tempfile::tempdir().unwrap();
        let (_state, config_dir) = init_state(temp.path());
        let fake = FakeServer::start(vec![
            (
                "200 OK",
                json!({
                    "tenant_id": "tenant-a",
                    "instance_id": "gateway-a",
                    "ready": true,
                    "hydration": "ready",
                    "revision": 4,
                    "bootstrap_consumed": false
                }),
            ),
            (
                "200 OK",
                json!({
                    "tenant_id": "tenant-a",
                    "instance_id": "gateway-a",
                    "ready": true,
                    "hydration": "ready",
                    "revision": 4,
                    "bootstrap_consumed": false
                }),
            ),
            ("401 Unauthorized", json!({"error": {"code": "unauthorized"}})),
        ]);
        let state = temp.path().join("state-root/demo");
        let bootstrap = state.join("secrets/bootstrap-token");
        let output = run_cli(
            &config_dir,
            &temp.path().join("state-root"),
            &[
                "config",
                "set-context",
                "demo",
                "--server",
                &fake.url,
                "--bootstrap-token-file",
                bootstrap.to_str().unwrap(),
            ],
        );
        assert_eq!(output.status.code(), Some(0));
        let output = run_cli(
            &config_dir,
            &temp.path().join("state-root"),
            &["ready", "--once", "--json"],
        );
        assert_eq!(
            output.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let ready = stdout_json(&output);
        assert_eq!(ready["identity"]["tenant_id"], "tenant-a");
        assert_eq!(ready["bootstrap"]["bootstrapped"], false);
        assert_eq!(ready["bootstrap"]["bootstrap_available"], true);

        let output = run_cli(&config_dir, &temp.path().join("state-root"), &["health", "--json"]);
        assert_eq!(
            output.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let health = stdout_json(&output);
        assert_eq!(health["admin"]["reachable"], true);
        assert_eq!(health["admin"]["http_status"], 200);
        assert_eq!(health["consumer"]["reachable"], true);
        assert_eq!(health["consumer"]["http_status"], 401);
        let requests = fake.requests();
        assert!(
            requests
                .iter()
                .any(|request| request.request_line.starts_with("GET /admin/v1/status "))
        );
        assert!(
            requests
                .iter()
                .any(|request| request.request_line.starts_with("GET /v1/models "))
        );
        assert!(requests.iter().all(|request| !request.body.contains("bootstrap")));
    }

    #[test]
    fn bootstrap_marker_mismatch_fails_without_a_request() {
        let temp = tempfile::tempdir().unwrap();
        let (state, config_dir) = init_state(temp.path());
        let fake = FakeServer::start(Vec::new());
        let bootstrap = state.join("secrets/bootstrap-token");
        let output = run_cli(
            &config_dir,
            &temp.path().join("state-root"),
            &[
                "config",
                "set-context",
                "demo",
                "--server",
                &fake.url,
                "--bootstrap-token-file",
                bootstrap.to_str().unwrap(),
            ],
        );
        assert_eq!(output.status.code(), Some(0));
        let key_id = "0123456789ABCDEFGHIJ";
        let secret = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ";
        let key_path = state.join("credentials/admin.key");
        write_secret(&key_path, &format!("padmin-{key_id}_{secret}\n"));
        let marker = json!({
            "version": 1,
            "phase": "post_in_flight",
            "context": "demo",
            "state_dir": state,
            "destination": key_path,
            "key_id": "different-key-id",
            "key_hash": "0".repeat(64),
        });
        fs::write(state.join("bootstrap-pending.json"), marker.to_string()).unwrap();
        let output = run_cli(&config_dir, &temp.path().join("state-root"), &["admin", "bootstrap"]);
        assert_eq!(output.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&output.stderr).contains("bootstrap_state_conflict"));
        assert!(fake.requests().is_empty(), "mismatch must make zero requests");
        assert!(key_path.exists());
        assert!(state.join("bootstrap-pending.json").exists());
    }

    #[test]
    fn post_in_flight_missing_key_fails_without_a_request() {
        let temp = tempfile::tempdir().unwrap();
        let (state, config_dir) = init_state(temp.path());
        let fake = FakeServer::start(Vec::new());
        let bootstrap = state.join("secrets/bootstrap-token");
        let output = run_cli(
            &config_dir,
            &temp.path().join("state-root"),
            &[
                "config",
                "set-context",
                "demo",
                "--server",
                &fake.url,
                "--bootstrap-token-file",
                bootstrap.to_str().unwrap(),
            ],
        );
        assert_eq!(output.status.code(), Some(0));
        let marker = json!({
            "version": 1,
            "phase": "post_in_flight",
            "context": "demo",
            "state_dir": state,
            "destination": state.join("credentials/admin.key"),
            "key_id": "0123456789ABCDEFGHIJ",
            "key_hash": key_hash("0123456789ABCDEFGHIJ", "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ"),
        });
        fs::write(state.join("bootstrap-pending.json"), marker.to_string()).unwrap();
        let output = run_cli(&config_dir, &temp.path().join("state-root"), &["admin", "bootstrap"]);
        assert_eq!(output.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&output.stderr).contains("bootstrap_key_missing"));
        assert!(fake.requests().is_empty(), "missing key must make zero requests");
        assert!(state.join("bootstrap-pending.json").exists());
        assert!(!state.join("credentials/admin.key").exists());
    }

    #[test]
    fn ambiguous_bootstrap_post_retries_the_identical_key_material() {
        let temp = tempfile::tempdir().unwrap();
        let (state, config_dir) = init_state(temp.path());
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut first, _) = listener.accept().unwrap();
            let first_request = read_request(&mut first);
            drop(first);
            let (mut second, _) = listener.accept().unwrap();
            let second_request = read_request(&mut second);
            let body: Value = serde_json::from_str(&first_request.body).unwrap();
            let key_id = body["key_id"].as_str().unwrap();
            let response = json!({
                "revision": 2,
                "admin_key": {
                    "id": key_id,
                    "name": "initial-admin",
                    "scopes": ["resources:read"],
                    "status": "active",
                    "created_at": "2026-01-01T00:00:00Z",
                    "last_used_at": null,
                    "expires_at": null,
                    "revoked_at": null,
                    "revision": 2
                }
            });
            respond(&mut second, "200 OK", &response);
            (first_request, second_request)
        });
        let fake_url = format!("http://{address}");
        let bootstrap = state.join("secrets/bootstrap-token");
        let output = run_cli(
            &config_dir,
            &temp.path().join("state-root"),
            &[
                "config",
                "set-context",
                "demo",
                "--server",
                &fake_url,
                "--bootstrap-token-file",
                bootstrap.to_str().unwrap(),
            ],
        );
        assert_eq!(output.status.code(), Some(0));
        let output = run_cli(&config_dir, &temp.path().join("state-root"), &["admin", "bootstrap"]);
        assert_eq!(
            output.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let (first, second) = server.join().unwrap();
        assert!(first.request_line.starts_with("POST /admin/v1/bootstrap "));
        assert_eq!(first.body, second.body, "retry must reuse the identical request");
        let body: Value = serde_json::from_str(&first.body).unwrap();
        assert!(body.get("key_id").is_some());
        assert!(body.get("key_hash").is_some());
        assert!(body.get("plaintext").is_none());
        assert!(body.get("key").is_none());
        let key_path = state.join("credentials/admin.key");
        let key = read_secret_for_test(&key_path);
        assert!(key.starts_with("padmin-"));
        assert!(key.contains(body["key_id"].as_str().unwrap()));
        assert!(!state.join("bootstrap-pending.json").exists());
        let context_text = fs::read_to_string(config_dir.join("config.yaml")).unwrap();
        assert!(context_text.contains("kind: admin_key"));
        assert!(!context_text.contains(key.trim()));
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(!stdout.contains(key.trim()));
    }

    /// Read a test credential without enforcing production permissions.
    fn read_secret_for_test(path: &Path) -> String {
        fs::read_to_string(path).unwrap()
    }

    #[test]
    fn different_bootstrap_key_conflict_stops_without_retry() {
        let temp = tempfile::tempdir().unwrap();
        let (state, config_dir) = init_state(temp.path());
        let fake = FakeServer::start(vec![(
            "409 Conflict",
            json!({"error": {"code": "bootstrap_key_conflict", "message": "different key"}}),
        )]);
        let bootstrap = state.join("secrets/bootstrap-token");
        let output = run_cli(
            &config_dir,
            &temp.path().join("state-root"),
            &[
                "config",
                "set-context",
                "demo",
                "--server",
                &fake.url,
                "--bootstrap-token-file",
                bootstrap.to_str().unwrap(),
            ],
        );
        assert_eq!(output.status.code(), Some(0));
        let output = run_cli(&config_dir, &temp.path().join("state-root"), &["admin", "bootstrap"]);
        assert_eq!(output.status.code(), Some(1));
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("bootstrap_key_conflict"), "{stderr}");
        assert!(stderr.contains("restore the original admin key"), "{stderr}");
        let requests = fake.requests();
        assert_eq!(requests.len(), 1, "conflict must not be retried");
        let body: Value = serde_json::from_str(&requests[0].body).unwrap();
        let marker: Value = serde_json::from_slice(&fs::read(state.join("bootstrap-pending.json")).unwrap()).unwrap();
        assert_eq!(marker["phase"], "post_in_flight");
        assert_eq!(marker["key_id"], body["key_id"]);
        assert_eq!(marker["key_hash"], body["key_hash"]);
        let key = read_secret_for_test(&state.join("credentials/admin.key"));
        assert!(key.contains(body["key_id"].as_str().unwrap()));
        assert!(!String::from_utf8_lossy(&output.stdout).contains(key.trim()));
    }

    #[test]
    fn state_lock_timeout_precedes_mutation_or_requests() {
        let temp = tempfile::tempdir().unwrap();
        let (state, config_dir) = init_state(temp.path());
        let fake = FakeServer::start(Vec::new());
        let bootstrap = state.join("secrets/bootstrap-token");
        let output = run_cli(
            &config_dir,
            &temp.path().join("state-root"),
            &[
                "config",
                "set-context",
                "demo",
                "--server",
                &fake.url,
                "--bootstrap-token-file",
                bootstrap.to_str().unwrap(),
            ],
        );
        assert_eq!(output.status.code(), Some(0));
        let lock_path = state.join("run.lock");
        let lock = File::options()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&lock_path)
            .unwrap();
        lock.lock().unwrap();
        let output = run_cli(
            &config_dir,
            &temp.path().join("state-root"),
            &["admin", "bootstrap", "--lock-timeout", "0"],
        );
        assert_eq!(output.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&output.stderr).contains("state_lock_timeout"));
        assert!(fake.requests().is_empty());
        assert!(!state.join("credentials/admin.key").exists());
        assert!(!state.join("bootstrap-pending.json").exists());
        lock.unlock().unwrap();
    }

    #[test]
    fn dry_run_container_plan_has_no_seed_in_serving_container() {
        let temp = tempfile::tempdir().unwrap();
        let config_dir = temp.path().join("config");
        let state_root = temp.path().join("state-root");
        let output = run_cli(
            &config_dir,
            &state_root,
            &[
                "init",
                "demo",
                "--mode",
                "container",
                "--runtime",
                "podman",
                "--image",
                "praxis-ai:demo",
            ],
        );
        assert_eq!(
            output.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let output = run_cli(
            &config_dir,
            &state_root,
            &["run", "--mode", "container", "--dry-run", "--json"],
        );
        assert_eq!(
            output.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let plan = stdout_json(&output);
        assert_eq!(
            plan["init_archive_entries"],
            json!(["praxis.yaml", "upstream-token", "resources.yaml", "bootstrap-token"])
        );
        let server_argv = plan["server_argv"].to_string();
        assert!(!server_argv.contains("bootstrap-token"));
        assert!(!server_argv.contains("resources.yaml"));
        assert_eq!(plan["mount"], "/var/lib/praxis");
    }
}
