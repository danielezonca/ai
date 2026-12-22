// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Shared process, HTTP, and export helpers for real-binary server tests.

#![allow(dead_code, reason = "each integration-test crate uses a different helper subset")]
#![allow(
    clippy::cognitive_complexity,
    clippy::indexing_slicing,
    clippy::missing_assert_message,
    clippy::missing_docs_in_private_items,
    clippy::needless_pass_by_value,
    clippy::panic,
    clippy::too_many_lines,
    clippy::unwrap_used,
    reason = "integration tests favor direct assertions and linear scenarios"
)]

use std::{
    error::Error,
    fs::File,
    io::{Read as _, Write as _},
    net::{TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use serde_json::{Value, json};

/// Result type used by the integration tests.
pub(crate) type TestResult<T> = Result<T, Box<dyn Error>>;

/// Kill and reap a child process when a test exits.
pub(crate) struct ChildGuard {
    /// Owned child process.
    child: Child,
}

impl ChildGuard {
    /// Wrap a spawned child.
    pub(crate) fn new(child: Child) -> Self {
        Self { child }
    }

    /// Stop the child immediately and reap it.
    pub(crate) fn stop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _result = self.child.kill();
        }
        let _result = self.child.wait();
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Reserve an ephemeral loopback TCP port.
pub(crate) fn free_port() -> TestResult<u16> {
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    Ok(listener.local_addr()?.port())
}

/// Run the one-shot resource initializer.
pub(crate) fn run_init(
    binary: &str,
    seed_path: &Path,
    database_url: &str,
    bootstrap_file: &Path,
) -> TestResult<Output> {
    Ok(Command::new(binary)
        .args([
            "--init-resources",
            seed_path.to_str().ok_or("seed path")?,
            "--resource-db",
            database_url,
            "--admin-bootstrap-file",
            bootstrap_file.to_str().ok_or("bootstrap path")?,
        ])
        .output()?)
}

/// Start the real server with dedicated admin and consumer listeners.
#[expect(
    clippy::too_many_arguments,
    reason = "the process fixture has explicit listener inputs"
)]
pub(crate) fn start_gateway(
    binary: &str,
    config_path: &Path,
    database_url: &str,
    tenant_id: &str,
    instance_id: &str,
    admin_port: u16,
    consumer_port: u16,
    log_path: &Path,
) -> TestResult<ChildGuard> {
    let stdout = File::create(log_path)?;
    let stderr = stdout.try_clone()?;
    let child = Command::new(binary)
        .args(["--config", config_path.to_str().ok_or("config path")?])
        .env("PRAXIS_AI_RESOURCE_DB", database_url)
        .env("PRAXIS_AI_TENANT_ID", tenant_id)
        .env("PRAXIS_AI_INSTANCE_ID", instance_id)
        .env("PRAXIS_AI_ADMIN_ADDR", format!("127.0.0.1:{admin_port}"))
        .env("PRAXIS_AI_CONSUMER_ADDR", format!("127.0.0.1:{consumer_port}"))
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout))
        .stderr(Stdio::from(stderr))
        .spawn()?;
    Ok(ChildGuard::new(child))
}

/// Write a minimal core-only configuration for a real-binary test.
pub(crate) fn write_core_config(path: &Path, core_port: u16, marker: &str) -> TestResult<()> {
    std::fs::write(
        path,
        format!(
            "listeners:\n  - name: default\n    address: \"127.0.0.1:{core_port}\"\n    filter_chains: [main]\nfilter_chains:\n  - name: main\n    filters:\n      - filter: static_response\n        status: 404\n        body: '{{\"marker\":\"{marker}\"}}'\ninsecure_options:\n  allow_private_upstreams: true\n"
        ),
    )?;
    Ok(())
}

/// One HTTP/1.1 response with owned body bytes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct HttpResponse {
    /// Numeric status code.
    pub(crate) status: u16,
    /// Raw response head.
    pub(crate) head: String,
    /// Raw response body.
    pub(crate) body: Vec<u8>,
}

impl HttpResponse {
    /// Decode the body as JSON.
    pub(crate) fn json(&self) -> TestResult<Value> {
        Ok(serde_json::from_slice(&self.body)?)
    }

    /// Render the body lossily for assertion messages.
    pub(crate) fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

/// Send one HTTP/1.1 request with `Connection: close` and read the response.
pub(crate) fn http_request(
    port: u16,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> TestResult<HttpResponse> {
    let mut stream = TcpStream::connect(("127.0.0.1", port))?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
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
    let split = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or("missing HTTP response body")?;
    let head = String::from_utf8_lossy(&response[..split]).into_owned();
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|value| value.parse::<u16>().ok())
        .ok_or("missing HTTP status")?;
    Ok(HttpResponse {
        status,
        head,
        body: response[split + 4..].to_vec(),
    })
}

/// Send an authenticated admin request and decode its JSON response.
#[expect(clippy::too_many_arguments, reason = "the HTTP fixture mirrors request components")]
pub(crate) fn admin_json(
    port: u16,
    method: &str,
    path: &str,
    credential: &str,
    revision: Option<u64>,
    body: Option<&Value>,
) -> TestResult<(u16, Value)> {
    let authorization = format!("Bearer {credential}");
    let revision_header = revision.map(|value| format!("\"{value}\""));
    let encoded = body.map(serde_json::to_vec).transpose()?.unwrap_or_default();
    let mut headers = vec![
        ("Authorization", authorization.as_str()),
        ("Content-Type", "application/json"),
    ];
    if let Some(value) = revision_header.as_deref() {
        headers.push(("If-Match", value));
    }
    let response = http_request(port, method, path, &headers, &encoded)?;
    let status = response.status;
    let value = if response.body.is_empty() {
        Value::Null
    } else {
        response.json().map_err(|error| {
            format!(
                "admin response was not JSON (status {status}): {error}: {}",
                response.body_text()
            )
        })?
    };
    Ok((status, value))
}

/// Consume the one-time bootstrap credential and return the admin key.
pub(crate) fn bootstrap_admin(port: u16, bootstrap_credential: &str) -> TestResult<String> {
    let (status, body) = admin_json(
        port,
        "POST",
        "/admin/v1/bootstrap",
        bootstrap_credential,
        None,
        Some(&json!({"name": "integration-root"})),
    )?;
    if status != 200 {
        return Err(format!("bootstrap failed with {status}: {body}").into());
    }
    Ok(body
        .get("plaintext")
        .and_then(Value::as_str)
        .ok_or("bootstrap response missing plaintext")?
        .to_owned())
}

/// Create a consumer API key and return its plaintext.
#[expect(clippy::too_many_arguments, reason = "the API-key fixture mirrors the request body")]
pub(crate) fn create_consumer_key(
    port: u16,
    admin_key: &str,
    id: &str,
    username: &str,
    groups: &[&str],
    subscription: &str,
) -> TestResult<String> {
    let (status, body) = admin_json(
        port,
        "POST",
        "/admin/v1/api-keys",
        admin_key,
        None,
        Some(&json!({
            "id": id,
            "username": username,
            "groups": groups,
            "subscription": subscription,
        })),
    )?;
    if status != 201 {
        return Err(format!("API-key creation failed with {status}: {body}").into());
    }
    Ok(body
        .get("plaintext")
        .and_then(Value::as_str)
        .ok_or("API-key response missing plaintext")?
        .to_owned())
}

/// Wait for the admin listener and complete initial hydration.
#[expect(
    clippy::disallowed_methods,
    reason = "a synchronous subprocess test waits for the child"
)]
pub(crate) fn wait_for_bootstrap(port: u16, bootstrap_credential: &str, log_path: &Path) -> TestResult<()> {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Ok((status, body)) = admin_json(port, "GET", "/admin/v1/bootstrap", bootstrap_credential, None, None)
            && status == 200
            && body.get("bootstrap_available").and_then(Value::as_bool) == Some(true)
        {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "admin listener did not become ready:\n{}",
                std::fs::read_to_string(log_path).unwrap_or_default()
            )
            .into());
        }
        thread::sleep(Duration::from_millis(100));
    }
}

/// Wait until a persisted admin key can authenticate after a restart.
#[expect(
    clippy::disallowed_methods,
    reason = "a synchronous subprocess test waits for the child"
)]
pub(crate) fn wait_for_admin_key(port: u16, admin_key: &str, log_path: &Path) -> TestResult<()> {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Ok((status, _body)) = admin_json(port, "GET", "/admin/v1/upstreams", admin_key, None, None)
            && status == 200
        {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "admin key did not become ready:\n{}",
                std::fs::read_to_string(log_path).unwrap_or_default()
            )
            .into());
        }
        thread::sleep(Duration::from_millis(100));
    }
}

/// Wait until a core listener response contains `marker`.
#[expect(
    clippy::disallowed_methods,
    reason = "a synchronous subprocess test waits for reload"
)]
pub(crate) fn wait_for_core_marker(port: u16, marker: &str, log_path: &Path) -> TestResult<()> {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Ok(response) = http_request(port, "GET", "/", &[], &[])
            && response.body_text().contains(marker)
        {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "core config did not reload:\n{}",
                std::fs::read_to_string(log_path).unwrap_or_default()
            )
            .into());
        }
        thread::sleep(Duration::from_millis(100));
    }
}

/// Wait until the consumer listener returns a successful model list.
#[expect(
    clippy::disallowed_methods,
    reason = "a synchronous subprocess test waits for the child"
)]
pub(crate) fn wait_for_models(port: u16, key: &str, log_path: &Path) -> TestResult<()> {
    let deadline = Instant::now() + Duration::from_secs(30);
    let authorization = format!("Bearer {key}");
    loop {
        if let Ok(response) = http_request(
            port,
            "GET",
            "/v1/models",
            &[("Authorization", authorization.as_str())],
            &[],
        ) && response.status == 200
        {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "consumer listener did not become ready:\n{}",
                std::fs::read_to_string(log_path).unwrap_or_default()
            )
            .into());
        }
        thread::sleep(Duration::from_millis(100));
    }
}

/// A local OpenAI-compatible upstream that captures every request.
pub(crate) struct TestUpstream {
    /// Bound loopback port.
    pub(crate) port: u16,
    /// Captured raw requests.
    requests: Arc<Mutex<Vec<String>>>,
    /// Stop flag for the accept loop.
    stop: Arc<AtomicBool>,
    /// Accept-loop thread.
    thread: Option<thread::JoinHandle<()>>,
}

impl TestUpstream {
    /// Start an upstream that returns `body` for every request.
    pub(crate) fn start(body: &str) -> TestResult<Self> {
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        let port = listener.local_addr()?.port();
        listener.set_nonblocking(true)?;
        let requests = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let thread_requests = Arc::clone(&requests);
        let thread_stop = Arc::clone(&stop);
        let response_body = body.to_owned();
        let thread = thread::spawn(move || {
            accept_upstream_requests(&listener, &thread_requests, &thread_stop, &response_body);
        });
        Ok(Self {
            port,
            requests,
            stop,
            thread: Some(thread),
        })
    }

    /// Snapshot the captured requests.
    pub(crate) fn requests(&self) -> Vec<String> {
        self.requests
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Wait until at least `count` requests have arrived.
    #[expect(
        clippy::disallowed_methods,
        reason = "a synchronous test waits for its fixture upstream"
    )]
    pub(crate) fn wait_for_requests(&self, count: usize) -> TestResult<Vec<String>> {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let requests = self.requests();
            if requests.len() >= count {
                return Ok(requests);
            }
            if Instant::now() >= deadline {
                return Err(format!("upstream received {} requests, expected {count}", requests.len()).into());
            }
            thread::sleep(Duration::from_millis(25));
        }
    }
}

impl Drop for TestUpstream {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _result = thread.join();
        }
    }
}

/// Accept requests until the stop flag is set.
#[expect(clippy::disallowed_methods, reason = "a test fixture polls a nonblocking listener")]
fn accept_upstream_requests(
    listener: &TcpListener,
    requests: &Arc<Mutex<Vec<String>>>,
    stop: &Arc<AtomicBool>,
    response_body: &str,
) {
    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((mut stream, _peer)) => {
                let _result = stream.set_nonblocking(false);
                let _result = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let request = read_upstream_request(&mut stream);
                requests
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(request);
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response_body}",
                    response_body.len()
                );
                let _result = stream.write_all(response.as_bytes());
            },
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(10));
            },
            Err(_error) => break,
        }
    }
}

/// Read one complete HTTP request from a fixture connection.
fn read_upstream_request(stream: &mut TcpStream) -> String {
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
    String::from_utf8_lossy(&raw).into_owned()
}

/// Find a byte substring.
fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|window| window == needle)
}

/// Export the canonical secret-redacted resource graph through admin REST.
///
/// The export contains tenant identity and the five resource collections plus
/// API-key metadata. It intentionally excludes the serving instance ID, admin
/// state, audit records, instance metadata, revisions, and API-key
/// `created_at`/`last_used_at` timestamps. API-key hashes and plaintext are
/// never present in the admin responses used here.
pub(crate) fn export_resource_graph(admin_port: u16, admin_key: &str, tenant_id: &str) -> TestResult<Value> {
    let mut graph = serde_json::Map::new();
    graph.insert("tenant_id".to_owned(), json!(tenant_id));
    for collection in [
        "upstreams",
        "upstream-credentials",
        "auth-policies",
        "models",
        "subscriptions",
        "api-keys",
    ] {
        let items = export_collection(admin_port, admin_key, collection)?;
        graph.insert(collection.replace('-', "_"), Value::Array(items));
    }
    let mut graph = Value::Object(graph);
    canonicalize_graph(&mut graph);
    Ok(graph)
}

/// List every page of one admin resource collection.
fn export_collection(admin_port: u16, admin_key: &str, collection: &str) -> TestResult<Vec<Value>> {
    let mut items = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let path = cursor.as_ref().map_or_else(
            || format!("/admin/v1/{collection}?limit=200"),
            |cursor| format!("/admin/v1/{collection}?limit=200&cursor={cursor}"),
        );
        let (status, body) = admin_json(admin_port, "GET", &path, admin_key, None, None)?;
        if status != 200 {
            return Err(format!("export {collection} failed with {status}: {body}").into());
        }
        items.extend(
            body.get("items")
                .and_then(Value::as_array)
                .ok_or("export page missing items")?
                .iter()
                .cloned(),
        );
        cursor = body.get("next_cursor").and_then(Value::as_str).map(str::to_owned);
        if cursor.is_none() {
            return Ok(items);
        }
    }
}

/// Normalize resource ordering and remove documented non-contract metadata.
fn canonicalize_graph(graph: &mut Value) {
    if let Some(api_keys) = graph.get_mut("api_keys").and_then(Value::as_array_mut) {
        for key in api_keys {
            if let Some(object) = key.as_object_mut() {
                object.remove("key_hash");
                object.remove("source");
                object.remove("plaintext");
            }
            if let Some(metadata) = key.get_mut("metadata").and_then(Value::as_object_mut) {
                metadata.remove("created_at");
                metadata.remove("last_used_at");
            }
        }
    }
    strip_revisions(graph);
    if let Some(object) = graph.as_object_mut() {
        for collection in [
            "upstreams",
            "upstream_credentials",
            "auth_policies",
            "models",
            "subscriptions",
            "api_keys",
        ] {
            if let Some(items) = object.get_mut(collection).and_then(Value::as_array_mut) {
                items.sort_by_key(|item| item.get("id").and_then(Value::as_str).unwrap_or_default().to_owned());
            }
        }
    }
}

/// Recursively remove optimistic revisions from an exported graph.
fn strip_revisions(value: &mut Value) {
    match value {
        Value::Object(object) => {
            object.remove("revision");
            for child in object.values_mut() {
                strip_revisions(child);
            }
        },
        Value::Array(items) => {
            for item in items {
                strip_revisions(item);
            }
        },
        _ => {},
    }
}

/// Render an exported graph for assertion output and secret scans.
pub(crate) fn graph_text(graph: &Value) -> TestResult<String> {
    Ok(serde_json::to_string_pretty(graph)?)
}

/// Return the database URL for a SQLite file.
pub(crate) fn sqlite_url(path: &Path) -> String {
    format!("sqlite://{}?mode=rwc", path.display())
}

/// Build a path inside a test directory.
pub(crate) fn child_path(directory: &Path, name: &str) -> PathBuf {
    directory.join(name)
}
