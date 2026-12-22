// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Minimal bounded, secret-safe blocking HTTP client for the admin API.

use std::{fmt, fs, io::Read as _, time::Duration};

use reqwest::{
    blocking::{Client, ClientBuilder},
    header::{self, HeaderValue},
    redirect,
};
use serde_json::Value;
use url::Url;
use zeroize::Zeroizing;

use crate::{
    context::Context,
    error::{CliError, Result},
    output::sanitize_server_text,
};

/// Maximum accepted management response body.
pub const MAX_RESPONSE_BYTES: u64 = 4 * 1024 * 1024;
/// TCP connect timeout.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
/// Total request timeout.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
/// Stable CLI user agent.
pub const USER_AGENT: &str = concat!("praxis/", env!("CARGO_PKG_VERSION"));

/// Process crypto-provider operations needed before building an HTTP client.
pub trait CryptoProvider {
    /// Install the process provider.
    fn install(&self);
    /// Whether the compiled-in Praxis provider is the process default.
    fn is_installed(&self) -> bool;
}

/// Production `praxis-tls` OpenSSL-backed provider.
#[derive(Clone, Copy, Debug, Default)]
pub struct PraxisCryptoProvider;

impl CryptoProvider for PraxisCryptoProvider {
    fn install(&self) {
        let _installed_here = praxis_tls::provider::install();
    }

    fn is_installed(&self) -> bool {
        praxis_tls::provider::installed()
    }
}

/// Install and verify the process crypto provider.
///
/// # Errors
///
/// Returns an operational error when the Praxis OpenSSL provider is not the
/// process-wide default after installation.
pub fn ensure_crypto_provider() -> Result<()> {
    ensure_provider(&PraxisCryptoProvider)
}

/// Ensure `provider` is installed before running `build`.
fn with_provider_then<T>(provider: &impl CryptoProvider, build: impl FnOnce() -> Result<T>) -> Result<T> {
    ensure_provider(provider)?;
    build()
}

/// Install and verify a provider.
fn ensure_provider(provider: &impl CryptoProvider) -> Result<()> {
    provider.install();
    if provider.is_installed() {
        Ok(())
    } else {
        Err(CliError::operational(
            "the Praxis OpenSSL crypto provider is unavailable; no HTTP request was sent",
        ))
    }
}

/// One secret value with redacted formatting.
pub struct SecretValue(Zeroizing<String>);

impl SecretValue {
    /// Wrap a secret read from an owner-only file.
    #[must_use]
    pub fn new(value: String) -> Self {
        Self(Zeroizing::new(value))
    }

    /// Borrow the secret for request construction.
    #[must_use]
    pub fn expose(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretValue([REDACTED])")
    }
}

/// Credential used to authenticate admin requests.
pub enum Credential {
    /// No credential configured.
    None,
    /// A `padmin-...` admin key.
    AdminKey(SecretValue),
    /// The one-time bootstrap token.
    BootstrapToken(SecretValue),
}

impl Credential {
    /// Stable non-secret credential kind.
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::AdminKey(_) => "admin_key",
            Self::BootstrapToken(_) => "bootstrap_token",
        }
    }

    /// Borrow the secret for request construction and redaction.
    #[must_use]
    pub fn secret(&self) -> Option<&str> {
        match self {
            Self::None => None,
            Self::AdminKey(secret) | Self::BootstrapToken(secret) => Some(secret.expose()),
        }
    }
}

impl fmt::Debug for Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credential")
            .field("kind", &self.kind())
            .finish_non_exhaustive()
    }
}

/// One successful HTTP response with a parsed JSON body.
#[derive(Clone, Eq, PartialEq)]
pub struct ApiResponse {
    /// HTTP status code.
    pub status: u16,
    /// Parsed JSON body, or `Value::Null` when empty.
    pub body: Value,
}

impl fmt::Debug for ApiResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiResponse")
            .field("status", &self.status)
            .field("body", &"[JSON body omitted]")
            .finish()
    }
}

/// Which configured origin a client targets.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ApiOrigin {
    /// The admin API origin.
    Admin,
    /// The consumer API origin.
    Consumer,
}

/// Blocking HTTP client bound to one context origin.
pub struct HttpClient {
    /// Reqwest client built after provider installation.
    client: Client,
    /// Selected base origin.
    base: Url,
    /// Which logical API this client targets.
    origin: ApiOrigin,
    /// Credential for admin requests.
    credential: Credential,
}

impl fmt::Debug for HttpClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpClient")
            .field("base", &self.base.as_str())
            .field("origin", &self.origin)
            .field("credential", &self.credential)
            .finish_non_exhaustive()
    }
}

impl HttpClient {
    /// Build an admin client after validating transport and installing the provider.
    ///
    /// # Errors
    ///
    /// Returns an error before constructing the client when the context has a
    /// non-loopback cleartext origin, the provider is unavailable, or the CA
    /// file is invalid.
    pub fn new(context: &Context, credential: Credential) -> Result<Self> {
        Self::with_provider(context, credential, &PraxisCryptoProvider)
    }

    /// Build a client for the requested origin with a bounded request timeout.
    ///
    /// # Errors
    ///
    /// Returns an error before constructing the client when the context has a
    /// non-loopback cleartext origin, the provider is unavailable, or the CA
    /// file is invalid.
    pub fn with_timeout(
        context: &Context,
        credential: Credential,
        origin: ApiOrigin,
        timeout: Duration,
    ) -> Result<Self> {
        Self::build(context, credential, origin, timeout, &PraxisCryptoProvider)
    }

    /// Build a client using an injected provider (for tests).
    fn with_provider(context: &Context, credential: Credential, provider: &impl CryptoProvider) -> Result<Self> {
        Self::build(context, credential, ApiOrigin::Admin, REQUEST_TIMEOUT, provider)
    }

    /// Build one client after the transport and provider gates.
    fn build(
        context: &Context,
        credential: Credential,
        origin: ApiOrigin,
        timeout: Duration,
        provider: &impl CryptoProvider,
    ) -> Result<Self> {
        context.validate_transport()?;
        let raw = match origin {
            ApiOrigin::Admin => &context.admin_url,
            ApiOrigin::Consumer => &context.consumer_url,
        };
        let base = Url::parse(raw).map_err(|_error| CliError::operational("invalid API URL in context"))?;
        let ca_file = context.ca_file.clone();
        let client = with_provider_then(provider, || build_client(ca_file.as_deref(), timeout))?;
        Ok(Self {
            client,
            base,
            origin,
            credential,
        })
    }

    /// Perform an admin GET request.
    ///
    /// # Errors
    ///
    /// Returns a bounded, non-secret error for transport, HTTP, or JSON
    /// failures.
    pub fn get(&self, path: &str, query: &[(String, String)], extra_secret: Option<&str>) -> Result<ApiResponse> {
        self.request(reqwest::Method::GET, path, query, None, None, extra_secret)
    }

    /// Probe one path and return the HTTP status, including error statuses.
    ///
    /// A syntactically valid HTTP response of any status proves reachability.
    /// The body is bounded and discarded without being parsed or echoed.
    ///
    /// # Errors
    ///
    /// Returns a bounded, non-secret error for transport or oversized-body
    /// failures.
    pub fn probe(&self, path: &str) -> Result<u16> {
        let url = self.url(path, &[]);
        let request = self.base_request(reqwest::Method::GET, url)?;
        let secrets = self.redaction_values(None);
        let response = request.send().map_err(|error| {
            let message = error.without_url().to_string();
            CliError::operational(format!(
                "HTTP request failed: {}",
                sanitize_server_text(&message, &secrets)
            ))
        })?;
        let status = response.status().as_u16();
        let mut bytes = Vec::new();
        response
            .take(MAX_RESPONSE_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| {
                CliError::operational(format!(
                    "could not read HTTP response: {}",
                    sanitize_server_text(&error.to_string(), &secrets)
                ))
            })?;
        if bytes.len() as u64 > MAX_RESPONSE_BYTES {
            return Err(CliError::operational(format!(
                "HTTP response exceeded the {MAX_RESPONSE_BYTES} byte limit (HTTP {status})"
            )));
        }
        Ok(status)
    }

    /// Perform an admin POST request with an optional JSON body and revision.
    ///
    /// # Errors
    ///
    /// Returns a bounded, non-secret error for transport, HTTP, or JSON
    /// failures.
    pub fn post(
        &self,
        path: &str,
        body: Option<&Value>,
        if_match: Option<u64>,
        extra_secret: Option<&str>,
    ) -> Result<ApiResponse> {
        self.request(reqwest::Method::POST, path, &[], body, if_match, extra_secret)
    }

    /// Perform one admin request.
    #[expect(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "one bounded request path keeps auth, redaction, and limits together"
    )]
    fn request(
        &self,
        method: reqwest::Method,
        path: &str,
        query: &[(String, String)],
        body: Option<&Value>,
        if_match: Option<u64>,
        extra_secret: Option<&str>,
    ) -> Result<ApiResponse> {
        let url = self.url(path, query);
        let mut request = self.base_request(method, url)?;
        if let Some(revision) = if_match {
            request = request.header(header::IF_MATCH, format!("\"{revision}\""));
        }
        if let Some(body) = body {
            let encoded = serde_json::to_vec(body)
                .map_err(|error| CliError::operational(format!("could not encode request JSON: {error}")))?;
            request = request.header(header::CONTENT_TYPE, "application/json").body(encoded);
        }

        let secrets = self.redaction_values(extra_secret);
        let response = request.send().map_err(|error| {
            let message = error.without_url().to_string();
            CliError::operational(format!(
                "HTTP request failed: {}",
                sanitize_server_text(&message, &secrets)
            ))
        })?;
        let status = response.status();
        let request_id = response
            .headers()
            .get("x-request-id")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        if response
            .content_length()
            .is_some_and(|length| length > MAX_RESPONSE_BYTES)
        {
            return Err(CliError::operational(format!(
                "HTTP response exceeded the {MAX_RESPONSE_BYTES} byte limit (HTTP {status})"
            )));
        }
        let mut bytes = Vec::new();
        response
            .take(MAX_RESPONSE_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| {
                CliError::operational(format!(
                    "could not read HTTP response: {}",
                    sanitize_server_text(&error.to_string(), &secrets)
                ))
            })?;
        if bytes.len() as u64 > MAX_RESPONSE_BYTES {
            return Err(CliError::operational(format!(
                "HTTP response exceeded the {MAX_RESPONSE_BYTES} byte limit (HTTP {status})"
            )));
        }
        let body = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes)
                .map_err(|_error| CliError::operational(format!("server returned invalid JSON (HTTP {status})")))?
        };
        if !status.is_success() {
            return Err(http_error(status.as_u16(), request_id.as_deref(), &body, &secrets));
        }
        Ok(ApiResponse {
            status: status.as_u16(),
            body,
        })
    }

    /// Build a request with the stable headers and configured credential.
    fn base_request(&self, method: reqwest::Method, url: Url) -> Result<reqwest::blocking::RequestBuilder> {
        let mut request = self
            .client
            .request(method, url)
            .header(header::ACCEPT, "application/json")
            .header(header::CACHE_CONTROL, "no-store")
            .header(header::USER_AGENT, USER_AGENT);
        if let Some(token) = self.credential.secret() {
            let header_text = Zeroizing::new(format!("Bearer {token}"));
            let mut value = HeaderValue::from_str(header_text.as_str())
                .map_err(|_error| CliError::operational("credential cannot be encoded as an HTTP header"))?;
            value.set_sensitive(true);
            request = request.header(header::AUTHORIZATION, value);
        }
        Ok(request)
    }

    /// Redact credential and request-secret values from a JSON document.
    pub fn redact_json(&self, value: &mut Value, extra_secret: Option<&str>) {
        let secrets = self.redaction_values(extra_secret);
        crate::output::redact_json_secrets(value, &secrets);
    }

    /// Build an absolute URL from the selected origin and request path.
    fn url(&self, path: &str, query: &[(String, String)]) -> Url {
        let mut url = self.base.clone();
        url.set_path(path);
        if query.is_empty() {
            url.set_query(None);
        } else {
            let mut serializer = url::form_urlencoded::Serializer::new(String::new());
            for (name, value) in query {
                serializer.append_pair(name, value);
            }
            url.set_query(Some(&serializer.finish()));
        }
        url
    }

    /// Borrow the credential and per-request secret for redaction.
    fn redaction_values<'a>(&'a self, extra_secret: Option<&'a str>) -> Vec<&'a str> {
        let mut values = Vec::with_capacity(2);
        if let Some(secret) = self.credential.secret() {
            values.push(secret);
        }
        if let Some(secret) = extra_secret.filter(|secret| !secret.is_empty()) {
            values.push(secret);
        }
        values
    }
}

/// Build the reqwest client after provider installation.
fn build_client(ca_file: Option<&std::path::Path>, timeout: Duration) -> Result<Client> {
    let mut builder = ClientBuilder::new()
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(timeout)
        .redirect(redirect::Policy::none())
        .no_proxy()
        .use_rustls_tls();
    if let Some(path) = ca_file {
        let pem = fs::read(path)
            .map_err(|error| CliError::operational(format!("could not read CA file {}: {error}", path.display())))?;
        let certificate = reqwest::Certificate::from_pem(&pem)
            .map_err(|_error| CliError::operational(format!("invalid PEM CA certificate in {}", path.display())))?;
        builder = builder.add_root_certificate(certificate);
    }
    builder
        .build()
        .map_err(|error| CliError::operational(format!("could not build HTTP client: {error}")))
}

/// Convert a non-success response into a bounded, redacted error.
fn http_error(status: u16, header_request_id: Option<&str>, body: &Value, secrets: &[&str]) -> CliError {
    let error = body.get("error");
    let code = error
        .and_then(|value| value.get("code"))
        .and_then(Value::as_str)
        .map(|value| sanitize_server_text(value, secrets));
    let message = error
        .and_then(|value| value.get("message"))
        .and_then(Value::as_str)
        .map(|value| sanitize_server_text(value, secrets));
    let request_id = error
        .and_then(|value| value.get("request_id"))
        .and_then(Value::as_str)
        .or(header_request_id)
        .map(|value| sanitize_server_text(value, secrets));

    let mut rendered = format!("request failed (HTTP {status})");
    if let Some(value) = code.as_deref().filter(|code| !code.is_empty()) {
        rendered.push_str(": ");
        rendered.push_str(value);
    }
    if let Some(message) = message.filter(|message| !message.is_empty()) {
        rendered.push_str(": ");
        rendered.push_str(&message);
    }
    if let Some(request_id) = request_id.filter(|request_id| !request_id.is_empty()) {
        rendered.push_str(" (request_id=");
        rendered.push_str(&request_id);
        rendered.push(')');
    }
    CliError::operational_http(rendered, status, code)
}

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    reason = "tests"
)]
mod tests {
    use std::{
        cell::RefCell,
        io::{Read as _, Write as _},
        net::TcpListener,
        thread,
    };

    use super::*;

    /// Provider double that records install/build ordering.
    struct FakeProvider {
        /// Whether installation succeeds.
        succeeds: bool,
        /// Recorded events.
        events: RefCell<Vec<&'static str>>,
        /// Whether the provider reports itself installed.
        installed: std::cell::Cell<bool>,
    }

    impl FakeProvider {
        fn new(succeeds: bool) -> Self {
            Self {
                succeeds,
                events: RefCell::new(Vec::new()),
                installed: std::cell::Cell::new(false),
            }
        }
    }

    impl CryptoProvider for FakeProvider {
        fn install(&self) {
            self.events.borrow_mut().push("install");
            if self.succeeds {
                self.installed.set(true);
            }
        }

        fn is_installed(&self) -> bool {
            self.installed.get()
        }
    }

    #[test]
    fn provider_is_installed_before_client_construction() {
        let provider = FakeProvider::new(true);
        let built = with_provider_then(&provider, || {
            provider.events.borrow_mut().push("build");
            Ok(())
        });
        assert!(built.is_ok());
        assert_eq!(&*provider.events.borrow(), &["install", "build"]);
    }

    #[test]
    fn unavailable_provider_fails_before_client_construction() {
        let provider = FakeProvider::new(false);
        let mut builds = 0_u8;
        let result = with_provider_then(&provider, || {
            builds = builds.saturating_add(1);
            Ok(())
        });
        assert!(result.is_err());
        assert_eq!(builds, 0, "no client may be built without the provider");
        let message = result.err().map_or_else(String::new, |error| error.to_string());
        assert!(message.contains("no HTTP request was sent"), "{message}");
        assert!(!message.contains("secret"), "{message}");
    }

    #[test]
    fn non_loopback_cleartext_context_is_rejected_before_client_construction() {
        let mut context = Context::new("http://127.0.0.1:9201", None).unwrap();
        context.admin_url = "http://192.0.2.10:9201".to_owned();
        let mut builds = 0_u8;
        let result = with_provider_then(&PraxisCryptoProvider, || {
            builds = builds.saturating_add(1);
            HttpClient::with_provider(&context, Credential::None, &PraxisCryptoProvider)
        });
        assert!(result.is_err());
        assert_eq!(builds, 1, "the closure is entered only after the provider gate");
        let message = result.err().map_or_else(String::new, |error| error.to_string());
        assert!(message.contains("loopback"), "{message}");
    }

    /// One canned HTTP exchange.
    #[derive(Clone)]
    struct Fixture {
        /// Request line and headers/body captured from the socket.
        request: std::sync::Arc<std::sync::Mutex<String>>,
        /// Response body to return.
        response_body: String,
        /// Response status line.
        status: String,
    }

    impl Fixture {
        /// Serve exactly one request on an ephemeral loopback port.
        fn serve(&self) -> (String, thread::JoinHandle<()>) {
            let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
            let address = listener.local_addr().expect("address");
            let request = std::sync::Arc::clone(&self.request);
            let response_body = self.response_body.clone();
            let status = self.status.clone();
            let handle = thread::spawn(move || {
                let (mut stream, _) = listener.accept().expect("accept");
                let mut buffer = Vec::new();
                let mut chunk = [0_u8; 4096];
                loop {
                    let read = stream.read(&mut chunk).expect("read");
                    if read == 0 {
                        break;
                    }
                    buffer.extend_from_slice(&chunk[..read]);
                    if buffer.windows(4).any(|window| window == b"\r\n\r\n") {
                        break;
                    }
                }
                *request.lock().expect("request lock") = String::from_utf8_lossy(&buffer).into_owned();
                let response = format!(
                    "HTTP/1.1 {}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nx-request-id: req-test\r\nconnection: close\r\n\r\n{}",
                    status,
                    response_body.len(),
                    response_body
                );
                stream.write_all(response.as_bytes()).expect("write");
                stream.flush().expect("flush");
            });
            (format!("http://{address}"), handle)
        }
    }

    #[test]
    fn requests_carry_auth_accept_no_store_and_bounded_json() {
        let fixture = Fixture {
            request: std::sync::Arc::new(std::sync::Mutex::new(String::new())),
            response_body: r#"{"revision":1,"items":[],"next_cursor":null}"#.to_owned(),
            status: "200 OK".to_owned(),
        };
        let (base, handle) = fixture.serve();
        let context = Context::new(&base, None).unwrap();
        let client = HttpClient::with_provider(
            &context,
            Credential::AdminKey(SecretValue::new("padmin-id_secret".to_owned())),
            &PraxisCryptoProvider,
        )
        .unwrap();
        let response = client
            .get("/admin/v1/api-keys", &[("limit".to_owned(), "50".to_owned())], None)
            .unwrap();
        handle.join().unwrap();
        assert_eq!(response.status, 200);
        let request = fixture.request.lock().expect("request lock").clone();
        assert!(
            request.starts_with("GET /admin/v1/api-keys?limit=50 HTTP/1.1"),
            "{request}"
        );
        let lower = request.to_ascii_lowercase();
        assert!(lower.contains("authorization: bearer padmin-id_secret"), "{request}");
        assert!(lower.contains("accept: application/json"), "{request}");
        assert!(lower.contains("cache-control: no-store"), "{request}");
        assert!(lower.contains("user-agent: praxis/"), "{request}");
    }

    #[test]
    fn errors_use_the_envelope_and_never_dump_the_raw_body() {
        let fixture = Fixture {
            request: std::sync::Arc::new(std::sync::Mutex::new(String::new())),
            response_body: r#"{"error":{"code":"revision_conflict","message":"secret-in-message","request_id":"req-body"},"raw":"RAW-BODY-MUST-NOT-APPEAR"}"#.to_owned(),
            status: "409 Conflict".to_owned(),
        };
        let (base, handle) = fixture.serve();
        let context = Context::new(&base, None).unwrap();
        let client = HttpClient::with_provider(
            &context,
            Credential::AdminKey(SecretValue::new("secret-in-message".to_owned())),
            &PraxisCryptoProvider,
        )
        .unwrap();
        let error = client
            .post(
                "/admin/v1/api-keys",
                Some(&serde_json::json!({"username":"alice"})),
                Some(7),
                None,
            )
            .expect_err("HTTP error");
        handle.join().unwrap();
        let message = error.to_string();
        assert!(message.contains("HTTP 409"), "{message}");
        assert!(message.contains("revision_conflict"), "{message}");
        assert!(message.contains("req-body"), "{message}");
        assert!(!message.contains("secret-in-message"), "{message}");
        assert!(!message.contains("RAW-BODY-MUST-NOT-APPEAR"), "{message}");
    }

    #[test]
    fn if_match_and_path_are_sent_exactly() {
        let fixture = Fixture {
            request: std::sync::Arc::new(std::sync::Mutex::new(String::new())),
            response_body: r#"{"revision":8,"revoked":true}"#.to_owned(),
            status: "200 OK".to_owned(),
        };
        let (base, handle) = fixture.serve();
        let context = Context::new(&base, None).unwrap();
        let client = HttpClient::with_provider(&context, Credential::None, &PraxisCryptoProvider).unwrap();
        client
            .post("/admin/v1/api-keys/demokey/revoke", None, Some(7), None)
            .unwrap();
        handle.join().unwrap();
        let request = fixture.request.lock().expect("request lock").clone();
        assert!(
            request.starts_with("POST /admin/v1/api-keys/demokey/revoke HTTP/1.1"),
            "{request}"
        );
        assert!(request.to_ascii_lowercase().contains("if-match: \"7\""), "{request}");
    }

    #[test]
    fn invalid_json_errors_do_not_echo_the_body() {
        let fixture = Fixture {
            request: std::sync::Arc::new(std::sync::Mutex::new(String::new())),
            response_body: "SECRET-NOT-JSON".to_owned(),
            status: "200 OK".to_owned(),
        };
        let (base, handle) = fixture.serve();
        let context = Context::new(&base, None).unwrap();
        let client = HttpClient::with_provider(&context, Credential::None, &PraxisCryptoProvider).unwrap();
        let error = client.get("/admin/v1/models", &[], None).expect_err("invalid JSON");
        handle.join().unwrap();
        assert!(!error.to_string().contains("SECRET-NOT-JSON"));
        assert!(error.to_string().contains("invalid JSON"));
    }

    #[test]
    fn oversized_response_is_rejected_before_the_body_is_read() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let address = listener.local_addr().expect("address");
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut buffer = [0_u8; 4096];
            let _read = stream.read(&mut buffer).expect("read request");
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                MAX_RESPONSE_BYTES + 1
            );
            stream.write_all(response.as_bytes()).expect("write headers");
            stream.flush().expect("flush");
        });
        let context = Context::new(&format!("http://{address}"), None).unwrap();
        let client = HttpClient::with_provider(&context, Credential::None, &PraxisCryptoProvider).unwrap();
        let error = client.get("/admin/v1/models", &[], None).expect_err("oversized");
        handle.join().unwrap();
        let message = error.to_string();
        assert!(message.contains("byte limit"), "{message}");
        assert!(!message.contains("content-length"), "{message}");
    }
}
