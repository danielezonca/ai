// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Real-binary end-to-end coverage for the standalone `praxis` CLI.
//!
//! The test builds on the server's existing process/upstream fixtures. It is
//! skipped unless `PRAXIS_CLI_BIN` points at a freshly built `praxis` binary;
//! the server binary comes from `CARGO_BIN_EXE_praxis-ai`.

#![cfg(feature = "store-sqlite")]
#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::missing_assert_message,
    clippy::panic,
    clippy::too_many_lines,
    clippy::unwrap_used,
    reason = "end-to-end acceptance favors direct assertions"
)]

mod support;

use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    thread,
    time::{Duration, Instant},
};

use serde_json::{Value, json};
use support::{TestUpstream, admin_json, http_request};

/// Run the CLI with an isolated config/state environment.
fn run_cli(config_dir: &Path, state_root: &Path, args: &[&str]) -> Output {
    Command::new(cli_binary())
        .env("PRAXIS_CONFIG_DIR", config_dir)
        .env("PRAXIS_STATE_DIR", state_root)
        .args(args)
        .output()
        .expect("run praxis")
}

/// Resolve the CLI binary under test.
fn cli_binary() -> String {
    std::env::var("PRAXIS_CLI_BIN").expect("PRAXIS_CLI_BIN")
}

/// Assert success and return stdout.
fn ok(output: &Output) -> String {
    assert_eq!(
        output.status.code(),
        Some(0),
        "stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// Parse JSON stdout.
#[track_caller]
fn json_stdout(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "JSON stdout failed: {error}\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

/// Read a one-line credential.
fn read_key(path: &Path) -> String {
    let value = fs::read_to_string(path).expect("read key");
    value.trim_end_matches(['\r', '\n']).to_owned()
}

/// Whether a process is alive and not a zombie.
fn process_alive(pid: u64) -> bool {
    let output = Command::new("ps")
        .args(["-p", &pid.to_string(), "-o", "stat="])
        .output()
        .expect("ps");
    if !output.status.success() {
        return false;
    }
    let stat = String::from_utf8_lossy(&output.stdout);
    let stat = stat.trim();
    !stat.is_empty() && !stat.starts_with('Z')
}

/// Terminate a CLI-started server and wait for the exact process to exit.
#[expect(clippy::disallowed_methods, reason = "a synchronous test waits for process exit")]
fn stop_server(pid: u64, admin_port: u16) {
    let _status = Command::new("kill").args(["-TERM", &pid.to_string()]).status();
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if !process_alive(pid) {
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    if process_alive(pid) {
        let _status = Command::new("kill").args(["-KILL", &pid.to_string()]).status();
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if std::net::TcpStream::connect(("127.0.0.1", admin_port)).is_err() {
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[expect(
        clippy::cognitive_complexity,
        reason = "one end-to-end scenario keeps the complete lifecycle assertion together"
    )]
    fn cli_init_run_bootstrap_keys_chat_restart_and_revoke() -> Result<(), Box<dyn std::error::Error>> {
        if std::env::var_os("PRAXIS_CLI_BIN").is_none() {
            return Ok(());
        }
        let server = env!("CARGO_BIN_EXE_praxis-ai");
        let directory = tempfile::tempdir()?;
        let config_dir = directory.path().join("config");
        let state_root = directory.path().join("state-root");
        let state = state_root.join("demo");
        fs::create_dir_all(&config_dir)?;
        fs::create_dir_all(&state_root)?;
        let upstream_token = "cli-e2e-upstream-token";
        let upstream_token_path = directory.path().join("upstream-token");
        fs::write(&upstream_token_path, format!("{upstream_token}\n"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&upstream_token_path, fs::Permissions::from_mode(0o600))?;
        }
        let upstream_body = json!({
            "id": "chatcmpl-cli-e2e",
            "object": "chat.completion",
            "model": "provider/model-a",
            "choices": [{
                "index": 0,
                "message": {"role": "assistant", "content": "hello from mock upstream"},
                "finish_reason": "stop"
            }],
            "usage": {"prompt_tokens": 7, "completion_tokens": 5, "total_tokens": 12}
        })
        .to_string();
        let upstream = TestUpstream::start(&upstream_body)?;

        let init = run_cli(
            &config_dir,
            &state_root,
            &[
                "init",
                "demo",
                "--mode",
                "host",
                "--state-dir",
                state.to_str().unwrap(),
                "--tenant-id",
                "tenant-a",
                "--instance-id",
                "gateway-a",
                "--namespace",
                "ns",
                "--upstream-host",
                "127.0.0.1",
                "--upstream-port",
                &upstream.port.to_string(),
                "--upstream-token-file",
                upstream_token_path.to_str().unwrap(),
                "--model-id",
                "model-a",
                "--target-model",
                "provider/model-a",
                "--binary",
                server,
            ],
        );
        ok(&init);
        let runtime: Value = serde_json::from_slice(&fs::read(state.join("runtime.json"))?)?;
        let admin_port = u16::try_from(runtime["ports"]["admin"].as_u64().unwrap())?;
        let consumer_port = u16::try_from(runtime["ports"]["consumer"].as_u64().unwrap())?;

        let run = run_cli(
            &config_dir,
            &state_root,
            &["run", "--mode", "host", "--binary", server, "--json"],
        );
        ok(&run);
        let run_json = json_stdout(&run);
        assert_eq!(run_json["ready"], true);
        assert_eq!(run_json["already_running"], false);
        assert!(run_json["host"]["pid"].as_u64().unwrap() > 1);
        let first_pid = run_json["host"]["pid"].as_u64().unwrap();
        let pid_file = PathBuf::from(run_json["host"]["pid_file"].as_str().unwrap());
        let pid_record: Value = serde_json::from_slice(&fs::read(&pid_file)?)?;
        assert_eq!(pid_record["pid"].as_u64().unwrap(), first_pid);
        assert_eq!(pid_record["tenant_id"], "tenant-a");
        assert_eq!(pid_record["instance_id"], "gateway-a");

        let bootstrap_token = read_key(&state.join("secrets/bootstrap-token"));
        let (status, status_body) = admin_json(admin_port, "GET", "/admin/v1/status", &bootstrap_token, None, None)?;
        assert_eq!(status, 200, "{status_body}");
        assert_eq!(status_body["tenant_id"], "tenant-a");
        assert_eq!(status_body["bootstrap_consumed"], false);

        let ready = run_cli(&config_dir, &state_root, &["ready", "--json"]);
        let ready_json = json_stdout(&ready);
        assert_eq!(ready_json["identity"]["tenant_id"], "tenant-a");
        assert_eq!(ready_json["bootstrap"]["bootstrapped"], false);

        let admin_key_path = state.join("credentials/admin.key");
        let bootstrap = run_cli(
            &config_dir,
            &state_root,
            &["admin", "bootstrap", "--name", "demo-admin"],
        );
        let bootstrap_json = json_stdout(&bootstrap);
        assert_eq!(bootstrap_json["admin_key"]["id"].as_str().unwrap().len(), 20);
        assert_eq!(bootstrap_json["credential_file"], admin_key_path.to_str().unwrap());
        assert!(bootstrap_json.get("plaintext").is_none());
        let admin_key = read_key(&admin_key_path);
        assert!(admin_key.starts_with("padmin-"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(fs::metadata(&admin_key_path)?.permissions().mode() & 0o777, 0o600);
        }
        let (status, _) = admin_json(admin_port, "GET", "/admin/v1/status", &bootstrap_token, None, None)?;
        assert_eq!(status, 401, "consumed bootstrap token must not read status");

        let consumer_key_path = directory.path().join("demokey.key");
        let create = run_cli(
            &config_dir,
            &state_root,
            &[
                "keys",
                "create",
                "--username",
                "alice",
                "--group",
                "ml",
                "--subscription",
                "ns/demo-subscription",
                "--id",
                "demokey",
                "--output",
                consumer_key_path.to_str().unwrap(),
                "--json",
            ],
        );
        let create_json = json_stdout(&create);
        assert_eq!(create_json["api_key"]["id"], "demokey");
        assert!(create_json.get("plaintext").is_none());
        let consumer_key = read_key(&consumer_key_path);
        let validate = run_cli(
            &config_dir,
            &state_root,
            &[
                "keys",
                "validate",
                "--key-file",
                consumer_key_path.to_str().unwrap(),
                "--json",
            ],
        );
        assert_eq!(json_stdout(&validate)["valid"], true);

        let models = run_cli(&config_dir, &state_root, &["models", "list", "--json"]);
        let models = json_stdout(&models);
        assert!(
            models["items"]
                .as_array()
                .unwrap()
                .iter()
                .any(|item| item["id"] == "ns/demo-model" && item["target_model"] == "provider/model-a")
        );
        let subscriptions = run_cli(&config_dir, &state_root, &["subscriptions", "list", "--json"]);
        assert!(
            json_stdout(&subscriptions)["items"]
                .as_array()
                .unwrap()
                .iter()
                .any(|item| item["id"] == "ns/demo-subscription")
        );

        let authorization = format!("Bearer {consumer_key}");
        let response = http_request(
            consumer_port,
            "GET",
            "/v1/models",
            &[("Authorization", &authorization)],
            &[],
        )?;
        assert_eq!(response.status, 200, "{}", response.body_text());
        let consumer_models: Value = serde_json::from_slice(&response.body)?;
        assert_eq!(consumer_models["data"][0]["id"], "model-a");
        assert_eq!(consumer_models["data"][0]["ready"], true);

        let chat_request = br#"{"model":"model-a-alias","messages":[{"role":"user","content":"ping"}],"stream":false}"#;
        let response = http_request(
            consumer_port,
            "POST",
            "/v1/chat/completions",
            &[("Authorization", &authorization), ("Content-Type", "application/json")],
            chat_request,
        )?;
        assert_eq!(response.status, 200, "{}", response.body_text());
        let body = response.body_text();
        assert!(body.contains("hello from mock upstream"), "{body}");
        let captured = upstream.wait_for_requests(1)?;
        let captured = captured.join("\n");
        assert!(captured.contains("provider/model-a"), "{captured}");
        let captured_lower = captured.to_ascii_lowercase();
        assert!(captured_lower.contains(&format!("authorization: bearer {upstream_token}")));
        assert!(!captured.contains(&consumer_key), "{captured}");
        assert!(!captured_lower.contains("x-api-key"), "{captured}");

        let second = run_cli(
            &config_dir,
            &state_root,
            &["run", "--mode", "host", "--binary", server, "--json"],
        );
        let second_json = json_stdout(&second);
        assert_eq!(second_json["already_running"], true);
        assert_eq!(second_json["host"]["pid"].as_u64().unwrap(), first_pid);

        // Losing the PID record must not cause a duplicate writer: the endpoint
        // probe adopts the healthy matching instance without inventing a PID.
        fs::remove_file(&pid_file)?;
        let probe_only = run_cli(
            &config_dir,
            &state_root,
            &["run", "--mode", "host", "--binary", server, "--json"],
        );
        let probe_json = json_stdout(&probe_only);
        assert_eq!(probe_json["already_running"], true);
        assert!(probe_json["host"]["pid"].is_null());
        assert!(
            !pid_file.exists(),
            "probe-only adoption must not synthesize a PID record"
        );

        stop_server(first_pid, admin_port);
        let restarted = run_cli(
            &config_dir,
            &state_root,
            &["run", "--mode", "host", "--binary", server, "--json"],
        );
        let restarted_json = json_stdout(&restarted);
        assert_eq!(restarted_json["ready"], true);
        let final_pid = restarted_json["host"]["pid"].as_u64().unwrap();
        let ready = run_cli(&config_dir, &state_root, &["ready", "--json"]);
        assert_eq!(json_stdout(&ready)["bootstrap"]["bootstrapped"], true);
        let admin_keys = run_cli(&config_dir, &state_root, &["admin", "keys", "list", "--json"]);
        assert!(
            json_stdout(&admin_keys)["items"]
                .as_array()
                .unwrap()
                .iter()
                .any(|item| item["id"] == bootstrap_json["admin_key"]["id"])
        );
        let consumer_models = http_request(
            consumer_port,
            "GET",
            "/v1/models",
            &[("Authorization", &authorization)],
            &[],
        )?;
        assert_eq!(consumer_models.status, 200);
        let chat = http_request(
            consumer_port,
            "POST",
            "/v1/chat/completions",
            &[("Authorization", &authorization), ("Content-Type", "application/json")],
            chat_request,
        )?;
        assert_eq!(chat.status, 200);

        let revoke = run_cli(&config_dir, &state_root, &["keys", "revoke", "demokey"]);
        ok(&revoke);
        let validate = run_cli(
            &config_dir,
            &state_root,
            &[
                "keys",
                "validate",
                "--key-file",
                consumer_key_path.to_str().unwrap(),
                "--json",
            ],
        );
        assert_eq!(validate.status.code(), Some(3));
        assert_eq!(json_stdout(&validate)["reason"], "revoked");
        let revoked_models = http_request(
            consumer_port,
            "GET",
            "/v1/models",
            &[("Authorization", &authorization)],
            &[],
        )?;
        assert_eq!(revoked_models.status, 401);
        let audit = run_cli(
            &config_dir,
            &state_root,
            &["audit", "list", "--action", "api_key.revoke", "--json"],
        );
        assert!(
            json_stdout(&audit)["items"]
                .as_array()
                .unwrap()
                .iter()
                .any(|item| item["action"] == "api_key.revoke" && item["result"] == "allow")
        );

        let (status, _) = admin_json(admin_port, "GET", "/admin/v1/status", &admin_key, None, None)?;
        assert_eq!(status, 200);
        stop_server(final_pid, admin_port);
        Ok(())
    }
}
