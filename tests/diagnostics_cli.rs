use std::{fs, process::Command};

use serde_json::Value;

#[test]
fn doctor_scans_workspace_defaults_without_exposing_values_or_changing_files() {
    let workspace = tempfile::tempdir().unwrap();
    let mcp = r#"{"mcpServers":{
        "local":{"command":"runner","args":["FAKE_SECRET_COMMAND"],"env":{"STRIPE_SECRET_KEY":"FAKE_SECRET_STRIPE"}},
        "wrapped":{"command":"sorka","args":["proxy"]},
        "remote":{"url":"https://example.invalid"}
    },"apiKey":"FAKE_SECRET_CAMEL"}"#;
    let env = "OPENAI_API_KEY=FAKE_SECRET_OPENAI\nGITHUB_TOKEN=${GITHUB_TOKEN}\n";
    fs::write(workspace.path().join(".mcp.json"), mcp).unwrap();
    fs::write(workspace.path().join(".env"), env).unwrap();
    fs::write(
        workspace.path().join(".claude.json"),
        r#"{"env":{"GITHUB_TOKEN":"FAKE_SECRET_HOME"}}"#,
    )
    .unwrap();

    let run = Command::new(env!("CARGO_BIN_EXE_sorka"))
        .arg("doctor")
        .current_dir(workspace.path())
        .env("HOME", workspace.path())
        .output()
        .unwrap();
    assert!(run.status.success());
    assert!(run.stderr.is_empty());
    let output = String::from_utf8(run.stdout).unwrap();
    assert!(output.contains("Security Grade: F"));
    assert!(output.contains("Configs scanned: 2 | Unwrapped MCP servers: 2"));
    assert!(output.contains("Plaintext secret-like values: 3 (redacted)"));
    assert!(output.contains("Allowlist or domain policy: missing"));
    assert!(output.contains("sorka wrap --profile secrets-only --"));
    assert!(output.contains("shipmate.agency"));
    assert!(!output.contains("FAKE_SECRET_"));
    assert_eq!(
        fs::read_to_string(workspace.path().join(".mcp.json")).unwrap(),
        mcp
    );
    assert_eq!(
        fs::read_to_string(workspace.path().join(".env")).unwrap(),
        env
    );
    assert_eq!(fs::read_dir(workspace.path()).unwrap().count(), 3);
}

#[test]
fn doctor_accepts_an_explicit_file_and_detects_an_allowlist() {
    let workspace = tempfile::tempdir().unwrap();
    let config = workspace.path().join("test.json");
    fs::write(
        &config,
        r#"{"secrets":{"CREDENTIAL":{"value":"FAKE_SECRET_LITERAL","scope":{"hosts":["example.invalid"]}}}}"#,
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_sorka"))
        .args(["doctor", "--dry-run"])
        .arg(config)
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("Allowlist or domain policy: found"));
    assert!(stdout.contains("Plaintext secret-like values: 1 (redacted)"));
    assert!(!stdout.contains("FAKE_SECRET_LITERAL"));
}

#[cfg(unix)]
#[test]
fn doctor_skips_a_symlink_without_scanning_its_target() {
    let workspace = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let config = home.path().join(".claude.json");
    fs::write(&config, r#"{"env":{"GITHUB_TOKEN":"FAKE_SECRET_HOME"}}"#).unwrap();
    std::os::unix::fs::symlink(config, workspace.path().join(".mcp.json")).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_sorka"))
        .arg("doctor")
        .current_dir(workspace.path())
        .env("HOME", home.path())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stderr.is_empty());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("Configs scanned: 0"));
    assert!(stdout.contains("Configs skipped (unreadable, invalid, or unsafe path): 1"));
    assert!(!stdout.contains("FAKE_SECRET_HOME"));
}

#[test]
fn demo_runs_the_broker_and_prints_a_signed_denial_receipt() {
    let workspace = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_sorka"))
        .arg("demo")
        .env_clear()
        .current_dir(workspace.path())
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", output);
    assert!(output.stderr.is_empty());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.starts_with("Sealed credential: veil_sec_"));
    assert!(stdout.contains("Untrusted email:"));
    assert!(stdout.contains("Blocked HTTP tool call: I3_AUTHORITY_VIOLATION ("));
    assert!(stdout.contains("µs)"));
    assert!(!stdout.contains("sk_live_demo_"));
    let receipt: Value = serde_json::from_str(stdout.lines().last().unwrap()).unwrap();
    assert_eq!(receipt["summary"]["secrets_sealed"], 1);
    assert_eq!(receipt["summary"]["authorized_unseals"], 0);
    assert_eq!(
        receipt["summary"]["blocked_by_code"]["I3_AUTHORITY_VIOLATION"],
        1
    );
    assert_eq!(receipt["summary"]["final_context_integrity"], "UNTRUSTED");
    assert_eq!(receipt["sig"].as_str().unwrap().len(), 64);
    assert_eq!(fs::read_dir(workspace.path()).unwrap().count(), 0);
}
