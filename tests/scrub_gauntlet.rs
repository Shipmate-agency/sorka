use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use sorka::{
    providers::{match_provider, PROVIDER_REGISTRY},
    scrub::scrub,
};
use std::{
    fs,
    io::Write,
    process::{Command, Stdio},
    time::Instant,
};

// 125 Git blob IDs, UUIDv5 request IDs, SHA-256 digests, and MD5 digests each.
const BENIGN: &str = include_str!("fixtures/scrub-benign.txt");
const MASK: &str = "[REDACTED]";
const SEC: &str = "veil_sec_123456789abc_a0a1a2a3a4a5a6a7";
const DAT: &str = "veil_dat_123456789abc_a0a1a2a3a4a5a6a7";

fn corpus() -> Vec<(String, String)> {
    let mut cases = Vec::new();
    for provider in PROVIDER_REGISTRY {
        let suffix = format!("synthetic{}0123456789", provider.provider_id);
        let (context, value) = match provider.value_prefixes.first() {
            Some(prefix) if prefix.ends_with("://") => (
                String::new(),
                format!("{prefix}user:{suffix}@example.invalid/db"),
            ),
            Some(prefix) => (String::new(), format!("{prefix}{suffix}")),
            None => (format!("{}=", provider.env_names[0]), suffix),
        };
        cases.push((format!("{context}{value}"), format!("{context}{MASK}")));
    }
    for value in [
        "sk_test_syntheticStripe",
        "rk_live_syntheticRestricted",
        "rk_test_syntheticRestricted",
        "whsec_syntheticWebhook",
        "eyJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJ0ZXN0In0.c2ln",
        "redis://user:synthetic@redis.invalid/0",
        "rediss://:synthetic@redis.invalid/1",
        "mysql://user:synthetic@mysql.invalid/db",
        "mongodb://user:synthetic@mongo.invalid/db",
        "-----BEGIN RSA PRIVATE KEY-----\r\nc3ludGhldGlj\r\n-----END RSA PRIVATE KEY-----",
    ] {
        cases.push((value.into(), MASK.into()));
    }
    for (context, value) in [
        ("Authorization: bEaReR ", "opaqueExample0123"),
        ("Authorization: Basic ", "dXNlcjpmaWN0aW9uYWw="),
        ("SERVICE_PREFIX_API_KEY=", "opaqueExample4567"),
    ] {
        cases.push((format!("{context}{value}"), format!("{context}{MASK}")));
    }
    cases.push((
        "export ACME_API_KEY=\"quoted value\"".into(),
        format!("export ACME_API_KEY=\"{MASK}\""),
    ));
    cases.push((
        STANDARD.encode("INFO { \"key\": \"whsec_encodedToken\" }"),
        MASK.into(),
    ));
    cases.push((
        URL_SAFE_NO_PAD.encode(b"\xff\xff ? PREFIX_API_KEY=encodedExample"),
        MASK.into(),
    ));
    cases
}

#[test]
fn cold_log_gauntlet() {
    let cases = corpus();
    assert_eq!(cases.len(), 50);
    for (index, (input, expected)) in cases.iter().enumerate() {
        let mut output = Vec::new();
        let stats = scrub(input.as_bytes(), &mut output).unwrap();
        assert_eq!(output, expected.as_bytes(), "canary {index}");
        assert_eq!(stats.redactions, 1, "canary {index}");
    }
    assert_eq!(BENIGN.lines().count(), 500);
    let mut output = Vec::new();
    let stats = scrub(BENIGN.as_bytes(), &mut output).unwrap();
    assert_eq!(output, BENIGN.as_bytes());
    assert_eq!(stats.redactions, 0);
    eprintln!("50/50 synthetic canaries (100%); 0/500 benign false positives (0.00%)");
}

#[test]
fn every_registered_prefix_and_redis_provider() {
    assert_eq!(
        match_provider("CUSTOM_DSN", "redis://example.invalid")
            .unwrap()
            .provider_id,
        "database"
    );
    for provider in PROVIDER_REGISTRY {
        for prefix in provider.value_prefixes {
            let value = format!("{prefix}synthetic0123456789");
            let mut output = Vec::new();
            scrub(value.as_bytes(), &mut output).unwrap();
            assert_eq!(output, MASK.as_bytes(), "prefix {prefix}");
        }
    }
}

#[test]
fn handles_binary_logs_and_depth_limit() {
    let encoded_handle = STANDARD.encode(format!("Authorization: Bearer {SEC}"));
    let twice = STANDARD.encode(STANDARD.encode("whsec_syntheticInnerToken"));
    let line =
        format!("{SEC} {DAT}\r\nKEY_API_KEY={DAT}\nBearer {SEC}\n{encoded_handle}\n{twice}\n");
    let mut source = line.into_bytes();
    source.push(0xff);
    let mut output = Vec::new();
    assert_eq!(scrub(&source[..], &mut output).unwrap().redactions, 0);
    assert_eq!(source, output);
}

#[test]
fn jwt_with_whitespace_in_header_and_dotted_log_names() {
    let header = URL_SAFE_NO_PAD.encode(br#" { "alg": "none" }"#);
    let jwt = format!("{header}.e30.");
    let line = format!("event.name.ok {jwt} {}", STANDARD.encode(&jwt));
    let mut output = Vec::new();
    assert_eq!(scrub(line.as_bytes(), &mut output).unwrap().redactions, 2);
    assert_eq!(output, b"event.name.ok [REDACTED] [REDACTED]");
}

#[test]
fn redact_complete_or_truncated_pem_and_keep_following_records() {
    let log = b"x -----BEGIN PRIVATE KEY-----ABC-----END PRIVATE KEY----- y\r\n-----BEGIN PRIVATE KEY-----\nunfinished";
    let mut output = Vec::new();
    assert_eq!(scrub(&log[..], &mut output).unwrap().redactions, 2);
    assert_eq!(output, b"x [REDACTED] y\r\n[REDACTED]");
}

#[test]
fn pipes_and_stats() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_sorka"))
        .args(["scrub", "--in", "-", "--out", "-", "--stats"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"ghp_syntheticToken\n")
        .unwrap();
    let result = child.wait_with_output().unwrap();
    assert!(result.status.success());
    assert_eq!(result.stdout, b"[REDACTED]\n");
    assert_eq!(result.stderr, b"19 bytes, 1 redactions\n");
}

#[test]
fn cli_file_throughput() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("app.log");
    let cases = corpus();
    let (mut raw, mut clean) = (BENIGN.to_owned(), BENIGN.to_owned());
    for (input, expected) in cases {
        raw.push_str(&format!("{input}\n"));
        clean.push_str(&format!("{expected}\n"));
    }
    let copies = if cfg!(debug_assertions) { 128 } else { 1024 };
    let input = raw.repeat(copies);
    fs::write(&log, &input).unwrap();
    let start = Instant::now();
    let result = Command::new(env!("CARGO_BIN_EXE_sorka"))
        .arg("scrub")
        .arg("--in")
        .arg(&log)
        .arg("--out")
        .arg(&log)
        .output()
        .unwrap();
    let elapsed = start.elapsed();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(result.stdout.is_empty() && result.stderr.is_empty());
    assert_eq!(fs::read_to_string(log).unwrap(), clean.repeat(copies));
    eprintln!(
        "sorka scrub: {} input bytes, {:.2} MB/s (file to file, including process startup)",
        input.len(),
        input.len() as f64 / 1e6 / elapsed.as_secs_f64()
    );
}
