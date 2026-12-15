//! Binary-level integration tests for the `hydra` CLI (PRD §4.12,
//! Phase 2.4). These drive the real binary via `CARGO_BIN_EXE_hydra`
//! in a scratch directory: `init` → `check` end-to-end (G1 quickstart),
//! exit codes 0/1/2/3, never-overwrite semantics, and `test` pass/fail.

use std::path::{Path, PathBuf};
use std::process::Command;

/// Absolute path to the built `hydra` binary under test.
fn hydra() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_hydra"))
}

/// A fresh empty scratch directory under the OS temp dir.
fn scratch_dir(tag: &str) -> PathBuf {
    let unique = format!(
        "hydra-cli-test-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock after epoch")
            .as_nanos()
    );
    let dir = std::env::temp_dir().join(unique);
    std::fs::create_dir_all(&dir).expect("create scratch dir");
    dir
}

struct Output {
    code: i32,
    stdout: String,
    stderr: String,
}

fn run_hydra(dir: &Path, args: &[&str]) -> Output {
    let out = Command::new(hydra())
        .args(args)
        .current_dir(dir)
        .output()
        .expect("spawn hydra binary");
    Output {
        code: out.status.code().expect("process killed by signal"),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

fn write(dir: &Path, rel: &str, contents: &str) -> PathBuf {
    let path = dir.join(rel);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("create parent dirs");
    }
    std::fs::write(&path, contents).expect("write fixture");
    path
}

/// Run `hydra init` in `dir` and assert success.
fn init_ok(dir: &Path) -> Output {
    let out = run_hydra(dir, &["init", "--dir", "."]);
    assert_eq!(
        out.code, 0,
        "init failed: stdout={} stderr={}",
        out.stdout, out.stderr
    );
    out
}

const SMALL_PAYMENT: &str = r#"{"request_id":"t-1","type":"payment.create","params":{"amount_minor":500000,"currency":"INR","vendor":"Acme"}}"#;
const LARGE_PAYMENT: &str = r#"{"request_id":"t-2","type":"payment.create","params":{"amount_minor":1500000,"currency":"INR","vendor":"Acme"}}"#;
const UNKNOWN_VENDOR: &str = r#"{"request_id":"t-3","type":"payment.create","params":{"amount_minor":100,"currency":"INR","vendor":"EvilCorp"}}"#;
const OVER_CAP: &str = r#"{"request_id":"t-4","type":"payment.create","params":{"amount_minor":6000000,"currency":"INR","vendor":"Acme"}}"#;
const UNKNOWN_ACTION: &str =
    r#"{"request_id":"t-5","type":"shell.exec","params":{"cmd":"rm -rf /"}}"#;
const MISSING_AMOUNT: &str =
    r#"{"request_id":"t-6","type":"payment.create","params":{"currency":"INR","vendor":"Acme"}}"#;
const FLOAT_AMOUNT: &str = r#"{"request_id":"t-7","type":"payment.create","params":{"amount_minor":10000.50,"currency":"INR","vendor":"Acme"}}"#;

fn parse_stdout_json(stdout: &str) -> serde_json::Value {
    serde_json::from_str(stdout).unwrap_or_else(|e| panic!("stdout is not JSON ({e}): {stdout}"))
}

#[test]
fn init_creates_layout_with_distinct_tokens_and_prints_hash_only() {
    let dir = scratch_dir("init");
    let out = init_ok(&dir);

    for rel in [
        "hydra.yaml",
        "policies/agt.yaml",
        "policies/rules.yaml",
        ".hydra/tokens.json",
        ".hydra/signing_key.json",
    ] {
        assert!(dir.join(rel).is_file(), "missing {rel}");
    }
    assert!(
        out.stdout.contains("rule_set_hash:"),
        "stdout: {}",
        out.stdout
    );
    assert!(
        out.stdout.contains("created hydra.yaml"),
        "stdout: {}",
        out.stdout
    );

    // Tokens: distinct agent/admin, 64 lowercase hex chars each.
    let tokens_raw = std::fs::read_to_string(dir.join(".hydra/tokens.json")).expect("tokens");
    let tokens: serde_json::Value = serde_json::from_str(&tokens_raw).expect("tokens json");
    let agent = tokens["agent"].as_str().expect("agent token");
    let admin = tokens["admin"].as_str().expect("admin token");
    assert_ne!(agent, admin, "agent and admin tokens must differ");
    for token in [agent, admin] {
        assert_eq!(token.len(), 64, "token must be 64 hex chars: {token}");
        assert!(
            token
                .chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
            "token must be lowercase hex: {token}"
        );
        // Secrets are never printed to stdout.
        assert!(!out.stdout.contains(token), "stdout leaked a token");
    }

    // Signing key: public key printed, seed never printed.
    let key_raw = std::fs::read_to_string(dir.join(".hydra/signing_key.json")).expect("key");
    let key: serde_json::Value = serde_json::from_str(&key_raw).expect("key json");
    let seed = key["secret_key_hex"].as_str().expect("seed");
    let public = key["public_key"].as_str().expect("public key");
    assert_eq!(seed.len(), 64);
    assert_eq!(public.len(), 64);
    assert!(!out.stdout.contains(seed), "stdout leaked the signing seed");
    assert!(
        out.stdout.contains(public),
        "stdout should show the public key"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = std::fs::metadata(dir.join(".hydra"))
            .expect("data dir metadata")
            .permissions()
            .mode();
        assert_eq!(dir_mode & 0o777, 0o700, ".hydra must be 0700");
        for rel in [".hydra/tokens.json", ".hydra/signing_key.json"] {
            let mode = std::fs::metadata(dir.join(rel))
                .expect("secret file metadata")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "{rel} must be 0600");
        }
    }
}

#[test]
fn init_never_overwrites_existing_files() {
    let dir = scratch_dir("init-keep");
    // A valid but operator-edited config: init must keep it byte-for-byte
    // and still self-validate the resulting stack (starter policies are
    // created alongside it).
    let edited_config = r#"version: 1
data_dir: ./.hydra
head_path: ./.hydra/head.json
listen: 127.0.0.1:8080
agt_policy: policies/agt.yaml
rules: policies/rules.yaml

actions:
  payment.create:
    default: deny
    connector: ledger
    params:
      amount_minor: { type: integer, required: true }
      currency: { type: string, required: true }
      vendor: { type: string, required: true }

connectors:
  ledger:
    kind: mock
    idempotent: true

context:
  approved_vendors: [Acme, Globex]
"#;
    write(&dir, "hydra.yaml", edited_config);
    let out = init_ok(&dir);
    assert_eq!(
        std::fs::read_to_string(dir.join("hydra.yaml")).expect("config"),
        edited_config,
        "init must never overwrite hydra.yaml"
    );
    assert!(
        out.stdout.contains("kept existing hydra.yaml"),
        "stdout: {}",
        out.stdout
    );

    // Second init in a fully-initialized dir is a no-op success.
    let dir2 = scratch_dir("init-twice");
    init_ok(&dir2);
    let tokens_before = std::fs::read_to_string(dir2.join(".hydra/tokens.json")).expect("tokens");
    let out2 = init_ok(&dir2);
    assert_eq!(
        std::fs::read_to_string(dir2.join(".hydra/tokens.json")).expect("tokens after"),
        tokens_before,
        "second init must not rotate/overwrite tokens"
    );
    assert!(
        out2.stdout.contains("nothing was overwritten"),
        "stdout: {}",
        out2.stdout
    );
}

#[test]
fn check_missing_config_exits_2() {
    let dir = scratch_dir("check-noconfig");
    write(&dir, "action.json", SMALL_PAYMENT);
    let out = run_hydra(&dir, &["check", "action.json"]);
    assert_eq!(out.code, 2, "stdout={} stderr={}", out.stdout, out.stderr);
    assert!(!out.stdout.contains("\"decision\""), "no decision on error");
}

/// Write `action` as action.json, run `hydra check`, return (dir, out).
fn check_action(tag: &str, action_json: &str) -> (PathBuf, Output) {
    let dir = scratch_dir(tag);
    init_ok(&dir);
    write(&dir, "action.json", action_json);
    let out = run_hydra(&dir, &["check", "action.json"]);
    (dir, out)
}

#[test]
fn check_small_payment_allows_exit_0() {
    let (_dir, out) = check_action("check-allow", SMALL_PAYMENT);
    assert_eq!(out.code, 0, "stdout={} stderr={}", out.stdout, out.stderr);
    let v = parse_stdout_json(&out.stdout);
    assert_eq!(v["decision"], "allow");
    assert_eq!(v["rule_id"], "normal-payment");
    assert_eq!(v["dry_run"], true);
    let hash = v["action_hash"].as_str().expect("action_hash");
    assert_eq!(hash.len(), 64);
    assert_eq!(
        v["rule_set_hash"].as_str().expect("rule_set_hash").len(),
        64
    );
}

#[test]
fn check_large_payment_needs_approval_exit_3() {
    let (_dir, out) = check_action("check-approval", LARGE_PAYMENT);
    assert_eq!(out.code, 3, "stdout={} stderr={}", out.stdout, out.stderr);
    let v = parse_stdout_json(&out.stdout);
    assert_eq!(v["decision"], "needs_approval");
    assert_eq!(v["rule_id"], "large-payment");
}

#[test]
fn check_unknown_vendor_denies_exit_1() {
    let (_dir, out) = check_action("check-vendor", UNKNOWN_VENDOR);
    assert_eq!(out.code, 1, "stdout={} stderr={}", out.stdout, out.stderr);
    let v = parse_stdout_json(&out.stdout);
    assert_eq!(v["decision"], "deny");
    assert_eq!(v["rule_id"], "unknown-vendor");
    // The rendered reason names the vendor but the llm_reason never
    // carries request values (T04).
    assert!(v["reason"].as_str().expect("reason").contains("EvilCorp"));
    assert_eq!(v["llm_reason"], "This vendor is not approved");
}

#[test]
fn check_over_static_cap_denies_exit_1() {
    let (_dir, out) = check_action("check-cap", OVER_CAP);
    assert_eq!(out.code, 1, "stdout={} stderr={}", out.stdout, out.stderr);
    let v = parse_stdout_json(&out.stdout);
    assert_eq!(v["decision"], "deny");
    assert_eq!(v["rule_id"], "cap:daily-payments");
}

#[test]
fn check_unknown_action_denies_exit_1() {
    let (_dir, out) = check_action("check-unknown", UNKNOWN_ACTION);
    assert_eq!(out.code, 1, "stdout={} stderr={}", out.stdout, out.stderr);
    let v = parse_stdout_json(&out.stdout);
    assert_eq!(v["decision"], "deny");
    assert_eq!(v["rule_id"], "unknown_action");
}

#[test]
fn check_missing_required_param_denies_invalid_action() {
    let (_dir, out) = check_action("check-missing", MISSING_AMOUNT);
    assert_eq!(out.code, 1, "stdout={} stderr={}", out.stdout, out.stderr);
    let v = parse_stdout_json(&out.stdout);
    assert_eq!(v["decision"], "deny");
    assert_eq!(v["rule_id"], "invalid_action");
}

#[test]
fn check_float_minor_denies_invalid_action() {
    let (_dir, out) = check_action("check-float", FLOAT_AMOUNT);
    assert_eq!(out.code, 1, "stdout={} stderr={}", out.stdout, out.stderr);
    let v = parse_stdout_json(&out.stdout);
    assert_eq!(v["decision"], "deny");
    assert_eq!(v["rule_id"], "invalid_action");
}

#[test]
fn check_db_flag_now_records_statefully() {
    // Phase 3: --db is implemented (live caps + signed log append).
    // Before Phase 3 this asserted exit 2 fail-closed.
    let dir = scratch_dir("check-db");
    init_ok(&dir);
    write(&dir, "action.json", SMALL_PAYMENT);
    let out = run_hydra(&dir, &["check", "action.json", "--db", "state.db"]);
    assert_eq!(out.code, 0, "stdout={} stderr={}", out.stdout, out.stderr);
    assert!(
        out.stdout.contains("\"decision\": \"allow\""),
        "stdout: {}",
        out.stdout
    );
    assert!(
        out.stdout.contains("\"dry_run\": false"),
        "stdout: {}",
        out.stdout
    );
    assert!(
        out.stdout.contains("\"run_id\""),
        "run_id present: {}",
        out.stdout
    );
    assert!(dir.join("state.db").is_file(), "DB created");
    assert!(
        dir.join(".hydra/head.json").is_file(),
        "head checkpoint written"
    );
}

const PASSING_TESTS: &str = r#"version: 1
cases:
  - name: small-approved-payment
    action:
      request_id: test-1
      type: payment.create
      params: { amount_minor: 500000, currency: INR, vendor: Acme }
    expect:
      decision: allow
      rule_id: normal-payment
  - name: large-payment-needs-approval
    action:
      request_id: test-2
      type: payment.create
      params: { amount_minor: 1500000, currency: INR, vendor: Acme }
    expect:
      decision: needs_approval
      rule_id: large-payment
  - name: unknown-vendor-denied
    action:
      request_id: test-3
      type: payment.create
      params: { amount_minor: 100, currency: INR, vendor: EvilCorp }
    expect:
      decision: deny
      rule_id: unknown-vendor
  - name: unknown-action-denied
    action:
      request_id: test-4
      type: shell.exec
      params: { cmd: "rm -rf /" }
    expect:
      decision: deny
      rule_id: unknown_action
  - name: missing-required-param-invalid
    action:
      request_id: test-5
      type: payment.create
      params: { currency: INR, vendor: Acme }
    expect:
      decision: deny
      rule_id: invalid_action
"#;

#[test]
fn test_passing_suite_exits_0() {
    let dir = scratch_dir("test-pass");
    init_ok(&dir);
    write(&dir, "tests.yaml", PASSING_TESTS);
    let out = run_hydra(&dir, &["test", "tests.yaml"]);
    assert_eq!(out.code, 0, "stdout={} stderr={}", out.stdout, out.stderr);
    assert!(
        out.stdout.contains("PASS small-approved-payment"),
        "stdout: {}",
        out.stdout
    );
    assert!(
        out.stdout.contains("5 passed, 0 failed"),
        "stdout: {}",
        out.stdout
    );
}

#[test]
fn test_failing_case_exits_1() {
    let dir = scratch_dir("test-fail");
    init_ok(&dir);
    // Expectation deliberately wrong (small payment allows, we demand deny).
    let failing = PASSING_TESTS.replace("decision: allow", "decision: deny");
    write(&dir, "tests.yaml", &failing);
    let out = run_hydra(&dir, &["test", "tests.yaml"]);
    assert_eq!(out.code, 1, "stdout={} stderr={}", out.stdout, out.stderr);
    assert!(
        out.stdout.contains("FAIL small-approved-payment"),
        "stdout: {}",
        out.stdout
    );
    assert!(out.stdout.contains("1 failed"), "stdout: {}", out.stdout);
}

#[test]
fn test_missing_file_exits_2() {
    let dir = scratch_dir("test-missing");
    init_ok(&dir);
    let out = run_hydra(&dir, &["test", "nope.yaml"]);
    assert_eq!(out.code, 2, "stdout={} stderr={}", out.stdout, out.stderr);
}

#[test]
fn later_phase_commands_fail_closed_exit_2() {
    let dir = scratch_dir("stubs");
    init_ok(&dir);
    // `resolve`, `kill`, and `run` are all real now (Phases 5/6/7):
    // `run` with a missing workflow file must fail closed (exit 2)
    // at local validation, never a silent no-op.
    {
        let out = run_hydra(&dir, &["run", "workflow.yaml"]);
        assert_eq!(
            out.code, 2,
            "run with missing workflow must fail closed: stdout={} stderr={}",
            out.stdout, out.stderr
        );
        assert!(
            !out.stderr.contains("not implemented"),
            "run must no longer be a stub: {}",
            out.stderr
        );
    }
    // Phase 5: `resolve` is real now — with no daemon running it must
    // fail closed (exit 2) at the connection step, never a silent no-op.
    let out = run_hydra(
        &dir,
        &["resolve", "run-1", "--outcome", "failed", "--note", "x"],
    );
    assert_eq!(
        out.code, 2,
        "resolve without daemon must fail: {}",
        out.stderr
    );
    assert!(
        out.stderr.contains("cannot reach daemon"),
        "resolve must name the unreachable daemon: {}",
        out.stderr
    );
    // Both flags are required (§4.12): clap rejects a bare outcome.
    let out = run_hydra(&dir, &["resolve", "run-1", "--outcome", "failed"]);
    assert_eq!(
        out.code, 2,
        "resolve without --note must be rejected: {}",
        out.stderr
    );

    // Phase 3 decision (PRD §4.12): verify is a subcommand, so the old
    // `--verify` flag form is rejected by clap with exit 2.
    let out = run_hydra(&dir, &["log", "--verify"]);
    assert_eq!(out.code, 2, "log --verify must be rejected: {}", out.stderr);
    assert!(
        out.stderr.contains("unexpected argument"),
        "clap must reject --verify: {}",
        out.stderr
    );
}

#[test]
fn kill_requires_chaos_daemon_and_valid_mode() {
    let dir = scratch_dir("kill-gate");
    init_ok(&dir);
    // Phase 6.3: `kill` is real now — with no daemon running it must
    // fail closed (exit 2) at the connection step, never a silent no-op.
    let out = run_hydra(&dir, &["kill", "worker-1"]);
    assert_eq!(out.code, 2, "kill without daemon must fail: {}", out.stderr);
    assert!(
        out.stderr.contains("cannot reach daemon"),
        "kill must name the unreachable daemon: {}",
        out.stderr
    );
    assert!(
        !out.stderr.contains("not implemented"),
        "kill must no longer be a stub: {}",
        out.stderr
    );
    // --mode is validated by clap before any daemon contact.
    let out = run_hydra(&dir, &["kill", "worker-1", "--mode", "explode"]);
    assert_eq!(
        out.code, 2,
        "kill --mode explode must be rejected: {}",
        out.stderr
    );
    assert!(
        out.stderr.contains("possible values") || out.stderr.contains("invalid value"),
        "clap must name the bad mode: {}",
        out.stderr
    );
}

#[test]
fn help_lists_every_command_and_check_help_states_stateless_caps() {
    let dir = scratch_dir("help");
    let out = run_hydra(&dir, &["--help"]);
    assert_eq!(out.code, 0, "stdout={} stderr={}", out.stdout, out.stderr);
    for sub in [
        "init", "check", "test", "serve", "approve", "reject", "resolve", "run", "log", "kill",
    ] {
        assert!(
            out.stdout.contains(sub),
            "--help must list {sub}: {}",
            out.stdout
        );
    }

    assert!(
        out.stdout.contains("Agent Constitution Active"),
        "--help must carry the constitution rules line: {}",
        out.stdout
    );
    assert!(
        out.stdout.contains("fail-closed"),
        "--help rules line must name fail-closed: {}",
        out.stdout
    );

    let check_help = run_hydra(&dir, &["check", "--help"]);
    assert_eq!(
        check_help.code, 0,
        "stdout={} stderr={}",
        check_help.stdout, check_help.stderr
    );
    assert!(
        check_help.stdout.contains("statically"),
        "check help must state static caps: {}",
        check_help.stdout
    );
    assert!(
        check_help.stdout.contains("--db"),
        "check help must mention --db: {}",
        check_help.stdout
    );

    let kill_help = run_hydra(&dir, &["kill", "--help"]);
    assert_eq!(
        kill_help.code, 0,
        "stdout={} stderr={}",
        kill_help.stdout, kill_help.stderr
    );
    assert!(
        kill_help.stdout.contains("--mode"),
        "kill help must mention --mode: {}",
        kill_help.stdout
    );
    assert!(
        kill_help.stdout.contains("serve --chaos"),
        "kill help must name the serve --chaos gate: {}",
        kill_help.stdout
    );
}

/// User-facing help must never carry build labels (phase numbers,
/// spec section refs). Real users see only plain command help.
#[test]
fn help_never_shows_build_labels() {
    let dir = scratch_dir("help-clean");
    let mut all = String::new();
    for args in [
        vec!["--help"],
        vec!["check", "--help"],
        vec!["serve", "--help"],
        vec!["approve", "--help"],
        vec!["reject", "--help"],
        vec!["resolve", "--help"],
        vec!["run", "--help"],
        vec!["log", "--help"],
        vec!["kill", "--help"],
        vec!["telegram", "--help"],
        vec!["telegram", "setup", "--help"],
    ] {
        let out = run_hydra(&dir, &args);
        assert_eq!(
            out.code, 0,
            "{args:?} must succeed: stdout={} stderr={}",
            out.stdout, out.stderr
        );
        all.push_str(&out.stdout);
        all.push_str(&out.stderr);
    }
    for banned in ["Phase ", "§", "PRD", "not yet built", "not yet implemented"] {
        assert!(
            !all.contains(banned),
            "help leaked build label {banned:?}: {all}"
        );
    }
}

/// T06/T07 via the CLI: stateful check appends signed events, the
/// chain verifies, and `log` tail prints redacted events without raw
/// payloads (payloads live in their own table, referenced by hash).
#[test]
fn stateful_check_records_and_log_verifies_and_tails() {
    let dir = scratch_dir("phase3-cli");
    init_ok(&dir);
    write(&dir, "action.json", SMALL_PAYMENT);
    let out = run_hydra(&dir, &["check", "action.json", "--db", "state.db"]);
    assert_eq!(out.code, 0, "stdout={} stderr={}", out.stdout, out.stderr);

    let verify = run_hydra(&dir, &["log", "verify", "--db", "state.db"]);
    assert_eq!(
        verify.code, 0,
        "verify must pass: stdout={} stderr={}",
        verify.stdout, verify.stderr
    );
    assert!(
        verify.stdout.contains("OK"),
        "verify summary must say OK: {}",
        verify.stdout
    );

    let tail = run_hydra(&dir, &["log", "--db", "state.db"]);
    assert_eq!(
        tail.code, 0,
        "stdout={} stderr={}",
        tail.stdout, tail.stderr
    );
    assert!(
        tail.stdout.contains("decision_recorded"),
        "tail must show the decision: {}",
        tail.stdout
    );
    assert!(
        !tail.stdout.contains("amount_minor\":500000"),
        "tail must not leak raw payload params: {}",
        tail.stdout
    );
}

/// T10/T11 via the CLI: repeated stateful checks accumulate against
/// the live rolling cap (`daily-payments`, limit 5,000,000 minor,
/// §4.6 step 5); the run crossing the limit is denied with
/// `cap:daily-payments`, and a retry of an already-recorded
/// request_id is idempotent (T11).
#[test]
fn stateful_check_enforces_live_cap_across_processes() {
    let dir = scratch_dir("phase3-live-cap");
    init_ok(&dir);
    write(&dir, "a1.json", SMALL_PAYMENT);
    let first = run_hydra(&dir, &["check", "a1.json", "--db", "state.db"]);
    assert_eq!(
        first.code, 0,
        "stdout={} stderr={}",
        first.stdout, first.stderr
    );
    assert!(first.stdout.contains("\"decision\": \"allow\""));

    // Idempotent retry: same file, same request_id => same decision,
    // no error, no duplicate side effect outcome.
    let retry = run_hydra(&dir, &["check", "a1.json", "--db", "state.db"]);
    assert_eq!(
        retry.code, 0,
        "stdout={} stderr={}",
        retry.stdout, retry.stderr
    );
    assert!(
        retry.stdout.contains("\"decision\": \"allow\""),
        "{}",
        retry.stdout
    );

    // Same request_id, changed payload => conflict (exit 2).
    let changed = r#"{"request_id":"t-1","type":"payment.create","params":{"amount_minor":600000,"currency":"INR","vendor":"Acme"}}"#;
    write(&dir, "a1-changed.json", changed);
    let conflict = run_hydra(&dir, &["check", "a1-changed.json", "--db", "state.db"]);
    assert_eq!(
        conflict.code, 2,
        "changed payload must conflict: stdout={} stderr={}",
        conflict.stdout, conflict.stderr
    );
    assert!(
        conflict.stderr.contains("409-class conflict"),
        "stderr={}",
        conflict.stderr
    );

    // needs_approval is recorded statefully too (exit 3 = escalation).
    write(&dir, "big.json", LARGE_PAYMENT);
    let big = run_hydra(&dir, &["check", "big.json", "--db", "state.db"]);
    assert_eq!(big.code, 3, "stdout={} stderr={}", big.stdout, big.stderr);
    assert!(
        big.stdout.contains("\"decision\": \"needs_approval\""),
        "stdout={}",
        big.stdout
    );

    // Live cap accumulation across processes: 4 more allows of
    // 900_000 minor (total held = 500_000 + 4*900_000 = 4_100_000),
    // then one more 900_000 would project 5_000_000 — at the limit,
    // still allowed; the next 900_000 projects 5_900_000 > limit and
    // must be denied with cap:daily-payments. Note the needs_approval
    // run holds a reservation only if it carries cap specs; the
    // large payment (1_500_000) is held too, so account for it:
    // held so far = 500_000 (a1) + 1_500_000 (big) = 2_000_000.
    for i in 0..3 {
        let body = format!(
            r#"{{"request_id":"cap-{}","type":"payment.create","params":{{"amount_minor":900000,"currency":"INR","vendor":"Acme"}}}}"#,
            i + 2
        );
        write(&dir, "cap.json", &body);
        let out = run_hydra(&dir, &["check", "cap.json", "--db", "state.db"]);
        assert_eq!(
            out.code,
            0,
            "cap-{} must allow: stdout={} stderr={}",
            i + 2,
            out.stdout,
            out.stderr
        );
    }
    // held now 2_000_000 + 2_700_000 = 4_700_000; next 900_000 projects
    // 5_600_000 > 5_000_000 limit => cap deny.
    let over = r#"{"request_id":"cap-9","type":"payment.create","params":{"amount_minor":900000,"currency":"INR","vendor":"Acme"}}"#;
    write(&dir, "cap.json", over);
    let denied = run_hydra(&dir, &["check", "cap.json", "--db", "state.db"]);
    assert_eq!(
        denied.code, 1,
        "over-cap must deny (exit 1): stdout={} stderr={}",
        denied.stdout, denied.stderr
    );
    assert!(
        denied
            .stdout
            .contains("\"rule_id\": \"cap:daily-payments\""),
        "stdout={}",
        denied.stdout
    );
    assert!(
        denied.stdout.contains("\"decision\": \"deny\""),
        "stdout={}",
        denied.stdout
    );

    let verify = run_hydra(&dir, &["log", "verify", "--db", "state.db"]);
    assert_eq!(
        verify.code, 0,
        "stdout={} stderr={}",
        verify.stdout, verify.stderr
    );
}

/// The startup banner must be completely silent (and instant) when
/// stderr is piped — the animation exists only in a real terminal.
/// Binary-level tests always capture via pipes, so `init` success
/// output must contain no banner art and `check` JSON stays clean.
#[test]
fn piped_init_and_check_emit_no_banner() {
    let dir = scratch_dir("banner-piped");
    let start = std::time::Instant::now();
    let init = init_ok(&dir);
    let elapsed = start.elapsed();
    assert!(
        elapsed < std::time::Duration::from_millis(1500),
        "piped init must not wait for the 1.80s animation: {elapsed:?}"
    );
    for marker in ["MR HYDRA", "Agent Constitution Active", "Policy firewall"] {
        assert!(
            !init.stderr.contains(marker),
            "piped init stderr leaked banner marker {marker:?}: {}",
            init.stderr
        );
        assert!(
            !init.stdout.contains(marker),
            "piped init stdout leaked banner marker {marker:?}: {}",
            init.stdout
        );
    }

    write(&dir, "action.json", SMALL_PAYMENT);
    let check = run_hydra(&dir, &["check", "action.json"]);
    assert_eq!(
        check.code, 0,
        "stdout={} stderr={}",
        check.stdout, check.stderr
    );
    let parsed = parse_stdout_json(&check.stdout);
    assert_eq!(parsed["decision"], "allow");
    assert!(
        !check.stderr.contains("MR HYDRA"),
        "check stderr leaked banner: {}",
        check.stderr
    );
}
