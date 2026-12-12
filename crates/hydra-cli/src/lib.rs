//! `hydra-cli` — the `hydra` binary crate.
//!
//! Phase 2.4 implements the stateless CLI surface (PRD §4.12):
//! `init`, `check`, and `test`. Later commands (`serve`, `approve`,
//! `reject`, `resolve`, `run`, `log`, `kill`) exist as fail-closed
//! stubs that exit 2 and name the owning phase — behavior is never
//! invented ahead of its phase (PRD §0).
//!
//! **Exit codes (PRD §4.12):** `check` exits 0 (allow), 1 (deny), 2
//! (error), 3 (needs approval). `init`/`test` exit 0 on success and 2
//! on error; `test` exits 1 when any case fails. The not-yet-built
//! commands exit 2. `hydra --help` / `--version` use clap's standard
//! codes.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

use clap::{Parser, Subcommand};
use hydra_core::{parse_action_request, Decision};
use hydra_policy::testfile;
use hydra_policy::{rule_set_hash, AgtAdapter, HydraConfig, Ruleset};
use rand::RngCore;
use serde::Serialize;
use thiserror::Error;

/// Process exit codes for the `hydra` binary (§4.12).
pub mod exit {
    /// Success / allow.
    pub const OK: u8 = 0;
    /// Deny (check) or a failing test case (test).
    pub const DENY: u8 = 1;
    /// Any error (fail closed): config/policy load failure, IO
    /// failure, malformed inputs, unimplemented command.
    pub const ERROR: u8 = 2;
    /// Needs human approval (`check` only).
    pub const NEEDS_APPROVAL: u8 = 3;
}

/// Any error that aborts a command. Always maps to exit code 2
/// (fail closed, PRD §0): no decision is ever printed as allow/normal
/// after an error on the decision path.
#[derive(Debug, Error)]
pub enum CliError {
    #[error("config error: {0}")]
    Config(#[from] hydra_policy::ConfigError),
    #[error("AGT policy error: {0}")]
    Agt(#[from] hydra_policy::AgtError),
    #[error("rules error: {0}")]
    Rules(#[from] hydra_policy::RulesError),
    #[error("tests file error: {0}")]
    TestFile(#[from] testfile::TestFileError),
    #[error("crypto error: {0}")]
    Crypto(#[from] hydra_core::CryptoError),
    #[error("canonicalization error: {0}")]
    Canonicalize(#[from] hydra_core::CanonicalizeError),
    #[error("file error: {0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Message(String),
}

fn msg(message: impl Into<String>) -> CliError {
    CliError::Message(message.into())
}

/// The `hydra` CLI (PRD §4.12).
#[derive(Debug, Parser)]
#[command(name = "hydra", version, about = "Mr Hydra policy firewall CLI")]
pub struct Cli {
    /// Path to `hydra.yaml` (default: `./hydra.yaml`).
    #[arg(long, value_name = "PATH", global = true)]
    pub config: Option<PathBuf>,
    #[command(subcommand)]
    pub command: Command,
}

/// Subcommands (PRD §4.12). `init`/`check`/`test` are implemented in
/// Phase 2.4; the rest are fail-closed stubs until their phases.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Generate an Ed25519 keypair, agent/admin tokens, starter
    /// `hydra.yaml`, and starter policies. Never overwrites.
    Init {
        /// Directory to initialize (default: current directory).
        #[arg(long, value_name = "DIR")]
        dir: Option<PathBuf>,
    },
    /// Stateless dry-run of one action request: prints the explained
    /// decision as JSON and exits 0 allow / 1 deny / 2 error /
    /// 3 needs approval. Writes no log entry and reserves no cap;
    /// caps are evaluated statically against the action's own amount
    /// (§4.7) unless `--db` is passed (live store: Phase 3/4).
    Check {
        /// Path to the action JSON file (`{request_id, type, params}`).
        #[arg(value_name = "ACTION_JSON")]
        action: PathBuf,
        /// Live SQLite store for transactional cap checks (§4.7).
        /// Parsed but not yet implemented — fails closed with exit 2.
        #[arg(long, value_name = "PATH")]
        db: Option<PathBuf>,
    },
    /// Execute deterministic policy test cases from a `tests.yaml`
    /// file. Exits non-zero when any case fails.
    Test {
        /// Path to the `tests.yaml` file.
        #[arg(value_name = "TESTS_YAML")]
        tests: PathBuf,
    },
    /// Start the HTTP daemon (Phase 4 — not yet implemented).
    Serve {
        /// Enable chaos endpoints (Phase 6 — not yet implemented).
        #[arg(long)]
        chaos: bool,
    },
    /// Record a human approval (Phase 4 — not yet implemented).
    Approve {
        /// Run id to approve.
        #[arg(value_name = "RUN_ID")]
        run_id: String,
        /// Expected `action_hash` (§4.12: required, must match).
        #[arg(long, value_name = "HASH")]
        hash: String,
    },
    /// Record a human rejection (Phase 4 — not yet implemented).
    Reject {
        /// Run id to reject.
        #[arg(value_name = "RUN_ID")]
        run_id: String,
        /// Optional note.
        #[arg(long, value_name = "TEXT")]
        note: Option<String>,
    },
    /// Settle a `needs_reconciliation` run (Phase 5 — not yet built).
    Resolve {
        /// Run id to resolve.
        #[arg(value_name = "RUN_ID")]
        run_id: String,
        /// Actual outcome: `succeeded` or `failed` (required).
        #[arg(long, value_name = "OUTCOME")]
        outcome: String,
        /// Operator note (required).
        #[arg(long, value_name = "TEXT")]
        note: String,
    },
    /// Submit a workflow to the daemon (Phase 7 — not yet built).
    Run {
        /// Path to the workflow YAML file.
        #[arg(value_name = "WORKFLOW_YAML")]
        workflow: PathBuf,
    },
    /// Tail the signed event log or verify it (Phase 3 — not yet built).
    Log {
        /// Follow new events (Phase 3 — not yet built).
        #[arg(short = 'f', long)]
        follow: bool,
        /// Verify the chain instead of tailing.
        #[arg(long)]
        verify: bool,
    },
    /// Inject a worker panic/crash (Phase 6 — requires `serve --chaos`).
    Kill {
        /// Worker name to fault.
        #[arg(value_name = "WORKER")]
        worker: String,
    },
}

/// Starter `hydra.yaml` written by `hydra init` — the §4.2 template
/// verbatim.
pub const STARTER_CONFIG: &str = r#"version: 1
data_dir: ./.hydra
head_path: ./.hydra/head.json
listen: 127.0.0.1:8080
agt_policy: policies/agt.yaml
rules: policies/rules.yaml

actions:
  payment.create:
    default: deny          # fallback when no Hydra rule matches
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

/// Starter AGT policy written by `hydra init` — the §4.3 template
/// verbatim (verified against pinned `agentmesh =4.0.0`).
pub const STARTER_AGT_POLICY: &str = r#"version: "1.0"
agent: hydra
policies:
  - name: action-gate
    type: capability
    allowed_actions: ["payment.create"]
    denied_actions: ["shell:*"]
"#;

/// Starter Hydra rules written by `hydra init` — the §4.4 template
/// verbatim (payment.create, INR cap 5,000,000 per rolling 24 h).
pub const STARTER_RULES: &str = r#"version: 1
rules:
  - id: unknown-vendor
    applies_to: payment.create
    priority: 10
    when:
      all:
        - { field: params.vendor, op: not_in, value_from: context.approved_vendors }
    effect: deny
    message: "Vendor {params.vendor} is not approved"
    llm_message: "This vendor is not approved"

  - id: large-payment
    applies_to: payment.create
    priority: 20
    when:
      all:
        - { field: params.amount_minor, op: gt, value: 1000000 }
    effect: require_approval
    message: "Large payment needs approval"
    llm_message: "Payment requires human approval"

  - id: normal-payment
    applies_to: payment.create
    priority: 100
    when:
      all:
        - { field: params.amount_minor, op: lte, value: 1000000 }
    effect: allow
    message: "Within limit"

caps:
  - id: daily-payments
    applies_to: payment.create
    sum: params.amount_minor
    window: 24h
    limit: 5000000
    currency: INR
    message: "Daily payment limit reached"
"#;

/// Bearer-token shape stored in `<data_dir>/tokens.json` (§4.11).
/// Serialized with sorted keys; values are 32 random bytes hex-encoded
/// (64 lowercase hex chars).
#[derive(Debug, Serialize)]
struct TokensFile {
    admin: String,
    agent: String,
}

/// Signing-key material stored in `<data_dir>/signing_key.json` by
/// `hydra init` (mode 0600, §4.11 directory rules). The seed is the
/// 32-byte Ed25519 secret seed, hex-encoded; `public_key` is recorded
/// for operators (the daemon derives it from the seed at load).
#[derive(Debug, Serialize)]
struct SigningKeyFile {
    public_key: String,
    secret_key_hex: String,
}

/// Fill `out` with OS randomness (`rand::thread_rng`, backed by
/// `getrandom` on Linux).
fn random_bytes(out: &mut [u8]) {
    rand::thread_rng().fill_bytes(out);
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Create `dir` (and parents) if needed and tighten it to mode 0700
/// on Unix (§4.11). No-op tightening elsewhere.
fn ensure_private_dir(dir: &Path) -> Result<(), CliError> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Write `contents` to `path` only if it does not already exist
/// (create-new: a racing or pre-existing file is never overwritten,
/// §4.12 `init`). On Unix the file is created with mode 0600 when
/// `private` is set, 0644 otherwise. Returns `true` when the file was
/// created, `false` when it already existed.
fn write_new_file(path: &Path, contents: &str, private: bool) -> Result<bool, CliError> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    match options.open(path) {
        Ok(mut file) => {
            use std::io::Write;
            file.write_all(contents.as_bytes())?;
            file.flush()?;
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
        Err(e) => Err(CliError::Io(e)),
    }
}

/// A fully loaded, startup-validated policy stack: config + AGT
/// profile + Hydra rules. Any load failure aborts the command with
/// exit 2 (T05 fail-closed startup).
struct PolicyStack {
    config: HydraConfig,
    agt: AgtAdapter,
    rules: Ruleset,
}

fn load_stack(config_path: &Path) -> Result<PolicyStack, CliError> {
    let config = HydraConfig::load_from_file(config_path)?;
    let agt = config.load_agt()?;
    let rules = config.load_rules()?;
    Ok(PolicyStack { config, agt, rules })
}

/// Resolve the config path: explicit `--config`, else `./hydra.yaml`.
fn resolve_config_path(cli: &Cli) -> PathBuf {
    cli.config
        .clone()
        .unwrap_or_else(|| PathBuf::from("hydra.yaml"))
}

/// `hydra init [--dir <DIR>]` (§4.12, §4.11): generate an Ed25519
/// keypair and distinct agent/admin bearer tokens under
/// `<dir>/.hydra/` (dir 0700, files 0600), plus starter `hydra.yaml`
/// and `policies/` from the §4.2–4.4 templates. Existing files are
/// never overwritten. The generated stack is self-validated
/// (loads + `rule_set_hash`) before success is reported; secrets are
/// never printed.
fn cmd_init(dir: Option<PathBuf>, config_flag: Option<PathBuf>) -> Result<u8, CliError> {
    let root = dir.unwrap_or_else(|| PathBuf::from("."));
    if config_flag.is_some() {
        return Err(msg("--config selects an existing config for check/test; \
             `hydra init --dir <DIR>` writes <DIR>/hydra.yaml instead"));
    }
    if !root.is_dir() {
        return Err(msg(format!(
            "init directory {} does not exist or is not a directory",
            root.display()
        )));
    }
    let data_dir = root.join(".hydra");
    ensure_private_dir(&data_dir)?;
    let policies_dir = root.join("policies");
    std::fs::create_dir_all(&policies_dir)?;

    // Ed25519 keypair: random 32-byte seed; public key derived and
    // recorded, seed persisted hex-encoded (never printed).
    let mut seed = [0u8; 32];
    random_bytes(&mut seed);
    let signing = hydra_core::SigningKey::from_bytes(&seed)?;
    let public_key = hex_lower(signing.verifying_key().to_bytes().as_slice());
    let key_file = SigningKeyFile {
        public_key: public_key.clone(),
        secret_key_hex: hex_lower(&seed),
    };
    let key_json = serde_json::to_string_pretty(&key_file)
        .map_err(|e| msg(format!("failed to serialize signing key: {e}")))?;

    // Distinct bearer tokens (§4.11): 32 random bytes hex-encoded.
    let mut agent_bytes = [0u8; 32];
    let mut admin_bytes = [0u8; 32];
    random_bytes(&mut agent_bytes);
    random_bytes(&mut admin_bytes);
    if agent_bytes == admin_bytes {
        return Err(msg(
            "token generation collision (astronomically unlikely); retry init",
        ));
    }
    let tokens = TokensFile {
        admin: hex_lower(&admin_bytes),
        agent: hex_lower(&agent_bytes),
    };
    let tokens_json = serde_json::to_string_pretty(&tokens)
        .map_err(|e| msg(format!("failed to serialize tokens: {e}")))?;

    let mut created: Vec<String> = Vec::new();
    let mut skipped: Vec<String> = Vec::new();
    let mut put =
        |path: &Path, contents: &str, private: bool, label: &str| -> Result<(), CliError> {
            if write_new_file(path, contents, private)? {
                created.push(label.to_owned());
            } else {
                skipped.push(label.to_owned());
            }
            Ok(())
        };
    put(
        &root.join("hydra.yaml"),
        STARTER_CONFIG,
        false,
        "hydra.yaml",
    )?;
    put(
        &policies_dir.join("agt.yaml"),
        STARTER_AGT_POLICY,
        false,
        "policies/agt.yaml",
    )?;
    put(
        &policies_dir.join("rules.yaml"),
        STARTER_RULES,
        false,
        "policies/rules.yaml",
    )?;
    put(
        &data_dir.join("tokens.json"),
        &tokens_json,
        true,
        ".hydra/tokens.json",
    )?;
    put(
        &data_dir.join("signing_key.json"),
        &key_json,
        true,
        ".hydra/signing_key.json",
    )?;

    // Self-validate the resulting stack exactly as check/test will
    // load it (fail closed, T05). A pre-existing hydra.yaml/policies
    // that do not form a loadable stack abort init with exit 2
    // (files already written are kept, never overwritten).
    let config_path = root.join("hydra.yaml");
    let stack = load_stack(&config_path).map_err(|e| {
        msg(format!(
            "init wrote/kept files in {} but the resulting stack fails validation ({e}); \
             fix {} and re-run, or remove the conflicting files",
            root.display(),
            config_path.display()
        ))
    })?;
    let hash = rule_set_hash(&stack.config, &stack.agt, &stack.rules)?;

    println!("Initialized Hydra in {}", root.display());
    if created.is_empty() {
        println!("  (all files already existed; nothing was overwritten)");
    } else {
        for label in &created {
            println!("  created {label}");
        }
    }
    for label in &skipped {
        println!("  kept existing {label} (never overwritten)");
    }
    println!("  signing public key: {public_key}");
    println!("  rule_set_hash: {hash}");
    println!("Next: hydra check <action.json>");
    Ok(exit::OK)
}

/// The §4.5 decision JSON printed by `hydra check` (`dry_run: true`;
/// `run_id`/`trace_id` are server-generated by the daemon in Phase 4
/// and omitted here).
#[derive(Debug, Serialize)]
struct CheckReport {
    decision: String,
    rule_id: String,
    matched_rules: Vec<String>,
    reason: String,
    llm_reason: String,
    action_hash: Option<String>,
    rule_set_hash: String,
    latency_us: u64,
    dry_run: bool,
}

fn decision_exit_code(decision: Decision) -> u8 {
    match decision {
        Decision::Allow => exit::OK,
        Decision::Deny => exit::DENY,
        Decision::NeedsApproval => exit::NEEDS_APPROVAL,
    }
}

/// `hydra check <action.json>` (§4.12, §4.7): stateless dry-run.
/// Runs the strict parser with the config registry (§4.6 steps 1–2),
/// then [`Ruleset::evaluate`] (steps 3–7, static caps). Prints the
/// explained §4.5 decision JSON to stdout. Exit 0 allow / 1 deny /
/// 2 error / 3 needs approval.
///
/// `--db` is rejected with exit 2 until the Phase 3/4 store exists
/// (fail closed — never silently ignore a request for live caps).
fn cmd_check(stack: &PolicyStack, action_path: &Path, db: Option<PathBuf>) -> Result<u8, CliError> {
    if let Some(db_path) = &db {
        return Err(msg(format!(
            "`hydra check --db {}`: live cap checks need the SQLite store (Phase 3/4, §4.7); \
             stateless static caps are used without --db",
            db_path.display()
        )));
    }
    let started = Instant::now();
    let raw = std::fs::read_to_string(action_path)?;
    let registry = stack.config.registry();
    let hash = rule_set_hash(&stack.config, &stack.agt, &stack.rules)?;

    // §4.6 steps 1–2: strict parse (duplicate keys, _minor units,
    // schema) then the registry check. The parser returns
    // unregistered types as-is so step 1 can deny them
    // `unknown_action` before schema validation matters (step 2).
    let (decision, rule_id, matched_rules, reason, llm_reason, action_hash) =
        match parse_action_request(&raw, Some(&registry)) {
            Ok(action) => {
                if !registry.contains(action.action_type()) {
                    (
                        Decision::Deny,
                        "unknown_action".to_owned(),
                        Vec::new(),
                        "Unknown action type".to_owned(),
                        "Blocked by policy".to_owned(),
                        None,
                    )
                } else {
                    let eval = stack.rules.evaluate(&stack.config, &stack.agt, &action);
                    let action_hash = action.action_hash().map_err(CliError::Canonicalize)?;
                    (
                        eval.decision,
                        eval.rule_id,
                        eval.matched_rules,
                        eval.reason,
                        eval.llm_reason,
                        Some(action_hash),
                    )
                }
            }
            Err(parse_error) => (
                Decision::Deny,
                "invalid_action".to_owned(),
                Vec::new(),
                format!("Invalid action: {parse_error}"),
                "Blocked by policy".to_owned(),
                None,
            ),
        };

    let report = CheckReport {
        decision: decision.as_str().to_owned(),
        rule_id,
        matched_rules,
        reason,
        llm_reason,
        action_hash,
        rule_set_hash: hash,
        latency_us: u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX),
        dry_run: true,
    };
    let json = serde_json::to_string_pretty(&report)
        .map_err(|e| msg(format!("failed to serialize decision: {e}")))?;
    println!("{json}");
    Ok(decision_exit_code(decision))
}

/// `hydra test <tests.yaml>` (§4.12): run every case through the real
/// pipeline (see [`testfile::run_test_file`]) and print a per-case
/// report. Exit 0 when all pass, 1 when any fail, 2 on error.
fn cmd_test(stack: &PolicyStack, tests_path: &Path) -> Result<u8, CliError> {
    let report = testfile::run_test_file(tests_path, &stack.config, &stack.agt, &stack.rules)?;
    for outcome in &report.outcomes {
        if outcome.passed {
            println!(
                "PASS {} -> {} ({})",
                outcome.name,
                outcome.actual_decision.as_str(),
                outcome.actual_rule_id
            );
        } else {
            println!(
                "FAIL {} -> {} ({}) [{}]",
                outcome.name,
                outcome.actual_decision.as_str(),
                outcome.actual_rule_id,
                outcome.detail.as_deref().unwrap_or("mismatch")
            );
        }
    }
    println!(
        "{} passed, {} failed (rule_set_hash {})",
        report.passed(),
        report.failed(),
        report.rule_set_hash
    );
    Ok(if report.all_passed() {
        exit::OK
    } else {
        exit::DENY
    })
}

/// Fail-closed stub for commands owned by later phases (PRD §0).
fn unimplemented(command: &str, phase: &str) -> CliError {
    msg(format!(
        "`hydra {command}` is not implemented yet (lands in {phase}, PRD §5); \
         exiting 2 with no side effects"
    ))
}

/// Dispatch one parsed CLI invocation. Returns the process exit code
/// as `u8`; errors are mapped to [`exit::ERROR`] by [`run`].
pub fn dispatch(cli: &Cli) -> Result<u8, CliError> {
    match &cli.command {
        Command::Init { dir } => cmd_init(dir.clone(), cli.config.clone()),
        Command::Check { action, db } => {
            if let Some(db_path) = db {
                // Fail closed before touching files/config (§4.7).
                return Err(msg(format!(
                    "`hydra check --db {}`: live cap checks need the SQLite store \
                     (Phase 3/4, §4.7); stateless static caps are used without --db",
                    db_path.display()
                )));
            }
            let stack = load_stack(&resolve_config_path(cli))?;
            cmd_check(&stack, action, db.clone())
        }
        Command::Test { tests } => {
            let stack = load_stack(&resolve_config_path(cli))?;
            cmd_test(&stack, tests)
        }
        Command::Serve { .. } => Err(unimplemented("serve", "Phase 4")),
        Command::Approve { .. } => Err(unimplemented("approve", "Phase 4")),
        Command::Reject { .. } => Err(unimplemented("reject", "Phase 4")),
        Command::Resolve { .. } => Err(unimplemented("resolve", "Phase 5")),
        Command::Run { .. } => Err(unimplemented("run", "Phase 7")),
        Command::Log { .. } => Err(unimplemented("log", "Phase 3")),
        Command::Kill { .. } => Err(unimplemented("kill", "Phase 6")),
    }
}

/// Entry point for the `hydra` binary: run the command, print errors
/// to stderr, and map the result to a process [`ExitCode`].
pub fn run(cli: Cli) -> ExitCode {
    match dispatch(&cli) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::from(exit::ERROR)
        }
    }
}
