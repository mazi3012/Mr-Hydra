//! `hydra-cli` — the `hydra` binary crate.
//!
//! Phase 2.4 implements the stateless CLI surface (PRD §4.12):
//! `init`, `check`, and `test`. Phase 3 adds stateful `check --db`
//! and `log`; Phase 4 adds `serve`, `approve`, and `reject`;
//! Phase 5 adds `resolve`; Phase 6 adds `kill` (§4.12 chaos tooling,
//! gated behind `serve --chaos`). The later `run` command remains a
//! fail-closed stub that exits 2 and names the owning phase —
//! behavior is never invented ahead of its phase (PRD §0).
//!
//! **Exit codes (PRD §4.12):** `check` exits 0 (allow), 1 (deny), 2
//! (error), 3 (needs approval). `init`/`test`/`serve`/`approve`/
//! `reject`/`resolve`/`kill` exit 0 on success and 2 on error (fail
//! closed); `test` exits 1 when any case fails. The not-yet-built
//! `run` command exits 2. `hydra --help` / `--version` use clap's
//! standard codes.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

use clap::{Parser, Subcommand};
use hydra_core::{parse_action_request, Decision, SigningKey};
use hydra_policy::rules::{render_message, LLM_REASON_BLOCKED};
use hydra_policy::testfile;
use hydra_policy::{rule_set_hash, AgtAdapter, HydraConfig, Ruleset};
use hydra_store::{
    time_util, CapReservationSpec, DecisionAppend, EventStore, ReadonlyStore, StoreOptions,
    StoredEvent,
};
use rand::RngCore;
use serde::Deserialize;
use serde::Serialize;
use serde_yaml::Value;
use thiserror::Error;

/// Terminal-only startup banner for `init`/`serve` (owner-approved
/// branding; silent when piped or colour-suppressed).
pub mod banner;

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
    #[error("store error: {0}")]
    Store(#[from] hydra_store::StoreError),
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
#[command(
    name = "hydra",
    version,
    about = "Mr Hydra policy firewall CLI",
    long_about = "Mr Hydra policy firewall CLI\n\nAgent Constitution Active — constitution rules guide it: fail-closed, \
                  approval-gated, signed audit. Run `hydra <COMMAND> --help` to inspect flags \
                  for a specific command."
)]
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
    /// unless `--db` is passed, which uses the live store.
    Check {
        /// Path to the action JSON file (`{request_id, type, params}`).
        #[arg(value_name = "ACTION_JSON")]
        action: PathBuf,
        /// Live SQLite store for transactional cap checks. Records the
        /// run and checks caps against live totals.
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
    /// Start the HTTP daemon.
    Serve {
        /// Enable fault-injection endpoints for testing.
        #[arg(long)]
        chaos: bool,
        /// Allow binding a non-loopback `listen` address over
        /// plaintext HTTP (refused by default).
        #[arg(long)]
        allow_insecure_listen: bool,
    },
    /// Record a human approval.
    Approve {
        /// Run id to approve.
        #[arg(value_name = "RUN_ID")]
        run_id: String,
        /// Expected `action_hash` (required, must match).
        #[arg(long, value_name = "HASH")]
        hash: String,
    },
    /// Record a human rejection.
    Reject {
        /// Run id to reject.
        #[arg(value_name = "RUN_ID")]
        run_id: String,
        /// Optional note.
        #[arg(long, value_name = "TEXT")]
        note: Option<String>,
    },
    /// Settle a run whose outcome is unknown.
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
    /// Submit a workflow to the daemon.
    Run {
        /// Path to the workflow YAML file.
        #[arg(value_name = "WORKFLOW_YAML")]
        workflow: PathBuf,
    },
    /// Tail the signed event log, or verify it (`hydra log verify`).
    ///
    /// Without a subcommand, prints redacted events from the store in
    /// `data_dir` (see `--config`/`data_dir:`). With `-f`, follows new
    /// events until interrupted. `hydra log verify` checks the full
    /// hash chain, every Ed25519 signature, and the signed
    /// `head_path` checkpoint.
    Log {
        /// Follow new events (polling tail) until interrupted.
        #[arg(short = 'f', long)]
        follow: bool,
        /// Path to the SQLite DB (default: `<data_dir>/state.db`).
        #[arg(long, value_name = "PATH")]
        db: Option<PathBuf>,
        #[command(subcommand)]
        action: Option<LogCommand>,
    },
    /// Telegram operator control plane: terminal setup (`setup`),
    /// test message (`test`), and configuration report (`status`).
    /// In chat you can check status, approve or reject pending runs,
    /// and settle runs with an unknown outcome.
    Telegram {
        #[command(subcommand)]
        action: TelegramCommand,
    },
    /// Inject a worker panic/crash (requires `serve --chaos`).
    Kill {
        /// Worker name to fault.
        #[arg(value_name = "WORKER")]
        worker: String,
        /// Fault mode: `panic` (default, daemon survives) or `crash`
        /// (process exits after the `chaos_injected` commit).
        #[arg(long, value_name = "MODE", value_parser = ["panic", "crash"], default_value = "panic")]
        mode: String,
    },
}

/// `hydra telegram` subcommands (§4.14, Phase 8.1).
#[derive(Debug, Subcommand)]
pub enum TelegramCommand {
    /// Connect Telegram: collect the bot token (no-echo prompt or
    /// env var), validate it via `getMe`, discover/confirm the owner
    /// chat id, send a test message, and only then write
    /// `<data_dir>/telegram.json` (0600). Never overwrites an
    /// existing file without `--force`; prints only the bot username
    /// and chat id — never the token.
    Setup {
        /// Owner chat id. Skips `/start` discovery when given.
        #[arg(long, value_name = "ID")]
        chat_id: Option<i64>,
        /// Env var holding the bot token instead of prompting
        /// (default: `HYDRA_TELEGRAM_BOT_TOKEN`).
        #[arg(long, value_name = "VAR")]
        token_env: Option<String>,
        /// Overwrite an existing `<data_dir>/telegram.json`.
        #[arg(long)]
        force: bool,
    },
    /// Re-send the setup test message to the configured owner chat.
    /// Exit 2 when unconfigured (never a silent no-op).
    Test,
    /// Report configuration: bot username, owner chat id, persisted
    /// poll offset (the token is never shown). Exit 2 when
    /// unconfigured.
    Status,
}

/// `hydra log` subcommands (PRD §4.12: `hydra log [-f]` /
/// `hydra log verify`).
#[derive(Debug, Subcommand)]
pub enum LogCommand {
    /// Verify the full hash chain, signatures, and `head_path`.
    Verify {
        /// SQLite DB path (default `<data_dir>/state.db`).
        #[arg(long)]
        db: Option<PathBuf>,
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
telegram:
  # enabled: false by default (unconfigured projects stay fail-closed).
  # Run `hydra telegram setup` to enable it (provide token + owner chat id).
  enabled: false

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
  llm:
    kind: llm
    adapter: mock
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
#[derive(Debug, Serialize, Deserialize)]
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
    // Terminal-only startup banner (stderr; silent + instant when
    // piped/no-colour). Created before validation so nothing is
    // printed in a terminal for an invocation refused up front:
    // ticks appear only after their step truly passes (see below).
    let mut banner = banner::StartupBanner::begin(std::io::stderr());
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
    // Self-validation truly passed: policies load and the generated
    // signing keypair is on disk, so the first two ticks are earned.
    banner.show_policies_loaded();
    banner.show_signed_log_ready();
    banner.show_agent_constitution_active();
    banner.finish();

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
///
/// Latency fields (mirrors the daemon's `DecisionResponse`):
/// `evaluation_latency_us` is the G2 policy-evaluation path — frozen
/// before the signed append on the stateful path, and the value stored
/// in the signed log as `latency_us`; on an idempotent replay it is the
/// originally recorded value. `response_latency_us` is end-to-end
/// wall time for this invocation (stateful path only: store open,
/// replay, cap verdict, fsync commit) and is omitted on the stateless
/// dry-run, where the whole invocation *is* the evaluation.
#[derive(Debug, Serialize)]
struct CheckReport {
    decision: String,
    rule_id: String,
    matched_rules: Vec<String>,
    reason: String,
    llm_reason: String,
    action_hash: Option<String>,
    rule_set_hash: String,
    evaluation_latency_us: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    response_latency_us: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    run_id: Option<String>,
    dry_run: bool,
}

fn decision_exit_code(decision: Decision) -> u8 {
    match decision {
        Decision::Allow => exit::OK,
        Decision::Deny => exit::DENY,
        Decision::NeedsApproval => exit::NEEDS_APPROVAL,
    }
}

/// Load the Ed25519 signing key from `<data_dir>/signing_key.json`
/// (written by `hydra init`, §4.11). The recorded `public_key` is
/// cross-checked against the seed-derived key; a mismatch fails
/// closed. Never prints the seed.
fn load_signing_key(data_dir: &Path) -> Result<SigningKey, CliError> {
    let path = data_dir.join("signing_key.json");
    let raw = std::fs::read_to_string(&path).map_err(|e| {
        msg(format!(
            "failed to read signing key {}: {e} \
             (run `hydra init` first; stateful commands need the keypair it writes)",
            path.display()
        ))
    })?;
    let file: SigningKeyFile = serde_json::from_str(&raw)
        .map_err(|e| msg(format!("signing key {} is malformed: {e}", path.display())))?;
    let seed = decode_hex_32(&file.secret_key_hex).ok_or_else(|| {
        msg(format!(
            "signing key {} has an invalid secret_key_hex (expected 64 hex chars)",
            path.display()
        ))
    })?;
    let signing = SigningKey::from_bytes(&seed)?;
    let derived_pub = hex_lower(&signing.verifying_key().to_bytes());
    if derived_pub != file.public_key {
        return Err(msg(format!(
            "signing key {} public_key does not match its seed (derived {derived_pub}); \
             refusing to sign with a mismatched keypair",
            path.display()
        )));
    }
    Ok(signing)
}

fn decode_hex_32(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    let bytes = text.as_bytes();
    for (i, pair) in bytes.chunks(2).enumerate() {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out[i] = ((hi << 4) | lo) as u8;
    }
    Some(out)
}

/// `hydra check <action.json>` (§4.12, §4.7).
///
/// Without `--db`: stateless dry-run (§4.6 steps 1–2 via the strict
/// parser/registry, steps 3–7 via [`Ruleset::evaluate`], caps static
/// against the action's own amount). Writes nothing.
///
/// With `--db <path>`: stateful — opens the single-writer store,
/// verdicts caps against the live rolling window inside the writer
/// transaction, appends the signed decision events, and prints the
/// §4.5 JSON with `run_id` and `dry_run: false`. Exit codes unchanged
/// (0 allow / 1 deny / 2 error / 3 needs approval); a cap-exceeding
/// action is recorded as a deny with `rule_id: cap:<id>`.
fn cmd_check(stack: &PolicyStack, action_path: &Path, db: Option<PathBuf>) -> Result<u8, CliError> {
    let started = Instant::now();
    let raw = std::fs::read_to_string(action_path)?;
    let registry = stack.config.registry();
    let hash = rule_set_hash(&stack.config, &stack.agt, &stack.rules)?;
    // Evaluation clock: parse -> registry -> rules/AGT -> (stateful:
    // live cap verdict). The stateful path freezes it after the cap
    // verdict, immediately before the signed append; store-open/replay
    // time is deliberately excluded from the signed value (it is
    // reported via `response_latency_us` instead). See `CheckReport`.
    let eval_started = Instant::now();
    let evaluation_latency_us = || elapsed_us(eval_started);

    // §4.6 steps 1–2: strict parse (duplicate keys, _minor units,
    // schema) then the registry check. The parser returns
    // unregistered types as-is so step 1 can deny them
    // `unknown_action` before schema validation matters (step 2).
    let parsed = parse_action_request(&raw, Some(&registry));

    if let Some(db_path) = &db {
        return cmd_check_stateful(stack, parsed, &hash, eval_started, started, db_path);
    }

    let (decision, rule_id, matched_rules, reason, llm_reason, action_hash) = match parsed {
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
        evaluation_latency_us: evaluation_latency_us(),
        // Stateless dry-run: the invocation is the evaluation; there
        // is no separate end-to-end figure to report.
        response_latency_us: None,
        run_id: None,
        dry_run: true,
    };
    print_check_report(&report)?;
    Ok(decision_exit_code(decision))
}

fn print_check_report(report: &CheckReport) -> Result<(), CliError> {
    let json = serde_json::to_string_pretty(report)
        .map_err(|e| msg(format!("failed to serialize decision: {e}")))?;
    println!("{json}");
    Ok(())
}

/// Microseconds elapsed on `started`, saturating at `u64::MAX`
/// (unreachable in practice; keeps the closure total).
fn elapsed_us(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX)
}

/// Stateful `hydra check --db <path>` (§4.7): open the single-writer
/// store, verdict caps against the live rolling window, append the
/// signed decision events, and print the §4.5 JSON with `run_id`.
///
/// `eval_started` is the caller-owned evaluation clock (parse start);
/// the signed evaluation latency is frozen from it after the live cap
/// verdict, immediately before the append — store-open/replay time is
/// excluded from the signed value and reported only via
/// `response_latency_us` (clock: `invocation_started`).
fn cmd_check_stateful(
    stack: &PolicyStack,
    parsed: Result<hydra_core::ActionRequest, hydra_core::ParseError>,
    hash: &str,
    eval_started: Instant,
    invocation_started: Instant,
    db_path: &Path,
) -> Result<u8, CliError> {
    let data_dir = stack.config.data_dir().to_path_buf();
    let signing = load_signing_key(&data_dir)?;
    let mut store = EventStore::open(StoreOptions {
        db_path: db_path.to_path_buf(),
        head_path: stack.config.head_path().to_path_buf(),
        lock_dir: data_dir,
        signing,
    })?;

    let registry = stack.config.registry();
    let action = match parsed {
        Ok(action) => {
            if !registry.contains(action.action_type()) {
                return Err(msg(format!(
                    "unregistered action type {:?} (unknown_action); \
                     refusing to record a run for an unknown type via `check --db` \
                     (stateless check reports this deny without writing)",
                    action.action_type()
                )));
            }
            action
        }
        Err(parse_error) => {
            return Err(msg(format!(
                "invalid action ({parse_error}); refusing to record an unparseable \
                 request via `check --db` (stateless check reports invalid_action deny)"
            )));
        }
    };

    let eval = stack.rules.evaluate(&stack.config, &stack.agt, &action);
    let action_bytes = action
        .canonical_payload_bytes()
        .map_err(CliError::Canonicalize)?;
    let action_hash = action.action_hash().map_err(CliError::Canonicalize)?;
    let request_id = action.request_id().as_str().to_owned();

    // Idempotency (T11 surface): same request_id + identical payload
    // returns the recorded decision with no second append; a changed
    // payload is a conflict.
    if let Some(existing_run) = store.state().by_request_id.get(&request_id).cloned() {
        for stored in store.read_all()? {
            let body = hydra_store::parse_event_body(&stored.body)
                .map_err(|e| msg(format!("stored event failed validation: {e}")))?;
            if body.kind == "decision_recorded"
                && body.run_id.as_deref() == Some(existing_run.as_str())
            {
                if body.action_hash.as_deref() != Some(action_hash.as_str()) {
                    return Err(msg(format!(
                        "request_id {request_id:?} was already recorded with a different payload \
                         (recorded action_hash {:?}, new {action_hash}); refusing (409-class conflict)",
                        body.action_hash
                    )));
                }
                let decision = body.decision.clone().unwrap_or_default();
                let matched: Vec<String> = body
                    .data
                    .get("matched_rules")
                    .and_then(serde_json::Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str().map(str::to_owned))
                            .collect()
                    })
                    .unwrap_or_default();
                // Idempotent replay: report the *recorded* evaluation
                // latency (the signed `latency_us`), never a fresh
                // measurement; `response_latency_us` still reflects
                // this invocation (store open/replay included).
                let recorded_evaluation_us = body
                    .data
                    .get("latency_us")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or_default();
                let report = CheckReport {
                    decision: decision.clone(),
                    rule_id: body.rule_id.clone().unwrap_or_default(),
                    matched_rules: matched,
                    reason: body.reason.clone().unwrap_or_default(),
                    llm_reason: body
                        .data
                        .get("llm_reason")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or_default()
                        .to_owned(),
                    action_hash: Some(action_hash.clone()),
                    rule_set_hash: hash.to_owned(),
                    evaluation_latency_us: recorded_evaluation_us,
                    response_latency_us: Some(elapsed_us(invocation_started)),
                    run_id: Some(existing_run.clone()),
                    dry_run: false,
                };
                print_check_report(&report)?;
                return Ok(match decision.as_str() {
                    "allow" => exit::OK,
                    "needs_approval" => exit::NEEDS_APPROVAL,
                    _ => exit::DENY,
                });
            }
        }
        return Err(msg(format!(
            "request_id {request_id:?} is recorded but has no decision_recorded event (internal inconsistency)"
        )));
    }

    // Live cap verdict: sum active held/committed reservations in the
    // rolling window; exceeding any cap denies with `cap:<id>` (§4.6
    // step 5). The static evaluator already denied when the action's
    // own amount alone exceeds a limit; the live check also denies
    // when prior reservations push the projection over.
    let now_text = time_util::format_rfc3339(time_util::now());
    let mut final_decision = eval.decision;
    let mut final_rule_id = eval.rule_id.clone();
    let mut final_reason = eval.reason.clone();
    let mut final_llm_reason = eval.llm_reason.clone();
    let mut caps: Vec<CapReservationSpec> = Vec::new();
    if final_decision != Decision::Deny {
        for (cap, amount) in stack.rules.applicable_caps(&action)? {
            let currency = cap.currency.clone().unwrap_or_default();
            let active = store.rolling_sum(&cap.id, &currency, cap.window_secs, &now_text)?;
            let projected = i64::try_from(amount.get())
                .unwrap_or(i64::MAX)
                .saturating_add(active);
            let limit = i64::try_from(cap.limit.get()).unwrap_or(i64::MAX);
            if projected > limit {
                final_decision = Decision::Deny;
                final_rule_id = format!("cap:{}", cap.id);
                final_reason = render_message(&cap.message, &action)?;
                final_llm_reason = LLM_REASON_BLOCKED.to_owned();
                caps.clear();
                break;
            }
            caps.push(CapReservationSpec {
                cap_id: cap.id.clone(),
                amount: amount.get(),
                currency,
                window: format!("{}s", cap.window_secs),
                limit: cap.limit.get(),
            });
        }
    }

    let expires_at = if final_decision == Decision::NeedsApproval {
        Some(time_util::format_rfc3339(time_util::add_secs(
            time_util::now(),
            86_400,
        )))
    } else {
        None
    };

    // Freeze the evaluation latency now — after the live cap verdict,
    // immediately before the signed append. Stored as
    // `decision_recorded.latency_us` and echoed as
    // `evaluation_latency_us` (the cap:racing re-append below reuses
    // it via `..input`).
    let evaluation_us = elapsed_us(eval_started);
    let input = DecisionAppend {
        run_id: request_id.clone(),
        request_id: request_id.clone(),
        action_type: action.action_type().to_owned(),
        payload_bytes: action_bytes,
        decision: final_decision.as_str().to_owned(),
        rule_id: final_rule_id.clone(),
        matched_rules: eval.matched_rules.clone(),
        reason: final_reason.clone(),
        llm_reason: final_llm_reason.clone(),
        rule_set_hash: hash.to_owned(),
        latency_us: evaluation_us,
        action_hash: action_hash.clone(),
        caps,
        expires_at,
        requested_by: "hydra-check".to_owned(),
    };
    match store.append_decision(input.clone()) {
        Ok(_) => {}
        Err(e) => {
            // Cap raced between verdict and append: re-append once as
            // a recorded cap deny (never silently dropped).
            if final_decision != Decision::Deny && e.to_string().contains("exceed") {
                let deny_input = DecisionAppend {
                    decision: "deny".to_owned(),
                    rule_id: "cap:racing".to_owned(),
                    reason: "Daily payment limit reached".to_owned(),
                    llm_reason: LLM_REASON_BLOCKED.to_owned(),
                    caps: Vec::new(),
                    expires_at: None,
                    ..input
                };
                store.append_decision(deny_input)?;
                final_decision = Decision::Deny;
                final_rule_id = "cap:racing".to_owned();
                final_reason = "Daily payment limit reached".to_owned();
                final_llm_reason = LLM_REASON_BLOCKED.to_owned();
            } else {
                return Err(CliError::Store(e));
            }
        }
    }

    let report = CheckReport {
        decision: final_decision.as_str().to_owned(),
        rule_id: final_rule_id,
        matched_rules: eval.matched_rules,
        reason: final_reason,
        llm_reason: final_llm_reason,
        action_hash: Some(action_hash),
        rule_set_hash: hash.to_owned(),
        evaluation_latency_us: evaluation_us,
        response_latency_us: Some(elapsed_us(invocation_started)),
        run_id: Some(request_id),
        dry_run: false,
    };
    print_check_report(&report)?;
    Ok(decision_exit_code(final_decision))
}

/// Resolve the store DB path for `log` commands: explicit `--db`,
/// else `<data_dir>/state.db`.
fn resolve_db_path(stack: &PolicyStack, db: &Option<PathBuf>) -> PathBuf {
    db.clone()
        .unwrap_or_else(|| stack.config.data_dir().join("state.db"))
}

/// `hydra log verify` (§4.12): verify the full hash chain, every
/// signature, payload integrity, replay foldability, and the signed
/// `head_path` checkpoint. Exit 0 when valid, 1 when invalid, 2 on
/// error (unreadable store/key).
fn cmd_log_verify(stack: &PolicyStack, db: Option<PathBuf>) -> Result<u8, CliError> {
    let db_path = resolve_db_path(stack, &db);
    let signing = load_signing_key(stack.config.data_dir())?;
    let verifying = signing.verifying_key();
    let ro = ReadonlyStore::open_readonly(&db_path)?;
    let events = ro.read_all()?;
    let payloads: std::collections::HashMap<String, Vec<u8>> = events
        .iter()
        .filter_map(|e| {
            let body = hydra_store::parse_event_body(&e.body).ok()?;
            let hash = body.payload_hash?;
            let bytes = ro.payload(&hash).ok()??;
            Some((hash, bytes))
        })
        .collect();
    let report = hydra_store::verify_chain(
        &events,
        |hash| payloads.get(hash).cloned(),
        &verifying,
        stack.config.head_path(),
    )?;
    for failure in &report.failures {
        eprintln!(
            "verify failure seq {:?} {}: {}",
            failure.seq,
            failure.kind.as_str(),
            failure.message
        );
    }
    println!("{}", report.summary());
    Ok(if report.is_ok() { exit::OK } else { exit::DENY })
}

/// `hydra log [-f]` (§4.12): print redacted events in `seq` order.
/// Redaction: bodies never contain raw payloads (only hashes), and
/// `data` fields are audit-safe by construction (§4.8). With `-f`,
/// polls for new events until interrupted (Ctrl-C).
fn cmd_log_tail(stack: &PolicyStack, db: Option<PathBuf>, follow: bool) -> Result<u8, CliError> {
    let db_path = resolve_db_path(stack, &db);
    let ro = ReadonlyStore::open_readonly(&db_path)?;
    let mut printed_through: i64 = 0;
    loop {
        let batch: Vec<StoredEvent> = if follow {
            ro.read_after(printed_through)?
        } else {
            ro.read_all()?
        };
        for event in &batch {
            if event.seq > printed_through {
                print_redacted_event(event);
                printed_through = event.seq;
            }
        }
        if !follow {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    Ok(exit::OK)
}

fn print_redacted_event(event: &StoredEvent) {
    println!(
        "#{} {} {} {}",
        event.seq,
        event.hash.get(..12).unwrap_or(&event.hash),
        event
            .body
            .get(..0)
            .map(|_| ())
            .map(|_| event_kind_of(&event.body))
            .unwrap_or_default(),
        event_run_of(&event.body)
    );
    println!("{}", event.body);
}

fn event_kind_of(body_text: &str) -> String {
    hydra_store::parse_event_body(body_text)
        .map(|b| b.kind)
        .unwrap_or_else(|_| "<unparseable>".to_owned())
}

fn event_run_of(body_text: &str) -> String {
    hydra_store::parse_event_body(body_text)
        .ok()
        .and_then(|b| b.run_id)
        .unwrap_or_else(|| "-".to_owned())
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

/// `hydra serve` (§4.12): bootstrap the daemon from the resolved
/// config and serve forever (§4.11 loopback guard applies). Relative
/// config paths resolve against the current directory, as for every
/// other command.
fn cmd_serve(config_path: &Path, chaos: bool, allow_insecure_listen: bool) -> Result<u8, CliError> {
    // Terminal-only startup banner (stderr; silent + instant when
    // piped/no-colour). Ticks are earned below as bootstrap on the
    // decision/storage path truly succeeds — never faked.
    let mut banner = banner::StartupBanner::begin(std::io::stderr());
    // Install the daemon's tracing subscriber (Phase 8.1 smoke fix,
    // §4.14): without it every `warn!`/`info!` in hydra-server (the
    // §4.11 non-loopback warning, the approval sweep, and the loud
    // "telegram polling enabled/disabled" lines) is silently dropped.
    // Fixed INFO level on stderr; the `env-filter` feature is
    // deliberately not enabled, so `RUST_LOG` cannot silence the
    // warnings.
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing_subscriber::filter::LevelFilter::INFO)
        .with_target(true)
        .with_writer(std::io::stderr)
        .try_init();
    let config = HydraConfig::load_from_file(config_path)?;
    let addr = config.listen();
    let state = hydra_server::bootstrap(config, chaos)
        .map_err(|e| msg(format!("daemon startup failed: {e}")))?;
    // Bootstrap (config + AGT + rules load, signing key/tokens,
    // event store open, crash recovery) truly passed.
    banner.show_policies_loaded();
    banner.show_signed_log_ready();
    banner.show_agent_constitution_active();
    banner.finish();
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| msg(format!("failed to build tokio runtime: {e}")))?
        .block_on(async move {
            hydra_server::serve_with_tick(
                addr,
                state,
                std::time::Duration::from_secs(60),
                allow_insecure_listen,
            )
            .await
        })
        .map_err(|e| msg(format!("daemon exited with error: {e}")))?;
    Ok(exit::OK)
}

/// Admin token source (§4.11/§4.12): `HYDRA_TOKEN` env var if set,
/// else `<data_dir>/tokens.json`. Missing/unreadable -> fail closed
/// (exit 2 with instructions, never a silent no-op).
fn admin_token(data_dir: &Path) -> Result<String, CliError> {
    if let Ok(token) = std::env::var("HYDRA_TOKEN") {
        if !token.is_empty() {
            return Ok(token);
        }
    }
    let path = data_dir.join("tokens.json");
    let raw = std::fs::read_to_string(&path).map_err(|e| {
        msg(format!(
            "cannot read admin token from {} ({e}); set HYDRA_TOKEN or run \
             `hydra init` — refusing to act without an admin token",
            path.display()
        ))
    })?;
    let file: serde_json::Value = serde_json::from_str(&raw)
        .map_err(|e| msg(format!("malformed tokens file {}: {e}", path.display())))?;
    file.get("admin")
        .and_then(serde_json::Value::as_str)
        .filter(|t| !t.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| {
            msg(format!(
                "tokens file {} has no admin token; refusing to act",
                path.display()
            ))
        })
}

/// Minimal plaintext HTTP/1.1 client for the admin endpoints
/// (approval/resolve/chaos-kill; the daemon is loopback plaintext by
/// default, §4.11 — no HTTP client dependency is added).
fn http_post_json(
    addr: std::net::SocketAddr,
    path: &str,
    token: &str,
    body: &serde_json::Value,
) -> Result<(u16, String), CliError> {
    use std::net::TcpStream;
    use std::time::Duration;

    let body_text = serde_json::to_string(body)
        .map_err(|e| msg(format!("failed to serialize request: {e}")))?;
    let mut stream = TcpStream::connect(addr).map_err(|e| {
        msg(format!(
            "cannot reach daemon at {addr} ({e}); is `hydra serve` running?"
        ))
    })?;
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(|e| msg(format!("failed to set read timeout: {e}")))?;
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .map_err(|e| msg(format!("failed to set write timeout: {e}")))?;
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_text}",
        body_text.len()
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|e| msg(format!("failed to write request to daemon: {e}")))?;
    let mut raw = String::new();
    stream
        .read_to_string(&mut raw)
        .map_err(|e| msg(format!("failed to read response from daemon: {e}")))?;
    let (head, resp_body) = raw.split_once("\r\n\r\n").unwrap_or((raw.as_str(), ""));
    let status: u16 = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| msg("malformed HTTP response from daemon"))?;
    Ok((status, resp_body.to_owned()))
}

/// `hydra approve <run_id> --hash <action_hash>` (§4.12): POST the
/// approval to the daemon with the admin token. `--hash` is required
/// (clap) and must match the stored decision, else the daemon 409s
/// with `action_hash_mismatch` and no state change.
fn cmd_approve(config_path: &Path, run_id: &str, hash: &str) -> Result<u8, CliError> {
    let config = HydraConfig::load_from_file(config_path)?;
    let token = admin_token(config.data_dir())?;
    let addr = config.listen();
    let body = serde_json::json!({"approve": true, "action_hash": hash});
    let path = format!("/v1/runs/{run_id}/approval");
    let (status, resp_body) = http_post_json(addr, &path, &token, &body)?;
    if (200..300).contains(&status) {
        println!("approved {run_id} (action_hash {hash})");
        return Ok(exit::OK);
    }
    Err(msg(format!(
        "approval refused by daemon (HTTP {status}): {resp_body}"
    )))
}

/// `hydra reject <run_id> [--note <text>]` (§4.12): POST the rejection
/// (releases the cap reservation, T13).
fn cmd_reject(config_path: &Path, run_id: &str, note: &Option<String>) -> Result<u8, CliError> {
    let config = HydraConfig::load_from_file(config_path)?;
    let token = admin_token(config.data_dir())?;
    let addr = config.listen();
    let mut body = serde_json::json!({"approve": false});
    if let Some(note) = note {
        body["note"] = serde_json::Value::String(note.clone());
    }
    let path = format!("/v1/runs/{run_id}/approval");
    let (status, resp_body) = http_post_json(addr, &path, &token, &body)?;
    if (200..300).contains(&status) {
        println!("rejected {run_id}");
        return Ok(exit::OK);
    }
    Err(msg(format!(
        "rejection refused by daemon (HTTP {status}): {resp_body}"
    )))
}

/// `hydra resolve <run_id> --outcome <succeeded|failed> --note <text>`
/// (§4.12): settle a `needs_reconciliation` run. Both flags required
/// (clap enforces presence); the daemon re-validates (§4.11).
fn cmd_resolve(
    config_path: &Path,
    run_id: &str,
    outcome: &str,
    note: &str,
) -> Result<u8, CliError> {
    if outcome != "succeeded" && outcome != "failed" {
        return Err(msg(format!(
            "resolve outcome must be succeeded|failed, got {outcome:?}"
        )));
    }
    let config = HydraConfig::load_from_file(config_path)?;
    let token = admin_token(config.data_dir())?;
    let addr = config.listen();
    let body = serde_json::json!({"outcome": outcome, "note": note});
    let path = format!("/v1/runs/{run_id}/resolve");
    let (status, resp_body) = http_post_json(addr, &path, &token, &body)?;
    if (200..300).contains(&status) {
        println!("resolved {run_id} as {outcome}");
        return Ok(exit::OK);
    }
    Err(msg(format!(
        "resolve refused by daemon (HTTP {status}): {resp_body}"
    )))
}

/// `hydra kill <worker> [--mode panic|crash]` (§4.12, Phase 6.3):
/// POST `{worker, mode}` to the daemon's chaos endpoint with the
/// admin token. Without `--chaos` the daemon answers 404 and this
/// exits 2; a successful injection commits `chaos_injected` before
/// the worker is faulted (panic → daemon survives via `spawn_guard`;
/// crash → process exits after the commit).
fn cmd_kill(config_path: &Path, worker: &str, mode: &str) -> Result<u8, CliError> {
    if mode != "panic" && mode != "crash" {
        return Err(msg(format!("kill mode must be panic|crash, got {mode:?}")));
    }
    if worker.is_empty() {
        return Err(msg("kill worker name must not be empty"));
    }
    let config = HydraConfig::load_from_file(config_path)?;
    let token = admin_token(config.data_dir())?;
    let addr = config.listen();
    let body = serde_json::json!({"worker": worker, "mode": mode});
    let (status, resp_body) = http_post_json(addr, "/v1/chaos/kill", &token, &body)?;
    if (200..300).contains(&status) {
        println!("chaos injected: worker {worker} mode {mode}");
        return Ok(exit::OK);
    }
    if status == 404 {
        return Err(msg(format!(
            "chaos kill refused by daemon (HTTP 404): {resp_body} \
             (start the daemon with `hydra serve --chaos`)"
        )));
    }
    Err(msg(format!(
        "chaos kill refused by daemon (HTTP {status}): {resp_body}"
    )))
}

/// `hydra run <workflow.yaml>` (§4.12, Phase 7): validate the
/// workflow locally (§4.13 parse + path confinement, fail closed
/// before any daemon contact), then POST `{workflow_path}` to the
/// daemon (`POST /v1/workflows`, admin token). Prints the run id +
/// status; exit 0 on `succeeded`, 3 on `awaiting_approval` (mirrors
/// `check` needs-approval), 1 on `aborted`, 2 on transport/parse.
fn cmd_run(config_path: &Path, workflow_path: &Path) -> Result<u8, CliError> {
    // Validate before daemon contact (parse + confinement, §4.13).
    hydra_policy::load_workflow_file(workflow_path)
        .map_err(|e| msg(format!("workflow invalid: {e}")))?;
    let config = HydraConfig::load_from_file(config_path)?;
    let token = admin_token(config.data_dir())?;
    let addr = config.listen();
    let canonical = workflow_path.canonicalize().map_err(|e| {
        msg(format!(
            "cannot resolve workflow path {}: {e}",
            workflow_path.display()
        ))
    })?;
    let body = serde_json::json!({"workflow_path": canonical.display().to_string()});
    let (status, resp_body) = http_post_json(addr, "/v1/workflows", &token, &body)?;
    if !(200..300).contains(&status) {
        return Err(msg(format!(
            "workflow submission refused by daemon (HTTP {status}): {resp_body}"
        )));
    }
    let resp: serde_json::Value = serde_json::from_str(&resp_body)
        .map_err(|e| msg(format!("malformed workflow response: {e}")))?;
    let run_id = resp
        .get("run_id")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("?");
    let st = resp
        .get("status")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("unknown");
    println!("workflow run {run_id}: {st}");
    if let Some(sub) = resp.get("sub_run_id").and_then(serde_json::Value::as_str) {
        println!("sub-run: {sub}");
    }
    if let Some(h) = resp.get("action_hash").and_then(serde_json::Value::as_str) {
        println!("action_hash: {h}");
    }
    if let Some(d) = resp.get("detail").and_then(serde_json::Value::as_str) {
        eprintln!("detail: {d}");
    }
    Ok(match st {
        "succeeded" => exit::OK,
        "awaiting_approval" => exit::NEEDS_APPROVAL,
        "aborted" => exit::DENY,
        _ => exit::ERROR,
    })
}

/// Map a sanitized [`hydra_server::telegram::TelegramError`] to a CLI
/// error. The variant text never contains the bot token (§4.14).
fn telegram_cli_error(e: hydra_server::telegram::TelegramError) -> CliError {
    msg(format!("telegram: {e}"))
}

/// Read one line with terminal echo disabled (Unix `termios` via
/// `libc`); the prompt goes to stderr. Always restores the terminal
/// flags, even on read error. On non-Unix there is no portable echo
/// control (documented limitation; the daemon target is Linux).
fn prompt_secret_no_echo(prompt: &str) -> Result<String, CliError> {
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let fd = std::io::stdin().as_raw_fd();
        // SAFETY: tcgetattr/tcsetattr on stdin's fd with a valid
        // termios buffer; failure just means "not a tty" -> read
        // anyway without echo control (tests pipe stdin).
        let mut orig: libc::termios = unsafe { std::mem::zeroed() };
        let have_termios = unsafe { libc::tcgetattr(fd, &mut orig) } == 0;
        if have_termios {
            let mut noecho = orig;
            noecho.c_lflag &= !libc::ECHO;
            let _ = unsafe { libc::tcsetattr(fd, libc::TCSANOW, &noecho) };
        }
        let read_result = (|| -> Result<String, CliError> {
            eprint!("{prompt}");
            let _ = std::io::stderr().flush();
            let mut line = String::new();
            std::io::stdin()
                .read_line(&mut line)
                .map_err(CliError::Io)?;
            Ok(line.trim().to_owned())
        })();
        if have_termios {
            let _ = unsafe { libc::tcsetattr(fd, libc::TCSANOW, &orig) };
        }
        let _ = writeln!(std::io::stderr());
        read_result
    }
    #[cfg(not(unix))]
    {
        eprint!("{prompt}");
        let _ = std::io::stderr().flush();
        let mut line = String::new();
        std::io::stdin()
            .read_line(&mut line)
            .map_err(CliError::Io)?;
        Ok(line.trim().to_owned())
    }
}

/// Test message sent by `hydra telegram setup` / `test` (§4.14).
const TELEGRAM_TEST_MESSAGE: &str = "Hydra connected. Send /status, /runs, or /run <run_id> here. \
Approvals and resolutions work here too — try /pending.";

fn telegram_runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime builds")
}

/// `hydra telegram setup|test|status` (§4.14, Phase 8.1). `setup`
/// is fail-closed and write-last (see [`cmd_telegram_setup`]); any
/// failure exits 2 having written nothing.
fn cmd_telegram(config_path: &Path, action: &TelegramCommand) -> Result<u8, CliError> {
    use hydra_server::telegram::{self, BotClient};
    let config = HydraConfig::load_from_file(config_path)?;
    let data_dir = config.data_dir().to_path_buf();
    let secrets_file = telegram::secrets_path(&data_dir);
    match action {
        TelegramCommand::Status => {
            let secrets = telegram::load_secrets(&data_dir)
                .map_err(telegram_cli_error)?
                .ok_or_else(|| {
                    msg(format!(
                        "telegram is not configured (no {}); run `hydra telegram setup`",
                        secrets_file.display()
                    ))
                })?;
            let client = BotClient::new(secrets.bot_token.clone(), telegram::api_base())
                .map_err(telegram_cli_error)?;
            let rt = telegram_runtime();
            let (bot_id, username) = rt.block_on(client.get_me()).map_err(telegram_cli_error)?;
            let persisted = telegram::load_state(&data_dir).map_err(telegram_cli_error)?;
            let (offset, alert_seq) = (persisted.offset, persisted.alert_seq);
            println!("telegram: configured");
            println!("  bot: @{username} (id {bot_id})");
            println!("  owner chat id: {}", secrets.owner_chat_id);
            println!("  poll offset: {offset}");
            println!("  last-alert seq: {alert_seq}");
            println!("  yaml telegram.enabled: {}", config.telegram().enabled);
            Ok(exit::OK)
        }
        TelegramCommand::Test => {
            let secrets = telegram::load_secrets(&data_dir)
                .map_err(telegram_cli_error)?
                .ok_or_else(|| {
                    msg(format!(
                        "telegram is not configured (no {}); run `hydra telegram setup` first",
                        secrets_file.display()
                    ))
                })?;
            let client = BotClient::new(secrets.bot_token, telegram::api_base())
                .map_err(telegram_cli_error)?;
            let rt = telegram_runtime();
            rt.block_on(client.send_message(secrets.owner_chat_id, TELEGRAM_TEST_MESSAGE))
                .map_err(telegram_cli_error)?;
            println!(
                "telegram test message sent to chat {}",
                secrets.owner_chat_id
            );
            Ok(exit::OK)
        }
        TelegramCommand::Setup {
            chat_id,
            token_env,
            force,
        } => cmd_telegram_setup(
            config_path,
            &config,
            &data_dir,
            &secrets_file,
            *chat_id,
            token_env.as_deref(),
            *force,
        ),
    }
}

/// `hydra telegram setup` (§4.14): validate -> discover -> test ->
/// write (create-new `0600`, or overwrite under `--force`). The
/// test message precedes the write so an unreachable chat id fails
/// closed with nothing persisted.
fn cmd_telegram_setup(
    config_path: &Path,
    config: &HydraConfig,
    data_dir: &Path,
    secrets_file: &Path,
    chat_id: Option<i64>,
    token_env: Option<&str>,
    force: bool,
) -> Result<u8, CliError> {
    use hydra_server::telegram::{self, BotClient, TelegramState};
    if secrets_file.exists() && !force {
        return Err(msg(format!(
            "{} already exists; refusing to overwrite (pass --force to replace it)",
            secrets_file.display()
        )));
    }
    // Token source: --token-env <VAR> > config token_env > prompt.
    let token = match token_env {
        Some(name) => std::env::var(name)
            .ok()
            .filter(|v| !v.trim().is_empty())
            .ok_or_else(|| msg(format!("env var {name} is not set or empty")))?,
        None => match std::env::var(&config.telegram().token_env) {
            Ok(v) if !v.trim().is_empty() => v,
            _ => prompt_secret_no_echo("Bot token (from @BotFather, hidden): ")?,
        },
    };
    if token.trim().is_empty() {
        return Err(msg("empty bot token; aborting (nothing written)"));
    }
    let client = BotClient::new(token.clone(), telegram::api_base()).map_err(telegram_cli_error)?;
    let rt = telegram_runtime();
    // Validate first: a bad token fails here, nothing written.
    let (bot_id, username) = rt.block_on(client.get_me()).map_err(telegram_cli_error)?;
    let owner_chat_id = match chat_id {
        Some(id) => id,
        None => discover_owner_chat(&rt, &client)?,
    };
    // Test message BEFORE the write: an unanswering chat id (bad id,
    // bot blocked) fails closed, nothing persisted.
    rt.block_on(client.send_message(owner_chat_id, TELEGRAM_TEST_MESSAGE))
        .map_err(telegram_cli_error)?;
    ensure_private_dir(data_dir)?;
    let secrets = telegram::TelegramSecrets {
        bot_token: token,
        owner_chat_id,
    };
    let json = serde_json::to_string_pretty(&secrets)
        .map_err(|e| msg(format!("failed to serialize telegram secrets: {e}")))?;
    if force {
        telegram::write_private(secrets_file, &json)
            .map_err(|e| msg(format!("cannot write {}: {e}", secrets_file.display())))?;
    } else {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(secrets_file) {
            Ok(mut file) => {
                file.write_all(json.as_bytes())?;
                file.sync_all()?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(msg(format!(
                    "{} already exists; refusing to overwrite (pass --force to replace it)",
                    secrets_file.display()
                )));
            }
            Err(e) => return Err(msg(format!("cannot write {}: {e}", secrets_file.display()))),
        }
    }
    // Fresh poll baseline: discovery may already have consumed the
    // /start; the daemon resumes from offset 0 and dedupes by id.
    // Written directly (not via `save_state`'s max-merge, which
    // would keep the old offset): a new bot starts at 0. The alert
    // cursor is preserved — it tracks the log tail, not the bot,
    // and a re-setup must not re-alert history (§4.14).
    let alert_seq = telegram::load_state(data_dir)
        .map(|s| s.alert_seq)
        .unwrap_or_default();
    let _ = telegram::write_private(
        &telegram::state_path(data_dir),
        &serde_json::to_string(&TelegramState {
            offset: 0,
            alert_seq,
        })
        .unwrap_or_default(),
    );
    // Auto-enable telegram in hydra.yaml so the owner does not have to
    // hand-edit the config after setup. telegram.json (0600) holds the
    // secret; hydra.yaml carries only the non-secret enabled flag.
    if let Err(e) = enable_telegram_in_yaml(config_path) {
        eprintln!(
            "warning: could not enable telegram in {}: {e}",
            config_path.display()
        );
        eprintln!(
            "  manually set `telegram: {{enabled: true}}` in hydra.yaml, then `hydra serve`."
        );
    }
    println!("telegram configured:");
    println!("  bot: @{username} (id {bot_id})");
    println!("  owner chat id: {owner_chat_id}");
    println!(
        "  wrote {} (0600, token never shown)",
        secrets_file.display()
    );
    println!(
        "Telegram enabled in {} — run `hydra serve` to start polling.",
        config_path.display()
    );
    Ok(exit::OK)
}
fn enable_telegram_in_yaml(config_path: &Path) -> Result<(), String> {
    // Ensure the parent directory exists (it may not if hydra.yaml is brand new).
    if let Some(parent) = config_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }

    let already_existed = config_path.exists();

    let content = if already_existed {
        std::fs::read_to_string(config_path)
            .map_err(|e| format!("cannot read {}: {e}", config_path.display()))?
    } else {
        // Create a fresh config with telegram.enabled: true
        // (use a static str to avoid format! brace issues)
        static INITIAL_HYDRA_YAML: &str = r#"version: 1
data_dir: ./.hydra
head_path: ./.hydra/head.json
listen: 127.0.0.1:8080
agt_policy: policies/agt.yaml
rules: policies/rules.yaml
telegram:
  enabled: true
  # enabled: false by default (unconfigured projects stay fail-closed).
  # Run `hydra telegram setup` to re-provide token + owner chat id.
actions:
  payment.create:
    default: deny          # fallback when no Hydra rule matches
    connector: ledger
    params:
      amount_minor: { type: integer, required: true }
      currency: { type: string, required: true }
      memo: { type: string, required: false }
"#;
        INITIAL_HYDRA_YAML.to_owned()
    };

    let mut value: Value = serde_yaml::from_str(&content)
        .map_err(|e| format!("cannot parse {}: {e}", config_path.display()))?;

    // Ensure the root is a mapping (YAML mapping).
    let root = value
        .as_mapping_mut()
        .ok_or_else(|| format!("{} is not a YAML mapping", config_path.display()))?;

    // Ensure or create the `telegram:` sub-mapping, preserving existing fields.
    if root.get("telegram").is_none() {
        root.insert(
            "telegram".into(),
            Value::Mapping(serde_yaml::Mapping::new()),
        );
    }
    // Now safely set enabled: true, preserving any other fields already present.
    if let Some(telegram_map) = root.get_mut("telegram").and_then(|v| v.as_mapping_mut()) {
        let _ = telegram_map.insert("enabled".into(), Value::Bool(true));
    }

    let out = serde_yaml::to_string(&value).map_err(|e| format!("cannot serialize yaml: {e}"))?;
    std::fs::write(config_path, out)
        .map_err(|e| format!("cannot write {}: {e}", config_path.display()))?;

    if already_existed {
        eprintln!("Updated hydra.yaml (telegram.enabled: true). Run 'hydra serve' to start.");
    } else {
        eprintln!("Created hydra.yaml with telegram.enabled: true (from `hydra telegram setup`). Run 'hydra serve' to start.");
    }
    Ok(())
}
fn discover_owner_chat(
    rt: &tokio::runtime::Runtime,
    client: &hydra_server::telegram::BotClient,
) -> Result<i64, CliError> {
    eprintln!("Open your bot chat and send /start (waiting up to 60s)...");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let mut offset: i64 = 0;
    loop {
        if std::time::Instant::now() >= deadline {
            return Err(msg(
                "timed out waiting for a /start message (nothing written); \
                 retry, or pass --chat-id <id>",
            ));
        }
        let (batch, max_id) = rt
            .block_on(client.get_updates(offset, 5))
            .map_err(telegram_cli_error)?;
        if let Some(max_id) = max_id {
            offset = max_id.saturating_add(1);
        }
        for update in &batch {
            // Setup discovery listens for text messages only; button
            // taps (callback queries) cannot identify the owner chat
            // here and are skipped (Phase 8.2).
            if let hydra_server::telegram::IncomingUpdate::Message(msg) = update {
                if msg.chat_type == "private" && !msg.text.trim().is_empty() {
                    return Ok(msg.chat_id);
                }
            }
        }
    }
}

/// Dispatch one parsed CLI invocation. Returns the process exit code
/// as `u8`; errors are mapped to [`exit::ERROR`] by [`run`].
pub fn dispatch(cli: &Cli) -> Result<u8, CliError> {
    match &cli.command {
        Command::Init { dir } => cmd_init(dir.clone(), cli.config.clone()),
        Command::Check { action, db } => {
            let stack = load_stack(&resolve_config_path(cli))?;
            cmd_check(&stack, action, db.clone())
        }
        Command::Test { tests } => {
            let stack = load_stack(&resolve_config_path(cli))?;
            cmd_test(&stack, tests)
        }
        Command::Serve {
            chaos,
            allow_insecure_listen,
        } => cmd_serve(&resolve_config_path(cli), *chaos, *allow_insecure_listen),
        Command::Approve { run_id, hash } => cmd_approve(&resolve_config_path(cli), run_id, hash),
        Command::Reject { run_id, note } => cmd_reject(&resolve_config_path(cli), run_id, note),
        Command::Resolve {
            run_id,
            outcome,
            note,
        } => cmd_resolve(&resolve_config_path(cli), run_id, outcome, note),
        Command::Run { workflow } => cmd_run(&resolve_config_path(cli), workflow),
        Command::Log { follow, db, action } => {
            let stack = load_stack(&resolve_config_path(cli))?;
            match action {
                Some(LogCommand::Verify { db: verify_db }) => {
                    cmd_log_verify(&stack, verify_db.clone().or_else(|| db.clone()))
                }
                None => cmd_log_tail(&stack, db.clone(), *follow),
            }
        }
        Command::Kill { worker, mode } => cmd_kill(&resolve_config_path(cli), worker, mode),
        Command::Telegram { action } => cmd_telegram(&resolve_config_path(cli), action),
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
