//! Crash-test child harness for the T14-T17 process-termination tests
//! (PRD §5.4). Built only with `--features failpoints`; without the
//! feature it is a stub that exits 2 (the tests are cfg-gated too).
//!
//! The harness runs the *real* execution stack (EventStore +
//! Executor + file-ledger mock) in a child process. With
//! `HYDRA_FAILPOINT` set, the `failpoint!` macro SIGKILLs this process
//! mid-protocol \u2014 a real process termination, so SQLite WAL and the
//! mock ledger observe exactly what a power-loss crash leaves.
//!
//! Env contract:
//! - `HYDRA_HARNESS_DIR`         scratch dir (store + ledger live here)
//! - `HYDRA_HARNESS_MODE`        `execute` | `recover`
//! - `HYDRA_HARNESS_IDEMPOTENT`  `true` | `false``
//! - `HYDRA_HARNESS_RUN`         run id to execute / report
//! - `HYDRA_FAILPOINT`           failpoint name (see `failpoint!`)
//!
//! Prints `HARNESS_READY` (flushed) before the risky section, then
//! `STATE <run_id> <state> attempt=<n>` on clean completion.

#[cfg(not(feature = "failpoints"))]
fn main() {
    eprintln!("hydra-crash-harness built without the `failpoints` feature");
    std::process::exit(2);
}

#[cfg(feature = "failpoints")]
fn main() {
    use std::io::Write;
    let dir = std::path::PathBuf::from(env("HYDRA_HARNESS_DIR"));
    let run_id = env("HYDRA_HARNESS_RUN");
    let idempotent = env("HYDRA_HARNESS_IDEMPOTENT") == "true";
    let mode = env("HYDRA_HARNESS_MODE");
    std::fs::create_dir_all(&dir).expect("harness dir");

    let signing = hydra_core::SigningKey::from_bytes(&[7u8; 32]).expect("signing");
    let mut store = hydra_store::EventStore::open(hydra_store::StoreOptions {
        db_path: dir.join("state.db"),
        head_path: dir.join("head.json"),
        lock_dir: dir.clone(),
        signing,
    })
    .expect("store open");

    // Fixture: append the allow decision once (first run only).
    if !store.state().runs.contains_key(&run_id) {
        let action = hydra_core::ActionRequest::new(
            hydra_core::RequestId::parse("harness-req").unwrap(),
            "payment.create".to_owned(),
            serde_json::json!({"amount_minor": 500, "currency": "INR", "vendor": "Acme"}),
        )
        .unwrap();
        store
            .append_decision(hydra_store::DecisionAppend {
                run_id: run_id.clone(),
                request_id: action.request_id().as_str().to_owned(),
                action_type: action.action_type().to_owned(),
                payload_bytes: action.canonical_payload_bytes().unwrap(),
                decision: "allow".to_owned(),
                rule_id: "normal-payment".to_owned(),
                matched_rules: vec!["normal-payment".to_owned()],
                reason: "Within limit".to_owned(),
                llm_reason: "Allowed".to_owned(),
                rule_set_hash: "a".repeat(64),
                latency_us: 100,
                action_hash: action.action_hash().unwrap(),
                caps: vec![hydra_store::CapReservationSpec {
                    cap_id: "daily-payments".to_owned(),
                    amount: 500,
                    currency: "INR".to_owned(),
                    window: "24h".to_owned(),
                    limit: 5_000_000,
                }],
                expires_at: None,
                requested_by: "agent-token".to_owned(),
            })
            .expect("fixture append");
    }

    let connector: std::sync::Arc<dyn hydra_runtime::Connector> = std::sync::Arc::new(
        hydra_runtime::MockConnector::new(dir.join("ledger"), idempotent),
    );
    let mut connectors = std::collections::HashMap::new();
    connectors.insert("payment.create".to_owned(), connector);
    let mut names = std::collections::HashMap::new();
    names.insert("payment.create".to_owned(), "ledger".to_owned());
    let mut executor =
        hydra_runtime::Executor::new(connectors, names, hydra_runtime::ExecuteConfig::default());

    println!("HARNESS_READY");
    let _ = std::io::stdout().flush();

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    match mode.as_str() {
        "execute" => {
            rt.block_on(executor.execute_run(&mut store, &run_id))
                .expect("execute_run");
        }
        "recover" => {
            rt.block_on(executor.recover_orphans(&mut store))
                .expect("recover_orphans");
        }
        other => panic!("unknown HYDRA_HARNESS_MODE {other:?}"),
    }
    let rec = &store.state().runs[&run_id];
    println!(
        "STATE {run_id} {} attempt={}",
        hydra_store::run_state_str(rec.state),
        rec.attempt
    );
}

#[cfg(feature = "failpoints")]
fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("harness env {name} not set"))
}
