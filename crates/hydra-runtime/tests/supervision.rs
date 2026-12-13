//! Phase 6.2 supervision tests (PRD §5 Phase 6.2, T19–T20).
//!
//! - T20: a hung worker exceeds its step deadline and is abandoned
//!   cleanly — the executor settles `unknown`, records
//!   `worker_failed`, and a later healthy attempt still succeeds
//!   (the late result of the abandoned future is discarded).
//! - T19: 5 panicking attempts inside 60 s transition the run to
//!   `dead_letter`; the 5th failure's disposition releases the
//!   reservation (`execution_failed`) and the run replays as
//!   `dead_letter` after a store reopen.
//! - Panic path (executor-level, complements T18's guard test): a
//!   panicking connector is caught, recorded, and settles
//!   `unknown` without unwinding into the caller.
//! - `run_supervised_with_retry`: rounds that panic/hang are
//!   retried after jittered backoff; a recovered round completes
//!   and resets the tracker.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use hydra_core::{ActionRequest, RequestId, RunState, SigningKey};
use hydra_runtime::{
    run_supervised, run_supervised_with_retry, BackoffPolicy, Connector, ExecuteConfig, Executor,
    FailureTracker, Outcome, SupervisedOutcome, WorkerResult, MAX_FAILURES_IN_WINDOW,
};
use hydra_store::{parse_event_body, DecisionAppend, EventStore, StoreOptions};

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "hydra-sup-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

fn open_store(dir: &std::path::Path) -> EventStore {
    let seed = [7u8; 32];
    let signing = SigningKey::from_bytes(&seed).expect("signing key");
    EventStore::open(StoreOptions {
        db_path: dir.join("state.db"),
        head_path: dir.join("head.json"),
        lock_dir: dir.to_path_buf(),
        signing,
    })
    .expect("store open")
}

fn fixture_action() -> ActionRequest {
    ActionRequest::new(
        RequestId::parse("sup-1").unwrap(),
        "payment.create".to_owned(),
        serde_json::json!({"amount_minor": 500, "currency": "INR", "vendor": "Acme"}),
    )
    .unwrap()
}

/// Append a fresh `allow` decision (run -> `executing`, attempt 0)
/// with one held cap reservation.
fn append_allow(store: &mut EventStore, action: &ActionRequest, run_id: &str) {
    store
        .append_decision(DecisionAppend {
            run_id: run_id.to_owned(),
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
        .expect("allow append");
}

fn executor_with(connector: Arc<dyn Connector>, timeout: Duration) -> Executor {
    let mut connectors = HashMap::new();
    connectors.insert("payment.create".to_owned(), connector);
    let mut names = HashMap::new();
    names.insert("payment.create".to_owned(), "ledger".to_owned());
    Executor::new(
        connectors,
        names,
        ExecuteConfig {
            timeout,
            supervision: BackoffPolicy {
                base: Duration::from_millis(1),
                cap: Duration::from_millis(2),
            },
        },
    )
}

/// All `worker_failed` events for `run_id` in commit order:
/// `(attempt, failure_count_60s, error)`.
fn worker_failures(store: &EventStore, run_id: &str) -> Vec<(i64, u64, String)> {
    store
        .read_all()
        .unwrap()
        .iter()
        .filter_map(|ev| parse_event_body(&ev.body).ok())
        .filter(|b| b.kind == "worker_failed" && b.run_id.as_deref() == Some(run_id))
        .map(|b| {
            (
                b.data
                    .get("attempt")
                    .and_then(serde_json::Value::as_i64)
                    .unwrap_or(-1),
                b.data
                    .get("failure_count_60s")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0),
                b.data
                    .get("error")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
            )
        })
        .collect()
}

/// Hangs forever on the first call (deadline must abandon it),
/// delegates to the file-ledger mock afterwards.
struct HangFirstConnector {
    calls: AtomicU32,
    ledger_dir: std::path::PathBuf,
}

#[async_trait::async_trait]
impl Connector for HangFirstConnector {
    fn idempotent(&self) -> bool {
        true
    }
    async fn execute(&self, action: &ActionRequest, key: &str) -> Outcome {
        let n = self.calls.fetch_add(1, Ordering::SeqCst);
        if n == 0 {
            // Hung worker: never settles inside the deadline.
            std::future::pending::<()>().await;
            unreachable!("pending never resolves");
        }
        hydra_runtime::MockConnector::new(self.ledger_dir.clone(), true)
            .execute(action, key)
            .await
    }
}

/// T20: a hung worker exceeds its deadline and is abandoned
/// cleanly. Attempt 1 settles `unknown` with a recorded
/// `worker_failed`; the healthy attempt 2 succeeds afterwards.
#[tokio::test]
async fn t20_hung_worker_exceeds_deadline_abandoned_cleanly() {
    let dir = temp_dir("t20");
    let mut store = open_store(&dir);
    let action = fixture_action();
    append_allow(&mut store, &action, "run-t20");
    let hang: Arc<dyn Connector> = Arc::new(HangFirstConnector {
        calls: AtomicU32::new(0),
        ledger_dir: dir.join("ledger"),
    });
    let mut exec = executor_with(hang, Duration::from_millis(50));

    let o1 = exec
        .execute_run(&mut store, "run-t20")
        .await
        .expect("attempt 1 settles");
    assert!(
        matches!(o1, Outcome::Unknown(ref s) if s.contains("timed out")),
        "hung attempt must settle Unknown(timed out): {o1:?}"
    );
    assert_eq!(
        store.state().runs["run-t20"].state,
        RunState::NeedsReconciliation
    );
    assert!(
        exec.pending_backoff("run-t20").is_some(),
        "backoff computed"
    );
    let failures = worker_failures(&store, "run-t20");
    assert_eq!(failures.len(), 1);
    assert_eq!(failures[0].0, 1, "attempt recorded");
    assert_eq!(failures[0].1, 1, "first failure in window");
    assert!(
        failures[0].2.contains("exceeded deadline"),
        "error names deadline: {}",
        failures[0].2
    );

    // The abandoned future was dropped; a healthy attempt 2 runs and
    // the run completes. The late result of attempt 1 is discarded.
    let o2 = exec
        .execute_run(&mut store, "run-t20")
        .await
        .expect("attempt 2 settles");
    assert!(
        matches!(o2, Outcome::Success(_)),
        "attempt 2 succeeds: {o2:?}"
    );
    assert_eq!(store.state().runs["run-t20"].state, RunState::Succeeded);
    assert_eq!(store.state().runs["run-t20"].attempt, 2);
    assert!(
        exec.pending_backoff("run-t20").is_none(),
        "backoff cleared on success"
    );
    let text = std::fs::read_to_string(dir.join("ledger/mock.jsonl")).unwrap();
    assert_eq!(text.lines().count(), 1, "side effect exactly once (T20)");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Always panics (the supervisor must convert it, never propagate).
struct PanicConnector;

#[async_trait::async_trait]
impl Connector for PanicConnector {
    fn idempotent(&self) -> bool {
        true
    }
    async fn execute(&self, _action: &ActionRequest, _key: &str) -> Outcome {
        panic!("connector boom");
    }
}

/// Executor-level panic supervision (T18's `spawn_guard` through
/// the executor): the panic is caught, recorded as `worker_failed`,
/// settles `unknown`, and the caller (the "daemon") survives.
#[tokio::test]
async fn executor_converts_panicking_connector_to_unknown() {
    let dir = temp_dir("panic");
    let mut store = open_store(&dir);
    let action = fixture_action();
    append_allow(&mut store, &action, "run-panic");
    let mut exec = executor_with(Arc::new(PanicConnector), Duration::from_secs(5));

    let o = exec
        .execute_run(&mut store, "run-panic")
        .await
        .expect("panic must not propagate");
    assert!(
        matches!(o, Outcome::Unknown(ref s) if s.contains("panicked")),
        "panic settles Unknown(panicked): {o:?}"
    );
    assert_eq!(
        store.state().runs["run-panic"].state,
        RunState::NeedsReconciliation
    );
    let failures = worker_failures(&store, "run-panic");
    assert_eq!(failures.len(), 1);
    assert!(
        failures[0].2.contains("panicked: connector boom"),
        "error: {}",
        failures[0].2
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// T19: exceeding 5 failures in 60 s transitions the run to
/// `dead_letter`. Five panicking attempts in under a second; the
/// first four settle `unknown` (retryable), the fifth dead-letters
/// (reservation released `execution_failed`, replay-persistent).
#[tokio::test]
async fn t19_five_failures_in_60s_dead_letters_run() {
    let dir = temp_dir("t19");
    let mut store = open_store(&dir);
    let action = fixture_action();
    append_allow(&mut store, &action, "run-t19");
    let mut exec = executor_with(Arc::new(PanicConnector), Duration::from_secs(5));

    for attempt in 1..=MAX_FAILURES_IN_WINDOW {
        let outcome = exec
            .execute_run(&mut store, "run-t19")
            .await
            .expect("supervision must contain every panic");
        assert!(
            matches!(outcome, Outcome::Unknown(_)),
            "attempt {attempt} settles unknown: {outcome:?}"
        );
        let failures = worker_failures(&store, "run-t19");
        assert_eq!(failures.len(), usize::try_from(attempt).unwrap());
        assert_eq!(failures.last().unwrap().0, i64::try_from(attempt).unwrap());
        assert_eq!(failures.last().unwrap().1, attempt);
        if attempt < MAX_FAILURES_IN_WINDOW {
            assert_eq!(
                store.state().runs["run-t19"].state,
                RunState::NeedsReconciliation,
                "attempt {attempt} keeps the run retryable"
            );
            assert!(exec.pending_backoff("run-t19").is_some());
        }
    }
    assert_eq!(store.state().runs["run-t19"].state, RunState::DeadLetter);
    assert_eq!(store.state().runs["run-t19"].attempt, 5);
    assert!(
        exec.pending_backoff("run-t19").is_none(),
        "no backoff past dead_letter"
    );
    let res = &store.state().reservations[&("run-t19".to_owned(), "daily-payments".to_owned())];
    assert_eq!(res.state, hydra_store::ReservationState::Released);

    // The dead_letter transition must replay verbatim after reopen
    // (integration with the §4.8 closed event set + §4.9 fold).
    drop(store);
    let reopened = open_store(&dir);
    assert_eq!(reopened.state().runs["run-t19"].state, RunState::DeadLetter);
    assert_eq!(worker_failures(&reopened, "run-t19").len(), 5);
    let _ = std::fs::remove_dir_all(&dir);
}

/// `run_supervised`: completes in time, panics caught, hangs
/// abandoned — the three-way classification (§4.9).
#[tokio::test]
async fn run_supervised_classifies_all_three_outcomes() {
    let ok = run_supervised("w-ok", Duration::from_secs(1), async { 7_i32 }).await;
    assert!(matches!(ok, WorkerResult::Completed(7)), "got {ok:?}");

    let panicked = run_supervised("w-panic", Duration::from_secs(1), async {
        panic!("supervised boom");
    })
    .await;
    assert!(
        matches!(panicked, WorkerResult::Panicked { ref error } if error.contains("supervised boom")),
        "got {panicked:?}"
    );

    let hung = run_supervised("w-hang", Duration::from_millis(30), async {
        std::future::pending::<i32>().await
    })
    .await;
    assert!(
        matches!(hung, WorkerResult::DeadlineExceeded { ref error } if error.contains("exceeded deadline")),
        "got {hung:?}"
    );
}

/// `run_supervised_with_retry`: a flaky worker (panics twice, then
/// succeeds) is retried after backoff and completes; every failure
/// round committed a `worker_failed`.
#[tokio::test]
async fn supervised_retry_recovers_and_records_failures() {
    let dir = temp_dir("retry");
    let mut store = open_store(&dir);
    let action = fixture_action();
    append_allow(&mut store, &action, "run-retry");
    let mut tracker = FailureTracker::new();
    let policy = BackoffPolicy {
        base: Duration::from_millis(1),
        cap: Duration::from_millis(2),
    };
    let rounds = Arc::new(AtomicU32::new(0));
    let make = {
        let rounds = rounds.clone();
        move || {
            let rounds = rounds.clone();
            async move {
                let n = rounds.fetch_add(1, Ordering::SeqCst);
                if n < 2 {
                    panic!("flaky round {n}");
                }
                99_i32
            }
        }
    };
    let outcome = run_supervised_with_retry(
        &mut store,
        &mut tracker,
        &policy,
        Duration::from_secs(1),
        "flaky-worker",
        "run-retry",
        make,
    )
    .await
    .expect("retry loop");
    assert!(
        matches!(outcome, SupervisedOutcome::Completed(99)),
        "got {outcome:?}"
    );
    assert_eq!(rounds.load(Ordering::SeqCst), 3, "two failures + success");
    assert_eq!(worker_failures(&store, "run-retry").len(), 2);
    assert_eq!(
        tracker.failures_in_window("run-retry", hydra_store::time_util::now()),
        0,
        "recovery resets the tracker"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// `run_supervised_with_retry` against a permanently panicking
/// worker: the budget exhausts at the 5th failure and the run is
/// `dead_letter`.
#[tokio::test]
async fn supervised_retry_dead_letters_at_budget() {
    let dir = temp_dir("retry-dl");
    let mut store = open_store(&dir);
    let action = fixture_action();
    append_allow(&mut store, &action, "run-retry-dl");
    let mut tracker = FailureTracker::new();
    let policy = BackoffPolicy {
        base: Duration::from_millis(1),
        cap: Duration::from_millis(2),
    };
    let outcome = run_supervised_with_retry(
        &mut store,
        &mut tracker,
        &policy,
        Duration::from_secs(1),
        "always-boom",
        "run-retry-dl",
        || async { panic!("permanent boom") },
    )
    .await
    .expect("retry loop");
    match outcome {
        SupervisedOutcome::DeadLettered {
            failure_count_60s, ..
        } => assert_eq!(failure_count_60s, 5),
        other => panic!("expected DeadLettered, got {other:?}"),
    }
    assert_eq!(
        store.state().runs["run-retry-dl"].state,
        RunState::DeadLetter
    );
    assert_eq!(worker_failures(&store, "run-retry-dl").len(), 5);
    let _ = std::fs::remove_dir_all(&dir);
}
