//! Phase 7 workflow tests (PRD §4.13, §5 Phase 7): T21 crash-replay
//! (checkpointed LLM output reused without re-calling), T22 persisted
//! attempt/token limits across restart, plus deny/repeated-hash abort
//! (§7.3), token-budget abort, and the invoice example end-to-end.
//!
//! These are runner-level tests: the policy seam is a deterministic
//! stub (allow / needs_approval / deny) and the LLM is a counting
//! mock, so T21's "no second call" assertion is exact.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use hydra_core::{ActionRequest, Decision, RunState, SigningKey};
use hydra_policy::rules::RuleEvaluation;
use hydra_runtime::{
    parse_workflow_document, Connector, ExecuteConfig, Executor, LlmAdapter, LlmError, LlmOutput,
    Outcome, WorkflowOutcome, WorkflowRunner,
};
use hydra_store::{parse_event_body, EventStore, StoreOptions};

fn scratch(tag: &str) -> PathBuf {
    static C: AtomicUsize = AtomicUsize::new(0);
    let n = C.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "hydra-wf-{tag}-{}-{n}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("scratch dir");
    dir
}

fn open_store(dir: &Path) -> EventStore {
    let signing = SigningKey::from_bytes(&[9u8; 32]).expect("seed");
    EventStore::open(StoreOptions {
        db_path: dir.join("state.db"),
        head_path: dir.join("head.json"),
        lock_dir: dir.to_path_buf(),
        signing,
    })
    .expect("open store")
}

/// Counting LLM adapter: records every call; returns a fixed text.
struct CountingLlm {
    calls: Arc<AtomicUsize>,
    text: String,
    fail_first: usize,
}

#[async_trait]
impl LlmAdapter for CountingLlm {
    async fn complete(&self, _prompt: &str, _input: &str) -> Result<LlmOutput, LlmError> {
        let n = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
        if n <= self.fail_first {
            return Err(LlmError::Transport(format!("synthetic failure {n}")));
        }
        Ok(LlmOutput {
            text: self.text.clone(),
            usage: None,
        })
    }
    fn adapter_name(&self) -> &'static str {
        "counting"
    }
}

/// Always-succeeding mock connector (ledger file in scratch dir).
struct OkConnector;
#[async_trait]
impl Connector for OkConnector {
    fn idempotent(&self) -> bool {
        true
    }
    async fn execute(&self, _action: &ActionRequest, _key: &str) -> Outcome {
        Outcome::Success(serde_json::json!({"ok": true}))
    }
}

fn executor() -> Executor {
    let mut connectors: HashMap<String, Arc<dyn Connector>> = HashMap::new();
    connectors.insert("payment.create".to_owned(), Arc::new(OkConnector));
    let mut names: HashMap<String, String> = HashMap::new();
    names.insert("payment.create".to_owned(), "mock".to_owned());
    Executor::new(connectors, names, ExecuteConfig::default())
}

fn eval(decision: Decision) -> RuleEvaluation {
    RuleEvaluation {
        decision,
        rule_id: "test-rule".to_owned(),
        matched_rules: vec!["test-rule".to_owned()],
        reason: "test".to_owned(),
        llm_reason: "test".to_owned(),
        agt_reason: None,
    }
}

fn write_inputs(dir: &Path, params_json: &str) {
    std::fs::create_dir_all(dir.join("prompts")).expect("prompts");
    std::fs::create_dir_all(dir.join("samples")).expect("samples");
    std::fs::write(dir.join("prompts/extract.txt"), "extract").expect("prompt");
    std::fs::write(
        dir.join("samples/invoice.txt"),
        format!("invoice {params_json}"),
    )
    .expect("input");
}

const WORKFLOW: &str = "version: 1\nname: invoice-pay\nlimits:\n  max_attempts: 3\n  max_tokens: 8000\nsteps:\n  - id: extract\n    type: llm\n    prompt_file: prompts/extract.txt\n    input_file: samples/invoice.txt\n  - id: propose\n    type: propose_action\n    action_type: payment.create\n    from: extract\n  - id: approval\n    type: wait_approval\n    expires_in: 24h\n  - id: pay\n    type: execute\n    from: propose\n";

const PARAMS: &str = r#"{"amount_minor": 850000, "currency": "INR", "vendor": "Acme"}"#;

fn runner(dir: &Path, run_id: &str, calls: Arc<AtomicUsize>, decision: Decision) -> WorkflowRunner {
    let definition = parse_workflow_document(WORKFLOW, dir).expect("workflow parses");
    let llm: Arc<dyn LlmAdapter> = Arc::new(CountingLlm {
        calls,
        text: PARAMS.to_owned(),
        fail_first: 0,
    });
    WorkflowRunner::new(run_id, definition, HashMap::new(), llm)
        .with_evaluation(move |_a: &ActionRequest| Ok(Some(eval(decision))))
        .with_executor(executor())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invoice_workflow_runs_end_to_end_allow() {
    let dir = scratch("e2e");
    write_inputs(&dir, PARAMS);
    let calls = Arc::new(AtomicUsize::new(0));
    let mut store = open_store(&dir);
    let mut r = runner(&dir, "wf-e2e", calls.clone(), Decision::Allow);
    let outcome = r.run(&mut store).await.expect("run");
    assert_eq!(outcome, WorkflowOutcome::Succeeded);
    assert_eq!(calls.load(Ordering::SeqCst), 1, "llm called once");
    // Sub-run succeeded via the execute step.
    let sub = "wf-e2e-propose-propose";
    assert_eq!(
        store.state().runs.get(sub).map(|r| r.state),
        Some(RunState::Succeeded),
        "sub-run must succeed: {:?}",
        store.state().runs.keys().collect::<Vec<_>>()
    );
    assert_eq!(
        store.state().runs.get("wf-e2e").map(|r| r.state),
        Some(RunState::Succeeded)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t21_resume_replays_checkpoint_without_recalling_llm() {
    let dir = scratch("t21");
    write_inputs(&dir, PARAMS);
    let calls = Arc::new(AtomicUsize::new(0));
    // needs_approval: first run parks at wait_approval after the llm
    // step checkpointed. Simulate a crash/restart by dropping the
    // runner + store and reopening, then resuming with the SAME
    // counting adapter: the llm step must NOT be called again.
    {
        let mut store = open_store(&dir);
        let mut r = runner(&dir, "wf-t21", calls.clone(), Decision::NeedsApproval);
        let outcome = r.run(&mut store).await.expect("first run");
        assert_eq!(outcome, WorkflowOutcome::AwaitingApproval);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        // checkpoint persisted?
        let events = store.read_all().expect("read");
        let wf_steps: Vec<_> = events
            .iter()
            .filter_map(|e| parse_event_body(&e.body).ok())
            .filter(|b| b.kind == "workflow_step_recorded")
            .collect();
        assert!(
            wf_steps
                .iter()
                .any(|b| b.data.get("step_id").and_then(|v| v.as_str()) == Some("extract")),
            "llm checkpoint must persist: {wf_steps:?}"
        );
    }
    // "Restart": reopen store, fresh runner, approve the sub-run
    // first (simulating the admin approval landing between runs).
    {
        let mut store = open_store(&dir);
        // Grant approval on the sub-run (approved -> executor runs in
        // the runner's execute step on resume).
        let sub = "wf-t21-propose-propose";
        let body = store
            .read_all()
            .expect("read")
            .iter()
            .filter_map(|e| parse_event_body(&e.body).ok())
            .find(|b| b.kind == "decision_recorded" && b.run_id.as_deref() == Some(sub))
            .expect("sub decision");
        let hash = body.action_hash.clone().unwrap_or_default();
        hydra_store::append_approval(
            &mut store,
            sub,
            hydra_store::ApprovalOutcome::Granted,
            "admin",
            None,
            &hash,
        )
        .expect("grant");
        let calls_before = calls.load(Ordering::SeqCst);
        let mut r = runner(&dir, "wf-t21", calls.clone(), Decision::NeedsApproval);
        let outcome = r.resume(&mut store).await.expect("resume");
        assert_eq!(outcome, WorkflowOutcome::Succeeded, "resume completes");
        assert_eq!(
            calls.load(Ordering::SeqCst),
            calls_before,
            "T21: llm must not be re-called on resume (checkpoint replay)"
        );
        assert_eq!(
            store.state().runs.get(sub).map(|r| r.state),
            Some(RunState::Succeeded)
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t22_persisted_attempt_limits_survive_restart() {
    let dir = scratch("t22");
    write_inputs(&dir, PARAMS);
    // max_attempts=3 with an always-failing llm: run 1 burns attempts
    // via in-run retries (3 checkpoints), then a restart must refuse
    // a 4th attempt (persisted), aborting without calling the llm.
    let calls = Arc::new(AtomicUsize::new(0));
    let definition = parse_workflow_document(WORKFLOW, &dir).expect("parse");
    let llm: Arc<dyn LlmAdapter> = Arc::new(CountingLlm {
        calls: calls.clone(),
        text: PARAMS.to_owned(),
        fail_first: usize::MAX,
    });
    {
        let mut store = open_store(&dir);
        let mut r = WorkflowRunner::new("wf-t22", definition.clone(), HashMap::new(), llm)
            .with_evaluation(|_a: &ActionRequest| Ok(Some(eval(Decision::Allow))))
            .with_executor(executor());
        let err = r.run(&mut store).await.expect_err("llm faults exhaust");
        assert!(err.to_string().contains("extract"), "{err}");
        assert_eq!(calls.load(Ordering::SeqCst), 3, "3 attempts burned");
        let steps = store
            .read_all()
            .expect("read")
            .iter()
            .filter_map(|e| parse_event_body(&e.body).ok())
            .filter(|b| b.kind == "workflow_step_recorded")
            .count();
        assert_eq!(steps, 3, "3 persisted attempt checkpoints");
    }
    // Restart: same persisted checkpoints, llm would now succeed —
    // but max_attempts is already exhausted, so no 4th call happens.
    {
        let mut store = open_store(&dir);
        let llm2: Arc<dyn LlmAdapter> = Arc::new(CountingLlm {
            calls: calls.clone(),
            text: PARAMS.to_owned(),
            fail_first: 0,
        });
        let mut r = WorkflowRunner::new("wf-t22", definition, HashMap::new(), llm2)
            .with_evaluation(|_a: &ActionRequest| Ok(Some(eval(Decision::Allow))))
            .with_executor(executor());
        let outcome = r.run(&mut store).await.expect("run after restart");
        match outcome {
            WorkflowOutcome::Aborted(detail) => {
                assert!(detail.contains("max_attempts"), "{detail}");
            }
            other => panic!("expected aborted, got {other:?}"),
        }
        assert_eq!(
            calls.load(Ordering::SeqCst),
            3,
            "no 4th call after restart (T22)"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t22_token_budget_aborts_before_next_step() {
    let dir = scratch("t22-tokens");
    write_inputs(&dir, PARAMS);
    // Tiny token budget: the single mock call's fallback charge
    // (prompt+input+output bytes/4) exceeds 1 token, so the workflow
    // must abort right after the llm step — propose never runs.
    let wf = WORKFLOW.replace("max_tokens: 8000", "max_tokens: 1");
    let definition = parse_workflow_document(&wf, &dir).expect("parse");
    let calls = Arc::new(AtomicUsize::new(0));
    let llm: Arc<dyn LlmAdapter> = Arc::new(CountingLlm {
        calls: calls.clone(),
        text: PARAMS.to_owned(),
        fail_first: 0,
    });
    let mut store = open_store(&dir);
    let mut r = WorkflowRunner::new("wf-tok", definition, HashMap::new(), llm)
        .with_evaluation(|_a: &ActionRequest| Ok(Some(eval(Decision::Allow))))
        .with_executor(executor());
    let outcome = r.run(&mut store).await.expect("run");
    match outcome {
        WorkflowOutcome::Aborted(detail) => assert!(detail.contains("token"), "{detail}"),
        other => panic!("expected token abort, got {other:?}"),
    }
    assert!(
        !store.state().runs.contains_key("wf-tok-propose-propose"),
        "propose must never run after token abort"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deny_aborts_and_repeated_hash_after_deny_aborts() {
    let dir = scratch("deny");
    write_inputs(&dir, PARAMS);
    let calls = Arc::new(AtomicUsize::new(0));
    let mut store = open_store(&dir);
    let mut r = runner(&dir, "wf-deny", calls.clone(), Decision::Deny);
    let outcome = r.run(&mut store).await.expect("run");
    match outcome {
        WorkflowOutcome::Aborted(detail) => assert!(detail.contains("denied"), "{detail}"),
        other => panic!("expected deny abort, got {other:?}"),
    }
    // New workflow run, same params: the denied hash is scoped to
    // THIS workflow run (§7.3 loop guard is per-run), so a fresh run
    // may propose again — but re-running the SAME workflow after its
    // propose checkpoint replays the deny checkpoint (no re-eval).
    let mut r2 = runner(&dir, "wf-deny", calls.clone(), Decision::Allow);
    let outcome2 = r2.run(&mut store).await.expect("rerun");
    match outcome2 {
        WorkflowOutcome::Aborted(detail) => {
            assert!(
                detail.contains("denied"),
                "checkpointed deny replays: {detail}"
            )
        }
        other => panic!("expected replayed deny abort, got {other:?}"),
    }
}

#[test]
fn path_confinement_rejects_traversal_and_absolute() {
    let dir = scratch("confine");
    std::fs::write(dir.join("outside.txt"), "x").expect("outside");
    for bad in ["../outside.txt", "/etc/passwd", "prompts/../../outside.txt"] {
        let wf = format!(
            "version: 1\nname: x\nsteps:\n  - id: e\n    type: llm\n    prompt_file: {bad}\n"
        );
        let err = parse_workflow_document(&wf, &dir).expect_err("must reject");
        assert!(
            err.to_string().contains("workflow directory")
                || err.to_string().contains("traversal")
                || err.to_string().contains("relative"),
            "{bad}: {err}"
        );
    }
}
