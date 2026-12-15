//! Static YAML workflow runner (PRD §4.13, Phases 7.1 + 7.3).
//!
//! A workflow run has **one** `run_id` with the action run nested
//! inside it: the workflow's side-effecting action is the single
//! `propose_action` step's sub-run, identified by
//! `request_id = {run_id}-propose-{step_id}`. The `wait_approval` step
//! binds to that sub-run's decision (`§4.13`: allow passes immediately,
//! deny/expiry aborts, a repeated identical `action_hash` after a deny
//! aborts without re-prompting — §7.3).
//!
//! **Checkpointing (T21, §7.3):** every step attempt that completes —
//! success *or* failure — is committed as a `workflow_step_recorded`
//! event whose `payloads` row (hash `output_hash`) holds the exact
//! output bytes, in the same transaction. On resume, any step with a
//! committed checkpoint is replayed from the payload bytes **without
//! calling the LLM again** (a crashed step's partial work is never
//! re-done). Persisted `data.token_usage` carries `attempt` +
//! `tokens` (+ `provider_usage` when reported) so `max_attempts` /
//! `max_tokens` survive restart (T22, §4.13).
//!
//! **Attempts:** each step is attempted at most `max_attempts` times in
//! total across restarts (counted from committed checkpoints); each
//! attempt checkpoints once and the runner stops before exceeding it.
//! `llm` steps retry only on adapter faults; `propose_action` retries
//! only on store faults (a policy deny is terminal for the step,
//! §4.13); `execute` never re-runs a completed checkpoint.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use hydra_core::{
    canonicalize_value, parse_action_request, sha256_hex, ActionRequest, Decision, RunState,
};
use hydra_policy::rules::RuleEvaluation;
use hydra_policy::{parse_workflow, WorkflowDefinition, WorkflowStep, WorkflowStepKind};
use hydra_store::time_util;
use hydra_store::{parse_event_body, run_state_str, EventStore, NewEvent, StoreError};
use serde_json::{json, Map, Value};

use crate::executor::Executor;
use crate::llm::LlmAdapter;

/// Errors from the workflow runner. Fail-closed: any error aborts the
/// workflow with no further side effects (PRD §0).
#[derive(Debug, thiserror::Error)]
pub enum WorkflowRunError {
    #[error("store error: {0}")]
    Store(#[from] StoreError),
    #[error("workflow parse error: {0}")]
    Parse(String),
    #[error("unknown workflow run {0:?}")]
    UnknownRun(String),
    #[error("workflow run {run_id:?} already finished in state {state:?}")]
    AlreadyFinished { run_id: String, state: RunState },
    #[error("workflow step {step:?} failed: {detail}")]
    StepFailed { step: String, detail: String },
    #[error(
        "workflow step {step:?} exhausted max_attempts={max_attempts} (persisted across restarts)"
    )]
    AttemptsExhausted { step: String, max_attempts: u64 },
    #[error("workflow token budget exceeded before step {step:?}: persisted tokens {spent} + next charge {charge} > max_tokens {max_tokens}")]
    TokenBudgetExceeded {
        step: String,
        spent: u64,
        charge: u64,
        max_tokens: u64,
    },
    #[error("workflow aborted: proposed action was denied ({rule_id}: {reason})")]
    Denied { rule_id: String, reason: String },
    #[error("workflow aborted: repeated identical action_hash {hash} after a deny (re-prompt loop refused)")]
    RepeatedHashAfterDeny { hash: String },
    #[error("workflow aborted: approval expired after {secs}s")]
    ApprovalExpired { secs: u64 },
    #[error("workflow llm step {step:?} failed: {detail}")]
    LlmFault { step: String, detail: String },
    #[error("no llm adapter available for connector {connector:?} (configure an `llm` connector in hydra.yaml or name one on the step)")]
    NoLlmAdapter { connector: Option<String> },
    #[error("workflow proposed action {action_type:?} but the sub-run is missing")]
    MissingSubRun { action_type: String },
    #[error("executor error: {0}")]
    Execution(String),
    #[error("workflow io error reading {path:?}: {detail}")]
    Io { path: String, detail: String },
}

/// One committed step checkpoint, as folded from the log (T21/T22).
#[derive(Debug, Clone)]
struct Checkpoint {
    step_id: String,
    step_type: String,
    /// Persisted `data.token_usage` (`attempt`, `tokens`, ...).
    token_usage: Value,
    /// Raw output bytes from the `payloads` row.
    output_bytes: Vec<u8>,
}

/// Read all `workflow_step_recorded` checkpoints for `run_id`, in
/// `seq` order. Fails closed if a checkpoint's payload row is missing
/// (a recorded step without output bytes is un-replayable — T21).
fn read_checkpoints(store: &EventStore, run_id: &str) -> Result<Vec<Checkpoint>, WorkflowRunError> {
    let mut out = Vec::new();
    for ev in store.read_all()? {
        let Ok(body) = parse_event_body(&ev.body) else {
            continue;
        };
        if body.kind != "workflow_step_recorded" || body.run_id.as_deref() != Some(run_id) {
            continue;
        }
        let output_hash = body
            .data
            .get("output_hash")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let bytes = store.payload(&output_hash).ok().flatten().ok_or_else(|| {
            WorkflowRunError::StepFailed {
                step: body.step_id.clone().unwrap_or_default(),
                detail: format!(
                    "checkpoint output_hash {output_hash} has no payloads row; \
                     cannot replay step without re-calling (failing closed)"
                ),
            }
        })?;
        out.push(Checkpoint {
            step_id: body
                .data
                .get("step_id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            step_type: body
                .data
                .get("step_type")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            token_usage: body.data.get("token_usage").cloned().unwrap_or(Value::Null),
            output_bytes: bytes,
        });
    }
    Ok(out)
}

/// Persisted token total for a workflow run (sum of every checkpoint's
/// `token_usage.tokens`, §4.13/T22).
fn persisted_tokens(checkpoints: &[Checkpoint]) -> u64 {
    checkpoints.iter().fold(0u64, |acc, c| {
        acc.saturating_add(
            c.token_usage
                .get("tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0),
        )
    })
}

/// Persisted attempt count for one step (number of its checkpoints).
fn persisted_attempts(checkpoints: &[Checkpoint], step_id: &str) -> u64 {
    checkpoints.iter().filter(|c| c.step_id == step_id).count() as u64
}

fn decision_str(d: Decision) -> &'static str {
    d.as_str()
}

/// Read one prior checkpoint's parsed output object (if JSON).
fn checkpoint_value(c: &Checkpoint) -> Option<Value> {
    serde_json::from_slice(&c.output_bytes).ok()
}

/// Workflow run state from the store fold (None = unknown run).
fn run_state_of(store: &EventStore, run_id: &str) -> Option<RunState> {
    store.state().runs.get(run_id).map(|r| r.state)
}

/// Create a `run_state_changed` event (workflow-level terminal moves).
fn state_change(run_id: &str, from: RunState, to: RunState) -> NewEvent {
    let mut data = Map::new();
    data.insert(
        "from_state".to_owned(),
        Value::String(run_state_str(from).to_owned()),
    );
    data.insert(
        "to_state".to_owned(),
        Value::String(run_state_str(to).to_owned()),
    );
    NewEvent::new("run_state_changed", Some(run_id.to_owned()), data)
}

/// The outcome of one [`WorkflowRunner::run`] call.
#[derive(Debug, Clone, PartialEq)]
pub enum WorkflowOutcome {
    /// Every step completed; `execute` (when present) ran its action.
    Succeeded,
    /// The workflow is parked in `pending_approval` on the sub-run
    /// awaiting a human decision (§4.13 `wait_approval`); call
    /// [`WorkflowRunner::resume`] after approve/reject.
    AwaitingApproval,
    /// The workflow aborted (deny / expiry / limit / fault). No
    /// further side effect ran; the persisted events say why.
    Aborted(String),
}

/// Policy-evaluation seam for `propose_action`.
type EvalFn = Box<dyn Fn(&ActionRequest) -> Result<Option<RuleEvaluation>, String> + Send + Sync>;

/// Live-cap append seam for `propose_action` (`propose_fn` field).
#[allow(clippy::type_complexity)]
type ProposeFn = Box<
    dyn Fn(
            &mut EventStore,
            &str,
            &ActionRequest,
            &RuleEvaluation,
            Option<&str>,
        ) -> Result<String, String>
        + Send
        + Sync,
>;

/// The static YAML workflow runner (§4.13).
///
/// State lives in the single-writer store: the workflow run itself is
/// an ordinary run row driven by a synthetic `payment`-shaped
/// bookkeeping action (see [`WorkflowRunner::start`]); step checkpoints
/// are `workflow_step_recorded` events with payload rows. The runner
/// is single-threaded by design (the daemon holds the store lock
/// across a run, exactly like `Executor`).
pub struct WorkflowRunner {
    /// Workflow `run_id` (server-generated UUIDv7 by the daemon path).
    run_id: String,
    definition: WorkflowDefinition,
    /// LLM adapters by `hydra.yaml` connector name.
    adapters: HashMap<String, Arc<dyn LlmAdapter>>,
    /// Fallback adapter when a step names no connector and no `llm`
    /// connector is configured (the built-in mock, §4.2 default).
    default_adapter: Arc<dyn LlmAdapter>,
    /// `propose_action` sub-run context: workflow-scoped evaluation.
    eval_fn: EvalFn,
    /// Live-cap/append seam for `propose_action` (daemon path):
    /// `(store, sub_run_id, action, evaluation, expires_at) -> sub_run_id`.
    /// `expires_at` is the `wait_approval` window instant (RFC 3339)
    /// computed by the runner from the following wait step (§4.13).
    propose_fn: Option<ProposeFn>,
    /// Rule-set hash recorded on fallback decision appends (daemon
    /// seam computes the real one; tests may leave the zero default).
    rule_set_hash: String,
    /// Optional action registry for strict params validation of
    /// LLM-proposed actions (§4.1 shape + schema when configured).
    registry: Option<hydra_core::ActionRegistry>,
    /// Workflow source path, persisted in propose checkpoints'
    /// `token_usage.workflow_path` so the daemon can resume (§4.13).
    workflow_path: Option<std::path::PathBuf>,
    /// Executor for the `execute` step.
    executor: Option<Executor>,
    /// Approval polling deadline per `wait_approval` step.
    approval_poll: Duration,
}

impl WorkflowRunner {
    /// Build a runner for a fresh workflow run.
    #[must_use]
    pub fn new(
        run_id: impl Into<String>,
        definition: WorkflowDefinition,
        adapters: HashMap<String, Arc<dyn LlmAdapter>>,
        default_adapter: Arc<dyn LlmAdapter>,
    ) -> Self {
        Self {
            run_id: run_id.into(),
            definition,
            adapters,
            default_adapter,
            eval_fn: Box::new(|_| Ok(None)),
            propose_fn: None,
            rule_set_hash: "0".repeat(64),
            registry: None,
            workflow_path: None,
            executor: None,
            approval_poll: Duration::from_millis(200),
        }
    }

    /// Wire the policy evaluation seam for `propose_action`.
    #[must_use]
    pub fn with_evaluation<F>(mut self, f: F) -> Self
    where
        F: Fn(&ActionRequest) -> Result<Option<RuleEvaluation>, String> + Send + Sync + 'static,
    {
        self.eval_fn = Box::new(f);
        self
    }

    /// Wire the live-cap append seam (daemon path). The closure
    /// appends the sub-run decision (with caps) and returns the
    /// sub-run id. When unset, `propose_action` uses the stateless
    /// evaluation only and records the decision without cap holds.
    #[must_use]
    #[allow(clippy::type_complexity)]
    pub fn with_propose<F>(mut self, f: F) -> Self
    where
        F: Fn(
                &mut EventStore,
                &str,
                &ActionRequest,
                &RuleEvaluation,
                Option<&str>,
            ) -> Result<String, String>
            + Send
            + Sync
            + 'static,
    {
        self.propose_fn = Some(Box::new(f));
        self
    }

    /// Record the rule-set hash stamped on fallback decisions, the
    /// action registry used for §4.1 schema validation, and the
    /// workflow source path persisted for resume (§4.13).
    #[must_use]
    pub fn with_context(
        mut self,
        rule_set_hash: impl Into<String>,
        registry: Option<hydra_core::ActionRegistry>,
        workflow_path: Option<std::path::PathBuf>,
    ) -> Self {
        self.rule_set_hash = rule_set_hash.into();
        self.registry = registry;
        self.workflow_path = workflow_path;
        self
    }

    /// Wire the executor used by an `execute` step.
    #[must_use]
    pub fn with_executor(mut self, executor: Executor) -> Self {
        self.executor = Some(executor);
        self
    }

    /// How long `wait_approval` polls the sub-run state between checks
    /// (default 200 ms). Tests shrink it; production keeps the default.
    #[must_use]
    pub fn with_approval_poll(mut self, poll: Duration) -> Self {
        self.approval_poll = poll;
        self
    }

    /// The workflow run id.
    #[must_use]
    pub fn run_id(&self) -> &str {
        &self.run_id
    }

    /// The validated definition this runner executes.
    #[must_use]
    pub fn definition(&self) -> &WorkflowDefinition {
        &self.definition
    }

    /// Sub-run `request_id` for one `propose_action` step. The
    /// sub-run run id doubles as its request id (the store binds
    /// request_id -> run_id 1:1 in v1); the hyphenated form keeps
    /// the strict §4.1 request-id charset (A-Z a-z 0-9 `-._~`).
    fn sub_request_id(&self, step_id: &str) -> String {
        format!("{}-propose-{step_id}", self.run_id)
    }

    /// Sub-run `run_id` (identical to the sub-run request id; see
    /// [`Self::sub_request_id`]).
    fn sub_run_id(&self, step_id: &str) -> String {
        self.sub_request_id(step_id)
    }

    /// Create the workflow run record (idempotent on resume): a fresh
    /// run has exactly one `action_received` + `decision_recorded
    /// (allow)` bookkeeping pair, which puts `run_id` in `executing`
    /// so step events fold (§4.8 placeholder + decision). The payload
    /// is a synthetic `{type: workflow, params: {name}}` object hashed
    /// like any action; no connector is ever invoked for it.
    pub fn start(&self, store: &mut EventStore) -> Result<(), WorkflowRunError> {
        if store.state().runs.contains_key(&self.run_id) {
            return Ok(());
        }
        let payload_value = json!({
            "type": "workflow",
            "params": {"name": self.definition.name},
        });
        let payload_bytes =
            canonicalize_value(&payload_value).map_err(|e| WorkflowRunError::StepFailed {
                step: String::new(),
                detail: format!("canonicalizing workflow seed payload failed: {e}"),
            })?;
        let action_hash = sha256_hex(&payload_bytes);
        let input = hydra_store::DecisionAppend {
            run_id: self.run_id.clone(),
            request_id: self.run_id.clone(),
            action_type: "workflow".to_owned(),
            payload_bytes: payload_bytes.clone(),
            decision: "allow".to_owned(),
            rule_id: "workflow".to_owned(),
            matched_rules: vec!["workflow".to_owned()],
            reason: "workflow started".to_owned(),
            llm_reason: "Allowed".to_owned(),
            rule_set_hash: "0".repeat(64),
            latency_us: 0,
            action_hash,
            caps: Vec::new(),
            expires_at: None,
            requested_by: "workflow-runner".to_owned(),
        };
        store.append_decision(input)?;
        Ok(())
    }

    /// Commit one step checkpoint: `workflow_step_recorded` carrying
    /// the output bytes as a payloads row in the same transaction
    /// (§4.8, T21). `token_usage` persists attempt + tokens.
    fn checkpoint(
        &self,
        store: &mut EventStore,
        step_id: &str,
        step_type: &str,
        output_bytes: &[u8],
        token_usage: Value,
    ) -> Result<(), WorkflowRunError> {
        let output_hash = sha256_hex(output_bytes);
        let mut data = Map::new();
        data.insert("step_id".to_owned(), Value::String(step_id.to_owned()));
        data.insert("step_type".to_owned(), Value::String(step_type.to_owned()));
        data.insert("output_hash".to_owned(), Value::String(output_hash.clone()));
        data.insert("token_usage".to_owned(), token_usage);
        let mut ev = NewEvent::new("workflow_step_recorded", Some(self.run_id.clone()), data);
        ev.step_id = Some(step_id.to_owned());
        ev.payload_hash = Some(output_hash);
        ev.payload = Some(output_bytes.to_vec());
        // payload_hash mirrors data.output_hash (§4.8 validator).
        store.append(vec![ev])?;
        Ok(())
    }

    /// Resolve the adapter for an `llm` step (named connector, the
    /// sole configured connector, or the built-in mock default).
    fn adapter_for(
        &self,
        connector: &Option<String>,
    ) -> Result<Arc<dyn LlmAdapter>, WorkflowRunError> {
        match connector {
            Some(name) => {
                self.adapters
                    .get(name)
                    .cloned()
                    .ok_or_else(|| WorkflowRunError::NoLlmAdapter {
                        connector: Some(name.clone()),
                    })
            }
            None => {
                if self.adapters.len() == 1 {
                    // The sole configured llm connector.
                    self.adapters
                        .values()
                        .next()
                        .cloned()
                        .ok_or_else(|| WorkflowRunError::NoLlmAdapter { connector: None })
                } else if self.adapters.is_empty() {
                    Ok(self.default_adapter.clone())
                } else {
                    Err(WorkflowRunError::NoLlmAdapter { connector: None })
                }
            }
        }
    }
}

#[derive(Debug, Clone)]
enum ProposeOutcome {
    Recorded(Vec<u8>),
    Denied { rule_id: String, reason: String },
    RepeatedAfterDeny { hash: String },
}

#[derive(Debug, Clone)]
enum WaitOutcome {
    Passed(Vec<u8>),
    Awaiting,
    Expired,
    Denied { rule_id: String, reason: String },
}

#[derive(Debug, Clone)]
enum ExecuteOutcome {
    Done(Vec<u8>),
    Failed(String),
    Unknown(String),
}

fn is_error_output(bytes: &[u8]) -> bool {
    serde_json::from_slice::<Value>(bytes)
        .ok()
        .and_then(|v| v.get("status").and_then(Value::as_str).map(str::to_owned))
        .as_deref()
        == Some("error")
}

fn llm_success_bytes(text: &str, usage: Option<u64>, charge: u64, attempt: u64) -> Vec<u8> {
    let value = json!({
        "status": "ok",
        "text": text,
        "provider_usage": usage,
        "tokens": charge,
        "attempt": attempt,
    });
    serde_json::to_vec(&value).unwrap_or_default()
}

fn error_bytes(detail: &str, attempt: u64) -> Vec<u8> {
    let value = json!({"status": "error", "detail": detail, "attempt": attempt});
    serde_json::to_vec(&value).unwrap_or_default()
}

/// Extract candidate params from an llm step output: the output text is
/// parsed as JSON (object), or its `"text"` field if the stored output
/// is an llm_success_bytes envelope. Bare `{...}` params objects also
/// accepted. Returns the params object.
fn params_from_llm_output(bytes: &[u8]) -> Result<Value, String> {
    let value: Value =
        serde_json::from_slice(bytes).map_err(|e| format!("llm output is not JSON: {e}"))?;
    let candidate = value
        .get("text")
        .and_then(Value::as_str)
        .map(|t| serde_json::from_str::<Value>(t).unwrap_or_else(|_| value.clone()))
        .unwrap_or_else(|| value.clone());
    if candidate.is_object() {
        Ok(candidate)
    } else {
        Err("llm output did not contain a params object".to_owned())
    }
}

/// Last propose_action checkpoint mapping step_id -> (sub_run_id,
/// decision, action_hash), for wait/execute binding.
fn propose_bindings(checkpoints: &[Checkpoint]) -> HashMap<String, (String, String, String)> {
    let mut map: HashMap<String, (String, String, String)> = HashMap::new();
    for c in checkpoints {
        if c.step_type == "propose_action" {
            if let Ok(obj) = serde_json::from_slice::<Value>(&c.output_bytes) {
                let sub = obj
                    .get("sub_run_id")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                let dec = obj
                    .get("decision")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                let hash = obj
                    .get("action_hash")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                map.insert(c.step_id.clone(), (sub, dec, hash));
            }
        }
    }
    map
}

/// The most recent propose_action binding (for wait/execute `from`
/// resolution when `from` is unset: bind to the latest propose step).
fn latest_binding<'a>(
    definition: &WorkflowDefinition,
    bindings: &'a HashMap<String, (String, String, String)>,
) -> Option<(&'a String, &'a String, &'a String)> {
    for step in definition.steps.iter().rev() {
        if matches!(step.kind, WorkflowStepKind::ProposeAction { .. }) {
            if let Some((sub, dec, hash)) = bindings.get(&step.id) {
                return Some((sub, dec, hash));
            }
        }
    }
    None
}

impl WorkflowRunner {
    #[allow(clippy::too_many_arguments)]
    async fn run_llm_impl(
        &self,
        store: &mut EventStore,
        step: &WorkflowStep,
        connector: &Option<String>,
        prompt_path: &Path,
        input_path: &Option<std::path::PathBuf>,
        attempt: u64,
        spent: &mut u64,
    ) -> Result<Vec<u8>, WorkflowRunError> {
        let prompt = std::fs::read_to_string(prompt_path).map_err(|e| WorkflowRunError::Io {
            path: prompt_path.display().to_string(),
            detail: e.to_string(),
        })?;
        let input = match input_path {
            Some(p) => std::fs::read_to_string(p).map_err(|e| WorkflowRunError::Io {
                path: p.display().to_string(),
                detail: e.to_string(),
            })?,
            None => String::new(),
        };
        let adapter = self.adapter_for(connector)?;
        match adapter.complete(&prompt, &input).await {
            Ok(out) => {
                let charge = out.token_charge(&prompt, &input);
                *spent = spent.saturating_add(charge);
                let bytes = llm_success_bytes(&out.text, out.usage, charge, attempt);
                let usage =
                    json!({"attempt": attempt, "tokens": charge, "provider_usage": out.usage});
                self.checkpoint(store, &step.id, "llm", &bytes, usage)?;
                Ok(bytes)
            }
            Err(e) => {
                let bytes = error_bytes(&e.to_string(), attempt);
                let usage = json!({"attempt": attempt, "tokens": 0, "error": e.to_string()});
                self.checkpoint(store, &step.id, "llm", &bytes, usage)?;
                Err(WorkflowRunError::LlmFault {
                    step: step.id.clone(),
                    detail: e.to_string(),
                })
            }
        }
    }
}

impl WorkflowRunner {
    /// The `wait_approval` window following step `index` (if any):
    /// `expires_at` = now + that step's `expires_in` (§4.13). Computed
    /// at propose time so the approval expires on the workflow's
    /// schedule even across daemon restarts (sweep is on read/tick).
    fn following_wait_expiry(&self, index: usize) -> Option<(u64, String)> {
        let step = self.definition.steps.get(index + 1)?;
        if let WorkflowStepKind::WaitApproval { expires_in_secs } = step.kind {
            let expiry = time_util::format_rfc3339(time_util::add_secs(
                time_util::now(),
                i64::try_from(expires_in_secs).unwrap_or(i64::MAX),
            ));
            Some((expires_in_secs, expiry))
        } else {
            None
        }
    }

    #[allow(clippy::too_many_lines, clippy::too_many_arguments)]
    async fn run_propose_action(
        &mut self,
        store: &mut EventStore,
        step: &WorkflowStep,
        action_type: &str,
        from: &Option<String>,
        outputs: &HashMap<String, Vec<u8>>,
        denied_hashes: &mut Vec<String>,
        attempt: u64,
    ) -> Result<ProposeOutcome, WorkflowRunError> {
        let _ = attempt;
        // Source bytes: the `from` llm step output, else the latest
        // prior llm output, else empty (fail closed below).
        let source: Option<&Vec<u8>> = from.as_ref().and_then(|f| outputs.get(f)).or_else(|| {
            self.definition.steps.iter().rev().find_map(|s| {
                if matches!(s.kind, WorkflowStepKind::Llm { .. }) {
                    outputs.get(&s.id)
                } else {
                    None
                }
            })
        });
        let source_bytes = source.ok_or_else(|| WorkflowRunError::StepFailed {
            step: step.id.clone(),
            detail: "propose_action has no prior llm output to propose from".to_owned(),
        })?;
        if is_error_output(source_bytes) {
            self.checkpoint(
                store,
                &step.id,
                "propose_action",
                &error_bytes("source llm step failed", attempt),
                json!({"attempt": attempt, "tokens": 0}),
            )?;
            return Err(WorkflowRunError::StepFailed {
                step: step.id.clone(),
                detail: "source llm step failed; propose_action cannot run".to_owned(),
            });
        }
        let params = params_from_llm_output(source_bytes).map_err(|detail| {
            WorkflowRunError::StepFailed {
                step: step.id.clone(),
                detail,
            }
        })?;
        let sub_request_id = self.sub_request_id(&step.id);
        let raw = json!({
            "request_id": sub_request_id,
            "type": action_type,
            "params": params,
        })
        .to_string();
        let action = parse_action_request(&raw, self.registry.as_ref()).map_err(|e| {
            WorkflowRunError::StepFailed {
                step: step.id.clone(),
                detail: format!("proposed action failed strict parse: {e}"),
            }
        })?;
        // §7.3: repeated identical action_hash after a deny aborts
        // without re-prompting (no checkpoint written for this step).
        let action_hash = action
            .action_hash()
            .map_err(|e| WorkflowRunError::StepFailed {
                step: step.id.clone(),
                detail: format!("hashing proposed action failed: {e}"),
            })?;
        if denied_hashes.contains(&action_hash) {
            return Ok(ProposeOutcome::RepeatedAfterDeny { hash: action_hash });
        }
        let eval = (self.eval_fn)(&action).map_err(|detail| WorkflowRunError::StepFailed {
            step: step.id.clone(),
            detail: format!("policy evaluation failed: {detail}"),
        })?;
        let eval = eval.ok_or_else(|| WorkflowRunError::StepFailed {
            step: step.id.clone(),
            detail: "policy stack not configured (eval seam returned None)".to_owned(),
        })?;
        // Following wait step (if any) sets the approval window.
        let index = self
            .definition
            .steps
            .iter()
            .position(|s| s.id == step.id)
            .unwrap_or(usize::MAX);
        let wait_expiry = self.following_wait_expiry(index);
        let expires_at = wait_expiry.as_ref().map(|(_, e)| e.as_str());
        let sub_run_id = self.sub_run_id(&step.id);
        let persisted_sub_run = if let Some(propose) = self.propose_fn.as_mut() {
            propose(store, &sub_run_id, &action, &eval, expires_at).map_err(|detail| {
                WorkflowRunError::StepFailed {
                    step: step.id.clone(),
                    detail: format!("propose append failed: {detail}"),
                }
            })?
        } else {
            // Stateless fallback: record the decision without cap holds.
            let payload_value = json!({"type": action.action_type(), "params": action.params()});
            let payload_bytes =
                canonicalize_value(&payload_value).map_err(|e| WorkflowRunError::StepFailed {
                    step: step.id.clone(),
                    detail: format!("canonicalizing proposed action failed: {e}"),
                })?;
            let input = hydra_store::DecisionAppend {
                run_id: sub_run_id.clone(),
                request_id: action.request_id().as_str().to_owned(),
                action_type: action.action_type().to_owned(),
                payload_bytes,
                decision: decision_str(eval.decision).to_owned(),
                rule_id: eval.rule_id.clone(),
                matched_rules: eval.matched_rules.clone(),
                reason: eval.reason.clone(),
                llm_reason: eval.llm_reason.clone(),
                rule_set_hash: self.rule_set_hash.clone(),
                latency_us: 0,
                action_hash: action_hash.clone(),
                caps: Vec::new(),
                expires_at: if eval.decision == Decision::NeedsApproval {
                    expires_at.map(str::to_owned).or_else(|| {
                        Some(time_util::format_rfc3339(time_util::add_secs(
                            time_util::now(),
                            86_400,
                        )))
                    })
                } else {
                    None
                },
                requested_by: "workflow-runner".to_owned(),
            };
            // Idempotent: a retry with the same sub_run_id replays.
            if !store.state().runs.contains_key(&sub_run_id) {
                store.append_decision(input)?;
            }
            sub_run_id.clone()
        };
        let decision = eval.decision;
        let out = json!({
            "status": "ok",
            "sub_run_id": persisted_sub_run,
            "decision": decision_str(decision),
            "action_hash": action_hash,
            "rule_id": eval.rule_id,
            "reason": eval.reason,
            "llm_reason": eval.llm_reason,
            "matched_rules": eval.matched_rules,
            "attempt": attempt,
        });
        let bytes = serde_json::to_vec(&out).unwrap_or_default();
        let mut usage = json!({"attempt": attempt, "tokens": 0});
        if let Some(p) = &self.workflow_path {
            usage["workflow_path"] = json!(p.display().to_string());
        }
        self.checkpoint(store, &step.id, "propose_action", &bytes, usage)?;
        if decision == Decision::Deny {
            denied_hashes.push(action_hash.clone());
            Ok(ProposeOutcome::Denied {
                rule_id: eval.rule_id.clone(),
                reason: eval.reason.clone(),
            })
        } else {
            Ok(ProposeOutcome::Recorded(bytes))
        }
    }
}

impl WorkflowRunner {
    #[allow(clippy::too_many_lines)]
    async fn run_wait_approval(
        &mut self,
        store: &mut EventStore,
        step: &WorkflowStep,
        _expires_in_secs: u64,
        outputs: &HashMap<String, Vec<u8>>,
    ) -> Result<WaitOutcome, WorkflowRunError> {
        let checkpoints = read_checkpoints(store, &self.run_id)?;
        let bindings = propose_bindings(&checkpoints);
        let (sub_run_id, decision, _hash) = latest_binding(&self.definition, &bindings)
            .map(|(s, d, h)| (s.clone(), d.clone(), h.clone()))
            .ok_or_else(|| WorkflowRunError::StepFailed {
                step: step.id.clone(),
                detail: "wait_approval has no prior propose_action binding".to_owned(),
            })?;
        let _ = outputs;
        if decision == "deny" {
            return Ok(WaitOutcome::Denied {
                rule_id: "propose_action".to_owned(),
                reason: "proposed action was denied; workflow aborted".to_owned(),
            });
        }
        if decision == "allow" {
            let bytes = json!({"status": "ok", "sub_run_id": sub_run_id, "outcome": "allow"})
                .to_string()
                .into_bytes();
            self.checkpoint(
                store,
                &step.id,
                "wait_approval",
                &bytes,
                json!({"attempt": 1, "tokens": 0}),
            )?;
            return Ok(WaitOutcome::Passed(bytes));
        }
        // needs_approval: the caller (daemon) holds the store lock, so
        // approval can only arrive after this run() returns
        // (AwaitingApproval) and the approval endpoint resumes us.
        // Poll briefly for a decision already recorded (e.g. CLI path
        // where the lock is re-entrant via a second handle — not the
        // daemon path), then park.
        let deadline = std::time::Instant::now() + self.approval_poll;
        loop {
            match run_state_of(store, &sub_run_id) {
                Some(RunState::PendingApproval) => {}
                Some(RunState::Approved | RunState::Executing | RunState::Succeeded) => {
                    let bytes =
                        json!({"status": "ok", "sub_run_id": sub_run_id, "outcome": "approved"})
                            .to_string()
                            .into_bytes();
                    self.checkpoint(
                        store,
                        &step.id,
                        "wait_approval",
                        &bytes,
                        json!({"attempt": 1, "tokens": 0}),
                    )?;
                    return Ok(WaitOutcome::Passed(bytes));
                }
                Some(RunState::Denied) => {
                    return Ok(WaitOutcome::Denied {
                        rule_id: "approval_rejected".to_owned(),
                        reason: "approval rejected; workflow aborted".to_owned(),
                    });
                }
                Some(RunState::Failed) => return Ok(WaitOutcome::Expired),
                _ => return Ok(WaitOutcome::Awaiting),
            }
            if std::time::Instant::now() >= deadline {
                return Ok(WaitOutcome::Awaiting);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    async fn run_execute_step(
        &mut self,
        store: &mut EventStore,
        step: &WorkflowStep,
        from: &Option<String>,
        outputs: &HashMap<String, Vec<u8>>,
        attempt: u64,
    ) -> Result<ExecuteOutcome, WorkflowRunError> {
        let checkpoints = read_checkpoints(store, &self.run_id)?;
        let bindings = propose_bindings(&checkpoints);
        let binding = match from {
            Some(id) => bindings
                .get(id)
                .map(|(s, d, h)| (s.clone(), d.clone(), h.clone())),
            None => latest_binding(&self.definition, &bindings)
                .map(|(s, d, h)| (s.clone(), d.clone(), h.clone())),
        };
        let (sub_run_id, decision, _hash) =
            binding.ok_or_else(|| WorkflowRunError::StepFailed {
                step: step.id.clone(),
                detail: "execute step has no propose_action binding".to_owned(),
            })?;
        let _ = outputs;
        if decision == "deny" {
            return Ok(ExecuteOutcome::Failed(
                "proposed action was denied".to_owned(),
            ));
        }
        if decision == "needs_approval" {
            match run_state_of(store, &sub_run_id) {
                Some(RunState::Succeeded | RunState::Approved | RunState::Executing) => {}
                _ => {
                    return Ok(ExecuteOutcome::Failed(
                        "approval not granted yet (wait_approval must pass first)".to_owned(),
                    ));
                }
            }
        }
        let Some(executor) = self.executor.as_mut() else {
            return Err(WorkflowRunError::StepFailed {
                step: step.id.clone(),
                detail: "execute step requires an executor (with_executor)".to_owned(),
            });
        };
        // Already succeeded? (resume after crash post-result)
        if run_state_of(store, &sub_run_id) == Some(RunState::Succeeded) {
            let bytes = json!({"status": "ok", "sub_run_id": sub_run_id, "outcome": "succeeded"})
                .to_string()
                .into_bytes();
            self.checkpoint(
                store,
                &step.id,
                "execute",
                &bytes,
                json!({"attempt": attempt, "tokens": 0}),
            )?;
            return Ok(ExecuteOutcome::Done(bytes));
        }
        match executor
            .execute_run_with_step_id(store, &sub_run_id, Some(&step.id))
            .await
        {
            Ok(crate::Outcome::Success(v)) => {
                let bytes = json!({"status": "ok", "sub_run_id": sub_run_id, "result": v, "outcome": "succeeded"}).to_string().into_bytes();
                self.checkpoint(
                    store,
                    &step.id,
                    "execute",
                    &bytes,
                    json!({"attempt": attempt, "tokens": 0}),
                )?;
                Ok(ExecuteOutcome::Done(bytes))
            }
            Ok(crate::Outcome::Failed(detail)) => {
                let bytes = error_bytes(&format!("connector failed: {detail}"), attempt);
                self.checkpoint(
                    store,
                    &step.id,
                    "execute",
                    &bytes,
                    json!({"attempt": attempt, "tokens": 0}),
                )?;
                Ok(ExecuteOutcome::Failed(detail))
            }
            Ok(crate::Outcome::Unknown(detail)) => {
                let bytes = error_bytes(&format!("outcome unknown: {detail}"), attempt);
                self.checkpoint(
                    store,
                    &step.id,
                    "execute",
                    &bytes,
                    json!({"attempt": attempt, "tokens": 0}),
                )?;
                Ok(ExecuteOutcome::Unknown(detail))
            }
            Err(e) => {
                let detail = format!("executor error: {e}");
                let bytes = error_bytes(&detail, attempt);
                self.checkpoint(
                    store,
                    &step.id,
                    "execute",
                    &bytes,
                    json!({"attempt": attempt, "tokens": 0}),
                )?;
                Ok(ExecuteOutcome::Failed(detail))
            }
        }
    }
}

impl WorkflowRunner {
    /// Run the workflow from the first un-checkpointed step (fresh or
    /// resumed). Completed steps replay from persisted outputs (T21).
    #[allow(clippy::too_many_lines)]
    pub async fn run(
        &mut self,
        store: &mut EventStore,
    ) -> Result<WorkflowOutcome, WorkflowRunError> {
        self.start(store)?;
        let checkpoints = read_checkpoints(store, &self.run_id)?;
        let mut spent = persisted_tokens(&checkpoints);
        let mut outputs: HashMap<String, Vec<u8>> = HashMap::new();
        for c in &checkpoints {
            outputs.insert(c.step_id.clone(), c.output_bytes.clone());
        }
        let mut denied_hashes: Vec<String> = Vec::new();
        for c in &checkpoints {
            if c.step_type == "propose_action" {
                if let Some(obj) = checkpoint_value(c) {
                    if obj.get("decision").and_then(Value::as_str) == Some("deny") {
                        if let Some(h) = obj.get("action_hash").and_then(Value::as_str) {
                            denied_hashes.push(h.to_owned());
                        }
                    }
                }
            }
        }
        let mut last_attempts: HashMap<String, u64> = HashMap::new();
        for step in self.definition.steps.clone() {
            let prior: Vec<&Checkpoint> = checkpoints
                .iter()
                .filter(|c| c.step_id == step.id)
                .collect();
            if prior.iter().any(|c| !is_error_output(&c.output_bytes)) {
                continue;
            }
            let attempts_so_far = persisted_attempts(&checkpoints, &step.id);
            if attempts_so_far >= self.definition.limits.max_attempts {
                return self.abort(
                    store,
                    &step,
                    &format!(
                    "step {:?} exhausted max_attempts={} across restarts ({} persisted attempts)",
                    step.id, self.definition.limits.max_attempts, attempts_so_far
                ),
                );
            }
            let this_attempt = {
                let e = last_attempts
                    .entry(step.id.clone())
                    .or_insert(attempts_so_far);
                *e += 1;
                *e
            };
            *last_attempts.get_mut(&step.id).unwrap() = this_attempt;
            match &step.kind {
                WorkflowStepKind::Llm {
                    connector,
                    prompt_path,
                    input_path,
                } => {
                    match self
                        .run_llm_impl(
                            store,
                            &step,
                            connector,
                            prompt_path,
                            input_path,
                            this_attempt,
                            &mut spent,
                        )
                        .await
                    {
                        Ok(bytes) => {
                            outputs.insert(step.id.clone(), bytes);
                        }
                        Err(e @ WorkflowRunError::LlmFault { .. }) => {
                            // Bounded retry within this run() call.
                            let mut last = e;
                            let mut done = false;
                            for a in (this_attempt + 1)..=self.definition.limits.max_attempts {
                                match self
                                    .run_llm_impl(
                                        store,
                                        &step,
                                        connector,
                                        prompt_path,
                                        input_path,
                                        a,
                                        &mut spent,
                                    )
                                    .await
                                {
                                    Ok(bytes) => {
                                        outputs.insert(step.id.clone(), bytes);
                                        done = true;
                                        break;
                                    }
                                    Err(e2) => last = e2,
                                }
                            }
                            if !done {
                                return Err(last);
                            }
                        }
                        Err(e) => return Err(e),
                    }
                    // Token budget (§4.13): checked after each llm
                    // step; exceeding aborts before the next step.
                    if spent > self.definition.limits.max_tokens {
                        return self.abort(
                            store,
                            &step,
                            &format!(
                            "token budget exceeded after step {:?}: spent {spent} > max_tokens {}",
                            step.id, self.definition.limits.max_tokens
                        ),
                        );
                    }
                }
                WorkflowStepKind::ProposeAction { action_type, from } => {
                    match self
                        .run_propose_action(
                            store,
                            &step,
                            action_type,
                            from,
                            &outputs,
                            &mut denied_hashes,
                            this_attempt,
                        )
                        .await?
                    {
                        ProposeOutcome::Recorded(bytes) => {
                            outputs.insert(step.id.clone(), bytes);
                        }
                        ProposeOutcome::Denied { rule_id, reason } => {
                            return self.abort(store, &step, &format!(
                                "propose_action {:?} denied ({rule_id}: {reason}); workflow aborted, no execute ran",
                                step.id
                            ));
                        }
                        ProposeOutcome::RepeatedAfterDeny { hash } => {
                            return self.abort(store, &step, &format!(
                                "propose_action {:?} repeated identical action_hash {hash} after a deny; aborted without re-prompting",
                                step.id
                            ));
                        }
                    }
                }
                WorkflowStepKind::WaitApproval { expires_in_secs } => {
                    match self
                        .run_wait_approval(store, &step, *expires_in_secs, &outputs)
                        .await?
                    {
                        WaitOutcome::Passed(bytes) => {
                            outputs.insert(step.id.clone(), bytes);
                        }
                        WaitOutcome::Awaiting => return Ok(WorkflowOutcome::AwaitingApproval),
                        WaitOutcome::Expired => {
                            return self.abort(store, &step, &format!(
                                "wait_approval {:?} expired after {expires_in_secs}s; workflow aborted",
                                step.id
                            ));
                        }
                        WaitOutcome::Denied { rule_id, reason } => {
                            return self.abort(
                                store,
                                &step,
                                &format!(
                                "wait_approval {:?} denied ({rule_id}: {reason}); workflow aborted",
                                step.id
                            ),
                            );
                        }
                    }
                }
                WorkflowStepKind::Execute { from } => {
                    match self
                        .run_execute_step(store, &step, from, &outputs, this_attempt)
                        .await?
                    {
                        ExecuteOutcome::Done(bytes) => {
                            outputs.insert(step.id.clone(), bytes);
                        }
                        ExecuteOutcome::Failed(detail) => {
                            return self.abort(
                                store,
                                &step,
                                &format!("execute {:?} failed: {detail}", step.id),
                            );
                        }
                        ExecuteOutcome::Unknown(detail) => {
                            return self.abort(store, &step, &format!(
                                "execute {:?} outcome unknown: {detail} (outcome unknown; an operator must settle it)",
                                step.id
                            ));
                        }
                    }
                }
            }
        }
        // Success: workflow run terminal move (executing -> succeeded).
        if run_state_of(store, &self.run_id) == Some(RunState::Executing) {
            store.append(vec![state_change(
                &self.run_id,
                RunState::Executing,
                RunState::Succeeded,
            )])?;
        }
        Ok(WorkflowOutcome::Succeeded)
    }

    /// Terminal abort: move the workflow run executing -> failed and
    /// return the Aborted outcome. Fail-closed: no further steps run.
    fn abort(
        &self,
        store: &mut EventStore,
        step: &WorkflowStep,
        detail: &str,
    ) -> Result<WorkflowOutcome, WorkflowRunError> {
        let _ = step;
        if run_state_of(store, &self.run_id) == Some(RunState::Executing) {
            store.append(vec![state_change(
                &self.run_id,
                RunState::Executing,
                RunState::Failed,
            )])?;
        }
        Ok(WorkflowOutcome::Aborted(detail.to_owned()))
    }

    /// `resume` after an external approval/rejection: identical to
    /// [`run`](Self::run) (checkpoint replay), for the daemon path.
    pub async fn resume(
        &mut self,
        store: &mut EventStore,
    ) -> Result<WorkflowOutcome, WorkflowRunError> {
        self.run(store).await
    }
}

/// Parse + validate a workflow file and build a runner for it
/// (§4.13). Convenience for the daemon/CLI/tests.
///
/// # Errors
/// Workflow parse faults surface as [`WorkflowRunError::Parse`].
pub fn workflow_runner_for_file(
    run_id: impl Into<String>,
    workflow_path: &Path,
    adapters: HashMap<String, Arc<dyn LlmAdapter>>,
    default_adapter: Arc<dyn LlmAdapter>,
) -> Result<WorkflowRunner, WorkflowRunError> {
    let definition = hydra_policy::load_workflow_file(workflow_path)
        .map_err(|e| WorkflowRunError::Parse(e.to_string()))?;
    Ok(
        WorkflowRunner::new(run_id, definition, adapters, default_adapter).with_context(
            "0".repeat(64),
            None,
            Some(workflow_path.to_path_buf()),
        ),
    )
}

/// Parse a workflow document against an in-memory directory (tests).
///
/// # Errors
/// Parse faults surface as [`WorkflowRunError::Parse`].
pub fn parse_workflow_document(
    raw: &str,
    workflow_dir: &Path,
) -> Result<WorkflowDefinition, WorkflowRunError> {
    parse_workflow(raw, workflow_dir).map_err(|e| WorkflowRunError::Parse(e.to_string()))
}
