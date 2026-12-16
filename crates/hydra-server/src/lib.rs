//! `hydra-server` — Axum HTTP API (`/v1/actions`, runs, approvals,
//! resolution, workflows, events, chaos), bearer-token auth, and the
//! embedded read-only dashboard.
//!
//! Phase 4: daemon, caps & approvals (PRD §4.1-4.4, §4.9-4.12).
//! - `POST /v1/actions` — evaluate action, persist decision, execute if allow
//! - `GET /v1/runs` — list runs (admin only, Phase 8.1 seam)
//! - `GET /v1/runs/{run_id}` — query current run state
//! - `POST /v1/runs/{run_id}/approval` — approve or reject (admin only)
//! - `GET /v1/events?after=` — redacted audit event stream (admin only)
//! - `POST /v1/chaos/kill` — inject panic/crash (--chaos, admin only)

use axum::{
    body::Body,
    extract::{Path as AxumPath, Query, Request as AxumRequest, State},
    http::{
        header::{HeaderValue, CACHE_CONTROL, CONTENT_TYPE},
        HeaderMap, StatusCode,
    },
    response::{IntoResponse, Json, Response},
    routing::{get, post},
    Router,
};
use futures_util::StreamExt as _;
use hydra_core::{parse_action_request, ParseError, SigningKey, MAX_PAYLOAD_BYTES};
use hydra_policy::{rule_set_hash, AgtAdapter, HydraConfig, Ruleset};
use hydra_store::{
    run_state_str, time_util, CapReservationSpec, DecisionAppend, EventStore, StoreOptions,
};
use rand::RngCore as _;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use thiserror::Error;
use tokio::sync::Mutex;
use tower_http::trace::TraceLayer;
use tracing::{info, warn};

/// Telegram operator control plane (Phase 8.1, PRD §4.14): outbound
/// `getUpdates` long-poll + `sendMessage`, owner-chat allowlist,
/// read-only commands. Approvals over chat land in 8.2; alerts in 8.3.
pub mod telegram;

/// Bearer tokens loaded from `<data_dir>/tokens.json` (mode 0600, §4.11).
#[derive(Clone, Debug, Default)]
pub struct AuthTokens {
    agent: String,
    admin: String,
}

impl AuthTokens {
    #[must_use]
    pub fn new(agent: String, admin: String) -> Self {
        Self { agent, admin }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    Agent,
    Admin,
}

fn parse_bearer(headers: &HeaderMap) -> Option<String> {
    let v = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())?;
    let rest = v.strip_prefix("Bearer ")?;
    Some(rest.to_owned())
}

fn role_for(tokens: &AuthTokens, token: &str) -> Option<Role> {
    if token.is_empty() {
        return None;
    }
    if token == tokens.admin && !tokens.admin.is_empty() {
        Some(Role::Admin)
    } else if token == tokens.agent && !tokens.agent.is_empty() {
        Some(Role::Agent)
    } else {
        None
    }
}

/// Server-generated id (PRD §4.1/§4.5): UUIDv7 — 48-bit big-endian
/// Unix-millisecond timestamp, version `7`, variant `10`, remaining
/// bits from the OS RNG — formatted lowercase hyphenated. `run_id` /
/// `trace_id` are never accepted from the caller.
pub fn new_id() -> String {
    let ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    let mut buf = [0u8; 16];
    buf[0..6].copy_from_slice(&u64::to_be_bytes(u64::try_from(ms).unwrap_or(0))[2..8]);
    rand::thread_rng().fill_bytes(&mut buf[6..16]);
    buf[6] = (buf[6] & 0x0f) | 0x70;
    buf[8] = (buf[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7], buf[8], buf[9], buf[10],
        buf[11], buf[12], buf[13], buf[14], buf[15]
    )
}

/// Whether `text` is a lowercase hyphenated UUIDv7 as produced by
/// [`new_id`] (version nibble `7`, variant `10`). Used by the CLI and
/// tests to validate server-generated ids.
#[must_use]
pub fn is_uuidv7(text: &str) -> bool {
    let b = text.as_bytes();
    b.len() == 36
        && b[8] == b'-'
        && b[13] == b'-'
        && b[18] == b'-'
        && b[23] == b'-'
        && b[14] == b'7'
        && (b[19] == b'8' || b[19] == b'9' || b[19] == b'a' || b[19] == b'b')
        && b.iter()
            .enumerate()
            .all(|(i, c)| i == 8 || i == 13 || i == 18 || i == 23 || c.is_ascii_hexdigit())
}

fn require_role(
    headers: &HeaderMap,
    tokens: &AuthTokens,
    required: Role,
) -> Result<Role, (StatusCode, Json<Value>)> {
    let token = match parse_bearer(headers) {
        Some(t) => t,
        None => {
            return Err((
                StatusCode::UNAUTHORIZED,
                Json(json!({"error": "missing bearer token"})),
            ))
        }
    };
    let role = role_for(tokens, &token).ok_or_else(|| {
        (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "invalid bearer token"})),
        )
    })?;
    if required == Role::Admin && role != Role::Admin {
        return Err((
            StatusCode::FORBIDDEN,
            Json(json!({"error": "admin token required"})),
        ));
    }
    Ok(role)
}

/// Load tokens from `<data_dir>/tokens.json`.
#[derive(Debug, Deserialize)]
struct TokensFile {
    agent: String,
    admin: String,
}

pub fn load_tokens(data_dir: &std::path::Path) -> Result<AuthTokens, ServerError> {
    let path = data_dir.join("tokens.json");
    let raw = std::fs::read_to_string(&path)?;
    let tokens: TokensFile = serde_json::from_str(&raw)?;
    Ok(AuthTokens::new(tokens.agent, tokens.admin))
}

// ---------------------------------------------------------------------------
// Request / response shapes (§4.5 wire values).
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct ActionsRequest {
    pub request_id: String,
    #[serde(rename = "type")]
    pub action_type: Option<String>,
    #[serde(default)]
    pub params: Option<Value>,
}

#[derive(Serialize)]
pub struct DecisionResponse {
    pub decision: String,
    pub rule_id: String,
    pub matched_rules: Vec<String>,
    pub reason: String,
    pub llm_reason: String,
    pub action_hash: Option<String>,
    pub rule_set_hash: String,
    /// Policy-evaluation latency in microseconds: parse + registry +
    /// AGT/rules evaluation + live cap verdict, frozen just before the
    /// signed `decision_recorded` append. This is the value stored in
    /// the signed log as `latency_us` (the §4.8 field name is frozen by
    /// the closed event schema) and the number G2 is judged against.
    /// It excludes store-lock queueing, the fsync commit itself, and
    /// execution. On an idempotent replay it is the originally recorded
    /// value, not a fresh measurement.
    pub evaluation_latency_us: u64,
    /// End-to-end handler latency in microseconds: from handler entry
    /// to this response, including store-lock queueing, the signed
    /// commit (fsync), and synchronous execution. Operational metric
    /// only — never compare against G2.
    pub response_latency_us: u64,
    pub trace_id: Option<String>,
    pub run_id: Option<String>,
    pub dry_run: bool,
}

/// `POST /v1/runs/{run_id}/approval` body (§4.11/§4.12). `action_hash`
/// is required on approve (the fence); reject carries no hash (the CLI
/// has no `--hash` for reject) and any supplied value is ignored.
#[derive(Deserialize)]
pub struct ApprovalRequest {
    pub approve: bool,
    #[serde(default)]
    pub action_hash: Option<String>,
    #[serde(default)]
    pub note: Option<String>,
}

#[derive(Serialize)]
pub struct ApprovalResponse {
    pub status: String,
    pub run_id: String,
    pub action_hash: String,
}

/// `POST /v1/workflows` body (§4.11, Phase 7): admin submits a
/// workflow YAML file path (resolved server-side under the daemon
/// working directory; §4.13 confinement applies to its step files).
#[derive(Deserialize)]
pub struct WorkflowRequest {
    pub workflow_path: String,
    #[serde(default)]
    pub run_id: Option<String>,
}

#[derive(Serialize)]
pub struct WorkflowResponse {
    pub run_id: String,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sub_run_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// `POST /v1/runs/{run_id}/resolve` body (§4.11): admin settles a
/// `needs_reconciliation` run. Both fields required (§4.12 CLI).
#[derive(Deserialize)]
pub struct ResolveRequest {
    pub outcome: String,
    pub note: String,
}

#[derive(Serialize)]
pub struct ResolveResponse {
    pub status: String,
    pub run_id: String,
    pub outcome: String,
}

#[derive(Serialize)]
pub struct RunResponse {
    pub run_id: String,
    pub state: String,
    pub attempt: i64,
    /// Owner-authored rejection guidance (Phase C, decision
    /// `0009`): the `approval_rejected.data.note`, sanitized +
    /// truncated, present only when the run was rejected with a
    /// note (e.g. a Telegram Guide guided rejection). Absent
    /// otherwise (`skip_serializing_if = None`). This is feedback
    /// intended for the submitting agent — never payload/secret data.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision_note: Option<String>,
}

/// One run in the `GET /v1/runs` list (Phase 8.1 §4.11 seam):
/// redacted — `run_id`, `state`, `attempt`, short `action_hash`
/// prefix, and the timestamps of the run's first/last events. Never
/// a payload, param, secret, or token.
#[derive(Serialize)]
pub struct RunSummary {
    pub run_id: String,
    pub state: String,
    pub attempt: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action_hash_prefix: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
}

/// `GET /v1/runs?state=&limit=` query (Phase 8.1). `limit` defaults
/// to 50 here (clamped to 1..=200 in the handler); `state` filters
/// to one lifecycle state when present.
#[derive(Deserialize)]
pub struct RunsQuery {
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
}

#[derive(Deserialize)]
pub struct EventsQuery {
    pub after: Option<String>,
    #[serde(default = "default_limit")]
    pub limit: usize,
}

fn default_limit() -> usize {
    100
}

pub struct DaemonState {
    pub config: HydraConfig,
    pub agt: AgtAdapter,
    pub rules: Ruleset,
    pub signing: SigningKey,
    pub data_dir: PathBuf,
    pub head_path: PathBuf,
    pub tokens: AuthTokens,
    pub chaos_enabled: bool,
    pub store: Mutex<EventStore>,
    /// Safe-execution engine (§4.9): connectors keyed by action type.
    /// Behind its own mutex because `execute_run` needs `&mut`.
    pub executor: Mutex<hydra_runtime::Executor>,
    /// LLM adapters by `hydra.yaml` connector name (Phase 7, §4.13),
    /// built at startup (§4.2 `api_key_env` loaded then). Empty when
    /// no `llm` connector is configured — the runner then falls back
    /// to the built-in mock adapter.
    pub llm_adapters: std::collections::HashMap<String, Arc<dyn hydra_runtime::LlmAdapter>>,
    /// Workflow source paths persisted per workflow run id (Phase 7
    /// resume after approval: the daemon re-loads the definition to
    /// continue the `execute` step). Values are absolute paths.
    pub workflow_paths: Mutex<std::collections::HashMap<String, PathBuf>>,
}

#[derive(Error, Debug)]
pub enum ServerError {
    #[error("store error: {0}")]
    Store(#[from] hydra_store::StoreError),
    #[error("config error: {0}")]
    Config(#[from] hydra_policy::ConfigError),
    #[error("rules error: {0}")]
    Rules(#[from] hydra_policy::RulesError),
    #[error("agt error: {0}")]
    Agt(#[from] hydra_policy::AgtError),
    #[error("parse error: {0}")]
    Parse(#[from] hydra_core::ParseError),
    #[error("canonicalize error: {0}")]
    Canonicalize(#[from] hydra_core::CanonicalizeError),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("execution error: {0}")]
    Execution(#[from] hydra_runtime::ExecutionError),
    #[error("connector error: {0}")]
    Connector(#[from] hydra_runtime::ConnectorError),
    #[error("llm error: {0}")]
    Llm(#[from] hydra_runtime::LlmError),
    #[error("workflow run error: {0}")]
    Workflow(#[from] hydra_runtime::WorkflowRunError),
    #[error("workflow parse error: {0}")]
    WorkflowParse(String),
    #[error("message: {0}")]
    Message(String),
}

impl ServerError {
    fn status_code(&self) -> StatusCode {
        match self {
            ServerError::Parse(_) | ServerError::Canonicalize(_) | ServerError::Json(_) => {
                StatusCode::BAD_REQUEST
            }
            ServerError::Store(hydra_store::StoreError::Replay(_)) => StatusCode::CONFLICT,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

pub fn router(state: Arc<DaemonState>) -> Router {
    Router::new()
        .route("/v1/actions", post(post_actions))
        .route("/v1/runs", get(get_runs))
        .route("/v1/runs/{run_id}", get(get_run))
        .route("/v1/runs/{run_id}/approval", post(post_approval))
        .route("/v1/runs/{run_id}/resolve", post(post_resolve))
        .route("/v1/workflows", post(post_workflows))
        .route("/v1/events", get(get_events))
        .route("/v1/chaos/kill", post(post_chaos_kill))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

pub async fn serve(addr: SocketAddr, state: Arc<DaemonState>) -> Result<(), ServerError> {
    serve_with_tick(addr, state, std::time::Duration::from_secs(60), false).await
}

// ---------------------------------------------------------------------------
// Handlers (§4.11)
// ---------------------------------------------------------------------------

/// Build LLM adapters for every configured `llm` connector (§4.2
/// startup load: the API key env var is read here via
/// `build_llm_adapter`; a missing secret aborts startup).
fn build_llm_adapters(
    config: &HydraConfig,
) -> Result<std::collections::HashMap<String, Arc<dyn hydra_runtime::LlmAdapter>>, ServerError> {
    let mut out = std::collections::HashMap::new();
    for name in config.connector_names() {
        let cfg = config.connector(name).expect("name from connector_names");
        if matches!(cfg, hydra_policy::Connector::Llm { .. }) {
            let adapter = hydra_runtime::build_llm_adapter(cfg)?;
            out.insert(name.clone(), adapter);
        }
    }
    Ok(out)
}

/// Wire a workflow runner against live daemon state. The caller
/// holds the store lock across `runner.run()` (single-writer, like
/// `execute_run`); the eval + propose seams capture `Arc<DaemonState>`
/// for rules/AGT evaluation and the §4.7 rolling-cap verdict.
fn build_workflow_runner(
    state: Arc<DaemonState>,
    run_id: &str,
    definition: hydra_policy::WorkflowDefinition,
    workflow_path: PathBuf,
    executor: hydra_runtime::Executor,
) -> hydra_runtime::WorkflowRunner {
    let hash =
        rule_set_hash(&state.config, &state.agt, &state.rules).unwrap_or_else(|_| "0".repeat(64));
    let registry = state.config.registry();
    let eval_state = state.clone();
    let propose_state = state.clone();
    let rules_hash = hash.clone();
    hydra_runtime::WorkflowRunner::new(
        run_id.to_owned(),
        definition,
        state.llm_adapters.clone(),
        Arc::new(hydra_runtime::MockLlmAdapter),
    )
    .with_context(hash, Some(registry), Some(workflow_path))
    .with_evaluation(move |action: &hydra_core::ActionRequest| {
        Ok(Some(eval_state.rules.evaluate(
            &eval_state.config,
            &eval_state.agt,
            action,
        )))
    })
    .with_propose(
        move |store: &mut EventStore,
              sub_run_id: &str,
              action: &hydra_core::ActionRequest,
              eval: &hydra_policy::RuleEvaluation,
              expires_at: Option<&str>| {
            propose_append(
                &propose_state,
                store,
                sub_run_id,
                action,
                eval,
                expires_at,
                &rules_hash,
            )
        },
    )
    .with_executor(executor)
}

/// Append one proposed sub-run decision with live rolling caps
/// (§4.7 verdict inside the writer; mirrors `post_actions`).
/// Returns the sub-run id. Idempotent on retry (same sub_run_id).
#[allow(clippy::too_many_arguments)]
fn propose_append(
    state: &DaemonState,
    store: &mut EventStore,
    sub_run_id: &str,
    action: &hydra_core::ActionRequest,
    eval: &hydra_policy::RuleEvaluation,
    expires_at: Option<&str>,
    hash: &str,
) -> Result<String, String> {
    if store.state().runs.contains_key(sub_run_id) {
        return Ok(sub_run_id.to_owned());
    }
    let payload_bytes = action
        .canonical_payload_bytes()
        .map_err(|e| e.to_string())?;
    let action_hash = action.action_hash().map_err(|e| e.to_string())?;
    let now_text = time_util::format_rfc3339(time_util::now());
    let mut final_decision = eval.decision;
    let mut final_rule_id = eval.rule_id.clone();
    let mut final_reason = eval.reason.clone();
    let mut final_llm_reason = eval.llm_reason.clone();
    let mut caps: Vec<CapReservationSpec> = Vec::new();
    if final_decision != hydra_core::Decision::Deny {
        for (cap, amount) in state
            .rules
            .applicable_caps(action)
            .map_err(|e| e.to_string())?
        {
            let currency = cap.currency.clone().unwrap_or_default();
            let active = store
                .rolling_sum(&cap.id, &currency, cap.window_secs, &now_text)
                .map_err(|e| e.to_string())?;
            let projected = i64::try_from(amount.get())
                .unwrap_or(i64::MAX)
                .saturating_add(active);
            let limit = i64::try_from(cap.limit.get()).unwrap_or(i64::MAX);
            if projected > limit {
                final_decision = hydra_core::Decision::Deny;
                final_rule_id = format!("cap:{}", cap.id);
                final_reason = hydra_policy::rules::render_message(&cap.message, action)
                    .map_err(|e| e.to_string())?;
                final_llm_reason = "Blocked by policy".to_owned();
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
    let expires = if final_decision == hydra_core::Decision::NeedsApproval {
        Some(expires_at.map(str::to_owned).unwrap_or_else(|| {
            time_util::format_rfc3339(time_util::add_secs(time_util::now(), 86_400))
        }))
    } else {
        None
    };
    let input = DecisionAppend {
        run_id: sub_run_id.to_owned(),
        request_id: action.request_id().as_str().to_owned(),
        action_type: action.action_type().to_owned(),
        payload_bytes,
        decision: final_decision.as_str().to_owned(),
        rule_id: final_rule_id,
        matched_rules: eval.matched_rules.clone(),
        reason: final_reason,
        llm_reason: final_llm_reason,
        rule_set_hash: hash.to_owned(),
        latency_us: 0,
        action_hash,
        caps,
        expires_at: expires,
        requested_by: "workflow".to_owned(),
    };
    store.append_decision(input).map_err(|e| e.to_string())?;
    Ok(sub_run_id.to_owned())
}

/// `POST /v1/workflows` (admin): parse + start a workflow run (§4.11,
/// §4.13). Agent token -> 403. Parse faults -> 400 with no events.
/// Runs synchronously under the store lock until it parks in
/// `pending_approval` (AwaitingApproval), aborts, or succeeds.
async fn post_workflows(
    State(state): State<Arc<DaemonState>>,
    headers: HeaderMap,
    Json(payload): Json<WorkflowRequest>,
) -> ApiResult<Json<WorkflowResponse>> {
    require_role(&headers, &state.tokens, Role::Admin)?;
    let path = PathBuf::from(&payload.workflow_path);
    let definition = hydra_policy::load_workflow_file(&path)
        .map_err(|e| err_400(&e.to_string(), "invalid_workflow"))?;
    let run_id = payload.run_id.clone().unwrap_or_else(new_id);
    {
        let mut paths = state.workflow_paths.lock().await;
        paths.insert(run_id.clone(), path.clone());
    }
    let mut store = state.store.lock().await;
    let executor = state.executor.lock().await;
    // Take the executor out for the runner (single run at a time under
    // the store lock; restore it afterwards is not possible without
    // replacing, so build a runner-owned clone: the runner owns an
    // Executor value, and the daemon executor is rebuilt per run via
    // build_executor when needed. Simpler: run with a fresh executor
    // built from config (stateless connectors, same ledger dir)).
    let fresh = build_executor(&state.config, &state.data_dir).map_err(server_err_to_response)?;
    let _ = executor; // daemon executor stays for direct actions
    let mut runner = build_workflow_runner(state.clone(), &run_id, definition, path, fresh);
    let outcome = runner
        .run(&mut store)
        .await
        .map_err(|e| server_err_to_response(ServerError::Workflow(e)))?;
    let (status, detail) = match &outcome {
        hydra_runtime::WorkflowOutcome::Succeeded => ("succeeded", None),
        hydra_runtime::WorkflowOutcome::AwaitingApproval => ("awaiting_approval", None),
        hydra_runtime::WorkflowOutcome::Aborted(d) => ("aborted", Some(d.clone())),
    };
    // Sub-run binding (best effort for the response body).
    let sub = find_workflow_sub(&store, &run_id);
    Ok(Json(WorkflowResponse {
        run_id,
        status: status.to_owned(),
        sub_run_id: sub.as_ref().map(|(s, _, _)| s.clone()),
        action_hash: sub.as_ref().map(|(_, _, h)| h.clone()),
        detail,
    }))
}

/// Find the latest propose binding for a workflow run (response body).
fn find_workflow_sub(store: &EventStore, run_id: &str) -> Option<(String, String, String)> {
    let events = store.read_all().ok()?;
    let mut found = None;
    for ev in events {
        if let Ok(body) = hydra_store::parse_event_body(&ev.body) {
            if body.kind == "workflow_step_recorded" && body.run_id.as_deref() == Some(run_id) {
                if let Some(sub) = body.data.get("sub_run_id").and_then(Value::as_str) {
                    found = Some((
                        sub.to_owned(),
                        body.data
                            .get("decision")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_owned(),
                        body.data
                            .get("action_hash")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_owned(),
                    ));
                }
            }
        }
    }
    found
}

/// `POST /v1/actions` (agent): evaluate, persist, (no execution in Phase 4).
///
/// Mirrors the CLI stateful path (`cmd_check_stateful`): strict parse
/// -> registry check -> rules/AGT eval -> live cap verdict -> atomic
/// append. `request_id` idempotency: identical retry replays the
/// recorded decision; changed payload -> 409 (T11).
async fn post_actions(
    State(state): State<Arc<DaemonState>>,
    req: AxumRequest,
) -> ApiResult<Json<DecisionResponse>> {
    let headers = req.headers().clone();
    require_role(&headers, &state.tokens, Role::Agent)?;
    // Two clocks, never conflated (see `DecisionResponse`):
    // - `started` (handler entry) -> `response_latency_us`: end-to-end
    //   wall time including lock queueing, the fsync commit, and
    //   execution. Operational metric only.
    // - `eval_started` (body read, just before parse) ->
    //   `evaluation_latency_us` / the signed `latency_us`: the G2
    //   policy-evaluation path. On the fresh-decision path it is frozen
    //   after the in-lock cap verdict, immediately before the append —
    //   so it includes lock *hold* time for the verdict (which is
    //   evaluation work) but never lock *queueing* wait or execution.
    //   The early-exit parse denies below report the elapsed value at
    //   the point of denial.
    let started = std::time::Instant::now();
    let response_latency_us = || elapsed_us(started);

    // Raw body so duplicate keys / unknown fields reach the strict
    // parser (§4.1) instead of being silently collapsed by serde;
    // oversized bodies map to 413 before parsing (§4.11).
    let bytes = axum::body::to_bytes(req.into_body(), MAX_PAYLOAD_BYTES)
        .await
        .map_err(|_| err_413())?;
    if bytes.len() > MAX_PAYLOAD_BYTES {
        return Err(err_413());
    }
    let raw = String::from_utf8_lossy(&bytes).into_owned();
    let eval_started = std::time::Instant::now();
    let evaluation_latency_us = || elapsed_us(eval_started);

    let registry = state.config.registry();
    let hash = rule_set_hash(&state.config, &state.agt, &state.rules)
        .map_err(|e| server_err_to_response(ServerError::Rules(e)))?;
    let trace_id = new_id();
    let parsed = parse_action_request(&raw, Some(&registry));
    let action = match parsed {
        Ok(a) => {
            if !registry.contains(a.action_type()) {
                return ok_response(
                    hydra_core::Decision::Deny,
                    "unknown_action",
                    &[],
                    "Unknown action type",
                    "Blocked by policy",
                    None,
                    &hash,
                    evaluation_latency_us(),
                    response_latency_us(),
                    None,
                    Some(&trace_id),
                    false,
                );
            }
            a
        }
        Err(ParseError::PayloadTooLarge { .. }) => {
            return Err(err_413());
        }
        Err(parse_error) => {
            return ok_response(
                hydra_core::Decision::Deny,
                "invalid_action",
                &[],
                &format!("Invalid action: {parse_error}"),
                "Blocked by policy",
                None,
                &hash,
                evaluation_latency_us(),
                response_latency_us(),
                None,
                Some(&trace_id),
                false,
            );
        }
    };

    let eval = state.rules.evaluate(&state.config, &state.agt, &action);
    let action_bytes = action
        .canonical_payload_bytes()
        .map_err(|e| server_err_to_response(ServerError::Canonicalize(e)))?;
    let action_hash = action
        .action_hash()
        .map_err(|e| server_err_to_response(ServerError::Canonicalize(e)))?;
    let request_id = action.request_id().as_str().to_owned();

    // Serialize the decision+append under the single-writer lock so
    // the idempotency check, cap verdict, and append are atomic (T10/T11).
    let mut store = state.store.lock().await;

    // Idempotency (§4.1/T11): replay recorded decision or 409 on churn.
    if let Some(existing_run) = store.state().by_request_id.get(&request_id).cloned() {
        let events = store
            .read_all()
            .map_err(|e| server_err_to_response(ServerError::Store(e)))?;
        let body = find_decision(&events, &existing_run).ok_or_else(|| {
            err_500("request_id recorded but no decision_recorded event (internal inconsistency)")
        })?;
        if body.action_hash.as_deref() != Some(action_hash.as_str()) {
            return Err(err_409(
                &format!("request_id {request_id:?} was already recorded with a different payload"),
                "request_id_conflict",
            ));
        }
        let decision = decision_from_stored(body.decision.as_deref().unwrap_or("deny"));
        let matched: Vec<String> = body
            .data
            .get("matched_rules")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        // Idempotent replay: report the *recorded* evaluation latency
        // (the signed `latency_us`), never a fresh measurement — the
        // caller must observe the same evaluation figure on every
        // replay of the same decision.
        let recorded_evaluation_us = body
            .data
            .get("latency_us")
            .and_then(Value::as_u64)
            .unwrap_or_default();
        return ok_response(
            decision,
            body.rule_id.as_deref().unwrap_or_default(),
            &matched,
            body.reason.as_deref().unwrap_or_default(),
            body.data
                .get("llm_reason")
                .and_then(Value::as_str)
                .unwrap_or_default(),
            Some(action_hash.clone()),
            &hash,
            recorded_evaluation_us,
            response_latency_us(),
            Some(existing_run),
            Some(&trace_id),
            false,
        );
    }

    // Live cap verdict (§4.7): rolling 24h window, currency-scoped.
    let now_text = time_util::format_rfc3339(time_util::now());
    let mut final_decision = eval.decision;
    let mut final_rule_id = eval.rule_id.clone();
    let mut final_reason = eval.reason.clone();
    let mut final_llm_reason = eval.llm_reason.clone();
    let mut caps: Vec<CapReservationSpec> = Vec::new();
    if final_decision != hydra_core::Decision::Deny {
        for (cap, amount) in state
            .rules
            .applicable_caps(&action)
            .map_err(|e| server_err_to_response(ServerError::Rules(e)))?
        {
            let currency = cap.currency.clone().unwrap_or_default();
            let active = store
                .rolling_sum(&cap.id, &currency, cap.window_secs, &now_text)
                .map_err(|e| server_err_to_response(ServerError::Store(e)))?;
            let projected = i64::try_from(amount.get())
                .unwrap_or(i64::MAX)
                .saturating_add(active);
            let limit = i64::try_from(cap.limit.get()).unwrap_or(i64::MAX);
            if projected > limit {
                final_decision = hydra_core::Decision::Deny;
                final_rule_id = format!("cap:{}", cap.id);
                final_reason = hydra_policy::rules::render_message(&cap.message, &action)
                    .map_err(|e| server_err_to_response(ServerError::Rules(e)))?;
                final_llm_reason = "Blocked by policy".to_owned();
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

    let expires_at = if final_decision == hydra_core::Decision::NeedsApproval {
        Some(time_util::format_rfc3339(time_util::add_secs(
            time_util::now(),
            86_400,
        )))
    } else {
        None
    };

    let run_id = new_id();
    // Freeze the evaluation latency now — after the in-lock cap
    // verdict, immediately before the signed append. This value is
    // stored as `decision_recorded.latency_us` and echoed as
    // `evaluation_latency_us`; it never includes the commit fsync or
    // execution. (The cap:racing re-append below reuses this frozen
    // value via `..input`.)
    let evaluation_us = evaluation_latency_us();
    let input = DecisionAppend {
        run_id: run_id.clone(),
        request_id: request_id.clone(),
        action_type: action.action_type().to_owned(),
        payload_bytes: action_bytes,
        decision: final_decision.as_str().to_owned(),
        rule_id: final_rule_id.clone(),
        matched_rules: eval.matched_rules.clone(),
        reason: final_reason.clone(),
        llm_reason: final_llm_reason.clone(),
        rule_set_hash: hash.clone(),
        latency_us: evaluation_us,
        action_hash: action_hash.clone(),
        caps,
        expires_at,
        requested_by: "agent-token".to_owned(),
    };

    match store.append_decision(input.clone()) {
        Ok(_) => {}
        Err(e) => {
            if final_decision != hydra_core::Decision::Deny && e.to_string().contains("exceed") {
                let deny_input = DecisionAppend {
                    decision: "deny".to_owned(),
                    rule_id: "cap:racing".to_owned(),
                    reason: "Daily payment limit reached".to_owned(),
                    llm_reason: "Blocked by policy".to_owned(),
                    caps: Vec::new(),
                    expires_at: None,
                    ..input
                };
                store
                    .append_decision(deny_input)
                    .map_err(|e| server_err_to_response(ServerError::Store(e)))?;
                final_decision = hydra_core::Decision::Deny;
                final_rule_id = "cap:racing".to_owned();
                final_reason = "Daily payment limit reached".to_owned();
                final_llm_reason = "Blocked by policy".to_owned();
            } else {
                return Err(server_err_to_response(ServerError::Store(e)));
            }
        }
    }

    // Safe execution (§4.9/Phase 5): an `allow` decision executes
    // synchronously under the same single-writer lock hold, so the
    // intent->execute->result protocol is atomic w.r.t. other
    // writers. Execution faults fail closed: the decision is already
    // persisted, but no result commits on the error path and the run
    // stays `executing` for startup recovery to settle.
    if final_decision == hydra_core::Decision::Allow {
        let mut executor = state.executor.lock().await;
        executor
            .execute_run(&mut store, &run_id)
            .await
            .map_err(|e| server_err_to_response(ServerError::Execution(e)))?;
    }

    ok_response(
        final_decision,
        &final_rule_id,
        &eval.matched_rules,
        &final_reason,
        &final_llm_reason,
        Some(action_hash),
        &hash,
        evaluation_us,
        response_latency_us(),
        Some(run_id),
        Some(&trace_id),
        false,
    )
}

/// Lazy approval-expiry sweep (§4.9): if `run_id` is `pending_approval`
/// and `now > expires_at`, commit `approval_expired` + releases.
/// Returns `true` iff an expiry was committed. Caller holds the lock.
fn sweep_expired(store: &mut EventStore, run_id: &str) -> ApiResult<bool> {
    let rec = match store.state().runs.get(run_id) {
        Some(r) => r.clone(),
        None => return Ok(false),
    };
    if rec.state != hydra_core::RunState::PendingApproval {
        return Ok(false);
    }
    let events = store
        .read_all()
        .map_err(|e| server_err_to_response(ServerError::Store(e)))?;
    let Some(expires_at) = find_expiry(&events, run_id) else {
        return Ok(false);
    };
    let now = time_util::format_rfc3339(time_util::now());
    if now <= expires_at {
        return Ok(false);
    }
    hydra_store::append_approval(
        store,
        run_id,
        hydra_store::ApprovalOutcome::Expired,
        "daemon",
        None,
        "",
    )
    .map_err(|e| server_err_to_response(ServerError::Store(e)))?;
    Ok(true)
}

/// Full sweep (daemon tick): expire every overdue `pending_approval` run.
fn sweep_all(store: &mut EventStore) -> ApiResult<usize> {
    let pending: Vec<String> = store
        .state()
        .runs
        .iter()
        .filter(|(_, r)| r.state == hydra_core::RunState::PendingApproval)
        .map(|(id, _)| id.clone())
        .collect();
    let mut swept = 0;
    for id in pending {
        if sweep_expired(store, &id)? {
            swept += 1;
        }
    }
    Ok(swept)
}

/// `GET /v1/runs?state=&limit=` (admin only, Phase 8.1 §4.11 seam):
/// redacted run list for Telegram `/runs`. `state` filters to one
/// lifecycle state (invalid value -> 400); `limit` defaults to 50 and
/// is clamped to `1..=200`. Ordering: `pending_approval` runs first,
/// then most-recently-updated runs. Agent token -> 403.
async fn get_runs(
    State(state): State<Arc<DaemonState>>,
    headers: HeaderMap,
    Query(query): Query<RunsQuery>,
) -> ApiResult<Json<Value>> {
    require_role(&headers, &state.tokens, Role::Admin)?;
    let filter = match query.state.as_deref().filter(|s| !s.is_empty()) {
        Some(text) => Some(parse_run_state_filter(text).ok_or_else(|| {
            err_400(
                &format!(
                    "invalid `state` filter {text:?} (expected one of: \
                     denied, pending_approval, approved, executing, succeeded, \
                     failed, needs_reconciliation, dead_letter)"
                ),
                "invalid_state",
            )
        })?),
        None => None,
    };
    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let mut store = state.store.lock().await;
    // Lazy expiry sweep so the list never shows a stale pending run
    // (§4.9, same doctrine as `GET /v1/runs/{run_id}`).
    sweep_all(&mut store)?;
    let events = store
        .read_all()
        .map_err(|e| server_err_to_response(ServerError::Store(e)))?;
    let runs = store.state().runs.clone();
    // One pass over all events for every run (O(events + runs)). The
    // previous per-run rescan was O(runs x events) under the store
    // lock and stalled the daemon at scale (troubleshooting 2026-12-15).
    let facts = run_facts_all(&events);
    let mut summaries: Vec<RunSummary> = Vec::new();
    for (run_id, rec) in &runs {
        if let Some(want) = filter {
            if rec.state != want {
                continue;
            }
        }
        let empty = (None, None, None);
        let (created_at, updated_at, action_hash) = facts.get(run_id).unwrap_or(&empty);
        summaries.push(RunSummary {
            run_id: run_id.clone(),
            state: run_state_str(rec.state).to_owned(),
            attempt: rec.attempt,
            action_hash_prefix: action_hash
                .as_deref()
                .and_then(|h| h.get(..12).map(str::to_owned)),
            created_at: created_at.clone(),
            updated_at: updated_at.clone(),
        });
    }
    // Pending first, then most-recent first (`updated_at` is RFC
    // 3339 UTC second-precision, so lexicographic == chronological);
    // `run_id` breaks ties deterministically.
    summaries.sort_by(|a, b| {
        let rank = |s: &RunSummary| if s.state == "pending_approval" { 0 } else { 1 };
        rank(a)
            .cmp(&rank(b))
            .then_with(|| b.updated_at.cmp(&a.updated_at))
            .then_with(|| a.run_id.cmp(&b.run_id))
    });
    summaries.truncate(limit);
    Ok(Json(json!({ "runs": summaries })))
}

/// Parse a `GET /v1/runs?state=` filter value (§4.11). Mirrors the
/// store's `parse_run_state` spellings; kept local because the store
/// does not export its parser.
fn parse_run_state_filter(text: &str) -> Option<hydra_core::RunState> {
    use hydra_core::RunState;
    Some(match text {
        "denied" => RunState::Denied,
        "pending_approval" => RunState::PendingApproval,
        "approved" => RunState::Approved,
        "executing" => RunState::Executing,
        "succeeded" => RunState::Succeeded,
        "failed" => RunState::Failed,
        "needs_reconciliation" => RunState::NeedsReconciliation,
        "dead_letter" => RunState::DeadLetter,
        _ => return None,
    })
}

/// First/last event timestamps and the decision `action_hash` for
/// every run, projected from stored events in a **single pass**
/// (O(events)). Unparseable events and events without a `run_id`
/// are skipped — the stored chain is shape-validated at write time,
/// so this is belt-and-braces. Semantics match the former per-run
/// scan exactly: first-seen `ts` is `created_at`, last-seen is
/// `updated_at`, first `decision_recorded` `action_hash` wins.
/// Shared with the Telegram read-only projections (`telegram.rs`).
pub(crate) type RunFacts = (Option<String>, Option<String>, Option<String>);

pub(crate) fn run_facts_all(events: &[hydra_store::StoredEvent]) -> HashMap<String, RunFacts> {
    let mut facts: HashMap<String, RunFacts> = HashMap::new();
    for ev in events {
        let Ok(body) = hydra_store::parse_event_body(&ev.body) else {
            continue;
        };
        let Some(run_id) = body.run_id else {
            continue;
        };
        let entry = facts.entry(run_id).or_insert_with(|| (None, None, None));
        if entry.0.is_none() {
            entry.0 = Some(body.ts.clone());
        }
        entry.1 = Some(body.ts.clone());
        if body.kind == "decision_recorded" && entry.2.is_none() {
            entry.2 = body.action_hash.clone();
        }
    }
    facts
}

/// `GET /v1/runs/{run_id}` (agent or admin): current run state.
async fn get_run(
    State(state): State<Arc<DaemonState>>,
    headers: HeaderMap,
    AxumPath(run_id): AxumPath<String>,
) -> ApiResult<Json<RunResponse>> {
    require_role(&headers, &state.tokens, Role::Agent)?;
    let mut store = state.store.lock().await;
    // Lazy expiry sweep on read (§4.9).
    sweep_expired(&mut store, &run_id)?;
    let rec = store
        .state()
        .runs
        .get(&run_id)
        .cloned()
        .ok_or_else(|| err_404(&format!("run {run_id} not found")))?;
    let decision_note = decision_note_for_run(&store, &rec.run_id);
    Ok(Json(RunResponse {
        run_id: rec.run_id,
        state: run_state_str(rec.state).to_owned(),
        attempt: rec.attempt,
        // Phase C (decision 0009): surface the owner's rejection
        // note (sanitized + truncated) so the submitting agent
        // receives the guidance instead of a bare `denied`.
        decision_note,
    }))
}

/// The `decision_note` for `GET /v1/runs/{run_id}` (Phase C,
/// decision `0009`): the latest `approval_rejected.data.note` for
/// the run, sanitized + truncated to 500 chars, `None` when the run
/// was never rejected-with-a-note. The note is owner-authored
/// feedback intended for the agent; it is never payload data.
fn decision_note_for_run(store: &EventStore, run_id: &str) -> Option<String> {
    let events = store.read_all().ok()?;
    let mut note: Option<String> = None;
    for ev in &events {
        let Ok(body) = hydra_store::parse_event_body(&ev.body) else {
            continue;
        };
        if body.run_id.as_deref() == Some(run_id) && body.kind == "approval_rejected" {
            if let Some(raw) = body.data.get("note").and_then(Value::as_str) {
                let cleaned = telegram::sanitize(raw, 500);
                if !cleaned.is_empty() {
                    note = Some(cleaned);
                }
            }
        }
    }
    note
}

/// `POST /v1/runs/{run_id}/approval` (admin): approve or reject.
///
/// §4.12/§4.9: approve requires `{approve: true, action_hash}` matching
/// the stored decision's hash, else `409 {"error":"action_hash_mismatch"}`
/// with no state change. Reject (`approve: false`) carries no hash
/// (§4.12 has no `--hash` on reject) and releases the reservations.
/// Both require `pending_approval`. Agent token -> 403 (T12).
async fn post_approval(
    State(state): State<Arc<DaemonState>>,
    headers: HeaderMap,
    AxumPath(run_id): AxumPath<String>,
    Json(payload): Json<ApprovalRequest>,
) -> ApiResult<Json<ApprovalResponse>> {
    require_role(&headers, &state.tokens, Role::Admin)?;
    let mut store = state.store.lock().await;
    // HTTP admin actions record the legacy `admin` identity; the
    // Telegram control plane (Phase 8.2, §4.14) threads
    // `telegram:<chat_id>` through the same core below.
    apply_approval(
        &state,
        &mut store,
        &run_id,
        payload.approve,
        payload.action_hash.as_deref(),
        payload.note.as_deref(),
        "admin",
    )
    .await
    .map(Json)
}

/// Shared approval core (§4.11/§4.9/§4.14): the single implementation
/// behind both `POST /v1/runs/{run_id}/approval` (approver `"admin"`)
/// and the Telegram `/approve`/`/reject`/button paths (approver
/// `"telegram:<chat_id>"`). The caller holds the store lock and has
/// already authenticated (admin token for HTTP; owner-chat allowlist
/// for Telegram). Hash fence, lazy expiry sweep, grant-executes, and
/// workflow-parent resume live here exactly once — the button/chat
/// is advisory, this gate is authoritative (§4.14).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn apply_approval(
    state: &Arc<DaemonState>,
    store: &mut EventStore,
    run_id: &str,
    approve: bool,
    supplied_hash: Option<&str>,
    note: Option<&str>,
    approver: &str,
) -> ApiResult<ApprovalResponse> {
    // Lazy expiry sweep before acting (§4.9).
    sweep_expired(store, run_id)?;
    let rec = store
        .state()
        .runs
        .get(run_id)
        .cloned()
        .ok_or_else(|| err_404(&format!("run {run_id} not found")))?;
    if rec.state != hydra_core::RunState::PendingApproval {
        return Err(err_409(
            "run not in pending_approval",
            "illegal_state_transition",
        ));
    }
    // Hash fence (§4.12): approve carries the expected hash and it must
    // match the stored decision else 409 with no state change. Reject
    // has no `--hash` (§4.12) and releases the cap reservation (T13).
    let events = store
        .read_all()
        .map_err(|e| server_err_to_response(ServerError::Store(e)))?;
    let body = find_decision(&events, run_id)
        .ok_or_else(|| err_500("run without decision_recorded (internal inconsistency)"))?;
    let stored_hash = body.action_hash.clone().unwrap_or_default();
    if approve {
        match supplied_hash {
            Some(hash) if hash == stored_hash.as_str() => {}
            _ => {
                return Err(err_409(
                    "action_hash does not match the stored decision",
                    "action_hash_mismatch",
                ));
            }
        }
    }

    let outcome = if approve {
        hydra_store::ApprovalOutcome::Granted
    } else {
        hydra_store::ApprovalOutcome::Rejected
    };
    hydra_store::append_approval(store, run_id, outcome, approver, note, &stored_hash)
        .map_err(|e| server_err_to_response(ServerError::Store(e)))?;

    // Safe execution (§4.9): a granted approval resumes execution in
    // the same request (run is now `approved`; the executor commits
    // intent from there). Reject never executes.
    // Phase 7: workflow sub-runs (request_id `{run}-propose-{step}`)
    // resume their parent workflow instead — the runner's wait/execute
    // steps own the continuation; executing the sub-run directly here
    // would bypass the workflow's execute step idempotency key.
    let is_workflow_sub = store
        .state()
        .runs
        .get(run_id)
        .map(|r| r.request_id.contains("-propose-"))
        .unwrap_or(false);
    if approve {
        let mut executor = state.executor.lock().await;
        executor
            .execute_run(store, run_id)
            .await
            .map_err(|e| server_err_to_response(ServerError::Execution(e)))?;
    }
    if is_workflow_sub {
        resume_parent_workflow(state, store, run_id).await; // best effort; see fn
    }

    Ok(ApprovalResponse {
        status: if approve { "approved" } else { "rejected" }.to_owned(),
        run_id: run_id.to_owned(),
        action_hash: stored_hash,
    })
}

/// Resume a parent workflow after its sub-run approval decision
/// (§4.13): re-load the definition from the persisted path map and
/// re-run the runner (checkpoint replay makes completed steps no-op;
/// wait_approval now sees the granted/rejected sub-run). Fail-closed:
/// any fault leaves the workflow parked; the fault is logged, never
/// swallowed into a silent success.
async fn resume_parent_workflow(
    state: &Arc<DaemonState>,
    store: &mut EventStore,
    sub_run_id: &str,
) {
    // Parent run id = sub_run_id up to "-propose-".
    let Some(sep) = sub_run_id.find("-propose-") else {
        return;
    };
    let parent_id = &sub_run_id[..sep];
    let path = {
        let paths = state.workflow_paths.lock().await;
        paths.get(parent_id).cloned()
    };
    let Some(path) = path else {
        warn!("workflow resume: no persisted path for parent {parent_id}");
        return;
    };
    let definition = match hydra_policy::load_workflow_file(&path) {
        Ok(d) => d,
        Err(e) => {
            warn!("workflow resume: cannot re-load {path:?}: {e}");
            return;
        }
    };
    let fresh = match build_executor(&state.config, &state.data_dir) {
        Ok(f) => f,
        Err(e) => {
            warn!("workflow resume: cannot build executor: {e}");
            return;
        }
    };
    let mut runner = build_workflow_runner(state.clone(), parent_id, definition, path, fresh);
    match runner.run(store).await {
        Ok(outcome) => info!("workflow {parent_id} resumed: {outcome:?}"),
        Err(e) => warn!("workflow {parent_id} resume failed: {e}"),
    }
}

/// `POST /v1/runs/{run_id}/resolve` (admin): settle a
/// `needs_reconciliation` run (§4.9/§4.11). Body
/// `{outcome: "succeeded"|"failed", note}` — both required.
/// Agent token -> 403. Wrong state -> 409; unknown run -> 404.
async fn post_resolve(
    State(state): State<Arc<DaemonState>>,
    headers: HeaderMap,
    AxumPath(run_id): AxumPath<String>,
    Json(payload): Json<ResolveRequest>,
) -> ApiResult<Json<ResolveResponse>> {
    require_role(&headers, &state.tokens, Role::Admin)?;
    let mut store = state.store.lock().await;
    apply_resolve(&mut store, &run_id, &payload.outcome, &payload.note).map(Json)
}

/// Shared resolve core (§4.11/§4.9/§4.14): behind both
/// `POST /v1/runs/{run_id}/resolve` and Telegram `/resolve`. The
/// caller holds the store lock and has already authenticated. The
/// note is validated here (required, non-empty) and carried in the
/// daemon's structured log by the caller — §4.8's `run_state_changed`
/// shape has no note field and is unchanged (§4.14).
pub(crate) fn apply_resolve(
    store: &mut EventStore,
    run_id: &str,
    outcome: &str,
    note: &str,
) -> ApiResult<ResolveResponse> {
    if outcome != "succeeded" && outcome != "failed" {
        return Err(err_400(
            "`outcome` must be \"succeeded\" or \"failed\"",
            "invalid_outcome",
        ));
    }
    if note.trim().is_empty() {
        return Err(err_400("`note` is required", "invalid_body"));
    }
    let rec = store
        .state()
        .runs
        .get(run_id)
        .cloned()
        .ok_or_else(|| err_404(&format!("run {run_id} not found")))?;
    if rec.state != hydra_core::RunState::NeedsReconciliation {
        return Err(err_409(
            "run not in needs_reconciliation",
            "illegal_state_transition",
        ));
    }
    hydra_store::append_resolve(store, run_id, outcome, note)
        .map_err(|e| server_err_to_response(ServerError::Store(e)))?;
    Ok(ResolveResponse {
        status: "resolved".to_owned(),
        run_id: run_id.to_owned(),
        outcome: outcome.to_owned(),
    })
}

/// `GET /v1/events?after=` (admin): redacted event pages (§4.11).
async fn get_events(
    State(state): State<Arc<DaemonState>>,
    headers: HeaderMap,
    Query(query): Query<EventsQuery>,
) -> ApiResult<Response> {
    require_role(&headers, &state.tokens, Role::Admin)?;
    let Some(after_text) = query.after.as_deref().filter(|s| !s.is_empty()) else {
        return Err(err_400("`after` is required", "invalid_cursor"));
    };
    let after_seq: i64 = after_text
        .parse()
        .map_err(|_| err_400("`after` must be a non-negative integer", "invalid_cursor"))?;
    if after_seq < 0 {
        return Err(err_400("`after` must be non-negative", "invalid_cursor"));
    }
    let accept = headers
        .get("accept")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let wants_sse = accept.contains("text/event-stream");
    let limit = query.limit.min(1000);
    let store = state.store.lock().await;
    let all_events = store
        .read_all()
        .map_err(|e| server_err_to_response(ServerError::Store(e)))?;
    let filtered: Vec<_> = all_events
        .into_iter()
        .filter(|e| e.seq > after_seq)
        .collect();
    let page_events: Vec<_> = filtered.iter().take(limit).collect();
    let next_after = page_events.last().map_or(after_seq, |e| e.seq);
    let page: Vec<Value> = page_events
        .iter()
        .map(|e| {
            let mut obj = Map::new();
            if let Ok(body) = hydra_store::parse_event_body(&e.body) {
                obj.insert("seq".to_owned(), json!(e.seq));
                obj.insert("kind".to_owned(), json!(body.kind));
                obj.insert("run_id".to_owned(), json!(body.run_id));
                obj.insert("action_hash".to_owned(), json!(body.action_hash));
                obj.insert("ts".to_owned(), json!(body.ts));
            }
            Value::Object(obj)
        })
        .collect();
    if wants_sse {
        return Ok(sse_events_response(state.clone(), after_seq));
    }
    Ok(Json(json!({"events": page, "next_after": next_after})).into_response())
}

/// One redacted event frame (§4.11): `{seq, kind, run_id, action_hash,
/// ts}`. Payloads/secrets never appear (event bodies carry hashes only).
fn sse_frame(seq: i64, body_json: &str) -> String {
    let mut obj = Map::new();
    if let Ok(body) = hydra_store::parse_event_body(body_json) {
        obj.insert("seq".to_owned(), json!(seq));
        obj.insert("kind".to_owned(), json!(body.kind));
        obj.insert("run_id".to_owned(), json!(body.run_id));
        obj.insert("action_hash".to_owned(), json!(body.action_hash));
        obj.insert("ts".to_owned(), json!(body.ts));
    }
    format!("data: {}\n\n", Value::Object(obj))
}

/// `GET /v1/events` follow mode (§4.11): replay from `after`, then
/// follow live commits until disconnect. Polls the store lock every
/// 250 ms (the daemon's single-writer store has no subscription
/// channel; `hydra log -f` polls the same way). Frames are
/// `data: <redacted event json>\n\n`.
fn sse_events_response(state: Arc<DaemonState>, after_seq: i64) -> Response {
    type PollResult = Result<String, std::convert::Infallible>;
    let cursor = after_seq;
    let stream = futures_util::stream::unfold(
        (state, cursor),
        |state: (Arc<DaemonState>, i64)| async move {
            let (state, cursor) = state;
            loop {
                let next: Option<(i64, String)> = {
                    let store = state.store.lock().await;
                    match store.read_all() {
                        Ok(events) => events
                            .into_iter()
                            .find(|ev| ev.seq > cursor)
                            .map(|ev| (ev.seq, sse_frame(ev.seq, &ev.body))),
                        _ => None,
                    }
                };
                if let Some((seq, frame)) = next {
                    return Some((Ok(frame), (state, seq)));
                }
                tokio::time::sleep(std::time::Duration::from_millis(250)).await;
            }
        },
    );
    let body = Body::from_stream(stream.map(|item: PollResult| item));
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, HeaderValue::from_static("text/event-stream"))
        .header(CACHE_CONTROL, HeaderValue::from_static("no-cache"))
        .body(body)
        .unwrap_or_else(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": "failed to build SSE response"})),
            )
                .into_response()
        })
}

/// `POST /v1/chaos/kill` (admin, `--chaos` only): commit
/// `chaos_injected` then fault (§4.12, Phase 6.3). Panic mode faults
/// a detached `spawn_guard` worker and returns `200` — the guard
/// catches the panic, so the daemon survives (T18). Crash mode exits
/// the process after the commit, so no response can be sent.
async fn post_chaos_kill(
    State(state): State<Arc<DaemonState>>,
    headers: HeaderMap,
    Json(payload): Json<Value>,
) -> ApiResult<StatusCode> {
    require_role(&headers, &state.tokens, Role::Admin)?;
    if !state.chaos_enabled {
        return Err(err(
            StatusCode::NOT_FOUND,
            "not_found",
            "chaos is disabled (start with --chaos)",
        ));
    }
    let worker = payload
        .get("worker")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let mode = payload
        .get("mode")
        .and_then(Value::as_str)
        .unwrap_or("panic")
        .to_owned();
    if worker.is_empty() {
        return Err(err_400("`worker` is required", "invalid_body"));
    }
    if mode != "panic" && mode != "crash" {
        return Err(err_400("`mode` must be panic or crash", "invalid_body"));
    }
    {
        let mut store = state.store.lock().await;
        let mut data = Map::new();
        data.insert("mode".to_owned(), Value::String(mode.clone()));
        data.insert("worker".to_owned(), Value::String(worker.clone()));
        store
            .append(vec![hydra_store::NewEvent::new(
                "chaos_injected",
                None,
                data,
            )])
            .map_err(|e| server_err_to_response(ServerError::Store(e)))?;
    }
    match mode.as_str() {
        "panic" => {
            // Fault the named worker in a detached guarded task so the
            // panic is caught by spawn_guard (T18) and this handler can
            // still return 200; the daemon keeps serving (§4.12).
            let handle = hydra_runtime::spawn_guard(worker.clone(), async move {
                panic!("chaos kill injected panic for worker {worker}")
            });
            // Observe the caught panic (and log it) without blocking
            // the response on process exit — panic mode must not die.
            tokio::spawn(async move {
                match handle.await {
                    Ok(Err(e)) => warn!("chaos worker faulted as injected: {e}"),
                    Ok(Ok(())) => warn!("chaos worker completed without faulting"),
                    Err(e) => warn!("chaos worker task was cancelled/joined in error: {e}"),
                }
            });
            Ok(StatusCode::OK)
        }
        _ => std::process::exit(1),
    }
}

/// Loopback check for the §4.11 insecure-listen guard.
pub fn is_loopback(addr: &SocketAddr) -> bool {
    addr.ip().is_loopback()
}

/// Load the Ed25519 signing key from `<data_dir>/signing_key.json`,
/// cross-checking the recorded `public_key` (mirrors the CLI loader).
pub fn load_signing_key(data_dir: &Path) -> Result<SigningKey, ServerError> {
    #[derive(Deserialize)]
    struct SigningKeyFile {
        public_key: String,
        secret_key_hex: String,
    }
    let path = data_dir.join("signing_key.json");
    let raw = std::fs::read_to_string(&path).map_err(|e| {
        ServerError::Message(format!(
            "failed to read signing key {}: {e} (run `hydra init` first)",
            path.display()
        ))
    })?;
    let file: SigningKeyFile = serde_json::from_str(&raw).map_err(|e| {
        ServerError::Message(format!("signing key {} is malformed: {e}", path.display()))
    })?;
    let seed = decode_hex_32(&file.secret_key_hex).ok_or_else(|| {
        ServerError::Message(format!(
            "signing key {} has an invalid secret_key_hex (expected 64 hex chars)",
            path.display()
        ))
    })?;
    let signing = SigningKey::from_bytes(&seed)
        .map_err(|e| ServerError::Message(format!("invalid signing key seed: {e}")))?;
    let derived: String = signing
        .verifying_key()
        .to_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    if derived != file.public_key {
        return Err(ServerError::Message(format!(
            "signing key {} public_key does not match its seed; refusing to sign",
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

/// Build the connector registry from `hydra.yaml`: one runtime
/// connector per configured connector, keyed by action type (each
/// action maps to its connector name). Construction fails startup on
/// a missing webhook secret (§4.2 startup load) or an `llm` connector
/// referenced by an action (Phase 7 owns those).
fn build_executor(
    config: &HydraConfig,
    data_dir: &Path,
) -> Result<hydra_runtime::Executor, ServerError> {
    let ledger_dir = data_dir.join("ledger");
    let mut by_name: std::collections::HashMap<String, Arc<dyn hydra_runtime::Connector>> =
        std::collections::HashMap::new();
    for name in config.connector_names() {
        let cfg = config
            .connector(name)
            .expect("name came from connector_names");
        if matches!(cfg, hydra_policy::Connector::Llm { .. }) {
            continue; // llm connectors serve workflow steps, not actions (Phase 7)
        }
        let connector = hydra_runtime::build_connector(cfg, &ledger_dir)?;
        by_name.insert(name.clone(), Arc::from(connector));
    }
    let mut connectors: std::collections::HashMap<String, Arc<dyn hydra_runtime::Connector>> =
        std::collections::HashMap::new();
    let mut names: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    for action_type in config.action_types() {
        let action = config
            .registered_action(action_type)
            .expect("name came from action_types");
        let connector = by_name.get(&action.connector).cloned().ok_or_else(|| {
            ServerError::Message(format!(
                "action {action_type:?} references unknown connector {:?}",
                action.connector
            ))
        })?;
        connectors.insert(action_type.clone(), connector);
        names.insert(action_type.clone(), action.connector.clone());
    }
    Ok(hydra_runtime::Executor::new(
        connectors,
        names,
        hydra_runtime::ExecuteConfig::default(),
    ))
}

/// Build daemon state: load the full policy stack (T05 abort on any
/// failure), tokens, signing key, open the single-writer store, build
/// connectors (§4.2 — missing secrets abort startup), and run crash
/// recovery over orphaned intents (§4.9/Phase 5.3) before serving.
pub fn bootstrap(
    config: HydraConfig,
    chaos_enabled: bool,
) -> Result<Arc<DaemonState>, ServerError> {
    let agt = config.load_agt()?;
    let rules = config.load_rules()?;
    let data_dir = config.data_dir().to_path_buf();
    let head_path = config.head_path().to_path_buf();
    let signing = load_signing_key(&data_dir)?;
    let tokens = load_tokens(&data_dir)?;
    let mut store = EventStore::open(StoreOptions {
        db_path: data_dir.join("state.db"),
        head_path: head_path.clone(),
        lock_dir: data_dir.clone(),
        signing: signing.clone(),
    })?;
    let mut executor = build_executor(&config, &data_dir)?;
    let llm_adapters = build_llm_adapters(&config)?;
    // Crash recovery (§4.9): settle intents without results before
    // the daemon accepts traffic. Synchronous block_on with a fresh
    // runtime would nest awkwardly inside callers' runtimes, so run
    // it on a dedicated current-thread runtime.
    let recovered = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| ServerError::Message(format!("failed to build recovery runtime: {e}")))?
        .block_on(executor.recover_orphans(&mut store))
        .map_err(ServerError::Execution)?;
    if recovered > 0 {
        info!("crash recovery settled {recovered} orphaned intent(s)");
    }
    Ok(Arc::new(DaemonState {
        config,
        agt,
        rules,
        signing,
        data_dir,
        head_path,
        tokens,
        chaos_enabled,
        store: Mutex::new(store),
        executor: Mutex::new(executor),
        llm_adapters,
        workflow_paths: Mutex::new(std::collections::HashMap::new()),
    }))
}

/// Serve with a periodic expiry tick (§4.9 daemon sweep).
///
/// §4.11 insecure-listen guard: a non-loopback `addr` is refused
/// outright unless `allow_insecure_listen` is set (the CLI's
/// `--allow-insecure-listen`); a loud warning is printed either way.
pub async fn serve_with_tick(
    addr: SocketAddr,
    state: Arc<DaemonState>,
    sweep_interval: std::time::Duration,
    allow_insecure_listen: bool,
) -> Result<(), ServerError> {
    if !is_loopback(&addr) {
        warn!(
            "WARNING: hydra is binding to non-loopback {addr} over plaintext HTTP; \\
             bearer tokens will be exposed. Put hydra behind a TLS reverse proxy."
        );
        if !allow_insecure_listen {
            return Err(ServerError::Message(format!(
                "refusing to bind non-loopback {addr} over plaintext HTTP without \
                 --allow-insecure-listen"
            )));
        }
    }
    // Phase 8.1 (§4.14): spawn the Telegram poll loop when enabled
    // and resolvable. Fail-closed: any resolution error or missing
    // allowlist leaves Telegram disabled with a loud warning — the
    // HTTP daemon below is unaffected either way.
    let telegram_task = match telegram::poll_loop_config(&state) {
        Ok(Some(cfg)) => Some((
            tokio::spawn(telegram::run_poll_loop(state.clone(), cfg.clone())),
            tokio::spawn(telegram::run_alert_watcher(state.clone(), cfg)),
        )),
        Ok(None) => None,
        Err(e) => {
            warn!("telegram disabled: {e} (HTTP daemon unaffected)");
            None
        }
    };
    let app = router(state.clone());
    let tick_state = state.clone();
    let tick = tokio::spawn(async move {
        let mut interval = tokio::time::interval(sweep_interval);
        loop {
            interval.tick().await;
            let mut store = tick_state.store.lock().await;
            if let Err(e) = sweep_all(&mut store) {
                warn!("approval sweep failed: {e:?}");
            }
        }
    });
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(ServerError::Io)?;
    let actual = listener.local_addr().map_err(ServerError::Io)?;
    info!(
        "hydra daemon listening on {actual} (chaos={})",
        state.chaos_enabled
    );
    let result = axum::serve(listener, app).await.map_err(ServerError::Io);
    tick.abort();
    if let Some((poll_task, alert_task)) = telegram_task {
        poll_task.abort();
        alert_task.abort();
    }
    result
}

type ApiResult<T> = Result<T, (StatusCode, Json<Value>)>;

fn err(status: StatusCode, error: &str, message: &str) -> (StatusCode, Json<Value>) {
    (status, Json(json!({"error": error, "message": message})))
}

fn err_400(message: &str, error: &str) -> (StatusCode, Json<Value>) {
    err(StatusCode::BAD_REQUEST, error, message)
}

fn err_404(message: &str) -> (StatusCode, Json<Value>) {
    err(StatusCode::NOT_FOUND, "not_found", message)
}

fn err_409(message: &str, error: &str) -> (StatusCode, Json<Value>) {
    err(StatusCode::CONFLICT, error, message)
}

fn err_500(message: &str) -> (StatusCode, Json<Value>) {
    err(StatusCode::INTERNAL_SERVER_ERROR, "internal", message)
}

fn err_413() -> (StatusCode, Json<Value>) {
    err(
        StatusCode::PAYLOAD_TOO_LARGE,
        "payload_too_large",
        "payload exceeds 64 KB",
    )
}

fn server_err_to_response(e: ServerError) -> (StatusCode, Json<Value>) {
    let status = e.status_code();
    (status, Json(json!({"error": e.to_string()})))
}

/// Microseconds elapsed on `started`, saturating at `u64::MAX`
/// (unreachable in practice; keeps the closure total).
fn elapsed_us(started: std::time::Instant) -> u64 {
    u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX)
}

#[allow(clippy::too_many_arguments)]
fn ok_response(
    decision: hydra_core::Decision,
    rule_id: &str,
    matched_rules: &[String],
    reason: &str,
    llm_reason: &str,
    action_hash: Option<String>,
    rule_set_hash: &str,
    evaluation_latency_us: u64,
    response_latency_us: u64,
    run_id: Option<String>,
    trace_id: Option<&str>,
    dry_run: bool,
) -> ApiResult<Json<DecisionResponse>> {
    Ok(Json(DecisionResponse {
        decision: decision.as_str().to_owned(),
        rule_id: rule_id.to_owned(),
        matched_rules: matched_rules.to_vec(),
        reason: reason.to_owned(),
        llm_reason: llm_reason.to_owned(),
        action_hash,
        rule_set_hash: rule_set_hash.to_owned(),
        evaluation_latency_us,
        response_latency_us,
        trace_id: trace_id.map(str::to_owned),
        run_id,
        dry_run,
    }))
}

fn decision_from_stored(s: &str) -> hydra_core::Decision {
    match s {
        "allow" => hydra_core::Decision::Allow,
        "needs_approval" => hydra_core::Decision::NeedsApproval,
        _ => hydra_core::Decision::Deny,
    }
}

/// Find the `decision_recorded` body for `run_id` by scanning stored
/// events (same projection the CLI stateful path uses).
fn find_decision(
    events: &[hydra_store::StoredEvent],
    run_id: &str,
) -> Option<hydra_store::EventBody> {
    for ev in events {
        if let Ok(body) = hydra_store::parse_event_body(&ev.body) {
            if body.kind == "decision_recorded" && body.run_id.as_deref() == Some(run_id) {
                return Some(body);
            }
        }
    }
    None
}

/// Find the `approval_requested` body's `expires_at` for `run_id`, if any.
fn find_expiry(events: &[hydra_store::StoredEvent], run_id: &str) -> Option<String> {
    for ev in events {
        if let Ok(body) = hydra_store::parse_event_body(&ev.body) {
            if body.kind == "approval_requested" && body.run_id.as_deref() == Some(run_id) {
                return body
                    .data
                    .get("expires_at")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned);
            }
        }
    }
    None
}
