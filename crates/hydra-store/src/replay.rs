//! The §4.8 event model, strict body validation, and pure
//! deterministic replay (PRD §4.8/§5-3.3).
//!
//! `events` is the sole source of truth. [`ReplayState`] (runs +
//! reservations + the request-id index) is derived **only** from event
//! bodies plus the `payloads` table, with zero wall-clock/RNG/IO:
//! expiry and sweep outcomes are events, never recomputed here. The
//! same [`apply_event`] fold drives both live appends (after commit)
//! and startup replay, so the two paths cannot drift (T06).

use std::collections::HashMap;

use hydra_core::{RunState, SHA256_HEX_LEN};
use serde_json::{Map, Value};

use crate::time_util;

/// The current `schema_version` for every v1 event (§4.8).
pub const SCHEMA_VERSION: i64 = 1;

/// The exact, closed set of top-level event body fields (§4.8). A body
/// missing any of them, or carrying any other field, is invalid.
pub const BODY_FIELDS: [&str; 14] = [
    "schema_version",
    "seq",
    "ts",
    "prev_hash",
    "kind",
    "run_id",
    "step_id",
    "action_hash",
    "payload_hash",
    "rule_set_hash",
    "decision",
    "rule_id",
    "reason",
    "data",
];

/// Closed `data` field sets per kind (§4.8 "Event kinds and `data`
/// schemas (complete)"). Fields are listed alphabetically; replay and
/// validation compare against these exactly. `workflow_step_recorded
/// .token_usage` is the sole `data` field whose value is an object.
pub const DATA_FIELDS: &[(&str, &[&str])] = &[
    (
        "action_received",
        &["action_type", "payload_hash", "request_id"],
    ),
    ("approval_expired", &["expired_at"]),
    ("approval_granted", &["action_hash", "approver"]),
    ("approval_rejected", &["approver", "note"]),
    ("approval_requested", &["expires_at", "requested_by"]),
    ("chaos_injected", &["mode", "worker"]),
    (
        "decision_recorded",
        &[
            "decision",
            "latency_us",
            "llm_reason",
            "matched_rules",
            "reason",
            "rule_id",
            "rule_set_hash",
        ],
    ),
    (
        "intent_recorded",
        &["action_hash", "attempt", "idempotency_key"],
    ),
    ("reservation_committed", &["cap_id"]),
    (
        "reservation_held",
        &["amount", "cap_id", "currency", "limit", "window"],
    ),
    ("reservation_released", &["cap_id", "reason"]),
    (
        "result_recorded",
        &["attempt", "detail", "idempotency_key", "outcome"],
    ),
    ("run_state_changed", &["from_state", "to_state"]),
    (
        "worker_failed",
        &["attempt", "error", "failure_count_60s", "worker"],
    ),
    (
        "workflow_step_recorded",
        &["output_hash", "step_id", "step_type", "token_usage"],
    ),
];

/// The exact top-level field set expected on `data` for `kind`, if the
/// kind is known.
#[must_use]
pub fn data_fields_for(kind: &str) -> Option<&'static [&'static str]> {
    DATA_FIELDS
        .iter()
        .find(|(name, _)| *name == kind)
        .map(|(_, fields)| *fields)
}

/// Whether `kind` is one of the closed v1 event kinds (§4.8).
#[must_use]
/// A validated, parsed event body. Constructed only by
/// [`parse_event_body`]; every field has passed the strict §4.8 shape
/// checks (exact field sets, types, timestamp format, hash shapes).
#[derive(Debug, Clone, PartialEq)]
pub struct EventBody {
    /// Always [`SCHEMA_VERSION`] in v1.
    pub schema_version: i64,
    /// Monotonically increasing, starting at 1 (assigned by the writer).
    pub seq: i64,
    /// RFC 3339 UTC timestamp, second precision.
    pub ts: String,
    /// Previous event's hash; `null` only for the genesis event.
    pub prev_hash: Option<String>,
    /// One of the closed v1 kinds.
    pub kind: String,
    /// Owning run; `null` for run-less events.
    pub run_id: Option<String>,
    /// Workflow step; `null` for non-workflow runs.
    pub step_id: Option<String>,
    /// `lowercase_hex(SHA-256(JCS({type, params})))` for action runs.
    pub action_hash: Option<String>,
    /// Equals `action_hash` for action payloads; `null` when the event
    /// carries no payload.
    pub payload_hash: Option<String>,
    /// Policy-set hash at decision time.
    pub rule_set_hash: Option<String>,
    /// `allow` / `deny` / `needs_approval` on `decision_recorded`.
    pub decision: Option<String>,
    /// Decisive rule id (incl. synthetic `agt`/`default`/`rule_error`/
    /// `cap:<id>` ids).
    pub rule_id: Option<String>,
    /// Sanitized operator-facing reason.
    pub reason: Option<String>,
    /// Kind-specific payload (exact field sets validated above).
    pub data: Map<String, Value>,
}

impl EventBody {
    /// Serialize back to the canonical body `Value` in the exact §4.8
    /// field set. Key order is irrelevant to JCS (it sorts), but the
    /// *value* must be identical: [`parse_event_body`] round-trips.
    #[must_use]
    pub fn to_value(&self) -> Value {
        let mut map = Map::new();
        map.insert(
            "schema_version".to_owned(),
            Value::Number(self.schema_version.into()),
        );
        map.insert("seq".to_owned(), Value::Number(self.seq.into()));
        map.insert("ts".to_owned(), Value::String(self.ts.clone()));
        map.insert(
            "prev_hash".to_owned(),
            self.prev_hash.clone().map_or(Value::Null, Value::String),
        );
        map.insert("kind".to_owned(), Value::String(self.kind.clone()));
        map.insert(
            "run_id".to_owned(),
            self.run_id.clone().map_or(Value::Null, Value::String),
        );
        map.insert(
            "step_id".to_owned(),
            self.step_id.clone().map_or(Value::Null, Value::String),
        );
        map.insert(
            "action_hash".to_owned(),
            self.action_hash.clone().map_or(Value::Null, Value::String),
        );
        map.insert(
            "payload_hash".to_owned(),
            self.payload_hash.clone().map_or(Value::Null, Value::String),
        );
        map.insert(
            "rule_set_hash".to_owned(),
            self.rule_set_hash
                .clone()
                .map_or(Value::Null, Value::String),
        );
        map.insert(
            "decision".to_owned(),
            self.decision.clone().map_or(Value::Null, Value::String),
        );
        map.insert(
            "rule_id".to_owned(),
            self.rule_id.clone().map_or(Value::Null, Value::String),
        );
        map.insert(
            "reason".to_owned(),
            self.reason.clone().map_or(Value::Null, Value::String),
        );
        map.insert("data".to_owned(), Value::Object(self.data.clone()));
        Value::Object(map)
    }
}

fn is_hex64(text: &str) -> bool {
    text.len() == SHA256_HEX_LEN
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn opt_string(map: &Map<String, Value>, field: &str) -> Result<Option<String>, String> {
    match map.get(field) {
        Some(Value::Null) | None => Ok(None),
        Some(Value::String(text)) => Ok(Some(text.clone())),
        Some(_) => Err(format!("field {field:?} must be a string or null")),
    }
}

fn req_string(map: &Map<String, Value>, field: &str) -> Result<String, String> {
    match map.get(field) {
        Some(Value::String(text)) => Ok(text.clone()),
        Some(_) => Err(format!("field {field:?} must be a string")),
        None => Err(format!("missing field {field:?}")),
    }
}

fn opt_hex64(map: &Map<String, Value>, field: &str) -> Result<Option<String>, String> {
    match opt_string(map, field)? {
        None => Ok(None),
        Some(text) if is_hex64(&text) => Ok(Some(text)),
        Some(text) => Err(format!(
            "field {field:?} must be 64 lowercase hex chars, got {text:?}"
        )),
    }
}

pub fn is_known_kind(kind: &str) -> bool {
    data_fields_for(kind).is_some()
}

fn validate_decision_value(decision: &str) -> Result<(), String> {
    match decision {
        "allow" | "deny" | "needs_approval" => Ok(()),
        other => Err(format!(
            "decision must be allow/deny/needs_approval, got {other:?}"
        )),
    }
}

fn validate_data_fields(
    kind: &str,
    expected: &[&str],
    data: &Map<String, Value>,
) -> Result<(), String> {
    for key in data.keys() {
        if !expected.contains(&key.as_str()) {
            return Err(format!("data for kind {kind:?} has unknown field {key:?}"));
        }
    }
    for field in expected {
        let present = data.contains_key(*field);
        let optional = kind == "approval_rejected" && *field == "note";
        if !optional && !present {
            return Err(format!("data for kind {kind:?} is missing field {field:?}"));
        }
        if present {
            validate_data_value(kind, field, &data[*field])?;
        }
    }
    match kind {
        "decision_recorded" => {
            validate_decision_value(&data_string(data, "decision")?)?;
        }
        "reservation_released" => {
            let reason = data_string(data, "reason")?;
            if !matches!(reason.as_str(), "rejected" | "expired" | "execution_failed") {
                return Err(format!(
                    "reservation_released.reason must be rejected/expired/execution_failed, got {reason:?}"
                ));
            }
        }
        "result_recorded" => {
            let outcome = data_string(data, "outcome")?;
            if !matches!(outcome.as_str(), "succeeded" | "failed" | "unknown") {
                return Err(format!(
                    "result_recorded.outcome must be succeeded/failed/unknown, got {outcome:?}"
                ));
            }
        }
        "chaos_injected" => {
            let mode = data_string(data, "mode")?;
            if !matches!(mode.as_str(), "panic" | "crash") {
                return Err(format!(
                    "chaos_injected.mode must be panic/crash, got {mode:?}"
                ));
            }
        }
        _ => {}
    }
    Ok(())
}

fn validate_data_value(kind: &str, field: &str, value: &Value) -> Result<(), String> {
    let where_ = format!("data.{field} (kind {kind:?})");
    if kind == "workflow_step_recorded" && field == "token_usage" {
        if !value.is_object() {
            return Err(format!("{where_} must be an object"));
        }
        return Ok(());
    }
    if kind == "approval_rejected" && field == "note" {
        return match value {
            Value::Null | Value::String(_) => Ok(()),
            _ => Err(format!("{where_} must be a string or null")),
        };
    }
    if kind == "decision_recorded" && field == "matched_rules" {
        let Value::Array(items) = value else {
            return Err(format!("{where_} must be an array of strings"));
        };
        for item in items {
            if !item.is_string() {
                return Err(format!("{where_} must be an array of strings"));
            }
        }
        return Ok(());
    }
    if matches!(
        (kind, field),
        ("reservation_held", "amount")
            | ("reservation_held", "limit")
            | ("intent_recorded", "attempt")
            | ("result_recorded", "attempt")
            | ("worker_failed", "attempt")
            | ("worker_failed", "failure_count_60s")
            | ("decision_recorded", "latency_us")
    ) {
        return match value.as_u64() {
            Some(_) => Ok(()),
            None => Err(format!("{where_} must be a non-negative integer")),
        };
    }
    if matches!(
        (kind, field),
        ("action_received", "payload_hash")
            | ("decision_recorded", "rule_set_hash")
            | ("approval_granted", "action_hash")
            | ("intent_recorded", "action_hash")
            | ("workflow_step_recorded", "output_hash")
    ) {
        return match value {
            Value::String(text) if is_hex64(text) => Ok(()),
            Value::String(text) => Err(format!(
                "{where_} must be 64 lowercase hex chars, got {text:?}"
            )),
            _ => Err(format!("{where_} must be a string")),
        };
    }
    match value {
        Value::String(_) => Ok(()),
        _ => Err(format!("{where_} must be a string")),
    }
}

/// Read a required string field from `data`.
pub fn data_string(data: &Map<String, Value>, field: &str) -> Result<String, String> {
    match data.get(field) {
        Some(Value::String(text)) => Ok(text.clone()),
        Some(_) => Err(format!("data.{field} must be a string")),
        None => Err(format!("missing data.{field}")),
    }
}

/// Read a required non-negative integer field from `data`.
pub fn data_u64(data: &Map<String, Value>, field: &str) -> Result<u64, String> {
    match data.get(field).and_then(Value::as_u64) {
        Some(value) => Ok(value),
        None => Err(format!("data.{field} must be a non-negative integer")),
    }
}

/// Strictly validate and parse a stored event body JSON string (§4.8).
///
/// Checks, all fail-closed:
/// - the body is a JSON object with **exactly** [`BODY_FIELDS`];
/// - `schema_version == 1`, integer `seq >= 1`;
/// - `ts` parses as RFC 3339;
/// - `prev_hash`/`action_hash`/`payload_hash`/`rule_set_hash` are
///   `null` or 64 lowercase hex chars; genesis (`seq 1`) has `null`
///   `prev_hash`, every later event a non-`null` one;
/// - `kind` is a known v1 kind and `data` matches its exact field set
///   with the right types (only `approval_rejected.note` may be
///   `null`/absent);
/// - enum fields (`decision`, release `reason`, result `outcome`,
///   chaos `mode`) carry their §4.8 values;
/// - `run_id` is required (non-`null`) for every kind except
///   `chaos_injected`;
/// - top-level mirror fields (`decision`, `rule_id`, `reason`,
///   `rule_set_hash`, `payload_hash`, `action_hash`) agree with their
///   `data` counterparts where the kind defines them.
///
/// # Errors
/// Returns a human-readable string describing the first violation.
pub fn parse_event_body(raw: &str) -> Result<EventBody, String> {
    let value: Value =
        serde_json::from_str(raw).map_err(|e| format!("event body is not valid JSON: {e}"))?;
    let Value::Object(map) = &value else {
        return Err("event body must be a JSON object".to_owned());
    };
    for key in map.keys() {
        if !BODY_FIELDS.contains(&key.as_str()) {
            return Err(format!("unknown event body field {key:?}"));
        }
    }
    for field in BODY_FIELDS {
        if !map.contains_key(field) {
            return Err(format!("missing event body field {field:?}"));
        }
    }
    let schema_version = match map.get("schema_version") {
        Some(Value::Number(n)) => n
            .as_i64()
            .ok_or_else(|| "field \"schema_version\" must be an integer".to_owned())?,
        _ => return Err("field \"schema_version\" must be an integer".to_owned()),
    };
    if schema_version != SCHEMA_VERSION {
        return Err(format!(
            "unsupported schema_version {schema_version} (expected {SCHEMA_VERSION})"
        ));
    }
    let seq = match map.get("seq") {
        Some(Value::Number(n)) => n
            .as_i64()
            .ok_or_else(|| "field \"seq\" must be an integer".to_owned())?,
        _ => return Err("field \"seq\" must be an integer".to_owned()),
    };
    if seq < 1 {
        return Err(format!("field \"seq\" must be >= 1, got {seq}"));
    }
    let ts = req_string(map, "ts")?;
    time_util::parse_rfc3339(&ts).map_err(|e| format!("field \"ts\" is not RFC 3339: {e}"))?;
    let prev_hash = opt_hex64(map, "prev_hash")?;
    if seq == 1 && prev_hash.is_some() {
        return Err("genesis event (seq 1) must have null prev_hash".to_owned());
    }
    if seq > 1 && prev_hash.is_none() {
        return Err(format!("event seq {seq} must have a non-null prev_hash"));
    }
    let kind = req_string(map, "kind")?;
    let expected_data =
        data_fields_for(&kind).ok_or_else(|| format!("unknown event kind {kind:?}"))?;
    let data = match map.get("data") {
        Some(Value::Object(data)) => data.clone(),
        _ => return Err("field \"data\" must be an object".to_owned()),
    };
    validate_data_fields(&kind, expected_data, &data)?;
    let run_id = opt_string(map, "run_id")?;
    if kind != "chaos_injected" && run_id.is_none() {
        return Err(format!("event kind {kind:?} must carry a run_id"));
    }
    let step_id = opt_string(map, "step_id")?;
    let action_hash = opt_hex64(map, "action_hash")?;
    let payload_hash = opt_hex64(map, "payload_hash")?;
    let rule_set_hash = opt_hex64(map, "rule_set_hash")?;
    let decision = opt_string(map, "decision")?;
    if let Some(decision) = &decision {
        validate_decision_value(decision)?;
    }
    let rule_id = opt_string(map, "rule_id")?;
    let reason = opt_string(map, "reason")?;
    check_mirrors(
        &kind,
        &data,
        &Mirrors {
            action_hash: &action_hash,
            payload_hash: &payload_hash,
            rule_set_hash: &rule_set_hash,
            decision: &decision,
            rule_id: &rule_id,
            reason: &reason,
        },
    )?;
    Ok(EventBody {
        schema_version,
        seq,
        ts,
        prev_hash,
        kind,
        run_id,
        step_id,
        action_hash,
        payload_hash,
        rule_set_hash,
        decision,
        rule_id,
        reason,
        data,
    })
}

/// Top-level mirror fields of a parsed event body, grouped to keep
/// [`check_mirrors`] under the argument limit.
struct Mirrors<'a> {
    action_hash: &'a Option<String>,
    payload_hash: &'a Option<String>,
    rule_set_hash: &'a Option<String>,
    decision: &'a Option<String>,
    rule_id: &'a Option<String>,
    reason: &'a Option<String>,
}

fn check_mirrors(
    kind: &str,
    data: &Map<String, Value>,
    mirrors: &Mirrors<'_>,
) -> Result<(), String> {
    let Mirrors {
        action_hash,
        payload_hash,
        rule_set_hash,
        decision,
        rule_id,
        reason,
    } = mirrors;
    fn mirror(
        kind: &str,
        top: &Option<String>,
        data: &Map<String, Value>,
        field: &str,
    ) -> Result<(), String> {
        let inner = data_string(data, field)?;
        match top {
            Some(top) if top == &inner => Ok(()),
            Some(top) => Err(format!(
                "top-level {field} {top:?} does not match data.{field} {inner:?} (kind {kind:?})"
            )),
            None => Err(format!(
                "{kind} must carry a top-level {field} matching data.{field}"
            )),
        }
    }
    match kind {
        "decision_recorded" => {
            mirror(kind, decision, data, "decision")?;
            mirror(kind, rule_id, data, "rule_id")?;
            mirror(kind, reason, data, "reason")?;
            mirror(kind, rule_set_hash, data, "rule_set_hash")
        }
        "action_received" => mirror(kind, payload_hash, data, "payload_hash"),
        "workflow_step_recorded" => mirror(kind, payload_hash, data, "output_hash"),
        "approval_granted" | "intent_recorded" => mirror(kind, action_hash, data, "action_hash"),
        _ => Ok(()),
    }
}

/// Reservation lifecycle state (PRD §4.7), serialized exactly as the
/// `reservations.state` column values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReservationState {
    /// Counted against the rolling window (§4.7).
    Held,
    /// Execution succeeded; amount stays in the window (§4.9).
    Committed,
    /// Released (rejected/expired/confirmed-failure); stops counting.
    Released,
}

impl ReservationState {
    /// The `reservations.state` / event-log wire value.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Held => "held",
            Self::Committed => "committed",
            Self::Released => "released",
        }
    }

    /// Parse a stored state value.
    pub fn parse(text: &str) -> Result<Self, String> {
        match text {
            "held" => Ok(Self::Held),
            "committed" => Ok(Self::Committed),
            "released" => Ok(Self::Released),
            other => Err(format!("unknown reservation state {other:?}")),
        }
    }
}

/// One run's derived state (the `runs` table row content).
#[derive(Debug, Clone, PartialEq)]
pub struct RunRecord {
    /// Owning run id (caller-supplied `request_id` in v1).
    pub run_id: String,
    /// Caller-supplied idempotency key (`request_id`).
    pub request_id: String,
    /// Current §4.9 lifecycle state.
    pub state: RunState,
    /// Current execution attempt (0 before the first intent).
    pub attempt: i64,
    /// Whether `decision_recorded` has been folded (exactly-once guard).
    pub decided: bool,
}

/// One cap reservation's derived state (the `reservations` table row
/// content).
#[derive(Debug, Clone, PartialEq)]
pub struct ReservationRecord {
    /// Owning run.
    pub run_id: String,
    /// Cap id (§4.4).
    pub cap_id: String,
    /// Amount in minor units, as held.
    pub amount: i64,
    /// Currency scope (`""` when the event carried none).
    pub currency: String,
    /// RFC 3339 UTC hold timestamp (the `reservation_held` event `ts`).
    pub ts: String,
    /// Current lifecycle state.
    pub state: ReservationState,
}

/// The full derived state after replaying a prefix of the log: the
/// in-memory twin of the `runs`/`reservations` tables plus the
/// `request_id → run_id` index (which the `runs` table's `UNIQUE`
/// column also encodes).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ReplayState {
    /// `run_id → run record`.
    pub runs: HashMap<String, RunRecord>,
    /// `(run_id, cap_id) → reservation record`.
    pub reservations: HashMap<(String, String), ReservationRecord>,
    /// `request_id → run_id` (idempotency index, §4.1/T11).
    pub by_request_id: HashMap<String, String>,
}

/// Errors from [`apply_event`] — replay/append state-transition faults.
/// Every error is fail-closed: the event is rejected, never skipped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplayError {
    /// The event references a run that does not exist.
    UnknownRun { run_id: String },
    /// The event's kind has no defined transition from the run's
    /// current state (or a state mismatch is detected).
    IllegalTransition {
        kind: String,
        run_id: String,
        from: String,
    },
    /// `action_received` for a `request_id` already attached to a
    /// different run (idempotency conflict surface, T11).
    DuplicateRequestId { request_id: String, run_id: String },
    /// A uniqueness-violating duplicate (second `action_received` for
    /// the same run, second decision, double release, …).
    DuplicateEvent { kind: String, run_id: String },
    /// A reservation transition references a `(run_id, cap_id)` that
    /// was never held.
    UnknownReservation { run_id: String, cap_id: String },
}

impl std::fmt::Display for ReplayError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownRun { run_id } => {
                write!(f, "event references unknown run {run_id:?}")
            }
            Self::IllegalTransition { kind, run_id, from } => write!(
                f,
                "illegal transition: {kind:?} on run {run_id:?} in state {from:?}"
            ),
            Self::DuplicateRequestId { request_id, run_id } => write!(
                f,
                "request_id {request_id:?} is already attached to run {run_id:?}"
            ),
            Self::DuplicateEvent { kind, run_id } => {
                write!(f, "duplicate {kind:?} event for run {run_id:?}")
            }
            Self::UnknownReservation { run_id, cap_id } => write!(
                f,
                "event references unknown reservation (run {run_id:?}, cap {cap_id:?})"
            ),
        }
    }
}

impl std::error::Error for ReplayError {}

/// Wire spelling of a run state (matches `RunState`'s serde
/// snake_case serialization and the `runs.state` column).
#[must_use]
pub fn run_state_str(state: RunState) -> &'static str {
    match state {
        RunState::Denied => "denied",
        RunState::PendingApproval => "pending_approval",
        RunState::Approved => "approved",
        RunState::Executing => "executing",
        RunState::Succeeded => "succeeded",
        RunState::Failed => "failed",
        RunState::NeedsReconciliation => "needs_reconciliation",
        RunState::DeadLetter => "dead_letter",
    }
}

fn parse_run_state(text: &str) -> Option<RunState> {
    match text {
        "denied" => Some(RunState::Denied),
        "pending_approval" => Some(RunState::PendingApproval),
        "approved" => Some(RunState::Approved),
        "executing" => Some(RunState::Executing),
        "succeeded" => Some(RunState::Succeeded),
        "failed" => Some(RunState::Failed),
        "needs_reconciliation" => Some(RunState::NeedsReconciliation),
        "dead_letter" => Some(RunState::DeadLetter),
        _ => None,
    }
}

/// Fold one validated event into `state` — the single source of truth
/// for the §4.9 transition table, used identically by live appends and
/// by startup replay. Pure: no clock, no RNG, no IO (§4.8).
///
/// Transition rules (fail-closed; anything unlisted is rejected):
/// - `action_received` creates the run in the `executing` *placeholder*
///   (overwritten by the immediately following `decision_recorded` in
///   every valid append sequence) and binds `request_id → run_id`. A
///   second one for the same run, or a `request_id` bound to a
///   different run, is an error.
/// - `decision_recorded` fires exactly once per run (`decided` guard)
///   and moves `(new)` → `denied` / `pending_approval` / `executing`.
/// - `reservation_held` requires a decided run and an unseen
///   `(run, cap)` pair; state unchanged.
/// - `approval_requested` requires `pending_approval`; state unchanged.
/// - `approval_granted`: `pending_approval` → `approved` (reservation
///   stays `held`). `approval_rejected`: `pending_approval` →
///   `denied`, releases held reservations. `approval_expired`:
///   `pending_approval` → `failed`, releases held reservations.
/// - `intent_recorded`: `approved`/`executing` → `executing`; the
///   recorded `attempt` must be exactly `previous + 1`.
/// - `result_recorded`: `executing` only; `succeeded` → `succeeded`,
///   `failed` → `failed`, `unknown` → `needs_reconciliation`.
/// - `reservation_committed` / `reservation_released`: the reservation
///   must exist and be `held` → `committed` / `released`.
/// - `run_state_changed`: applies `data.to_state`; `data.from_state`
///   must equal the folded state and the target must differ.
/// - `workflow_step_recorded` / `worker_failed` / `chaos_injected`:
///   recorded, but do not move run state (supervision moves are
///   Phase 6 events; the eventual `run_state_changed` carries them).
///
/// # Errors
/// Returns [`ReplayError`] on any illegal/duplicate transition.
pub fn apply_event(state: &mut ReplayState, event: &EventBody) -> Result<(), ReplayError> {
    let kind = event.kind.as_str();
    if kind == "chaos_injected" {
        return Ok(());
    }
    if kind == "action_received" {
        let run_id = event
            .run_id
            .clone()
            .expect("validated: action_received carries a run_id");
        if state.runs.contains_key(&run_id) {
            return Err(ReplayError::DuplicateEvent {
                kind: kind.to_owned(),
                run_id,
            });
        }
        let request_id =
            data_string(&event.data, "request_id").map_err(|_| ReplayError::DuplicateEvent {
                kind: kind.to_owned(),
                run_id: run_id.clone(),
            })?;
        if let Some(existing) = state.by_request_id.get(&request_id) {
            if existing != &run_id {
                return Err(ReplayError::DuplicateRequestId { request_id, run_id });
            }
        }
        state
            .by_request_id
            .insert(request_id.clone(), run_id.clone());
        state.runs.insert(
            run_id.clone(),
            RunRecord {
                run_id,
                request_id,
                // Creation placeholder; the same append's
                // decision_recorded overwrites it before any row is
                // persisted. A log ending exactly here (crash between
                // the two events of one append) replays to this
                // placeholder — the writer's pair-canonical sequences
                // make that unreachable for committed appends.
                state: RunState::Executing,
                attempt: 0,
                decided: false,
            },
        );
        return Ok(());
    }
    apply_run_event(state, event)
}

fn apply_run_event(state: &mut ReplayState, event: &EventBody) -> Result<(), ReplayError> {
    let kind = event.kind.as_str();
    let run_id = event
        .run_id
        .clone()
        .ok_or_else(|| ReplayError::UnknownRun {
            run_id: "<none>".to_owned(),
        })?;
    let from = state
        .runs
        .get(&run_id)
        .ok_or_else(|| ReplayError::UnknownRun {
            run_id: run_id.clone(),
        })?
        .state;
    let illegal = |from: RunState| ReplayError::IllegalTransition {
        kind: kind.to_owned(),
        run_id: run_id.clone(),
        from: run_state_str(from).to_owned(),
    };
    let bad_data = |from: RunState| illegal(from);

    let run = state
        .runs
        .get_mut(&run_id)
        .expect("existence checked above");

    match kind {
        "decision_recorded" => {
            if run.decided {
                return Err(ReplayError::DuplicateEvent {
                    kind: kind.to_owned(),
                    run_id,
                });
            }
            let decision = data_string(&event.data, "decision").map_err(|_| bad_data(from))?;
            run.state = match decision.as_str() {
                "deny" => RunState::Denied,
                "needs_approval" => RunState::PendingApproval,
                "allow" => RunState::Executing,
                _ => return Err(bad_data(from)),
            };
            run.decided = true;
            Ok(())
        }
        "reservation_held" => {
            if !run.decided {
                return Err(illegal(from));
            }
            let cap_id = data_string(&event.data, "cap_id").map_err(|_| bad_data(from))?;
            let key = (run_id.clone(), cap_id.clone());
            if state.reservations.contains_key(&key) {
                return Err(ReplayError::DuplicateEvent {
                    kind: kind.to_owned(),
                    run_id,
                });
            }
            let amount = data_u64(&event.data, "amount").map_err(|_| bad_data(from))?;
            let amount = i64::try_from(amount).map_err(|_| bad_data(from))?;
            let currency = data_string(&event.data, "currency").map_err(|_| bad_data(from))?;
            state.reservations.insert(
                key,
                ReservationRecord {
                    run_id: run_id.clone(),
                    cap_id,
                    amount,
                    currency,
                    ts: event.ts.clone(),
                    state: ReservationState::Held,
                },
            );
            Ok(())
        }
        "reservation_committed" | "reservation_released" => {
            let cap_id = data_string(&event.data, "cap_id").map_err(|_| bad_data(from))?;
            let key = (run_id.clone(), cap_id.clone());
            let record = state.reservations.get_mut(&key).ok_or_else(|| {
                ReplayError::UnknownReservation {
                    run_id: run_id.clone(),
                    cap_id: cap_id.clone(),
                }
            })?;
            if record.state != ReservationState::Held {
                return Err(ReplayError::DuplicateEvent {
                    kind: kind.to_owned(),
                    run_id,
                });
            }
            record.state = if kind == "reservation_committed" {
                ReservationState::Committed
            } else {
                ReservationState::Released
            };
            Ok(())
        }
        "approval_requested" => {
            if from != RunState::PendingApproval {
                return Err(illegal(from));
            }
            Ok(())
        }
        "approval_granted" => {
            if from != RunState::PendingApproval {
                return Err(illegal(from));
            }
            run.state = RunState::Approved;
            Ok(())
        }
        "approval_rejected" => {
            if from != RunState::PendingApproval {
                return Err(illegal(from));
            }
            run.state = RunState::Denied;
            // Reservation release is carried *only* by the explicit
            // following `reservation_released` events (the writer emits
            // them in the same transaction) — never inferred here, so
            // the fold stays single-entry-point per transition.
            Ok(())
        }
        "approval_expired" => {
            if from != RunState::PendingApproval {
                return Err(illegal(from));
            }
            run.state = RunState::Failed;
            Ok(())
        }
        "intent_recorded" => {
            if !matches!(from, RunState::Approved | RunState::Executing) {
                return Err(illegal(from));
            }
            let attempt = data_u64(&event.data, "attempt").map_err(|_| bad_data(from))?;
            let attempt = i64::try_from(attempt).map_err(|_| bad_data(from))?;
            if attempt != run.attempt + 1 {
                return Err(illegal(from));
            }
            run.attempt = attempt;
            run.state = RunState::Executing;
            Ok(())
        }
        "result_recorded" => {
            if from != RunState::Executing {
                return Err(illegal(from));
            }
            let outcome = data_string(&event.data, "outcome").map_err(|_| bad_data(from))?;
            run.state = match outcome.as_str() {
                "succeeded" => RunState::Succeeded,
                "failed" => RunState::Failed,
                "unknown" => RunState::NeedsReconciliation,
                _ => return Err(bad_data(from)),
            };
            Ok(())
        }
        "run_state_changed" => {
            let to_state = data_string(&event.data, "to_state").map_err(|_| bad_data(from))?;
            let from_data = data_string(&event.data, "from_state").map_err(|_| bad_data(from))?;
            if from_data != run_state_str(from) {
                return Err(illegal(from));
            }
            let parsed = parse_run_state(&to_state).ok_or_else(|| illegal(from))?;
            if parsed == from {
                return Err(illegal(from));
            }
            run.state = parsed;
            Ok(())
        }
        "workflow_step_recorded" | "worker_failed" => Ok(()),
        other => Err(ReplayError::IllegalTransition {
            kind: other.to_owned(),
            run_id,
            from: run_state_str(from).to_owned(),
        }),
    }
}
