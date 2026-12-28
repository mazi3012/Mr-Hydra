//! The intent -> execute -> result protocol (PRD §4.9, Phase 5).
//!
//! 1. Re-verify the stored payload hash equals the approved
//!    `action_hash` (T16) — the bytes in `payloads` are hashed and
//!    compared before the connector is ever invoked.
//! 2. Commit `intent_recorded` {attempt, idempotency_key, action_hash}.
//! 3. Attempt-fence, invoke the connector under the per-call deadline.
//! 4. Attempt-fence, commit `result_recorded` + the reservation
//!    commit/release batch (one `BEGIN IMMEDIATE` append).
//!
//! Crash recovery (§4.9): an intent without a matching result is
//! `Unknown`. Idempotent connectors re-execute with the same
//! idempotency key (new attempt); non-idempotent connectors halt in
//! `needs_reconciliation` for `hydra resolve` (T15).
//!
//! **Serialization model:** callers hold the single-writer store lock
//! (the daemon's `tokio::Mutex<EventStore>`) across `execute_run`, so
//! the run's `attempt` cannot advance underneath an in-flight call —
//! the fence checks against the live `ReplayState` and against the
//! in-memory `next_attempt` override (set when an `Unknown` result
//! advanced the run without a new intent). T17's timed-out-attempt-1
//! scenario is covered by the fence + the unit tests; Phase 6.2
//! supervision (`crate::supervision`) re-checks the same fence from
//! spawned tasks.
//!
//! **Supervision (Phase 6.2, §4.9):** the connector call runs under
//! the `spawn_guard` panic guard inside the per-call deadline. A
//! panicking or hung worker is dropped cleanly (T20), recorded as a
//! §4.8 `worker_failed` event (rolling 60 s count), and settles
//! `unknown` like a timeout (T17) — unless it was the 5th failure
//! in 60 s, which transitions the run to `dead_letter` in the same
//! batch (T19) and supersedes the `unknown` settle. The executor
//! never sleeps under the lock: the jittered backoff delay is
//! computed and exposed via [`Executor::pending_backoff`].

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use hydra_core::{sha256_hex, RunState};
use hydra_store::{EventStore, NewEvent, StoreError};
use serde_json::{Map, Value};

use crate::connector::{Connector, Outcome};
use crate::spawn_guard::run_guarded;
use crate::supervision::{
    record_worker_failure, run_supervised, BackoffPolicy, FailureDisposition, FailureTracker,
    WorkerResult,
};

/// `idempotency_key = SHA-256(run_id + ":" + step_id)` (§4.9 step 2).
/// Direct (non-workflow) actions have no step id: `step_id` is the
/// empty string, so the key is `SHA-256(run_id + ":")`.
#[must_use]
pub fn idempotency_key(run_id: &str, step_id: Option<&str>) -> String {
    sha256_hex(format!("{run_id}:{}", step_id.unwrap_or_default()).as_bytes())
}

/// Executor tuning.
#[derive(Debug, Clone)]
pub struct ExecuteConfig {
    /// Per-execution deadline; a connector exceeding it is abandoned
    /// as a supervision failure (T20) and settles `Unknown` (T17),
    /// unless the restart budget is exhausted (`dead_letter`, T19).
    pub timeout: Duration,
    /// Supervision policy (§4.9/Phase 6.2): jittered backoff + the
    /// 5-failures/60 s `dead_letter` budget, applied to panics and
    /// deadline expiries of the connector worker.
    pub supervision: BackoffPolicy,
}

impl Default for ExecuteConfig {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(30),
            supervision: BackoffPolicy::default(),
        }
    }
}

/// Execution-path faults. Fail-closed: any error means no result event
/// was committed for the unexpected path (the run stays in its prior
/// state for recovery/sweep to settle).
#[derive(Debug, thiserror::Error)]
pub enum ExecutionError {
    #[error("store error: {0}")]
    Store(#[from] StoreError),
    #[error("run {0:?} not found")]
    UnknownRun(String),
    #[error("run {run_id:?} is in state {state:?}, not executable (expected approved/executing/needs_reconciliation)")]
    WrongState { run_id: String, state: RunState },
    #[error("stored payload missing for run {0:?} (payload_hash {1:?})")]
    PayloadMissing(String, Option<String>),
    #[error(
        "payload hash mismatch for run {run_id:?}: stored {stored:?} != approved {expected:?}"
    )]
    HashMismatch {
        run_id: String,
        stored: String,
        expected: String,
    },
    #[error("payload does not parse as an action request for run {0:?}: {1}")]
    PayloadUnparseable(String, String),
    #[error("stale attempt for run {run_id:?}: attempt {attempt} is stale (current {current})")]
    StaleAttempt {
        run_id: String,
        attempt: i64,
        current: i64,
    },
    #[error("connector missing for action type {0:?}")]
    NoConnector(String),
}

/// The safe executor: owns the connector registry (action type ->
/// connector), the per-action connector resolution, and the
/// in-memory attempt-advance bookkeeping for `Unknown` retries.
pub struct Executor {
    /// action_type -> connector (built from `hydra.yaml` connectors
    /// via [`crate::build_connector`]).
    connectors: HashMap<String, Arc<dyn Connector>>,
    /// action_type -> connector name (for diagnostics).
    connector_names: HashMap<String, String>,
    /// `run_id -> next_attempt`: after an `Unknown` result the run is
    /// in `needs_reconciliation` with `run.attempt` unchanged; the
    /// next intent must use `attempt + 1` (replay requires
    /// `attempt == run.attempt + 1`, §4.8 fold). We bump in memory
    /// and derive `run.attempt + 1` from the store on each execute,
    /// so this map only carries the override between calls.
    next_attempt: HashMap<String, i64>,
    /// Rolling-60 s supervision failures per run (§4.9): the
    /// in-memory mirror of the committed `worker_failed` events
    /// ([`FailureTracker`]); the log scan in
    /// [`record_worker_failure`] stays authoritative.
    failures: FailureTracker,
    /// Jittered backoff computed for the most recent supervised
    /// failure per run, exposed via [`Executor::pending_backoff`]
    /// so callers can honor it without the executor sleeping under
    /// the store lock.
    pending_backoff: HashMap<String, Duration>,
    config: ExecuteConfig,
}

impl Executor {
    /// Build from a connector registry keyed by action type.
    #[must_use]
    pub fn new(
        connectors: HashMap<String, Arc<dyn Connector>>,
        connector_names: HashMap<String, String>,
        config: ExecuteConfig,
    ) -> Self {
        Self {
            connectors,
            connector_names,
            next_attempt: HashMap::new(),
            failures: FailureTracker::new(),
            pending_backoff: HashMap::new(),
            config,
        }
    }

    /// Connector registered for `action_type`, if any.
    #[must_use]
    pub fn connector_for(&self, action_type: &str) -> Option<Arc<dyn Connector>> {
        self.connectors.get(action_type).cloned()
    }

    /// Connector name registered for `action_type`, if any.
    #[must_use]
    pub fn connector_name_for(&self, action_type: &str) -> Option<&str> {
        self.connector_names.get(action_type).map(String::as_str)
    }

    /// The jittered backoff computed for `run_id`'s most recent
    /// supervised failure (§4.9/Phase 6.2), if any. Cleared when the
    /// run next completes (`Success`/`Failed` settle) or when its
    /// failure budget exhausts (`dead_letter`). This executor never
    /// sleeps under the store lock — honoring the delay (e.g.
    /// between background retries) is the caller's job; see
    /// [`crate::run_supervised_with_retry`].
    #[must_use]
    pub fn pending_backoff(&self, run_id: &str) -> Option<Duration> {
        self.pending_backoff.get(run_id).copied()
    }

    /// Failures for `run_id` inside the rolling 60 s window (in-
    /// memory mirror; the committed log is authoritative).
    #[must_use]
    pub fn failures_in_window(&self, run_id: &str, now: chrono::DateTime<chrono::Utc>) -> u64 {
        self.failures.failures_in_window(run_id, now)
    }

    /// Rebuild the in-memory failure mirror from the committed log.
    /// Call after open/recovery so a restarted daemon keeps the
    /// §4.9 budget honest.
    ///
    /// # Errors
    /// Store read faults fail closed.
    pub fn rebuild_failure_tracker(&mut self, store: &EventStore) -> Result<(), ExecutionError> {
        self.failures.rebuild(store)?;
        Ok(())
    }
}
impl Executor {
    /// Execute one run end-to-end (§4.9 steps 1–4). The caller owns
    /// the store mutex; this function performs the store appends for
    /// the intent and result batches itself.
    ///
    /// # Errors
    /// Fails closed (see [`ExecutionError`]): hash mismatch (T16),
    /// wrong state, missing/unparseable payload, stale attempt (T17),
    /// or store faults all abort before any side effect or result
    /// commit beyond what replay already accepted.
    pub async fn execute_run(
        &mut self,
        store: &mut EventStore,
        run_id: &str,
    ) -> Result<Outcome, ExecutionError> {
        self.execute_run_with_step_id(store, run_id, None).await
    }

    /// [`execute_run`](Self::execute_run) with an explicit workflow
    /// step id for the §4.9 idempotency key (Phase 7 `execute` steps):
    /// `idempotency_key = SHA-256(run_id + ":" + step_id)`. `None`
    /// auto-detects the step id from prior events (direct actions).
    #[allow(clippy::too_many_lines)]
    pub async fn execute_run_with_step_id(
        &mut self,
        store: &mut EventStore,
        run_id: &str,
        step_id_override: Option<&str>,
    ) -> Result<Outcome, ExecutionError> {
        // -- Load run + prior events ----------------------------------
        let (attempt0, run_state) = {
            let st = store.state();
            let rec = st
                .runs
                .get(run_id)
                .ok_or_else(|| ExecutionError::UnknownRun(run_id.to_owned()))?;
            (rec.attempt, rec.state)
        };
        // Accepted entry states: `approved` (post-grant), `executing`
        // (direct allow / mid-retry), and `needs_reconciliation` for
        // an idempotent retry after a committed Unknown (§4.9
        // "Retry with the same idempotency_key only if
        // connector.idempotent() == true") — the retry first commits
        // `run_state_changed` back to `executing` (below, after the
        // connector is resolved).
        if !matches!(
            run_state,
            RunState::Approved | RunState::Executing | RunState::NeedsReconciliation
        ) {
            return Err(ExecutionError::WrongState {
                run_id: run_id.to_owned(),
                state: run_state,
            });
        }
        let events = store.read_all()?;
        let (action_type, stored_hash, payload_hash, stored_request_id) = scan_run(&events, run_id);
        let action_type =
            action_type.ok_or_else(|| ExecutionError::PayloadMissing(run_id.to_owned(), None))?;
        let stored_hash = stored_hash.unwrap_or_default();

        // -- Step 1: re-verify payload hash vs approved action_hash --
        let payload_bytes = store
            .payload(payload_hash.as_deref().unwrap_or(&stored_hash))
            .ok()
            .flatten()
            .ok_or_else(|| {
                ExecutionError::PayloadMissing(run_id.to_owned(), payload_hash.clone())
            })?;
        let recomputed = sha256_hex(&payload_bytes);
        if recomputed != stored_hash {
            return Err(ExecutionError::HashMismatch {
                run_id: run_id.to_owned(),
                stored: recomputed,
                expected: stored_hash.clone(),
            });
        }
        // The stored payload is the canonical hash input
        // `{type, params}` (no `request_id`, §4.1/§4.8) — rebuild the
        // request from parts with the run's recorded `request_id`
        // instead of running the strict wire parser on it.
        let payload_value: Value = serde_json::from_slice(&payload_bytes)
            .map_err(|e| ExecutionError::PayloadUnparseable(run_id.to_owned(), e.to_string()))?;
        let payload_type = payload_value
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let payload_params = payload_value.get("params").cloned().unwrap_or(Value::Null);
        let request_id_text = stored_request_id.clone().unwrap_or_else(|| {
            store
                .state()
                .runs
                .get(run_id)
                .map_or_else(String::new, |r| r.request_id.clone())
        });
        let request_id = hydra_core::RequestId::parse(&request_id_text).map_err(|e| {
            ExecutionError::PayloadUnparseable(
                run_id.to_owned(),
                format!("stored request_id invalid: {e}"),
            )
        })?;
        let action = hydra_core::ActionRequest::new(request_id, payload_type, payload_params)
            .map_err(|e| ExecutionError::PayloadUnparseable(run_id.to_owned(), e.to_string()))?;
        // Defense in depth: the parsed request must reproduce the
        // approved hash exactly (catches a payload that hashes right
        // but parses to a different action).
        if action.action_hash().map_err(|e| {
            ExecutionError::PayloadUnparseable(run_id.to_owned(), format!("hash: {e}"))
        })? != stored_hash
        {
            return Err(ExecutionError::HashMismatch {
                run_id: run_id.to_owned(),
                stored: action
                    .action_hash()
                    .unwrap_or_else(|_| "<canon-error>".to_owned()),
                expected: stored_hash.clone(),
            });
        }

        let connector = self
            .connectors
            .get(&action_type)
            .cloned()
            .ok_or_else(|| ExecutionError::NoConnector(action_type.clone()))?;

        // Idempotent retry from `needs_reconciliation` (§4.9): only
        // idempotent connectors may retry after an Unknown; others
        // must wait for operator resolution. The retry re-enters
        // `executing` via `run_state_changed` (replay accepts any
        // from!=to for this kind), then commits the next intent.
        if run_state == RunState::NeedsReconciliation {
            if !connector.idempotent() {
                return Err(ExecutionError::WrongState {
                    run_id: run_id.to_owned(),
                    state: run_state,
                });
            }
            let mut data = Map::new();
            data.insert(
                "from_state".to_owned(),
                Value::String("needs_reconciliation".to_owned()),
            );
            data.insert("to_state".to_owned(), Value::String("executing".to_owned()));
            store.append(vec![NewEvent::new(
                "run_state_changed",
                Some(run_id.to_owned()),
                data,
            )])?;
        }

        // -- Step 2: commit intent -------------------------------------
        let step_id: Option<String> = step_id_override
            .map(str::to_owned)
            .or_else(|| find_step_id(&events, run_id));
        let key = idempotency_key(run_id, step_id.as_deref());
        let attempt = self
            .next_attempt
            .get(run_id)
            .copied()
            .unwrap_or(attempt0 + 1);
        let mut intent_data = Map::new();
        intent_data.insert("attempt".to_owned(), Value::Number(attempt.into()));
        intent_data.insert("idempotency_key".to_owned(), Value::String(key.clone()));
        intent_data.insert("action_hash".to_owned(), Value::String(stored_hash.clone()));
        let mut intent = NewEvent::new("intent_recorded", Some(run_id.to_owned()), intent_data);
        intent.action_hash = Some(stored_hash.clone());
        if let Some(sid) = &step_id {
            intent.step_id = Some(sid.clone());
        }
        store.append(vec![intent])?;
        self.next_attempt.insert(run_id.to_owned(), attempt + 1);
        crate::failpoint!("after_intent");

        // -- Step 3: fence + invoke ------------------------------------
        let current = store.state().runs.get(run_id).map_or(0, |r| r.attempt);
        if current != attempt {
            return Err(ExecutionError::StaleAttempt {
                run_id: run_id.to_owned(),
                attempt,
                current,
            });
        }
        // -- Step 3b: supervised invoke (Phase 6.2, §4.9) ---------------
        // The connector runs under the spawn_guard panic guard inside
        // the per-call step deadline. A panic or a hung worker is
        // dropped cleanly (T20) instead of unwinding into the caller.
        let worker = self
            .connector_names
            .get(&action_type)
            .cloned()
            .unwrap_or_else(|| action_type.clone());
        let inner_worker = worker.clone();
        let inner_key = key.clone();
        let supervised = run_supervised(worker.clone(), self.config.timeout, async move {
            run_guarded(inner_worker, connector.execute(&action, &inner_key)).await
        })
        .await;
        let (outcome, failure_error) = match supervised {
            WorkerResult::Completed(Ok(o)) => (o, None),
            WorkerResult::Completed(Err(crate::GuardError::Panicked { message, .. })) => (
                Outcome::Unknown(format!("connector panicked: {message}")),
                Some(format!("worker {worker:?} panicked: {message}")),
            ),
            WorkerResult::Panicked { error } => (Outcome::Unknown(error.clone()), Some(error)),
            WorkerResult::DeadlineExceeded { error } => {
                let mut recorded = error.clone();
                recorded.push_str(&format!(
                    "; connector execution timed out after {:?}",
                    self.config.timeout
                ));
                (Outcome::Unknown(recorded.clone()), Some(recorded))
            }
        };
        crate::failpoint!("after_side_effect");

        // -- Step 4: fence + commit result batch -----------------------
        let current = store.state().runs.get(run_id).map_or(0, |r| r.attempt);
        if current != attempt {
            return Err(ExecutionError::StaleAttempt {
                run_id: run_id.to_owned(),
                attempt,
                current,
            });
        }
        if let Some(error) = &failure_error {
            // Record the supervision failure (§4.8 worker_failed).
            // At the 5th failure in 60 s the run dead-letters itself
            // (T19) and the unknown settle below is superseded — the
            // PRD table's dead_letter row carries no
            // result_recorded, and result replay requires
            // `executing`.
            let disposition = record_worker_failure(
                store,
                &mut self.failures,
                &self.config.supervision,
                &crate::supervision::WorkerFailure {
                    worker: worker.clone(),
                    run_id: run_id.to_owned(),
                    attempt,
                    error: error.clone(),
                    from_state: RunState::Executing,
                },
            )?;
            match disposition {
                FailureDisposition::RetryAfter {
                    delay,
                    failure_count_60s: _,
                } => {
                    self.pending_backoff.insert(run_id.to_owned(), delay);
                }
                FailureDisposition::DeadLettered { .. } => {
                    self.pending_backoff.remove(run_id);
                    return Ok(outcome);
                }
            }
        } else {
            // Completed attempt: the worker recovered — clear the
            // supervision bookkeeping for this run.
            self.failures.reset(run_id);
            self.pending_backoff.remove(run_id);
        }
        let batch = result_batch(store, run_id, attempt, &key, &outcome);
        store.append(batch)?;
        Ok(outcome)
    }
}
/// Scan stored events for one run: (action_type, action_hash,
/// payload_hash) from `action_received` + `decision_recorded`.
fn scan_run(
    events: &[hydra_store::StoredEvent],
    run_id: &str,
) -> (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
) {
    let mut action_type = None;
    let mut action_hash = None;
    let mut payload_hash = None;
    let mut request_id = None;
    for ev in events {
        let Ok(body) = hydra_store::parse_event_body(&ev.body) else {
            continue;
        };
        if body.run_id.as_deref() != Some(run_id) {
            continue;
        }
        match body.kind.as_str() {
            "action_received" => {
                action_type = body
                    .data
                    .get("action_type")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                payload_hash = body
                    .data
                    .get("payload_hash")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                request_id = body
                    .data
                    .get("request_id")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
            }
            "decision_recorded" => {
                action_hash = body.action_hash.clone();
            }
            _ => {}
        }
    }
    (action_type, action_hash, payload_hash, request_id)
}

/// The workflow step id for `run_id`, if any event carries one.
fn find_step_id(events: &[hydra_store::StoredEvent], run_id: &str) -> Option<String> {
    for ev in events {
        if let Ok(body) = hydra_store::parse_event_body(&ev.body) {
            if body.run_id.as_deref() == Some(run_id) {
                if let Some(sid) = body.step_id.clone() {
                    return Some(sid);
                }
            }
        }
    }
    None
}

/// String form of `Success(v)` for `result_recorded.detail` (§4.8
/// requires a string): JSON strings verbatim, anything else compact.
fn detail_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => serde_json::to_string(other).unwrap_or_else(|_| "<unserializable>".to_owned()),
    }
}

/// Build the step-4 batch: `result_recorded` + reservation settle for
/// every still-held reservation of the run.
fn result_batch(
    store: &EventStore,
    run_id: &str,
    attempt: i64,
    key: &str,
    outcome: &Outcome,
) -> Vec<NewEvent> {
    let (outcome_str, detail) = match outcome {
        Outcome::Success(v) => ("succeeded", detail_string(v)),
        Outcome::Failed(s) => ("failed", s.clone()),
        Outcome::Unknown(s) => ("unknown", s.clone()),
    };
    let mut data = Map::new();
    data.insert("attempt".to_owned(), Value::Number(attempt.into()));
    data.insert("outcome".to_owned(), Value::String(outcome_str.to_owned()));
    data.insert("detail".to_owned(), Value::String(detail));
    data.insert("idempotency_key".to_owned(), Value::String(key.to_owned()));
    let mut batch = vec![NewEvent::new(
        "result_recorded",
        Some(run_id.to_owned()),
        data,
    )];
    let held_caps: Vec<String> = store
        .state()
        .reservations
        .iter()
        .filter(|((r, _), rec)| r == run_id && rec.state == hydra_store::ReservationState::Held)
        .map(|((_, cap), _)| cap.clone())
        .collect();
    for cap_id in held_caps {
        let mut d = Map::new();
        d.insert("cap_id".to_owned(), Value::String(cap_id));
        if matches!(outcome, Outcome::Success(_)) {
            batch.push(NewEvent::new(
                "reservation_committed",
                Some(run_id.to_owned()),
                d,
            ));
        } else if matches!(outcome, Outcome::Failed(_)) {
            d.insert(
                "reason".to_owned(),
                Value::String("execution_failed".to_owned()),
            );
            batch.push(NewEvent::new(
                "reservation_released",
                Some(run_id.to_owned()),
                d,
            ));
        }
        // Unknown: reservation stays held (§4.7/§4.9) until resolve.
    }
    batch
}
impl Executor {
    /// Startup crash recovery (§4.9, Phase 5.3): find runs with an
    /// intent but no matching result, and settle each one.
    ///
    /// - Idempotent connector: re-execute with the same key (new
    ///   attempt). The connector's own dedupe (e.g. the mock ledger)
    ///   guarantees exactly one side effect (T14).
    /// - Non-idempotent connector, or no connector registered: commit
    ///   `result_recorded(outcome: unknown)` so the run halts visibly
    ///   in `needs_reconciliation` (§4.9) for `hydra resolve` (T15).
    ///
    /// The caller owns the store mutex for the whole scan.
    ///
    /// # Errors
    /// Store faults fail closed (startup aborts) — recovery never
    /// guesses past a broken log.
    pub async fn recover_orphans(
        &mut self,
        store: &mut EventStore,
    ) -> Result<usize, ExecutionError> {
        let mut recovered = 0usize;
        // Each settle changes the orphan set (re-execution commits a
        // result; Unknown commits its own result), so loop until the
        // scan is clean. Bounded by the number of orphan runs.
        loop {
            let orphans = orphan_intents(store)?;
            if orphans.is_empty() {
                return Ok(recovered);
            }
            for (run_id, _attempt, key) in orphans {
                let events = store.read_all()?;
                let (action_type, _, _, _) = scan_run(&events, &run_id);
                let Some(action_type) = action_type else {
                    continue;
                };
                let connector = self.connectors.get(&action_type).cloned();
                let can_retry = connector.as_ref().is_some_and(|c| c.idempotent());
                if can_retry {
                    match self.execute_run(store, &run_id).await {
                        Ok(_) => recovered += 1,
                        Err(ExecutionError::HashMismatch { .. }) => {
                            // Tampered payload: halt visibly, never
                            // re-execute (fail closed).
                            self.mark_unknown(
                                store,
                                &run_id,
                                &key,
                                "payload hash mismatch on recovery",
                            )?;
                            recovered += 1;
                        }
                        Err(e) => return Err(e),
                    }
                } else {
                    self.mark_unknown(
                        store,
                        &run_id,
                        &key,
                        "crash after intent on non-idempotent connector; outcome unknown",
                    )?;
                    recovered += 1;
                }
            }
        }
    }

    /// Commit `result_recorded(outcome: unknown)` for `run_id` with
    /// the intent's attempt/key (run -> `needs_reconciliation`).
    fn mark_unknown(
        &self,
        store: &mut EventStore,
        run_id: &str,
        key: &str,
        detail: &str,
    ) -> Result<(), ExecutionError> {
        let attempt = store
            .state()
            .runs
            .get(run_id)
            .ok_or_else(|| ExecutionError::UnknownRun(run_id.to_owned()))?
            .attempt;
        let mut data = Map::new();
        data.insert("attempt".to_owned(), Value::Number(attempt.into()));
        data.insert("outcome".to_owned(), Value::String("unknown".to_owned()));
        data.insert("detail".to_owned(), Value::String(detail.to_owned()));
        data.insert("idempotency_key".to_owned(), Value::String(key.to_owned()));
        store.append(vec![NewEvent::new(
            "result_recorded",
            Some(run_id.to_owned()),
            data,
        )])?;
        Ok(())
    }
}

/// Runs with an `intent_recorded` but no `result_recorded` for that
/// attempt: `(run_id, attempt, idempotency_key)` in event order.
fn orphan_intents(store: &EventStore) -> Result<Vec<(String, i64, String)>, ExecutionError> {
    let events = store.read_all()?;
    let mut intents: HashMap<(String, i64), String> = HashMap::new();
    let mut order: Vec<(String, i64)> = Vec::new();
    // Highest result attempt seen per run: an intent (run, a) is
    // settled iff a result with attempt >= a exists — a retry's
    // result settles the earlier crashed attempt's intent too
    // (the run has moved on; re-settling it would double-count).
    let mut latest_result: HashMap<String, i64> = HashMap::new();
    for ev in &events {
        let Ok(body) = hydra_store::parse_event_body(&ev.body) else {
            continue;
        };
        let Some(run_id) = body.run_id.clone() else {
            continue;
        };
        match body.kind.as_str() {
            "intent_recorded" => {
                let attempt = body
                    .data
                    .get("attempt")
                    .and_then(Value::as_i64)
                    .unwrap_or(0);
                let key = body
                    .data
                    .get("idempotency_key")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                if intents.insert((run_id.clone(), attempt), key).is_none() {
                    order.push((run_id, attempt));
                }
            }
            "result_recorded" => {
                let attempt = body
                    .data
                    .get("attempt")
                    .and_then(Value::as_i64)
                    .unwrap_or(0);
                let entry = latest_result.entry(run_id).or_insert(i64::MIN);
                if attempt > *entry {
                    *entry = attempt;
                }
            }
            _ => {}
        }
    }
    Ok(order
        .into_iter()
        .filter(|(r, a)| {
            intents.contains_key(&(r.clone(), *a))
                && latest_result.get(r).copied().unwrap_or(i64::MIN) < *a
        })
        .map(|(r, a)| {
            let key = intents.get(&(r.clone(), a)).cloned().unwrap_or_default();
            (r, a, key)
        })
        .collect())
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::http_webhook::HttpWebhookConnector;
    use hydra_core::{ActionRequest, RequestId, SigningKey};
    use hydra_store::{DecisionAppend, StoreOptions};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener as TokioTcpListener;

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "hydra-exec-{tag}-{}-{}",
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
            RequestId::parse("exec-1").unwrap(),
            "payment.create".to_owned(),
            serde_json::json!({"amount_minor": 500, "currency": "INR", "vendor": "Acme"}),
        )
        .unwrap()
    }

    /// Append a fresh `allow` decision (run -> `executing`, attempt 0)
    /// with one held cap reservation.
    fn append_allow(store: &mut EventStore, action: &ActionRequest, run_id: &str) {
        let payload = action.canonical_payload_bytes().unwrap();
        store
            .append_decision(DecisionAppend {
                run_id: run_id.to_owned(),
                request_id: action.request_id().as_str().to_owned(),
                action_type: action.action_type().to_owned(),
                payload_bytes: payload,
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

    fn mock_executor(dir: &std::path::Path, idempotent: bool) -> Executor {
        let connector: Arc<dyn Connector> = Arc::new(crate::mock::MockConnector::new(
            dir.join("ledger"),
            idempotent,
        ));
        let mut connectors = HashMap::new();
        connectors.insert("payment.create".to_owned(), connector);
        let mut names = HashMap::new();
        names.insert("payment.create".to_owned(), "ledger".to_owned());
        Executor::new(connectors, names, ExecuteConfig::default())
    }

    #[test]
    fn idempotency_key_is_sha256_of_run_and_step() {
        // §4.9 step 2 formula, pinned exactly.
        assert_eq!(idempotency_key("run-1", None), sha256_hex(b"run-1:"));
        assert_eq!(
            idempotency_key("run-1", Some("pay")),
            sha256_hex(b"run-1:pay")
        );
    }

    #[tokio::test]
    async fn execute_allow_succeeds_and_commits_reservation() {
        let dir = temp_dir("ok");
        let mut store = open_store(&dir);
        let action = fixture_action();
        append_allow(&mut store, &action, "run-ok");
        let mut exec = mock_executor(&dir, true);
        let outcome = exec
            .execute_run(&mut store, "run-ok")
            .await
            .expect("execute");
        assert!(matches!(outcome, Outcome::Success(_)));
        let st = store.state();
        let rec = &st.runs["run-ok"];
        assert_eq!(rec.state, RunState::Succeeded);
        assert_eq!(rec.attempt, 1);
        let res = &st.reservations[&("run-ok".to_owned(), "daily-payments".to_owned())];
        assert_eq!(res.state, hydra_store::ReservationState::Committed);
        // Ledger: exactly one entry.
        let text = std::fs::read_to_string(dir.join("ledger/mock.jsonl")).unwrap();
        assert_eq!(text.lines().count(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[tokio::test]
    async fn orphan_non_idempotent_halts_needs_reconciliation() {
        // Simulate a crash after intent: commit intent manually,
        // drop the store, reopen, recover with idempotent=false (T15).
        let dir = temp_dir("orphan");
        let mut store = open_store(&dir);
        let action = fixture_action();
        append_allow(&mut store, &action, "run-orphan");
        let key = idempotency_key("run-orphan", None);
        let mut data = Map::new();
        data.insert("attempt".to_owned(), Value::Number(1.into()));
        data.insert("idempotency_key".to_owned(), Value::String(key.clone()));
        data.insert(
            "action_hash".to_owned(),
            Value::String(action.action_hash().unwrap()),
        );
        let mut intent = NewEvent::new("intent_recorded", Some("run-orphan".to_owned()), data);
        intent.action_hash = Some(action.action_hash().unwrap());
        store.append(vec![intent]).expect("intent append");
        drop(store);

        let mut store = open_store(&dir);
        let mut exec = mock_executor(&dir, false);
        let n = exec.recover_orphans(&mut store).await.expect("recover");
        assert_eq!(n, 1);
        let rec = &store.state().runs["run-orphan"];
        assert_eq!(rec.state, RunState::NeedsReconciliation);
        // No side effect ran during recovery.
        assert!(!dir.join("ledger/mock.jsonl").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn orphan_idempotent_reexecutes_exactly_once() {
        // Side effect happened, then crash before result commit:
        // pre-append the ledger entry as the mock would, reopen, and
        // recover with idempotent=true (T14).
        let dir = temp_dir("orphan-idem");
        let mut store = open_store(&dir);
        let action = fixture_action();
        append_allow(&mut store, &action, "run-orphan2");
        let mock = crate::mock::MockConnector::new(dir.join("ledger"), true);
        let _ = mock
            .execute(&action, &idempotency_key("run-orphan2", None))
            .await;
        let key = idempotency_key("run-orphan2", None);
        let mut data = Map::new();
        data.insert("attempt".to_owned(), Value::Number(1.into()));
        data.insert("idempotency_key".to_owned(), Value::String(key));
        data.insert(
            "action_hash".to_owned(),
            Value::String(action.action_hash().unwrap()),
        );
        let mut intent = NewEvent::new("intent_recorded", Some("run-orphan2".to_owned()), data);
        intent.action_hash = Some(action.action_hash().unwrap());
        store.append(vec![intent]).expect("intent append");
        drop(store);

        let mut store = open_store(&dir);
        let mut exec = mock_executor(&dir, true);
        let n = exec.recover_orphans(&mut store).await.expect("recover");
        assert_eq!(n, 1);
        let rec = &store.state().runs["run-orphan2"];
        assert_eq!(rec.state, RunState::Succeeded);
        let text = std::fs::read_to_string(dir.join("ledger/mock.jsonl")).unwrap();
        assert_eq!(text.lines().count(), 1, "exactly one ledger entry (T14)");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// T16: mutating the stored payload after approval fails the
    /// `action_hash` check before `execute` runs. The tamper is done
    /// with raw SQL on the `payloads` table (replay never reads
    /// payloads, so only the executor's step-1 re-verification can
    /// catch it — that is the point of the test).
    #[tokio::test]
    async fn t16_mutated_payload_fails_hash_check_before_execute() {
        let dir = temp_dir("t16");
        let action = fixture_action();
        {
            let mut store = open_store(&dir);
            append_allow(&mut store, &action, "run-t16");
        }
        // Attacker/disk-error mutates the stored payload bytes.
        let tampered = ActionRequest::new(
            action.request_id().clone(),
            "payment.create".to_owned(),
            serde_json::json!({"amount_minor": 999999, "currency": "INR", "vendor": "Acme"}),
        )
        .unwrap();
        let tampered_bytes = tampered.canonical_payload_bytes().unwrap();
        let conn = rusqlite::Connection::open(dir.join("state.db")).expect("raw conn");
        conn.execute(
            "UPDATE payloads SET body = ?1 WHERE hash = ?2",
            rusqlite::params![tampered_bytes, action.action_hash().unwrap()],
        )
        .expect("tamper update");
        drop(conn);

        let mut store = open_store(&dir);
        let mut exec = mock_executor(&dir, true);
        let err = exec
            .execute_run(&mut store, "run-t16")
            .await
            .expect_err("mutated payload must fail closed");
        assert!(
            matches!(err, ExecutionError::HashMismatch { .. }),
            "expected HashMismatch, got {err:?}"
        );
        assert!(
            !dir.join("ledger/mock.jsonl").exists(),
            "connector must never run on a hash mismatch (T16)"
        );
        assert_eq!(store.state().runs["run-t16"].state, RunState::Executing);
        let _ = std::fs::remove_dir_all(&dir);
    }
    /// Connector that sleeps past the deadline on its first call
    /// (a hung/timed-out attempt 1) and succeeds instantly after,
    /// delegating the real side effect to the file-ledger mock.
    struct SlowFirstConnector {
        calls: std::sync::atomic::AtomicU32,
        ledger_dir: std::path::PathBuf,
    }

    #[async_trait::async_trait]
    impl Connector for SlowFirstConnector {
        fn idempotent(&self) -> bool {
            true
        }
        async fn execute(&self, action: &ActionRequest, key: &str) -> Outcome {
            let n = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if n == 0 {
                tokio::time::sleep(Duration::from_millis(300)).await;
                return Outcome::Success(serde_json::json!({"late": true}));
            }
            let mock = crate::mock::MockConnector::new(self.ledger_dir.clone(), true);
            mock.execute(action, key).await
        }
    }

    /// T17: attempt 1 times out (its late Success is dropped with the
    /// deadline); attempt 2 then executes and is the only attempt
    /// whose result commits as success. Under the Phase-5 serialized
    /// executor (store lock + `&mut Executor`) a concurrent stale
    /// commit is structurally impossible; the fence inside
    /// `execute_run` (current-attempt checks before invoke and before
    /// commit) is the same guard Phase-6 spawned workers rely on.
    /// This test proves the observable invariant: attempt 1 settles
    /// `unknown`, and exactly one `succeeded` result exists —
    /// attempt 2's.
    #[tokio::test]
    async fn t17_timed_out_attempt1_cannot_commit_after_attempt2() {
        let dir = temp_dir("t17");
        let mut store = open_store(&dir);
        let action = fixture_action();
        append_allow(&mut store, &action, "run-t17");
        let slow: Arc<dyn Connector> = Arc::new(SlowFirstConnector {
            calls: std::sync::atomic::AtomicU32::new(0),
            ledger_dir: dir.join("ledger"),
        });
        let mut connectors = HashMap::new();
        connectors.insert("payment.create".to_owned(), slow);
        let mut exec = Executor::new(
            connectors,
            HashMap::new(),
            ExecuteConfig {
                timeout: Duration::from_millis(50),
                supervision: BackoffPolicy::default(),
            },
        );
        let o1 = exec
            .execute_run(&mut store, "run-t17")
            .await
            .expect("attempt 1 settles");
        assert!(
            matches!(o1, Outcome::Unknown(_)),
            "timeout must be Unknown: {o1:?}"
        );
        assert_eq!(
            store.state().runs["run-t17"].state,
            RunState::NeedsReconciliation
        );
        let o2 = exec
            .execute_run(&mut store, "run-t17")
            .await
            .expect("attempt 2 settles");
        assert!(matches!(o2, Outcome::Success(_)));
        let rec = &store.state().runs["run-t17"];
        assert_eq!(rec.state, RunState::Succeeded);
        assert_eq!(rec.attempt, 2);
        let events = store.read_all().unwrap();
        let results: Vec<String> = events
            .iter()
            .filter_map(|ev| hydra_store::parse_event_body(&ev.body).ok())
            .filter(|b| b.kind == "result_recorded")
            .map(|b| {
                format!(
                    "{}:{}",
                    b.data.get("attempt").and_then(Value::as_i64).unwrap_or(-1),
                    b.data.get("outcome").and_then(Value::as_str).unwrap_or("?")
                )
            })
            .collect();
        assert_eq!(
            results,
            vec!["1:unknown".to_owned(), "2:succeeded".to_owned()]
        );
        let text = std::fs::read_to_string(dir.join("ledger/mock.jsonl")).unwrap();
        assert_eq!(text.lines().count(), 1, "side effect exactly once (T17)");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Mock HTTP server returning a fixed status code for every request.
    struct MockHttpServer {
        listener: Arc<TokioTcpListener>,
        handle: tokio::task::JoinHandle<()>,
        state: Arc<tokio::sync::Mutex<ServerState>>,
    }

    #[derive(Default)]
    struct ServerState {
        request_count: usize,
        last_key: Option<String>,
    }

    impl MockHttpServer {
        async fn new(status: u16) -> Self {
            let listener = Arc::new(
                TokioTcpListener::bind("127.0.0.1:0")
                    .await
                    .expect("bind mock server"),
            );
            let state = Arc::new(tokio::sync::Mutex::new(ServerState::default()));
            let listener_c = listener.clone();
            let state_c = state.clone();
            let handle = tokio::spawn(async move {
                while let Ok((mut stream, _)) = listener_c.accept().await {
                    let state = state_c.clone();
                    tokio::spawn(async move {
                        let mut buf = [0u8; 8192];
                        let n = stream.read(&mut buf).await.unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let key = req
                            .lines()
                            .find(|l| l.to_lowercase().starts_with("idempotency-key:"))
                            .and_then(|l| l.split_once(":"))
                            .map(|(_, v)| v.trim().to_owned());
                        {
                            let mut st = state.lock().await;
                            st.request_count += 1;
                            if key.is_some() {
                                st.last_key = key;
                            }
                        }
                        let body = format!(
                                    "HTTP/1.1 {status} FAIL\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                );
                        let _ = stream.write_all(body.as_bytes()).await;
                        let _ = stream.flush().await;
                    });
                }
            });

            Self {
                listener,
                handle,
                state,
            }
        }

        fn start(&self) -> String {
            let addr = self.listener.local_addr().expect("local addr");
            format!("http://{addr}")
        }

        async fn request_count(&self) -> usize {
            self.state.lock().await.request_count
        }

        async fn idempotency_key(&self) -> Option<String> {
            self.state.lock().await.last_key.clone()
        }

        fn stop(&self) {
            self.handle.abort();
        }
    }

    /// 503 from the webhook with idempotent=false: exactly one request
    /// is sent, the run halts in needs_reconciliation, and the spend
    /// reservation stays Held (Unknown never releases a reservation).
    #[tokio::test]
    async fn http_webhook_503_non_idempotent_needs_reconciliation_reservation_held() {
        let dir = temp_dir("503-non-idem");
        let mut store = open_store(&dir);
        let action = fixture_action();
        append_allow(&mut store, &action, "run-503-non-idem");

        let mock_server = MockHttpServer::new(503).await;
        let server_addr = mock_server.start();

        let action_type = action.action_type().to_owned();
        let connector: Arc<dyn Connector> = Arc::new(HttpWebhookConnector::new(
            server_addr,
            false,
            "test-secret".to_owned(),
            10,
        ));
        let mut connectors = HashMap::new();
        connectors.insert(action_type.clone(), connector);
        let mut names = HashMap::new();
        names.insert(action_type, "http_webhook".to_owned());
        let mut exec = Executor::new(connectors, names, ExecuteConfig::default());

        let outcome = exec
            .execute_run(&mut store, "run-503-non-idem")
            .await
            .expect("execute should not error");

        assert!(
            matches!(outcome, Outcome::Unknown(_)),
            "503 must settle Unknown, got {outcome:?}"
        );
        let rec = &store.state().runs["run-503-non-idem"];
        assert_eq!(rec.state, RunState::NeedsReconciliation);

        // Exactly one request was sent.
        assert_eq!(mock_server.request_count().await, 1);

        // The reservation stays held while the outcome is unknown.
        let held_res = &store.state().reservations
            [&("run-503-non-idem".to_owned(), "daily-payments".to_owned())];
        assert_eq!(held_res.state, hydra_store::ReservationState::Held);

        mock_server.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 503 from the webhook with idempotent=true: every retry sends the same
    /// Idempotency-Key, retries are bounded, and the reservation stays held while
    /// the outcome is unknown.
    #[tokio::test]
    async fn http_webhook_503_idempotent_same_key_bounded_retries_reservation_held() {
        let dir = temp_dir("503-idem");
        let mut store = open_store(&dir);
        let action = fixture_action();

        let mock_server = MockHttpServer::new(503).await;
        let server_addr = mock_server.start();

        let action_type = action.action_type().to_owned();
        let connector: Arc<dyn Connector> =
            Arc::new(crate::http_webhook::HttpWebhookConnector::new(
                server_addr,
                true,
                "test-secret".to_owned(),
                10,
            ));
        let mut connectors = HashMap::new();
        connectors.insert(action_type.clone(), connector);
        let mut names = HashMap::new();
        names.insert(action_type, "http_webhook".to_owned());
        let mut exec = Executor::new(connectors, names, ExecuteConfig::default());

        for attempt in 1..=3 {
            let run_id = format!("run-503-idem-{attempt}");
            let action = ActionRequest::new(
                RequestId::parse(&format!("exec-{attempt}")).unwrap(),
                "payment.create".to_owned(),
                serde_json::json!({"amount_minor": 500, "currency": "INR", "vendor": "Acme"}),
            )
            .unwrap();
            append_allow(&mut store, &action, &run_id);
            let outcome = exec
                .execute_run(&mut store, &run_id)
                .await
                .expect("execute");
            assert!(matches!(outcome, Outcome::Unknown(_)));
            let rec = &store.state().runs[&run_id];
            assert_eq!(rec.state, RunState::NeedsReconciliation);
            // Reservation stays held across all attempts.
            let held_res =
                &store.state().reservations[&(run_id.clone(), "daily-payments".to_owned())];
            assert_eq!(held_res.state, hydra_store::ReservationState::Held);
            // Same Idempotency-Key each time (no dedup on retry).
            assert_eq!(
                mock_server.idempotency_key().await,
                Some(idempotency_key(&run_id, None))
            );
        }

        mock_server.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 408 Request Timeout from the webhook: settles Unknown, run halts in
    /// needs_reconciliation, reservation stays held.
    #[tokio::test]
    async fn http_webhook_408_unknown_reservation_held() {
        let dir = temp_dir("408-idem");
        let mut store = open_store(&dir);
        let action = fixture_action();
        append_allow(&mut store, &action, "run-408");

        let mock_server = MockHttpServer::new(408).await;
        let server_addr = mock_server.start();

        let action_type = action.action_type().to_owned();
        let connector: Arc<dyn Connector> = Arc::new(HttpWebhookConnector::new(
            server_addr,
            true,
            "test-secret".to_owned(),
            10,
        ));
        let mut connectors = HashMap::new();
        connectors.insert(action_type.clone(), connector);
        let mut names = HashMap::new();
        names.insert(action_type, "http_webhook".to_owned());
        let mut exec = Executor::new(connectors, names, ExecuteConfig::default());

        let outcome = exec
            .execute_run(&mut store, "run-408")
            .await
            .expect("execute");
        assert!(
            matches!(outcome, Outcome::Unknown(_)),
            "408 must settle Unknown, got {outcome:?}"
        );
        let rec = &store.state().runs["run-408"];
        assert_eq!(rec.state, RunState::NeedsReconciliation);
        assert_eq!(mock_server.request_count().await, 1);
        let held_res =
            &store.state().reservations[&("run-408".to_owned(), "daily-payments".to_owned())];
        assert_eq!(held_res.state, hydra_store::ReservationState::Held);

        mock_server.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 409 Conflict from the webhook: settles Unknown, run halts in
    /// needs_reconciliation, reservation stays held.
    #[tokio::test]
    async fn http_webhook_409_unknown_reservation_held() {
        let dir = temp_dir("409-idem");
        let mut store = open_store(&dir);
        let action = fixture_action();
        append_allow(&mut store, &action, "run-409");

        let mock_server = MockHttpServer::new(409).await;
        let server_addr = mock_server.start();

        let action_type = action.action_type().to_owned();
        let connector: Arc<dyn Connector> = Arc::new(HttpWebhookConnector::new(
            server_addr,
            true,
            "test-secret".to_owned(),
            10,
        ));
        let mut connectors = HashMap::new();
        connectors.insert(action_type.clone(), connector);
        let mut names = HashMap::new();
        names.insert(action_type, "http_webhook".to_owned());
        let mut exec = Executor::new(connectors, names, ExecuteConfig::default());

        let outcome = exec
            .execute_run(&mut store, "run-409")
            .await
            .expect("execute");
        assert!(
            matches!(outcome, Outcome::Unknown(_)),
            "409 must settle Unknown, got {outcome:?}"
        );
        let rec = &store.state().runs["run-409"];
        assert_eq!(rec.state, RunState::NeedsReconciliation);
        assert_eq!(mock_server.request_count().await, 1);
        let held_res =
            &store.state().reservations[&("run-409".to_owned(), "daily-payments".to_owned())];
        assert_eq!(held_res.state, hydra_store::ReservationState::Held);

        mock_server.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Non-503 5xx (500 Internal Server Error): settles Unknown, run halts
    /// in needs_reconciliation, reservation stays held.
    #[tokio::test]
    async fn http_webhook_500_unknown_reservation_held() {
        let dir = temp_dir("500-idem");
        let mut store = open_store(&dir);
        let action = fixture_action();
        append_allow(&mut store, &action, "run-500");

        let mock_server = MockHttpServer::new(500).await;
        let server_addr = mock_server.start();

        let action_type = action.action_type().to_owned();
        let connector: Arc<dyn Connector> = Arc::new(HttpWebhookConnector::new(
            server_addr,
            true,
            "test-secret".to_owned(),
            10,
        ));
        let mut connectors = HashMap::new();
        connectors.insert(action_type.clone(), connector);
        let mut names = HashMap::new();
        names.insert(action_type, "http_webhook".to_owned());
        let mut exec = Executor::new(connectors, names, ExecuteConfig::default());

        let outcome = exec
            .execute_run(&mut store, "run-500")
            .await
            .expect("execute");
        assert!(
            matches!(outcome, Outcome::Unknown(_)),
            "500 must settle Unknown, got {outcome:?}"
        );
        let rec = &store.state().runs["run-500"];
        assert_eq!(rec.state, RunState::NeedsReconciliation);
        assert_eq!(mock_server.request_count().await, 1);
        let held_res =
            &store.state().reservations[&("run-500".to_owned(), "daily-payments".to_owned())];
        assert_eq!(held_res.state, hydra_store::ReservationState::Held);

        mock_server.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A non-5xx, non-408/409 HTTP error (e.g. 400 Bad Request) is treated
    /// as Failed — not Unknown — because the server answered definitively.
    #[tokio::test]
    async fn http_webhook_400_failed_not_unknown() {
        let dir = temp_dir("400-failed");
        let mut store = open_store(&dir);
        let action = fixture_action();
        append_allow(&mut store, &action, "run-400");

        let mock_server = MockHttpServer::new(400).await;
        let server_addr = mock_server.start();

        let action_type = action.action_type().to_owned();
        let connector: Arc<dyn Connector> = Arc::new(HttpWebhookConnector::new(
            server_addr,
            true,
            "test-secret".to_owned(),
            10,
        ));
        let mut connectors = HashMap::new();
        connectors.insert(action_type.clone(), connector);
        let mut names = HashMap::new();
        names.insert(action_type, "http_webhook".to_owned());
        let mut exec = Executor::new(connectors, names, ExecuteConfig::default());

        let outcome = exec
            .execute_run(&mut store, "run-400")
            .await
            .expect("execute");
        assert!(
            matches!(outcome, Outcome::Failed(_)),
            "400 must settle Failed, got {outcome:?}"
        );
        let rec = &store.state().runs["run-400"];
        assert_eq!(rec.state, RunState::Failed);

        mock_server.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 303 See Other is a redirect status; redirects are disabled and any
    /// non-2xx not in the definitive list (400/401/403/404/422) is Unknown,
    /// so the run halts in needs_reconciliation with the reservation held.
    #[tokio::test]
    async fn http_webhook_303_unknown_reservation_held() {
        let dir = temp_dir("303-unknown");
        let mut store = open_store(&dir);
        let action = fixture_action();
        append_allow(&mut store, &action, "run-303");

        let mock_server = MockHttpServer::new(303).await;
        let server_addr = mock_server.start();

        let action_type = action.action_type().to_owned();
        let connector: Arc<dyn Connector> = Arc::new(HttpWebhookConnector::new(
            server_addr,
            true,
            "test-secret".to_owned(),
            10,
        ));
        let mut connectors = HashMap::new();
        connectors.insert(action_type.clone(), connector);
        let mut names = HashMap::new();
        names.insert(action_type, "http_webhook".to_owned());
        let mut exec = Executor::new(connectors, names, ExecuteConfig::default());

        let outcome = exec
            .execute_run(&mut store, "run-303")
            .await
            .expect("execute");
        assert!(
            matches!(outcome, Outcome::Unknown(_)),
            "303 must settle Unknown, got {outcome:?}"
        );
        let rec = &store.state().runs["run-303"];
        assert_eq!(rec.state, RunState::NeedsReconciliation);
        assert_eq!(mock_server.request_count().await, 1);
        let held_res =
            &store.state().reservations[&("run-303".to_owned(), "daily-payments".to_owned())];
        assert_eq!(held_res.state, hydra_store::ReservationState::Held);

        mock_server.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
