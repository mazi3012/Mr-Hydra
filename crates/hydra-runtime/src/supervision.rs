//! Supervision policy — step deadlines, jittered backoff, the
//! windowed restart limit, and `dead_letter` (Phase 6.2, PRD §5
//! Phase 6.2, §4.9 "Supervision", T19–T20). Builds on the 6.1
//! `spawn_guard` (`crate::spawn_guard`): the guard converts a panic
//! into an error; this module classifies worker failures (panic vs
//! deadline), records them as §4.8 `worker_failed` events with a
//! rolling 60 s failure count, computes jittered exponential
//! backoff, and transitions a run to `dead_letter` at the budget
//! limit (§4.9 transition table rows 13–14).
//!
//! **Where the count comes from:** the authoritative
//! `failure_count_60s` is computed by scanning the committed
//! `worker_failed` events in the store (plus the failure being
//! recorded), so the count survives restarts and cannot drift from
//! the log. [`FailureTracker`] is an in-memory cache of the same
//! events (rebuilt from the log at startup via
//! [`FailureTracker::rebuild`]) for cheap previews.
//!
//! **Where backoff is slept:** the synchronous executor
//! (`crate::executor`) never sleeps under the store lock — it
//! records the failure, surfaces the computed delay via
//! `Executor::pending_backoff`, and settles the attempt as today
//! (a deadline/panic settles `unknown` → `needs_reconciliation`,
//! exactly as Phase 5/T17 pin). Background/step workers use
//! [`run_supervised_with_retry`], which sleeps the jittered delay
//! between rounds and commits every failure as it happens.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::time::Duration;

use chrono::{DateTime, Utc};
use hydra_core::RunState;
use hydra_store::time_util;
use hydra_store::{run_state_str, EventStore, NewEvent, ReservationState, StoreError};
use serde_json::{Map, Value};

use crate::spawn_guard::{run_guarded, GuardError};

/// Restart budget (PRD §4.9): at this many failures within the
/// rolling window the run transitions to `dead_letter`.
pub const MAX_FAILURES_IN_WINDOW: u64 = 5;

/// Rolling failure window in seconds (PRD §4.9): failures with
/// `ts > now - 60s` count (strictly-greater lower bound, matching
/// the §4.4 rolling-window convention).
pub const FAILURE_WINDOW_SECS: i64 = 60;

/// Jittered exponential backoff parameters (PRD §5 Phase 6.2):
/// `delay(n, u) = min(cap, base * 2^(n-1)) * u` for `n >= 1`
/// failures in the window and `u ~ U[0, 1]` ("full jitter").
#[derive(Debug, Clone)]
pub struct BackoffPolicy {
    /// Delay scale for the first failure (before jitter).
    pub base: Duration,
    /// Hard ceiling on the pre-jitter exponential term.
    pub cap: Duration,
}

impl Default for BackoffPolicy {
    fn default() -> Self {
        Self {
            base: Duration::from_millis(100),
            cap: Duration::from_secs(30),
        }
    }
}

impl BackoffPolicy {
    /// The backoff delay after `failures_in_window` failures, given
    /// a uniform draw `uniform in [0, 1]` (clamped; `NaN` reads as
    /// 0). Pure and deterministic for a given draw — the entropy
    /// lives only in [`BackoffPolicy::next_delay`]. Never panics:
    /// the exponential term saturates at `cap`.
    #[must_use]
    pub fn delay(&self, failures_in_window: u64, uniform: f64) -> Duration {
        if self.base.is_zero() || self.cap.is_zero() {
            return Duration::ZERO;
        }
        let u = if uniform.is_nan() {
            0.0
        } else {
            uniform.clamp(0.0, 1.0)
        };
        let exponent = u32::try_from(failures_in_window.saturating_sub(1).min(31)).unwrap_or(31);
        let factor = 1u32.checked_shl(exponent).unwrap_or(u32::MAX);
        let scaled = self.base.checked_mul(factor).unwrap_or(self.cap);
        scaled.min(self.cap).mul_f64(u)
    }

    /// [`BackoffPolicy::delay`] with a fresh OS-random uniform draw
    /// (`rand 0.8.6`, the version already pinned in Cargo.lock).
    #[must_use]
    pub fn next_delay(&self, failures_in_window: u64) -> Duration {
        use rand::Rng as _;
        let uniform: f64 = rand::thread_rng().gen_range(0.0..=1.0);
        self.delay(failures_in_window, uniform)
    }

    /// Whether `failures_in_window` failures exhaust the restart
    /// budget (`dead_letter`, PRD §4.9).
    #[must_use]
    pub const fn is_terminal(&self, failures_in_window: u64) -> bool {
        failures_in_window >= MAX_FAILURES_IN_WINDOW
    }
}

/// In-memory cache of `worker_failed` timestamps per run, for cheap
/// failure-count previews. The committed log is the source of
/// truth (see module docs); rebuild with
/// [`FailureTracker::rebuild`] at startup.
#[derive(Debug, Default)]
pub struct FailureTracker {
    failures: HashMap<String, VecDeque<DateTime<Utc>>>,
}

impl FailureTracker {
    /// An empty tracker.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a failure for `run_id` at `now`; returns the number of
    /// failures inside the rolling window (including this one).
    pub fn record(&mut self, run_id: &str, now: DateTime<Utc>) -> u64 {
        let cutoff = time_util::sub_secs(now, FAILURE_WINDOW_SECS);
        let queue = self.failures.entry(run_id.to_owned()).or_default();
        while queue.front().is_some_and(|t| *t <= cutoff) {
            queue.pop_front();
        }
        queue.push_back(now);
        queue.len() as u64
    }

    /// Failures for `run_id` inside the rolling window at `now`,
    /// without mutating the tracker.
    #[must_use]
    pub fn failures_in_window(&self, run_id: &str, now: DateTime<Utc>) -> u64 {
        let cutoff = time_util::sub_secs(now, FAILURE_WINDOW_SECS);
        self.failures.get(run_id).map_or(0, |queue| {
            queue.iter().filter(|t| **t > cutoff).count() as u64
        })
    }

    /// Whether `run_id` has exhausted the restart budget at `now`.
    #[must_use]
    pub fn is_exhausted(&self, run_id: &str, now: DateTime<Utc>) -> bool {
        self.failures_in_window(run_id, now) >= MAX_FAILURES_IN_WINDOW
    }

    /// Forget all recorded failures for `run_id` (worker recovered).
    pub fn reset(&mut self, run_id: &str) {
        self.failures.remove(run_id);
    }

    /// Rebuild the cache from the committed `worker_failed` events
    /// (startup; replay-pure inputs only — event timestamps).
    ///
    /// # Errors
    /// Store read failures propagate fail-closed.
    pub fn rebuild(&mut self, store: &EventStore) -> Result<(), StoreError> {
        self.failures.clear();
        for ev in store.read_all()? {
            let Ok(body) = hydra_store::parse_event_body(&ev.body) else {
                continue;
            };
            if body.kind != "worker_failed" {
                continue;
            }
            let Some(run_id) = body.run_id else { continue };
            let Ok(ts) = time_util::parse_rfc3339(&body.ts) else {
                continue;
            };
            self.failures.entry(run_id).or_default().push_back(ts);
        }
        Ok(())
    }
}

/// Count `worker_failed` events for `run_id` inside the rolling
/// window at `now`, scanning the committed log (authoritative).
fn count_failures_in_window(
    store: &EventStore,
    run_id: &str,
    now: DateTime<Utc>,
) -> Result<u64, StoreError> {
    let cutoff = time_util::sub_secs(now, FAILURE_WINDOW_SECS);
    let mut count = 0u64;
    for ev in store.read_all()? {
        let Ok(body) = hydra_store::parse_event_body(&ev.body) else {
            continue;
        };
        if body.kind != "worker_failed" || body.run_id.as_deref() != Some(run_id) {
            continue;
        }
        if let Ok(ts) = time_util::parse_rfc3339(&body.ts) {
            if ts > cutoff {
                count += 1;
            }
        }
    }
    Ok(count)
}

/// Outcome of recording one worker failure
/// ([`record_worker_failure`]).
#[derive(Debug, Clone, PartialEq)]
pub enum FailureDisposition {
    /// Budget remains: retry may proceed after `delay` (jittered
    /// backoff for the failure just recorded).
    RetryAfter {
        /// Sleep this long before the next round/attempt.
        delay: Duration,
        /// Failures inside the rolling window, including this one.
        failure_count_60s: u64,
    },
    /// Budget exhausted: the run has been transitioned to
    /// `dead_letter` in the same append batch.
    DeadLettered {
        /// Failures inside the rolling window, including this one.
        failure_count_60s: u64,
    },
}

/// Commit the §4.8 `worker_failed` event for one worker failure
/// and, at the budget limit, the §4.9 `dead_letter` transition —
/// in one append batch:
///
/// - `worker_failed {worker, attempt, error, failure_count_60s}`
///   always (count = committed in-window failures + this one).
/// - At 5 failures / 60 s from `executing` or
///   `needs_reconciliation`: `run_state_changed -> dead_letter`,
///   plus `reservation_released (execution_failed)` for every held
///   reservation when leaving `executing`. From
///   `needs_reconciliation` the reservation stays `held` (PRD §4.9:
///   operator must still resolve).
/// - Below the limit the run state is untouched; the caller
///   settles the attempt itself (the executor commits
///   `result_recorded (unknown)`).
///
/// `from_state` is the run's state at failure time (the executor
/// passes the post-intent state, `executing`). The tracker is
/// updated only after the append commits.
///
/// # Errors
/// Store faults (including replay rejecting the batch) fail
/// closed: nothing is counted or transitioned.
/// One observed worker failure to record
/// ([`record_worker_failure`]).
#[derive(Debug, Clone)]
pub struct WorkerFailure {
    /// Guarded worker name (the §4.8 `worker_failed.worker` field).
    pub worker: String,
    /// Run the worker belongs to.
    pub run_id: String,
    /// Attempt number that failed (the `worker_failed.attempt`).
    pub attempt: i64,
    /// Rendered failure reason (the `worker_failed.error` field).
    pub error: String,
    /// Run state at failure time (drives the `dead_letter` row).
    pub from_state: RunState,
}

pub fn record_worker_failure(
    store: &mut EventStore,
    tracker: &mut FailureTracker,
    policy: &BackoffPolicy,
    failure: &WorkerFailure,
) -> Result<FailureDisposition, StoreError> {
    let WorkerFailure {
        worker,
        run_id,
        attempt,
        error,
        from_state,
    } = failure;
    let (worker, run_id, error) = (worker.as_str(), run_id.as_str(), error.as_str());
    let attempt = *attempt;
    let from_state = *from_state;
    let now = time_util::now();
    let failure_count_60s = count_failures_in_window(store, run_id, now)? + 1;

    let mut data = Map::new();
    data.insert("worker".to_owned(), Value::String(worker.to_owned()));
    data.insert(
        "attempt".to_owned(),
        Value::Number(u64::try_from(attempt).unwrap_or(0).into()),
    );
    data.insert("error".to_owned(), Value::String(error.to_owned()));
    data.insert(
        "failure_count_60s".to_owned(),
        Value::Number(failure_count_60s.into()),
    );
    let mut batch = vec![NewEvent::new(
        "worker_failed",
        Some(run_id.to_owned()),
        data,
    )];

    let dead_letter = policy.is_terminal(failure_count_60s)
        && matches!(
            from_state,
            RunState::Executing | RunState::NeedsReconciliation
        );
    let disposition = if dead_letter {
        let mut changed = Map::new();
        changed.insert(
            "from_state".to_owned(),
            Value::String(run_state_str(from_state).to_owned()),
        );
        changed.insert(
            "to_state".to_owned(),
            Value::String(run_state_str(RunState::DeadLetter).to_owned()),
        );
        batch.push(NewEvent::new(
            "run_state_changed",
            Some(run_id.to_owned()),
            changed,
        ));
        if from_state == RunState::Executing {
            let held_caps: Vec<String> = store
                .state()
                .reservations
                .iter()
                .filter(|((r, _), rec)| r == run_id && rec.state == ReservationState::Held)
                .map(|((_, cap), _)| cap.clone())
                .collect();
            for cap_id in held_caps {
                let mut release = Map::new();
                release.insert("cap_id".to_owned(), Value::String(cap_id));
                release.insert(
                    "reason".to_owned(),
                    Value::String("execution_failed".to_owned()),
                );
                batch.push(NewEvent::new(
                    "reservation_released",
                    Some(run_id.to_owned()),
                    release,
                ));
            }
        }
        FailureDisposition::DeadLettered { failure_count_60s }
    } else {
        FailureDisposition::RetryAfter {
            delay: policy.next_delay(failure_count_60s),
            failure_count_60s,
        }
    };

    store.append(batch)?;
    tracker.record(run_id, now);
    Ok(disposition)
}

/// Single-shot supervised classification of one worker future:
/// completed, panicked (caught by the 6.1 guard), or exceeded its
/// step deadline (future dropped — clean abandonment, T20).
#[derive(Debug)]
pub enum WorkerResult<T> {
    /// The worker finished inside its deadline.
    Completed(T),
    /// The worker panicked; the guard caught it.
    Panicked {
        /// Rendered failure (`worker "<name>" panicked: <message>`).
        error: String,
    },
    /// The worker exceeded `deadline` and was abandoned (dropped).
    DeadlineExceeded {
        /// Rendered failure (`worker "<name>" exceeded deadline …`).
        error: String,
    },
}

/// Run `future` under the step deadline and the 6.1 panic guard
/// (§4.9 supervision). The deadline is the outer `tokio::time::
/// timeout`: on expiry the guarded future — and with it the worker
/// future — is dropped, so a hung worker is abandoned cleanly and
/// any late result is discarded (the attempt fence, §4.9).
#[must_use = "the supervised result must be acted on (recorded or retried)"]
pub async fn run_supervised<T, F>(
    worker_name: impl Into<String> + Send,
    deadline: Duration,
    future: F,
) -> WorkerResult<T>
where
    F: Future<Output = T>,
{
    let worker = worker_name.into();
    match tokio::time::timeout(deadline, run_guarded(worker.clone(), future)).await {
        Ok(Ok(output)) => WorkerResult::Completed(output),
        Ok(Err(GuardError::Panicked { message, .. })) => WorkerResult::Panicked {
            error: format!("worker {worker:?} panicked: {message}"),
        },
        Err(_elapsed) => WorkerResult::DeadlineExceeded {
            error: format!("worker {worker:?} exceeded deadline {deadline:?}"),
        },
    }
}

/// Final outcome of [`run_supervised_with_retry`].
#[derive(Debug)]
pub enum SupervisedOutcome<T> {
    /// A round completed inside its deadline.
    Completed(T),
    /// The restart budget was exhausted; the run is `dead_letter`.
    DeadLettered {
        /// Rendered failure of the terminal round.
        error: String,
        /// Failures inside the rolling window at exhaustion.
        failure_count_60s: u64,
    },
}

/// Run a worker under supervision with jittered-backoff retries
/// (§4.9/Phase 6.2): each round runs under `deadline` + the panic
/// guard ([`run_supervised`]); each failure is committed via
/// [`record_worker_failure`] immediately (so the audit log carries
/// every `worker_failed`), then the jittered delay is slept before
/// the next round. Returns on the first completion
/// ([`SupervisedOutcome::Completed`], tracker reset) or when the
/// budget is exhausted ([`SupervisedOutcome::DeadLettered`]).
///
/// `make_future` builds a fresh future per round. `run_id` must
/// name a run in `store` (its live state drives the `dead_letter`
/// transition; an unknown run fails closed at the terminal round).
///
/// # Errors
/// Store faults propagate fail-closed.
pub async fn run_supervised_with_retry<T, F, Fut>(
    store: &mut EventStore,
    tracker: &mut FailureTracker,
    policy: &BackoffPolicy,
    deadline: Duration,
    worker_name: &str,
    run_id: &str,
    mut make_future: F,
) -> Result<SupervisedOutcome<T>, StoreError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = T>,
{
    loop {
        match run_supervised(worker_name, deadline, make_future()).await {
            WorkerResult::Completed(value) => {
                tracker.reset(run_id);
                return Ok(SupervisedOutcome::Completed(value));
            }
            WorkerResult::Panicked { error } | WorkerResult::DeadlineExceeded { error } => {
                let (attempt, from_state) = match store.state().runs.get(run_id) {
                    Some(rec) => (rec.attempt.max(1), rec.state),
                    None => (1, RunState::Executing),
                };
                match record_worker_failure(
                    store,
                    tracker,
                    policy,
                    &WorkerFailure {
                        worker: worker_name.to_owned(),
                        run_id: run_id.to_owned(),
                        attempt,
                        error: error.clone(),
                        from_state,
                    },
                )? {
                    FailureDisposition::RetryAfter { delay, .. } => {
                        tokio::time::sleep(delay).await;
                    }
                    FailureDisposition::DeadLettered { failure_count_60s } => {
                        return Ok(SupervisedOutcome::DeadLettered {
                            error,
                            failure_count_60s,
                        });
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(secs: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(secs, 0).expect("valid timestamp")
    }

    #[test]
    fn backoff_delay_table() {
        let policy = BackoffPolicy {
            base: Duration::from_millis(100),
            cap: Duration::from_secs(30),
        };
        // n=1: base * u; n=0 reads as the first-failure scale.
        assert_eq!(policy.delay(0, 1.0), Duration::from_millis(100));
        assert_eq!(policy.delay(1, 1.0), Duration::from_millis(100));
        assert_eq!(policy.delay(1, 0.0), Duration::ZERO);
        assert_eq!(policy.delay(1, 0.5), Duration::from_millis(50));
        // Exponential doubling, then jitter scaling.
        assert_eq!(policy.delay(2, 1.0), Duration::from_millis(200));
        assert_eq!(policy.delay(3, 0.5), Duration::from_millis(200));
        assert_eq!(policy.delay(5, 1.0), Duration::from_millis(1600));
        // Saturation at the cap — and no overflow panic, ever.
        assert_eq!(policy.delay(100, 1.0), Duration::from_secs(30));
        assert_eq!(policy.delay(u64::MAX, 1.0), Duration::from_secs(30));
        // Out-of-range draws clamp; NaN reads as 0.
        assert_eq!(policy.delay(2, 2.0), Duration::from_millis(200));
        assert_eq!(policy.delay(2, f64::NAN), Duration::ZERO);
        // Zero base/cap short-circuits.
        let zero = BackoffPolicy {
            base: Duration::ZERO,
            cap: Duration::from_secs(30),
        };
        assert_eq!(zero.delay(3, 1.0), Duration::ZERO);
    }

    #[test]
    fn backoff_next_delay_stays_in_bounds() {
        let policy = BackoffPolicy::default();
        for failures in [1_u64, 2, 5, 40] {
            for _ in 0..50 {
                let delay = policy.next_delay(failures);
                assert!(
                    delay <= policy.cap,
                    "delay {delay:?} exceeds cap for {failures} failures"
                );
            }
        }
        assert!(!policy.is_terminal(4));
        assert!(policy.is_terminal(5));
        assert!(policy.is_terminal(6));
    }

    #[test]
    fn tracker_window_prunes_strictly() {
        let mut tracker = FailureTracker::new();
        let t0 = at(1_797_292_800);
        assert_eq!(tracker.record("run-1", t0), 1);
        assert_eq!(tracker.record("run-1", time_util::add_secs(t0, 30)), 2);
        // t0 is now 61s old: outside the (now-60s, now] window.
        assert_eq!(tracker.record("run-1", time_util::add_secs(t0, 61)), 2);
        // Boundary: a failure exactly 60s old does not count.
        assert_eq!(
            tracker.failures_in_window("run-1", time_util::add_secs(t0, 91)),
            1
        );
        // Everything ages out; a fresh failure restarts the count.
        assert_eq!(tracker.record("run-1", time_util::add_secs(t0, 200)), 1);
        assert!(!tracker.is_exhausted("run-1", time_util::add_secs(t0, 200)));
        // Reset (worker recovered) clears the run.
        tracker.reset("run-1");
        assert_eq!(
            tracker.failures_in_window("run-1", time_util::add_secs(t0, 200)),
            0
        );
        // Other runs are independent.
        assert_eq!(tracker.record("run-2", t0), 1);
        assert_eq!(
            tracker.failures_in_window("run-1", time_util::add_secs(t0, 200)),
            0
        );
    }

    #[test]
    fn tracker_exhaustion_at_five() {
        let mut tracker = FailureTracker::new();
        let t0 = at(1_797_292_800);
        for i in 1..=5_u64 {
            assert_eq!(
                tracker.record("run-x", time_util::add_secs(t0, i64::try_from(i).unwrap())),
                i
            );
        }
        assert!(tracker.is_exhausted("run-x", time_util::add_secs(t0, 10)));
    }
}
