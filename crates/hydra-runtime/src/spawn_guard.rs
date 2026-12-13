//! `spawn_guard` — worker supervision, Phase 6.1 (PRD §5 Phase 6.1,
//! §4.9 "Supervision", T18).
//!
//! A worker future is wrapped in `FutureExt::catch_unwind()` (verified
//! against the pinned `futures-util` 0.3.34 source: the `catch_unwind`
//! method requires `UnwindSafe`, so callers' futures are adapted with
//! `AssertUnwindSafe` here) and, for spawned workers, run via
//! `tokio::spawn`. A panic while polling the future unwinds into the
//! guard and comes back as [`GuardError::Panicked`] — the spawning
//! task (the daemon) keeps running instead of crashing (T18).
//!
//! Required precondition: `panic = "unwind"` in the workspace profiles
//! (`Cargo.toml` root, PRD §3.2) — with `panic = "abort"` no guard
//! could ever catch anything.
//!
//! Scope of 6.1: the guard only *converts* a panic into an error. It
//! commits nothing and schedules nothing. Phase 6.2
//! (`crate::supervision`) builds on it: step deadlines, jittered
//! backoff, the §4.8 `worker_failed` event with its rolling 60 s
//! count, and the 5-failures/60 s `dead_letter` transition. Phase
//! 6.3 faults a named worker through `spawn_guard` from the
//! `POST /v1/chaos/kill` handler (in `hydra-server`), so a chaos
//! panic is caught the same way and the daemon survives.
//!
//! Note on cancellation: the guard catches *panics* during polling.
//! A task that is aborted or whose future is dropped (e.g. a hung
//! worker abandoned at its deadline in 6.2) still surfaces as a
//! dropped future / `JoinError::Cancelled`, not as `GuardError` —
//! that abandonment path is 6.2's, by design (§4.9: the underlying
//! future is dropped and its late result fails the attempt fence).

use std::any::Any;
use std::future::Future;
use std::panic::AssertUnwindSafe;

use futures_util::future::FutureExt;

/// A guarded worker panicked. The panic payload is rendered as a
/// plain message (`&str` / `String` payloads verbatim, anything else
/// as `"unknown panic payload"`).
#[derive(Debug, thiserror::Error)]
pub enum GuardError {
    /// The worker future panicked while being polled.
    #[error("worker {worker:?} panicked: {message}")]
    Panicked {
        /// Name of the guarded worker (the §4.8 `worker_failed.worker`
        /// field 6.2 will record).
        worker: String,
        /// Panic message extracted from the payload.
        message: String,
    },
}

fn panic_message(payload: &(dyn Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_owned()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "unknown panic payload".to_owned()
    }
}

/// Wrap `future` so a panic during polling resolves to `Err(payload)`
/// instead of unwinding into the caller (`FutureExt::catch_unwind`
/// over `AssertUnwindSafe`, §5 Phase 6.1).
pub fn guarded<F>(future: F) -> impl Future<Output = Result<F::Output, Box<dyn Any + Send>>>
where
    F: Future,
{
    AssertUnwindSafe(future).catch_unwind()
}

/// Run `future` under the guard, naming the worker for diagnostics:
/// `Ok(output)` on completion, `Err(GuardError::Panicked)` on panic.
///
/// This is the inline (non-spawned) form — usable wherever a future
/// is awaited directly. Fail-closed boundary: on `Err` the caller
/// must treat the worker as failed (6.2 records `worker_failed` and
/// applies backoff / `dead_letter`); the guard itself has no side
/// effect.
pub async fn run_guarded<F>(
    worker: impl Into<String> + Send,
    future: F,
) -> Result<F::Output, GuardError>
where
    F: Future,
{
    let worker = worker.into();
    match guarded(future).await {
        Ok(output) => Ok(output),
        Err(payload) => Err(GuardError::Panicked {
            worker,
            message: panic_message(&*payload),
        }),
    }
}

/// Spawn `future` on the tokio runtime under the guard (§5 Phase 6.1):
/// the returned handle resolves to `Ok(Err(GuardError::Panicked))`
/// for a panicking worker, so the daemon survives it (T18). A
/// `JoinError` still means the task itself was aborted/cancelled —
/// never a worker panic.
///
/// # Panics
/// Panics outside the runtime context like `tokio::spawn` itself
/// (there is no current runtime); worker panics are caught.
pub fn spawn_guard<F>(
    worker: impl Into<String> + Send + 'static,
    future: F,
) -> tokio::task::JoinHandle<Result<F::Output, GuardError>>
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    tokio::spawn(run_guarded(worker, future))
}
