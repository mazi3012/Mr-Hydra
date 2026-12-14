//! `hydra-runtime` — intent -> execute -> result protocol, in-process
//! connectors (`mock`, `http_webhook`), crash recovery, `spawn_guard`
//! supervision (Phase 6), static YAML workflows + LLM adapters
//! (`mock`, OpenAI-compatible) and checkpointed runner (Phase 7, §4.13).
//!
//! Phase 5 implements the Connector trait and the safe execution
//! protocol (PRD §4.9–§4.12, §5.1–§5.4). Phase 6.1 adds `spawn_guard`
//! (`FutureExt::catch_unwind` over spawned workers, T18). No external
//! `hydra-head-*` processes exist in v1 (§1.2).

pub mod connector;
pub mod executor;
pub mod http_webhook;
pub mod llm;
pub mod mock;
pub mod spawn_guard;
pub mod supervision;
pub mod workflow_runner;

pub use connector::{build_connector, Connector, ConnectorError, Outcome};
pub use executor::{idempotency_key, ExecuteConfig, ExecutionError, Executor};
pub use http_webhook::HttpWebhookConnector;
pub use llm::{
    build_llm_adapter, LlmAdapter, LlmError, LlmOutput, MockLlmAdapter, OpenAiCompatibleAdapter,
};
pub use mock::MockConnector;
pub use spawn_guard::{guarded, run_guarded, spawn_guard, GuardError};
pub use supervision::{
    record_worker_failure, run_supervised, run_supervised_with_retry, BackoffPolicy,
    FailureDisposition, FailureTracker, SupervisedOutcome, WorkerFailure, WorkerResult,
    FAILURE_WINDOW_SECS, MAX_FAILURES_IN_WINDOW,
};
pub use workflow_runner::{
    parse_workflow_document, workflow_runner_for_file, WorkflowOutcome, WorkflowRunError,
    WorkflowRunner,
};

// Re-export for convenience of downstream crates
pub use hydra_core::ActionRequest;
pub use hydra_store::{DecisionAppend, EventStore, StoreError};

/// Deterministic crash point (§5.4), active only with the
/// `failpoints` cargo feature.
///
/// When `$HYDRA_FAILPOINT` equals the given name, the current process
/// is terminated with `SIGKILL` (via `kill(2)` on its own pid) — a
/// real process termination, so OS buffers, SQLite WAL, and the mock
/// ledger all observe exactly what a power-loss crash leaves behind.
/// The T14–T17 tests spawn real `hydra serve` children with this
/// set and kill them mid-protocol.
#[macro_export]
macro_rules! failpoint {
    ($name:expr) => {{
        #[cfg(feature = "failpoints")]
        {
            if std::env::var("HYDRA_FAILPOINT").ok().as_deref() == Some($name) {
                // SAFETY: `kill` with our own pid and SIGKILL; the
                // process dies on delivery. abort() is the belt-and-
                // braces fallback if the syscall itself fails.
                unsafe {
                    let _ = $crate::libc_kill(std::process::id());
                    std::process::abort();
                }
            }
        }
    }};
}

#[cfg(feature = "failpoints")]
unsafe fn libc_kill(pid: u32) -> i32 {
    extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    // SAFETY: raw libc call; pid is this process, sig 9 = SIGKILL.
    unsafe { kill(i32::try_from(pid).unwrap_or(0), 9) }
}
