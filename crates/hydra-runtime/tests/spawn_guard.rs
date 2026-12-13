//! Phase 6.1 `spawn_guard` tests (PRD §5 Phase 6.1, T18).
//!
//! T18: "A panicking worker task is caught by `spawn_guard` without
//! crashing the daemon." The daemon (the test task playing that role)
//! spawns a worker that panics, receives `GuardError::Panicked` from
//! the join handle, and keeps functioning — proven by a subsequent
//! normal worker completing on the same runtime. The inline
//! `run_guarded` form and the bare `guarded` wrapper get the same
//! treatment. No `worker_failed` event is asserted: recording it (with
//! the rolling 60 s count) is 6.2's scope.

use hydra_runtime::{guarded, run_guarded, spawn_guard, GuardError};

/// T18 (spawned form): a panicking worker is caught by `spawn_guard`;
/// the spawning task survives and can still run workers afterwards.
#[tokio::test]
async fn t18_spawn_guard_catches_panicking_worker_daemon_survives() {
    let handle = spawn_guard("chaos-worker", async {
        panic!("boom from worker");
    });
    let joined = handle.await.expect("spawned task itself must not fail");
    match joined {
        Err(GuardError::Panicked { worker, message }) => {
            assert_eq!(worker, "chaos-worker");
            assert_eq!(message, "boom from worker");
        }
        other => panic!("expected GuardError::Panicked, got {other:?}"),
    }

    // Daemon-survival proof: the same runtime/tasks keep working.
    let next = spawn_guard("healthy-worker", async { 42_i32 }).await;
    assert!(
        matches!(next, Ok(Ok(42))),
        "expected Ok(Ok(42)), got {next:?}"
    );
}

/// A panic in an awaited sub-future (after a yield point) is caught
/// the same way — the guard wraps polling, not just construction.
#[tokio::test]
async fn panic_after_await_point_is_caught() {
    let joined = spawn_guard("sleeper-then-boom", async {
        tokio::task::yield_now().await;
        panic!("late boom");
    })
    .await
    .expect("task join");
    match joined {
        Err(GuardError::Panicked { worker, message }) => {
            assert_eq!(worker, "sleeper-then-boom");
            assert_eq!(message, "late boom");
        }
        other => panic!("expected GuardError::Panicked, got {other:?}"),
    }
}

/// Inline form: `run_guarded` returns the worker's value on success
/// and `GuardError::Panicked` on panic, without unwinding to the
/// caller.
#[tokio::test]
async fn run_guarded_inline_ok_and_panic() {
    let ok: Result<i32, GuardError> = run_guarded("inline-ok", async { 7 }).await;
    assert!(matches!(ok, Ok(7)), "expected Ok(7), got {ok:?}");

    let err: Result<i32, GuardError> = run_guarded("inline-boom", async {
        panic!("inline boom");
    })
    .await;
    match err {
        Err(GuardError::Panicked { worker, message }) => {
            assert_eq!(worker, "inline-boom");
            assert_eq!(message, "inline boom");
        }
        other => panic!("expected GuardError::Panicked, got {other:?}"),
    }
}

/// `String` panic payloads (from `panic!` with formatting) keep
/// their message through `run_guarded`, and the bare `guarded()`
/// wrapper returns `Ok(output)` / `Err(payload)` like
/// `FutureExt::catch_unwind` itself.
#[tokio::test]
async fn guarded_wrapper_and_string_payload() {
    let joined = spawn_guard("formatted-boom", async {
        let n = 9;
        panic!("formatted boom {n}");
    })
    .await
    .expect("task join");
    match joined {
        Err(GuardError::Panicked { message, .. }) => {
            assert_eq!(message, "formatted boom 9");
        }
        other => panic!("expected GuardError::Panicked, got {other:?}"),
    }

    let ready = guarded(std::future::ready(1_i32)).await;
    assert!(matches!(ready, Ok(1)), "expected Ok(1), got {ready:?}");
    let panicked: Result<i32, Box<dyn std::any::Any + Send>> =
        guarded(async { panic!("async-block boom") }).await;
    assert!(panicked.is_err(), "expected Err payload, got {panicked:?}");
}
