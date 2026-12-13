//! `hydra-store` — SQLite WAL single-writer event store, SHA-256 hash
//! chaining, Ed25519 event signatures, atomic `head_path` checkpointing,
//! deterministic replay, and transactional cap reservations (PRD §4.7,
//! §4.8, §5 Phase 3).
//!
//! `events` is the sole source of truth; `runs`/`reservations` are
//! derived tables rebuilt by pure replay ([`replay`]) on every open.
//! Appends run inside a single `BEGIN IMMEDIATE` transaction together
//! with their payload row and derived-table updates, then the signed
//! head checkpoint is atomically advanced. `tokio` stays out until the
//! Phase 4 daemon; this crate is synchronous.

pub mod head;
pub mod replay;
pub mod store;
pub mod time_util;
pub mod verify;

mod error;

pub use error::{message, StoreError};
pub use head::{read_checkpoint, write_checkpoint, HeadCheckpoint};
pub use replay::{
    apply_event, data_fields_for, data_string, data_u64, is_known_kind, parse_event_body,
    run_state_str, EventBody, ReplayError, ReplayState, ReservationRecord, ReservationState,
    RunRecord, BODY_FIELDS, DATA_FIELDS, SCHEMA_VERSION,
};
pub use store::{
    append_approval, append_decision, append_resolve, parse_window_secs, ApprovalOutcome,
    CapReservationSpec, DecisionAppend, EventStore, NewEvent, ReadonlyStore, StoreOptions,
    StoredEvent,
};
pub use verify::{verify_chain, FailureKind, VerifyFailure, VerifyReport};
