//! Typed errors for `hydra-store` (PRD §4.8).
//!
//! Every error on the storage path is fail-closed: callers (CLI,
//! daemon-to-come) must map these to exit 2 / HTTP 503 and never to a
//! decision (PRD §0).

use std::path::PathBuf;

use thiserror::Error;

/// Errors from opening, appending to, reading, or verifying the store.
#[derive(Debug, Error)]
pub enum StoreError {
    /// SQLite failure (rusqlite). Includes the `BEGIN IMMEDIATE`
    /// single-writer contention surface.
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    /// Filesystem failure (DB file, lock file, head checkpoint).
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    /// Another writer already holds the exclusive `data_dir` lock (§4.8
    /// single-writer discipline). The second opener must fail, never
    /// queue silently.
    #[error(
        "store at {path} is already in use by another process; only one writer may open it at a time"
    )]
    Locked { path: PathBuf },
    /// The `head_path` checkpoint file does not exist.
    #[error("head checkpoint missing at {path}")]
    HeadMissing { path: PathBuf },
    /// An append attempted an illegal §4.9 transition (see
    /// [`crate::replay::ReplayError`]).
    #[error("replay error: {0}")]
    Replay(#[from] crate::replay::ReplayError),
    /// A stored event body failed strict §4.8 validation during open
    /// replay (tampering or corruption — fail closed, never skip).
    #[error("stored event seq {seq} failed validation: {message}")]
    InvalidStoredEvent { seq: i64, message: String },
    /// JCS canonicalization failed (should be unreachable for validated
    /// bodies; still fail closed).
    #[error("canonicalization error: {0}")]
    Canonicalize(#[from] hydra_core::CanonicalizeError),
    /// Ed25519 key/signature failure.
    #[error("crypto error: {0}")]
    Crypto(#[from] hydra_core::CryptoError),
    /// Caller misuse (e.g. unknown kind, duplicate `request_id`
    /// conflict detected before any write, cap amount overflow).
    #[error("{0}")]
    Message(String),
}

/// Convenience constructor for [`StoreError::Message`].
pub fn message(text: impl Into<String>) -> StoreError {
    StoreError::Message(text.into())
}
