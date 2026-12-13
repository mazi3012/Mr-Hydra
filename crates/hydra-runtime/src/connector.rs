//! Connector trait and outcome type, PRD §4.10.
//!
//! The `Connector` trait is the bridge between Hydra's execution protocol
//! and the side-effecting operation an agent requests. v1 ships two
//! built-in in-process connectors: `mock` and `http_webhook`. No external
//! `hydra-head-*` processes exist in v1 (deferred to v1.5, PRD §1.2).

use hydra_core::ActionRequest;
use serde_json::Value;
use std::fmt;

/// Outcome returned by a `Connector::execute` call.
///
/// - `Success(v)` — the side effect completed successfully; `v` is any
///   JSON value the connector chooses to return (often a status or
///   acknowledgement). The executor commits `result_recorded` with
///   `outcome: succeeded` and the returned value as `detail`.
/// - `Failed(s)` — the side effect explicitly failed; `s` is a human-readable
///   reason. The executor commits `result_recorded` with
///   `outcome: failed` and `detail: s`.
/// - `Unknown(s)` — the side effect outcome is unknown (e.g. a crash or
///   timeout). The executor commits `result_recorded` with
///   `outcome: unknown` and `detail: s`; the run transitions to
///   `needs_reconciliation` for operator resolution.
#[derive(Debug, Clone, PartialEq)]
pub enum Outcome {
    Success(Value),
    Failed(String),
    Unknown(String),
}

impl fmt::Display for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Outcome::Success(_) => write!(f, "Success"),
            Outcome::Failed(s) => write!(f, "Failed({})", s),
            Outcome::Unknown(s) => write!(f, "Unknown({})", s),
        }
    }
}

/// A side-effecting connector that Hydra invokes during the execution protocol.
///
/// The execution protocol (§4.9 steps 1–4) is:
///
/// 1. Re-verify the stored payload SHA-256 equals the approved `action_hash`.
/// 2. Commit an `intent_recorded` event containing `idempotency_key` and
///    current `attempt`.
/// 3. Verify `attempt` is still the run's current attempt, then invoke
///    `Connector::execute(&action_request, &idempotency_key)`.
/// 4. Verify `attempt` is still current, then commit the `result_recorded`
///    event with the returned `Outcome`.
///
/// `idempotent()` must return `true` iff the connector can safely be
/// retried with the same idempotency key (the `mock` connector returns
/// `true`; `http_webhook` returns `true` only when its config has
/// `idempotent: true`).
pub trait Connector: Send + Sync {
    /// Returns whether this connector is idempotent.
    ///
    /// Idempotent connectors may be retried with the same
    /// `idempotency_key`; the executor will re-invoke them if a crash
    /// occurs between steps 2 and 4 and the attempt fence still permits
    /// it. Non-idempotent connectors trigger `needs_reconciliation` on
    /// retry.
    fn idempotent(&self) -> bool;

    /// Execute the given action request, authenticated by the signing key.
    ///
    /// The `key` parameter is the Ed25519 signing key used to verify the
    /// action's `action_hash`. This is informational for the connector;
    /// the actual `action_hash` verification is performed by the executor
    /// before calling `execute`.
    ///
    /// Returns the outcome of the side effect. The executor will only
    /// commit a result if the run's `attempt` has not advanced since this
    /// call began (attempt fencing, T17).
    async fn execute(&self, action: &ActionRequest, key: &str) -> Outcome;
}

/// A convenience struct holding the configuration for a connector block
/// as parsed from `hydra.yaml` (§4.2). Populated by `hydra-policy`.
#[derive(Debug, Clone)]
pub struct ConnectorConfig {
    /// The concrete connector kind: `mock`, `http_webhook`, or `llm`.
    pub kind: String,
    /// Whether the connector is idempotent. Required for `mock` and
    /// `http_webhook`; optional for `llm` (defaults to `mock`).
    pub idempotent: bool,
    /// Connector-specific fields. For `mock` this is empty; for
    /// `http_webhook` it contains `url`, `secret_env`, and
    /// `timeout_secs`; for `llm` it contains `adapter`, `base_url`,
    /// `model`, and `api_key_env`.
    pub fields: serde_yaml::Value,
}

/// Error type for connector construction / validation.
#[derive(Debug, thiserror::Error)]
pub enum ConnectorError {
    #[error("unknown connector kind {0}")]
    UnknownKind(String),
    #[error("missing required field {0}")]
    MissingField(String),
    #[error("invalid field {0}")]
    InvalidField(String),
}

/// Create a `Connector` from its configured block (§4.2).
///
/// Currently supports `mock` and `http_webhook`. Unknown kinds return
/// `ConnectorError::UnknownKind`.
pub fn build_connector(kind: &str, fields: serde_yaml::Value) -> Result<Box<dyn Connector>, ConnectorError> {
    match kind {
        "mock" => Ok(Box::new(MockConnector::new())),
        "http_webhook" => HttpWebhookConnector::try_from_fields(fields).map(Box::new),
        other => Err(ConnectorError::UnknownKind(other.to_owned())),
    }
}