//! Connector trait and outcome type, PRD §4.10.
//!
//! The `Connector` trait is the bridge between Hydra's execution protocol
//! and the side-effecting operation an agent requests. v1 ships two
//! built-in in-process connectors: `mock` and `http_webhook`. No external
//! `hydra-head-*` processes exist in v1 (deferred to v1.5, PRD §1.2).
//!
//! Construction consumes the validated [`hydra_policy::Connector`] enum
//! (§4.2): `hydra-policy` is the only crate that may parse YAML (§3.1),
//! so this crate never re-parses connector blocks.

use std::fmt;
use std::path::Path;

use async_trait::async_trait;
use hydra_core::ActionRequest;
use serde_json::Value;

/// Outcome returned by a `Connector::execute` call.
///
/// - `Success(v)` — the side effect completed successfully; `v` is any
///   JSON value the connector chooses to return (often a status or
///   acknowledgement). The executor commits `result_recorded` with
///   `outcome: succeeded` and `detail` = the value's string form (a
///   JSON string verbatim, anything else compact-`serde_json` text;
///   §4.8 requires `detail` to be a string).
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
/// 2. Commit an `intent_recorded` event containing
///    `idempotency_key = SHA-256(run_id + ":" + step_id)` (empty step id
///    for direct actions) and current `attempt`.
/// 3. Verify `attempt` is still the run's current attempt, then invoke
///    `Connector::execute(&action_request, &idempotency_key)`.
/// 4. Verify `attempt` is still current, then commit the `result_recorded`
///    event with the returned `Outcome`.
///
/// `idempotent()` must return `true` iff the connector can safely be
/// retried with the same idempotency key (the `mock` connector returns
/// its configured `idempotent`; `http_webhook` likewise).
#[async_trait]
pub trait Connector: Send + Sync {
    /// Returns whether this connector is idempotent.
    ///
    /// Idempotent connectors may be retried with the same
    /// `idempotency_key`; the executor will re-invoke them if a crash
    /// occurs between steps 2 and 4 and the attempt fence still permits
    /// it. Non-idempotent connectors trigger `needs_reconciliation` on
    /// retry.
    fn idempotent(&self) -> bool;

    /// Execute the given action request under the run's idempotency key.
    ///
    /// The `key` parameter (§4.9 step 2) is the execution idempotency
    /// key `SHA-256(run_id + ":" + step_id)`: the connector must use
    /// it to make retries with the same key safe (e.g. the
    /// `Idempotency-Key` HTTP header, or a ledger lookup key). It is
    /// **not** a signing key — `action_hash` verification is the
    /// executor's job (§4.9 step 1), before `execute` is called.
    ///
    /// Returns the outcome of the side effect. The executor will only
    /// commit a result if the run's `attempt` has not advanced since this
    /// call began (attempt fencing, T17).
    async fn execute(&self, action: &ActionRequest, key: &str) -> Outcome;
}

/// Error type for connector construction / validation.
#[derive(Debug, thiserror::Error)]
pub enum ConnectorError {
    #[error("connector {name:?} is an llm connector; llm connectors serve workflow llm steps (Phase 7, PRD §4.13), not action execution")]
    LlmAsAction { name: String },
    #[error("webhook secret env var {0:?} is not set (loaded at startup, §4.2); refusing to build the connector")]
    SecretEnvMissing(String),
    #[error("connector io error: {0}")]
    Io(#[from] std::io::Error),
}

/// Build the runtime [`Connector`] for one validated config block
/// (§4.2 `connectors:`).
///
/// `ledger_dir` is where `mock` ledgers live (`<data_dir>/ledger` for
/// the daemon). The `http_webhook` bearer secret is loaded from its
/// `secret_env` variable **here, at startup** (§4.2) — a missing secret
/// is a construction error, never a per-execution `Unknown`.
pub fn build_connector(
    config: &hydra_policy::Connector,
    ledger_dir: &Path,
) -> Result<Box<dyn Connector>, ConnectorError> {
    match config {
        hydra_policy::Connector::Mock { idempotent, .. } => Ok(Box::new(
            crate::mock::MockConnector::new(ledger_dir.to_path_buf(), *idempotent),
        )),
        hydra_policy::Connector::HttpWebhook {
            idempotent,
            url,
            secret_env,
            timeout_secs,
            ..
        } => {
            let secret = std::env::var(secret_env)
                .ok()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ConnectorError::SecretEnvMissing(secret_env.clone()))?;
            Ok(Box::new(crate::http_webhook::HttpWebhookConnector::new(
                url.clone(),
                *idempotent,
                secret,
                *timeout_secs,
            )))
        }
        hydra_policy::Connector::Llm { name, .. } => {
            Err(ConnectorError::LlmAsAction { name: name.clone() })
        }
    }
}
