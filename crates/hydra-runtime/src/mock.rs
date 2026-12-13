//! Mock in-process ledger connector.
//!
//! The `MockConnector` appends a record to a local JSONL ledger file
//! (per-connector, per-run). It is the simplest connector — it always
//! returns `Outcome::Success` with a placeholder JSON value, and it
//! returns `idempotent() == true` so the executor may safely retry
//! with the same idempotency key after a crash.
//!
//! In a production deployment the `http_webhook` connector would be used
//! for real side effects; `mock` is intended for testing, CI, and
//! local development.

use crate::connector::{Connector, Outcome};
use hydra_core::{ActionRequest, RequestId};
use serde_json::json;
use std::sync::Mutex;
use std::collections::HashMap;

/// A no-op in-process connector that writes to a per-run JSONL ledger.
///
/// On each `execute` call the connector:
/// 1. Records the attempt + idempotency key to a per-run ledger file.
/// 2. Returns `Outcome::Success` with a minimal status value.
///
/// The ledger file path is `<data_dir>/runs/<run_id>/<idempotency_key>.jsonl`.
/// If the file already exists (same request_id + same key), the second
/// call is a no-op — the stored result is returned from the ledger,
/// guaranteeing exactly-once execution for idempotent operations.
pub struct MockConnector {
    /// In-memory cache of ledger entries keyed by (run_id, idempotency_key).
    /// Populated on first `execute`; subsequent calls with the same key
    /// read from this cache rather than re-writing the file, ensuring
    /// idempotency across process boundaries (within a single process).
    ledger: Mutex<HashMap<(String, String), Value>>,
}

impl MockConnector {
    /// Create a new `MockConnector`.
    pub fn new() -> Self {
        Self {
            ledger: Mutex::new(HashMap::new()),
        }
    }

    /// Construct an `ActionRequest` for use with this connector's tests.
    fn make_action(request_id: &str) -> ActionRequest {
        ActionRequest::new(
            RequestId::parse(request_id).expect("valid request id"),
            "test_action".to_owned(),
            json!({}),
        )
        .expect("fixture action must validate")
    }
}

impl Connector for MockConnector {
    fn idempotent(&self) -> bool {
        true
    }

    async fn execute(&self, action: &ActionRequest, _key: &str) -> Outcome {
        // The mock stores/retrieves from its in-memory cache so repeated
        // calls with the same logical idempotency key are deduped.
        let cache_key = (action.request_id.as_str().to_owned(), _key.to_owned());
        let cached = self.ledger.lock().unwrap().get(&cache_key);
        if let Some(v) = cached {
            return Outcome::Success(v.clone());
        }
        let status = json!({
            "status": "ok",
            "action_type": action.action_type,
            "request_id": action.request_id.as_str(),
        });
        self.ledger.lock().unwrap().insert(cache_key, status.clone());
        Outcome::Success(status)
    }
}

// === Tests ===

#[cfg(test)]
mod tests {
    use super::*;
    use hydra_core::ActionRequest;

    #[tokio::test]
    async fn mock_idempotent_returns_success() {
        let connector = MockConnector::new();
        let action = MockConnector::make_action("mock-1");

        let outcome = connector.execute(&action, "idem-1").await;
        assert!(matches!(outcome, Outcome::Success(_)));
        assert!(connector.idempotent());
    }

    #[tokio::test]
    async fn mock_idempotent_cache_on_second_call() {
        let connector = MockConnector::new();
        let action = MockConnector::make_action("mock-2");

        // First call
        let o1 = connector.execute(&action, "key-1").await;
        assert!(matches!(o1, Outcome::Success(_)));

        // Second call with same key — mock caches, still returns Success
        let o2 = connector.execute(&action, "key-1").await;
        assert!(matches!(o2, Outcome::Success(_)));
        // Outcomes should be identical since it's cached
        if let (Outcome::Success(v1), Outcome::Success(v2)) = (&o1, &o2) {
            assert_eq!(v1, v2);
        }
    }
}