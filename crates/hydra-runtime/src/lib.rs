//! `hydra-runtime` — intent -> execute -> result protocol, in-process
//! connectors (`mock`, `http_webhook`), `spawn_guard` supervision, and the
//! static YAML workflow / LLM runner.
//!
//! Phase 5 implements the Connector trait and the safe execution protocol
//! (PRD §4.9–§4.10, §5). No external `hydra-head-*` processes exist in v1.

pub mod connector;
pub mod executor;
pub mod http_webhook;
pub mod mock;

pub use connector::{Connector, Outcome};
pub use executor::{ExecuteConfig, Executor, ExecutionError};
pub use http_webhook::HttpWebhookConnector;
pub use mock::MockConnector;

// Re-export for convenience of downstream crates
pub use hydra_core::ActionRequest;
pub use hydra_store::{DecisionAppend, EventStore, StoreError, ReadonlyStore};

#[cfg(test)]
mod tests {
    use super::*;
    use hydra_core::{ActionRequest, RequestId};

    fn test_action(request_id: &str, action_type: &str) -> ActionRequest {
        ActionRequest::new(
            RequestId::parse(request_id).expect("valid request id"),
            action_type.to_owned(),
            serde_json::json!({}),
        )
        .expect("fixture action must validate")
    }

    #[tokio::test]
    async fn mock_connector_idempotent() {
        let connector = MockConnector::new();
        let action = test_action("test-1", "test_action");
        let key = "idem-1";

        let outcome1 = connector.execute(&action, key).await;
        let outcome2 = connector.execute(&action, key).await;

        // Second call with same idempotency key must return identical result
        match (outcome1, outcome2) {
            (Outcome::Success(v1), Outcome::Success(v2)) => {
                assert_eq!(v1, v2);
            }
            _ => panic!("expected Success outcomes"),
        }
    }

    #[tokio::test]
    async fn mock_connector_different_keys_different_results() {
        let connector = MockConnector::new();
        let action = test_action("test-2", "test_action");

        let o1 = connector.execute(&action, "key-a").await;
        let o2 = connector.execute(&action, "key-b").await;

        assert!(matches!(o1, Outcome::Success(_)));
        assert!(matches!(o2, Outcome::Success(_)));
        // Different keys => potentially different results; we don't assert equality
    }
}
