//! HTTP webhook connector (`http_webhook`, §4.2/§4.10).
//!
//! Issues an HTTP POST to the configured `https` URL with an
//! `Idempotency-Key` header and bearer authentication. Redirects are
//! disabled (§4.2); the request timeout is `timeout_secs` (the
//! executor additionally bounds every call with its own deadline and
//! maps a timeout to `Unknown`, §4.9).
//!
//! The bearer secret is loaded from the config's `secret_env` at
//! construction time — [`build_connector`](crate::connector::build_connector)
//! fails startup if it is unset (§4.2 "loaded at startup, never from
//! YAML"). It is never re-read per execution.
//!
//! Outcome mapping: 2xx → `Success`; any other HTTP status → `Failed`
//! (the server answered, so the side effect is confirmed not done);
//! transport error/timeout → `Unknown` (the request may have landed).

use std::time::Duration;

use async_trait::async_trait;
use hydra_core::ActionRequest;
use serde_json::Value;

use crate::connector::{Connector, Outcome};

/// An HTTP POST connector with `Idempotency-Key` support (§4.10).
pub struct HttpWebhookConnector {
    url: String,
    idempotent: bool,
    /// Bearer secret, loaded once at construction (§4.2). Never logged.
    secret: String,
    timeout_secs: u64,
    client: reqwest::Client,
}

impl HttpWebhookConnector {
    /// Build from validated config fields; `secret` is the already-loaded
    /// bearer token (see [`build_connector`](crate::connector::build_connector)).
    #[must_use]
    pub fn new(url: String, idempotent: bool, secret: String, timeout_secs: u64) -> Self {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(timeout_secs.max(1)))
            .build()
            .unwrap_or_default();
        Self {
            url,
            idempotent,
            secret,
            timeout_secs,
            client,
        }
    }

    /// Configured webhook URL.
    #[must_use]
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Configured per-request timeout (`timeout_secs`, default 10).
    #[must_use]
    pub fn timeout_secs(&self) -> u64 {
        self.timeout_secs
    }

    fn canonical_body(action: &ActionRequest) -> Value {
        serde_json::json!({
            "type": action.action_type(),
            "params": action.params(),
            "request_id": action.request_id().as_str(),
        })
    }
}

#[async_trait]
impl Connector for HttpWebhookConnector {
    fn idempotent(&self) -> bool {
        self.idempotent
    }

    async fn execute(&self, action: &ActionRequest, key: &str) -> Outcome {
        let body = Self::canonical_body(action);
        let body_bytes = match serde_json::to_vec(&body) {
            Ok(b) => b,
            Err(e) => return Outcome::Failed(format!("serialize body: {e}")),
        };
        let result = self
            .client
            .post(&self.url)
            .header("Authorization", format!("Bearer {}", self.secret))
            .header("Idempotency-Key", key)
            .header("Content-Type", "application/json")
            .body(body_bytes)
            .send()
            .await;
        match result {
            Ok(resp) if resp.status().is_success() => {
                let status_value = serde_json::json!({
                    "status_code": resp.status().as_u16(),
                    "url": self.url,
                    "idempotency_key": key,
                });
                crate::failpoint!("after_side_effect");
                Outcome::Success(status_value)
            }
            Ok(resp) => {
                Outcome::Failed(format!("webhook returned HTTP {}", resp.status().as_u16()))
            }
            Err(e) => Outcome::Unknown(format!("http request failed: {e}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hydra_core::RequestId;

    #[test]
    fn construction_carries_config() {
        let c = HttpWebhookConnector::new(
            "https://example.com/hook".to_owned(),
            true,
            "s3cr3t".to_owned(),
            15,
        );
        assert_eq!(c.url(), "https://example.com/hook");
        assert_eq!(c.timeout_secs(), 15);
        assert!(c.idempotent());
    }

    #[test]
    fn canonical_body_shape() {
        let action = ActionRequest::new(
            RequestId::parse("w-1").unwrap(),
            "payment.create".to_owned(),
            serde_json::json!({"amount_minor": 5}),
        )
        .unwrap();
        let body = HttpWebhookConnector::canonical_body(&action);
        assert_eq!(body["type"], "payment.create");
        assert_eq!(body["request_id"], "w-1");
        assert_eq!(body["params"]["amount_minor"], 5);
    }

    #[tokio::test]
    async fn unreachable_host_is_unknown() {
        // Port 1 on loopback refuses immediately: a transport failure
        // where the request may or may not have landed -> Unknown.
        let c = HttpWebhookConnector::new(
            "https://127.0.0.1:1/hook".to_owned(),
            true,
            "s3cr3t".to_owned(),
            2,
        );
        let action = ActionRequest::new(
            RequestId::parse("w-2").unwrap(),
            "payment.create".to_owned(),
            serde_json::json!({}),
        )
        .unwrap();
        assert!(matches!(c.execute(&action, "k").await, Outcome::Unknown(_)));
    }
}
