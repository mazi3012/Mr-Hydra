//! HTTP webhook connector (`http_webhook`).
//!
//! Issues an HTTP POST to a configured webhook URL with an `Idempotency-Key`
//! header and bearer authentication (`Authorization: Bearer <secret_env>`)
//! where `<secret_env>` is the name of an environment variable whose value
//! is loaded at startup. Redirects are disabled.
//!
//! Configuration (§4.2):
//! - `kind`: `http_webhook`
//! - `idempotent`: bool — whether retries with the same idempotency key
//!   are safe
//! - `url`: https URL (required)
//! - `secret_env`: env var name for the bearer secret (required)
//! - `timeout_secs`: u64 (optional, default 10)

use crate::connector::{Connector, Outcome};
use hydra_core::ActionRequest;
use serde_json::Value;
use std::sync::Arc;
use std::time::Duration;

/// Configuration required to build an [`HttpWebhookConnector`].
#[derive(Debug, Clone)]
pub struct HttpWebhookConfig {
    /// The webhook target URL (must be `https://...`).
    pub url: String,
    /// Whether retries with the same idempotency key are safe.
    pub idempotent: bool,
    /// Name of the env var holding the bearer secret (never stored in YAML).
    pub secret_env: String,
    /// Request timeout in seconds (default 10).
    pub timeout_secs: u64,
}

impl HttpWebhookConfig {
    /// Parse configuration from connector block fields (§4.2).
    pub fn from_fields(fields: serde_yaml::Value) -> Result<Self, crate::connector::ConnectorError> {
        let map = fields.as_mapping().ok_or_else(|| {
            crate::connector::ConnectorError::InvalidField(
                "http_webhook connector fields must be a mapping".to_owned(),
            )
        })?;

        let url = map
            .get("url")
            .ok_or_else(|| {
                crate::connector::ConnectorError::MissingField("url".to_owned())
            })?
            .as_str()
            .ok_or_else(|| {
                crate::connector::ConnectorError::InvalidField(
                    "url must be a string".to_owned(),
                )
            })?
            .to_owned();

        if !url.starts_with("https://") {
            return Err(crate::connector::ConnectorError::InvalidField(format!(
                "http_webhook url must be https, got: {url}"
            )));
        }

        let idempotent = map
            .get("idempotent")
            .and_then(|v| v.as_bool())
            .ok_or_else(|| {
                crate::connector::ConnectorError::MissingField("idempotent".to_owned())
            })?;

        let secret_env = map
            .get("secret_env")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                crate::connector::ConnectorError::MissingField("secret_env".to_owned())
            })?
            .to_owned();

        let timeout_secs = map
            .get("timeout_secs")
            .and_then(|v| v.as_u64())
            .unwrap_or(10);

        Ok(Self {
            url,
            idempotent,
            secret_env,
            timeout_secs,
        })
    }
}
/// An HTTP POST connector with idempotency-key support.
///
/// On `execute`, sends `POST <url>` with:
/// - `Authorization: Bearer <secret_from_env>`
/// - `Idempotency-Key: <key>`
/// - `Content-Type: application/json`
/// - Body: the canonical JSON representation of the action request
pub struct HttpWebhookConnector {
    config: HttpWebhookConfig,
    client: reqwest::Client,
}

impl HttpWebhookConnector {
    /// Build a connector from its configuration fields.
    pub fn try_from_fields(fields: serde_yaml::Value) -> Result<Self, crate::connector::ConnectorError> {
        let config = HttpWebhookConfig::from_fields(fields)?;
        let client = reqwest::ClientBuilder::new()
            .timeout(std::time::Duration::from_secs(config.timeout_secs))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| {
                crate::connector::ConnectorError::InvalidField(format!(
                    "failed to build http client: {e}"
                ))
            })?;
        Ok(Self { config, client })
    }

    /// Load the bearer secret from the configured env var.
    fn load_secret(&self) -> Option<String> {
        std::env::var(&self.config.secret_env).ok()
    }

    /// Build the canonical JSON body for an action request.
    fn canonical_body(action: &ActionRequest) -> Value {
        serde_json::json!({
            "type": action.action_type(),
            "params": action.params(),
            "request_id": action.request_id().as_str(),
        })
    }
}

impl Connector for HttpWebhookConnector {
    fn idempotent(&self) -> bool {
        self.config.idempotent
    }

    async fn execute(&self, action: &ActionRequest, key: &str) -> Outcome {
        let secret = match self.load_secret() {
            Some(s) => s,
            None => return Outcome::Unknown("secret_env not set".to_owned()),
        };

        let body = Self::canonical_body(action);
        let body_bytes = match serde_json::to_vec(&body) {
            Ok(b) => b,
            Err(e) => return Outcome::Failed(format!("serialize body: {e}")),
        };

        let result = self
            .client
            .post(&self.config.url)
            .header("Authorization", format!("Bearer {secret}"))
            .header("Idempotency-Key", key)
            .header("Content-Type", "application/json")
            .body(body_bytes)
            .send()
            .await;

        match result {
            Ok(resp) if resp.status().is_success() => {
                let status_value = serde_json::json!({
                    "status_code": resp.status().as_u16(),
                    "url": self.config.url,
                    "idempotency_key": key,
                });
                Outcome::Success(status_value)
            }
            Ok(resp) => Outcome::Failed(format!(
                "webhook returned HTTP {}",
                resp.status().as_u16()
            )),
            Err(e) => Outcome::Unknown(format!("http request failed: {e}")),
        }
    }
}

// === Tests ===

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_from_fields_valid() {
        let fields = serde_yaml::from_str(
            "url: https://example.com/webhook\nidempotent: true\nsecret_env: HYDRA_WEBHOOK_SECRET\ntimeout_secs: 15",
        )
        .unwrap();
        let config = HttpWebhookConfig::from_fields(fields).unwrap();
        assert_eq!(config.url, "https://example.com/webhook");
        assert!(config.idempotent);
        assert_eq!(config.secret_env, "HYDRA_WEBHOOK_SECRET");
        assert_eq!(config.timeout_secs, 15);
    }

    #[test]
    fn config_from_fields_rejects_http_url() {
        let fields = serde_yaml::from_str(
            "url: http://example.com/webhook\nidempotent: true\nsecret_env: HYDRA_WEBHOOK_SECRET",
        )
        .unwrap();
        let err = HttpWebhookConfig::from_fields(fields).unwrap_err();
        assert!(matches!(
            err,
            crate::connector::ConnectorError::InvalidField(_)
        ));
    }

    #[test]
    fn config_from_fields_defaults_timeout() {
        let fields = serde_yaml::from_str(
            "url: https://example.com/webhook\nidempotent: false\nsecret_env: HYDRA_WEBHOOK_SECRET",
        )
        .unwrap();
        let config = HttpWebhookConfig::from_fields(fields).unwrap();
        assert_eq!(config.timeout_secs, 10);
    }
}
