//! LLM adapters (PRD §4.13, Phase 7.2): `mock` and OpenAI-compatible.
//!
//! The runner (Phase 7.1/7.3) calls [`LlmAdapter::complete`] once per
//! `llm` step attempt and charges tokens per §4.13: provider-reported
//! `usage` when exposed, else `ceil(byte_len / 4)` over prompt + input +
//! output. Outputs are **untrusted** and can never populate `context`
//! (§4.13) — the runner only ever parses an `llm` output as candidate
//! action `params` for `propose_action`, and even then the strict §4.1
//! parser + policy evaluation decide.

use std::time::Duration;

use async_trait::async_trait;
use serde::Deserialize;
use serde_json::{json, Value};

/// One completed LLM call.
#[derive(Debug, Clone, PartialEq)]
pub struct LlmOutput {
    /// Raw model text (untrusted).
    pub text: String,
    /// Provider-reported total tokens, when the adapter exposes them.
    pub usage: Option<u64>,
}

/// Adapter faults. Every fault is a failed attempt (fail closed, PRD
/// §0): the runner never treats an adapter error as an empty output.
#[derive(Debug, thiserror::Error)]
pub enum LlmError {
    #[error("llm request failed: {0}")]
    Transport(String),
    #[error("llm provider returned HTTP {status}: {detail}")]
    Http { status: u16, detail: String },
    #[error("llm response was malformed: {0}")]
    Malformed(String),
    #[error(
        "llm api key env var {0:?} is not set (loaded at startup); refusing to build the adapter"
    )]
    SecretEnvMissing(String),
}

impl LlmOutput {
    /// Token charge for one step call (§4.13): provider usage when
    /// reported, else `ceil((prompt + input + output bytes) / 4)`.
    #[must_use]
    pub fn token_charge(&self, prompt: &str, input: &str) -> u64 {
        if let Some(usage) = self.usage {
            return usage;
        }
        let bytes = (prompt.len() + input.len() + self.text.len()) as u64;
        bytes.div_ceil(4)
    }
}

/// One LLM backend wired to a workflow `llm` step.
#[async_trait]
pub trait LlmAdapter: Send + Sync {
    /// Complete one call. `prompt` is the `prompt_file` contents;
    /// `input` is the `input_file` contents (empty when absent).
    async fn complete(&self, prompt: &str, input: &str) -> Result<LlmOutput, LlmError>;

    /// Adapter name for diagnostics (`mock` / `openai_compatible`).
    fn adapter_name(&self) -> &'static str;
}

/// Deterministic offline adapter (§4.2 `adapter: mock`).
///
/// Response rule (documented, stable): if the combined prompt+input
/// contains a JSON object with a top-level `"params"` object, the mock
/// returns that object as compact JSON text (so `propose_action` can
/// consume it); otherwise it returns the input trimmed (or the prompt
/// when the input is empty). No network, no RNG — same inputs always
/// produce the same output, which the crash-replay test relies on.
#[derive(Debug, Clone, Default)]
pub struct MockLlmAdapter;

#[async_trait]
impl LlmAdapter for MockLlmAdapter {
    async fn complete(&self, prompt: &str, input: &str) -> Result<LlmOutput, LlmError> {
        let combined = if input.is_empty() {
            prompt.to_owned()
        } else {
            format!("{prompt}\n{input}")
        };
        if let Some(params) = extract_params_object(&combined) {
            return Ok(LlmOutput {
                text: serde_json::to_string(&params).unwrap_or_else(|_| "{}".to_owned()),
                usage: None,
            });
        }
        let text = if input.is_empty() {
            prompt.trim().to_owned()
        } else {
            input.trim().to_owned()
        };
        Ok(LlmOutput { text, usage: None })
    }

    fn adapter_name(&self) -> &'static str {
        "mock"
    }
}

/// Extract the first JSON object in `text` that carries a top-level
/// `"params"` object value; returns that `params` value. Uses a
/// streaming deserializer starting at the first `{` so leading prose
/// and trailing prose are both tolerated.
fn extract_params_object(text: &str) -> Option<Value> {
    let start = text.find('{')?;
    let mut stream = serde_json::Deserializer::from_str(&text[start..]).into_iter::<Value>();
    if let Some(Ok(value)) = stream.next() {
        if let Some(params) = value.get("params").filter(|p| p.is_object()) {
            return Some(params.clone());
        }
    }
    None
}
/// OpenAI-compatible HTTP adapter (`POST {base_url}/chat/completions`,
/// Bearer key from the startup-loaded env var, §4.2 `llm` schema).
/// Redirects disabled; non-2xx is a fault, never an empty output.
pub struct OpenAiCompatibleAdapter {
    base_url: String,
    model: String,
    api_key: String,
    timeout: Duration,
    client: reqwest::Client,
}

#[derive(Debug, Deserialize)]
struct ChatCompletionResponse {
    choices: Vec<ChatChoice>,
    #[serde(default)]
    usage: Option<ChatUsage>,
}

#[derive(Debug, Deserialize)]
struct ChatChoice {
    message: ChatMessage,
}

#[derive(Debug, Deserialize)]
struct ChatMessage {
    content: String,
}

#[derive(Debug, Deserialize, Default)]
struct ChatUsage {
    #[serde(default)]
    total_tokens: Option<u64>,
    #[serde(default)]
    prompt_tokens: Option<u64>,
    #[serde(default)]
    completion_tokens: Option<u64>,
}

impl OpenAiCompatibleAdapter {
    /// Build from a validated §4.2 `llm` connector block. The API key
    /// is read from `api_key_env` **here, at startup** (§4.2); a
    /// missing/empty variable is a construction error.
    ///
    /// # Errors
    /// [`LlmError::SecretEnvMissing`] when the named env var is unset.
    pub fn from_config(config: &hydra_policy::Connector) -> Result<Self, LlmError> {
        let hydra_policy::Connector::Llm {
            base_url,
            model,
            api_key_env,
            timeout_secs,
            ..
        } = config
        else {
            return Err(LlmError::Transport(
                "llm adapter built from a non-llm connector".to_owned(),
            ));
        };
        let env_name = api_key_env.clone().unwrap_or_default();
        let api_key = std::env::var(&env_name)
            .ok()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| LlmError::SecretEnvMissing(env_name.clone()))?;
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs((*timeout_secs).max(1)))
            .build()
            .map_err(|e| LlmError::Transport(format!("failed to build http client: {e}")))?;
        Ok(Self {
            base_url: base_url
                .clone()
                .unwrap_or_default()
                .trim_end_matches('/')
                .to_owned(),
            model: model.clone().unwrap_or_default(),
            api_key,
            timeout: Duration::from_secs((*timeout_secs).max(1)),
            client,
        })
    }
}

#[async_trait]
impl LlmAdapter for OpenAiCompatibleAdapter {
    async fn complete(&self, prompt: &str, input: &str) -> Result<LlmOutput, LlmError> {
        let url = format!("{}/chat/completions", self.base_url);
        let user_text = if input.is_empty() {
            prompt.to_owned()
        } else {
            format!("{prompt}\n{input}")
        };
        let body = json!({
            "model": self.model,
            "messages": [
                {"role": "system", "content": prompt},
                {"role": "user", "content": user_text},
            ],
        });
        let resp = self
            .client
            .post(&url)
            .bearer_auth(&self.api_key)
            .json(&body)
            .timeout(self.timeout)
            .send()
            .await
            .map_err(|e| LlmError::Transport(format!("llm request to {url} failed: {e}")))?;
        let status = resp.status().as_u16();
        let text = resp
            .text()
            .await
            .map_err(|e| LlmError::Transport(format!("reading llm response failed: {e}")))?;
        if !(200..300).contains(&status) {
            let detail: String = text.chars().take(300).collect();
            return Err(LlmError::Http { status, detail });
        }
        let parsed: ChatCompletionResponse = serde_json::from_str(&text)
            .map_err(|e| LlmError::Malformed(format!("chat completion parse failed: {e}")))?;
        let choice = parsed
            .choices
            .into_iter()
            .next()
            .ok_or_else(|| LlmError::Malformed("chat completion had no choices".to_owned()))?;
        let usage = parsed.usage.and_then(|u| {
            u.total_tokens
                .or_else(|| match (u.prompt_tokens, u.completion_tokens) {
                    (Some(p), Some(c)) => Some(p.saturating_add(c)),
                    (Some(p), None) => Some(p),
                    (None, Some(c)) => Some(c),
                    (None, None) => None,
                })
        });
        Ok(LlmOutput {
            text: choice.message.content,
            usage,
        })
    }

    fn adapter_name(&self) -> &'static str {
        "openai_compatible"
    }
}

/// Build the runtime adapter for one validated §4.2 `llm` connector.
pub fn build_llm_adapter(
    config: &hydra_policy::Connector,
) -> Result<std::sync::Arc<dyn LlmAdapter>, LlmError> {
    let hydra_policy::Connector::Llm { adapter, .. } = config else {
        return Err(LlmError::Transport(
            "llm adapter built from a non-llm connector".to_owned(),
        ));
    };
    match adapter.as_str() {
        "mock" => Ok(std::sync::Arc::new(MockLlmAdapter)),
        "openai_compatible" => Ok(std::sync::Arc::new(OpenAiCompatibleAdapter::from_config(
            config,
        )?)),
        other => Err(LlmError::Transport(format!(
            "unknown llm adapter {other:?} (expected mock or openai_compatible)"
        ))),
    }
}
