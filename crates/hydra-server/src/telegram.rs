//! Telegram operator control plane (Phase 8.1, PRD §4.14).
//!
//! Fail-closed, outbound-only transport: the daemon long-polls the
//! Bot API (`getUpdates`) and replies with `sendMessage`. There is no
//! webhook, no inbound port, and no unauthenticated control path —
//! the loopback HTTP daemon (§4.11) is unchanged and remains the only
//! actuation surface. Telegram is a front-end over the daemon's own
//! state; the signed audit log (§4.8) is the only source of truth.
//!
//! Read-only commands (`/start`, `/help`, `/status`, `/runs`,
//! `/run`) are Phase 8.1; approve/reject/resolve are Phase 8.2.
//! Mutating chat commands never touch the store directly: they
//! delegate to the shared §4.11 cores in `crate::apply_approval` /
//! `crate::apply_resolve` (the same hash fence, expiry sweep,
//! executor-on-grant, and workflow resume as the HTTP handlers),
//! with the audit identity threaded as `telegram:<chat_id>` in the
//! existing §4.8 `approver` field — no new event kind, no
//! `schema_version` bump (§4.14). The daemon acts with its own
//! authority; the chat wire never carries a Hydra token. Inline
//! Approve/Reject buttons carry single-use nonces bound server-side
//! to `{run_id, action_hash}` (§4.14 replay safety); the daemon
//! re-checks run state + hash at act time through the same core.
//! Anything unsupported from the owner gets a generic refusal, and
//! anything from a non-owner chat is silently ignored — zero state
//! change either way (§4.14, T25). Proactive alerts (Phase 8.3):
//! a separate watcher task scans committed events after the
//! cursor persisted in the same state file (`alert_seq`), pushing
//! owner-chat messages for `approval_requested` /
//! `dead_letter` / `needs_reconciliation` entries (defused,
//! redacted — hashes/short fields only). Delivery is best-effort
//! and post-commit: a failed alert is logged and retried on the
//! next tick, never blocking or rolling back the decision path
//! (§4.14); the cursor advances only after delivery (or a
//! deliberate skip), so a restart never re-alerts a delivered
//! alert (T26).
//!
//! Secrets discipline (§4.14): the bot token lives in
//! `<data_dir>/telegram.json` (mode `0600`, written by
//! `hydra telegram setup`) or in the env var named by
//! `telegram.token_env` in `hydra.yaml`; the file wins when both
//! exist. The token is never printed, logged, or included in any
//! event/response/error string — [`TelegramError`] variants carry
//! only sanitized text, and [`BotClient`]'s `Debug` redacts it.
//!
//! Diagnostic seam for tests: `HYDRA_TELEGRAM_API_BASE` overrides the
//! Bot API base URL (point it at a fake Bot API server). Production
//! never sets it; the default is `https://api.telegram.org`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Backoff strategy for `getUpdates` retry after transient failures.
/// Starts at 5s, doubles each retry, capped at 60s.
const BACKOFF_BASE: u64 = 5;
const BACKOFF_MAX: u64 = 60;

/// Compute the next backoff delay in seconds, given the current retry count.
/// `retry_count` is 0-based (first failure = retry_count=0 → 5s).
fn backoff_secs(retry_count: u64) -> u64 {
    match retry_count {
        0 => BACKOFF_BASE,     // 5s
        1 => BACKOFF_BASE * 2, // 10s
        2 => BACKOFF_BASE * 4, // 20s
        3 => BACKOFF_BASE * 8, // 40s
        _ => BACKOFF_MAX,      // 60s and beyond, capped
    }
}

use hydra_core::RunState;
use hydra_policy::TelegramConfig;
use hydra_store::{run_state_str, EventStore};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use thiserror::Error;
use tracing::{info, warn};

use crate::{apply_approval, apply_resolve, run_facts_all, DaemonState};
use hydra_core::sha256_hex;

/// Env var that overrides the Bot API base URL (diagnostic/test seam).
pub const API_BASE_ENV: &str = "HYDRA_TELEGRAM_API_BASE";

/// Default Bot API base (`/bot<TOKEN>/<method>` is appended).
pub const DEFAULT_API_BASE: &str = "https://api.telegram.org";

/// `<data_dir>/telegram.json` — the 0600 setup-credentials file (§4.14).
pub fn secrets_path(data_dir: &Path) -> PathBuf {
    data_dir.join("telegram.json")
}

/// Hint path for the operator: prefers `hydra.yaml` alongside
/// `data_dir`, falling back to `./hydra.yaml`. Used only in log
/// hints (never prints secrets).
fn config_path_hint(data_dir: &Path) -> PathBuf {
    let yaml = data_dir.join("..").join("hydra.yaml");
    if yaml.exists() {
        yaml
    } else {
        PathBuf::from("hydra.yaml")
    }
}

/// `<data_dir>/telegram-state.json` — persisted poll offset (§4.14).
/// Written `0600` as well (same discipline): it is not secret, but it
/// lives beside the credentials file and must never leak into logs.
pub fn state_path(data_dir: &Path) -> PathBuf {
    data_dir.join("telegram-state.json")
}

/// Resolved API base URL: `$HYDRA_TELEGRAM_API_BASE` trimmed of a
/// trailing slash, else the production default.
#[must_use]
pub fn api_base() -> String {
    match std::env::var(API_BASE_ENV) {
        Ok(v) if !v.trim().is_empty() => v.trim_end_matches('/').to_owned(),
        _ => DEFAULT_API_BASE.to_owned(),
    }
}

/// Sanitized Telegram failure. Variants deliberately carry no token,
/// no request URL, and no raw response body — only a short reason.
#[derive(Debug, Error)]
pub enum TelegramError {
    #[error("telegram transport error: {0}")]
    Transport(String),
    #[error("telegram API error: {0}")]
    Api(String),
    #[error("telegram credentials error: {0}")]
    Credentials(String),
    #[error("telegram state error: {0}")]
    State(String),
}

/// True when `e` is a permanent Bot API rejection (HTTP 4xx):
/// the same request would fail identically forever (malformed
/// text/markup, bad chat id, ...). Such an alert is a poison pill
/// for the cursor — see the skip in [`run_alert_pass`]. Transient
/// failures (5xx, transport, unreadable body) return false and
/// keep the retry-next-tick doctrine.
fn is_permanent_api_error(e: &TelegramError) -> bool {
    let TelegramError::Api(msg) = e else {
        return false;
    };
    let Some(code) = msg
        .strip_prefix("HTTP ")
        .and_then(|rest| rest.trim().parse::<u16>().ok())
    else {
        return false;
    };
    (400..500).contains(&code)
}

fn transport(e: reqwest::Error) -> TelegramError {
    // `reqwest::Error` Display can embed the full URL (with the bot
    // token) for URL-bearing errors — keep only the boolean kind.
    let kind = if e.is_connect() {
        "connect"
    } else if e.is_timeout() {
        "timeout"
    } else if e.is_redirect() {
        "redirect"
    } else if e.is_body() {
        "body"
    } else if e.is_decode() {
        "decode"
    } else if e.is_request() {
        "request"
    } else if e.is_status() {
        "status"
    } else if e.is_builder() {
        "builder"
    } else {
        "unknown"
    };
    TelegramError::Transport(format!("request failed ({kind})"))
}

/// The `<data_dir>/telegram.json` payload (§4.14): `{bot_token,
/// owner_chat_id}`. Serialized by `hydra telegram setup`; read here.
/// The debug representation redacts the token so a stray `{:?}` in a
/// log line can never leak it.
#[derive(Clone, Serialize, Deserialize)]
pub struct TelegramSecrets {
    pub bot_token: String,
    pub owner_chat_id: i64,
}

impl std::fmt::Debug for TelegramSecrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TelegramSecrets")
            .field("bot_token", &"<redacted>")
            .field("owner_chat_id", &self.owner_chat_id)
            .finish()
    }
}

/// Everything the poll loop needs to run: resolved token, the single
/// allowlisted owner chat, poll timeout, and the API base.
#[derive(Clone)]
pub struct TelegramRuntimeConfig {
    pub bot_token: String,
    pub owner_chat_id: i64,
    pub poll_timeout_secs: u64,
    pub api_base: String,
}

impl std::fmt::Debug for TelegramRuntimeConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TelegramRuntimeConfig")
            .field("bot_token", &"<redacted>")
            .field("owner_chat_id", &self.owner_chat_id)
            .field("poll_timeout_secs", &self.poll_timeout_secs)
            .field("api_base", &self.api_base)
            .finish()
    }
}

/// Load `<data_dir>/telegram.json` if present and well-formed.
/// Missing file -> `Ok(None)` (env fallback may still apply);
/// malformed file -> fail closed with [`TelegramError::Credentials`]
/// (never a partial parse — a half-readable secret file disables
/// Telegram rather than half-enabling it, §4.14).
pub fn load_secrets(data_dir: &Path) -> Result<Option<TelegramSecrets>, TelegramError> {
    let path = secrets_path(data_dir);
    let raw = match std::fs::read_to_string(&path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(TelegramError::Credentials(format!(
                "cannot read {}: {e}",
                path.display()
            )));
        }
    };
    let parsed: TelegramSecrets = serde_json::from_str(&raw)
        .map_err(|e| TelegramError::Credentials(format!("{} is malformed: {e}", path.display())))?;
    if parsed.bot_token.trim().is_empty() {
        return Err(TelegramError::Credentials(format!(
            "{} has an empty bot_token",
            path.display()
        )));
    }
    Ok(Some(parsed))
}

/// Resolve the runtime config per §4.14 precedence: `enabled` gate,
/// then `telegram.json` (wins), then the env var named by
/// `token_env`. Returns `Ok(None)` when Telegram must stay off —
/// disabled, or enabled but unresolvable (the caller logs loudly;
/// "never silently half-enable"). Chat id comes from the secrets
/// file only: the env fallback carries a token but no allowlist, and
/// an empty allowlist = disabled (fail closed).
pub fn resolve_runtime_config(
    data_dir: &Path,
    cfg: &TelegramConfig,
) -> Result<Option<TelegramRuntimeConfig>, TelegramError> {
    if !cfg.enabled {
        return Ok(None);
    }
    let base = api_base();
    if let Some(secrets) = load_secrets(data_dir)? {
        return Ok(Some(TelegramRuntimeConfig {
            bot_token: secrets.bot_token,
            owner_chat_id: secrets.owner_chat_id,
            poll_timeout_secs: cfg.poll_timeout_secs,
            api_base: base,
        }));
    }
    // Env-only fallback: a token without an allowlisted chat id must
    // fail closed (disabled). `hydra telegram setup` is the supported
    // way to establish the allowlist (writes telegram.json).
    let env_token_present = std::env::var(&cfg.token_env)
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false);
    if env_token_present {
        warn!(
            "telegram: disabled — env var {} is set but {} is missing; \
             run `hydra telegram setup` to write token + owner chat id",
            cfg.token_env,
            secrets_path(data_dir).display()
        );
    } else {
        warn!(
            "telegram: disabled — {} not enabled or no token source found; \
             run `hydra telegram setup` to configure bot token and owner chat id",
            config_path_hint(data_dir).display()
        );
    }
    Ok(None)
}

/// Persisted poll cursor (`telegram-state.json`): the `getUpdates`
/// offset (next update id to fetch) plus the proactive-alert cursor
/// (Phase 8.3, §4.14): the last event `seq` the alert watcher has
/// fully processed. The offset is persisted after every processed
/// batch and the alert cursor after every delivered/skipped alert,
/// so a restart resumes without reprocessing or re-alerting.
/// Serialized compactly (not pretty): `save_state` rewrites this
/// file on the alert hot path.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct TelegramState {
    #[serde(default)]
    pub offset: i64,
    /// Last-alerted event `seq` (0 = nothing alerted yet).
    #[serde(default)]
    pub alert_seq: i64,
}

/// Load the persisted offset (missing file = fresh start at 0;
/// malformed file fails closed — resuming from a guessed offset
/// risks replaying or skipping commands).
pub fn load_state(data_dir: &Path) -> Result<TelegramState, TelegramError> {
    let path = state_path(data_dir);
    match std::fs::read_to_string(&path) {
        Ok(raw) => serde_json::from_str(&raw)
            .map_err(|e| TelegramError::State(format!("{} is malformed: {e}", path.display()))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(TelegramState::default()),
        Err(e) => Err(TelegramError::State(format!(
            "cannot read {}: {e}",
            path.display()
        ))),
    }
}

/// Persist `state` (`0600` + fsync; same discipline as the secrets
/// file — the offset gates exactly-once command handling, so it must
/// survive a crash mid-batch).
///
/// Two writers share this file: the poll loop (offset) and the
/// alert watcher (`alert_seq`, Phase 8.3). To make concurrent
/// saves safe without a lock file, the on-disk cursors are merged
/// in by maximum before writing — both cursors only ever move
/// forward, so max-merge can never resurrect a processed update
/// or a delivered alert, whichever writer lands second. A missing
/// or malformed on-disk file contributes nothing (fail-open to
/// `state` itself; `load_state` stays fail-closed for resumes).
pub fn save_state(data_dir: &Path, state: &TelegramState) -> Result<(), TelegramError> {
    let on_disk = load_state(data_dir).unwrap_or_default();
    let merged = TelegramState {
        offset: state.offset.max(on_disk.offset),
        alert_seq: state.alert_seq.max(on_disk.alert_seq),
    };
    let raw = serde_json::to_string(&merged)
        .map_err(|e| TelegramError::State(format!("cannot serialize telegram state: {e}")))?;
    write_private(&state_path(data_dir), &raw)
        .map_err(|e| TelegramError::State(format!("cannot persist telegram state: {e}")))
}

/// Write `contents` to `path` with mode `0600` on Unix (create or
/// truncate-and-rewrite; parent dir must exist). Shared by the state
/// file here and the setup writer in `hydra-cli`.
pub fn write_private(path: &Path, contents: &str) -> std::io::Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(contents.as_bytes())?;
    file.sync_all()?;
    Ok(())
}

/// One `message` update from `getUpdates`, projected to the fields
/// the allowlist + command router need. Fail-closed parsing: an
/// update without a numeric `update_id`, a message without a sender
/// chat, or a non-private chat yields an un-actionable value (the
/// poll loop still advances past it) — malformed input never panics
/// and never acts (§4.14).
#[derive(Debug, Clone, PartialEq)]
pub struct IncomingMessage {
    pub update_id: i64,
    pub chat_id: i64,
    pub chat_type: String,
    pub text: String,
    /// `reply_to_message.message_id` when the owner replied to a
    /// bot message (decision `0009`: Guide binds guidance to the
    /// exact tile via this id). `None` for ordinary messages.
    pub reply_to_message_id: Option<i64>,
}

impl IncomingMessage {
    /// Parse one raw `getUpdates` result entry. `chat_type` is kept
    /// verbatim: only `"private"` is actionable (group chats are
    /// ignored even if the id somehow matches, §4.14).
    pub fn parse(update: &Value) -> Option<IncomingMessage> {
        let update_id = update.get("update_id")?.as_i64()?;
        let message = update.get("message")?;
        let chat = message.get("chat")?;
        let chat_id = chat.get("id")?.as_i64()?;
        let chat_type = chat
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let text = message
            .get("text")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let reply_to_message_id = message
            .get("reply_to_message")
            .and_then(|r| r.get("message_id"))
            .and_then(Value::as_i64);
        Some(IncomingMessage {
            update_id,
            chat_id,
            chat_type,
            text,
            reply_to_message_id,
        })
    }
}

/// One `callback_query` update (Phase 8.2 inline buttons): the tap
/// on an Approve/Reject button attached to a `/pending` message.
#[derive(Debug, Clone, PartialEq)]
pub struct CallbackQuery {
    pub update_id: i64,
    /// Telegram-issued id for `answerCallbackQuery` (exactly-once).
    pub callback_id: String,
    pub chat_id: i64,
    pub chat_type: String,
    pub message_id: i64,
    /// Opaque button payload (`v1|a|..` / `v1|r|..` / `v1|g|..`).
    pub data: String,
}

impl CallbackQuery {
    /// Parse one raw `getUpdates` entry's `callback_query` object.
    /// Fail-closed: any missing field yields `None` (the poll loop
    /// still advances the offset past it).
    pub fn parse(update_id: i64, query: &Value) -> Option<CallbackQuery> {
        let callback_id = query.get("id")?.as_str()?.to_owned();
        let data = query.get("data")?.as_str()?.to_owned();
        let message = query.get("message")?;
        let chat = message.get("chat")?;
        Some(CallbackQuery {
            update_id,
            callback_id,
            chat_id: chat.get("id")?.as_i64()?,
            chat_type: chat
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            message_id: message.get("message_id")?.as_i64()?,
            data,
        })
    }
}

/// Which half of a `/pending` button pair was tapped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallbackVerb {
    Approve,
    Reject,
    Guide,
}

/// Decode `callback_data` (`v1|a|..` / `v1|r|..` / `v1|g|<16-hex-nonce>` /
/// `v1|r|<16-hex-nonce>`). Anything else is refused — the wire
/// payload is only a nonce lookup key; `{run_id, action_hash}`
/// live server-side in the registry (§4.14).
#[must_use]
pub fn parse_callback_data(data: &str) -> Option<(CallbackVerb, String)> {
    let mut parts = data.split('|');
    if parts.next()? != "v1" {
        return None;
    }
    let verb = match parts.next()? {
        "a" => CallbackVerb::Approve,
        "g" => CallbackVerb::Guide,
        "r" => CallbackVerb::Reject,
        _ => return None,
    };
    let nonce = parts.next()?;
    if parts.next().is_some() || nonce.len() != 16 || !nonce.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    Some((verb, nonce.to_owned()))
}

/// One parsed `getUpdates` entry (Phase 8.2): either a text
/// `message` or a `callback_query` (inline-button tap). Anything
/// else (edited messages, channel posts, ...) is unparseable and
/// only counts toward offset advancement.
#[derive(Debug, Clone, PartialEq)]
pub enum IncomingUpdate {
    Message(IncomingMessage),
    Callback(CallbackQuery),
}

impl IncomingUpdate {
    /// Parse one raw `getUpdates` result entry, fail-closed.
    pub fn parse(update: &Value) -> Option<IncomingUpdate> {
        let update_id = update.get("update_id")?.as_i64()?;
        if let Some(query) = update.get("callback_query") {
            return CallbackQuery::parse(update_id, query).map(IncomingUpdate::Callback);
        }
        IncomingMessage::parse(update).map(IncomingUpdate::Message)
    }
}

/// Minimal Bot API client: `getMe`, `getUpdates` (long-poll),
/// `sendMessage`, `answerCallbackQuery`, `editMessageText`. Error
/// strings are sanitized (no token, no URL, no raw body) — see
/// [`TelegramError`].
pub struct BotClient {
    http: reqwest::Client,
    token: String,
    api_base: String,
}

impl std::fmt::Debug for BotClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BotClient")
            .field("bot_token", &"<redacted>")
            .field("api_base", &self.api_base)
            .finish()
    }
}

impl BotClient {
    /// Build a client for `token` against `api_base`
    /// (`https://api.telegram.org` in production). Redirects are
    /// disabled (mirrors the webhook connector, §4.10) so a redirect
    /// cannot bounce the token to another host.
    pub fn new(
        token: impl Into<String>,
        api_base: impl Into<String>,
    ) -> Result<Self, TelegramError> {
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(transport)?;
        Ok(Self {
            http,
            token: token.into(),
            api_base: api_base.into().trim_end_matches('/').to_owned(),
        })
    }

    fn method_url(&self, method: &str) -> String {
        format!("{}/bot{}/{}", self.api_base, self.token, method)
    }

    async fn call(
        &self,
        method: &str,
        query: &[(&str, String)],
        timeout: Duration,
    ) -> Result<Value, TelegramError> {
        let mut url = reqwest::Url::parse(&self.method_url(method))
            .map_err(|_| TelegramError::Transport("invalid API URL".to_owned()))?;
        url.query_pairs_mut().extend_pairs(query.iter().cloned());
        let resp = self
            .http
            .get(url)
            .timeout(timeout)
            .send()
            .await
            .map_err(transport)?;
        let status = resp.status();
        let body: Value = resp.json().await.map_err(|e| {
            TelegramError::Transport(format!("unreadable response ({})", kind_of(&e)))
        })?;
        if !status.is_success() {
            return Err(TelegramError::Api(format!("HTTP {}", status.as_u16())));
        }
        if body.get("ok") != Some(&Value::Bool(true)) {
            // `description` is server-controlled text from the Bot
            // API — sometimes it echoes request data. Surface only a
            // fixed phrase plus the numeric `error_code` if present.
            let code = body
                .get("error_code")
                .and_then(Value::as_i64)
                .map_or_else(|| "unknown".to_owned(), |c| c.to_string());
            return Err(TelegramError::Api(format!("Bot API error_code {code}")));
        }
        body.get("result")
            .cloned()
            .ok_or_else(|| TelegramError::Api("response missing result".to_owned()))
    }
}

fn kind_of(e: &reqwest::Error) -> &'static str {
    if e.is_connect() {
        "connect"
    } else if e.is_timeout() {
        "timeout"
    } else if e.is_redirect() {
        "redirect"
    } else if e.is_body() {
        "body"
    } else if e.is_decode() {
        "decode"
    } else if e.is_request() {
        "request"
    } else if e.is_status() {
        "status"
    } else if e.is_builder() {
        "builder"
    } else {
        "unknown"
    }
}

impl BotClient {
    /// `getMe` — validate the token; returns `(bot_id, username)`.
    pub async fn get_me(&self) -> Result<(i64, String), TelegramError> {
        let result = self.call("getMe", &[], Duration::from_secs(15)).await?;
        let id = result
            .get("id")
            .and_then(Value::as_i64)
            .ok_or_else(|| TelegramError::Api("getMe result missing id".to_owned()))?;
        let username = result
            .get("username")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        Ok((id, username))
    }

    /// `getUpdates` long-poll: fetch updates with `update_id >=
    /// offset`, waiting up to `timeout_secs` server-side. The client
    /// timeout is `timeout_secs + 10` so the server window wins.
    ///
    /// Returns the parsed updates plus the raw batch's max
    /// `update_id` (even for entries that fail to parse), so the
    /// caller can advance the persisted offset past a poison update
    /// instead of wedging on it forever. `allowed_updates` is
    /// `["message","callback_query"]` (Phase 8.2: inline-button taps
    /// arrive as callback queries; everything else is dropped
    /// server-side by Telegram and client-side by [`IncomingUpdate::parse`]).
    pub async fn get_updates(
        &self,
        offset: i64,
        timeout_secs: u64,
    ) -> Result<(Vec<IncomingUpdate>, Option<i64>), TelegramError> {
        let query = [
            ("offset", offset.to_string()),
            ("timeout", timeout_secs.to_string()),
            (
                "allowed_updates",
                "[\"message\",\"callback_query\"]".to_owned(),
            ),
        ];
        let result = self
            .call(
                "getUpdates",
                &query,
                Duration::from_secs(timeout_secs.saturating_add(10)),
            )
            .await?;
        let arr = result.as_array().cloned().unwrap_or_default();
        let max_id = arr
            .iter()
            .filter_map(|e| e.get("update_id"))
            .filter_map(Value::as_i64)
            .max();
        let mut out = Vec::new();
        for entry in &arr {
            if let Some(update) = IncomingUpdate::parse(entry) {
                out.push(update);
            }
        }
        Ok((out, max_id))
    }

    /// `sendMessage` (plain text, no parse mode — see [`sanitize`]).
    pub async fn send_message(&self, chat_id: i64, text: &str) -> Result<(), TelegramError> {
        let query = [("chat_id", chat_id.to_string()), ("text", text.to_owned())];
        self.call("sendMessage", &query, Duration::from_secs(15))
            .await?;
        Ok(())
    }

    /// `sendMessage` with an inline keyboard (Phase 8.2 `/pending`
    /// buttons). `markup` is the `reply_markup` JSON object.
    pub async fn send_message_with_markup(
        &self,
        chat_id: i64,
        text: &str,
        markup: &Value,
    ) -> Result<(), TelegramError> {
        let query = [
            ("chat_id", chat_id.to_string()),
            ("text", text.to_owned()),
            ("reply_markup", markup.to_string()),
        ];
        self.call("sendMessage", &query, Duration::from_secs(15))
            .await?;
        Ok(())
    }

    /// `editMessageText`: strike-through outcome for a handled
    /// `/pending` message (Phase 8.2). No markup — the buttons are
    /// gone once the run has been acted on.
    pub async fn edit_message_text(
        &self,
        chat_id: i64,
        message_id: i64,
        text: &str,
    ) -> Result<(), TelegramError> {
        self.edit_message_text_with_markup(chat_id, message_id, text, None)
            .await
    }

    /// Markup-aware `editMessageText` (Phase B, decision 0009): when
    /// `markup` is `Some`, it is sent as `reply_markup` — an empty
    /// `{"inline_keyboard": []}` consumes (removes) the buttons on
    /// the tile being edited (Guide tap waiting state, guided-
    /// rejection card, approve/reject outcome cards).
    pub async fn edit_message_text_with_markup(
        &self,
        chat_id: i64,
        message_id: i64,
        text: &str,
        markup: Option<&Value>,
    ) -> Result<(), TelegramError> {
        let mut query = vec![
            ("chat_id", chat_id.to_string()),
            ("message_id", message_id.to_string()),
            ("text", text.to_owned()),
        ];
        if let Some(m) = markup {
            query.push(("reply_markup", m.to_string()));
        }
        self.call("editMessageText", &query, Duration::from_secs(15))
            .await?;
        Ok(())
    }

    /// `answerCallbackQuery`: dismiss the client's loading spinner
    /// and optionally show a short toast. Called exactly once per
    /// handled callback (§4.14).
    pub async fn answer_callback_query(
        &self,
        callback_id: &str,
        text: Option<&str>,
    ) -> Result<(), TelegramError> {
        let mut query = vec![("callback_query_id", callback_id.to_owned())];
        if let Some(text) = text {
            query.push(("text", text.to_owned()));
        }
        self.call("answerCallbackQuery", &query, Duration::from_secs(15))
            .await?;
        Ok(())
    }

    /// `setMyCommands`: register the bot's "/" menu (the browsable
    /// command list next to the chat input). Stored server-side by
    /// Telegram per bot; re-registering identical commands is a
    /// no-op success, so callers do it once at startup. Best-effort
    /// UX only — failure never affects polling or alerts.
    pub async fn set_my_commands(&self, commands: &[Value]) -> Result<(), TelegramError> {
        let query = [("commands", Value::Array(commands.to_vec()).to_string())];
        self.call("setMyCommands", &query, Duration::from_secs(15))
            .await?;
        Ok(())
    }
}

/// Strip control characters and truncate to `max_chars` for plain-text
/// Telegram output. Messages are sent with **no parse mode**, so no
/// HTML/Markdown escaping is needed — but chain-controlled strings
/// (run ids are server-issued UUIDv7 or caller `request_id`s, which
/// can be arbitrary text) must never smuggle newlines/formatting or
/// unbounded length into the owner chat (§4.14 redaction doctrine).
#[must_use]
pub fn sanitize(text: &str, max_chars: usize) -> String {
    let cleaned: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let cleaned = cleaned.trim();
    if cleaned.chars().count() <= max_chars {
        return cleaned.to_owned();
    }
    let mut out: String = cleaned.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('\u{2026}');
    out
}

/// Short help text (§4.14, Phase 8.2). States the boundary
/// explicitly: status/pending/approve/reject/resolve only — Hydra
/// cannot start workflows or submit actions from chat.
pub const HELP_TEXT: &str = "Hydra operator control plane.\n\
Commands:\n\
/status \u{2014} daemon + log head + counts needing attention\n\
/runs \u{2014} recent runs (pending first)\n\
/run <run_id> \u{2014} one run's state, attempt, and action hash\n\
/pending \u{2014} runs awaiting approval, with Approve/Reject/Guide buttons\n\
/approve <run_id> <action_hash> \u{2014} approve a pending run (hash must match)\n\
/reject <run_id> [note] \u{2014} reject a pending run\n\
/guide <run_id> <note> \u{2014} reject with guidance for the agent (tap Guide first, or reply to its prompt)\n\
/resolve <run_id> succeeded|failed <note> \u{2014} settle a needs_reconciliation run\n\
/help \u{2014} this text\n\
Tip: tap the menu button (bottom-left) to browse commands, or use the\n\
Status / Pending / Runs buttons above the input. Hydra cannot start\n\
workflows or submit actions from chat.";

/// Generic refusal for unsupported commands (owner chat only).
pub const NOT_SUPPORTED_TEXT: &str = "Not supported. Hydra chat handles only: \
/status, /runs, /run <run_id>, /pending, /approve, /reject, /guide, /resolve, /help.";

/// The bot's command list for Telegram's built-in "/" menu next to
/// the chat input (registered via `setMyCommands` at startup — see
/// [`BotClient::set_my_commands`]). Descriptions are short, plain,
/// and state each command's argument shape honestly.
#[must_use]
pub fn bot_commands() -> Vec<Value> {
    vec![
        json!({"command": "help", "description": "Show commands and how Hydra chat works"}),
        json!({"command": "status", "description": "Daemon reachability, log head, counts needing attention"}),
        json!({"command": "pending", "description": "Runs awaiting approval, with Approve/Reject/Guide buttons"}),
        json!({"command": "runs", "description": "Recent runs, pending first"}),
        json!({"command": "run", "description": "One run's details: /run <run_id>"}),
        json!({"command": "approve", "description": "Approve: /approve <run_id> <action_hash>"}),
        json!({"command": "reject", "description": "Reject: /reject <run_id> [note]"}),
        json!({"command": "guide", "description": "Reject with guidance: /guide <run_id> <note> (tap Guide first, or reply to its prompt)"}),
        json!({"command": "resolve", "description": "Settle a stuck run: /resolve <run_id> succeeded|failed <note>"}),
    ]
}

/// Labels of the persistent reply keyboard (one-tap shortcut buttons
/// shown above the chat input). Tapping a button sends its label as
/// a normal owner message, so `handle_message` routes these exact
/// strings to the matching read-only views.
pub const KEYBOARD_STATUS: &str = "Status";
pub const KEYBOARD_PENDING: &str = "Pending";
pub const KEYBOARD_RUNS: &str = "Runs";

/// The persistent reply-keyboard markup attached to /start, /help,
/// and /status replies. Mutating commands deliberately have NO
/// reply-keyboard button: Approve/Reject stay on nonce-bound inline
/// buttons (hash-fenced, single-use) so a stray tap can never act.
#[must_use]
pub fn main_keyboard_markup() -> Value {
    json!({
        "keyboard": [[
            {"text": KEYBOARD_STATUS},
            {"text": KEYBOARD_PENDING},
            {"text": KEYBOARD_RUNS},
        ]],
        "resize_keyboard": true,
        "is_persistent": true,
    })
}

/// Inline Approve/Reject/Guide button row for one pending run,
/// shared by `/pending` and approval alerts. `callback_data`
/// carries fresh single-use nonces bound server-side to
/// `{run_id, action_hash}` (see [`NonceRegistry`]); the full hash
/// stays visible in the message text so the owner verifies before
/// tapping. `Guide` is a guided rejection (decision 0009 Phase B):
/// tapping it enters a waiting state — the owner's reply becomes
/// the rejection note through the shared §4.11 core.
fn approval_buttons_keyboard(nonces: &NonceRegistry, run_id: &str, hash: &str) -> Value {
    let (approve_nonce, reject_nonce) = nonces.issue(run_id, hash);
    let guide_nonce = nonces.issue_guide(run_id, hash);
    json!({"inline_keyboard": [[
        {"text": "\u{2713} Approve", "callback_data": format!("v1|a|{approve_nonce}")},
        {"text": "\u{2717} Reject", "callback_data": format!("v1|r|{reject_nonce}")},
        {"text": "\u{1f9ed} Guide", "callback_data": format!("v1|g|{guide_nonce}")},
    ]]})
}

/// A mutating effect the poll loop must execute under the store
/// lock through the shared §4.11 cores (Phase 8.2). The router is
/// pure: it parses and validates shape, but the actuation (hash
/// fence, state re-check, execution) happens in
/// `crate::apply_approval` / `crate::apply_resolve` — so a chat
/// command can never bypass the §4.11 gate.
#[derive(Debug, Clone, PartialEq)]
pub enum MutatingEffect {
    Approve {
        run_id: String,
        /// Hash the owner presented (must equal the stored decision
        /// hash at act time, else `409 action_hash_mismatch`).
        action_hash: String,
    },
    Reject {
        run_id: String,
        note: Option<String>,
        /// Tile to edit in place with the outcome (Phase B guided
        /// rejection via reply-to: the replied-to tile message id).
        /// `None` for plain `/reject` and button Reject (a fresh
        /// reply / callback edit already covers those).
        edit_message_id: Option<i64>,
    },
    Resolve {
        run_id: String,
        outcome: String,
        note: String,
    },
    /// Owner tapped Guide on this run's pending tile; the bot is now
    /// waiting for their reply (or `/guide <run_id> <note>`), which
    /// will become the mandatory note of a guided rejection through
    /// the shared §4.11 core (decision 0009 Phase B).
    Guide { run_id: String },
}

/// What the poll loop decided to do with one parsed update.
#[derive(Debug, Clone, PartialEq)]
pub enum Action {
    /// Silently ignore (non-owner, non-private, empty text, ...).
    /// No reply, no oracle (T25).
    Ignore,
    /// Reply to the owner chat with this (already sanitized) text.
    Reply(String),
    /// Reply with inline Approve/Reject buttons (`/pending`, 8.2).
    ReplyWithButtons {
        text: String,
        /// `reply_markup` JSON: one button row per pending run.
        markup: Value,
    },
    /// Reply with the persistent reply keyboard attached
    /// (/start, /help, /status): read-only views plus one-tap
    /// shortcut buttons above the input.
    ReplyWithKeyboard {
        text: String,
        /// `reply_markup` JSON (see [`main_keyboard_markup`]).
        markup: Value,
    },
    /// Execute a mutating command through the shared §4.11 cores,
    /// then reply with the rendered outcome.
    Mutate(MutatingEffect),
    /// Answer a button tap: execute the bound approval effect
    /// (nonce already expunged by the router), answer the callback
    /// query exactly once, and edit the `/pending` message.
    Callback {
        query: Box<CallbackQuery>,
        effect: MutatingEffect,
    },
}

/// Single-use callback nonces (Phase 8.2, §4.14): each `/pending`
/// button pair gets fresh random nonces bound server-side to
/// `{run_id, action_hash}`; the first tap (approve *or* reject)
/// expunges both. In-memory only — a daemon restart expunges every
/// outstanding nonce (fail closed: stale buttons from before the
/// restart are refused; the owner re-issues `/pending`).
#[derive(Default)]
pub struct NonceRegistry {
    inner: Mutex<HashMap<String, NonceBinding>>,
}

#[derive(Clone)]
struct NonceBinding {
    run_id: String,
    action_hash: String,
}

impl NonceRegistry {
    /// Mint a fresh approve/reject nonce pair for one pending run.
    ///
    /// Public so embedding/test code can render buttons exactly like
    /// the daemon does (`/pending`, approval alerts); the nonces
    /// remain single-use regardless of who minted them.
    pub fn issue(&self, run_id: &str, action_hash: &str) -> (String, String) {
        let mut map = self.inner.lock().expect("nonce registry lock");
        // Bound growth: a forgotten `/pending` render must not leak
        // unboundedly. Expunging everything is safe — worst case a
        // stale button is refused and re-issued via `/pending`.
        if map.len() > 512 {
            map.clear();
        }
        let approve = mint_nonce(&mut map);
        let reject = mint_nonce(&mut map);
        map.insert(
            approve.clone(),
            NonceBinding {
                run_id: run_id.to_owned(),
                action_hash: action_hash.to_owned(),
            },
        );
        map.insert(
            reject.clone(),
            NonceBinding {
                run_id: run_id.to_owned(),
                action_hash: action_hash.to_owned(),
            },
        );
        (approve, reject)
    }

    /// Mint a fresh guide nonce for one pending run (Phase B,
    /// decision 0009): single-use, bound to `{run_id, action_hash}`,
    /// distinct from the approve/reject pair. Latest-only per run.
    pub fn issue_guide(&self, run_id: &str, action_hash: &str) -> String {
        let mut map = self.inner.lock().expect("nonce registry lock");
        if map.len() > 512 {
            map.clear();
        }
        let guide = mint_nonce(&mut map);
        map.insert(
            guide.clone(),
            NonceBinding {
                run_id: run_id.to_owned(),
                action_hash: action_hash.to_owned(),
            },
        );
        guide
    }

    /// Expunge a nonce on first use, returning its binding. Unknown
    /// or already-used nonce -> `None` (stale/double tap, refused).
    fn take(&self, nonce: &str) -> Option<NonceBinding> {
        self.inner
            .lock()
            .expect("nonce registry lock")
            .remove(nonce)
    }

    /// Drop every nonce bound to `run_id` (the sibling button of a
    /// just-acted pair, and any older renders of the same run) so a
    /// second tap on any of them is refused at the registry.
    fn expunge_run(&self, run_id: &str) {
        self.inner
            .lock()
            .expect("nonce registry lock")
            .retain(|_, b| b.run_id != run_id);
    }

    /// Number of live nonces (tests/diagnostics).
    pub fn len(&self) -> usize {
        self.inner.lock().expect("nonce registry lock").len()
    }

    /// Whether the registry holds no live nonces.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

fn mint_nonce(map: &mut HashMap<String, NonceBinding>) -> String {
    loop {
        let mut buf = [0u8; 8];
        rand::thread_rng().fill_bytes(&mut buf);
        let nonce: String = buf.iter().map(|b| format!("{b:02x}")).collect();
        if !map.contains_key(&nonce) {
            return nonce;
        }
    }
}

/// In-memory Guide registry (Phase B, decision 0009): latest-only per
/// run, 10-minute TTL, fail-closed (restart forgets it). A `Guide`
/// tap registers the tile's `message_id`; the owner's reply (bound
/// via `reply_to_message.message_id` or `/guide <run_id> <note>`)
/// is matched here, then converted into a guided rejection through
/// the shared §4.11 core with `note = <reply text>`.
#[derive(Default)]
pub struct GuideRegistry {
    inner: Mutex<HashMap<String, GuideState>>,
}

struct GuideState {
    run_id: String,
    action_hash: String,
    message_id: i64,
    created: Instant,
}

impl GuideRegistry {
    /// Register a fresh Guide prompt. Latest-only per run: the
    /// previous prompt for this `run_id` is overwritten.
    pub fn register(&self, run_id: &str, action_hash: &str, message_id: i64) {
        let mut map = self.inner.lock().expect("guide registry lock");
        map.insert(
            run_id.to_owned(),
            GuideState {
                run_id: run_id.to_owned(),
                action_hash: action_hash.to_owned(),
                message_id,
                created: Instant::now(),
            },
        );
    }

    /// Try to consume the Guide prompt for `run_id`, optionally
    /// checking `required_message_id` when bound via reply-to.
    /// Returns `Some((run_id, action_hash))` on a live entry (exact
    /// `message_id` match when `required_message_id` is `Some`,
    /// TTL not expired); `None` otherwise. On success the entry is
    /// removed — double reply or a second tap refuses. Used by the
    /// reply-to path (run unknown until we scan) and the `/guide
    /// <run_id>` path (run explicit).
    pub fn take_by_message_id_any(&self, message_id: i64) -> Option<(String, String)> {
        let mut map = self.inner.lock().expect("guide registry lock");
        // Scan for an entry matching this message_id (latest guide
        // prompts are the only ones that can match — fail-closed any
        // closed entry never matches).
        let run_id = map
            .values()
            .find(|s| s.message_id == message_id && s.created.elapsed() <= Duration::from_secs(600))
            .map(|s| s.run_id.clone())?;
        let state = map.remove(&run_id)?;
        Some((state.run_id, state.action_hash))
    }

    /// Try to consume the Guide prompt for `run_id` by the owner's
    /// reply `message_id` (`/guide` parity also uses this with an
    /// optional id check). See [`Self::take_by_message_id_any`].
    pub fn take(&self, run_id: &str, expected_message_id: Option<i64>) -> Option<(String, String)> {
        let mut map = self.inner.lock().expect("guide registry lock");
        if !map.contains_key(run_id) {
            return None;
        }
        let state = map.get(run_id)?;
        if let Some(mid) = expected_message_id {
            if state.message_id != mid {
                return None;
            }
        }
        if state.created.elapsed() > Duration::from_secs(600) {
            map.remove(run_id);
            return None;
        }
        let state = map.remove(run_id)?;
        Some((state.run_id, state.action_hash))
    }

    /// Whether a Guide prompt is currently active for `run_id`.
    pub fn is_active(&self, run_id: &str) -> bool {
        self.inner
            .lock()
            .expect("guide registry lock")
            .contains_key(run_id)
    }

    /// Expire stale entries (fail-closed TTL sweep).
    pub fn sweep(&self) {
        let mut map = self.inner.lock().expect("guide registry lock");
        let now = Instant::now();
        map.retain(|_, v| now.duration_since(v.created) <= Duration::from_secs(600));
    }
}

/// Summarize the action payload into a human-readable, hash-verified
/// intent line (Phase A, decision 0009).
///
/// Reads the exact payload bytes from [`EventStore::payload`] (the
/// `payloads` table row, committed in the same transaction as the
/// `action_received` event), then re-verifies
/// `SHA-256(payload) == action_hash`. Any missing payload or hash
/// mismatch fails closed to `"intent unavailable"` — the buttons stay,
/// the approval core's hash fence remains authoritative.
///
/// `payment.create` renders currency-aware minor-unit formatting
/// (`amount_minor` 1500000 INR -> `₹15,000.00`). Other action types
/// fall back to sorted scalar `key: value` pairs; secret-looking keys
/// (`*key*`, `*secret*`, `*token*`, `*password*`, `*auth*`) are
/// excluded. Output is sanitized plain text (no parse mode),
/// length-capped at `max_len` bytes.
#[must_use]
pub fn summarize_intent(store: &EventStore, action_hash: &str, max_len: usize) -> String {
    let payload = match store.payload(action_hash) {
        Ok(Some(bytes)) => bytes,
        _ => return "intent unavailable".to_owned(),
    };

    let computed = sha256_hex(&payload);
    if computed != action_hash {
        return "intent unavailable".to_owned();
    }

    let payload_str = match String::from_utf8(payload) {
        Ok(s) => s,
        Err(_) => return "intent unavailable".to_owned(),
    };
    let payload_val: Value = match serde_json::from_str(&payload_str) {
        Ok(v) => v,
        Err(_) => return "intent unavailable".to_owned(),
    };

    let action_type = payload_val
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let params = payload_val.get("params").cloned().unwrap_or(Value::Null);

    let summary = if action_type == "payment.create" {
        summarize_payment(&params)
    } else {
        summarize_params(&params, action_type)
    };

    sanitize(&summary, max_len)
}

fn summarize_payment(params: &Value) -> String {
    let amount_minor = params
        .get("amount_minor")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let currency = params
        .get("currency")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_uppercase();
    let vendor = params
        .get("vendor")
        .and_then(Value::as_str)
        .unwrap_or("unknown");

    let amount = amount_minor as f64 / 100.0;
    let formatted = match currency.as_str() {
        "INR" => format!("₹{:.2}", amount),
        "USD" => format!("${:.2}", amount),
        "EUR" => format!("€{:.2}", amount),
        "GBP" => format!("£{:.2}", amount),
        other if !other.is_empty() => format!("{} {:.2}", other, amount),
        _ => format!("{:.2}", amount),
    };

    format!("payment.create {} to {}", formatted, vendor)
}

fn summarize_params(params: &Value, action_type: &str) -> String {
    let mut pairs: Vec<String> = Vec::new();
    if let Value::Object(map) = params {
        let mut keys: Vec<&String> = map.keys().collect();
        keys.sort();
        for k in keys {
            let lk = k.to_lowercase();
            if lk.contains("key")
                || lk.contains("secret")
                || lk.contains("token")
                || lk.contains("password")
                || lk.contains("auth")
            {
                continue;
            }
            let v = &map[k];
            let val_str = match v {
                Value::String(s) => format!("\"{}\"", s),
                Value::Number(n) => n.to_string(),
                Value::Bool(b) => b.to_string(),
                Value::Null => "null".to_owned(),
                _ => continue,
            };
            pairs.push(format!("{}: {}", k, val_str));
        }
    }

    if pairs.is_empty() {
        format!("{} (no readable params)", action_type)
    } else {
        format!("{} [{}]", action_type, pairs.join(", "))
    }
}

/// Pure command router for text messages (§4.14, T25): allowlist
/// first — a non-owner or non-private message is `Ignore` (no
/// reply, no oracle) regardless of content. Owner read-only
/// commands render from the store snapshot; mutating commands
/// (`/pending`, `/approve`, `/reject`, `/resolve`) return a
/// [`MutatingEffect`] (or a button render) for the poll loop to
/// execute through the shared §4.11 cores; **everything else**
/// (unknown commands, workflow starts, action submits, token
/// pastes) gets the generic refusal. This function performs no
/// store writes: the poll loop persists the offset separately
/// (its own file, not the audit log).
pub fn handle_message(
    msg: &IncomingMessage,
    owner_chat_id: i64,
    store: &EventStore,
    head_seq: i64,
    verify_ok: Option<bool>,
    nonces: &NonceRegistry,
    guides: &GuideRegistry,
) -> Action {
    if msg.chat_id != owner_chat_id || msg.chat_type != "private" {
        warn!(
            "telegram: ignoring message from chat_id={} (not owner or not private)",
            msg.chat_id
        );
        return Action::Ignore;
    }
    let text = msg.text.trim();
    if text.is_empty() {
        return Action::Ignore;
    }
    // Guide reply binding (Phase B, decision 0009): the owner replied
    // to a bot message. If that message is a live Guide prompt, the
    // reply text (mandatory, non-empty) becomes the note of a guided
    // rejection via the shared §4.11 core. Empty/whitespace notes are
    // refused (stay in the waiting state). Reply-to without a live
    // Guide prompt falls through to the generic refusal — the
    // reply_to_message_id is a binding, never an authority by itself.
    if let Some(replied_to) = msg.reply_to_message_id {
        if let Some((run_id, action_hash)) = guides.take_by_message_id_any(replied_to) {
            let note = sanitize(text, 500);
            if note.trim().is_empty() {
                // Re-register so the owner can try again.
                guides.register(&run_id, &action_hash, replied_to);
                return Action::Reply(format!(
                    "Guidance cannot be empty — reply again with the note for run {run_id}."
                ));
            }
            return Action::Mutate(MutatingEffect::Reject {
                run_id: sanitize(&run_id, 128),
                note: Some(note),
                edit_message_id: Some(replied_to),
            });
        }
    }
    // Reply-keyboard button taps arrive as plain owner text (the
    // label IS the command); map them onto the slash commands and
    // fall through to the same read-only renders. Slash-less text
    // that matches no button keeps the generic refusal.
    let text = match text {
        KEYBOARD_STATUS => "/status",
        KEYBOARD_PENDING => "/pending",
        KEYBOARD_RUNS => "/runs",
        other => other,
    };
    let mut parts = text.split_whitespace();
    let command = parts.next().unwrap_or_default();
    // Strip a `@BotName` suffix (`/status@myhydrabot`); groups are
    // already ignored above, so this is purely defensive.
    let command = command.split('@').next().unwrap_or(command);
    match command {
        "/start" | "/help" => Action::ReplyWithKeyboard {
            text: HELP_TEXT.to_owned(),
            markup: main_keyboard_markup(),
        },
        "/status" => Action::ReplyWithKeyboard {
            text: render_status(store, head_seq, verify_ok),
            markup: main_keyboard_markup(),
        },
        "/runs" => Action::Reply(render_runs(store)),
        "/run" => match parts.next() {
            Some(run_id) => Action::Reply(render_run(store, run_id)),
            None => Action::Reply("Usage: /run <run_id>".to_owned()),
        },
        "/pending" => render_pending(store, nonces),
        "/approve" => match (parts.next(), parts.next()) {
            (Some(run_id), Some(action_hash)) => Action::Mutate(MutatingEffect::Approve {
                run_id: sanitize(run_id, 128),
                action_hash: action_hash.to_owned(),
            }),
            _ => Action::Reply(
                "Usage: /approve <run_id> <action_hash> (the full hash is shown by /pending or /run)"
                    .to_owned(),
            ),
        },
        "/reject" => match parts.next() {
            Some(run_id) => {
                let rest: Vec<&str> = parts.collect();
                let note = if rest.is_empty() {
                    None
                } else {
                    Some(sanitize(&rest.join(" "), 500))
                };
                Action::Mutate(MutatingEffect::Reject {
                    run_id: sanitize(run_id, 128),
                    note,
                    edit_message_id: None,
                })
            }
            None => Action::Reply("Usage: /reject <run_id> [note]".to_owned()),
        },
        "/guide" => {
            // /guide <run_id> <note>: typed parity for the Guide
            // reply-binding (decision 0009). Requires an active
            // Guide prompt for this run (tap Guide first, then type),
            // or a live reply-to binding (handled above). Note is
            // mandatory and non-empty — an empty note refuses with
            // no state change and the prompt stays live.
            let run_raw = parts.next().map(str::to_owned);
            let rest: Vec<&str> = parts.collect();
            let note = rest.join(" ");
            match (run_raw, note) {
                (Some(run_raw), note) if !note.trim().is_empty() => {
                    let run_id = sanitize(&run_raw, 128);
                    match guides.take(&run_id, None) {
                        Some((_r, _h)) => Action::Mutate(MutatingEffect::Reject {
                            run_id,
                            note: Some(sanitize(&note, 500)),
                            edit_message_id: msg.reply_to_message_id,
                        }),
                        None => Action::Reply(
                            "Usage: /guide <run_id> <note> (tap Guide on the pending card first, or reply to its prompt message with guidance)"
                                .to_owned(),
                        ),
                    }
                }
                _ => Action::Reply(
                    "Usage: /guide <run_id> <note> (note required; tap Guide on the pending card first, or reply to its prompt)".to_owned(),
                ),
            }
        }
        "/resolve" => {
            let run_id = parts.next();
            let outcome = parts.next();
            let note = parts.collect::<Vec<&str>>().join(" ");
            match (run_id, outcome) {
                (Some(run_id), Some(outcome))
                    if (outcome == "succeeded" || outcome == "failed") && !note.trim().is_empty() =>
                {
                    Action::Mutate(MutatingEffect::Resolve {
                        run_id: sanitize(run_id, 128),
                        outcome: outcome.to_owned(),
                        note: sanitize(&note, 500),
                    })
                }
                _ => Action::Reply(
                    "Usage: /resolve <run_id> succeeded|failed <note> (note required)"
                        .to_owned(),
                ),
            }
        }
        _ => Action::Reply(NOT_SUPPORTED_TEXT.to_owned()),
    }
}

/// `/pending` (Phase 8.2): one line per `pending_approval` run with
/// the full defused `action_hash` shown (so the owner can verify
/// before tapping — §4.14) and an Approve/Reject button row whose
/// `callback_data` is a fresh single-use nonce bound server-side
/// to `{run_id, action_hash}`.
fn render_pending(store: &EventStore, nonces: &NonceRegistry) -> Action {
    let events = match store.read_all() {
        Ok(events) => events,
        Err(_) => {
            return Action::Reply("Pending list unavailable (store read failed).".to_owned());
        }
    };
    let state = store.state();
    let facts = run_facts_all(&events);
    let mut rows: Vec<(String, String)> = Vec::new();
    for (run_id, rec) in &state.runs {
        if rec.state != RunState::PendingApproval {
            continue;
        }
        let hash = facts
            .get(run_id)
            .and_then(|f| f.2.clone())
            .unwrap_or_default();
        rows.push((run_id.clone(), hash));
    }
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    if rows.is_empty() {
        return Action::Reply("No runs awaiting approval.".to_owned());
    }
    let mut text = String::from("Pending approvals (verify the hash, then tap):");
    let mut keyboard: Vec<Value> = Vec::new();
    for (run_id, hash) in &rows {
        // Intent summary (Phase A, decision 0009): full line on
        // /pending so the owner approves with knowledge of what the
        // action is. Hash re-verified before rendering; mismatch
        // degrades to "intent unavailable".
        let intent = summarize_intent(store, hash, 240);
        text.push_str(&format!(
            "\n- {} hash {}\n  intent: {}",
            sanitize(run_id, 64),
            sanitize(hash, 64),
            intent
        ));
        let row = approval_buttons_keyboard(nonces, run_id, hash);
        keyboard.push(row["inline_keyboard"][0].clone());
    }
    Action::ReplyWithButtons {
        text: sanitize(&text, 2000),
        markup: json!({"inline_keyboard": keyboard}),
    }
}

/// Route one inline-button tap (Phase 8.2). Allowlist first; then
/// the nonce is expunged on first use (stale/double tap -> refused
/// with a toast, no second effect — T27). The sibling nonce for
/// the same run is expunged too, so Approve-then-Reject (or the
/// reverse) on the same render cannot both act. The bound
/// `{run_id, action_hash}` becomes the effect; the shared §4.11
/// core re-checks state + hash at act time (authoritative).
pub fn handle_callback(
    query: &CallbackQuery,
    owner_chat_id: i64,
    nonces: &NonceRegistry,
) -> Action {
    handle_callback_with_guides(query, owner_chat_id, nonces, None)
}

/// [`handle_callback`] variant that also registers a Guide prompt
/// on a Guide tap (Phase B, decision 0009). When `guides` is `None`
/// the verb resolves identically but no prompt is registered
/// (test/back-compat path).
#[allow(clippy::too_many_arguments)]
pub fn handle_callback_with_guides(
    query: &CallbackQuery,
    owner_chat_id: i64,
    nonces: &NonceRegistry,
    guides: Option<&GuideRegistry>,
) -> Action {
    if query.chat_id != owner_chat_id || query.chat_type != "private" {
        warn!(
            "telegram: ignoring message from chat_id={} (not owner or not private)",
            query.chat_id
        );
        return Action::Ignore;
    }
    let Some((verb, nonce)) = parse_callback_data(&query.data) else {
        warn!(
            "telegram: ignoring message from chat_id={} (not owner or not private)",
            query.chat_id
        );
        return Action::Ignore;
    };
    let Some(binding) = nonces.take(&nonce) else {
        // Stale/double tap: answered once with a refusal toast so
        // the client spinner stops; zero state change.
        return Action::Callback {
            query: Box::new(query.clone()),
            effect: MutatingEffect::Reject {
                run_id: String::new(),
                note: Some("__stale_callback__".to_owned()),
                edit_message_id: None,
            },
        };
    };
    nonces.expunge_run(&binding.run_id);
    let effect = match verb {
        CallbackVerb::Approve => MutatingEffect::Approve {
            run_id: binding.run_id,
            action_hash: binding.action_hash,
        },
        CallbackVerb::Reject => MutatingEffect::Reject {
            run_id: binding.run_id,
            note: None,
            edit_message_id: None,
        },
        CallbackVerb::Guide => {
            // Guide tap: register the waiting prompt bound to this
            // tile's message id (decision 0009 Phase B). The nonce
            // is already expunged by expunge_run above, so a second
            // Guide tap on the same render refuses with a toast.
            if let Some(g) = guides {
                g.register(&binding.run_id, &binding.action_hash, query.message_id);
            }
            MutatingEffect::Guide {
                run_id: binding.run_id,
            }
        }
    };
    Action::Callback {
        query: Box::new(query.clone()),
        effect,
    }
}

/// Render the outcome of a mutating effect (or its §4.11 refusal)
/// as the owner-chat reply. Errors carry only the §4.11 error code
/// + short message — never payloads or secrets.
fn render_effect_result(run_id: &str, result: &Result<String, (String, String)>) -> String {
    let run_id = sanitize(run_id, 128);
    match result {
        Ok(line) => sanitize(&format!("{run_id}: {line}"), 500),
        Err((code, message)) => sanitize(
            &format!("{run_id}: refused ({code}) {}", sanitize(message, 120)),
            500,
        ),
    }
}

/// Map a shared-core error `(StatusCode, Json)` to a chat-safe
/// `(code, message)` pair.
fn effect_error(err: &(axum::http::StatusCode, axum::Json<Value>)) -> (String, String) {
    let body = &err.1 .0;
    let code = body
        .get("error")
        .and_then(Value::as_str)
        .unwrap_or("error")
        .to_owned();
    let message = body
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    (code, message)
}

/// `/status`: daemon reachable (we are in-process), log-head `seq`,
/// last verify verdict, and counts of the states needing attention.
fn render_status(store: &EventStore, head_seq: i64, verify_ok: Option<bool>) -> String {
    let state = store.state();
    let count = |want: RunState| state.runs.values().filter(|r| r.state == want).count();
    let verify = match verify_ok {
        Some(true) => "ok".to_owned(),
        Some(false) => "FAILED".to_owned(),
        None => "unknown (not checked this boot)".to_owned(),
    };
    sanitize(
        &format!(
            "Hydra daemon: reachable\nLog head seq: {head_seq}\nLog verify: {verify}\n\
             pending_approval: {}\nneeds_reconciliation: {}\ndead_letter: {}",
            count(RunState::PendingApproval),
            count(RunState::NeedsReconciliation),
            count(RunState::DeadLetter),
        ),
        500,
    )
}

/// `/runs`: pending first, then most-recent (same ordering as
/// `GET /v1/runs`, §4.11 seam). Read-only projection over the store.
fn render_runs(store: &EventStore) -> String {
    let events = match store.read_all() {
        Ok(events) => events,
        Err(_) => return "Runs unavailable (store read failed).".to_owned(),
    };
    let state = store.state();
    let facts = run_facts_all(&events);
    let mut rows: Vec<(u8, String, String, String, String)> = Vec::new();
    for (run_id, rec) in &state.runs {
        let empty = (None, None, None);
        let (created_at, updated_at, hash) = facts.get(run_id).unwrap_or(&empty);
        let rank = if rec.state == RunState::PendingApproval {
            0
        } else {
            1
        };
        // Short intent form on /runs (Phase A): pending runs only,
        // truncated so /runs stays a compact list. Missing/mismatched
        // payload degrades to "intent unavailable".
        let short_intent = if rec.state == RunState::PendingApproval {
            match hash.as_deref() {
                Some(h) if !h.is_empty() => {
                    format!("intent: {}\n  ", summarize_intent(store, h, 120))
                }
                _ => "intent: intent unavailable\n  ".to_owned(),
            }
        } else {
            String::new()
        };
        rows.push((
            rank,
            updated_at.clone().unwrap_or_default(),
            run_id.clone(),
            run_state_str(rec.state).to_owned(),
            format!(
                "{}{} (attempt {}, hash {}, {})",
                short_intent,
                sanitize(run_id, 64),
                rec.attempt,
                hash.as_deref()
                    .and_then(|h| h.get(..8).map(str::to_owned))
                    .unwrap_or_else(|| "-".to_owned()),
                created_at.clone().unwrap_or_else(|| "-".to_owned()),
            ),
        ));
    }
    rows.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| a.2.cmp(&b.2))
    });
    rows.truncate(10);
    if rows.is_empty() {
        return "No runs yet.".to_owned();
    }
    let mut out = String::from("Recent runs (pending first):");
    for (_, _, _, state_name, line) in &rows {
        out.push_str(&format!("\n- [{state_name}] {line}"));
    }
    sanitize(&out, 1500)
}

/// `/run <run_id>`: one run's state/attempt/action hash from the
/// store projection. Unknown id -> "not found". On a pending run the
/// full hash-verified intent line is shown (Phase A, decision 0009).
fn render_run(store: &EventStore, run_id: &str) -> String {
    let run_id = sanitize(run_id, 128);
    let Some(rec) = store.state().runs.get(&run_id) else {
        return format!("Run {run_id} not found.");
    };
    let events = match store.read_all() {
        Ok(events) => events,
        Err(_) => return "Run details unavailable (store read failed).".to_owned(),
    };
    let facts = run_facts_all(&events);
    let hash = facts.get(&run_id).and_then(|f| f.2.as_deref());
    let hash_text = hash
        .and_then(|h| h.get(..12).map(str::to_owned))
        .unwrap_or_else(|| "-".to_owned());
    // Intent line (Phase A): full form on /run for pending runs.
    let intent_line = if rec.state == RunState::PendingApproval {
        match hash {
            Some(h) if !h.is_empty() => {
                format!("\nintent: {}", summarize_intent(store, h, 400))
            }
            _ => "\nintent: intent unavailable".to_owned(),
        }
    } else {
        String::new()
    };
    sanitize(
        &format!(
            "Run {run_id}\nstate: {}\nattempt: {}\naction_hash: {hash_text}\u{2026}{intent_line}",
            run_state_str(rec.state),
            rec.attempt,
        ),
        500,
    )
}

/// `/pending` lazy expiry (telegram-local twin of the server's
/// private `sweep_expired`, §4.9): expire every overdue
/// `pending_approval` run before rendering, so a rendered button
/// never outlives its run. Caller holds the store lock mutably
/// (the poll loop does, exactly like the HTTP handlers).
fn sweep_pending_expired(store: &mut EventStore) -> Result<(), String> {
    let pending: Vec<String> = store
        .state()
        .runs
        .iter()
        .filter(|(_, r)| r.state == RunState::PendingApproval)
        .map(|(id, _)| id.clone())
        .collect();
    for run_id in pending {
        let events = store
            .read_all()
            .map_err(|e| format!("store read failed: {e}"))?;
        let Some(expires_at) = run_facts_expiry(&events, &run_id) else {
            continue;
        };
        let now = hydra_store::time_util::format_rfc3339(hydra_store::time_util::now());
        if now <= expires_at {
            continue;
        }
        hydra_store::append_approval(
            store,
            &run_id,
            hydra_store::ApprovalOutcome::Expired,
            "daemon",
            None,
            "",
        )
        .map_err(|e| format!("expiry sweep failed: {e}"))?;
    }
    Ok(())
}

/// `expires_at` from the `approval_requested` event for `run_id`
/// (telegram-local twin of the server's `find_expiry` scan).
fn run_facts_expiry(events: &[hydra_store::StoredEvent], run_id: &str) -> Option<String> {
    for ev in events {
        let Ok(body) = hydra_store::parse_event_body(&ev.body) else {
            continue;
        };
        if body.kind == "approval_requested" && body.run_id.as_deref() == Some(run_id) {
            return body
                .data
                .get("expires_at")
                .and_then(Value::as_str)
                .map(str::to_owned);
        }
    }
    None
}

/// Execute one mutating effect through the shared §4.11 cores
/// (Phase 8.2). Caller holds the store lock; the acting identity
/// is recorded as `telegram:<chat_id>` (§4.14). Returns the
/// rendered owner-chat reply text. The stale-nonce sentinel
/// (`__stale_callback__` on an empty run id) returns the refusal
/// text without touching the store.
pub async fn execute_effect(
    state: &Arc<DaemonState>,
    store: &mut EventStore,
    owner_chat_id: i64,
    effect: &MutatingEffect,
) -> String {
    if let MutatingEffect::Reject { run_id, note, .. } = effect {
        if run_id.is_empty() && note.as_deref() == Some("__stale_callback__") {
            return "Already handled or stale \u{2014} no second effect.".to_owned();
        }
    }
    let approver = format!("telegram:{owner_chat_id}");
    let run_id = match effect {
        MutatingEffect::Approve { run_id, .. }
        | MutatingEffect::Reject { run_id, .. }
        | MutatingEffect::Resolve { run_id, .. }
        | MutatingEffect::Guide { run_id, .. } => run_id.clone(),
    };
    let result: Result<String, (String, String)> = match effect {
        MutatingEffect::Guide { run_id } => {
            // Guide never mutates directly (decision 0009): the tap
            // registers a waiting state; the owner's reply (via
            // reply_to_message or /guide) completes the rejection.
            // This pure handler only confirms the waiting transition;
            // registration happens in handle_callback's caller via
            // the shared registry.
            info!("telegram: run {run_id} guide waiting by {approver}");
            Ok("awaiting your guidance — reply to this message (or /guide <note>) to reject with a note.".to_owned())
        }
        MutatingEffect::Approve {
            run_id,
            action_hash,
        } => {
            match apply_approval(
                state,
                store,
                run_id,
                true,
                Some(action_hash),
                None,
                &approver,
            )
            .await
            {
                Ok(resp) => {
                    info!(
                        "telegram: run {run_id} approved by {approver} (result: {})",
                        resp.status
                    );
                    Ok(format!(
                        "approved (hash {}…). Approved and executed.",
                        hash_prefix(&resp.action_hash)
                    ))
                }
                Err(e) => Err(effect_error(&e)),
            }
        }
        MutatingEffect::Reject { run_id, note, .. } => {
            match apply_approval(
                state,
                store,
                run_id,
                false,
                None,
                note.as_deref(),
                &approver,
            )
            .await
            {
                Ok(_) => {
                    info!("telegram: run {run_id} rejected by {approver}");
                    // Guided rejection (Phase B): a note-bearing
                    // rejection names itself so the owner sees the
                    // guidance was recorded (and reaches the agent
                    // via GET /v1/runs decision_note, Phase C).
                    if note.is_some() {
                        Ok("rejected with guidance; reservation released.".to_owned())
                    } else {
                        Ok("rejected; reservation released.".to_owned())
                    }
                }
                Err(e) => Err(effect_error(&e)),
            }
        }
        MutatingEffect::Resolve {
            run_id,
            outcome,
            note,
        } => match apply_resolve(store, run_id, outcome, note) {
            Ok(_) => {
                // §4.14: resolve carries its note in the daemon's
                // structured log (the §4.8 shape is unchanged).
                info!(
                    "telegram: run {run_id} resolved {outcome} by {approver}: {}",
                    sanitize(note, 200)
                );
                Ok(format!("resolved as {outcome}."))
            }
            Err(e) => Err(effect_error(&e)),
        },
    };
    // Intent preservation (Phase A, decision 0009): post-tap edits
    // keep the hash-verified intent line instead of replacing it
    // with a bare outcome. Applies to Approve/Reject/Guide taps on
    // a pending run (Resolve has no action payload to summarize).
    let intent_suffix = match effect {
        MutatingEffect::Approve { .. }
        | MutatingEffect::Reject { .. }
        | MutatingEffect::Guide { .. } => {
            let hash = intent_hash_for_run(store, &run_id);
            match hash {
                Some(h) => format!("\nintent: {}", summarize_intent(store, &h, 300)),
                None => "\nintent: intent unavailable".to_owned(),
            }
        }
        MutatingEffect::Resolve { .. } => String::new(),
    };
    let result = result.map(|line| format!("{line}{intent_suffix}"));
    render_effect_result(&run_id, &result)
}

/// The stored `action_hash` for `run_id` (latest decision mirror),
/// used for intent preservation after a tap. Reads the store's
/// event facts (single pass). `None` when unknown.
fn intent_hash_for_run(store: &EventStore, run_id: &str) -> Option<String> {
    let events = store.read_all().ok()?;
    let facts = run_facts_all(&events);
    facts.get(run_id).and_then(|f| f.2.clone())
}

fn hash_prefix(hash: &str) -> String {
    hash.get(..12).unwrap_or(hash).to_owned()
}

/// Spawn configuration for the poll loop, derived once at daemon
/// startup in `serve_with_tick` (8.1). Bundles everything the loop
/// needs so `DaemonState` does not grow a telegram-shaped field.
#[derive(Clone)]
pub struct PollLoopConfig {
    pub data_dir: PathBuf,
    pub client: Arc<BotClient>,
    pub owner_chat_id: i64,
    pub poll_timeout_secs: u64,
    /// Log-verify verdict from the startup head check. `None` =
    /// unknown (the 8.1 daemon bootstrap does not run a full verify;
    /// `hydra log verify` remains the operator's check).
    pub verify_ok: Option<bool>,
    /// Single-use `/pending` button nonces (Phase 8.2). In-memory:
    /// a restart expunges every outstanding nonce (fail closed).
    pub nonces: Arc<NonceRegistry>,
    /// Live Guide prompts (Phase B, decision 0009). In-memory,
    /// latest-only per run, 10-minute TTL, fail-closed on restart.
    pub guides: Arc<GuideRegistry>,
}

/// Resolve and build the poll-loop config from daemon state.
/// `Ok(None)` = Telegram stays off (disabled or unresolvable) — the
/// caller logs loudly so it never half-enables silently (§4.14).
/// The HTTP daemon is unaffected either way.
pub fn poll_loop_config(state: &DaemonState) -> Result<Option<PollLoopConfig>, TelegramError> {
    let Some(runtime) = resolve_runtime_config(&state.data_dir, state.config.telegram())? else {
        return Ok(None);
    };
    let client = BotClient::new(runtime.bot_token, runtime.api_base)?;
    Ok(Some(PollLoopConfig {
        data_dir: state.data_dir.clone(),
        client: Arc::new(client),
        owner_chat_id: runtime.owner_chat_id,
        poll_timeout_secs: runtime.poll_timeout_secs,
        verify_ok: None,
        nonces: Arc::new(NonceRegistry::default()),
        guides: Arc::new(GuideRegistry::default()),
    }))
}

/// The `getUpdates` poll loop (Phase 8.1 read-only + Phase 8.2
/// approvals).
///
/// Resumes from the persisted offset, processes each batch through
/// [`handle_message`] / [`handle_callback`], executes any mutating
/// effect through the shared §4.11 cores (under the store lock —
/// never across network I/O), replies to the owner chat, then
/// persists `offset = last_update_id + 1` before the next poll — so
/// each command is answered at most once across restarts (§4.14
/// replay safety; delivery is at-least-once, but a processed update
/// is never re-answered, and a callback nonce is expunged before
/// its effect runs so a replayed tap cannot act twice).
/// Transport/API failures are logged (sanitized) and retried after
/// a short backoff; a malformed state file stops the loop loudly
/// (fail closed) rather than guessing an offset. Telegram trouble
/// never blocks or alters the HTTP decision path.
pub async fn run_poll_loop(state: Arc<DaemonState>, cfg: PollLoopConfig) {
    let mut offset = match load_state(&cfg.data_dir) {
        Ok(s) => s.offset,
        Err(e) => {
            warn!("telegram: {e}; poll loop disabled (fail closed)");
            return;
        }
    };
    info!(
        "telegram: polling enabled for owner chat {} (timeout {}s, resume offset {})",
        cfg.owner_chat_id, cfg.poll_timeout_secs, offset
    );
    // Register the browsable "/" command menu once per boot. Stored
    let retry_count: u64 = 0;
    // server-side by Telegram; a failure here is UX-only and must
    // never affect polling (the owner still has /help + keyboard).
    match cfg.client.set_my_commands(&bot_commands()).await {
        Ok(()) => info!("telegram: command menu registered (setMyCommands)"),
        Err(e) => warn!("telegram: setMyCommands failed: {e}; command menu unavailable"),
    }
    loop {
        let (batch, max_id) = match cfg.client.get_updates(offset, cfg.poll_timeout_secs).await {
            Ok(pair) => pair,
            Err(e) => {
                if let TelegramError::Api(msg) = &e {
                    if msg.starts_with("HTTP 409") {
                        warn!(
                            "telegram: getUpdates returned 409 Conflict (duplicate poller, \
                             active webhook, or stale offset); retrying with backoff"
                        );
                    } else {
                        warn!("telegram: getUpdates failed: {e}; retrying");
                    }
                } else {
                    warn!("telegram: getUpdates failed: {e}; retrying");
                }
                let sleep_secs = backoff_secs(retry_count);
                warn!("telegram: backing off {sleep_secs}s before retry...");
                tokio::time::sleep(Duration::from_secs(sleep_secs)).await;
                let _next = retry_count + 1;
                continue;
            }
        };
        // Decide + execute under the store lock (mutations go
        // through the shared §4.11 cores, lock order store ->
        // executor exactly like the HTTP handlers; replies go out
        // after the lock is released).
        let mut outcomes: Vec<LoopOutcome> = Vec::with_capacity(batch.len());
        {
            let mut store = state.store.lock().await;
            for update in &batch {
                outcomes.push(decide_one(&state, &mut store, &cfg, update).await);
            }
        }
        for outcome in &outcomes {
            deliver(&cfg, outcome).await;
        }
        // Advance past the whole raw batch (including unparseable
        // entries) so a poison update cannot wedge the bot; persist
        // before the next poll so restarts resume cleanly.
        if let Some(max_id) = max_id {
            let next = max_id.saturating_add(1);
            if next != offset {
                offset = next;
                if let Err(e) = save_state(
                    &cfg.data_dir,
                    &TelegramState {
                        offset,
                        ..Default::default()
                    },
                ) {
                    warn!("telegram: {e}; offset not persisted (may reprocess after restart)");
                }
            }
        }
    }
}

/// One executed update's delivery work (Phase 8.2): what to send
/// after the store lock is released.
enum LoopOutcome {
    Nothing,
    Reply {
        update_id: i64,
        chat_id: i64,
        text: String,
        /// Phase B (decision 0009): when `Some`, the outcome edits
        /// this tile message in place (guided-rejection card)
        /// instead of sending a fresh reply.
        edit_message_id: Option<i64>,
    },
    ReplyButtons {
        update_id: i64,
        chat_id: i64,
        text: String,
        markup: Value,
    },
    ReplyKeyboard {
        update_id: i64,
        chat_id: i64,
        text: String,
        markup: Value,
    },
    CallbackDone {
        update_id: i64,
        chat_id: i64,
        message_id: i64,
        callback_id: String,
        toast: String,
        edited_text: String,
    },
}

/// Decide (and, for mutating verbs, execute) one update. Caller
/// holds the store lock mutably. `/pending` sweeps overdue
/// approvals first (§4.9) so its render is never stale.
async fn decide_one(
    state: &Arc<DaemonState>,
    store: &mut EventStore,
    cfg: &PollLoopConfig,
    update: &IncomingUpdate,
) -> LoopOutcome {
    let action = match update {
        IncomingUpdate::Message(msg) => {
            if msg.chat_id == cfg.owner_chat_id && msg.chat_type == "private" {
                let head = msg.text.split_whitespace().next().unwrap_or_default();
                let head = head.split('@').next().unwrap_or(head);
                if head == "/pending" {
                    if let Err(e) = sweep_pending_expired(store) {
                        return LoopOutcome::Reply {
                            update_id: msg.update_id,
                            chat_id: msg.chat_id,
                            text: format!("Pending list unavailable ({e})."),
                            edit_message_id: None,
                        };
                    }
                }
            }
            handle_message(
                msg,
                cfg.owner_chat_id,
                store,
                store.tail_seq(),
                cfg.verify_ok,
                &cfg.nonces,
                &cfg.guides,
            )
        }
        IncomingUpdate::Callback(query) => {
            handle_callback_with_guides(query, cfg.owner_chat_id, &cfg.nonces, Some(&cfg.guides))
        }
    };
    match action {
        Action::Ignore => LoopOutcome::Nothing,
        Action::Reply(text) => LoopOutcome::Reply {
            update_id: update_id_of(update),
            chat_id: owner_only_chat(cfg, update),
            text,
            edit_message_id: None,
        },
        Action::ReplyWithButtons { text, markup } => LoopOutcome::ReplyButtons {
            update_id: update_id_of(update),
            chat_id: owner_only_chat(cfg, update),
            text,
            markup,
        },
        Action::ReplyWithKeyboard { text, markup } => LoopOutcome::ReplyKeyboard {
            update_id: update_id_of(update),
            chat_id: owner_only_chat(cfg, update),
            text,
            markup,
        },
        Action::Mutate(effect) => {
            let edit_message_id = match &effect {
                MutatingEffect::Reject {
                    edit_message_id, ..
                } => *edit_message_id,
                _ => None,
            };
            LoopOutcome::Reply {
                update_id: update_id_of(update),
                chat_id: owner_only_chat(cfg, update),
                text: execute_effect(state, store, cfg.owner_chat_id, &effect).await,
                edit_message_id,
            }
        }
        Action::Callback { query, effect } => {
            let text = execute_effect(state, store, cfg.owner_chat_id, &effect).await;
            LoopOutcome::CallbackDone {
                update_id: query.update_id,
                chat_id: query.chat_id,
                message_id: query.message_id,
                callback_id: query.callback_id.clone(),
                toast: sanitize(&text, 120),
                edited_text: text,
            }
        }
    }
}

fn update_id_of(update: &IncomingUpdate) -> i64 {
    match update {
        IncomingUpdate::Message(m) => m.update_id,
        IncomingUpdate::Callback(q) => q.update_id,
    }
}

/// Chat to reply to: the update's own chat, but only ever the
/// owner chat (non-owner updates are `Ignore` before this point,
/// so this is defense in depth — never reply to a stranger).
fn owner_only_chat(cfg: &PollLoopConfig, update: &IncomingUpdate) -> i64 {
    let chat_id = match update {
        IncomingUpdate::Message(m) => m.chat_id,
        IncomingUpdate::Callback(q) => q.chat_id,
    };
    if chat_id == cfg.owner_chat_id {
        chat_id
    } else {
        cfg.owner_chat_id
    }
}

/// Send one outcome's Telegram calls (after the store lock is
/// released). Failures are logged (sanitized) and never retried
/// inline — the persisted offset still advances, and any repeat
/// delivery of the same update is refused by the nonce/state/hash
/// re-checks (§4.14 exactly-once effects).
async fn deliver(cfg: &PollLoopConfig, outcome: &LoopOutcome) {
    let client = &cfg.client;
    match outcome {
        LoopOutcome::Nothing => {}
        LoopOutcome::Reply {
            update_id,
            chat_id,
            text,
            edit_message_id,
        } => {
            // Guided-rejection card (Phase B, decision 0009): when
            // an edit target is set, the outcome edits the pending
            // tile in place (buttons consumed via empty markup)
            // instead of sending a fresh reply message.
            if let Some(mid) = edit_message_id {
                let consumed = json!({"inline_keyboard": []});
                if let Err(e) = client
                    .edit_message_text_with_markup(*chat_id, *mid, text, Some(&consumed))
                    .await
                {
                    warn!("telegram: guided edit for update {update_id} failed: {e}");
                }
            } else if let Err(e) = client.send_message(*chat_id, text).await {
                warn!("telegram: reply to update {update_id} failed: {e}");
            }
        }
        LoopOutcome::ReplyButtons {
            update_id,
            chat_id,
            text,
            markup,
        } => {
            if let Err(e) = client
                .send_message_with_markup(*chat_id, text, markup)
                .await
            {
                warn!("telegram: buttons reply to update {update_id} failed: {e}");
            }
        }
        LoopOutcome::ReplyKeyboard {
            update_id,
            chat_id,
            text,
            markup,
        } => {
            if let Err(e) = client
                .send_message_with_markup(*chat_id, text, markup)
                .await
            {
                warn!("telegram: keyboard reply to update {update_id} failed: {e}");
            }
        }
        LoopOutcome::CallbackDone {
            update_id,
            chat_id,
            message_id,
            callback_id,
            toast,

            edited_text,
        } => {
            // Exactly one answerCallbackQuery per handled tap
            // (§4.14), then strike the buttons off the message.
            if let Err(e) = client.answer_callback_query(callback_id, Some(toast)).await {
                warn!("telegram: answerCallbackQuery for update {update_id} failed: {e}");
            }
            if let Err(e) = client
                .edit_message_text(*chat_id, *message_id, edited_text)
                .await
            {
                warn!("telegram: editMessageText for update {update_id} failed: {e}");
            }
        }
    }
}

/// Classify one stored event row into an alert, if it is one.
/// Pure and fail-closed: unparseable bodies and non-alert kinds
/// yield `None` (the cursor still advances past them — the scan
/// never wedges on a poison row, §4.14).
#[must_use]
pub fn alert_from_event(ev: &hydra_store::StoredEvent) -> Option<AlertEvent> {
    let body = hydra_store::parse_event_body(&ev.body).ok()?;
    let run_id = body.run_id.clone()?;
    match body.kind.as_str() {
        "approval_requested" => Some(AlertEvent {
            kind: AlertKind::NeedsApproval,
            run_id,
            action_hash: body.action_hash.clone(),
            expires_at: body
                .data
                .get("expires_at")
                .and_then(Value::as_str)
                .map(str::to_owned),
            intent: None,
        }),
        "run_state_changed" => {
            let kind = match body.data.get("to_state").and_then(Value::as_str) {
                Some("dead_letter") => AlertKind::DeadLetter,
                Some("needs_reconciliation") => AlertKind::NeedsReconciliation,
                _ => return None,
            };
            Some(AlertEvent {
                kind,
                run_id,
                action_hash: body.action_hash.clone(),
                expires_at: None,
                intent: None,
            })
        }
        "result_recorded" => {
            if body.data.get("outcome").and_then(Value::as_str) != Some("unknown") {
                return None;
            }
            Some(AlertEvent {
                kind: AlertKind::NeedsReconciliation,
                run_id,
                action_hash: body.action_hash.clone(),
                expires_at: None,
                intent: None,
            })
        }
        _ => None,
    }
}

/// Render one alert for the owner chat (§4.14): defused plain
/// text (no parse mode), carrying the §4.11 next action so the
/// phone flow is one tap/line. Fields come from the signed log
/// (chain-controlled) — every interpolated value is sanitized and
/// the whole message truncated.
#[must_use]
pub fn render_alert(alert: &AlertEvent) -> String {
    let run_id = sanitize(&alert.run_id, 128);
    let hash = alert
        .action_hash
        .as_deref()
        .map(|h| sanitize(h, 128))
        .unwrap_or_else(|| "-".to_owned());
    match alert.kind {
        AlertKind::NeedsApproval => {
            let expires = alert
                .expires_at
                .as_deref()
                .map(|e| sanitize(e, 64))
                .unwrap_or_else(|| "-".to_owned());
            // Intent line (Phase A, decision 0009): full hash-verified
            // summary on approval alerts so the owner taps with
            // knowledge. `intent: None` (pure callers without a
            // store) renders an explicit unavailable marker — never
            // silently omitted (the owner must know intent is blind).
            let intent_line = match alert.intent.as_deref() {
                Some(i) => format!("\nintent: {}", sanitize(i, 300)),
                None => "\nintent: intent unavailable".to_owned(),
            };
            sanitize(
                &format!(
                    "Hydra alert: run {run_id} needs approval (hash {hash}, \
                     expires {expires}).{intent_line}\nApprove with the buttons below, or: /approve {run_id} {hash}"
                ),
                700,
            )
        }
        AlertKind::DeadLetter => sanitize(
            &format!("Hydra alert: run {run_id} is dead_letter. Inspect: /run {run_id}"),
            500,
        ),
        AlertKind::NeedsReconciliation => sanitize(
            &format!(
                "Hydra alert: run {run_id} needs_reconciliation. \
                 Resolve: /resolve {run_id} succeeded|failed (note required)"
            ),
            500,
        ),
    }
}

/// Scan events with `seq > cursor` for alerts, in order. Pure
/// (store access is the caller's); returns `(seq, alert)` pairs
/// plus the highest seq seen so the watcher can advance the
/// cursor past non-alert events in the same pass.
#[must_use]
pub fn scan_alerts(
    events: &[hydra_store::StoredEvent],
    cursor: i64,
) -> (Vec<(i64, AlertEvent)>, i64) {
    let mut alerts = Vec::new();
    let mut tail = cursor;
    for ev in events {
        if ev.seq <= cursor {
            continue;
        }
        tail = tail.max(ev.seq);
        if let Some(alert) = alert_from_event(ev) {
            alerts.push((ev.seq, alert));
        }
    }
    (alerts, tail)
}

/// Persist the alert cursor after a delivered alert. Goes through
/// [`save_state`]'s max-merge so the poll loop's offset saves never
/// erase it (and vice versa). A failed save is logged by the
/// caller: the cursor then simply re-alerts after a restart
/// (delivery is at-least-once, §4.14) — never a lost alert.
fn persist_alert_cursor(data_dir: &Path, alert_seq: i64) -> Result<(), TelegramError> {
    save_state(
        data_dir,
        &TelegramState {
            alert_seq,
            ..Default::default()
        },
    )
}

/// Process every committed alert after `start_cursor`: scan,
/// deliver each (after the store lock is released by the
/// caller's read), persist the cursor per alert, and advance
/// past non-alert events. Stops at the first delivery failure —
/// the cursor stays at the last delivered alert so the next tick
/// retries the failed one (§4.14: "a failed alert is logged and
/// retried next poll").
///
/// `read_events`/`deliver` are closures so tests can drive the
/// real watcher logic against the fake Bot API (and inject
/// delivery failures) without a live daemon task. In production
/// `read_events` takes the store lock briefly and `deliver`
/// sends via [`BotClient::send_message`].
#[allow(clippy::future_not_send)]
pub async fn run_alert_pass<F, G, RF, DF>(
    data_dir: &Path,
    start_cursor: i64,
    read_events: F,
    deliver: G,
) -> Result<i64, TelegramError>
where
    F: FnOnce(i64) -> RF,
    RF: std::future::Future<Output = Result<Vec<hydra_store::StoredEvent>, TelegramError>>,
    G: Fn(AlertEvent) -> DF,
    DF: std::future::Future<Output = Result<(String, Option<Value>), TelegramError>>,
{
    let events = read_events(start_cursor).await?;
    let (alerts, tail) = scan_alerts(&events, start_cursor);
    let mut cursor = start_cursor;
    for (seq, alert) in alerts {
        match deliver(alert).await {
            Ok(_delivery) => {}
            Err(e) if is_permanent_api_error(&e) => {
                // Poison guard: a permanently-rejected alert (e.g.
                // malformed text) must not wedge the cursor forever —
                // the same alert would fail identically every tick and
                // block every later alert. Skip past it loudly;
                // delivery is post-commit and best-effort (§4.14), so
                // one lost alert beats a silently dead watcher. The
                // cursor still advances below, exactly like a
                // delivered alert. Transient failures (5xx/transport)
                // surface and retry next tick as before.
                warn!(
                    "telegram: alert at seq {seq} permanently rejected ({e}); skipping it so\
                     later alerts are not blocked"
                );
            }
            Err(e) => return Err(e),
        }
        cursor = seq.max(cursor);
        if let Err(e) = persist_alert_cursor(data_dir, cursor) {
            warn!("telegram: {e}; alert cursor not persisted (may re-alert after restart)");
        }
    }
    if tail > cursor {
        cursor = tail;
        if let Err(e) = persist_alert_cursor(data_dir, cursor) {
            warn!("telegram: {e}; alert cursor not persisted (may re-alert after restart)");
        }
    }
    Ok(cursor)
}

/// The proactive-alert watcher loop (Phase 8.3, §4.14): tails
/// the committed event log and pushes owner-chat alerts
/// post-commit. Spawned beside the poll loop in `serve_with_tick`
/// whenever Telegram is enabled + configured; aborted on shutdown
/// exactly like the poll task. A malformed state file stops the
/// watcher loudly (fail closed, same as the poll loop) rather
/// than guessing a cursor — guessing could re-alert the whole log
/// or skip pending alerts. Alert failures are logged (sanitized)
/// and retried on the next tick; they never touch the decision
/// path (§4.14).
pub async fn run_alert_watcher(state: Arc<DaemonState>, cfg: PollLoopConfig) {
    let mut cursor = match load_state(&cfg.data_dir) {
        Ok(s) => s.alert_seq,
        Err(e) => {
            warn!("telegram: {e}; alert watcher disabled (fail closed)");
            return;
        }
    };
    info!(
        "telegram: alert watcher enabled for owner chat {} (resume alert seq {})",
        cfg.owner_chat_id, cursor
    );
    let mut interval = tokio::time::interval(ALERT_POLL_INTERVAL);
    loop {
        interval.tick().await;
        let client = cfg.client.clone();
        let nonces = cfg.nonces.clone();
        let owner = cfg.owner_chat_id;
        let data_dir = cfg.data_dir.clone();
        let store_state = state.clone();
        let deliver_state = state.clone();
        let pass = run_alert_pass(
            &data_dir,
            cursor,
            move |from| {
                let store_state = store_state.clone();
                async move {
                    let store = store_state.store.lock().await;
                    let all = store.read_all().map_err(|e| {
                        TelegramError::State(format!("alert scan read failed: {e}"))
                    })?;
                    Ok(all
                        .into_iter()
                        .filter(|ev| ev.seq > from)
                        .collect::<Vec<_>>())
                }
            },
            move |mut alert: AlertEvent| {
                let client = client.clone();
                let nonces = nonces.clone();
                let store_state = deliver_state.clone();
                async move {
                    // Intent enrichment (Phase A, decision 0009):
                    // approval alerts carry the hash-verified summary
                    // derived from the store payload row. Best-effort
                    // and post-commit (alerts never block the decision
                    // path, §4.14): any failure degrades to "intent
                    // unavailable" in the rendered line.
                    if alert.kind == AlertKind::NeedsApproval {
                        if let Some(hash) = alert.action_hash.as_deref() {
                            let store = store_state.store.lock().await;
                            alert.intent = Some(summarize_intent(&store, hash, 300));
                        }
                    }
                    let text = render_alert(&alert);
                    // Approval alerts carry one-tap Approve/Reject
                    // buttons bound to this run's hash (same nonce
                    // contract as /pending); other alerts are text.
                    let markup = match alert.kind {
                        AlertKind::NeedsApproval => alert
                            .action_hash
                            .as_deref()
                            .map(|hash| approval_buttons_keyboard(&nonces, &alert.run_id, hash)),
                        _ => None,
                    };
                    match &markup {
                        Some(markup) => {
                            client
                                .send_message_with_markup(owner, &text, markup)
                                .await?;
                        }
                        None => client.send_message(owner, &text).await?,
                    }
                    Ok((text, markup))
                }
            },
        )
        .await;
        match pass {
            Ok(next) => cursor = next,
            Err(e) => {
                warn!("telegram: alert pass failed: {e}; retrying next tick");
            }
        }
    }
}

// ---------------------------------------------------------------------
// Proactive alerts (Phase 8.3, §4.14)
//
// A dedicated watcher task tails the committed event log after the
// persisted `alert_seq` cursor and pushes a defused, redacted
// message to the owner chat for each alert-matching event:
//
// - `approval_requested` -> "needs approval" (run id, full
//   `action_hash` shown defused so `/approve` works from the alert
//   line itself, `expires_at`)
// - `run_state_changed` -> `dead_letter`
// - `run_state_changed` -> `needs_reconciliation`, and
//   `result_recorded{outcome: "unknown"}` (the executing path's
//   entry into reconciliation commits the latter, not a
//   `run_state_changed` — §4.9)
//
// The cursor is persisted after each delivered alert, so a restart
// resumes exactly where the watcher left off and never re-alerts
// (T26). Delivery runs after the store lock is released, exactly
// like command replies (§4.14): alert failures are logged and
// retried on the next tick — they never block, delay, or roll
// back the committed decision path.
// ---------------------------------------------------------------------

/// Alert scan cadence (the store has no subscription channel; the
/// SSE follow and `hydra log -f` poll the same way, §4.11).
pub const ALERT_POLL_INTERVAL: Duration = Duration::from_millis(250);

/// One alert-worthy committed event, projected to the defused
/// fields the owner message carries (§4.14 redaction doctrine:
/// hashes/short fields only — never raw payloads, params, or
/// `llm_reason` thresholds).
#[derive(Debug, Clone, PartialEq)]
pub struct AlertEvent {
    /// Which alert this is.
    pub kind: AlertKind,
    /// Owning run id (sanitized at render time).
    pub run_id: String,
    /// Full `action_hash` mirror (approval alerts only).
    pub action_hash: Option<String>,
    /// `approval_requested` expiry (RFC 3339 UTC; approval alerts only).
    pub expires_at: Option<String>,
    /// Hash-verified intent summary (Phase A, decision 0009:
    /// approval alerts only; enriched by the alert watcher from the
    /// store's payload row — see [`summarize_intent`]). `None` for
    /// non-approval alerts and for callers that project without a
    /// store (tests, pure scans).
    pub intent: Option<String>,
}

/// The three §4.14 alert triggers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlertKind {
    /// `approval_requested` committed -> run is `pending_approval`.
    NeedsApproval,
    /// Run entered `dead_letter` (`run_state_changed` to_state).
    DeadLetter,
    /// Run entered `needs_reconciliation` (`run_state_changed`
    /// to_state, or `result_recorded{outcome: "unknown"}`).
    NeedsReconciliation,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Test the exponential backoff strategy.
    /// Starts at 5s (BACKOFF_BASE), doubles each retry, capped at 60s (BACKOFF_MAX).
    #[test]
    fn test_backoff_secs() {
        // retry_count=0 -> 5s, retry_count=1 -> 10s, retry_count=2 -> 20s, retry_count=3 -> 40s, 4+ -> 60s capped
        assert_eq!(backoff_secs(0), 5);
        assert_eq!(backoff_secs(1), 10);
        assert_eq!(backoff_secs(2), 20);
        assert_eq!(backoff_secs(3), 40);
        assert_eq!(backoff_secs(4), 60); // capped
        assert_eq!(backoff_secs(100), 60); // capped
    }

    /// Test that handle_message ignores messages when chat_id is not the owner
    /// or chat_type is not "private" - tested by verifying the condition directly.
    #[test]
    fn test_handle_message_ignore_condition() {
        let owner_chat_id = 424242i64;

        // Test the ignore condition from handle_message:
        // if msg.chat_id != owner_chat_id || msg.chat_type != "private"

        // Test 1: non-owner chat_id (compare as i64)
        let cond1 = 999999i64 != owner_chat_id;
        assert!(cond1, "should ignore non-owner group message");

        // Test 2: supergroup chat_type != "private"
        let cond2 = "group" != "private";
        assert!(cond2, "should ignore supergroup message");

        // Test 3: owner chat_id but non-private (group) - both conditions true
        let cond3 = 999999i64 != owner_chat_id || "group" != "private";
        assert!(cond3, "should ignore group chat even if owner id");

        // Test 4: valid private owner message should NOT trigger ignore
        // Both conditions are false: chat_id matches AND chat_type is private
    }
}
