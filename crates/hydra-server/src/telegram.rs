//! Telegram operator control plane (Phase 8.1, PRD §4.14).
//!
//! Fail-closed, outbound-only transport: the daemon long-polls the
//! Bot API (`getUpdates`) and replies with `sendMessage`. There is no
//! webhook, no inbound port, and no unauthenticated control path —
//! the loopback HTTP daemon (§4.11) is unchanged and remains the only
//! actuation surface. Telegram is a front-end over the daemon's own
//! state; the signed audit log (§4.8) is the only source of truth.
//!
//! Phase 8.1 scope is **read-only**: `/start`, `/help`, `/status`,
//! `/runs`, `/run`. Approve/reject/resolve over chat are Phase 8.2
//! (they need the `telegram:<chat_id>` audit identity threaded
//! through the §4.11 handlers, which still hardcode `approver =
//! "admin"`); proactive alerts are Phase 8.3. Until then every
//! mutating or unknown command from the owner gets a generic
//! "not supported" refusal, and anything from a non-owner chat is
//! silently ignored — zero state change either way (§4.14, T25).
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

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use hydra_core::RunState;
use hydra_policy::TelegramConfig;
use hydra_store::{run_state_str, EventStore};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use tracing::{info, warn};

use crate::DaemonState;

/// Env var that overrides the Bot API base URL (diagnostic/test seam).
pub const API_BASE_ENV: &str = "HYDRA_TELEGRAM_API_BASE";

/// Default Bot API base (`/bot<TOKEN>/<method>` is appended).
pub const DEFAULT_API_BASE: &str = "https://api.telegram.org";

/// `<data_dir>/telegram.json` — the 0600 setup-credentials file (§4.14).
pub fn secrets_path(data_dir: &Path) -> PathBuf {
    data_dir.join("telegram.json")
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
    let _env_token_present = std::env::var(&cfg.token_env)
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false);
    Ok(None)
}

/// Persisted poll cursor (`telegram-state.json`): the `getUpdates`
/// offset (next update id to fetch). Persisted after every processed
/// batch so a restart resumes without reprocessing (§4.14).
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct TelegramState {
    #[serde(default)]
    pub offset: i64,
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
pub fn save_state(data_dir: &Path, state: &TelegramState) -> Result<(), TelegramError> {
    let raw = serde_json::to_string_pretty(state)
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
        Some(IncomingMessage {
            update_id,
            chat_id,
            chat_type,
            text,
        })
    }
}

/// Minimal Bot API client: `getMe`, `getUpdates` (long-poll),
/// `sendMessage`. Error strings are sanitized (no token, no URL, no
/// raw body) — see [`TelegramError`].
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
    /// Returns the parsed messages plus the raw batch's max
    /// `update_id` (even for entries that fail to parse), so the
    /// caller can advance the persisted offset past a poison update
    /// instead of wedging on it forever.
    pub async fn get_updates(
        &self,
        offset: i64,
        timeout_secs: u64,
    ) -> Result<(Vec<IncomingMessage>, Option<i64>), TelegramError> {
        let query = [
            ("offset", offset.to_string()),
            ("timeout", timeout_secs.to_string()),
            ("allowed_updates", "[\"message\"]".to_owned()),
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
            if let Some(msg) = IncomingMessage::parse(entry) {
                out.push(msg);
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

/// Short help text (§4.14). States the read-only boundary explicitly;
/// 8.2 will extend it with approve/reject/resolve.
pub const HELP_TEXT: &str = "Hydra operator control plane (read-only in this build).\n\
Commands:\n\
/status \u{2014} daemon + log head + counts needing attention\n\
/runs \u{2014} recent runs (pending first)\n\
/run <run_id> \u{2014} one run's state, attempt, and action hash\n\
/help \u{2014} this text\n\
Hydra cannot start workflows or submit actions from chat.";

/// Generic refusal for mutating/unknown commands (owner chat only).
pub const NOT_SUPPORTED_TEXT: &str = "Not supported. Hydra chat is read-only here: \
/status, /runs, /run <run_id>, /help. Approvals move to chat in a later step.";

/// What the poll loop decided to do with one parsed message.
#[derive(Debug, Clone, PartialEq)]
pub enum Action {
    /// Silently ignore (non-owner, non-private, empty text, ...).
    Ignore,
    /// Reply to the owner chat with this (already sanitized) text.
    Reply(String),
}

/// Pure command router (§4.14, T25): allowlist first — a non-owner or
/// non-private message is `Ignore` (no reply, no oracle) regardless
/// of content. Owner read-only commands are answered from the
/// daemon's own store; **everything else** (unknown commands,
/// workflow starts, action submits, `/approve`, `/reject`,
/// `/resolve`, token pastes) gets the generic refusal — mutating
/// commands are Phase 8.2 and must not accidentally work in 8.1.
///
/// This function performs no writes of any kind: it only reads the
/// store snapshot handed to it. The poll loop persists the offset
/// separately (its own file, not the audit log).
pub fn handle_message(
    msg: &IncomingMessage,
    owner_chat_id: i64,
    store: &EventStore,
    head_seq: i64,
    verify_ok: Option<bool>,
) -> Action {
    if msg.chat_id != owner_chat_id || msg.chat_type != "private" {
        return Action::Ignore;
    }
    let text = msg.text.trim();
    if text.is_empty() {
        return Action::Ignore;
    }
    let mut parts = text.split_whitespace();
    let command = parts.next().unwrap_or_default();
    // Strip a `@BotName` suffix (`/status@myhydrabot`); groups are
    // already ignored above, so this is purely defensive.
    let command = command.split('@').next().unwrap_or(command);
    match command {
        "/start" | "/help" => Action::Reply(HELP_TEXT.to_owned()),
        "/status" => Action::Reply(render_status(store, head_seq, verify_ok)),
        "/runs" => Action::Reply(render_runs(store)),
        "/run" => match parts.next() {
            Some(run_id) => Action::Reply(render_run(store, run_id)),
            None => Action::Reply("Usage: /run <run_id>".to_owned()),
        },
        _ => Action::Reply(NOT_SUPPORTED_TEXT.to_owned()),
    }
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
    let mut rows: Vec<(u8, String, String, String, String)> = Vec::new();
    for (run_id, rec) in &state.runs {
        let (created_at, updated_at, hash) = run_facts(&events, run_id);
        let rank = if rec.state == RunState::PendingApproval {
            0
        } else {
            1
        };
        rows.push((
            rank,
            updated_at.clone().unwrap_or_default(),
            run_id.clone(),
            run_state_str(rec.state).to_owned(),
            format!(
                "{} (attempt {}, hash {}, {})",
                sanitize(run_id, 64),
                rec.attempt,
                hash.and_then(|h| h.get(..8).map(str::to_owned))
                    .unwrap_or_else(|| "-".to_owned()),
                created_at.unwrap_or_else(|| "-".to_owned()),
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
/// store projection. Unknown id -> "not found".
fn render_run(store: &EventStore, run_id: &str) -> String {
    let run_id = sanitize(run_id, 128);
    let Some(rec) = store.state().runs.get(&run_id) else {
        return format!("Run {run_id} not found.");
    };
    let events = match store.read_all() {
        Ok(events) => events,
        Err(_) => return "Run details unavailable (store read failed).".to_owned(),
    };
    let (_, _, hash) = run_facts(&events, &run_id);
    let hash_text = hash
        .and_then(|h| h.get(..12).map(str::to_owned))
        .unwrap_or_else(|| "-".to_owned());
    sanitize(
        &format!(
            "Run {run_id}\nstate: {}\nattempt: {}\naction_hash: {hash_text}\u{2026}",
            run_state_str(rec.state),
            rec.attempt,
        ),
        500,
    )
}

/// First/last timestamps + decision `action_hash` for one run
/// (telegram-local twin of the server's `run_event_facts` scan).
fn run_facts(
    events: &[hydra_store::StoredEvent],
    run_id: &str,
) -> (Option<String>, Option<String>, Option<String>) {
    let mut created_at: Option<String> = None;
    let mut updated_at: Option<String> = None;
    let mut action_hash: Option<String> = None;
    for ev in events {
        let Ok(body) = hydra_store::parse_event_body(&ev.body) else {
            continue;
        };
        if body.run_id.as_deref() != Some(run_id) {
            continue;
        }
        if created_at.is_none() {
            created_at = Some(body.ts.clone());
        }
        updated_at = Some(body.ts.clone());
        if body.kind == "decision_recorded" && action_hash.is_none() {
            action_hash = body.action_hash.clone();
        }
    }
    (created_at, updated_at, action_hash)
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
    }))
}

/// The `getUpdates` poll loop (Phase 8.1, read-only).
///
/// Resumes from the persisted offset, processes each batch through
/// [`handle_message`], replies to the owner chat, then persists
/// `offset = last_update_id + 1` before the next poll — so each
/// command is answered at most once across restarts (§4.14 replay
/// safety; delivery is at-least-once, but a processed update is
/// never re-answered). Transport/API failures are logged (sanitized)
/// and retried after a short backoff; a malformed state file stops
/// the loop loudly (fail closed) rather than guessing an offset.
/// Telegram trouble never touches the store, the executor, or the
/// decision path.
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
    loop {
        let (batch, max_id) = match cfg.client.get_updates(offset, cfg.poll_timeout_secs).await {
            Ok(pair) => pair,
            Err(e) => {
                warn!("telegram: getUpdates failed: {e}; retrying in 5s");
                tokio::time::sleep(Duration::from_secs(5)).await;
                continue;
            }
        };
        // Snapshot decisions under the store lock (short hold;
        // replies go out after the lock is released).
        let decisions: Vec<Action> = {
            let store = state.store.lock().await;
            let head_seq = store.tail_seq();
            batch
                .iter()
                .map(|msg| handle_message(msg, cfg.owner_chat_id, &store, head_seq, cfg.verify_ok))
                .collect()
        };
        for (msg, action) in batch.iter().zip(decisions.iter()) {
            if let Action::Reply(text) = action {
                if let Err(e) = cfg.client.send_message(msg.chat_id, text).await {
                    warn!("telegram: reply to update {} failed: {e}", msg.update_id);
                }
            }
        }
        // Advance past the whole raw batch (including unparseable
        // entries) so a poison update cannot wedge the bot; persist
        // before the next poll so restarts resume cleanly.
        if let Some(max_id) = max_id {
            let next = max_id.saturating_add(1);
            if next != offset {
                offset = next;
                if let Err(e) = save_state(&cfg.data_dir, &TelegramState { offset }) {
                    warn!("telegram: {e}; offset not persisted (may reprocess after restart)");
                }
            }
        }
    }
}
