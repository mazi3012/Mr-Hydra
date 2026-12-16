//! Phase 8.1 + 8.2 Telegram integration tests (PRD §4.14, T25/T26).
//!
//! A fake Bot API server (raw TCP HTTP/1.1, mirroring the daemon test
//! harness style) stands in for `api.telegram.org`:
//! - `getMe` -> fixed bot identity (or 401 for a bad token)
//! - `getUpdates` -> scripted batch filtered by `offset`
//! - `sendMessage` -> recorded (text + `reply_markup`), `ok: true`
//! - `answerCallbackQuery` / `editMessageText` -> recorded, `ok: true`
//!
//! Covered here: non-owner / group / unknown / malformed updates
//! produce zero replies and zero store change (T25); owner
//! `/start|/help|/status|/runs|/run` answer read-only; mutating
//! commands refuse on hash mismatch with zero state change (T25);
//! text approve executes and records `telegram:<chat_id>`
//! (T26); `/pending` buttons approve/reject once with stale and
//! sibling double-taps refused (T26/T27 shape); `/resolve` settles
//! `needs_reconciliation` (note required); the poll offset persists
//! across restarts (no duplicate replies); and `GET /v1/runs`
//! honors admin-only auth, state validation, ordering, limit, and
//! redaction.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{SystemTime, UNIX_EPOCH};

use hydra_core::SigningKey;
use hydra_policy::{AgtAdapter, HydraConfig, Ruleset, TelegramConfig};
use hydra_server::telegram::{
    alert_from_event, bot_commands, handle_callback, handle_callback_with_guides, handle_message,
    load_secrets, load_state, main_keyboard_markup, resolve_runtime_config, run_alert_pass,
    save_state, secrets_path, state_path, Action, AlertEvent, AlertKind, BotClient, CallbackQuery,
    GuideRegistry, IncomingMessage, IncomingUpdate, MutatingEffect, NonceRegistry, TelegramError,
    TelegramSecrets, TelegramState, HELP_TEXT, KEYBOARD_PENDING, KEYBOARD_RUNS, KEYBOARD_STATUS,
    NOT_SUPPORTED_TEXT,
};
use hydra_server::{router, AuthTokens, DaemonState};
use hydra_store::{EventStore, StoreOptions};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex as TokioMutex;

const AGENT: &str = "agent-token-for-tests";
const ADMIN: &str = "admin-token-for-tests";
const OWNER: i64 = 424242;
const OTHER: i64 = 999999;
const BOT_TOKEN: &str = "test-bot-token-secret";

const CONFIG_YAML: &str = r#"version: 1
data_dir: ./.hydra
head_path: ./.hydra/head.json
listen: 127.0.0.1:8080
agt_policy: policies/agt.yaml
rules: policies/rules.yaml

actions:
  payment.create:
    default: deny
    connector: ledger
    params:
      amount_minor: { type: integer, required: true }
      currency: { type: string, required: true }
      vendor: { type: string, required: true }
      memo: { type: string, required: false }

connectors:
  ledger:
    kind: mock
    idempotent: true

context:
  approved_vendors: [Acme, Globex]
"#;

const RULES_YAML: &str = r#"version: 1
rules:
  - id: unknown-vendor
    applies_to: payment.create
    priority: 10
    when:
      all:
        - { field: params.vendor, op: not_in, value_from: context.approved_vendors }
    effect: deny
    message: "Vendor {params.vendor} is not approved"
    llm_message: "This vendor is not approved"

  - id: large-payment
    applies_to: payment.create
    priority: 20
    when:
      all:
        - { field: params.amount_minor, op: gt, value: 1000000 }
    effect: require_approval
    message: "Large payment needs approval"
    llm_message: "Payment requires human approval"

  - id: normal-payment
    applies_to: payment.create
    priority: 100
    when:
      all:
        - { field: params.amount_minor, op: lte, value: 1000000 }
    effect: allow
    message: "Within limit"
caps:
  - id: daily-payments
    applies_to: payment.create
    sum: params.amount_minor
    window: 24h
    limit: 5000000
    currency: INR
    message: "Daily payment limit reached"
"#;

const AGT_YAML: &str = r#"version: "1.0"
agent: hydra
policies:
  - name: action-gate
    type: capability
    allowed_actions: ["payment.create"]
"#;

fn scratch(tag: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after epoch")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "hydra-telegram-test-{tag}-{}-{n}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("scratch dir");
    dir
}

fn build_state(dir: &Path) -> Arc<DaemonState> {
    let config = HydraConfig::parse(CONFIG_YAML).expect("fixture config must parse");
    let agt = AgtAdapter::load_from_yaml(AGT_YAML).expect("fixture AGT profile must load");
    let rules = Ruleset::parse(RULES_YAML, &config).expect("fixture rules must parse");
    let signing = SigningKey::from_bytes(&[7u8; 32]).expect("signing seed");
    let store = EventStore::open(StoreOptions {
        db_path: dir.join("state.db"),
        head_path: dir.join("head.json"),
        lock_dir: dir.to_path_buf(),
        signing: signing.clone(),
    })
    .expect("open store");
    let mut connectors: std::collections::HashMap<
        String,
        std::sync::Arc<dyn hydra_runtime::Connector>,
    > = std::collections::HashMap::new();
    let mut names: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    for action_type in config.action_types() {
        let action = config
            .registered_action(action_type)
            .expect("fixture action");
        let cfg = config
            .connector(&action.connector)
            .expect("fixture connector");
        let connector = hydra_runtime::build_connector(cfg, &dir.join("ledger"))
            .expect("fixture connector must build");
        connectors.insert(action_type.clone(), std::sync::Arc::from(connector));
        names.insert(action_type.clone(), action.connector.clone());
    }
    let executor =
        hydra_runtime::Executor::new(connectors, names, hydra_runtime::ExecuteConfig::default());
    Arc::new(DaemonState {
        config,
        agt,
        rules,
        signing,
        data_dir: dir.to_path_buf(),
        head_path: dir.join("head.json"),
        tokens: AuthTokens::new(AGENT.to_owned(), ADMIN.to_owned()),
        chaos_enabled: false,
        store: TokioMutex::new(store),
        executor: TokioMutex::new(executor),
        llm_adapters: std::collections::HashMap::new(),
        workflow_paths: TokioMutex::new(std::collections::HashMap::new()),
    })
}

/// One queued fake-Bot-API inbound update (raw JSON value).
fn update(update_id: i64, chat_id: i64, chat_type: &str, text: &str) -> Value {
    json!({
        "update_id": update_id,
        "message": {
            "message_id": update_id,
            "chat": {"id": chat_id, "type": chat_type},
            "text": text,
        }
    })
}

/// One queued fake callback-query update (Phase 8.2 inline button tap).
fn callback_update(
    update_id: i64,
    callback_id: &str,
    chat_id: i64,
    chat_type: &str,
    message_id: i64,
    data: &str,
) -> Value {
    json!({
        "update_id": update_id,
        "callback_query": {
            "id": callback_id,
            "data": data,
            "message": {
                "message_id": message_id,
                "chat": {"id": chat_id, "type": chat_type},
            },
        }
    })
}

/// Fake Bot API: records `sendMessage` calls, serves scripted
/// `getUpdates` batches (filtered by `offset`), validates the
/// `getMe` token.
struct FakeBot {
    addr: SocketAddr,
    sent: Arc<StdMutex<Vec<(i64, String)>>>,
    /// `(chat_id, text, reply_markup json or "")` per sendMessage.
    marked: Arc<StdMutex<Vec<(i64, String, String)>>>,
    /// `callback_query_id`s answered, in order.
    answered: Arc<StdMutex<Vec<String>>>,
    /// `(chat_id, message_id, text)` per editMessageText.
    edited: Arc<StdMutex<Vec<(i64, i64, String)>>>,
    /// When true, `sendMessage` fails with HTTP 500 (alert
    /// delivery-failure injection, Phase 8.3).
    fail_sends: Arc<StdMutex<bool>>,
    /// `commands` payloads received via `setMyCommands`.
    commands: Arc<StdMutex<Vec<String>>>,
    task: tokio::task::JoinHandle<()>,
}

impl FakeBot {
    fn sent(&self) -> Vec<(i64, String)> {
        self.sent.lock().expect("sent lock").clone()
    }
    fn marked(&self) -> Vec<(i64, String, String)> {
        self.marked.lock().expect("marked lock").clone()
    }
    fn answered(&self) -> Vec<String> {
        self.answered.lock().expect("answered lock").clone()
    }
    fn edited(&self) -> Vec<(i64, i64, String)> {
        self.edited.lock().expect("edited lock").clone()
    }
    fn set_fail_sends(&self, fail: bool) {
        *self.fail_sends.lock().expect("fail_sends lock") = fail;
    }
    fn commands(&self) -> Vec<String> {
        self.commands.lock().expect("commands lock").clone()
    }
    fn stop(self) {
        self.task.abort();
    }
}

async fn start_fake_bot(updates: Vec<Value>) -> FakeBot {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fake bot");
    let addr = listener.local_addr().expect("fake bot addr");
    let sent = Arc::new(StdMutex::new(Vec::new()));
    let marked = Arc::new(StdMutex::new(Vec::new()));
    let answered = Arc::new(StdMutex::new(Vec::new()));
    let edited = Arc::new(StdMutex::new(Vec::new()));
    let fail_sends = Arc::new(StdMutex::new(false));
    let commands = Arc::new(StdMutex::new(Vec::new()));
    let queued = Arc::new(StdMutex::new(updates));
    let sent2 = sent.clone();
    let marked2 = marked.clone();
    let answered2 = answered.clone();
    let edited2 = edited.clone();
    let fail_sends2 = fail_sends.clone();
    let commands2 = commands.clone();
    let queued2 = queued.clone();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                continue;
            };
            let sent3 = sent2.clone();
            let marked3 = marked2.clone();
            let answered3 = answered2.clone();
            let edited3 = edited2.clone();
            let fail_sends3 = fail_sends2.clone();
            let commands3 = commands2.clone();
            let queued3 = queued2.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16384];
                let n = match stream.read(&mut buf).await {
                    Ok(n) => n,
                    Err(_) => return,
                };
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                let (status, body) = fake_bot_respond(
                    &req,
                    &sent3,
                    &marked3,
                    &answered3,
                    &edited3,
                    &fail_sends3,
                    &commands3,
                    &queued3,
                );
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });
    FakeBot {
        addr,
        sent,
        marked,
        answered,
        edited,
        fail_sends,
        commands,
        task,
    }
}

// The fake Bot API shares its recorder state as discrete args;
// bundling into a struct would churn every handler for no gain.
#[allow(clippy::too_many_arguments)]
fn fake_bot_respond(
    req: &str,
    sent: &StdMutex<Vec<(i64, String)>>,
    marked: &StdMutex<Vec<(i64, String, String)>>,
    answered: &StdMutex<Vec<String>>,
    edited: &StdMutex<Vec<(i64, i64, String)>>,
    fail_sends: &StdMutex<bool>,
    commands: &StdMutex<Vec<String>>,
    queued: &StdMutex<Vec<Value>>,
) -> (String, String) {
    let line = req.lines().next().unwrap_or_default();
    let path = line.split_whitespace().nth(1).unwrap_or_default();
    let (path_part, query) = match path.split_once('?') {
        Some((p, q)) => (p, q),
        None => (path, ""),
    };
    let token_ok = path_part.contains(&format!("/bot{BOT_TOKEN}/"));
    if path_part.ends_with("/getMe") {
        if !token_ok {
            return (
                "401 Unauthorized".into(),
                r#"{"ok":false,"error_code":401,"description":"Unauthorized"}"#.into(),
            );
        }
        return (
            "200 OK".into(),
            r#"{"ok":true,"result":{"id":777,"is_bot":true,"username":"hydra_test_bot"}}"#.into(),
        );
    }
    if path_part.ends_with("/getUpdates") {
        let offset: i64 = query_param(query, "offset")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let all = queued.lock().expect("queue lock").clone();
        let batch: Vec<Value> = all
            .iter()
            .filter(|u| {
                u.get("update_id")
                    .and_then(Value::as_i64)
                    .map_or(true, |id| id >= offset)
            })
            .cloned()
            .collect();
        return (
            "200 OK".into(),
            json!({"ok": true, "result": batch}).to_string(),
        );
    }
    if path_part.ends_with("/setMyCommands") {
        let payload = query_param(query, "commands").unwrap_or_default();
        commands.lock().expect("commands lock").push(payload);
        return ("200 OK".into(), r#"{"ok":true,"result":true}"#.into());
    }
    if path_part.ends_with("/sendMessage") {
        if *fail_sends.lock().expect("fail_sends lock") {
            return (
                "500 Internal Server Error".into(),
                r#"{"ok":false,"error_code":500,"description":"Internal Server Error"}"#.into(),
            );
        }
        let chat_id: i64 = query_param(query, "chat_id")
            .and_then(|v| v.parse().ok())
            .unwrap_or(-1);
        let text = query_param(query, "text").unwrap_or_default();
        let markup = query_param(query, "reply_markup").unwrap_or_default();
        sent.lock()
            .expect("sent lock")
            .push((chat_id, text.clone()));
        marked
            .lock()
            .expect("marked lock")
            .push((chat_id, text, markup));
        return (
            "200 OK".into(),
            r#"{"ok":true,"result":{"message_id":1}}"#.into(),
        );
    }
    if path_part.ends_with("/answerCallbackQuery") {
        let id = query_param(query, "callback_query_id").unwrap_or_default();
        answered.lock().expect("answered lock").push(id);
        return ("200 OK".into(), r#"{"ok":true,"result":true}"#.into());
    }
    if path_part.ends_with("/editMessageText") {
        let chat_id: i64 = query_param(query, "chat_id")
            .and_then(|v| v.parse().ok())
            .unwrap_or(-1);
        let message_id: i64 = query_param(query, "message_id")
            .and_then(|v| v.parse().ok())
            .unwrap_or(-1);
        let text = query_param(query, "text").unwrap_or_default();
        edited
            .lock()
            .expect("edited lock")
            .push((chat_id, message_id, text));
        return (
            "200 OK".into(),
            r#"{"ok":true,"result":{"message_id":1}}"#.into(),
        );
    }
    (
        "404 Not Found".into(),
        r#"{"ok":false,"error_code":404}"#.into(),
    )
}

fn query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return Some(percent_decode(v));
            }
        }
    }
    None
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
            if let Ok(b) = u8::from_str_radix(hex, 16) {
                out.push(b);
                i += 3;
                continue;
            }
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Bridge decisions through the real `BotClient` paths against
/// the fake Bot API, mirroring the poll loop's lock discipline:
/// decisions (and mutating effects) are made under the store lock,
/// deliveries go out after it is released. Returns the recorded
/// `(chat_id, text)` sends for text replies + button replies.
async fn drive(
    dir: &Path,
    state: &Arc<DaemonState>,
    bot: &FakeBot,
    updates: Vec<Value>,
) -> Vec<(i64, String)> {
    drive_with_nonces(dir, state, bot, updates, &NonceRegistry::default()).await
}

async fn drive_with_guides(
    dir: &Path,
    state: &Arc<DaemonState>,
    bot: &FakeBot,
    updates: Vec<Value>,
    nonces: &NonceRegistry,
    guides: &GuideRegistry,
) -> Vec<(i64, String)> {
    drive_inner(dir, state, bot, updates, nonces, guides).await
}

/// [`drive`] with a caller-owned nonce registry (button flows
/// need one registry across `/pending` render + tap handling).
async fn drive_with_nonces(
    dir: &Path,
    state: &Arc<DaemonState>,
    bot: &FakeBot,
    updates: Vec<Value>,
    nonces: &NonceRegistry,
) -> Vec<(i64, String)> {
    drive_inner(dir, state, bot, updates, nonces, &GuideRegistry::default()).await
}

async fn drive_inner(
    _dir: &Path,
    state: &Arc<DaemonState>,
    bot: &FakeBot,
    updates: Vec<Value>,
    nonces: &NonceRegistry,
    guides: &GuideRegistry,
) -> Vec<(i64, String)> {
    let client = BotClient::new(BOT_TOKEN, format!("http://{}", bot.addr)).expect("bot client");
    enum Delivery {
        Text(i64, String),
        Buttons(i64, String, Value),
        Keyboard(i64, String, Value),
        Callback(Box<CallbackQuery>, MutatingEffect),
        Edit(i64, i64, String),
    }
    let mut deliveries: Vec<Delivery> = Vec::new();
    {
        let mut store = state.store.lock().await;
        let head_seq = store.tail_seq();
        for raw in &updates {
            let Some(update) = IncomingUpdate::parse(raw) else {
                continue;
            };
            let action = match &update {
                IncomingUpdate::Message(msg) => {
                    handle_message(msg, OWNER, &store, head_seq, None, nonces, guides)
                }
                IncomingUpdate::Callback(query) => {
                    handle_callback_with_guides(query, OWNER, nonces, Some(guides))
                }
            };
            let chat_id = match &update {
                IncomingUpdate::Message(m) => m.chat_id,
                IncomingUpdate::Callback(q) => q.chat_id,
            };
            match action {
                Action::Ignore => {}
                Action::Reply(text) => deliveries.push(Delivery::Text(chat_id, text)),
                Action::ReplyWithButtons { text, markup } => {
                    deliveries.push(Delivery::Buttons(chat_id, text, markup));
                }
                Action::ReplyWithKeyboard { text, markup } => {
                    deliveries.push(Delivery::Keyboard(chat_id, text, markup));
                }
                Action::Mutate(effect) => {
                    let text =
                        hydra_server::telegram::execute_effect(state, &mut store, OWNER, &effect)
                            .await;
                    // Guided rejection (Phase B): the outcome edits
                    // the replied-to tile in place (production
                    // `deliver` semantics) instead of a fresh reply.
                    let edit_id = match &effect {
                        MutatingEffect::Reject {
                            edit_message_id, ..
                        } => *edit_message_id,
                        _ => None,
                    };
                    deliveries.push(match edit_id {
                        Some(mid) => Delivery::Edit(OWNER, mid, text),
                        None => Delivery::Text(OWNER, text),
                    });
                }
                Action::Callback { query, effect } => {
                    deliveries.push(Delivery::Callback(query, effect));
                }
            }
        }
    }
    let mut sent_now = Vec::new();
    for delivery in deliveries {
        match delivery {
            Delivery::Text(chat_id, text) => {
                client
                    .send_message(chat_id, &text)
                    .await
                    .expect("send reply");
                sent_now.push((chat_id, text));
            }
            Delivery::Edit(chat_id, message_id, text) => {
                let consumed = json!({"inline_keyboard": []});
                client
                    .edit_message_text_with_markup(chat_id, message_id, &text, Some(&consumed))
                    .await
                    .expect("edit tile");
            }
            Delivery::Buttons(chat_id, text, markup) => {
                client
                    .send_message_with_markup(chat_id, &text, &markup)
                    .await
                    .expect("send buttons");
                sent_now.push((chat_id, text));
            }
            Delivery::Keyboard(chat_id, text, markup) => {
                client
                    .send_message_with_markup(chat_id, &text, &markup)
                    .await
                    .expect("send keyboard reply");
                sent_now.push((chat_id, text));
            }
            Delivery::Callback(query, effect) => {
                let text = {
                    let mut store = state.store.lock().await;
                    hydra_server::telegram::execute_effect(state, &mut store, OWNER, &effect).await
                };
                client
                    .answer_callback_query(&query.callback_id, Some(&text))
                    .await
                    .expect("answer callback");
                client
                    .edit_message_text(query.chat_id, query.message_id, &text)
                    .await
                    .expect("edit message");
            }
        }
    }
    sent_now
}

/// Seed one `needs_approval` run (amount over the fixture rule's
/// 1,000,000 threshold) through the real agent path; returns
/// `(run_id, action_hash)`.
async fn seed_pending(addr: SocketAddr, request_id: &str) -> (String, String) {
    let body = format!(
        r#"{{"request_id":"{request_id}","type":"payment.create","params":{{"amount_minor":2000000,"currency":"INR","vendor":"Acme"}}}}"#
    );
    let resp = http_request(addr, "POST", "/v1/actions", Some(AGENT), Some(&body)).await;
    assert_eq!(resp.0, 200, "seed pending action: {}", resp.1);
    let v: Value = serde_json::from_str(&resp.1).expect("decision json");
    assert_eq!(v["decision"], json!("needs_approval"), "seed: {}", resp.1);
    (
        v["run_id"].as_str().expect("run_id").to_owned(),
        v["action_hash"].as_str().expect("action_hash").to_owned(),
    )
}

/// Seed one `needs_reconciliation` run directly in the store via
/// the legal replay path (§4.9): allow decision -> intent ->
/// `result_recorded{outcome: "unknown"}`.
fn seed_needs_reconciliation(store: &mut EventStore, run_id: &str, action_hash: &str) {
    use hydra_store::{append_decision, DecisionAppend, NewEvent};
    append_decision(
        store,
        DecisionAppend {
            run_id: run_id.to_owned(),
            request_id: run_id.to_owned(),
            action_type: "payment.create".to_owned(),
            payload_bytes: br#"{"params":{"amount_minor":100,"currency":"INR","vendor":"Acme"},"type":"payment.create"}"#.to_vec(),
            decision: "allow".to_owned(),
            rule_id: "normal-payment".to_owned(),
            matched_rules: vec!["normal-payment".to_owned()],
            reason: "Within limit".to_owned(),
            llm_reason: "Allowed".to_owned(),
            rule_set_hash: "a".repeat(64),
            latency_us: 1,
            action_hash: action_hash.to_owned(),
            caps: vec![],
            expires_at: None,
            requested_by: String::new(),
        },
    )
    .expect("seed decision");
    let mut intent = NewEvent::new(
        "intent_recorded",
        Some(run_id.to_owned()),
        json!({
            "attempt": 1,
            "idempotency_key": "seed-key",
            "action_hash": action_hash,
        })
        .as_object()
        .expect("object")
        .clone(),
    );
    intent.action_hash = Some(action_hash.to_owned());
    store.append(vec![intent]).expect("seed intent");
    store
        .append(vec![NewEvent::new(
            "result_recorded",
            Some(run_id.to_owned()),
            json!({
                "attempt": 1,
                "outcome": "unknown",
                "detail": "connector timed out (seed)",
                "idempotency_key": "seed-key",
            })
            .as_object()
            .expect("object")
            .clone(),
        )])
        .expect("seed needs_reconciliation");
}

/// Drive one production alert pass (`run_alert_pass`) against
/// the fake Bot API, mirroring the watcher's lock discipline:
/// events are read under the store lock, delivery happens after
/// it is released. Returns the pass result (the new cursor).
async fn drive_alert_pass(
    dir: &Path,
    state: &Arc<DaemonState>,
    bot: &FakeBot,
    start_cursor: i64,
) -> Result<i64, TelegramError> {
    let client =
        Arc::new(BotClient::new(BOT_TOKEN, format!("http://{}", bot.addr)).expect("bot client"));
    let store_state = state.clone();
    let data_dir = dir.to_path_buf();
    run_alert_pass(
        &data_dir,
        start_cursor,
        move |from| {
            let store_state = store_state.clone();
            async move {
                let store = store_state.store.lock().await;
                let all = store.read_all().expect("read events");
                Ok(all
                    .into_iter()
                    .filter(|ev| ev.seq > from)
                    .collect::<Vec<_>>())
            }
        },
        move |alert: AlertEvent| {
            let client = client.clone();
            async move {
                let text = hydra_server::telegram::render_alert(&alert);
                // Mirror the production watcher: approval alerts
                // carry Approve/Reject buttons, others are plain text.
                let markup = match alert.kind {
                    AlertKind::NeedsApproval if alert.action_hash.is_some() => {
                        Some(json!({"inline_keyboard": [[
                            {"text": "Approve (test)", "callback_data": "v1|a|test"},
                            {"text": "Reject (test)", "callback_data": "v1|r|test"},
                        ]]}))
                    }
                    _ => None,
                };
                match &markup {
                    Some(markup) => {
                        client
                            .send_message_with_markup(OWNER, &text, markup)
                            .await?;
                    }
                    None => client.send_message(OWNER, &text).await?,
                }
                Ok((text, markup))
            }
        },
    )
    .await
}

/// Seed one `dead_letter` run directly in the store via the
/// legal replay path (§4.9): allow decision -> executing ->
/// `run_state_changed` to `dead_letter` (the supervision shape;
/// no caps held, so no release events follow).
fn seed_dead_letter(store: &mut EventStore, run_id: &str, action_hash: &str) {
    use hydra_store::{append_decision, DecisionAppend, NewEvent};
    append_decision(
        store,
        DecisionAppend {
            run_id: run_id.to_owned(),
            request_id: run_id.to_owned(),
            action_type: "payment.create".to_owned(),
            payload_bytes: br#"{"params":{"amount_minor":100,"currency":"INR","vendor":"Acme"},"type":"payment.create"}"#.to_vec(),
            decision: "allow".to_owned(),
            rule_id: "normal-payment".to_owned(),
            matched_rules: vec!["normal-payment".to_owned()],
            reason: "Within limit".to_owned(),
            llm_reason: "Allowed".to_owned(),
            rule_set_hash: "a".repeat(64),
            latency_us: 1,
            action_hash: action_hash.to_owned(),
            caps: vec![],
            expires_at: None,
            requested_by: String::new(),
        },
    )
    .expect("seed decision");
    let mut changed = serde_json::Map::new();
    changed.insert(
        "from_state".to_owned(),
        Value::String(hydra_store::run_state_str(hydra_core::RunState::Executing).to_owned()),
    );
    changed.insert(
        "to_state".to_owned(),
        Value::String(hydra_store::run_state_str(hydra_core::RunState::DeadLetter).to_owned()),
    );
    store
        .append(vec![NewEvent::new(
            "run_state_changed",
            Some(run_id.to_owned()),
            changed,
        )])
        .expect("seed dead_letter");
}

/// Read the `approver` recorded on `run_id`'s latest
/// `approval_granted`/`approval_rejected` event (test assertion
/// helper for the `telegram:<chat_id>` audit identity).
fn recorded_approver(store: &EventStore, run_id: &str) -> Option<String> {
    let events = store.read_all().ok()?;
    let mut approver = None;
    for ev in &events {
        let Ok(body) = hydra_store::parse_event_body(&ev.body) else {
            continue;
        };
        if body.run_id.as_deref() == Some(run_id)
            && (body.kind == "approval_granted" || body.kind == "approval_rejected")
        {
            approver = body
                .data
                .get("approver")
                .and_then(Value::as_str)
                .map(str::to_owned);
        }
    }
    approver
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t25_non_owner_unknown_and_malformed_are_ignored_zero_state_change() {
    let dir = scratch("t25-ignore");
    let state = build_state(&dir);
    let bot = start_fake_bot(vec![]).await;
    let tail_before = {
        let store = state.store.lock().await;
        store.tail_seq()
    };
    let updates = vec![
        update(1, OTHER, "private", "/status"),
        update(2, OWNER, "group", "/status"),
        update(3, OWNER, "private", "/bogus"),
        update(4, OWNER, "private", "/approve run-1 deadbeef"),
        update(5, OWNER, "private", "hello there"),
        update(6, OWNER, "private", "/runs"),
        json!({"update_id": 7}), // malformed: no message
        json!({"nope": true}),   // malformed: no update_id
        json!({"update_id": "8", "message": {"chat": {"id": OWNER, "type": "private"}, "text": "/status"}}),
    ];
    let sent = drive(&dir, &state, &bot, updates).await;
    // Only the owner private-chat commands reply. `/approve run-1
    // deadbeef` is well-shaped, so Phase 8.2 routes it to the §4.11
    // core, which refuses (unknown run) — still zero state change
    // (T25). Bogus/free-text get the generic refusal; non-owner +
    // group + malformed entries produce nothing (no oracle).
    assert_eq!(sent.len(), 4, "owner replies only: {sent:?}");
    assert!(sent.iter().all(|(chat, _)| *chat == OWNER));
    assert_eq!(sent[0].1, NOT_SUPPORTED_TEXT);
    assert!(
        sent[1].1.contains("refused (not_found)"),
        "approve on unknown run must refuse via the §4.11 core: {}",
        sent[1].1
    );
    assert_eq!(sent[2].1, NOT_SUPPORTED_TEXT);
    assert_eq!(sent[3].1, "No runs yet.");
    // Zero state change: the audit log tail is untouched.
    let store = state.store.lock().await;
    assert_eq!(store.tail_seq(), tail_before);
    assert!(store.state().runs.is_empty());
    bot.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn owner_readonly_commands_answer_from_store() {
    let dir = scratch("readonly");
    let state = build_state(&dir);
    let bot = start_fake_bot(vec![]).await;
    // Seed one approved run through the real action path.
    let addr = start_http(&state).await;
    let resp = http_request(
        addr,
        "POST",
        "/v1/actions",
        Some(AGENT),
        Some(r#"{"request_id":"seed-1","type":"payment.create","params":{"amount_minor":100,"currency":"INR","vendor":"Acme"}}"#),
    )
    .await;
    assert_eq!(resp.0, 200, "seed action: {}", resp.1);
    let run_id = serde_json::from_str::<Value>(&resp.1).expect("decision json")["run_id"]
        .as_str()
        .expect("run_id")
        .to_owned();

    let updates = vec![
        update(10, OWNER, "private", "/start"),
        update(11, OWNER, "private", "/status"),
        update(12, OWNER, "private", "/runs"),
        update(13, OWNER, "private", &format!("/run {run_id}")),
        update(14, OWNER, "private", "/run nope-not-a-run"),
        update(15, OWNER, "private", "/run"),
    ];
    let sent = drive(&dir, &state, &bot, updates).await;
    assert_eq!(sent.len(), 6);
    assert_eq!(sent[0].1, HELP_TEXT);
    assert!(
        sent[1].1.contains("Hydra daemon: reachable"),
        "status: {}",
        sent[1].1
    );
    assert!(
        sent[1].1.contains("pending_approval: 0"),
        "status: {}",
        sent[1].1
    );
    assert!(sent[2].1.contains("Recent runs"), "runs: {}", sent[2].1);
    assert!(sent[2].1.contains("succeeded"), "runs: {}", sent[2].1);
    assert!(sent[2].1.contains(&run_id), "runs: {}", sent[2].1);
    assert!(sent[3].1.contains(&run_id), "run: {}", sent[3].1);
    assert!(sent[3].1.contains("state: succeeded"), "run: {}", sent[3].1);
    assert_eq!(sent[4].1, "Run nope-not-a-run not found.");
    assert_eq!(sent[5].1, "Usage: /run <run_id>");
    bot.stop();
}

/// HTTP harness (raw TCP, mirroring `daemon.rs`): serve `router`
/// on an ephemeral loopback port.
async fn start_http(state: &Arc<DaemonState>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind http");
    let addr = listener.local_addr().expect("http addr");
    let app = router(state.clone());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    addr
}

async fn http_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&str>,
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.expect("connect daemon");
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    if let Some(token) = token {
        req.push_str(&format!("Authorization: Bearer {token}\r\n"));
    }
    match body {
        Some(body) => {
            req.push_str("Content-Type: application/json\r\n");
            req.push_str(&format!("Content-Length: {}\r\n", body.len()));
            req.push_str("\r\n");
            req.push_str(body);
        }
        None => req.push_str("\r\n"),
    }
    stream
        .write_all(req.as_bytes())
        .await
        .expect("write request");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.expect("read response");
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, resp_body) = match text.split_once("\r\n\r\n") {
        Some((h, b)) => (h.to_owned(), b.to_owned()),
        None => (text.clone(), String::new()),
    };
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    let decoded = if head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        dechunk(&resp_body)
    } else {
        resp_body
    };
    (status, decoded)
}

fn dechunk(body: &str) -> String {
    let mut out = String::new();
    let mut rest = body;
    while let Some(nl) = rest.find("\r\n") {
        let size = usize::from_str_radix(rest[..nl].trim(), 16).unwrap_or(0);
        if size == 0 {
            break;
        }
        let start = nl + 2;
        let end = (start + size).min(rest.len());
        out.push_str(&rest[start..end]);
        rest = &rest[end..];
        if let Some(stripped) = rest.strip_prefix("\r\n") {
            rest = stripped;
        }
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn runs_list_admin_only_ordered_redacted_and_validated() {
    let dir = scratch("runs-list");
    let state = build_state(&dir);
    let addr = start_http(&state).await;
    // Seed: one succeeded run, one pending-approval run.
    let ok = http_request(
        addr,
        "POST",
        "/v1/actions",
        Some(AGENT),
        Some(r#"{"request_id":"ok-1","type":"payment.create","params":{"amount_minor":100,"currency":"INR","vendor":"Acme"}}"#),
    )
    .await;
    assert_eq!(ok.0, 200, "seed ok: {}", ok.1);
    let ok_run = serde_json::from_str::<Value>(&ok.1).expect("json")["run_id"]
        .as_str()
        .expect("run_id")
        .to_owned();
    let big = http_request(
        addr,
        "POST",
        "/v1/actions",
        Some(AGENT),
        Some(r#"{"request_id":"big-1","type":"payment.create","params":{"amount_minor":2000000,"currency":"INR","vendor":"Acme"}}"#),
    )
    .await;
    assert_eq!(big.0, 200, "seed big: {}", big.1);
    let pending_run = serde_json::from_str::<Value>(&big.1).expect("json")["run_id"]
        .as_str()
        .expect("run_id")
        .to_owned();

    // Agent token -> 403; no token -> 401.
    let (status, _) = http_request(addr, "GET", "/v1/runs", Some(AGENT), None).await;
    assert_eq!(status, 403, "agent must be forbidden from the runs list");
    let (status, _) = http_request(addr, "GET", "/v1/runs", None, None).await;
    assert_eq!(status, 401, "missing token must be unauthorized");

    // Admin list: pending first, then the succeeded run.
    let (status, body) = http_request(addr, "GET", "/v1/runs", Some(ADMIN), None).await;
    assert_eq!(status, 200, "admin list: {body}");
    let runs = serde_json::from_str::<Value>(&body).expect("json")["runs"]
        .as_array()
        .expect("runs array")
        .clone();
    assert_eq!(runs.len(), 2);
    assert_eq!(runs[0]["run_id"], json!(pending_run));
    assert_eq!(runs[0]["state"], json!("pending_approval"));
    assert_eq!(runs[1]["run_id"], json!(ok_run));
    assert_eq!(runs[1]["state"], json!("succeeded"));
    // Redaction: short hash prefix only, timestamps present, no
    // payload/param/token material anywhere in the body.
    assert!(runs[0]["action_hash_prefix"]
        .as_str()
        .is_some_and(|h| h.len() == 12));
    assert!(runs[0]["created_at"].as_str().is_some());
    assert!(runs[0]["updated_at"].as_str().is_some());
    for leak in [
        "Acme",
        "INR",
        "amount_minor",
        "payload",
        ADMIN,
        AGENT,
        BOT_TOKEN,
    ] {
        assert!(!body.contains(leak), "runs list leaks {leak:?}: {body}");
    }

    // State filter + invalid state (400) + limit clamp.
    let (status, body) = http_request(
        addr,
        "GET",
        "/v1/runs?state=pending_approval",
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(status, 200);
    let filtered = serde_json::from_str::<Value>(&body).expect("json")["runs"]
        .as_array()
        .expect("runs")
        .clone();
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0]["run_id"], json!(pending_run));
    let (status, _) = http_request(addr, "GET", "/v1/runs?state=bogus", Some(ADMIN), None).await;
    assert_eq!(status, 400, "invalid state filter must 400");
    let (status, body) = http_request(addr, "GET", "/v1/runs?limit=1", Some(ADMIN), None).await;
    assert_eq!(status, 200);
    let limited = serde_json::from_str::<Value>(&body).expect("json")["runs"]
        .as_array()
        .expect("runs")
        .clone();
    assert_eq!(limited.len(), 1);
    assert_eq!(limited[0]["run_id"], json!(pending_run));

    // Many-runs regression (runs-list single-pass fix): with 60 runs
    // seeded, the list still answers promptly and correctly. The old
    // O(runs x events) rescan under the store lock stalled at scale
    // (17k runs / 35k events soak); 60 runs catches a rescan
    // regression without making CI slow.
    for i in 0..60 {
        let (status, body) = http_request(
            addr,
            "POST",
            "/v1/actions",
            Some(AGENT),
            Some(&format!(
                r#"{{"request_id":"bulk-{i}","type":"payment.create","params":{{"amount_minor":100,"currency":"INR","vendor":"Acme"}}}}"#
            )),
        )
        .await;
        assert_eq!(status, 200, "bulk seed {i}: {body}");
    }
    let started = std::time::Instant::now();
    let (status, body) = http_request(addr, "GET", "/v1/runs?limit=200", Some(ADMIN), None).await;
    let elapsed = started.elapsed();
    assert_eq!(status, 200, "many-runs list: {body}");
    assert!(
        elapsed < std::time::Duration::from_secs(5),
        "runs list with 62 runs took {elapsed:?} (per-run rescan regression?)"
    );
    let all = serde_json::from_str::<Value>(&body).expect("json")["runs"]
        .as_array()
        .expect("runs")
        .clone();
    assert_eq!(all.len(), 62, "expected 2 + 60 runs: {body}");
    assert!(all.iter().all(|r| r["created_at"].as_str().is_some()));
    assert!(all.iter().all(|r| r["updated_at"].as_str().is_some()));
}

#[test]
fn secrets_and_state_files_round_trip_and_debug_redacts_token() {
    let dir = scratch("files");
    // Missing files: secrets -> None (env fallback may apply);
    // state -> default offset 0.
    assert!(load_secrets(&dir)
        .expect("missing secrets is None")
        .is_none());
    assert_eq!(load_state(&dir).expect("missing state").offset, 0);

    let secrets = TelegramSecrets {
        bot_token: BOT_TOKEN.to_owned(),
        owner_chat_id: OWNER,
    };
    std::fs::write(
        secrets_path(&dir),
        serde_json::to_string_pretty(&secrets).unwrap(),
    )
    .expect("write secrets fixture");
    let loaded = load_secrets(&dir).expect("load secrets").expect("present");
    assert_eq!(loaded.bot_token, BOT_TOKEN);
    assert_eq!(loaded.owner_chat_id, OWNER);
    let debug = format!("{loaded:?}");
    assert!(debug.contains("<redacted>"), "debug must redact: {debug}");
    assert!(!debug.contains(BOT_TOKEN), "debug leaks token: {debug}");

    // Malformed secrets fail closed (never a partial parse).
    std::fs::write(secrets_path(&dir), "{not json").expect("write bad secrets");
    assert!(load_secrets(&dir).is_err());
    // Empty token fails closed too.
    std::fs::write(
        secrets_path(&dir),
        serde_json::to_string(&TelegramSecrets {
            bot_token: "   ".to_owned(),
            owner_chat_id: OWNER,
        })
        .unwrap(),
    )
    .expect("write empty-token secrets");
    assert!(load_secrets(&dir).is_err());

    // State round-trip + malformed state fails closed.
    save_state(
        &dir,
        &TelegramState {
            offset: 42,
            alert_seq: 7,
        },
    )
    .expect("save state");
    let reloaded = load_state(&dir).expect("load state");
    assert_eq!(reloaded.offset, 42);
    assert_eq!(reloaded.alert_seq, 7);
    // Max-merge: a later save never moves either cursor backwards
    // (the poll loop and the alert watcher share this file).
    save_state(
        &dir,
        &TelegramState {
            offset: 1,
            alert_seq: 1,
        },
    )
    .expect("merge save");
    let merged = load_state(&dir).expect("reload merged");
    assert_eq!(merged.offset, 42, "offset must not regress");
    assert_eq!(merged.alert_seq, 7, "alert cursor must not regress");
    std::fs::write(state_path(&dir), "garbage").expect("write bad state");
    assert!(load_state(&dir).is_err());
}

#[test]
fn runtime_config_precedence_and_fail_closed_allowlist() {
    let dir = scratch("resolve");
    let enabled = TelegramConfig {
        enabled: true,
        token_env: "HYDRA_TEST_NEVER_SET_TOKEN_ENV".to_owned(),
        poll_timeout_secs: 30,
    };
    // Disabled -> off even with a secrets file present.
    let disabled = TelegramConfig::default();
    assert!(resolve_runtime_config(&dir, &disabled)
        .expect("resolve")
        .is_none());
    // Enabled but no secrets file and no env token -> off (empty
    // allowlist = disabled, §4.14). Clear the var to be hermetic.
    std::env::remove_var("HYDRA_TEST_NEVER_SET_TOKEN_ENV");
    assert!(resolve_runtime_config(&dir, &enabled)
        .expect("resolve")
        .is_none());
    // Secrets file present -> resolves with file values winning.
    std::fs::write(
        secrets_path(&dir),
        serde_json::to_string_pretty(&TelegramSecrets {
            bot_token: BOT_TOKEN.to_owned(),
            owner_chat_id: OWNER,
        })
        .unwrap(),
    )
    .expect("write secrets fixture");
    let runtime = resolve_runtime_config(&dir, &enabled)
        .expect("resolve")
        .expect("enabled + secrets resolves");
    assert_eq!(runtime.owner_chat_id, OWNER);
    assert_eq!(runtime.poll_timeout_secs, 30);
    assert!(!format!("{runtime:?}").contains(BOT_TOKEN));
}

#[test]
fn sanitize_strips_controls_and_truncates() {
    use hydra_server::telegram::sanitize;
    assert_eq!(sanitize("a\nb\tc", 50), "a b c");
    let long = "x".repeat(100);
    let out = sanitize(&long, 10);
    assert_eq!(out.chars().count(), 10);
    assert!(out.ends_with('\u{2026}'));
    assert_eq!(sanitize("  padded  ", 50), "padded");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bot_client_get_me_updates_and_errors_are_sanitized() {
    let bot = start_fake_bot(vec![
        update(100, OWNER, "private", "/status"),
        json!({"update_id": 101}), // unparseable: counts for offset only
        update(102, OTHER, "private", "/runs"),
    ])
    .await;
    let base = format!("http://{}", bot.addr);
    let client = BotClient::new(BOT_TOKEN, base.clone()).expect("client");
    let (id, username) = client.get_me().await.expect("getMe ok");
    assert_eq!(id, 777);
    assert_eq!(username, "hydra_test_bot");

    let (batch, max_id) = client.get_updates(0, 0).await.expect("getUpdates");
    assert_eq!(batch.len(), 2, "unparseable entry dropped: {batch:?}");
    assert_eq!(max_id, Some(102), "offset advances past poison update");
    let (batch2, _) = client
        .get_updates(103, 0)
        .await
        .expect("getUpdates resumed");
    assert!(batch2.is_empty(), "offset filter honored by fake server");

    // Bad token: 401 surfaces as a sanitized API error (no token text).
    let bad = BotClient::new("wrong-token", base).expect("client");
    let err = bad.get_me().await.expect_err("bad token must fail");
    let text = err.to_string();
    assert!(text.contains("401"), "sanitized error: {text}");
    assert!(!text.contains("wrong-token"), "error leaks token: {text}");
    assert!(!format!("{err:?}").contains("wrong-token"));
    bot.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn poll_offset_persistence_prevents_duplicate_replies() {
    let dir = scratch("offset");
    let state = build_state(&dir);
    let bot = start_fake_bot(vec![
        update(200, OWNER, "private", "/status"),
        update(201, OWNER, "private", "/help"),
    ])
    .await;
    let client = BotClient::new(BOT_TOKEN, format!("http://{}", bot.addr)).expect("client");
    // Simulate two poll-loop generations: gen1 processes the batch
    // and persists offset 202; gen2 resumes at 202 and (because the
    // fake filters by offset) sees nothing new -> no duplicate reply.
    let (batch, max_id) = client.get_updates(0, 0).await.expect("gen1 poll");
    assert_eq!(batch.len(), 2);
    let nonces = NonceRegistry::default();
    for update in &batch {
        let IncomingUpdate::Message(msg) = update else {
            continue;
        };
        let store = state.store.lock().await;
        match handle_message(
            msg,
            OWNER,
            &store,
            store.tail_seq(),
            None,
            &nonces,
            &GuideRegistry::default(),
        ) {
            Action::Reply(text) => {
                client
                    .send_message(msg.chat_id, &text)
                    .await
                    .expect("reply");
            }
            Action::ReplyWithKeyboard { text, markup } => {
                client
                    .send_message_with_markup(msg.chat_id, &text, &markup)
                    .await
                    .expect("keyboard reply");
            }
            _ => {}
        }
    }
    let offset = max_id.expect("max id").saturating_add(1);
    save_state(
        &dir,
        &TelegramState {
            offset,
            ..Default::default()
        },
    )
    .expect("persist offset");
    assert_eq!(bot.sent().len(), 2);

    let resumed = load_state(&dir).expect("reload state").offset;
    assert_eq!(resumed, 202);
    let (batch2, _) = client.get_updates(resumed, 0).await.expect("gen2 poll");
    assert!(batch2.is_empty(), "no reprocessing after restart");
    assert_eq!(bot.sent().len(), 2, "no duplicate replies");
    bot.stop();
}

// ---------------------------------------------------------------------------
// Phase 8.2 (PRD §4.14): mutating chat commands through the shared
// §4.11 cores — hash fence (T25), approve-executes (T26),
// single-use buttons / double-tap refusal (T27), resolve.
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t25_approve_mismatched_hash_refused_no_state_change() {
    let dir = scratch("t25-hash");
    let state = build_state(&dir);
    let bot = start_fake_bot(vec![]).await;
    let addr = start_http(&state).await;
    let (run_id, _hash) = seed_pending(addr, "t25-hash-1").await;
    let tail_before = {
        let store = state.store.lock().await;
        store.tail_seq()
    };
    // Wrong hash -> 409-class refusal, no state change (mirrors T12).
    let sent = drive(
        &dir,
        &state,
        &bot,
        vec![update(
            300,
            OWNER,
            "private",
            &format!("/approve {run_id} deadbeefdeadbeef"),
        )],
    )
    .await;
    assert_eq!(sent.len(), 1);
    assert!(
        sent[0].1.contains("action_hash_mismatch"),
        "mismatch reply: {}",
        sent[0].1
    );
    let store = state.store.lock().await;
    assert_eq!(store.tail_seq(), tail_before, "zero state change");
    assert_eq!(
        store.state().runs.get(&run_id).expect("run").state,
        hydra_core::RunState::PendingApproval
    );
    bot.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t26_text_approve_executes_and_records_telegram_identity() {
    let dir = scratch("t26-text");
    let state = build_state(&dir);
    let bot = start_fake_bot(vec![]).await;
    let addr = start_http(&state).await;
    let (run_id, hash) = seed_pending(addr, "t26-text-1").await;
    let sent = drive(
        &dir,
        &state,
        &bot,
        vec![update(
            310,
            OWNER,
            "private",
            &format!("/approve {run_id} {hash}"),
        )],
    )
    .await;
    assert_eq!(sent.len(), 1);
    assert!(sent[0].1.contains("approved"), "reply: {}", sent[0].1);
    let store = state.store.lock().await;
    // Approval grant recorded in the §4.9 path and the run executed.
    assert_eq!(
        recorded_approver(&store, &run_id).as_deref(),
        Some("telegram:424242"),
        "audit identity must be telegram:<chat_id>"
    );
    assert_eq!(
        store.state().runs.get(&run_id).expect("run").state,
        hydra_core::RunState::Succeeded,
        "granted approval executes per §4.9"
    );
    bot.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t26_resolve_needs_reconciliation_via_chat() {
    let dir = scratch("t26-resolve");
    let state = build_state(&dir);
    let bot = start_fake_bot(vec![]).await;
    let run_id = "seed-recon-1";
    {
        let mut store = state.store.lock().await;
        seed_needs_reconciliation(&mut store, run_id, &"b".repeat(64));
        assert_eq!(
            store.state().runs.get(run_id).expect("run").state,
            hydra_core::RunState::NeedsReconciliation
        );
    }
    // Unknown run -> refusal, no effect.
    let sent = drive(
        &dir,
        &state,
        &bot,
        vec![update(
            340,
            OWNER,
            "private",
            "/resolve no-such-run succeeded done",
        )],
    )
    .await;
    assert!(
        sent[0].1.contains("not_found"),
        "unknown run refusal: {}",
        sent[0].1
    );
    // Missing note refuses before touching the store (§4.14).
    let tail = {
        let store = state.store.lock().await;
        store.tail_seq()
    };
    let sent = drive(
        &dir,
        &state,
        &bot,
        vec![update(
            341,
            OWNER,
            "private",
            &format!("/resolve {run_id} succeeded"),
        )],
    )
    .await;
    assert!(sent[0].1.contains("Usage:"), "usage reply: {}", sent[0].1);
    {
        let store = state.store.lock().await;
        assert_eq!(store.tail_seq(), tail, "no-note resolve changed nothing");
    }
    // Proper resolve settles the run.
    let sent = drive(
        &dir,
        &state,
        &bot,
        vec![update(
            342,
            OWNER,
            "private",
            &format!("/resolve {run_id} succeeded ledger confirmed"),
        )],
    )
    .await;
    assert!(
        sent[0].1.contains("resolved as succeeded"),
        "reply: {}",
        sent[0].1
    );
    let store = state.store.lock().await;
    assert_eq!(
        store.state().runs.get(run_id).expect("run").state,
        hydra_core::RunState::Succeeded
    );
    bot.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t26_pending_buttons_approve_executes_double_tap_refused() {
    let dir = scratch("t26-buttons");
    let state = build_state(&dir);
    let bot = start_fake_bot(vec![]).await;
    let addr = start_http(&state).await;
    let (run_id, hash) = seed_pending(addr, "t26-btn-1").await;
    let nonces = NonceRegistry::default();

    // /pending renders buttons bound to {run_id, action_hash}.
    let sent = drive_with_nonces(
        &dir,
        &state,
        &bot,
        vec![update(320, OWNER, "private", "/pending")],
        &nonces,
    )
    .await;
    assert_eq!(sent.len(), 1);
    assert!(sent[0].1.contains(&run_id), "pending text: {}", sent[0].1);
    assert!(sent[0].1.contains(&hash), "full hash shown: {}", sent[0].1);
    assert_eq!(
        nonces.len(),
        3,
        "one approve + one reject + one guide nonce"
    );
    let marked = bot.marked();
    let markup: Value = serde_json::from_str(&marked[0].2).expect("reply_markup json");
    let buttons = &markup["inline_keyboard"][0];
    let approve_data = buttons[0]["callback_data"].as_str().expect("approve data");
    let reject_data = buttons[1]["callback_data"].as_str().expect("reject data");
    let guide_data = buttons[2]["callback_data"].as_str().expect("guide data");
    assert!(
        approve_data.starts_with("v1|a|"),
        "approve payload: {approve_data}"
    );
    assert!(
        reject_data.starts_with("v1|r|"),
        "reject payload: {reject_data}"
    );
    assert!(
        guide_data.starts_with("v1|g|"),
        "guide payload: {guide_data}"
    );

    // Tap Approve -> executes exactly once; callback answered once.
    let tap = callback_update(321, "cb-1", OWNER, "private", 4242, approve_data);
    drive_with_nonces(&dir, &state, &bot, vec![tap.clone()], &nonces).await;
    assert_eq!(bot.answered(), vec!["cb-1".to_owned()]);
    assert_eq!(bot.edited().len(), 1, "message edited after tap");
    assert!(nonces.is_empty(), "both nonces expunged after first tap");
    {
        let store = state.store.lock().await;
        assert_eq!(
            recorded_approver(&store, &run_id).as_deref(),
            Some("telegram:424242")
        );
        assert_eq!(
            store.state().runs.get(&run_id).expect("run").state,
            hydra_core::RunState::Succeeded
        );
    }
    let tail = {
        let store = state.store.lock().await;
        store.tail_seq()
    };

    // Double-tap the same Approve button -> refused, no second effect.
    drive_with_nonces(&dir, &state, &bot, vec![tap], &nonces).await;
    assert_eq!(bot.answered().len(), 2, "second tap still answered once");
    {
        let store = state.store.lock().await;
        assert_eq!(store.tail_seq(), tail, "double-tap changed nothing");
        assert_eq!(
            store.state().runs.get(&run_id).expect("run").state,
            hydra_core::RunState::Succeeded
        );
    }

    // The sibling Reject button from the same render is also dead.
    let sibling = callback_update(322, "cb-2", OWNER, "private", 4242, reject_data);
    drive_with_nonces(&dir, &state, &bot, vec![sibling], &nonces).await;
    {
        let store = state.store.lock().await;
        assert_eq!(store.tail_seq(), tail, "sibling tap changed nothing");
    }
    bot.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t26_reject_button_and_text_reject_release() {
    let dir = scratch("t26-reject");
    let state = build_state(&dir);
    let bot = start_fake_bot(vec![]).await;
    let addr = start_http(&state).await;
    let (run_id, _hash) = seed_pending(addr, "t26-rej-1").await;
    let nonces = NonceRegistry::default();
    drive_with_nonces(
        &dir,
        &state,
        &bot,
        vec![update(330, OWNER, "private", "/pending")],
        &nonces,
    )
    .await;
    let marked = bot.marked();
    let markup: Value = serde_json::from_str(&marked[0].2).expect("markup");
    let reject_data = markup["inline_keyboard"][0][1]["callback_data"]
        .as_str()
        .expect("reject data")
        .to_owned();
    let tap = callback_update(331, "cb-rej", OWNER, "private", 99, &reject_data);
    drive_with_nonces(&dir, &state, &bot, vec![tap], &nonces).await;
    {
        let store = state.store.lock().await;
        assert_eq!(
            recorded_approver(&store, &run_id).as_deref(),
            Some("telegram:424242")
        );
        assert_eq!(
            store.state().runs.get(&run_id).expect("run").state,
            hydra_core::RunState::Denied,
            "reject -> denied (reservation released, T13 shape)"
        );
    }
    // Text reject with note on a second pending run.
    let (run2, _hash2) = seed_pending(addr, "t26-rej-2").await;
    let sent = drive(
        &dir,
        &state,
        &bot,
        vec![update(
            332,
            OWNER,
            "private",
            &format!("/reject {run2} vendor unverified"),
        )],
    )
    .await;
    assert!(sent[0].1.contains("rejected"), "reply: {}", sent[0].1);
    let store = state.store.lock().await;
    assert_eq!(
        store.state().runs.get(&run2).expect("run2").state,
        hydra_core::RunState::Denied
    );
    assert_eq!(
        recorded_approver(&store, &run2).as_deref(),
        Some("telegram:424242")
    );
    bot.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t26_mutating_usage_and_state_guards() {
    let dir = scratch("t26-usage");
    let state = build_state(&dir);
    let bot = start_fake_bot(vec![]).await;
    let addr = start_http(&state).await;
    let (run_id, _hash) = seed_pending(addr, "t26-usage-1").await;
    let tail = {
        let store = state.store.lock().await;
        store.tail_seq()
    };
    let updates = vec![
        update(350, OWNER, "private", "/approve"),
        update(351, OWNER, "private", &format!("/approve {run_id}")),
        update(352, OWNER, "private", "/reject"),
        update(
            353,
            OWNER,
            "private",
            &format!("/resolve {run_id} maybe done"),
        ),
        update(354, OWNER, "private", "/pending"),
    ];
    let sent = drive(&dir, &state, &bot, updates).await;
    assert_eq!(sent.len(), 5, "{sent:?}");
    assert!(sent[0].1.contains("Usage:"), "{}", sent[0].1);
    assert!(sent[1].1.contains("Usage:"), "{}", sent[1].1);
    assert!(sent[2].1.contains("Usage:"), "{}", sent[2].1);
    assert!(sent[3].1.contains("Usage:"), "{}", sent[3].1);
    assert!(
        sent[4].1.contains("Pending approvals"),
        "pending render: {}",
        sent[4].1
    );
    // Usage refusals + render changed nothing in the audit log.
    let store = state.store.lock().await;
    assert_eq!(store.tail_seq(), tail);
    bot.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t25_non_owner_mutating_commands_ignored_zero_change() {
    let dir = scratch("t25-mut-ignore");
    let state = build_state(&dir);
    let bot = start_fake_bot(vec![]).await;
    let addr = start_http(&state).await;
    let (run_id, hash) = seed_pending(addr, "t25-migno-1").await;
    let tail = {
        let store = state.store.lock().await;
        store.tail_seq()
    };
    let nonces = NonceRegistry::default();
    // Render buttons first (owner), then a stranger taps Approve.
    drive_with_nonces(
        &dir,
        &state,
        &bot,
        vec![update(360, OWNER, "private", "/pending")],
        &nonces,
    )
    .await;
    let marked = bot.marked();
    let markup: Value = serde_json::from_str(&marked[0].2).expect("markup");
    let approve_data = markup["inline_keyboard"][0][0]["callback_data"]
        .as_str()
        .expect("approve data")
        .to_owned();
    let updates = vec![
        update(361, OTHER, "private", &format!("/approve {run_id} {hash}")),
        update(362, OTHER, "private", &format!("/reject {run_id}")),
        update(
            363,
            OTHER,
            "private",
            &format!("/resolve {run_id} failed nope"),
        ),
        update(364, OWNER, "group", &format!("/approve {run_id} {hash}")),
        callback_update(365, "cb-stranger", OTHER, "private", 7, &approve_data),
        callback_update(366, "cb-group", OWNER, "group", 7, &approve_data),
    ];
    let sent = drive_with_nonces(&dir, &state, &bot, updates, &nonces).await;
    assert!(sent.is_empty(), "no replies to non-owner/group: {sent:?}");
    assert!(bot.answered().is_empty(), "stranger taps never answered");
    let store = state.store.lock().await;
    assert_eq!(store.tail_seq(), tail, "zero state change from strangers");
    assert_eq!(
        store.state().runs.get(&run_id).expect("run").state,
        hydra_core::RunState::PendingApproval
    );
    bot.stop();
}

/// Build a synthetic stored-event row for classifier tests.
/// `parse_event_body` is strict (§4.8: exactly the 14 body fields,
/// hash-shaped mirrors or null, seq > 1 needs a non-null
/// `prev_hash`, exact per-kind `data` sets) — the builder emits a
/// fully valid body so only the classifier decides the outcome.
fn stored_event(
    seq: i64,
    kind: &str,
    run_id: Option<&str>,
    data: Value,
) -> hydra_store::StoredEvent {
    let hex64 = "a".repeat(64);
    let body = json!({
        "schema_version": 1,
        "seq": seq,
        "ts": "2026-12-14T00:00:00Z",
        "prev_hash": if seq == 1 { Value::Null } else { Value::String(hex64.clone()) },
        "kind": kind,
        "run_id": run_id,
        "step_id": null,
        "action_hash": hex64,
        "payload_hash": null,
        "rule_set_hash": null,
        "decision": null,
        "rule_id": null,
        "reason": null,
        "data": data,
    })
    .to_string();
    hydra_store::StoredEvent {
        seq,
        body,
        hash: "h".repeat(64),
        signature: String::new(),
    }
}

#[test]
fn alert_classification_fail_closed_table() {
    // Non-alert kinds never alert (each with its exact §4.8 data set).
    for (kind, data) in [
        (
            "action_received",
            json!({"action_type": "payment.create", "payload_hash": "b".repeat(64), "request_id": "req-1"}),
        ),
        (
            "decision_recorded",
            json!({
                "decision": "allow", "latency_us": 1, "llm_reason": "ok",
                "matched_rules": [], "reason": "ok", "rule_id": "r1",
                "rule_set_hash": "c".repeat(64),
            }),
        ),
        (
            "approval_granted",
            json!({"action_hash": "a".repeat(64), "approver": "admin"}),
        ),
        (
            "approval_expired",
            json!({"expired_at": "2026-12-15T00:00:00Z"}),
        ),
    ] {
        let ev = stored_event(1, kind, Some("run-1"), data);
        assert_eq!(alert_from_event(&ev), None, "kind {kind} must not alert");
    }
    // run_state_changed to other states never alerts.
    for to_state in ["succeeded", "failed", "denied", "executing"] {
        let ev = stored_event(
            2,
            "run_state_changed",
            Some("run-1"),
            json!({"from_state": "executing", "to_state": to_state}),
        );
        assert_eq!(
            alert_from_event(&ev),
            None,
            "to_state {to_state} must not alert"
        );
    }
    // result_recorded with a known outcome never alerts.
    for outcome in ["succeeded", "failed"] {
        let ev = stored_event(
            3,
            "result_recorded",
            Some("run-1"),
            json!({"attempt": 1, "outcome": outcome, "detail": "ok", "idempotency_key": "k"}),
        );
        assert_eq!(
            alert_from_event(&ev),
            None,
            "outcome {outcome} must not alert"
        );
    }
    // Unparseable body / missing run id fail closed to None.
    assert_eq!(
        alert_from_event(&stored_event(
            4,
            "approval_requested",
            None,
            json!({"expires_at": "2026-12-15T00:00:00Z", "requested_by": "agent"}),
        )),
        None
    );
    let mut bad = stored_event(5, "approval_requested", Some("run-1"), json!({}));
    bad.body = "not json".to_owned();
    assert_eq!(alert_from_event(&bad), None);
    // The three trigger shapes classify.
    let needs = alert_from_event(&stored_event(
        6,
        "approval_requested",
        Some("run-1"),
        json!({"expires_at": "2026-12-15T00:00:00Z", "requested_by": "agent"}),
    ))
    .expect("approval_requested alerts");
    assert_eq!(needs.kind, AlertKind::NeedsApproval);
    assert_eq!(needs.expires_at.as_deref(), Some("2026-12-15T00:00:00Z"));
    let dead = alert_from_event(&stored_event(
        7,
        "run_state_changed",
        Some("run-1"),
        json!({"from_state": "executing", "to_state": "dead_letter"}),
    ))
    .expect("dead_letter alerts");
    assert_eq!(dead.kind, AlertKind::DeadLetter);
    let recon = alert_from_event(&stored_event(
        8,
        "result_recorded",
        Some("run-1"),
        json!({"attempt": 1, "outcome": "unknown", "detail": "x", "idempotency_key": "k"}),
    ))
    .expect("unknown outcome alerts");
    assert_eq!(recon.kind, AlertKind::NeedsReconciliation);
}

/// T26 happy path (Phase 8.3): a committed `approval_requested`
/// pushes an owner-chat alert; the owner approves in chat from
/// the alert line and the run executes. The persisted cursor
/// then prevents any re-alert (restart included).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t26_alert_needs_approval_then_chat_approve_executes() {
    let dir = scratch("t26-alert-approve");
    let state = build_state(&dir);
    let bot = start_fake_bot(vec![]).await;
    let addr = start_http(&state).await;
    let (run_id, hash) = seed_pending(addr, "t26-alert-1").await;

    // Alert pass from cursor 0: exactly one alert, to the owner,
    // carrying the run + full hash + next action.
    let cursor = drive_alert_pass(&dir, &state, &bot, 0)
        .await
        .expect("alert pass");
    let sent = bot.sent();
    assert_eq!(sent.len(), 1, "one alert expected: {sent:?}");
    assert_eq!(sent[0].0, OWNER, "alerts go to the owner chat only");
    let text = &sent[0].1;
    assert!(text.contains("needs approval"), "alert text: {text}");
    assert!(text.contains(&run_id), "alert names the run: {text}");
    assert!(text.contains(&hash), "alert shows the full hash: {text}");
    assert!(
        text.contains("/approve"),
        "alert carries the next action: {text}"
    );
    // Redaction: no payload/secret material in the alert.
    assert!(!text.contains("amount_minor"), "no raw params: {text}");
    assert!(!text.contains(BOT_TOKEN), "no bot token: {text}");
    assert!(
        !text.contains(AGENT) && !text.contains(ADMIN),
        "no daemon tokens: {text}"
    );

    // Cursor persisted; a restart resumes without re-alerting.
    assert_eq!(load_state(&dir).expect("load state").alert_seq, cursor);
    let again = drive_alert_pass(&dir, &state, &bot, cursor)
        .await
        .expect("second pass");
    assert_eq!(again, cursor);
    assert_eq!(bot.sent().len(), 1, "no re-alert after restart");

    // Approve in chat (the §5-8.3 smoke flow) -> executes.
    let sent = drive(
        &dir,
        &state,
        &bot,
        vec![update(
            350,
            OWNER,
            "private",
            &format!("/approve {run_id} {hash}"),
        )],
    )
    .await;
    assert!(sent[0].1.contains("approved"), "reply: {}", sent[0].1);
    let store = state.store.lock().await;
    assert_eq!(
        recorded_approver(&store, &run_id).as_deref(),
        Some("telegram:424242")
    );
    assert_eq!(
        store.state().runs.get(&run_id).expect("run").state,
        hydra_core::RunState::Succeeded,
        "chat approval after alert executes per §4.9"
    );
    drop(store);
    bot.stop();
}

/// T26 (§4.14): dead_letter and needs_reconciliation entries alert
/// with their next actions; the cursor advances past non-alert
/// events so a later restart pass stays silent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t26_alerts_dead_letter_and_reconciliation() {
    let dir = scratch("t26-alert-kinds");
    let state = build_state(&dir);
    let bot = start_fake_bot(vec![]).await;
    {
        let mut store = state.store.lock().await;
        seed_needs_reconciliation(&mut store, "alert-recon-1", &"c".repeat(64));
        seed_dead_letter(&mut store, "alert-dead-1", &"d".repeat(64));
    }
    let cursor = drive_alert_pass(&dir, &state, &bot, 0)
        .await
        .expect("alert pass");
    let sent = bot.sent();
    assert_eq!(sent.len(), 2, "recon + dead-letter alerts: {sent:?}");
    assert!(sent.iter().all(|(chat, _)| *chat == OWNER));
    let joined = sent
        .iter()
        .map(|(_, t)| t.clone())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(joined.contains("alert-recon-1"), "recon alert: {joined}");
    assert!(
        joined.contains("needs_reconciliation"),
        "recon alert: {joined}"
    );
    assert!(
        joined.contains("/resolve alert-recon-1"),
        "recon next action: {joined}"
    );
    assert!(
        joined.contains("alert-dead-1"),
        "dead-letter alert: {joined}"
    );
    assert!(
        joined.contains("dead_letter"),
        "dead-letter alert: {joined}"
    );
    assert!(
        joined.contains("/run alert-dead-1"),
        "dead-letter next action: {joined}"
    );

    // Restart pass: silent.
    let again = drive_alert_pass(&dir, &state, &bot, cursor)
        .await
        .expect("second pass");
    assert_eq!(again, cursor);
    assert_eq!(bot.sent().len(), 2, "no re-alert after restart");
    bot.stop();
}

/// §4.14 alert failure doctrine: a failed delivery is logged and
/// retried next tick, the cursor does NOT advance past the failed
/// alert, and the decision path is untouched (alerts are
/// post-commit best-effort — the run itself is unaffected).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t26_alert_delivery_failure_retried_next_tick() {
    let dir = scratch("t26-alert-retry");
    let state = build_state(&dir);
    let bot = start_fake_bot(vec![]).await;
    let addr = start_http(&state).await;
    let (run_id, _hash) = seed_pending(addr, "t26-alert-retry-1").await;

    bot.set_fail_sends(true);
    let failed = drive_alert_pass(&dir, &state, &bot, 0).await;
    assert!(failed.is_err(), "delivery failure must surface: {failed:?}");
    assert_eq!(bot.sent().len(), 0, "nothing recorded while failing");
    assert_eq!(
        load_state(&dir).expect("load state").alert_seq,
        0,
        "cursor must not advance past an undelivered alert"
    );
    // The committed decision is untouched by the alert failure.
    {
        let store = state.store.lock().await;
        assert_eq!(
            store.state().runs.get(&run_id).expect("run").state,
            hydra_core::RunState::PendingApproval
        );
    }

    // Next tick (Bot API healthy again): the same alert delivers.
    bot.set_fail_sends(false);
    let cursor = drive_alert_pass(&dir, &state, &bot, 0)
        .await
        .expect("retry pass");
    assert!(cursor > 0);
    let sent = bot.sent();
    assert_eq!(sent.len(), 1, "retried alert delivered once: {sent:?}");
    assert!(sent[0].1.contains(&run_id), "alert: {}", sent[0].1);
    assert_eq!(load_state(&dir).expect("load state").alert_seq, cursor);
    bot.stop();
}

/// §4.14: alerts are owner-chat-only pushes — even with several
/// runs pending, every alert goes to the allowlisted owner and
/// nowhere else (no chat-supplied recipient exists in the flow).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t26_alerts_owner_only_recipients() {
    let dir = scratch("t26-alert-owner");
    let state = build_state(&dir);
    let bot = start_fake_bot(vec![]).await;
    let addr = start_http(&state).await;
    seed_pending(addr, "t26-alert-owner-1").await;
    seed_pending(addr, "t26-alert-owner-2").await;
    {
        let mut store = state.store.lock().await;
        seed_dead_letter(&mut store, "alert-owner-dead", &"e".repeat(64));
    }
    drive_alert_pass(&dir, &state, &bot, 0)
        .await
        .expect("alert pass");
    let sent = bot.sent();
    assert_eq!(sent.len(), 3, "two approvals + one dead-letter: {sent:?}");
    assert!(
        sent.iter().all(|(chat, _)| *chat == OWNER),
        "every alert must target the owner chat: {sent:?}"
    );
    assert!(sent
        .iter()
        .all(|(_, text)| !text.contains(&OTHER.to_string())));
    bot.stop();
}

/// §4.14 cursor discipline: the alert cursor and the poll offset
/// share `telegram-state.json` without clobbering each other —
/// alert saves preserve the offset, poll saves preserve the
/// alert cursor (both move only forward).
#[test]
fn telegram_state_cursors_do_not_clobber_each_other() {
    let dir = scratch("state-cursors");
    save_state(
        &dir,
        &TelegramState {
            offset: 100,
            alert_seq: 0,
        },
    )
    .expect("save offset");
    save_state(
        &dir,
        &TelegramState {
            offset: 0,
            alert_seq: 55,
        },
    )
    .expect("save alert cursor");
    let state = load_state(&dir).expect("load state");
    assert_eq!(
        state.offset, 100,
        "alert save must not erase the poll offset"
    );
    assert_eq!(
        state.alert_seq, 55,
        "poll save must not erase the alert cursor"
    );
}

// ---------------------------------------------------------------------------
// Command-menu polish: setMyCommands registration, reply-keyboard
// routing, approval-alert buttons, poison-alert skip.
// ---------------------------------------------------------------------------

/// The browsable "/" menu: `bot_commands()` must list exactly the
/// router's command set with honest descriptions, and
/// `set_my_commands` must deliver them to the Bot API intact.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bot_commands_menu_registers_all_commands() {
    let cmds = bot_commands();
    let names: Vec<&str> = cmds.iter().filter_map(|c| c["command"].as_str()).collect();
    assert_eq!(
        names,
        vec!["help", "status", "pending", "runs", "run", "approve", "reject", "guide", "resolve",],
        "menu must mirror the router command set: {names:?}"
    );
    for c in &cmds {
        let d = c["description"].as_str().expect("description");
        assert!(!d.is_empty() && d.len() <= 256, "description bounds: {d}");
        assert!(d.is_ascii(), "description must be plain ASCII: {d}");
    }
    // Argument shapes are visible right in the menu.
    let joined = cmds
        .iter()
        .map(|c| c["description"].as_str().unwrap_or(""))
        .collect::<Vec<_>>()
        .join(" ");
    assert!(joined.contains("/run <run_id>"), "run usage: {joined}");
    assert!(
        joined.contains("/approve <run_id> <action_hash>"),
        "approve usage: {joined}"
    );
    assert!(
        joined.contains("/resolve <run_id> succeeded|failed <note>"),
        "resolve usage: {joined}"
    );

    let bot = start_fake_bot(vec![]).await;
    let client = BotClient::new(BOT_TOKEN, format!("http://{}", bot.addr)).expect("client");
    client.set_my_commands(&cmds).await.expect("setMyCommands");
    let recorded = bot.commands();
    assert_eq!(recorded.len(), 1, "exactly one registration");
    let payload: Value = serde_json::from_str(&recorded[0]).expect("commands json");
    assert_eq!(payload, Value::Array(cmds), "menu payload delivered intact");
    bot.stop();
}

/// Reply-keyboard taps: the persistent keyboard's labels route to
/// the same read-only views as the slash commands, unknown plain
/// text still gets the generic refusal, and /start + /help carry
/// the keyboard markup.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reply_keyboard_labels_route_and_start_attaches_keyboard() {
    let dir = scratch("keyboard");
    let state = build_state(&dir);
    let store = state.store.lock().await;
    let nonces = NonceRegistry::default();
    let msg = |text: &str| IncomingMessage {
        update_id: 1,
        chat_id: OWNER,
        chat_type: "private".to_owned(),
        text: text.to_owned(),
        reply_to_message_id: None,
    };
    // Status button -> same render as /status, with keyboard attached.
    match handle_message(
        &msg(KEYBOARD_STATUS),
        OWNER,
        &store,
        store.tail_seq(),
        None,
        &nonces,
        &GuideRegistry::default(),
    ) {
        Action::ReplyWithKeyboard { text, markup } => {
            assert!(
                text.contains("Hydra daemon: reachable"),
                "status render: {text}"
            );
            assert_eq!(markup, main_keyboard_markup());
        }
        other => panic!("Status button must attach the keyboard: {other:?}"),
    }
    // Runs button -> runs render (plain reply is fine).
    match handle_message(
        &msg(KEYBOARD_RUNS),
        OWNER,
        &store,
        store.tail_seq(),
        None,
        &nonces,
        &GuideRegistry::default(),
    ) {
        Action::Reply(text) | Action::ReplyWithKeyboard { text, .. } => {
            assert!(!text.is_empty());
        }
        other => panic!("Runs button must answer: {other:?}"),
    }
    // Pending button -> pending render.
    match handle_message(
        &msg(KEYBOARD_PENDING),
        OWNER,
        &store,
        store.tail_seq(),
        None,
        &nonces,
        &GuideRegistry::default(),
    ) {
        Action::Reply(text) => assert!(
            text.contains("No runs awaiting approval"),
            "pending: {text}"
        ),
        other => panic!("Pending button must answer: {other:?}"),
    }
    // /start carries the keyboard.
    match handle_message(
        &msg("/start"),
        OWNER,
        &store,
        store.tail_seq(),
        None,
        &nonces,
        &GuideRegistry::default(),
    ) {
        Action::ReplyWithKeyboard { text, markup } => {
            assert_eq!(text, HELP_TEXT);
            assert_eq!(markup, main_keyboard_markup());
            assert_eq!(markup["keyboard"][0][0]["text"], KEYBOARD_STATUS);
            assert_eq!(markup["keyboard"][0][1]["text"], KEYBOARD_PENDING);
            assert_eq!(markup["keyboard"][0][2]["text"], KEYBOARD_RUNS);
        }
        other => panic!("/start must attach the keyboard: {other:?}"),
    }
    // Unknown plain text still refused.
    match handle_message(
        &msg("hello"),
        OWNER,
        &store,
        store.tail_seq(),
        None,
        &nonces,
        &GuideRegistry::default(),
    ) {
        Action::Reply(text) => assert_eq!(text, NOT_SUPPORTED_TEXT),
        other => panic!("unknown text must be refused: {other:?}"),
    }
}

/// Non-owner keyboard-label taps are ignored like any other text
/// (zero replies, zero state change).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reply_keyboard_non_owner_ignored() {
    let dir = scratch("keyboard-nonowner");
    let state = build_state(&dir);
    let store = state.store.lock().await;
    let nonces = NonceRegistry::default();
    let m = IncomingMessage {
        update_id: 1,
        chat_id: OTHER,
        chat_type: "private".to_owned(),
        text: KEYBOARD_STATUS.to_owned(),
        reply_to_message_id: None,
    };
    assert_eq!(
        handle_message(
            &m,
            OWNER,
            &store,
            0,
            None,
            &nonces,
            &GuideRegistry::default()
        ),
        Action::Ignore
    );
}

/// Poison guard: a permanently-rejected (HTTP 400) alert is skipped
/// with a loud log, the cursor advances past it, and later alerts
/// in the same pass still deliver.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn poison_alert_skipped_later_alerts_deliver() {
    let dir = scratch("poison");
    let state = build_state(&dir);
    let bot = start_fake_bot(vec![]).await;
    let addr = start_http(&state).await;
    let (run1, _h1) = seed_pending(addr, "poison-1").await;
    let (run2, _h2) = seed_pending(addr, "poison-2").await;

    // First alert permanently rejected (injected by the deliver
    // closure below as an HTTP 400 Api error); second delivers.
    let store_state = state.clone();
    let data_dir = dir.clone();
    let client =
        Arc::new(BotClient::new(BOT_TOKEN, format!("http://{}", bot.addr)).expect("client"));
    let calls = Arc::new(AtomicUsize::new(0));
    let cursor = run_alert_pass(
        &data_dir,
        0,
        move |from| {
            let store_state = store_state.clone();
            async move {
                let store = store_state.store.lock().await;
                let all = store.read_all().expect("read events");
                Ok(all
                    .into_iter()
                    .filter(|ev| ev.seq > from)
                    .collect::<Vec<_>>())
            }
        },
        move |alert: AlertEvent| {
            let client = client.clone();
            let fail_first = calls.fetch_add(1, Ordering::SeqCst) == 0;
            async move {
                let text = hydra_server::telegram::render_alert(&alert);
                if fail_first {
                    // Permanent rejection, exactly as BotClient::call
                    // surfaces an HTTP 400 from the real Bot API.
                    return Err(TelegramError::Api("HTTP 400".to_owned()));
                }
                client.send_message(OWNER, &text).await?;
                Ok((text, None))
            }
        },
    )
    .await
    .expect("pass must complete despite poison alert");
    assert!(cursor > 0, "cursor advanced past poison alert");
    let sent = bot.sent();
    assert_eq!(sent.len(), 1, "only the second alert recorded: {sent:?}");
    assert!(
        sent[0].1.contains(&run2),
        "second alert delivered: {}",
        sent[0].1
    );
    assert!(!sent[0].1.contains(&run1), "poison alert not recorded");
    assert_eq!(load_state(&dir).expect("load").alert_seq, cursor);
    let _ = run1;
    bot.stop();
}

/// Approval alerts carry working Approve/Reject buttons: the alert
/// pass markup must be nonce-bound buttons that actually act
/// (approve executes exactly once through the shared core).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn approval_alert_buttons_act_once() {
    let dir = scratch("alert-buttons");
    let state = build_state(&dir);
    let bot = start_fake_bot(vec![]).await;
    let addr = start_http(&state).await;
    let (run_id, hash) = seed_pending(addr, "alert-buttons-1").await;
    let nonces = Arc::new(NonceRegistry::default());
    // Production watcher shape, with the caller's registry so the
    // recorded callback_data can be tapped below.
    let client =
        Arc::new(BotClient::new(BOT_TOKEN, format!("http://{}", bot.addr)).expect("client"));
    let store_state = state.clone();
    let data_dir = dir.clone();
    let nonces2 = nonces.clone();
    let cursor = run_alert_pass(
        &data_dir,
        0,
        move |from| {
            let store_state = store_state.clone();
            async move {
                let store = store_state.store.lock().await;
                let all = store.read_all().expect("read events");
                Ok(all
                    .into_iter()
                    .filter(|ev| ev.seq > from)
                    .collect::<Vec<_>>())
            }
        },
        move |alert: AlertEvent| {
            let client = client.clone();
            let nonces = nonces2.clone();
            async move {
                let text = hydra_server::telegram::render_alert(&alert);
                let markup = match alert.kind {
                    AlertKind::NeedsApproval => alert.action_hash.as_deref().map(|h| {
                        let (a, r) = nonces.issue(&alert.run_id, h);
                        json!({"inline_keyboard": [[
                            {"text": "Approve", "callback_data": format!("v1|a|{a}")},
                            {"text": "Reject", "callback_data": format!("v1|r|{r}")},
                        ]]})
                    }),
                    _ => None,
                };
                match &markup {
                    Some(m) => client.send_message_with_markup(OWNER, &text, m).await?,
                    None => client.send_message(OWNER, &text).await?,
                }
                Ok((text, markup))
            }
        },
    )
    .await
    .expect("alert pass");
    assert!(cursor > 0);
    let marked = bot.marked();
    assert_eq!(marked.len(), 1, "one approval alert: {marked:?}");
    let markup: Value = serde_json::from_str(&marked[0].2).expect("markup json");
    let approve_data = markup["inline_keyboard"][0][0]["callback_data"]
        .as_str()
        .expect("approve data")
        .to_owned();
    assert!(
        approve_data.starts_with("v1|a|"),
        "approve nonce: {approve_data}"
    );
    assert!(
        marked[0].1.contains(&run_id),
        "alert carries run id: {}",
        marked[0].1
    );
    assert!(
        marked[0].1.contains(&hash),
        "alert shows full hash: {}",
        marked[0].1
    );
    // Tap the alert's Approve button through the real router.
    let client2 = BotClient::new(BOT_TOKEN, format!("http://{}", bot.addr)).expect("client");
    let query = CallbackQuery {
        update_id: 900,
        callback_id: "alert-tap".to_owned(),
        data: approve_data.clone(),
        chat_id: OWNER,
        chat_type: "private".to_owned(),
        message_id: 42,
    };
    let action = handle_callback(&query, OWNER, &nonces);
    let Action::Callback { query: q, effect } = action else {
        panic!("alert button tap must route: {action:?}");
    };
    let text = {
        let mut store = state.store.lock().await;
        hydra_server::telegram::execute_effect(&state, &mut store, OWNER, &effect).await
    };
    client2
        .answer_callback_query(&q.callback_id, Some(&text))
        .await
        .expect("answer");
    client2
        .edit_message_text(q.chat_id, q.message_id, &text)
        .await
        .expect("edit");
    {
        let store = state.store.lock().await;
        assert_eq!(
            store.state().runs.get(&run_id).expect("run").state,
            hydra_core::RunState::Succeeded,
            "alert-button approve executes: {text}"
        );
    }
    // Double-tap on the same alert button: refused, no second effect
    // (stale nonce -> refusal effect with the sentinel note).
    let again = handle_callback(&query, OWNER, &nonces);
    match again {
        Action::Callback { effect, .. } => match effect {
            MutatingEffect::Reject { run_id, note, .. } => {
                assert!(run_id.is_empty(), "stale tap carries no run: {run_id:?}");
                assert_eq!(note.as_deref(), Some("__stale_callback__"));
            }
            other => panic!("double tap must be refused as stale: {other:?}"),
        },
        other => panic!("double tap must still answer once: {other:?}"),
    }
    {
        let store = state.store.lock().await;
        assert_eq!(
            store.state().runs.get(&run_id).expect("run").state,
            hydra_core::RunState::Succeeded,
            "still exactly one effect"
        );
    }
    bot.stop();
}

// ---------------------------------------------------------------------------
// Intent summaries + Guide + decision_note (Phases A/B/C, decision 0009).
// ---------------------------------------------------------------------------

/// One owner reply update bound to a bot tile via
/// `reply_to_message.message_id` (decision `0009` Guide binding).
fn reply_update(update_id: i64, replied_to_message_id: i64, text: &str) -> Value {
    json!({
        "update_id": update_id,
        "message": {
            "message_id": update_id,
            "chat": {"id": OWNER, "type": "private"},
            "text": text,
            "reply_to_message": {"message_id": replied_to_message_id},
        }
    })
}

/// `summarize_intent` (Phase A): payment.create renders the golden
/// currency-aware line; a hash mismatch and a missing payload both
/// fail closed to "intent unavailable".
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn summarize_intent_payment_golden_and_failclosed() {
    use hydra_server::telegram::summarize_intent;

    let dir = scratch("intent");
    let state = build_state(&dir);
    let addr = start_http(&state).await;
    let (_run_id, hash) = seed_pending(addr, "intent-p1").await;

    let store = state.store.lock().await;
    // Golden (decision 0009 Phase A): 2,000,000 minor INR -> ₹20000.00.
    let line = summarize_intent(&store, &hash, 300);
    assert_eq!(line, "payment.create ₹20000.00 to Acme", "golden: {line}");

    // Missing payload fails closed.
    let bogus = "0".repeat(64);
    assert_eq!(
        summarize_intent(&store, &bogus, 300),
        "intent unavailable",
        "missing payload must fail closed"
    );
    // Mismatch (bytes whose hash != the queried hash) fails closed.
    let payload = store.payload(&hash).expect("payload read").expect("row");
    assert_eq!(hydra_core::sha256_hex(&payload), hash, "fixture sanity");
    let wrong = hydra_core::sha256_hex(b"not the payload");
    assert_ne!(wrong, hash);
    assert_eq!(summarize_intent(&store, &wrong, 300), "intent unavailable");
}

/// `render_alert` with no enriched intent (pure projection callers)
/// renders an explicit unavailable marker — intent blindness is
/// never silent (Phase A, decision 0009).
#[test]
fn alert_without_intent_renders_unavailable() {
    let mut alert = alert_from_event(&stored_event(
        6,
        "approval_requested",
        Some("run-1"),
        json!({"expires_at": "2026-12-15T00:00:00Z", "requested_by": "agent"}),
    ))
    .expect("approval alert");
    assert_eq!(alert.intent, None);
    let text = hydra_server::telegram::render_alert(&alert);
    assert!(
        text.contains("intent: intent unavailable"),
        "unavailable renders explicitly: {text}"
    );
    alert.intent = Some("payment.create ₹20000.00 to Acme".to_owned());
    let text = hydra_server::telegram::render_alert(&alert);
    assert!(
        text.contains("intent: payment.create ₹20000.00 to Acme"),
        "enriched intent renders: {text}"
    );
}

/// Guide tap -> waiting state (buttons consumed, reply binding
/// registered) -> owner reply -> guided rejection with the note
/// signed into `approval_rejected` (`approver = telegram:<chat>`),
/// reservation released, and the note visible to the agent via
/// `GET /v1/runs/{id}` `decision_note` (Phases B+C, decision 0009).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn guide_tap_reply_rejects_with_note_and_agent_sees_it() {
    let dir = scratch("guide-reply");
    let state = build_state(&dir);
    let bot = start_fake_bot(vec![]).await;
    let addr = start_http(&state).await;
    let (run_id, _hash) = seed_pending(addr, "guide-1").await;

    let nonces = NonceRegistry::default();
    let guides = GuideRegistry::default();

    // /pending renders the three-button row (Approve/Reject/Guide)
    // with the intent line shown.
    let sent = drive_with_guides(
        &dir,
        &state,
        &bot,
        vec![update(401, OWNER, "private", "/pending")],
        &nonces,
        &guides,
    )
    .await;
    assert_eq!(sent.len(), 1);
    assert!(
        sent[0].1.contains("intent: payment.create"),
        "/pending shows intent: {}",
        sent[0].1
    );
    let marked = bot.marked();
    let markup: Value = serde_json::from_str(&marked[0].2).expect("reply_markup json");
    let buttons = &markup["inline_keyboard"][0];
    assert_eq!(buttons.as_array().expect("row").len(), 3);
    let guide_data = buttons[2]["callback_data"].as_str().expect("guide data");
    assert!(
        guide_data.starts_with("v1|g|"),
        "guide payload: {guide_data}"
    );

    // Tap Guide on tile message 9001: waiting state, guide prompt
    // registered, tile edited (buttons consumed), run NOT decided.
    let tap = callback_update(402, "cb-guide-1", OWNER, "private", 9001, guide_data);
    drive_with_guides(&dir, &state, &bot, vec![tap], &nonces, &guides).await;
    assert_eq!(bot.answered(), vec!["cb-guide-1".to_owned()]);
    let edited = bot.edited();
    assert_eq!(edited.len(), 1, "guide tap edits the tile");
    assert_eq!(edited[0].1, 9001);
    assert!(
        edited[0].2.contains("awaiting your guidance"),
        "waiting state text: {}",
        edited[0].2
    );
    assert!(
        edited[0].2.contains("intent: payment.create"),
        "waiting tile preserves intent: {}",
        edited[0].2
    );
    assert!(guides.is_active(&run_id), "guide prompt is live");
    {
        let store = state.store.lock().await;
        assert_eq!(
            store.state().runs.get(&run_id).expect("run").state,
            hydra_core::RunState::PendingApproval,
            "guide tap must not decide the run"
        );
    }

    // Whitespace-only reply is ignored by the router's empty-text
    // guard (no reply, no oracle) and the prompt stays live — the
    // empty-note refusal is fail-closed silence, never a decision.
    let empty = drive_with_guides(
        &dir,
        &state,
        &bot,
        vec![reply_update(403, 9001, "   ")],
        &nonces,
        &guides,
    )
    .await;
    assert!(empty.is_empty(), "empty reply must not send: {empty:?}");
    assert!(guides.is_active(&run_id), "empty reply keeps prompt live");

    // Real reply: guided rejection executes, tile edited in place.
    let note = "max ₹10,000 — resubmit smaller";
    let done = drive_with_guides(
        &dir,
        &state,
        &bot,
        vec![reply_update(404, 9001, note)],
        &nonces,
        &guides,
    )
    .await;
    assert!(
        done.is_empty(),
        "guided outcome edits the tile, no fresh reply"
    );
    let edited = bot.edited();
    assert_eq!(
        edited.len(),
        2,
        "reply edits the tile (guided-rejection card)"
    );
    assert_eq!(edited[1].1, 9001);
    assert!(
        edited[1].2.contains("rejected with guidance"),
        "guided card text: {}",
        edited[1].2
    );
    assert!(
        edited[1].2.contains("intent: payment.create"),
        "guided card preserves intent: {}",
        edited[1].2
    );
    assert!(!guides.is_active(&run_id), "guide prompt consumed");

    // Signed rejection: state denied, approver telegram identity,
    // reservation released by the shared core.
    {
        let store = state.store.lock().await;
        assert_eq!(
            store.state().runs.get(&run_id).expect("run").state,
            hydra_core::RunState::Denied
        );
        assert_eq!(
            recorded_approver(&store, &run_id).as_deref(),
            Some(format!("telegram:{OWNER}").as_str())
        );
        assert!(
            store
                .state()
                .reservations
                .iter()
                .filter(|(_, r)| r.state == hydra_store::ReservationState::Held)
                .count()
                == 0,
            "guided rejection releases the reservation"
        );
    }

    // Phase C: the submitting agent receives the guidance.
    let (status, body) = http_request(
        addr,
        "GET",
        &format!("/v1/runs/{run_id}"),
        Some(AGENT),
        None,
    )
    .await;
    assert_eq!(status, 200, "get run: {body}");
    let v: Value = serde_json::from_str(&body).expect("run json");
    assert_eq!(v["state"], json!("denied"));
    assert_eq!(
        v["decision_note"],
        json!(note),
        "agent-visible note: {body}"
    );
    // A late second reply no longer binds (prompt consumed).
    let late = drive_with_guides(
        &dir,
        &state,
        &bot,
        vec![reply_update(405, 9001, "second guidance")],
        &nonces,
        &guides,
    )
    .await;
    assert_eq!(late[0].1, NOT_SUPPORTED_TEXT);
    bot.stop();
}

/// `/guide <run_id> <note>` typed parity (Phase B): requires a live
/// Guide prompt; without one the command refuses (no decision).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn guide_typed_command_and_empty_note_refusal() {
    let dir = scratch("guide-typed");
    let state = build_state(&dir);
    let bot = start_fake_bot(vec![]).await;
    let addr = start_http(&state).await;
    let (run_id, _hash) = seed_pending(addr, "guide-2").await;

    let nonces = NonceRegistry::default();
    let guides = GuideRegistry::default();

    // No live prompt: /guide refuses, zero state change.
    let sent = drive_with_guides(
        &dir,
        &state,
        &bot,
        vec![update(
            501,
            OWNER,
            "private",
            &format!("/guide {run_id} too big"),
        )],
        &nonces,
        &guides,
    )
    .await;
    assert!(
        sent[0].1.contains("Usage: /guide"),
        "no prompt: {}",
        sent[0].1
    );
    {
        let store = state.store.lock().await;
        assert_eq!(
            store.state().runs.get(&run_id).expect("run").state,
            hydra_core::RunState::PendingApproval,
            "/guide without a prompt must not decide"
        );
    }

    // Render buttons, tap Guide (prompt live), then /guide completes.
    let _ = drive_with_guides(
        &dir,
        &state,
        &bot,
        vec![update(502, OWNER, "private", "/pending")],
        &nonces,
        &guides,
    )
    .await;
    let marked = bot.marked();
    let idx = marked.len() - 1;
    let markup: Value = serde_json::from_str(&marked[idx].2).expect("reply_markup json");
    let guide_data = markup["inline_keyboard"][0][2]["callback_data"]
        .as_str()
        .expect("guide data");
    let tap = callback_update(503, "cb-guide-2", OWNER, "private", 9101, guide_data);
    drive_with_guides(&dir, &state, &bot, vec![tap], &nonces, &guides).await;
    assert!(guides.is_active(&run_id));

    // Typed /guide with a note -> guided rejection.
    let sent = drive_with_guides(
        &dir,
        &state,
        &bot,
        vec![update(
            504,
            OWNER,
            "private",
            &format!("/guide {run_id} split this into two payments"),
        )],
        &nonces,
        &guides,
    )
    .await;
    assert!(
        sent[0].1.contains("rejected with guidance"),
        "typed guide outcome: {}",
        sent[0].1
    );
    {
        let store = state.store.lock().await;
        assert_eq!(
            store.state().runs.get(&run_id).expect("run").state,
            hydra_core::RunState::Denied
        );
    }
    let (status, body) = http_request(
        addr,
        "GET",
        &format!("/v1/runs/{run_id}"),
        Some(AGENT),
        None,
    )
    .await;
    assert_eq!(status, 200);
    let v: Value = serde_json::from_str(&body).expect("run json");
    assert_eq!(v["decision_note"], json!("split this into two payments"));
    bot.stop();
}
