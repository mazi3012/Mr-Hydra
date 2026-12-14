//! Phase 8.1 Telegram integration tests (PRD §4.14, T25 read-only
//! half + §4.11 runs-list seam).
//!
//! A fake Bot API server (raw TCP HTTP/1.1, mirroring the daemon test
//! harness style) stands in for `api.telegram.org`:
//! - `getMe` -> fixed bot identity (or 401 for a bad token)
//! - `getUpdates` -> scripted batch filtered by `offset`
//! - `sendMessage` -> recorded, `ok: true`
//!
//! Covered here: non-owner / group / unknown / malformed updates
//! produce zero replies and zero store change (T25); owner
//! `/start|/help|/status|/runs|/run` answer read-only; mutating
//! commands (`/approve` etc.) are refused generically in 8.1; the
//! poll offset persists across restarts (no duplicate replies);
//! and `GET /v1/runs` honors admin-only auth, state validation,
//! ordering, limit, and redaction.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{SystemTime, UNIX_EPOCH};

use hydra_core::SigningKey;
use hydra_policy::{AgtAdapter, HydraConfig, Ruleset, TelegramConfig};
use hydra_server::telegram::{
    handle_message, load_secrets, load_state, resolve_runtime_config, save_state, secrets_path,
    state_path, Action, BotClient, IncomingMessage, TelegramSecrets, TelegramState, HELP_TEXT,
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

/// Fake Bot API: records `sendMessage` calls, serves scripted
/// `getUpdates` batches (filtered by `offset`), validates the
/// `getMe` token.
struct FakeBot {
    addr: SocketAddr,
    sent: Arc<StdMutex<Vec<(i64, String)>>>,
    task: tokio::task::JoinHandle<()>,
}

impl FakeBot {
    fn sent(&self) -> Vec<(i64, String)> {
        self.sent.lock().expect("sent lock").clone()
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
    let queued = Arc::new(StdMutex::new(updates));
    let sent2 = sent.clone();
    let queued2 = queued.clone();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                continue;
            };
            let sent3 = sent2.clone();
            let queued3 = queued2.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16384];
                let n = match stream.read(&mut buf).await {
                    Ok(n) => n,
                    Err(_) => return,
                };
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                let (status, body) = fake_bot_respond(&req, &sent3, &queued3);
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });
    FakeBot { addr, sent, task }
}

fn fake_bot_respond(
    req: &str,
    sent: &StdMutex<Vec<(i64, String)>>,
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
    if path_part.ends_with("/sendMessage") {
        let chat_id: i64 = query_param(query, "chat_id")
            .and_then(|v| v.parse().ok())
            .unwrap_or(-1);
        let text = query_param(query, "text").unwrap_or_default();
        sent.lock().expect("sent lock").push((chat_id, text));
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

/// Bridge one `handle_message` decision through the real
/// `BotClient::send_message` path against the fake Bot API and
/// return the recorded `(chat_id, text)` sends.
async fn drive(
    dir: &Path,
    state: &Arc<DaemonState>,
    bot: &FakeBot,
    updates: Vec<Value>,
) -> Vec<(i64, String)> {
    let client = BotClient::new(BOT_TOKEN, format!("http://{}", bot.addr)).expect("bot client");
    let store = state.store.lock().await;
    let head_seq = store.tail_seq();
    let mut sent_now = Vec::new();
    for raw in &updates {
        let Some(msg) = IncomingMessage::parse(raw) else {
            continue;
        };
        if let Action::Reply(text) = handle_message(&msg, OWNER, &store, head_seq, None) {
            client
                .send_message(msg.chat_id, &text)
                .await
                .expect("send reply");
            sent_now.push((msg.chat_id, text));
        }
    }
    let _ = dir;
    sent_now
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
    // Only the owner private-chat commands reply; the bogus/approve/
    // free-text ones get the generic refusal. Non-owner + group +
    // malformed entries produce nothing (no oracle, T25).
    assert_eq!(sent.len(), 4, "owner replies only: {sent:?}");
    assert!(sent.iter().all(|(chat, _)| *chat == OWNER));
    assert_eq!(sent[0].1, NOT_SUPPORTED_TEXT);
    assert_eq!(sent[1].1, NOT_SUPPORTED_TEXT);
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
    save_state(&dir, &TelegramState { offset: 42 }).expect("save state");
    assert_eq!(load_state(&dir).expect("load state").offset, 42);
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
    for msg in &batch {
        let store = state.store.lock().await;
        if let Action::Reply(text) = handle_message(msg, OWNER, &store, store.tail_seq(), None) {
            client
                .send_message(msg.chat_id, &text)
                .await
                .expect("reply");
        }
    }
    let offset = max_id.expect("max id").saturating_add(1);
    save_state(&dir, &TelegramState { offset }).expect("persist offset");
    assert_eq!(bot.sent().len(), 2);

    let resumed = load_state(&dir).expect("reload state").offset;
    assert_eq!(resumed, 202);
    let (batch2, _) = client.get_updates(resumed, 0).await.expect("gen2 poll");
    assert!(batch2.is_empty(), "no reprocessing after restart");
    assert_eq!(bot.sent().len(), 2, "no duplicate replies");
    bot.stop();
}
