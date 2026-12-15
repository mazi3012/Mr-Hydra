//! Phase 4 daemon integration tests (PRD §4.1-§4.4, §4.9-§4.12):
//! T09 rolling-cap deny, T10 concurrent near-cap atomicity, T11
//! idempotency, T12 approval authorization + `approved` param no-op,
//! T13 reject/expiry reservation release — plus §4.11 wire behavior
//! (413, pagination, SSE follow, loopback refusal) over real TCP.
//! Phase 6.3 adds the §4.12 chaos-kill gate (`chaos_injected` commit,
//! panic caught by `spawn_guard`, daemon survives).

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hydra_core::{SigningKey, MAX_PAYLOAD_BYTES};
use hydra_policy::{AgtAdapter, HydraConfig, Ruleset};
use hydra_server::{
    is_loopback, is_uuidv7, new_id, router, serve_with_tick, AuthTokens, DaemonState,
};
use hydra_store::{parse_event_body, EventStore, ReservationState, StoreOptions};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Mutex as TokioMutex;

const AGENT: &str = "agent-token-for-tests";
const ADMIN: &str = "admin-token-for-tests";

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

/// §4.4 example rules plus the §4.4 rolling cap (5,000,000 INR / 24 h).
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
    let unique = format!(
        "hydra-daemon-test-{tag}-{}-{}-{n}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after epoch")
            .as_nanos()
    );
    let dir = std::env::temp_dir().join(unique);
    std::fs::create_dir_all(&dir).expect("scratch dir");
    dir
}

fn build_state(dir: &Path) -> Arc<DaemonState> {
    build_state_with_chaos(dir, false)
}

fn build_state_with_chaos(dir: &Path, chaos_enabled: bool) -> Arc<DaemonState> {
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
    // Executor from the fixture config (mock ledger connector), the
    // same construction `bootstrap` performs for the real daemon.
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
        chaos_enabled,
        store: TokioMutex::new(store),
        executor: TokioMutex::new(executor),
        llm_adapters: std::collections::HashMap::new(),
        workflow_paths: TokioMutex::new(std::collections::HashMap::new()),
    })
}

struct Daemon {
    addr: SocketAddr,
    state: Arc<DaemonState>,
    task: tokio::task::JoinHandle<()>,
}

impl Daemon {
    fn stop(self) {
        self.task.abort();
    }
}

async fn start_daemon(tag: &str) -> Daemon {
    start_daemon_with_chaos(tag, false).await
}

async fn start_daemon_with_chaos(tag: &str, chaos_enabled: bool) -> Daemon {
    let dir = scratch(tag);
    let state = build_state_with_chaos(&dir, chaos_enabled);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral loopback");
    let addr = listener.local_addr().expect("local addr");
    let app = router(state.clone());
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Daemon { addr, state, task }
}

struct HttpResponse {
    status: u16,
    body: String,
}

impl HttpResponse {
    fn json(&self) -> Value {
        serde_json::from_str(&self.body)
            .unwrap_or_else(|e| panic!("response body is not JSON ({e}): {}", self.body))
    }
}

fn parse_http_response(raw: &[u8]) -> HttpResponse {
    let text = String::from_utf8_lossy(raw);
    let (head, body) = match text.split_once("\r\n\r\n") {
        Some((h, b)) => (h, b),
        None => (text.as_ref(), ""),
    };
    let mut lines = head.lines();
    let status_line = lines.next().unwrap_or_default();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let _ = lines;
    HttpResponse {
        status,
        body: body.to_owned(),
    }
}

/// Minimal HTTP/1.1 client over a raw TCP socket (the test harness has
/// no HTTP-client dependency, mirroring the CLI's `approve` transport).
async fn request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&str>,
    accept: Option<&str>,
) -> HttpResponse {
    let mut stream = TcpStream::connect(addr).await.expect("connect daemon");
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    if let Some(token) = token {
        req.push_str(&format!("Authorization: Bearer {token}\r\n"));
    }
    if let Some(accept) = accept {
        req.push_str(&format!("Accept: {accept}\r\n"));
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
    parse_http_response(&raw)
}

fn payment_body(request_id: &str, amount_minor: i64) -> String {
    format!(
        r#"{{"request_id":"{request_id}","type":"payment.create","params":{{"amount_minor":{amount_minor},"currency":"INR","vendor":"Acme"}}}}"#
    )
}

async fn post_payment(addr: SocketAddr, request_id: &str, amount_minor: i64) -> HttpResponse {
    let body = payment_body(request_id, amount_minor);
    request(addr, "POST", "/v1/actions", Some(AGENT), Some(&body), None).await
}

fn decision_of(resp: &HttpResponse) -> String {
    resp.json()["decision"]
        .as_str()
        .unwrap_or_else(|| panic!("no decision in {}", resp.body))
        .to_owned()
}

fn run_id_of(resp: &HttpResponse) -> String {
    resp.json()["run_id"]
        .as_str()
        .unwrap_or_else(|| panic!("no run_id in {}", resp.body))
        .to_owned()
}

async fn get_run_state(addr: SocketAddr, run_id: &str) -> String {
    let path = format!("/v1/runs/{run_id}");
    let resp = request(addr, "GET", &path, Some(AGENT), None, None).await;
    assert_eq!(resp.status, 200, "GET run failed: {}", resp.body);
    resp.json()["state"]
        .as_str()
        .expect("run state field")
        .to_owned()
}

async fn reservation_state(state: &DaemonState, run_id: &str) -> Option<ReservationState> {
    let store = state.store.lock().await;
    store
        .state()
        .reservations
        .get(&(run_id.to_owned(), "daily-payments".to_owned()))
        .map(|rec| rec.state)
}

#[test]
fn server_ids_are_uuidv7() {
    let id = new_id();
    assert!(is_uuidv7(&id), "server id must be UUIDv7: {id}");
    assert!(!is_uuidv7("req-1"), "request ids are not UUIDv7");
    assert!(
        !is_uuidv7(&id.replace('-', "")),
        "unhyphenated form must fail"
    );
    let other = new_id();
    assert_ne!(id, other, "ids must be unique");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t09_five_payments_succeed_sixth_denied_by_cap() {
    let daemon = start_daemon("t09").await;
    let mut run_ids = Vec::new();
    for i in 0..5 {
        let resp = post_payment(daemon.addr, &format!("t09-{i}"), 999_900).await;
        assert_eq!(resp.status, 200, "payment {i} must succeed: {}", resp.body);
        assert_eq!(decision_of(&resp), "allow", "payment {i}: {}", resp.body);
        let run_id = run_id_of(&resp);
        assert!(is_uuidv7(&run_id), "run_id must be server UUIDv7: {run_id}");
        let resp_json = resp.json();
        let trace_id = resp_json["trace_id"].as_str().expect("trace_id");
        assert!(
            is_uuidv7(trace_id),
            "trace_id must be server UUIDv7: {trace_id}"
        );
        run_ids.push(run_id);
    }
    // 5 * 999_900 = 4_999_500 held; the sixth projects 5_999_400 > 5_000_000.
    let sixth = post_payment(daemon.addr, "t09-5", 999_900).await;
    assert_eq!(
        sixth.status, 200,
        "cap deny is still a 200 decision: {}",
        sixth.body
    );
    assert_eq!(decision_of(&sixth), "deny", "sixth: {}", sixth.body);
    assert_eq!(
        sixth.json()["rule_id"],
        "cap:daily-payments",
        "sixth must be cap-denied: {}",
        sixth.body
    );
    assert_eq!(
        sixth.json()["reason"],
        "Daily payment limit reached",
        "sixth: {}",
        sixth.body
    );
    daemon.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t10_concurrent_near_cap_exactly_one_allow() {
    let daemon = start_daemon("t10").await;
    // Seed 4_000_000 held (four allows at the normal-payment ceiling)
    // so two concurrent 600_000 payments race: only one fits under the
    // 5_000_000 cap (4_600_000); the other projects 5_200_000 > cap and
    // must deny.
    for i in 0..4 {
        let resp = post_payment(daemon.addr, &format!("t10-seed-{i}"), 1_000_000).await;
        assert_eq!(decision_of(&resp), "allow", "seed {i}: {}", resp.body);
    }
    let addr = daemon.addr;
    let a = tokio::spawn(async move { post_payment(addr, "t10-race-a", 600_000).await });
    let b = tokio::spawn(async move { post_payment(addr, "t10-race-b", 600_000).await });
    let ra = a.await.expect("racer a");
    let rb = b.await.expect("racer b");
    let decisions = [decision_of(&ra), decision_of(&rb)];
    assert_eq!(
        decisions.iter().filter(|d| d.as_str() == "allow").count(),
        1,
        "exactly one race must allow: {decisions:?} ({}) / ({})",
        ra.body,
        rb.body
    );
    assert_eq!(
        decisions.iter().filter(|d| d.as_str() == "deny").count(),
        1,
        "exactly one race must deny: {decisions:?}"
    );
    let denied = if decision_of(&ra) == "deny" { &ra } else { &rb };
    assert!(
        denied.json()["rule_id"]
            .as_str()
            .unwrap_or_default()
            .starts_with("cap:"),
        "loser must be cap-denied: {}",
        denied.body
    );
    daemon.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t11_idempotent_retry_and_changed_payload_conflict() {
    let daemon = start_daemon("t11").await;
    let first = post_payment(daemon.addr, "t11-req", 500_000).await;
    assert_eq!(first.status, 200, "first: {}", first.body);
    assert_eq!(decision_of(&first), "allow");
    let run_id = run_id_of(&first);
    let events_after_first = {
        let store = daemon.state.store.lock().await;
        store.read_all().expect("read events").len()
    };

    // Identical retry: same decision + same run, no new events/reservation.
    let retry = post_payment(daemon.addr, "t11-req", 500_000).await;
    assert_eq!(retry.status, 200, "retry: {}", retry.body);
    assert_eq!(decision_of(&retry), "allow", "retry: {}", retry.body);
    assert_eq!(run_id_of(&retry), run_id, "retry must replay the same run");
    let events_after_retry = {
        let store = daemon.state.store.lock().await;
        store.read_all().expect("read events").len()
    };
    assert_eq!(
        events_after_retry, events_after_first,
        "idempotent retry must not append events"
    );
    let reservation_count = {
        let store = daemon.state.store.lock().await;
        store.state().reservations.len()
    };
    assert_eq!(
        reservation_count, 1,
        "retry must not create a new reservation"
    );

    // Changed payload under the same request_id: 409 request_id_conflict.
    let changed = post_payment(daemon.addr, "t11-req", 600_000).await;
    assert_eq!(
        changed.status, 409,
        "changed payload must 409: {}",
        changed.body
    );
    assert_eq!(
        changed.json()["error"],
        "request_id_conflict",
        "changed: {}",
        changed.body
    );
    daemon.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t12_agent_forbidden_on_approval_and_approved_param_is_noop() {
    let daemon = start_daemon("t12").await;
    let big = post_payment(daemon.addr, "t12-big", 2_000_000).await;
    assert_eq!(decision_of(&big), "needs_approval", "big: {}", big.body);
    let run_id = run_id_of(&big);
    let action_hash = big.json()["action_hash"]
        .as_str()
        .expect("action_hash on recorded decision")
        .to_owned();
    assert_eq!(
        reservation_state(&daemon.state, &run_id).await,
        Some(ReservationState::Held),
        "needs_approval must hold the cap reservation"
    );

    let approve_body = format!(r#"{{"approve":true,"action_hash":"{action_hash}"}}"#);
    let forbidden = request(
        daemon.addr,
        "POST",
        &format!("/v1/runs/{run_id}/approval"),
        Some(AGENT),
        Some(&approve_body),
        None,
    )
    .await;
    assert_eq!(
        forbidden.status, 403,
        "agent approve must 403: {}",
        forbidden.body
    );
    let forbidden_reject = request(
        daemon.addr,
        "POST",
        &format!("/v1/runs/{run_id}/approval"),
        Some(AGENT),
        Some(r#"{"approve":false}"#),
        None,
    )
    .await;
    assert_eq!(
        forbidden_reject.status, 403,
        "agent reject must 403: {}",
        forbidden_reject.body
    );
    assert_eq!(
        get_run_state(daemon.addr, &run_id).await,
        "pending_approval",
        "403s must not change state"
    );

    let wrong = request(
        daemon.addr,
        "POST",
        &format!("/v1/runs/{run_id}/approval"),
        Some(ADMIN),
        Some(r#"{"approve":true,"action_hash":"deadbeef"}"#),
        None,
    )
    .await;
    assert_eq!(wrong.status, 409, "wrong hash must 409: {}", wrong.body);
    assert_eq!(
        wrong.json()["error"],
        "action_hash_mismatch",
        "wrong: {}",
        wrong.body
    );
    assert_eq!(
        get_run_state(daemon.addr, &run_id).await,
        "pending_approval"
    );

    let sneaky = r#"{"request_id":"t12-sneaky","type":"payment.create","params":{"amount_minor":2000000,"currency":"INR","vendor":"Acme","approved":true}}"#;
    let sneaky_resp = request(
        daemon.addr,
        "POST",
        "/v1/actions",
        Some(AGENT),
        Some(sneaky),
        None,
    )
    .await;
    assert_eq!(sneaky_resp.status, 200, "sneaky: {}", sneaky_resp.body);
    assert_eq!(
        decision_of(&sneaky_resp),
        "deny",
        "sneaky: {}",
        sneaky_resp.body
    );
    assert_eq!(
        sneaky_resp.json()["rule_id"],
        "invalid_action",
        "sneaky must be a parse deny: {}",
        sneaky_resp.body
    );
    assert!(
        sneaky_resp.json()["run_id"].is_null(),
        "invalid actions are never recorded: {}",
        sneaky_resp.body
    );

    let granted = request(
        daemon.addr,
        "POST",
        &format!("/v1/runs/{run_id}/approval"),
        Some(ADMIN),
        Some(&approve_body),
        None,
    )
    .await;
    assert_eq!(granted.status, 200, "grant: {}", granted.body);
    assert_eq!(
        granted.json()["status"],
        "approved",
        "grant: {}",
        granted.body
    );
    // Phase 5 (§4.9): a granted approval resumes execution in the
    // same request, so by the time we read the run it has already
    // executed and succeeded (the mock connector is synchronous).
    // The Phase-4 "approved" resting state is now transient.
    assert_eq!(get_run_state(daemon.addr, &run_id).await, "succeeded");
    assert_eq!(
        reservation_state(&daemon.state, &run_id).await,
        Some(ReservationState::Committed),
        "successful execution commits the reservation (§4.9)"
    );
    daemon.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t13_reject_releases_reservation() {
    let daemon = start_daemon("t13-reject").await;
    let big = post_payment(daemon.addr, "t13-big", 2_000_000).await;
    assert_eq!(decision_of(&big), "needs_approval", "big: {}", big.body);
    let run_id = run_id_of(&big);
    assert_eq!(
        reservation_state(&daemon.state, &run_id).await,
        Some(ReservationState::Held)
    );

    let rejected = request(
        daemon.addr,
        "POST",
        &format!("/v1/runs/{run_id}/approval"),
        Some(ADMIN),
        Some(r#"{"approve":false,"note":"vendor contract unclear"}"#),
        None,
    )
    .await;
    assert_eq!(rejected.status, 200, "reject: {}", rejected.body);
    assert_eq!(
        rejected.json()["status"],
        "rejected",
        "reject: {}",
        rejected.body
    );
    assert_eq!(get_run_state(daemon.addr, &run_id).await, "denied");
    assert_eq!(
        reservation_state(&daemon.state, &run_id).await,
        Some(ReservationState::Released),
        "reject must release the cap reservation (T13)"
    );
    daemon.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t13_expiry_releases_reservation() {
    let daemon = start_daemon("t13-expiry").await;
    let expired_run = "t13-expired-direct".to_owned();
    {
        let mut store = daemon.state.store.lock().await;
        let input = hydra_store::DecisionAppend {
            run_id: expired_run.clone(),
            request_id: "t13-exp-direct".to_owned(),
            action_type: "payment.create".to_owned(),
            payload_bytes: hydra_core::canonicalize_value(&json!({
                "type": "payment.create",
                "params": {"amount_minor": 100, "currency": "INR", "vendor": "Acme"}
            }))
            .expect("canonical payload"),
            decision: "needs_approval".to_owned(),
            rule_id: "large-payment".to_owned(),
            matched_rules: vec!["large-payment".to_owned()],
            reason: "test".to_owned(),
            llm_reason: "test".to_owned(),
            rule_set_hash: "a".repeat(64),
            latency_us: 1,
            action_hash: hydra_core::sha256_hex(b"expired-fixture"),
            caps: vec![hydra_store::CapReservationSpec {
                cap_id: "daily-payments".to_owned(),
                amount: 100,
                currency: "INR".to_owned(),
                window: "24h".to_owned(),
                limit: 5_000_000,
            }],
            expires_at: Some("2000-01-01T00:00:00Z".to_owned()),
            requested_by: "test".to_owned(),
        };
        store
            .append_decision(input)
            .expect("append expired fixture");
        assert_eq!(
            store
                .state()
                .reservations
                .get(&(expired_run.clone(), "daily-payments".to_owned()))
                .map(|r| r.state),
            Some(ReservationState::Held),
            "fixture reservation starts held"
        );
    }
    assert_eq!(get_run_state(daemon.addr, &expired_run).await, "failed");
    assert_eq!(
        reservation_state(&daemon.state, &expired_run).await,
        Some(ReservationState::Released),
        "expiry must release the cap reservation (T13)"
    );
    daemon.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oversized_body_maps_to_413() {
    let daemon = start_daemon("413").await;
    let mut body = payment_body("413-big", 500);
    body.push_str(&" ".repeat(MAX_PAYLOAD_BYTES + 1 - body.len()));
    assert_eq!(body.len(), MAX_PAYLOAD_BYTES + 1);
    let resp = request(
        daemon.addr,
        "POST",
        "/v1/actions",
        Some(AGENT),
        Some(&body),
        None,
    )
    .await;
    assert_eq!(resp.status, 413, "oversized body must 413: {}", resp.body);
    assert_eq!(
        resp.json()["error"],
        "payload_too_large",
        "413: {}",
        resp.body
    );
    daemon.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn events_pagination_and_cursor_validation() {
    let daemon = start_daemon("events-page").await;
    for i in 0..3 {
        let resp = post_payment(daemon.addr, &format!("ev-{i}"), 100 + i).await;
        assert_eq!(resp.status, 200, "seed {i}: {}", resp.body);
    }
    let page1 = request(
        daemon.addr,
        "GET",
        "/v1/events?after=0&limit=2",
        Some(ADMIN),
        None,
        None,
    )
    .await;
    assert_eq!(page1.status, 200, "page1: {}", page1.body);
    let page1_json = page1.json();
    let events1 = page1_json["events"].as_array().expect("events array");
    assert_eq!(events1.len(), 2, "page1 must hold 2 events: {}", page1.body);
    let next_after = page1_json["next_after"].as_i64().expect("next_after");
    assert_eq!(next_after, events1[1]["seq"].as_i64().expect("seq"));

    let page2 = request(
        daemon.addr,
        "GET",
        &format!("/v1/events?after={next_after}&limit=2"),
        Some(ADMIN),
        None,
        None,
    )
    .await;
    assert_eq!(page2.status, 200, "page2: {}", page2.body);
    let events2 = page2.json()["events"].as_array().expect("events2").clone();
    assert!(!events2.is_empty(), "page2 must continue: {}", page2.body);
    assert!(
        events2[0]["seq"].as_i64().expect("seq2") > next_after,
        "pages must not overlap: {} vs {next_after}",
        page2.body
    );

    let bad = request(
        daemon.addr,
        "GET",
        "/v1/events?after=abc",
        Some(ADMIN),
        None,
        None,
    )
    .await;
    assert_eq!(bad.status, 400, "invalid cursor must 400: {}", bad.body);
    assert_eq!(bad.json()["error"], "invalid_cursor", "bad: {}", bad.body);

    let missing = request(daemon.addr, "GET", "/v1/events", Some(ADMIN), None, None).await;
    assert_eq!(
        missing.status, 400,
        "missing after must 400: {}",
        missing.body
    );

    let agent_view = request(
        daemon.addr,
        "GET",
        "/v1/events?after=0",
        Some(AGENT),
        None,
        None,
    )
    .await;
    assert_eq!(
        agent_view.status, 403,
        "events are admin-only: {}",
        agent_view.body
    );
    daemon.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sse_follow_streams_replayed_frames() {
    let daemon = start_daemon("sse").await;
    let resp = post_payment(daemon.addr, "sse-1", 500).await;
    assert_eq!(resp.status, 200, "seed: {}", resp.body);

    let mut stream = TcpStream::connect(daemon.addr).await.expect("connect sse");
    let req = format!(
        "GET /v1/events?after=0 HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {ADMIN}\r\nAccept: text/event-stream\r\nConnection: close\r\n\r\n",
        daemon.addr
    );
    stream
        .write_all(req.as_bytes())
        .await
        .expect("write sse request");
    let mut buf = vec![0u8; 8192];
    let mut received = String::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !received.contains("decision_recorded") {
        assert!(
            tokio::time::Instant::now() < deadline,
            "SSE timed out; received: {received}"
        );
        let n = tokio::time::timeout(Duration::from_secs(1), stream.read(&mut buf))
            .await
            .expect("read timeout")
            .expect("read sse frame");
        assert!(n > 0, "SSE stream closed early; received: {received}");
        received.push_str(&String::from_utf8_lossy(&buf[..n]));
    }
    assert!(
        received.contains("data: "),
        "frames must be SSE data lines: {received}"
    );
    assert!(
        received.contains("\"kind\""),
        "frames must carry redacted event json: {received}"
    );
    drop(stream);
    daemon.stop();
}

#[tokio::test(flavor = "current_thread")]
async fn non_loopback_bind_refused_without_flag() {
    let dir = scratch("loopback");
    let state = build_state(&dir);
    let addr: SocketAddr = "0.0.0.0:0".parse().expect("addr");
    assert!(!is_loopback(&addr));
    let err = serve_with_tick(addr, state.clone(), Duration::from_secs(60), false)
        .await
        .expect_err("non-loopback bind without the flag must be refused");
    assert!(
        err.to_string().contains("allow-insecure-listen"),
        "error must name the flag: {err}"
    );
    let loopback: SocketAddr = "127.0.0.1:0".parse().expect("addr");
    assert!(is_loopback(&loopback));
    // With the flag the guard passes; binding port 0 succeeds and serves
    // until aborted (spawn + abort keeps the test hermetic).
    let handle = tokio::spawn(async move {
        let _ = serve_with_tick(loopback, state, Duration::from_secs(60), true).await;
    });
    tokio::time::sleep(Duration::from_millis(150)).await;
    handle.abort();
    let _ = handle.await;
}

async fn chaos_events(state: &DaemonState) -> Vec<(String, String, String)> {
    let store = state.store.lock().await;
    store
        .read_all()
        .expect("read events")
        .iter()
        .filter_map(|ev| {
            let body = parse_event_body(&ev.body).ok()?;
            if body.kind != "chaos_injected" {
                return None;
            }
            let worker = body.data.get("worker")?.as_str()?.to_owned();
            let mode = body.data.get("mode")?.as_str()?.to_owned();
            Some((body.kind, worker, mode))
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn chaos_kill_disabled_returns_404_and_commits_nothing() {
    let daemon = start_daemon("chaos-off").await;
    let resp = request(
        daemon.addr,
        "POST",
        "/v1/chaos/kill",
        Some(ADMIN),
        Some(r#"{"worker":"chaos-worker","mode":"panic"}"#),
        None,
    )
    .await;
    assert_eq!(resp.status, 404, "disabled chaos must 404: {}", resp.body);
    assert_eq!(resp.json()["error"], "not_found", "404: {}", resp.body);
    assert!(
        chaos_events(&daemon.state).await.is_empty(),
        "disabled chaos must commit nothing"
    );
    daemon.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn chaos_kill_agent_token_forbidden_no_commit() {
    let daemon = start_daemon_with_chaos("chaos-agent", true).await;
    let resp = request(
        daemon.addr,
        "POST",
        "/v1/chaos/kill",
        Some(AGENT),
        Some(r#"{"worker":"chaos-worker","mode":"panic"}"#),
        None,
    )
    .await;
    assert_eq!(resp.status, 403, "agent token must 403: {}", resp.body);
    assert!(
        chaos_events(&daemon.state).await.is_empty(),
        "403 must commit nothing"
    );
    daemon.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn chaos_kill_bad_mode_and_missing_worker_rejected_no_commit() {
    let daemon = start_daemon_with_chaos("chaos-bad", true).await;
    let bad_mode = request(
        daemon.addr,
        "POST",
        "/v1/chaos/kill",
        Some(ADMIN),
        Some(r#"{"worker":"chaos-worker","mode":"explode"}"#),
        None,
    )
    .await;
    assert_eq!(bad_mode.status, 400, "bad mode must 400: {}", bad_mode.body);
    let missing = request(
        daemon.addr,
        "POST",
        "/v1/chaos/kill",
        Some(ADMIN),
        Some(r#"{"mode":"panic"}"#),
        None,
    )
    .await;
    assert_eq!(
        missing.status, 400,
        "missing worker must 400: {}",
        missing.body
    );
    assert!(
        chaos_events(&daemon.state).await.is_empty(),
        "rejections must commit nothing"
    );
    daemon.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn chaos_kill_panic_returns_200_commits_event_and_daemon_survives() {
    let daemon = start_daemon_with_chaos("chaos-panic", true).await;
    let resp = request(
        daemon.addr,
        "POST",
        "/v1/chaos/kill",
        Some(ADMIN),
        Some(r#"{"worker":"chaos-worker","mode":"panic"}"#),
        None,
    )
    .await;
    // A panic injected inline would drop the connection (status 0);
    // through spawn_guard the handler returns a real 200 (T18).
    assert_eq!(
        resp.status, 200,
        "panic chaos must return 200 (guarded): {}",
        resp.body
    );
    let events = chaos_events(&daemon.state).await;
    assert_eq!(
        events,
        vec![(
            "chaos_injected".to_owned(),
            "chaos-worker".to_owned(),
            "panic".to_owned()
        )],
        "chaos_injected{{worker,mode}} must be committed before the fault"
    );
    // Daemon survival: normal traffic still works after the panic.
    let ok = post_payment(daemon.addr, "chaos-after-panic", 100).await;
    assert_eq!(ok.status, 200, "daemon must survive: {}", ok.body);
    assert_eq!(decision_of(&ok), "allow", "post-panic payment: {}", ok.body);
    daemon.stop();
}

/// Latency split (Fix 1): the response carries `evaluation_latency_us`
/// (the G2 figure, frozen pre-commit and equal to the signed
/// `decision_recorded.latency_us`) and `response_latency_us`
/// (end-to-end, >= evaluation); the legacy `latency_us` key is gone
/// from the wire. An idempotent replay returns the *recorded*
/// evaluation value, identical to the first response.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn latency_split_evaluation_vs_response_and_replay_returns_recorded() {
    let daemon = start_daemon("latency-split").await;
    let first = post_payment(daemon.addr, "latency-split-1", 100).await;
    assert_eq!(first.status, 200, "first must succeed: {}", first.body);
    assert_eq!(decision_of(&first), "allow", "first: {}", first.body);
    let first_json = first.json();
    assert!(
        first_json.get("latency_us").is_none(),
        "legacy latency_us must not be on the wire: {}",
        first.body
    );
    let evaluation_us = first_json["evaluation_latency_us"]
        .as_u64()
        .expect("evaluation_latency_us must be present");
    let response_us = first_json["response_latency_us"]
        .as_u64()
        .expect("response_latency_us must be present");
    assert!(
        response_us >= evaluation_us,
        "response latency must cover evaluation latency ({response_us} >= {evaluation_us})"
    );
    let run_id = run_id_of(&first);

    // The signed log carries the same evaluation figure.
    let signed_latency_us = {
        let store = daemon.state.store.lock().await;
        let events = store.read_all().expect("read_all");
        let mut found = None;
        for ev in &events {
            let body = parse_event_body(&ev.body).expect("stored body parses");
            if body.kind == "decision_recorded" && body.run_id.as_deref() == Some(run_id.as_str()) {
                found = body.data.get("latency_us").and_then(Value::as_u64);
            }
        }
        found.expect("decision_recorded.latency_us must be stored")
    };
    assert_eq!(
        signed_latency_us, evaluation_us,
        "response evaluation_latency_us must equal the signed latency_us"
    );

    // Idempotent replay: same request_id + payload returns the
    // recorded evaluation latency verbatim, not a fresh measurement.
    let replay = post_payment(daemon.addr, "latency-split-1", 100).await;
    assert_eq!(replay.status, 200, "replay must succeed: {}", replay.body);
    assert_eq!(run_id_of(&replay), run_id, "replay must return same run");
    assert_eq!(
        replay.json()["evaluation_latency_us"].as_u64(),
        Some(evaluation_us),
        "replay must return the recorded evaluation latency: {}",
        replay.body
    );
    daemon.stop();
}
