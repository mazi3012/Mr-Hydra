//! Phase 3 store tests: T06 (replay-after-crash identity), T07
//! (any-byte tamper fails verify), T08 (tail deletion fails verify
//! against `head_path`), plus cap-reservation atomicity, the lock,
//! and the signed head checkpoint. PRD §4.7/§4.8/§5-3.x.

use std::path::{Path, PathBuf};

use hydra_core::{sha256_hex, SigningKey, VerifyingKey};
use hydra_store::{
    parse_event_body, run_state_str, verify_chain, CapReservationSpec, DecisionAppend, EventStore,
    FailureKind, ReadonlyStore, ReservationState, StoreOptions,
};
use serde_json::{json, Map};

fn scratch(tag: &str) -> PathBuf {
    let unique = format!(
        "hydra-store-test-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock after epoch")
            .as_nanos()
    );
    let dir = std::env::temp_dir().join(unique);
    std::fs::create_dir_all(&dir).expect("scratch dir");
    dir
}

fn options(dir: &Path, seed: u8) -> StoreOptions {
    StoreOptions {
        db_path: dir.join("state.db"),
        head_path: dir.join("head.json"),
        lock_dir: dir.to_path_buf(),
        signing: SigningKey::from_bytes(&[seed; 32]).expect("seed"),
    }
}

fn payload_bytes(amount: u64) -> Vec<u8> {
    let value = json!({
        "type": "payment.create",
        "params": {"amount_minor": amount, "currency": "INR", "vendor": "Acme"}
    });
    hydra_core::canonicalize_value(&value).expect("canonical payload")
}

fn decision_input(
    request_id: &str,
    amount: u64,
    decision: &str,
    caps: Vec<CapReservationSpec>,
    expires_at: Option<String>,
) -> DecisionAppend {
    let bytes = payload_bytes(amount);
    DecisionAppend {
        run_id: request_id.to_owned(),
        request_id: request_id.to_owned(),
        action_type: "payment.create".to_owned(),
        payload_bytes: bytes.clone(),
        decision: decision.to_owned(),
        rule_id: if decision == "deny" {
            "unknown-vendor".to_owned()
        } else if decision == "needs_approval" {
            "large-payment".to_owned()
        } else {
            "normal-payment".to_owned()
        },
        matched_rules: vec!["normal-payment".to_owned()],
        reason: "test reason".to_owned(),
        llm_reason: "Allowed".to_owned(),
        rule_set_hash: "a".repeat(64),
        latency_us: 42,
        action_hash: sha256_hex(&bytes),
        caps,
        expires_at,
        requested_by: "cli-test".to_owned(),
    }
}

fn cap_spec(amount: u64, limit: u64) -> CapReservationSpec {
    CapReservationSpec {
        cap_id: "daily-payments".to_owned(),
        amount,
        currency: "INR".to_owned(),
        window: "24h".to_owned(),
        limit,
    }
}

fn open(dir: &Path) -> EventStore {
    EventStore::open(options(dir, 7)).expect("open store")
}

fn verify(dir: &Path, verifying: &VerifyingKey) -> hydra_store::VerifyReport {
    // Read via a fresh readonly handle, like `hydra log verify` does.
    let ro = ReadonlyStore::open_readonly(&dir.join("state.db")).expect("readonly open");
    let events = ro.read_all().expect("read all");
    verify_chain(
        &events,
        |hash| ro.payload(hash).expect("payload lookup"),
        verifying,
        &dir.join("head.json"),
    )
    .expect("verify chain")
}

#[test]
fn append_decision_commits_and_verifies() {
    let dir = scratch("append-verify");
    let mut store = open(&dir);
    let verifying = store.verifying_key();
    let rows = store
        .append_decision(decision_input(
            "req-1",
            100,
            "allow",
            vec![cap_spec(100, 5_000)],
            None,
        ))
        .expect("append decision");
    assert_eq!(rows.len(), 3, "received + decision + held");
    assert_eq!(rows[0].seq, 1);
    assert_eq!(store.tail_seq(), 3);
    let run = store.state().runs.get("req-1").expect("run recorded");
    assert_eq!(run.request_id, "req-1");
    let reservation = store
        .state()
        .reservations
        .get(&("req-1".to_owned(), "daily-payments".to_owned()))
        .expect("reservation held");
    assert_eq!(reservation.state, ReservationState::Held);
    assert_eq!(reservation.amount, 100);

    let report = verify(&dir, &verifying);
    assert!(report.is_ok(), "verify must pass: {:?}", report.failures);
    assert_eq!(report.events_checked, 3);
    assert_eq!(report.head_seq, Some(3));
}

#[test]
fn head_checkpoint_is_signed_and_matches_tail() {
    let dir = scratch("head");
    let mut store = open(&dir);
    store
        .append_decision(decision_input("req-h", 5, "allow", vec![], None))
        .expect("append");
    let head = hydra_store::read_checkpoint(&dir.join("head.json"), &store.verifying_key())
        .expect("read checkpoint");
    assert_eq!(head.seq, store.tail_seq());
    assert_eq!(Some(head.hash.as_str()), store.tail_hash());
    // A wrong key must not validate the checkpoint.
    let wrong = SigningKey::from_bytes(&[9u8; 32]).unwrap().verifying_key();
    assert!(hydra_store::read_checkpoint(&dir.join("head.json"), &wrong).is_err());
}

#[test]
fn second_writer_is_rejected_by_lock() {
    let dir = scratch("lock");
    let first = open(&dir);
    let second = EventStore::open(options(&dir, 7));
    assert!(
        matches!(second, Err(hydra_store::StoreError::Locked { .. })),
        "second writer must fail closed, got {:?}",
        second.map(|_| ())
    );
    drop(first);
    // After release, opening succeeds again.
    let _third = open(&dir);
}

#[test]
fn payload_is_stored_and_hashes_correctly() {
    let dir = scratch("payload");
    let mut store = open(&dir);
    let input = decision_input("req-p", 777, "allow", vec![], None);
    let expected_hash = sha256_hex(&input.payload_bytes);
    store.append_decision(input).expect("append");
    let stored = store
        .payload(&expected_hash)
        .expect("payload")
        .expect("row");
    assert_eq!(stored, payload_bytes(777));
    assert_eq!(sha256_hex(&stored), expected_hash);
}

// ---------------------------------------------------------------------
// T06: crash between commit and in-memory update replays identically.
// The store folds state only after commit; reopening rebuilds from
// events alone, so the post-reopen state must be identical.
// ---------------------------------------------------------------------

#[test]
fn t06_reopen_replays_to_identical_state() {
    let dir = scratch("t06");
    let (before, verifying) = {
        let mut store = open(&dir);
        let verifying = store.verifying_key();
        store
            .append_decision(decision_input(
                "req-a",
                100,
                "allow",
                vec![cap_spec(100, 5_000)],
                None,
            ))
            .expect("append a");
        store
            .append_decision(decision_input(
                "req-b",
                200,
                "needs_approval",
                vec![cap_spec(200, 5_000)],
                Some("2027-01-01T00:00:00Z".to_owned()),
            ))
            .expect("append b");
        store
            .append_decision(decision_input("req-c", 300, "deny", vec![], None))
            .expect("append c");
        let snapshot = (
            store.state().clone(),
            store.tail_seq(),
            store.tail_hash().map(str::to_owned),
        );
        (snapshot, verifying)
    };
    // "Crash": drop without any shutdown hook, then reopen.
    let reopened = open(&dir);
    assert_eq!(reopened.state(), &before.0, "replayed state must match");
    assert_eq!(reopened.tail_seq(), before.1);
    assert_eq!(
        reopened.tail_hash().map(str::to_owned),
        before.2,
        "tail hash must match after replay"
    );
    let req_b = reopened.state().runs.get("req-b").expect("run b");
    assert_eq!(run_state_str(req_b.state), "pending_approval");
    let req_c = reopened.state().runs.get("req-c").expect("run c");
    assert_eq!(run_state_str(req_c.state), "denied");
    assert!(verify(&dir, &verifying).is_ok());
}

// ---------------------------------------------------------------------
// T07: editing any byte of body/hash/signature fails verify.
// ---------------------------------------------------------------------

fn tamper_db(dir: &Path, sql: &str) {
    let conn = rusqlite::Connection::open(dir.join("state.db")).expect("tamper conn");
    conn.execute(sql, []).expect("tamper sql");
}

fn failure_kinds(report: &hydra_store::VerifyReport) -> Vec<FailureKind> {
    report.failures.iter().map(|f| f.kind).collect()
}

#[test]
fn t07_body_tamper_fails_verify() {
    let dir = scratch("t07-body");
    let verifying = {
        let mut store = open(&dir);
        let v = store.verifying_key();
        store
            .append_decision(decision_input("req-t", 100, "allow", vec![], None))
            .expect("append");
        v
    };
    tamper_db(
        &dir,
        "UPDATE events SET body = REPLACE(body, 'normal-payment', 'evil-paymentx') WHERE seq = 2",
    );
    let report = verify(&dir, &verifying);
    assert!(!report.is_ok(), "tampered body must fail verify");
    let kinds = failure_kinds(&report);
    assert!(
        kinds.contains(&FailureKind::HashMismatch),
        "expected hash mismatch, got {kinds:?}"
    );
}

#[test]
fn t07_hash_tamper_fails_verify() {
    let dir = scratch("t07-hash");
    let verifying = {
        let mut store = open(&dir);
        let v = store.verifying_key();
        store
            .append_decision(decision_input("req-t", 100, "allow", vec![], None))
            .expect("append");
        v
    };
    tamper_db(
        &dir,
        "UPDATE events SET hash = '0000000000000000000000000000000000000000000000000000000000000000' WHERE seq = 2",
    );
    let report = verify(&dir, &verifying);
    assert!(!report.is_ok(), "tampered hash must fail verify");
    let kinds = failure_kinds(&report);
    assert!(
        kinds.contains(&FailureKind::HashMismatch)
            || kinds.contains(&FailureKind::SignatureMismatch),
        "expected hash/signature failure, got {kinds:?}"
    );
}

#[test]
fn t07_signature_tamper_fails_verify() {
    let dir = scratch("t07-sig");
    let verifying = {
        let mut store = open(&dir);
        let v = store.verifying_key();
        store
            .append_decision(decision_input("req-t", 100, "allow", vec![], None))
            .expect("append");
        v
    };
    tamper_db(
        &dir,
        "UPDATE events SET signature = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==' WHERE seq = 2",
    );
    let report = verify(&dir, &verifying);
    assert!(!report.is_ok(), "tampered signature must fail verify");
    let kinds = failure_kinds(&report);
    assert!(
        kinds.contains(&FailureKind::SignatureMismatch),
        "expected signature mismatch, got {kinds:?}"
    );
}

#[test]
fn t07_body_json_tamper_fails_verify() {
    // Even a structurally-valid JSON edit (amount 100 -> 900) must fail:
    // the recomputed hash no longer equals the stored hash.
    let dir = scratch("t07-json");
    let verifying = {
        let mut store = open(&dir);
        let v = store.verifying_key();
        store
            .append_decision(decision_input(
                "req-t",
                100,
                "allow",
                vec![cap_spec(100, 5_000)],
                None,
            ))
            .expect("append");
        v
    };
    tamper_db(
        &dir,
        "UPDATE events SET body = REPLACE(body, '\"amount\":100', '\"amount\":900') WHERE seq = 3",
    );
    let report = verify(&dir, &verifying);
    assert!(!report.is_ok());
    assert!(failure_kinds(&report).contains(&FailureKind::HashMismatch));
}

// ---------------------------------------------------------------------
// T08: deleting the final event row fails verify against head_path.
// ---------------------------------------------------------------------

#[test]
fn t08_tail_deletion_fails_verify_against_head() {
    let dir = scratch("t08");
    let verifying = {
        let mut store = open(&dir);
        let v = store.verifying_key();
        store
            .append_decision(decision_input("req-1", 100, "allow", vec![], None))
            .expect("append 1");
        store
            .append_decision(decision_input("req-2", 200, "allow", vec![], None))
            .expect("append 2");
        v
    };
    assert!(verify(&dir, &verifying).is_ok(), "precondition: valid");
    tamper_db(
        &dir,
        "DELETE FROM events WHERE seq = (SELECT MAX(seq) FROM events)",
    );
    let report = verify(&dir, &verifying);
    assert!(!report.is_ok(), "truncated log must fail verify");
    assert!(
        failure_kinds(&report).contains(&FailureKind::HeadMismatch),
        "expected head mismatch (T08), got {:?}",
        failure_kinds(&report)
    );
}

#[test]
fn t08_head_before_all_deletions_also_fails() {
    let dir = scratch("t08-all");
    let verifying = {
        let mut store = open(&dir);
        let v = store.verifying_key();
        store
            .append_decision(decision_input("req-1", 100, "allow", vec![], None))
            .expect("append");
        v
    };
    tamper_db(&dir, "DELETE FROM events");
    let report = verify(&dir, &verifying);
    assert!(!report.is_ok());
    assert!(failure_kinds(&report).contains(&FailureKind::HeadMismatch));
}

#[test]
fn missing_head_fails_verify_when_events_exist() {
    let dir = scratch("head-missing");
    let verifying = {
        let mut store = open(&dir);
        let v = store.verifying_key();
        store
            .append_decision(decision_input("req-1", 100, "allow", vec![], None))
            .expect("append");
        v
    };
    std::fs::remove_file(dir.join("head.json")).expect("remove head");
    let report = verify(&dir, &verifying);
    assert!(!report.is_ok());
    assert!(failure_kinds(&report).contains(&FailureKind::HeadMismatch));
}

#[test]
fn empty_store_verifies_ok_without_head() {
    let dir = scratch("empty");
    let verifying = SigningKey::from_bytes(&[7u8; 32]).unwrap().verifying_key();
    let report = verify(&dir, &verifying);
    assert!(
        report.is_ok(),
        "untouched store must verify: {:?}",
        report.failures
    );
    assert_eq!(report.events_checked, 0);
}

// ---------------------------------------------------------------------
// Caps: rolling reservations are atomic and currency-scoped.
// ---------------------------------------------------------------------

#[test]
fn cap_overflow_inside_txn_persists_nothing() {
    let dir = scratch("cap-overflow");
    let mut store = open(&dir);
    store
        .append_decision(decision_input(
            "req-1",
            900,
            "allow",
            vec![cap_spec(900, 1_000)],
            None,
        ))
        .expect("first fits");
    let before = store.tail_seq();
    let err = store
        .append_decision(decision_input(
            "req-2",
            200,
            "allow",
            vec![cap_spec(200, 1_000)],
            None,
        ))
        .expect_err("900 + 200 > 1000 must be rejected inside the txn");
    assert!(err.to_string().contains("exceed"), "error: {err}");
    assert_eq!(
        store.tail_seq(),
        before,
        "nothing persisted on cap overflow"
    );
    assert!(!store.state().runs.contains_key("req-2"));
    assert_eq!(store.state().reservations.len(), 1);
}

#[test]
fn released_reservation_stops_counting() {
    let dir = scratch("cap-release");
    let mut store = open(&dir);
    store
        .append_decision(decision_input(
            "req-1",
            900,
            "needs_approval",
            vec![cap_spec(900, 1_000)],
            Some("2027-01-01T00:00:00Z".to_owned()),
        ))
        .expect("append needs_approval");
    let rows = hydra_store::append_approval(
        &mut store,
        "req-1",
        hydra_store::ApprovalOutcome::Rejected,
        "admin",
        Some("no"),
        &sha256_hex(b"whatever"),
    )
    .expect("reject releases");
    assert_eq!(rows.len(), 2, "rejected + released");
    let rec = store
        .state()
        .reservations
        .get(&("req-1".to_owned(), "daily-payments".to_owned()))
        .expect("reservation");
    assert_eq!(rec.state, ReservationState::Released);
    store
        .append_decision(decision_input(
            "req-2",
            900,
            "allow",
            vec![cap_spec(900, 1_000)],
            None,
        ))
        .expect("fits after release");
}

#[test]
fn duplicate_request_id_is_rejected() {
    let dir = scratch("dup-req");
    let mut store = open(&dir);
    store
        .append_decision(decision_input("req-1", 100, "allow", vec![], None))
        .expect("first");
    let err = store
        .append_decision(decision_input("req-1", 100, "allow", vec![], None))
        .expect_err("duplicate request_id must fail closed");
    assert!(
        matches!(err, hydra_store::StoreError::Replay(_)),
        "got: {err:?}"
    );
}

#[test]
fn stored_bodies_parse_strictly() {
    let dir = scratch("strict");
    let mut store = open(&dir);
    store
        .append_decision(decision_input(
            "req-1",
            100,
            "needs_approval",
            vec![cap_spec(100, 5_000)],
            Some("2027-01-01T00:00:00Z".to_owned()),
        ))
        .expect("append");
    for stored in store.read_all().expect("read") {
        let body = parse_event_body(&stored.body).expect("stored body must validate");
        assert_eq!(body.seq, stored.seq);
    }
}

#[test]
fn approval_grant_keeps_reservation_held() {
    let dir = scratch("grant-held");
    let mut store = open(&dir);
    let input = decision_input(
        "req-1",
        500,
        "needs_approval",
        vec![cap_spec(500, 5_000)],
        Some("2027-01-01T00:00:00Z".to_owned()),
    );
    let hash = input.action_hash.clone();
    store.append_decision(input).expect("append");
    hydra_store::append_approval(
        &mut store,
        "req-1",
        hydra_store::ApprovalOutcome::Granted,
        "admin",
        None,
        &hash,
    )
    .expect("grant");
    let run = store.state().runs.get("req-1").expect("run");
    assert_eq!(run_state_str(run.state), "approved");
    let rec = store
        .state()
        .reservations
        .get(&("req-1".to_owned(), "daily-payments".to_owned()))
        .expect("reservation");
    assert_eq!(rec.state, ReservationState::Held, "grant must not release");
}

#[test]
fn unknown_kind_is_rejected_on_append() {
    let dir = scratch("unknown-kind");
    let mut store = open(&dir);
    let bad = hydra_store::NewEvent::new("not_a_kind", Some("req-1".to_owned()), Map::new());
    let err = store.append(vec![bad]).expect_err("unknown kind must fail");
    assert!(err.to_string().contains("unknown event kind"), "got: {err}");
    assert_eq!(store.tail_seq(), 0, "nothing persisted");
}

#[test]
fn window_labels_parse() {
    assert_eq!(hydra_store::parse_window_secs("24h"), Some(86_400));
    assert_eq!(hydra_store::parse_window_secs("30m"), Some(1_800));
    assert_eq!(hydra_store::parse_window_secs("7d"), Some(604_800));
    assert_eq!(hydra_store::parse_window_secs("45s"), Some(45));
    assert_eq!(hydra_store::parse_window_secs("24"), None);
    assert_eq!(hydra_store::parse_window_secs(""), None);
    assert_eq!(hydra_store::parse_window_secs("h"), None);
}

// ---------------------------------------------------------------------
// P3b: open fails closed when the signed head checkpoint does not
// verify against the replayed log. `log verify` already detected tail
// truncation; the writer used to open anyway, append, and rewrite the
// head -- laundering the truncation in one write. The documented
// DB-ahead-of-checkpoint crash window (head at a valid ancestor) must
// still open and re-advance on the next append.
// ---------------------------------------------------------------------

fn open_err(dir: &Path) -> hydra_store::StoreError {
    match EventStore::open(options(dir, 7)) {
        Ok(_) => panic!("open must fail closed"),
        Err(e) => e,
    }
}

#[test]
fn open_refuses_tail_truncated_log() {
    let dir = scratch("open-truncated");
    {
        let mut store = open(&dir);
        store
            .append_decision(decision_input("req-1", 100, "allow", vec![], None))
            .expect("append 1");
        store
            .append_decision(decision_input("req-2", 200, "allow", vec![], None))
            .expect("append 2");
    }
    tamper_db(
        &dir,
        "DELETE FROM events WHERE seq = (SELECT MAX(seq) FROM events)",
    );
    let err = open_err(&dir);
    assert!(
        err.to_string().contains("head checkpoint"),
        "expected head-checkpoint refusal, got: {err}"
    );
}

#[test]
fn open_refuses_missing_head_over_nonempty_log() {
    let dir = scratch("open-head-missing");
    {
        let mut store = open(&dir);
        store
            .append_decision(decision_input("req-1", 100, "allow", vec![], None))
            .expect("append");
    }
    std::fs::remove_file(dir.join("head.json")).expect("remove head");
    let err = open_err(&dir);
    assert!(
        matches!(err, hydra_store::StoreError::HeadMissing { .. }),
        "expected HeadMissing, got: {err:?}"
    );
}

#[test]
fn open_refuses_malformed_head_over_nonempty_log() {
    let dir = scratch("open-head-malformed");
    {
        let mut store = open(&dir);
        store
            .append_decision(decision_input("req-1", 100, "allow", vec![], None))
            .expect("append");
    }
    std::fs::write(dir.join("head.json"), "not json at all").expect("corrupt head");
    let err = open_err(&dir);
    assert!(
        err.to_string().contains("head checkpoint"),
        "expected head refusal, got: {err}"
    );
}

#[test]
fn open_refuses_badly_signed_head() {
    let dir = scratch("open-head-badsig");
    let (seq, hash) = {
        let mut store = open(&dir);
        store
            .append_decision(decision_input("req-1", 100, "allow", vec![], None))
            .expect("append");
        (
            store.tail_seq(),
            store.tail_hash().expect("tail hash").to_owned(),
        )
    };
    let wrong_key = SigningKey::from_bytes(&[9u8; 32]).expect("wrong key");
    hydra_store::write_checkpoint(&dir.join("head.json"), seq, &hash, &wrong_key)
        .expect("forge head with wrong key");
    let err = open_err(&dir);
    assert!(
        err.to_string().contains("head checkpoint"),
        "expected head refusal, got: {err}"
    );
}

#[test]
fn open_refuses_head_with_foreign_hash() {
    let dir = scratch("open-head-foreign");
    let seq = {
        let mut store = open(&dir);
        store
            .append_decision(decision_input("req-1", 100, "allow", vec![], None))
            .expect("append");
        store.tail_seq()
    };
    let signing = SigningKey::from_bytes(&[7u8; 32]).expect("signing key");
    hydra_store::write_checkpoint(&dir.join("head.json"), seq, &"0".repeat(64), &signing)
        .expect("write foreign-hash head");
    let err = open_err(&dir);
    assert!(
        err.to_string().contains("head checkpoint"),
        "expected head refusal, got: {err}"
    );
}

#[test]
fn open_allows_head_at_valid_ancestor_and_reappends() {
    let dir = scratch("open-ancestor");
    let (anc_seq, anc_hash, verifying) = {
        let mut store = open(&dir);
        let v = store.verifying_key();
        store
            .append_decision(decision_input("req-1", 100, "allow", vec![], None))
            .expect("append 1");
        let anc = (
            store.tail_seq(),
            store.tail_hash().expect("tail hash").to_owned(),
        );
        store
            .append_decision(decision_input("req-2", 200, "allow", vec![], None))
            .expect("append 2");
        (anc.0, anc.1, v)
    };
    // Simulate a crash between the second batch's DB commit and its
    // checkpoint write: head still names the first batch's tail.
    let signing = SigningKey::from_bytes(&[7u8; 32]).expect("signing key");
    hydra_store::write_checkpoint(&dir.join("head.json"), anc_seq, &anc_hash, &signing)
        .expect("roll head back to ancestor");
    // The crash window must stay openable...
    let mut store = open(&dir);
    // ...and the next append re-advances the head past the ancestor.
    store
        .append_decision(decision_input("req-3", 300, "allow", vec![], None))
        .expect("append 3");
    let head =
        hydra_store::read_checkpoint(&dir.join("head.json"), &verifying).expect("head re-advanced");
    assert_eq!(head.seq, store.tail_seq());
    assert_eq!(Some(head.hash.as_str()), store.tail_hash());
    drop(store);
    assert!(
        verify(&dir, &verifying).is_ok(),
        "recovered store must verify"
    );
}

#[test]
fn open_fresh_empty_store_without_head_works() {
    let dir = scratch("open-fresh");
    let mut store = open(&dir);
    store
        .append_decision(decision_input("req-1", 100, "allow", vec![], None))
        .expect("append into fresh store");
    assert!(store.tail_seq() >= 2, "append must have sequenced events");
}
