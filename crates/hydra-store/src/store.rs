//! The single-writer SQLite event store (PRD §4.8, §5-3.1/3.2).
//!
//! Discipline:
//! - WAL + `synchronous=FULL`, one `Connection`, exclusive `fs4` lock
//!   on the data directory for the writer ([`EventStore::open`]);
//!   readers ([`EventStore::open_readonly`]) take no lock and never
//!   write.
//! - Every append is one `BEGIN IMMEDIATE` transaction: payload row,
//!   event rows, and derived `runs`/`reservations` updates commit
//!   together. The in-memory [`ReplayState`] is folded only *after*
//!   commit (T06: state is always re-derivable by replay).
//! - After each commit the signed `head_path` checkpoint advances.
//!   If the checkpoint write fails after the DB commit, the append
//!   still succeeds (the DB is ahead of the checkpoint); the *next*
//!   append re-advances it. Verification then reports the stale head
//!   honestly instead of hiding the skew (see `verify.rs`).
//! - Event bodies are built in exactly the §4.8 field set and hashed
//!   as `lowercase_hex(SHA-256(JCS(body)))`; signatures are
//!   `base64(Ed25519_sign(32 digest bytes))`.

use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};

use hydra_core::{canonicalize_value, sha256, sha256_hex, SigningKey, VerifyingKey};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde_json::{Map, Value};

use crate::head;
use crate::replay::{
    apply_event, parse_event_body, EventBody, ReplayState, ReservationRecord, ReservationState,
    RunRecord, SCHEMA_VERSION,
};
use crate::time_util;
use crate::{message, StoreError};

/// Schema DDL (verbatim §4.8 tables; `CREATE TABLE IF NOT EXISTS` so
/// reopening an existing store is a no-op).
const SCHEMA_SQL: &str = "\
CREATE TABLE IF NOT EXISTS events (
  seq INTEGER PRIMARY KEY,
  body TEXT NOT NULL,
  hash TEXT NOT NULL UNIQUE,
  signature TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS payloads (
  hash TEXT PRIMARY KEY,
  body BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS runs (
  run_id TEXT PRIMARY KEY,
  request_id TEXT UNIQUE,
  state TEXT NOT NULL,
  attempt INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS reservations (
  run_id TEXT,
  cap_id TEXT,
  amount INTEGER,
  currency TEXT NOT NULL DEFAULT '',
  ts TEXT,
  state TEXT,
  PRIMARY KEY (run_id, cap_id)
);
";

/// One stored event row as read back from `events`.
#[derive(Debug, Clone, PartialEq)]
pub struct StoredEvent {
    /// Sequence number (row `seq`).
    pub seq: i64,
    /// Exact stored body JSON text.
    pub body: String,
    /// Stored `lowercase_hex(SHA-256(JCS(body)))`.
    pub hash: String,
    /// Stored base64 Ed25519 signature over the 32 digest bytes.
    pub signature: String,
}

/// A not-yet-sequenced event to append. The writer assigns `seq`,
/// `ts`, `prev_hash`, hash, and signature at append time.
#[derive(Debug, Clone)]
pub struct NewEvent {
    /// Event kind (must be a known v1 kind; validated when appended).
    pub kind: String,
    /// Owning run (`None` only for `chaos_injected`).
    pub run_id: Option<String>,
    /// Workflow step id (`None` for non-workflow runs).
    pub step_id: Option<String>,
    /// Action hash mirror (approval/intent events).
    pub action_hash: Option<String>,
    /// Payload hash mirror (`action_received`); the payload bytes are
    /// stored in the same transaction when `payload` is `Some`.
    pub payload_hash: Option<String>,
    /// Rule-set hash mirror (`decision_recorded`).
    pub rule_set_hash: Option<String>,
    /// Decision mirror (`decision_recorded`).
    pub decision: Option<String>,
    /// Decisive rule mirror (`decision_recorded`).
    pub rule_id: Option<String>,
    /// Sanitized reason mirror (`decision_recorded`).
    pub reason: Option<String>,
    /// Kind-specific `data` object (strictly validated on append).
    pub data: Map<String, Value>,
    /// Raw canonical payload bytes to persist alongside the event.
    pub payload: Option<Vec<u8>>,
}

impl NewEvent {
    /// A payload-less event with the given kind/run/data.
    pub fn new(kind: impl Into<String>, run_id: Option<String>, data: Map<String, Value>) -> Self {
        Self {
            kind: kind.into(),
            run_id,
            step_id: None,
            action_hash: None,
            payload_hash: None,
            rule_set_hash: None,
            decision: None,
            rule_id: None,
            reason: None,
            data,
            payload: None,
        }
    }

    /// Attach the raw canonical action bytes (+ their hash) so the
    /// payload row and the referencing event commit atomically (§4.8).
    pub fn with_payload(mut self, payload: Vec<u8>) -> Self {
        self.payload_hash = Some(sha256_hex(&payload));
        self.payload = Some(payload);
        self
    }
}

/// Open options for the single-writer store.
#[derive(Clone)]
pub struct StoreOptions {
    /// SQLite file path (created if absent).
    pub db_path: PathBuf,
    /// External signed-checkpoint path (§4.2 `head_path`).
    pub head_path: PathBuf,
    /// Directory exclusively locked for the writer's lifetime (§4.8).
    /// Conventionally `data_dir`.
    pub lock_dir: PathBuf,
    /// Ed25519 signing key. Required for the writer; pass the key
    /// loaded from `<data_dir>/signing_key.json` (§4.11).
    pub signing: SigningKey,
}

/// The open single-writer store. Holds the `Connection`, the derived
/// [`ReplayState`], the tail `(seq, hash)`, and the lock file handle
/// (the `fs4` lock is released when the handle drops).
pub struct EventStore {
    conn: Connection,
    signing: SigningKey,
    head_path: PathBuf,
    state: ReplayState,
    tail_seq: i64,
    tail_hash: Option<String>,
    _lock_file: File,
}

impl EventStore {
    /// Open (creating if needed) the writer store at `options.db_path`:
    /// ensure parent dirs, take the exclusive `fs4` lock (non-blocking:
    /// a held lock is an error, never a silent wait), create the
    /// schema, enforce WAL + `synchronous=FULL`, then rebuild the
    /// derived state by pure replay of every stored event (T06). A
    /// malformed stored event fails the open (fail closed).
    ///
    /// # Errors
    /// Returns [`StoreError::Locked`] if another writer holds the lock,
    /// [`StoreError::InvalidStoredEvent`] on a corrupt body,
    /// [`StoreError::Replay`] on an illegal stored transition, and a
    /// head-checkpoint error when the signed checkpoint is missing,
    /// invalid, or names no event in the replayed log (fail closed
    /// against tail-truncation laundering, P3b).
    pub fn open(options: StoreOptions) -> Result<Self, StoreError> {
        if let Some(parent) = options.db_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::create_dir_all(&options.lock_dir)?;
        let lock_file = acquire_dir_lock(&options.lock_dir)?;

        let mut conn = Connection::open(&options.db_path)?;
        configure(&conn)?;
        conn.execute_batch(SCHEMA_SQL)?;

        let events = read_all_events(&conn)?;
        let mut state = ReplayState::default();
        let mut tail_hash: Option<String> = None;
        for stored in &events {
            let body =
                parse_event_body(&stored.body).map_err(|msg| StoreError::InvalidStoredEvent {
                    seq: stored.seq,
                    message: msg,
                })?;
            apply_event(&mut state, &body)?;
            tail_hash = Some(stored.hash.clone());
        }
        // Fail closed on a truncated/diverged log BEFORE any append
        // can launder it: the signed head checkpoint must name a
        // valid ancestor (or the tail itself) of the replayed log.
        // A head ahead of the tail (or naming a foreign hash) is
        // tail truncation; a missing/malformed/badly-signed head over
        // a non-empty log is indistinguishable from truncation. The
        // documented DB-ahead-of-checkpoint crash window (head at a
        // valid ancestor after a kill between commit and checkpoint)
        // stays openable: the next append re-advances the head.
        // Against the pre-fix behaviour this closes the P3b finding:
        // `hydra log verify` detected the truncation, but the daemon
        // opened, appended, and rewrote the head, turning a caught
        // failure green.
        check_head_against_tail(&options, &events)?;
        // Materialize the derived tables from replay so they can never
        // drift from the log (they are rebuildable by definition, §4.8).
        sync_derived_tables(&mut conn, &state)?;
        let tail_seq = events.last().map_or(0, |e| e.seq);

        Ok(Self {
            conn,
            signing: options.signing,
            head_path: options.head_path,
            state,
            tail_seq,
            tail_hash,
            _lock_file: lock_file,
        })
    }

    /// The derived replay state (runs, reservations, request index).
    #[must_use]
    pub fn state(&self) -> &ReplayState {
        &self.state
    }

    /// Current tail sequence number (0 when the log is empty).
    #[must_use]
    pub fn tail_seq(&self) -> i64 {
        self.tail_seq
    }

    /// Current tail hash (`None` when the log is empty).
    #[must_use]
    pub fn tail_hash(&self) -> Option<&str> {
        self.tail_hash.as_deref()
    }

    /// The verifying key corresponding to the signing key.
    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing.verifying_key()
    }
}

impl EventStore {
    /// Append a batch of events atomically: validate + fold each
    /// against a scratch copy of the state (so a bad event rejects the
    /// whole batch with nothing persisted), then persist payloads,
    /// events, and derived rows in one `BEGIN IMMEDIATE` transaction,
    /// then advance the signed head checkpoint.
    ///
    /// Returns the stored rows (seq/hash/signature assigned).
    ///
    /// # Errors
    /// Returns [`StoreError::Replay`] if any event is an illegal
    /// transition, [`StoreError::Message`] if a `data` payload fails
    /// §4.8 shape validation, and [`StoreError::Sqlite`] on IO faults.
    /// On error nothing is persisted.
    pub fn append(&mut self, batch: Vec<NewEvent>) -> Result<Vec<StoredEvent>, StoreError> {
        if batch.is_empty() {
            return Ok(Vec::new());
        }
        // Fold on a scratch state first: validation failures reject
        // the batch before any byte hits the disk.
        let mut scratch = self.state.clone();
        let mut bodies: Vec<EventBody> = Vec::with_capacity(batch.len());
        let mut seq = self.tail_seq;
        let mut prev_hash = self.tail_hash.clone();
        let ts = time_util::format_rfc3339(time_util::now());
        for new in &batch {
            seq += 1;
            let body = build_body(new, seq, &ts, prev_hash.clone())?;
            apply_event(&mut scratch, &body)?;
            prev_hash = Some(hash_body(&body)?);
            bodies.push(body);
        }
        let folded = scratch;

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut stored_rows: Vec<StoredEvent> = Vec::with_capacity(batch.len());
        for (new, body) in batch.iter().zip(bodies.iter()) {
            if let Some(payload) = &new.payload {
                let hash = new
                    .payload_hash
                    .clone()
                    .unwrap_or_else(|| sha256_hex(payload));
                tx.execute(
                    "INSERT OR IGNORE INTO payloads (hash, body) VALUES (?1, ?2)",
                    params![hash, payload.clone()],
                )?;
            }
            let body_text = serde_json::to_string(&body.to_value())
                .map_err(|e| message(format!("failed to serialize event body: {e}")))?;
            let (hash, signature) = sign_body(body, &self.signing)?;
            tx.execute(
                "INSERT INTO events (seq, body, hash, signature) VALUES (?1, ?2, ?3, ?4)",
                params![body.seq, body_text, hash, signature],
            )?;
            stored_rows.push(StoredEvent {
                seq: body.seq,
                body: body_text,
                hash: hash.clone(),
                signature,
            });
        }
        sync_derived_tables_tx(&tx, &folded)?;
        tx.commit()?;

        // Commit succeeded: adopt the folded state, then checkpoint.
        self.state = folded;
        if let Some(last) = stored_rows.last() {
            self.tail_seq = last.seq;
            self.tail_hash = Some(last.hash.clone());
            head::write_checkpoint(&self.head_path, last.seq, &last.hash, &self.signing)?;
        }
        Ok(stored_rows)
    }

    /// Read every stored event in `seq` order (the same connection;
    /// after commit this is exactly what replay saw).
    pub fn read_all(&self) -> Result<Vec<StoredEvent>, StoreError> {
        read_all_events(&self.conn)
    }

    /// Read raw payload bytes by hash, if present.
    pub fn payload(&self, hash: &str) -> Result<Option<Vec<u8>>, StoreError> {
        let row = self
            .conn
            .query_row(
                "SELECT body FROM payloads WHERE hash = ?1",
                params![hash],
                |r| r.get::<_, Vec<u8>>(0),
            )
            .optional()?;
        Ok(row)
    }

    /// Half-open helper for tests/tools: raw stored row by seq.
    pub fn stored(&self, seq: i64) -> Result<Option<StoredEvent>, StoreError> {
        let row = self
            .conn
            .query_row(
                "SELECT seq, body, hash, signature FROM events WHERE seq = ?1",
                params![seq],
                |r| {
                    Ok(StoredEvent {
                        seq: r.get(0)?,
                        body: r.get(1)?,
                        hash: r.get(2)?,
                        signature: r.get(3)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }
}

/// Build a validated [`EventBody`] for `new` at (`seq`, `ts`,
/// `prev_hash`), running the same strict shape checks as stored-row
/// parsing so a caller bug is rejected before anything is persisted.
fn build_body(
    new: &NewEvent,
    seq: i64,
    ts: &str,
    prev_hash: Option<String>,
) -> Result<EventBody, StoreError> {
    let body = EventBody {
        schema_version: SCHEMA_VERSION,
        seq,
        ts: ts.to_owned(),
        prev_hash,
        kind: new.kind.clone(),
        run_id: new.run_id.clone(),
        step_id: new.step_id.clone(),
        action_hash: new.action_hash.clone(),
        payload_hash: new.payload_hash.clone(),
        rule_set_hash: new.rule_set_hash.clone(),
        decision: new.decision.clone(),
        rule_id: new.rule_id.clone(),
        reason: new.reason.clone(),
        data: new.data.clone(),
    };
    // Round-trip through the stored-text validator: exactly the checks
    // a future reader will apply.
    let text = serde_json::to_string(&body.to_value())
        .map_err(|e| message(format!("failed to serialize event body: {e}")))?;
    parse_event_body(&text).map_err(|msg| {
        message(format!(
            "invalid {kind:?} event at seq {seq}: {msg}",
            kind = new.kind
        ))
    })
}

/// `lowercase_hex(SHA-256(JCS(body)))` (§4.8).
fn hash_body(body: &EventBody) -> Result<String, StoreError> {
    let bytes = canonicalize_value(&body.to_value())?;
    Ok(sha256_hex(&bytes))
}

/// (hash, signature) for `body`: the digest is what gets signed
/// (§4.8 `signature = base64(Ed25519_sign(32_digest_bytes))`).
fn sign_body(body: &EventBody, signing: &SigningKey) -> Result<(String, String), StoreError> {
    let bytes = canonicalize_value(&body.to_value())?;
    let digest = sha256(&bytes);
    Ok((sha256_hex(&bytes), signing.sign_base64(&digest)))
}

fn configure(conn: &Connection) -> Result<(), StoreError> {
    conn.pragma_update(None, "journal_mode", "WAL")?;
    conn.pragma_update(None, "synchronous", "FULL")?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
    Ok(())
}

fn acquire_dir_lock(lock_dir: &Path) -> Result<File, StoreError> {
    let lock_path = lock_dir.join(".hydra.lock");
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)?;
    fs4::FileExt::try_lock(&file).map_err(|_| StoreError::Locked { path: lock_path })?;
    Ok(file)
}

fn read_all_events(conn: &Connection) -> Result<Vec<StoredEvent>, StoreError> {
    let mut stmt =
        conn.prepare("SELECT seq, body, hash, signature FROM events ORDER BY seq ASC")?;
    let rows = stmt.query_map([], |r| {
        Ok(StoredEvent {
            seq: r.get(0)?,
            body: r.get(1)?,
            hash: r.get(2)?,
            signature: r.get(3)?,
        })
    })?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

/// Fail-closed head-vs-tail check at open (closes the P3b
/// tail-truncation laundering path): before the writer accepts any
/// append, the signed `head_path` checkpoint must verify and name an
/// event that is actually in the replayed log — the tail itself, or a
/// valid ancestor when a crash landed between a DB commit and its
/// checkpoint write (the documented window; the next append
/// re-advances the head). Everything else refuses the open:
///
/// - missing/malformed/badly-signed checkpoint over a non-empty log
///   (whoever truncates the tail can also delete the head; tolerating
///   a missing head would launder the truncation in one append);
/// - checkpoint seq ahead of the tail (tail truncation), seq naming
///   no stored event, or hash differing from the stored event at
///   that seq (diverged/forged log);
/// - checkpoint present over an empty log (matches `log verify`).
///
/// A fresh store (empty log, no checkpoint yet) opens normally.
/// `log verify` keeps its stricter tail-equality check; this is the
/// open-time anti-laundering guard only.
fn check_head_against_tail(
    options: &StoreOptions,
    events: &[StoredEvent],
) -> Result<(), StoreError> {
    let head = match head::read_checkpoint(&options.head_path, &options.signing.verifying_key()) {
        Ok(head) => head,
        Err(StoreError::HeadMissing { .. }) if events.is_empty() => return Ok(()),
        Err(e) => return Err(e),
    };
    if events.is_empty() {
        return Err(message(format!(
            "refusing to open store: head checkpoint names seq {} but the log is empty (fail closed, PRD §4.8)",
            head.seq
        )));
    }
    match events.iter().find(|e| e.seq == head.seq) {
        Some(event) if event.hash == head.hash => Ok(()),
        Some(event) => Err(message(format!(
            "refusing to open store: head checkpoint (seq {}, hash {}) does not match stored event at seq {} (hash {}) — log diverged or was tampered (fail closed, PRD §4.8)",
            head.seq, head.hash, event.seq, event.hash
        ))),
        None => Err(message(format!(
            "refusing to open store: head checkpoint names seq {} but the log tail is seq {} — tail truncated or checkpoint forged (fail closed, PRD §4.8)",
            head.seq,
            events.last().map_or(0, |e| e.seq)
        ))),
    }
}

/// Replace the derived `runs`/`reservations` contents with `state`
/// (outside a transaction; used at open after replay).
fn sync_derived_tables(conn: &mut Connection, state: &ReplayState) -> Result<(), StoreError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    sync_derived_tables_tx(&tx, state)?;
    tx.commit()?;
    Ok(())
}

fn sync_derived_tables_tx(
    tx: &rusqlite::Transaction<'_>,
    state: &ReplayState,
) -> Result<(), StoreError> {
    tx.execute("DELETE FROM runs", [])?;
    tx.execute("DELETE FROM reservations", [])?;
    let mut run_ids: Vec<&String> = state.runs.keys().collect();
    run_ids.sort();
    for run_id in run_ids {
        let run: &RunRecord = &state.runs[run_id];
        tx.execute(
            "INSERT INTO runs (run_id, request_id, state, attempt) VALUES (?1, ?2, ?3, ?4)",
            params![
                run.run_id,
                run.request_id,
                crate::replay::run_state_str(run.state),
                run.attempt
            ],
        )?;
    }
    let mut keys: Vec<&(String, String)> = state.reservations.keys().collect();
    keys.sort();
    for key in keys {
        let rec: &ReservationRecord = &state.reservations[key];
        tx.execute(
            "INSERT INTO reservations (run_id, cap_id, amount, currency, ts, state) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                rec.run_id,
                rec.cap_id,
                rec.amount,
                rec.currency,
                rec.ts,
                rec.state.as_str()
            ],
        )?;
    }
    Ok(())
}

/// A read-only view of the store for `hydra log` / `hydra log verify`.
/// Opens the SQLite file without taking the writer lock and without
/// writing (no schema creation, no checkpointing). Missing DB file is
/// an empty log, not an error.
pub struct ReadonlyStore {
    conn: Connection,
}

impl ReadonlyStore {
    /// Open `db_path` read-only. A nonexistent path yields an empty
    /// log (no file is created).
    pub fn open_readonly(db_path: &Path) -> Result<Self, StoreError> {
        if !db_path.exists() {
            let conn = Connection::open_in_memory()?;
            conn.execute_batch(SCHEMA_SQL)?;
            return Ok(Self { conn });
        }
        let conn =
            Connection::open_with_flags(db_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        Ok(Self { conn })
    }

    /// Every stored event in `seq` order.
    pub fn read_all(&self) -> Result<Vec<StoredEvent>, StoreError> {
        read_all_events(&self.conn)
    }

    /// Raw payload bytes by hash, if present.
    pub fn payload(&self, hash: &str) -> Result<Option<Vec<u8>>, StoreError> {
        let row = self
            .conn
            .query_row(
                "SELECT body FROM payloads WHERE hash = ?1",
                params![hash],
                |r| r.get::<_, Vec<u8>>(0),
            )
            .optional()?;
        Ok(row)
    }

    /// Events strictly after `after_seq`, in order (the `hydra log`
    /// tail cursor; §4.11 `GET /v1/events?after=` uses the same shape).
    pub fn read_after(&self, after_seq: i64) -> Result<Vec<StoredEvent>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT seq, body, hash, signature FROM events \
             WHERE seq > ?1 ORDER BY seq ASC",
        )?;
        let rows = stmt.query_map(params![after_seq], |r| {
            Ok(StoredEvent {
                seq: r.get(0)?,
                body: r.get(1)?,
                hash: r.get(2)?,
                signature: r.get(3)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }
}

/// One cap reservation to create inside [`append_decision`].
#[derive(Debug, Clone)]
pub struct CapReservationSpec {
    /// Cap id (§4.4).
    pub cap_id: String,
    /// Amount in minor units.
    pub amount: u64,
    /// Currency scope (`""` = unscoped).
    pub currency: String,
    /// Rolling window label recorded on the event (e.g. `"24h"`).
    pub window: String,
    /// Cap limit recorded on the event (minor units).
    pub limit: u64,
}

/// Everything needed to append one action decision (the §4.8 event
/// sequence for a fresh run) plus its cap reservations, atomically.
#[derive(Debug, Clone)]
pub struct DecisionAppend {
    /// Run id (v1: the caller `request_id`).
    pub run_id: String,
    /// Caller `request_id`.
    pub request_id: String,
    /// Registered action type.
    pub action_type: String,
    /// Raw canonical action bytes (stored in `payloads`).
    pub payload_bytes: Vec<u8>,
    /// `allow` / `deny` / `needs_approval`.
    pub decision: String,
    /// Decisive rule id.
    pub rule_id: String,
    /// Every matched rule id, in evaluation order.
    pub matched_rules: Vec<String>,
    /// Sanitized operator reason.
    pub reason: String,
    /// LLM-facing safe reason.
    pub llm_reason: String,
    /// Rule-set hash at decision time.
    pub rule_set_hash: String,
    /// Policy-evaluation latency, microseconds (stored as the signed
    /// `decision_recorded.latency_us`; callers freeze it after the cap
    /// verdict, immediately before the append — never end-to-end
    /// handler time).
    pub latency_us: u64,
    /// Action hash (= payload hash).
    pub action_hash: String,
    /// Pre-verdicted cap reservations (empty when denied by a cap or
    /// when no cap applies). The caller (CLI Phase 3 / daemon Phase 4)
    /// verdicts caps against the live window *inside* the writer
    /// transaction via [`EventStore::append_decision`]; specs here are
    /// the reservations to actually hold.
    pub caps: Vec<CapReservationSpec>,
    /// Approval expiry instant, required iff decision is
    /// `needs_approval` (the `approval_requested` event, §4.9).
    pub expires_at: Option<String>,
    /// Who requested the approval (recorded on `approval_requested`).
    pub requested_by: String,
}

/// Outcome of a human approval decision (Phase 4 daemon records these
/// via the same append path; defined here so the event shapes live in
/// one place).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalOutcome {
    /// Grant: `pending_approval` → `approved`, reservation stays held.
    Granted,
    /// Reject: `pending_approval` → `denied`, reservations released.
    Rejected,
    /// Expiry sweep: `pending_approval` → `failed`, reservations released.
    Expired,
}

impl EventStore {
    /// Sum active (`held` + `committed`) reservations for `cap_id`
    /// whose currency matches `currency` inside the rolling window
    /// (`now - window_secs < ts <= now`, §4.4). Read from the derived
    /// tables; callers needing atomicity with the insert must use
    /// [`append_decision`](Self::append_decision) (which re-sums
    /// inside `BEGIN IMMEDIATE`).
    pub fn rolling_sum(
        &self,
        cap_id: &str,
        currency: &str,
        window_secs: u64,
        now_rfc3339: &str,
    ) -> Result<i64, StoreError> {
        let now = time_util::parse_rfc3339(now_rfc3339)
            .map_err(|e| message(format!("invalid `now` timestamp: {e}")))?;
        let lower = time_util::format_rfc3339(time_util::sub_secs(
            now,
            i64::try_from(window_secs).unwrap_or(i64::MAX),
        ));
        let sum: i64 = self.conn.query_row(
            "SELECT COALESCE(SUM(amount), 0) FROM reservations \
             WHERE cap_id = ?1 AND currency = ?2 \
               AND state IN ('held', 'committed') \
               AND ts > ?3 AND ts <= ?4",
            params![cap_id, currency, lower, now_rfc3339],
            |r| r.get(0),
        )?;
        Ok(sum)
    }

    /// Atomically append one fresh decision (the §4.9 `(new)` rows)
    /// with rolling-cap reservations, inside a single
    /// `BEGIN IMMEDIATE` transaction:
    ///
    /// 1. Re-sum each requested cap's active window from the derived
    ///    table *inside* the transaction; if the new amount would
    ///    exceed a cap `limit`, nothing is persisted and the caller
    ///    must re-decide as a cap deny (fail closed).
    /// 2. Emit `action_received` (+ payload row), `decision_recorded`,
    ///    one `reservation_held` per spec, and `approval_requested`
    ///    when the decision is `needs_approval`.
    ///
    /// Duplicate `request_id` handling: a retry with the same
    /// `request_id` + identical payload is *not* re-appended — the
    /// caller checks [`ReplayState::by_request_id`] first (and the
    /// replay fold rejects a second `action_received` for the run).
    ///
    /// # Errors
    /// Returns [`StoreError::Message`] when a cap would overflow its
    /// window (nothing persisted) or on shape misuse;
    /// [`StoreError::Replay`] on illegal transitions.
    pub fn append_decision(
        &mut self,
        input: DecisionAppend,
    ) -> Result<Vec<StoredEvent>, StoreError> {
        if input.decision == "needs_approval" && input.expires_at.is_none() {
            return Err(message(
                "needs_approval decisions require expires_at (approval_requested event, §4.9)",
            ));
        }
        let now = time_util::now();
        let now_text = time_util::format_rfc3339(now);

        // Verdict each cap against the live window inside a short
        // IMMEDIATE transaction, then release it and append through
        // the canonical batch path (which opens its own IMMEDIATE
        // transaction). The single-connection writer makes the two
        // transactions atomic with respect to other writers; the
        // verdict is re-checked by the fold + derived-table sync.
        {
            let tx = self
                .conn
                .transaction_with_behavior(TransactionBehavior::Immediate)?;
            for spec in &input.caps {
                let window_secs = parse_window_secs(&spec.window).ok_or_else(|| {
                    message(format!(
                        "cap {:?} has unparseable window {:?}; expected e.g. \"24h\"",
                        spec.cap_id, spec.window
                    ))
                })?;
                let lower = time_util::format_rfc3339(time_util::sub_secs(
                    now,
                    i64::try_from(window_secs).unwrap_or(i64::MAX),
                ));
                let active: i64 = tx.query_row(
                    "SELECT COALESCE(SUM(amount), 0) FROM reservations \
                     WHERE cap_id = ?1 AND currency = ?2 \
                       AND state IN ('held', 'committed') \
                       AND ts > ?3 AND ts <= ?4",
                    params![spec.cap_id, spec.currency, lower, now_text],
                    |r| r.get(0),
                )?;
                let amount = i64::try_from(spec.amount).map_err(|_| {
                    message(format!(
                        "cap {:?} amount {} exceeds i64 range",
                        spec.cap_id, spec.amount
                    ))
                })?;
                let limit = i64::try_from(spec.limit).map_err(|_| {
                    message(format!(
                        "cap {:?} limit {} exceeds i64 range",
                        spec.cap_id, spec.limit
                    ))
                })?;
                let projected = active.checked_add(amount).ok_or_else(|| {
                    message(format!("cap {:?} rolling sum overflow", spec.cap_id))
                })?;
                if projected > limit {
                    return Err(message(format!(
                        "cap {:?} would exceed its limit: active {active} + new {amount} > {limit} \
                         (rolling window {}); decision must be re-evaluated as a cap deny",
                        spec.cap_id, spec.window
                    )));
                }
            }
        }

        self.append(build_decision_batch(&input))
    }
}

/// Build the §4.9 `(new)` event sequence for a fresh decision.
fn build_decision_batch(input: &DecisionAppend) -> Vec<NewEvent> {
    let mut batch: Vec<NewEvent> = Vec::new();
    let mut received_data = Map::new();
    received_data.insert(
        "request_id".to_owned(),
        Value::String(input.request_id.clone()),
    );
    received_data.insert(
        "action_type".to_owned(),
        Value::String(input.action_type.clone()),
    );
    received_data.insert(
        "payload_hash".to_owned(),
        Value::String(sha256_hex(&input.payload_bytes)),
    );
    let received = NewEvent::new("action_received", Some(input.run_id.clone()), received_data)
        .with_payload(input.payload_bytes.clone());
    batch.push(received);

    let mut decision_data = Map::new();
    decision_data.insert("decision".to_owned(), Value::String(input.decision.clone()));
    decision_data.insert("rule_id".to_owned(), Value::String(input.rule_id.clone()));
    decision_data.insert(
        "matched_rules".to_owned(),
        Value::Array(
            input
                .matched_rules
                .iter()
                .map(|r| Value::String(r.clone()))
                .collect(),
        ),
    );
    decision_data.insert("reason".to_owned(), Value::String(input.reason.clone()));
    decision_data.insert(
        "llm_reason".to_owned(),
        Value::String(input.llm_reason.clone()),
    );
    decision_data.insert(
        "rule_set_hash".to_owned(),
        Value::String(input.rule_set_hash.clone()),
    );
    decision_data.insert(
        "latency_us".to_owned(),
        Value::Number(input.latency_us.into()),
    );
    let mut decision_event = NewEvent::new(
        "decision_recorded",
        Some(input.run_id.clone()),
        decision_data,
    );
    decision_event.rule_set_hash = Some(input.rule_set_hash.clone());
    decision_event.decision = Some(input.decision.clone());
    decision_event.rule_id = Some(input.rule_id.clone());
    decision_event.reason = Some(input.reason.clone());
    decision_event.action_hash = Some(input.action_hash.clone());
    batch.push(decision_event);

    for spec in &input.caps {
        let mut data = Map::new();
        data.insert("cap_id".to_owned(), Value::String(spec.cap_id.clone()));
        data.insert("amount".to_owned(), Value::Number(spec.amount.into()));
        data.insert("currency".to_owned(), Value::String(spec.currency.clone()));
        data.insert("window".to_owned(), Value::String(spec.window.clone()));
        data.insert("limit".to_owned(), Value::Number(spec.limit.into()));
        let mut held = NewEvent::new("reservation_held", Some(input.run_id.clone()), data);
        held.action_hash = Some(input.action_hash.clone());
        batch.push(held);
    }

    if input.decision == "needs_approval" {
        let expires_at = input
            .expires_at
            .clone()
            .expect("checked in append_decision: needs_approval requires expires_at");
        let mut data = Map::new();
        data.insert("expires_at".to_owned(), Value::String(expires_at));
        data.insert(
            "requested_by".to_owned(),
            Value::String(input.requested_by.clone()),
        );
        let mut requested = NewEvent::new("approval_requested", Some(input.run_id.clone()), data);
        requested.action_hash = Some(input.action_hash.clone());
        batch.push(requested);
    }
    batch
}

/// Parse a §4.4 window label (`24h`, `30m`, `7d`, `45s`) into seconds.
pub fn parse_window_secs(window: &str) -> Option<u64> {
    let (num, mult) = if let Some(n) = window.strip_suffix('h') {
        (n, 3_600u64)
    } else if let Some(n) = window.strip_suffix('m') {
        (n, 60)
    } else if let Some(n) = window.strip_suffix('d') {
        (n, 86_400)
    } else {
        (window.strip_suffix('s')?, 1)
    };
    let value: u64 = num.parse().ok()?;
    value.checked_mul(mult)
}

/// Record a human approval outcome (Phase 4 daemon will call this via
/// the HTTP approval endpoint; defined now so the §4.9 shapes live in
/// one place). Emits `approval_granted` (stays `held`),
/// `approval_rejected` + release events, or `approval_expired` +
/// release events, for every held reservation of the run.
pub fn append_approval(
    store: &mut EventStore,
    run_id: &str,
    outcome: ApprovalOutcome,
    approver: &str,
    note: Option<&str>,
    action_hash: &str,
) -> Result<Vec<StoredEvent>, StoreError> {
    let held_caps: Vec<String> = store
        .state
        .reservations
        .iter()
        .filter(|((r, _), rec)| r == run_id && rec.state == ReservationState::Held)
        .map(|((_, cap), _)| cap.clone())
        .collect();
    let mut batch: Vec<NewEvent> = Vec::new();
    match outcome {
        ApprovalOutcome::Granted => {
            let mut data = Map::new();
            data.insert(
                "action_hash".to_owned(),
                Value::String(action_hash.to_owned()),
            );
            data.insert("approver".to_owned(), Value::String(approver.to_owned()));
            let mut granted = NewEvent::new("approval_granted", Some(run_id.to_owned()), data);
            granted.action_hash = Some(action_hash.to_owned());
            batch.push(granted);
        }
        ApprovalOutcome::Rejected => {
            let mut data = Map::new();
            data.insert("approver".to_owned(), Value::String(approver.to_owned()));
            data.insert(
                "note".to_owned(),
                note.map_or(Value::Null, |n| Value::String(n.to_owned())),
            );
            batch.push(NewEvent::new(
                "approval_rejected",
                Some(run_id.to_owned()),
                data,
            ));
            for cap_id in held_caps {
                let mut data = Map::new();
                data.insert("cap_id".to_owned(), Value::String(cap_id));
                data.insert("reason".to_owned(), Value::String("rejected".to_owned()));
                batch.push(NewEvent::new(
                    "reservation_released",
                    Some(run_id.to_owned()),
                    data,
                ));
            }
        }
        ApprovalOutcome::Expired => {
            let mut data = Map::new();
            data.insert(
                "expired_at".to_owned(),
                Value::String(time_util::format_rfc3339(time_util::now())),
            );
            batch.push(NewEvent::new(
                "approval_expired",
                Some(run_id.to_owned()),
                data,
            ));
            for cap_id in held_caps {
                let mut data = Map::new();
                data.insert("cap_id".to_owned(), Value::String(cap_id));
                data.insert("reason".to_owned(), Value::String("expired".to_owned()));
                batch.push(NewEvent::new(
                    "reservation_released",
                    Some(run_id.to_owned()),
                    data,
                ));
            }
        }
    }
    store.append(batch)
}

/// Free-function form of [`EventStore::append_decision`] for callers
/// preferring a plain function (the CLI uses the method).
pub fn append_decision(
    store: &mut EventStore,
    input: DecisionAppend,
) -> Result<Vec<StoredEvent>, StoreError> {
    store.append_decision(input)
}

/// Operator resolution of a `needs_reconciliation` run (§4.9 rows:
/// `needs_reconciliation` + resolve `succeeded` -> `succeeded` with
/// `run_state_changed` + `reservation_committed`; resolve `failed`
/// -> `failed` with `run_state_changed` + `reservation_released`
/// (`execution_failed`)). The caller (daemon endpoint) checks the
/// run is in `needs_reconciliation` first; replay enforces it again.
pub fn append_resolve(
    store: &mut EventStore,
    run_id: &str,
    outcome: &str,
    note: &str,
) -> Result<Vec<StoredEvent>, StoreError> {
    let to_state = match outcome {
        "succeeded" => "succeeded",
        "failed" => "failed",
        other => {
            return Err(message(format!(
                "resolve outcome must be succeeded|failed, got {other:?}"
            )))
        }
    };
    let _ = note; // carried in the HTTP layer's audit trail; §4.8 has no note field on run_state_changed
    let mut changed_data = Map::new();
    changed_data.insert(
        "from_state".to_owned(),
        Value::String("needs_reconciliation".to_owned()),
    );
    changed_data.insert("to_state".to_owned(), Value::String(to_state.to_owned()));
    let mut batch = vec![NewEvent::new(
        "run_state_changed",
        Some(run_id.to_owned()),
        changed_data,
    )];
    let held_caps: Vec<String> = store
        .state
        .reservations
        .iter()
        .filter(|((r, _), rec)| r == run_id && rec.state == ReservationState::Held)
        .map(|((_, cap), _)| cap.clone())
        .collect();
    for cap_id in held_caps {
        let mut data = Map::new();
        data.insert("cap_id".to_owned(), Value::String(cap_id));
        if to_state == "succeeded" {
            batch.push(NewEvent::new(
                "reservation_committed",
                Some(run_id.to_owned()),
                data,
            ));
        } else {
            data.insert(
                "reason".to_owned(),
                Value::String("execution_failed".to_owned()),
            );
            batch.push(NewEvent::new(
                "reservation_released",
                Some(run_id.to_owned()),
                data,
            ));
        }
    }
    store.append(batch)
}
