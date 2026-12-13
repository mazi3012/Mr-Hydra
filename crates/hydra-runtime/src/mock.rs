//! Mock in-process ledger connector (§4.2/§4.10).
//!
//! The §4.2 `mock` schema says "appends to a local ledger file in
//! `data_dir`". The ledger is one JSONL file per connector instance
//! (`<ledger_dir>/mock.jsonl`); each executed side effect is one line
//! `{request_id, action_type, idempotency_key, result}`.
//!
//! Crash safety (T14): the line is written **and fsynced before**
//! returning `Success`. After a process crash between the side effect
//! and the executor's `result_recorded` commit, the recovery re-execute
//! (idempotent connectors only) re-presents the same idempotency key;
//! `execute` first scans the ledger and, on a key hit, returns the
//! recorded result **without appending a second entry** — exactly one
//! ledger entry per key, across restarts (T14).
//!
//! With `idempotent: false` the executor never re-invokes after a crash
//! (it diverts to `needs_reconciliation`, §4.9) — the flag is reported
//! faithfully via [`Connector::idempotent`] and the ledger still dedupes
//! same-key calls within the process.

use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use async_trait::async_trait;
use hydra_core::ActionRequest;
use serde_json::{json, Value};

use crate::connector::{Connector, Outcome};

/// File-ledger mock connector.
pub struct MockConnector {
    ledger_path: PathBuf,
    idempotent: bool,
    /// Serializes ledger read-append cycles (the executor already
    /// serializes through the single-writer store lock, but the
    /// connector stays safe standalone).
    lock: Mutex<()>,
}

impl MockConnector {
    /// A mock connector appending to `<ledger_dir>/mock.jsonl`.
    /// `idempotent` is the validated §4.2 flag for this connector.
    #[must_use]
    pub fn new(ledger_dir: PathBuf, idempotent: bool) -> Self {
        Self {
            ledger_path: ledger_dir.join("mock.jsonl"),
            idempotent,
            lock: Mutex::new(()),
        }
    }

    /// The ledger file this connector appends to.
    #[must_use]
    pub fn ledger_path(&self) -> &Path {
        &self.ledger_path
    }

    /// Scan the ledger for `key`; `Some(result)` on a hit. A torn final
    /// line (crash mid-append) is ignored — the entry was never
    /// fsync-acknowledged, so the side effect is treated as not done.
    fn find(&self, key: &str) -> Option<Value> {
        let mut text = String::new();
        std::fs::File::open(&self.ledger_path)
            .ok()?
            .read_to_string(&mut text)
            .ok()?;
        for line in text.lines() {
            if let Ok(entry) = serde_json::from_str::<Value>(line) {
                if entry.get("idempotency_key").and_then(Value::as_str) == Some(key) {
                    if let Some(result) = entry.get("result") {
                        return Some(result.clone());
                    }
                }
            }
        }
        None
    }

    /// Append one entry and fsync before returning (T14 durability).
    fn append(&self, entry: &Value) -> Result<(), std::io::Error> {
        if let Some(parent) = self.ledger_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.ledger_path)?;
        writeln!(file, "{entry}")?;
        file.sync_all()?;
        Ok(())
    }
}
#[async_trait]
impl Connector for MockConnector {
    fn idempotent(&self) -> bool {
        self.idempotent
    }

    async fn execute(&self, action: &ActionRequest, key: &str) -> Outcome {
        let result = json!({
            "status": "ok",
            "action_type": action.action_type(),
            "request_id": action.request_id().as_str(),
            "idempotency_key": key,
        });
        let _guard = self.lock.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(existing) = self.find(key) {
            // Same key already executed (possibly before a crash):
            // return the recorded result, append nothing.
            return Outcome::Success(existing);
        }
        let entry = json!({
            "request_id": action.request_id().as_str(),
            "action_type": action.action_type(),
            "idempotency_key": key,
            "result": result,
        });
        match self.append(&entry) {
            // Mock's side effect IS the ledger append; an IO failure
            // means no side effect happened — a confirmed failure.
            Err(e) => Outcome::Failed(format!("mock ledger append failed: {e}")),
            Ok(()) => {
                crate::failpoint!("after_side_effect");
                Outcome::Success(result)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hydra_core::RequestId;

    fn action(request_id: &str) -> ActionRequest {
        ActionRequest::new(
            RequestId::parse(request_id).expect("valid request id"),
            "payment.create".to_owned(),
            serde_json::json!({"amount_minor": 100}),
        )
        .expect("fixture action must validate")
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "hydra-mock-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    #[tokio::test]
    async fn dedupe_same_key_one_entry_and_restart() {
        let dir = temp_dir("dedupe");
        let a = action("req-1");
        let c1 = MockConnector::new(dir.clone(), true);
        let o1 = c1.execute(&a, "key-1").await;
        let o2 = c1.execute(&a, "key-1").await;
        assert_eq!(o1, o2, "same key must return the recorded result");
        // Simulated restart: fresh connector over the same ledger dir.
        let c2 = MockConnector::new(dir.clone(), true);
        let o3 = c2.execute(&a, "key-1").await;
        assert_eq!(o1, o3, "dedupe must survive restart (T14)");
        let text = std::fs::read_to_string(dir.join("mock.jsonl")).unwrap();
        assert_eq!(text.lines().count(), 1, "exactly one ledger entry");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn different_keys_append_separately() {
        let dir = temp_dir("keys");
        let a = action("req-2");
        let c = MockConnector::new(dir.clone(), true);
        assert!(matches!(c.execute(&a, "k-a").await, Outcome::Success(_)));
        assert!(matches!(c.execute(&a, "k-b").await, Outcome::Success(_)));
        let text = std::fs::read_to_string(dir.join("mock.jsonl")).unwrap();
        assert_eq!(text.lines().count(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn idempotent_flag_is_config_driven() {
        let dir = temp_dir("flag");
        let a = action("req-3");
        assert!(MockConnector::new(dir.clone(), true).idempotent());
        assert!(!MockConnector::new(dir.clone(), false).idempotent());
        // Non-idempotent still executes (and dedupes) — the executor
        // gates *retries after crash*, not first execution (§4.9/T15).
        let o = MockConnector::new(dir.clone(), false)
            .execute(&a, "k")
            .await;
        assert!(matches!(o, Outcome::Success(_)));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
