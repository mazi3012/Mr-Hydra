//! Full-chain verification (`hydra log verify`, PRD §4.8/§5-3.3).
//!
//! [`verify_chain`] walks every stored event in `seq` order and checks,
//! per event: strict body shape ([`crate::replay::parse_event_body`]),
//! `seq` contiguity from 1, `prev_hash` linkage, recomputed
//! `SHA-256(JCS(body))` equality with the stored `hash`, the Ed25519
//! signature over the 32 digest bytes, payload presence + hash for
//! events carrying a `payload_hash`, and replay foldability
//! ([`crate::replay::apply_event`]). Finally it checks the signed
//! `head_path` checkpoint: the head's `{seq, hash}` must name the
//! actual tail event, which is what detects tail truncation (T08).
//!
//! The verifier is read-only: it never writes, never checkpoints, and
//! never takes the data-dir lock. Editing any byte of a body, hash, or
//! signature must surface as a failure (T07).

use std::path::Path;

use hydra_core::{canonicalize_value, VerifyingKey};
use serde_json::Value;

use crate::replay::{apply_event, parse_event_body, ReplayState};
use crate::{StoreError, StoredEvent};

/// One verification failure. `seq` is the offending event's sequence
/// number when known (`None` for head-level failures on an empty log).
#[derive(Debug, Clone, PartialEq)]
pub struct VerifyFailure {
    /// Sequence number the failure belongs to, if attributable.
    pub seq: Option<i64>,
    /// Failure category.
    pub kind: FailureKind,
    /// Human-readable detail.
    pub message: String,
}

/// Failure categories reported by [`verify_chain`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureKind {
    /// Body fails the strict §4.8 shape checks.
    InvalidBody,
    /// Sequence numbers are not contiguous from 1.
    SequenceGap,
    /// `prev_hash` does not equal the previous event's stored hash.
    PrevHashMismatch,
    /// Recomputed `SHA-256(JCS(body))` differs from the stored hash.
    HashMismatch,
    /// Ed25519 signature does not verify over the stored digest.
    SignatureMismatch,
    /// A `payload_hash` has no matching `payloads` row, or the row's
    /// bytes do not hash to it.
    PayloadMismatch,
    /// The event cannot be folded by pure replay (illegal transition,
    /// duplicate, unknown run/reservation).
    ReplayFailure,
    /// The signed `head_path` checkpoint is missing, malformed,
    /// badly signed, or does not name the actual tail event.
    HeadMismatch,
}

impl FailureKind {
    /// Short stable label for CLI output.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::InvalidBody => "invalid_body",
            Self::SequenceGap => "sequence_gap",
            Self::PrevHashMismatch => "prev_hash_mismatch",
            Self::HashMismatch => "hash_mismatch",
            Self::SignatureMismatch => "signature_mismatch",
            Self::PayloadMismatch => "payload_mismatch",
            Self::ReplayFailure => "replay_failure",
            Self::HeadMismatch => "head_mismatch",
        }
    }
}

/// The outcome of [`verify_chain`]. `ok` is `true` iff `failures` is
/// empty; the head check runs last and is reported like any other
/// failure so a single pass surfaces everything wrong.
#[derive(Debug, Clone, PartialEq)]
pub struct VerifyReport {
    /// All failures found (empty == chain fully valid).
    pub failures: Vec<VerifyFailure>,
    /// Number of events examined.
    pub events_checked: usize,
    /// Tail sequence number examined (`None` for an empty log).
    pub head_seq: Option<i64>,
}

impl VerifyReport {
    /// Whether the whole chain (including the head checkpoint) is valid.
    #[must_use]
    pub fn is_ok(&self) -> bool {
        self.failures.is_empty()
    }

    /// One-line summary for CLI output.
    #[must_use]
    pub fn summary(&self) -> String {
        if self.is_ok() {
            match self.head_seq {
                Some(seq) => format!(
                    "log verify OK: {} event(s) checked, head seq {seq} matches head_path",
                    self.events_checked
                ),
                None => format!(
                    "log verify OK: empty log ({} event(s) checked)",
                    self.events_checked
                ),
            }
        } else {
            let first = &self.failures[0];
            format!(
                "log verify FAILED: {} failure(s); first: seq {:?} {}: {}",
                self.failures.len(),
                first.seq,
                first.kind.as_str(),
                first.message
            )
        }
    }
}

fn failure(seq: Option<i64>, kind: FailureKind, message: impl Into<String>) -> VerifyFailure {
    VerifyFailure {
        seq,
        kind,
        message: message.into(),
    }
}

/// Verify the full chain over `events` (in `seq` order, as read from
/// the store) against `verifying` key and the signed checkpoint at
/// `head_path`. `payload_for` resolves a `payload_hash` to its stored
/// raw bytes (`None` = missing row).
///
/// This function is pure: no IO beyond reading `head_path`, no clock.
pub fn verify_chain<F>(
    events: &[StoredEvent],
    payload_for: F,
    verifying: &VerifyingKey,
    head_path: &Path,
) -> Result<VerifyReport, StoreError>
where
    F: Fn(&str) -> Option<Vec<u8>>,
{
    let mut failures: Vec<VerifyFailure> = Vec::new();
    let mut replay = ReplayState::default();
    let mut prev_hash: Option<String> = None;
    let mut expected_seq: i64 = 1;

    for stored in events {
        if stored.seq != expected_seq {
            failures.push(failure(
                Some(stored.seq),
                FailureKind::SequenceGap,
                format!(
                    "expected seq {expected_seq}, found {}; chain has a gap or reordering",
                    stored.seq
                ),
            ));
            expected_seq = stored.seq;
        }

        let body = match parse_event_body(&stored.body) {
            Ok(body) => body,
            Err(message) => {
                failures.push(failure(Some(stored.seq), FailureKind::InvalidBody, message));
                expected_seq = expected_seq.saturating_add(1);
                continue;
            }
        };

        if body.seq != stored.seq {
            failures.push(failure(
                Some(stored.seq),
                FailureKind::InvalidBody,
                format!(
                    "body seq {} does not match row seq {}",
                    body.seq, stored.seq
                ),
            ));
        }

        if body.prev_hash != prev_hash {
            failures.push(failure(
                Some(stored.seq),
                FailureKind::PrevHashMismatch,
                format!(
                    "prev_hash {:?} != previous stored hash {:?}",
                    body.prev_hash, prev_hash
                ),
            ));
        }

        // Recompute from the *stored* body Value (numbers normalized
        // through canonicalize_value exactly as on the write side), so
        // any byte-level edit is caught against the stored hash.
        let recomputed = recompute_hash(&stored.body);
        match &recomputed {
            Ok(digest_hex) if *digest_hex == stored.hash => {}
            Ok(digest_hex) => failures.push(failure(
                Some(stored.seq),
                FailureKind::HashMismatch,
                format!(
                    "recomputed hash {digest_hex} != stored hash {}",
                    stored.hash
                ),
            )),
            Err(message) => failures.push(failure(
                Some(stored.seq),
                FailureKind::HashMismatch,
                format!("cannot canonicalize body for hashing: {message}"),
            )),
        }

        match decode_hex32(&stored.hash) {
            Ok(digest) => {
                if let Err(e) = verifying.verify_base64(&digest, &stored.signature) {
                    failures.push(failure(
                        Some(stored.seq),
                        FailureKind::SignatureMismatch,
                        format!("signature verification failed: {e}"),
                    ));
                }
            }
            Err(message) => failures.push(failure(
                Some(stored.seq),
                FailureKind::HashMismatch,
                message,
            )),
        }

        if let Some(payload_hash) = &body.payload_hash {
            match payload_for(payload_hash) {
                None => failures.push(failure(
                    Some(stored.seq),
                    FailureKind::PayloadMismatch,
                    format!("payload_hash {payload_hash} has no payloads row"),
                )),
                Some(bytes) => {
                    let actual = hydra_core::sha256_hex(&bytes);
                    if actual != *payload_hash {
                        failures.push(failure(
                            Some(stored.seq),
                            FailureKind::PayloadMismatch,
                            format!("payload bytes hash to {actual}, expected {payload_hash}"),
                        ));
                    }
                }
            }
        }

        if let Err(error) = apply_event(&mut replay, &body) {
            failures.push(failure(
                Some(stored.seq),
                FailureKind::ReplayFailure,
                format!("replay rejected event: {error}"),
            ));
        }

        prev_hash = Some(stored.hash.clone());
        expected_seq = expected_seq.saturating_add(1);
    }

    let head_seq = events.last().map(|e| e.seq);
    check_head(events, verifying, head_path, &mut failures);

    Ok(VerifyReport {
        failures,
        events_checked: events.len(),
        head_seq,
    })
}

/// Recompute `lowercase_hex(SHA-256(JCS(body_value)))` from the stored
/// body text.
fn recompute_hash(body_text: &str) -> Result<String, String> {
    let value: Value = serde_json::from_str(body_text).map_err(|e| format!("invalid JSON: {e}"))?;
    let bytes = canonicalize_value(&value).map_err(|e| e.to_string())?;
    Ok(hydra_core::sha256_hex(&bytes))
}

fn decode_hex32(text: &str) -> Result<[u8; 32], String> {
    if text.len() != 64 {
        return Err(format!(
            "stored hash must be 64 hex chars, got {} chars",
            text.len()
        ));
    }
    let mut out = [0u8; 32];
    let bytes = text.as_bytes();
    for (i, pair) in bytes.chunks(2).enumerate() {
        let hi = hex_val(pair[0])?;
        let lo = hex_val(pair[1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_val(byte: u8) -> Result<u8, String> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(format!("invalid hex byte {:?}", byte as char)),
    }
}

fn check_head(
    events: &[StoredEvent],
    verifying: &VerifyingKey,
    head_path: &Path,
    failures: &mut Vec<VerifyFailure>,
) {
    let head = match crate::head::read_checkpoint(head_path, verifying) {
        Ok(head) => head,
        Err(StoreError::HeadMissing { path }) => {
            if events.is_empty() {
                return;
            }
            failures.push(failure(
                None,
                FailureKind::HeadMismatch,
                format!(
                    "head checkpoint missing at {} (tail truncation undetectable)",
                    path.display()
                ),
            ));
            return;
        }
        Err(error) => {
            failures.push(failure(
                None,
                FailureKind::HeadMismatch,
                format!("head checkpoint invalid: {error}"),
            ));
            return;
        }
    };
    match events.last() {
        None => failures.push(failure(
            None,
            FailureKind::HeadMismatch,
            format!(
                "head checkpoint names seq {} but the log is empty",
                head.seq
            ),
        )),
        Some(tail) if tail.seq != head.seq || tail.hash != head.hash => {
            failures.push(failure(
                Some(tail.seq),
                FailureKind::HeadMismatch,
                format!(
                    "head checkpoint (seq {}, hash {}) does not match tail event (seq {}, hash {}) — log tail truncated or checkpoint stale",
                    head.seq, head.hash, tail.seq, tail.hash
                ),
            ));
        }
        Some(_) => {}
    }
}
