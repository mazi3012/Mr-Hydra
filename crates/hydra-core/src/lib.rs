//! `hydra-core` — domain types and the strict action-request parser.
//!
//! Phase 1.2 implements the §4.1 contract: untrusted action JSON enters
//! through [`parse_action_request`], which enforces the 64 KiB payload cap,
//! rejects duplicate JSON object keys with a std-only streaming scan
//! *before* `serde_json` sees the body (serde silently keeps the last
//! duplicate), rejects unknown top-level fields and unregistered params,
//! and requires every `*_minor` field to be a non-negative integer in
//! `0..=2^53 - 1` ([`MinorUnit`]). Any failure is a typed [`ParseError`],
//! which the §4.6 evaluation order maps to a deny (`invalid_action`).
//!
//! Phase 1.3 adds RFC 8785 JCS canonicalization, SHA-256 hashing, and
//! Ed25519 signing/verification to this crate. See `HYDRA_PRD.md` §5.

mod parser;
mod types;

pub use parser::{check_duplicate_keys, parse_action_request, ParseError, MAX_PAYLOAD_BYTES};
pub use types::{
    ActionRegistry, ActionRequest, ActionSchema, Decision, InvalidRequestId, MinorUnit,
    MinorUnitError, ParamKind, ParamSpec, RequestId, RunState,
};
