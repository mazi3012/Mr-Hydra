//! `hydra-core` — domain types, the strict action-request parser, and
//! the cryptographic primitives every Hydra hash/signature is built on.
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
//! Phase 1.3 adds RFC 8785 JCS canonicalization ([`canonicalize`],
//! [`canonicalize_value`]), SHA-256 digests ([`sha256`], [`sha256_hex`]),
//! and Ed25519 signing of 32-byte digests with base64 signatures (PRD
//! §4.8: `signature = base64(Ed25519_sign(32_digest_bytes))`) via
//! [`SigningKey`]/[`VerifyingKey`]. `ActionRequest::action_hash` applies
//! the §4.1 formula `lowercase_hex(SHA-256(JCS({"type": ..., "params":
//! ...}))). See `docs/architecture.md`.

mod canonical;
mod crypto;
mod parser;
mod types;

pub use canonical::{
    canonicalize, canonicalize_value, hash_of, sha256, sha256_hex, value_hash, CanonicalizeError,
    SHA256_HEX_LEN,
};
pub use crypto::{CryptoError, SigningKey, VerifyingKey};
pub use parser::{check_duplicate_keys, parse_action_request, ParseError, MAX_PAYLOAD_BYTES};
pub use types::{
    ActionRegistry, ActionRequest, ActionSchema, Decision, InvalidRequestId, MinorUnit,
    MinorUnitError, ParamKind, ParamSpec, RequestId, RunState,
};
