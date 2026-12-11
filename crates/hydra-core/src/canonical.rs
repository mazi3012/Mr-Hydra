//! RFC 8785 JSON Canonicalization Scheme (JCS) canonicalization and
//! SHA-256 digests (PRD §4.1, §4.8).
//!
//! Every hash Hydra commits (`action_hash`, `payload_hash`, event `hash`)
//! is `lowercase_hex(SHA-256(JCS(value)))` over the bytes produced here.
//! JCS (RFC 8785) is built on ECMAScript value semantics: object keys are
//! sorted by their UTF-16 code-unit sequences, strings use minimal JSON
//! escaping, and numbers are serialized with the ECMAScript
//! `Number::toString` algorithm applied to the IEEE-754 double value.
//! Hydra canonicalizes via `serde_json_canonicalizer`, which implements
//! exactly that profile (including the `ryu-js` float formatter); this
//! module adds the one normalization Hydra needs on top: every JSON
//! number is reduced through the nearest IEEE-754 double *before*
//! canonicalization, so a key parsed by a JavaScript verifier (which
//! stores numbers as doubles) hashes the same bytes Hydra computed.
//! E.g. `9007199254740993` canonicalizes as `9007199254740992` — the
//! exact behavior the PRD's `*_minor` cap (`0..=2^53 - 1`,
//! [`MinorUnit`](crate::MinorUnit)) keeps inside the
//! exactly-representable range for money fields.

use serde::Serialize;
use serde_json::{Number, Value};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Length of a lowercase hex-encoded SHA-256 digest.
pub const SHA256_HEX_LEN: usize = 64;

/// Errors from RFC 8785 canonicalization.
#[derive(Debug, Error)]
pub enum CanonicalizeError {
    /// The value could not be JCS-serialized (serde failure propagated
    /// from the canonicalizer, which returns `serde_json::Error`).
    #[error("JCS canonicalization failed: {0}")]
    Canonicalization(#[from] serde_json::Error),
}

/// Canonicalize any JSON-serializable value to RFC 8785 JCS bytes (§4.1/§4.8).
///
/// Numbers keep their exact `serde_json` representation; use
/// [`canonicalize_value`] for parsed `serde_json::Value`s so integers are
/// first reduced through the IEEE-754 double any conforming JCS peer
/// (ECMAScript semantics) will see.
pub fn canonicalize<T: Serialize>(value: &T) -> Result<Vec<u8>, CanonicalizeError> {
    Ok(serde_json_canonicalizer::to_vec(value)?)
}

/// Canonicalize a parsed JSON value (PRD §4.1 `action_hash` input shape).
///
/// Every number is first normalized through the nearest IEEE-754 double
/// (RFC 8785 §3.2.1), matching what a JavaScript verifier computes.
/// Non-finite numbers cannot occur in `serde_json::Value`. The input is
/// not mutated.
pub fn canonicalize_value(value: &Value) -> Result<Vec<u8>, CanonicalizeError> {
    let normalized = normalize_numbers(value);
    canonicalize(&normalized)
}

/// Recursively rewrite every JSON number as the `serde_json::Number`
/// nearest to its IEEE-754 double interpretation.
///
/// `Number::from_f64` returns `None` for non-finite values; JSON inputs
/// are always finite, so the fallback simply keeps the original number.
fn normalize_numbers(value: &Value) -> Value {
    match value {
        Value::Number(number) => match number.as_f64() {
            Some(f) => Number::from_f64(f).map_or_else(|| value.clone(), Value::Number),
            None => value.clone(),
        },
        Value::Array(items) => Value::Array(items.iter().map(normalize_numbers).collect()),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, v)| (k.clone(), normalize_numbers(v)))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// SHA-256 digest of `bytes` as 32 raw bytes.
///
/// Use [`sha256_hex`] for the lowercase-hex form the PRD mandates for
/// `action_hash`, `payload_hash` and event `hash` (§4.1/§4.8).
#[must_use]
pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Lowercase-hex SHA-256 of `bytes` — the PRD's digest encoding (§4.1/§4.8).
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = sha256(bytes);
    let mut out = String::with_capacity(SHA256_HEX_LEN);
    for byte in digest {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// `lowercase_hex(SHA-256(JCS(value)))` for an arbitrary serializable
/// value, with numbers taken at face value (see [`canonicalize`]).
pub fn hash_of<T: Serialize>(value: &T) -> Result<String, CanonicalizeError> {
    Ok(sha256_hex(&canonicalize(value)?))
}

/// `lowercase_hex(SHA-256(JCS(value)))` for a parsed JSON value, with
/// numbers normalized through IEEE-754 doubles (see
/// [`canonicalize_value`]).
pub fn value_hash(value: &Value) -> Result<String, CanonicalizeError> {
    Ok(sha256_hex(&canonicalize_value(value)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn sha256_known_answers() {
        // FIPS 180-4 examples.
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn integers_above_2pow53_round_through_double() {
        // RFC 8785 §3.2.1: the number is the IEEE-754 double; a JS peer
        // reads 9007199254740993 as 9007199254740992.
        let value = json!({"n": 9007199254740993_u64});
        assert_eq!(
            canonicalize_value(&value).unwrap(),
            br#"{"n":9007199254740992}"#.to_vec()
        );
    }

    #[test]
    fn canonicalize_matches_rfc8785_reference_vector() {
        // RFC 8785 Appendix B "values" example (also covered byte-exactly
        // by the official testdata set in tests/jcs_vectors.rs).
        let value = json!({
            "numbers": [333_333_333.333_333_3, 1e30, 4.50, 2e-3, 1e-27],
            "string": "€$\u{000f}\nA'B\"\\\\\"/",
            "literals": [null, true, false]
        });
        let expected = "{\"literals\":[null,true,false],\"numbers\":[333333333.3333333,1e+30,4.5,0.002,1e-27],\"string\":\"€$\\u000f\\nA'B\\\"\\\\\\\\\\\"/\"}";
        assert_eq!(canonicalize_value(&value).unwrap(), expected.as_bytes());
    }
}
