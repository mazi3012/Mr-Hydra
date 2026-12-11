//! Phase 1.3 integration tests (PRD §4.1/§4.8): `action_hash` over the
//! JCS canonical payload, and Ed25519 signing of 32-byte digests with
//! base64 signatures.

use hydra_core::{
    parse_action_request, sha256, sha256_hex, value_hash, CryptoError, SigningKey, VerifyingKey,
    SHA256_HEX_LEN,
};

const VALID: &str = r#"{
  "request_id": "inv-8812-pay",
  "type": "payment.create",
  "params": {
    "amount_minor": 500000,
    "currency": "INR",
    "vendor": "Acme"
  }
}"#;

/// The exact JCS bytes for the §4.1 example: keys sorted, no whitespace,
/// `params` before `type`.
const EXPECTED_CANONICAL: &[u8] =
    br#"{"params":{"amount_minor":500000,"currency":"INR","vendor":"Acme"},"type":"payment.create"}"#;

fn request() -> hydra_core::ActionRequest {
    parse_action_request(VALID, None).expect("§4.1 example must parse")
}

#[test]
fn canonical_payload_bytes_match_expected_jcs() {
    assert_eq!(
        request().canonical_payload_bytes().unwrap(),
        EXPECTED_CANONICAL
    );
}

#[test]
fn action_hash_is_lowercase_hex_sha256_of_canonical_bytes() {
    let req = request();
    let hash = req.action_hash().unwrap();
    assert_eq!(hash.len(), SHA256_HEX_LEN);
    assert!(hash
        .bytes()
        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
    // §4.1/§4.8 formula, recomputed independently.
    assert_eq!(hash, sha256_hex(EXPECTED_CANONICAL));
    assert_eq!(hash, value_hash(&req.hash_input()).unwrap());
}

#[test]
fn action_hash_is_deterministic_and_sensitive_to_params() {
    let a = request();
    let b = request();
    assert_eq!(a.action_hash().unwrap(), b.action_hash().unwrap());

    let different_amount = VALID.replace("500000", "500001");
    let c = parse_action_request(&different_amount, None).unwrap();
    assert_ne!(a.action_hash().unwrap(), c.action_hash().unwrap());

    let different_vendor = VALID.replace("Acme", "AcmeCorp");
    let d = parse_action_request(&different_vendor, None).unwrap();
    assert_ne!(a.action_hash().unwrap(), d.action_hash().unwrap());
}

#[test]
fn param_key_order_does_not_change_action_hash() {
    // Same params, different wire order — JCS sorting must make the hash
    // order-independent (§4.1 retry semantics compare action_hash).
    let reordered = r#"{"type":"payment.create","params":{"vendor":"Acme","currency":"INR","amount_minor":500000},"request_id":"inv-8812-pay"}"#;
    let req = parse_action_request(reordered, None).unwrap();
    assert_eq!(req.action_hash().unwrap(), request().action_hash().unwrap());
}

#[test]
fn event_digest_sign_verify_roundtrip() {
    // §4.8 chain shape: hash = hex(SHA-256(JCS(body))); the 32 digest
    // bytes are what gets signed; signature stored as base64.
    let signing = SigningKey::from_bytes(&[7u8; 32]).unwrap();
    let verifying = signing.verifying_key();

    let body = serde_json::json!({"seq": 1, "kind": "action_received", "prev_hash": null});
    let digest = sha256(&hydra_core::canonicalize_value(&body).unwrap());
    let signature_b64 = signing.sign_base64(&digest);
    verifying.verify_base64(&digest, &signature_b64).unwrap();

    // Editing any byte of the body changes the digest and must fail
    // verification (PRD T07 shape).
    let tampered_body = serde_json::json!({"seq": 1, "kind": "action_received", "prev_hash": "00"});
    let tampered_digest = sha256(&hydra_core::canonicalize_value(&tampered_body).unwrap());
    assert!(matches!(
        verifying.verify_base64(&tampered_digest, &signature_b64),
        Err(CryptoError::VerificationFailed)
    ));

    // A different public key must also fail.
    let other = SigningKey::from_bytes(&[9u8; 32]).unwrap().verifying_key();
    assert!(matches!(
        other.verify_base64(&digest, &signature_b64),
        Err(CryptoError::VerificationFailed)
    ));
}

#[test]
fn signature_is_deterministic() {
    let signing = SigningKey::from_bytes(&[42u8; 32]).unwrap();
    let digest = sha256(b"hydra");
    assert_eq!(signing.sign(&digest), signing.sign(&digest));
    assert_eq!(signing.sign_base64(&digest), signing.sign_base64(&digest));
}

#[test]
fn verifying_key_roundtrips_through_bytes() {
    let signing = SigningKey::from_bytes(&[11u8; 32]).unwrap();
    let verifying = signing.verifying_key();
    let restored = VerifyingKey::from_bytes(&verifying.to_bytes()).unwrap();
    let digest = sha256(b"payload");
    restored
        .verify_base64(&digest, &signing.sign_base64(&digest))
        .unwrap();
}
