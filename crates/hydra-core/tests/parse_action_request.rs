//! End-to-end tests for the strict action-request parser (PRD §4.1,
//! §4.6 step 2): size cap, duplicate scan, shape checks. `_minor`/
//! schema cases live in `minor_and_schema.rs`.

use hydra_core::{
    parse_action_request, ActionRegistry, ActionSchema, MinorUnit, ParamKind, ParamSpec,
    ParseError, MAX_PAYLOAD_BYTES,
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

fn payment_registry() -> ActionRegistry {
    let mut schema = ActionSchema::new();
    schema.register("amount_minor", ParamSpec::required(ParamKind::Integer));
    schema.register("currency", ParamSpec::required(ParamKind::Str));
    schema.register("vendor", ParamSpec::required(ParamKind::Str));
    let mut registry = ActionRegistry::new();
    registry.register("payment.create", schema);
    registry
}

#[test]
fn parses_the_prd_4_1_example() {
    let request = parse_action_request(VALID, None).expect("valid example must parse");
    assert_eq!(request.request_id().as_str(), "inv-8812-pay");
    assert_eq!(request.action_type(), "payment.create");
    assert_eq!(
        request
            .minor_param("amount_minor")
            .expect("present")
            .expect("valid"),
        MinorUnit::from_u64(500_000).expect("in range")
    );
    assert_eq!(
        request
            .param("currency")
            .and_then(serde_json::Value::as_str),
        Some("INR")
    );
    assert_eq!(
        request.param("vendor").and_then(serde_json::Value::as_str),
        Some("Acme")
    );
    let hash_input = request.hash_input();
    assert_eq!(hash_input["type"], "payment.create");
    assert_eq!(hash_input["params"]["amount_minor"], 500000);
}

#[test]
fn parses_with_registered_schema() {
    let registry = payment_registry();
    let request = parse_action_request(VALID, Some(&registry)).expect("valid body must parse");
    assert_eq!(request.action_type(), "payment.create");
}

#[test]
fn unregistered_action_type_parses_shape_only() {
    // §4.6 step 1 (unknown_action) is the caller's deny; parser enforces
    // structure + `_minor` rules only for unknown types.
    let registry = payment_registry();
    let body = r#"{"request_id":"r1","type":"shell.exec","params":{"cmd":"rm"}}"#;
    let request = parse_action_request(body, Some(&registry)).expect("unknown type parses");
    assert_eq!(request.action_type(), "shell.exec");
}

#[test]
fn rejects_payload_over_64kib() {
    let mut body = String::from(VALID);
    body.push_str(&" ".repeat(MAX_PAYLOAD_BYTES + 1 - body.len()));
    assert_eq!(body.len(), MAX_PAYLOAD_BYTES + 1);
    let err = parse_action_request(&body, None).expect_err("oversized body must fail");
    assert!(matches!(err, ParseError::PayloadTooLarge { size } if size == MAX_PAYLOAD_BYTES + 1));
}

#[test]
fn accepts_payload_at_exactly_64kib() {
    let mut body = String::from(VALID);
    body.push_str(&" ".repeat(MAX_PAYLOAD_BYTES - body.len()));
    assert_eq!(body.len(), MAX_PAYLOAD_BYTES);
    parse_action_request(&body, None).expect("exactly-64 KiB body must parse");
}

#[test]
fn rejects_unknown_top_level_field() {
    let body = r#"{"request_id":"r1","type":"payment.create","params":{},"debug":true}"#;
    let err = parse_action_request(body, None).expect_err("unknown field must fail");
    assert!(matches!(err, ParseError::UnknownTopLevelField { ref field } if field == "debug"));
}

#[test]
fn rejects_missing_top_level_fields() {
    for (body, field) in [
        (r#"{"type":"payment.create","params":{}}"#, "request_id"),
        (r#"{"request_id":"r1","params":{}}"#, "type"),
        (r#"{"request_id":"r1","type":"payment.create"}"#, "params"),
    ] {
        let err = parse_action_request(body, None).expect_err("missing field must fail");
        assert!(
            matches!(err, ParseError::MissingTopLevelField { field: f } if f == field),
            "expected missing {field}, got {err:?} for {body}"
        );
    }
}

#[test]
fn rejects_non_object_top_level() {
    for body in [r#"[1,2,3]"#, r#""hello""#, r#"42"#, r#"null"#] {
        let err = parse_action_request(body, None).expect_err("non-object must fail");
        assert!(
            matches!(err, ParseError::NotObject(_)),
            "got {err:?} for {body}"
        );
    }
}

#[test]
fn rejects_non_object_params() {
    for params in [r#"[]"#, r#""x""#, r#"7"#, r#"null"#] {
        let body = format!(r#"{{"request_id":"r1","type":"t","params":{params}}}"#);
        let err = parse_action_request(&body, None).expect_err("non-object params must fail");
        assert!(
            matches!(err, ParseError::ParamsNotObject(_)),
            "got {err:?} for {body}"
        );
    }
}

#[test]
fn rejects_bad_request_ids() {
    for bad in ["", "has space", "slash/id", "plus+id", "ünïcode"] {
        let body = format!(r#"{{"request_id":"{bad}","type":"payment.create","params":{{}}}}"#);
        let err = parse_action_request(&body, None).expect_err("bad request_id must fail");
        assert!(
            matches!(err, ParseError::InvalidRequestId(_)),
            "got {err:?} for request_id {bad:?}"
        );
    }
    let too_long = "a".repeat(129);
    let body = format!(r#"{{"request_id":"{too_long}","type":"t","params":{{}}}}"#);
    let err = parse_action_request(&body, None).expect_err("129-char request_id must fail");
    assert!(
        matches!(err, ParseError::InvalidRequestId(_)),
        "got {err:?}"
    );
}

#[test]
fn accepts_request_id_boundaries() {
    for good in ["a", &"a".repeat(128), "A-Z_a-z.0-9~x"] {
        let body = format!(r#"{{"request_id":"{good}","type":"t","params":{{}}}}"#);
        let request = parse_action_request(&body, None).expect("valid request_id must parse");
        assert_eq!(request.request_id().as_str(), good);
    }
}

#[test]
fn rejects_non_string_request_id_and_type() {
    let body = r#"{"request_id":42,"type":"t","params":{}}"#;
    let err = parse_action_request(body, None).expect_err("numeric request_id must fail");
    assert!(
        matches!(err, ParseError::RequestIdNotString(_)),
        "got {err:?}"
    );

    let body = r#"{"request_id":"r1","type":42,"params":{}}"#;
    let err = parse_action_request(body, None).expect_err("numeric type must fail");
    assert!(matches!(err, ParseError::TypeNotString(_)), "got {err:?}");
}
