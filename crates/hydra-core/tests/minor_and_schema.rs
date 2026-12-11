//! `*_minor` validation (§4.1, T03) and schema validation (§4.1/§4.2,
//! T01) tests for the strict parser.

use hydra_core::{
    parse_action_request, ActionRegistry, ActionSchema, MinorUnit, MinorUnitError, ParamKind,
    ParamSpec, ParseError,
};

fn payment_registry() -> ActionRegistry {
    let mut schema = ActionSchema::new();
    schema.register("amount_minor", ParamSpec::required(ParamKind::Integer));
    schema.register("currency", ParamSpec::required(ParamKind::Str));
    schema.register("vendor", ParamSpec::required(ParamKind::Str));
    schema.register("note", ParamSpec::optional(ParamKind::Str));
    let mut registry = ActionRegistry::new();
    registry.register("payment.create", schema);
    registry
}

fn body_with_amount(amount_literal: &str) -> String {
    format!(
        r#"{{"request_id":"r1","type":"payment.create","params":{{"amount_minor":{amount_literal},"currency":"INR","vendor":"Acme"}}}}"#
    )
}

#[test]
fn minor_unit_boundaries() {
    assert_eq!(MinorUnit::MAX, 9_007_199_254_740_991);
    assert_eq!(MinorUnit::from_u64(0).expect("zero").get(), 0);
    assert_eq!(
        MinorUnit::from_u64(MinorUnit::MAX).expect("max").get(),
        MinorUnit::MAX
    );
    assert_eq!(
        MinorUnit::from_u64(MinorUnit::MAX + 1).expect_err("over max"),
        MinorUnitError::TooLarge(MinorUnit::MAX + 1)
    );
    assert_eq!(
        MinorUnit::from_i64(-1).expect_err("negative"),
        MinorUnitError::Negative(-1)
    );
    assert_eq!(MinorUnit::from_i64(5).expect("ok").get(), 5);
}

#[test]
fn t03_float_amount_rejected_parse_time_integer_accepted() {
    // T03: `10000.50` rejected; integer `1000050` succeeds (§4.1).
    let err = parse_action_request(&body_with_amount("10000.50"), None)
        .expect_err("float must be rejected");
    assert!(
        matches!(err, ParseError::InvalidMinorUnit { ref field, .. } if field == "params.amount_minor"),
        "got {err:?}"
    );
    let request = parse_action_request(&body_with_amount("1000050"), None)
        .expect("integer amount must parse");
    assert_eq!(
        request
            .minor_param("amount_minor")
            .expect("present")
            .expect("valid")
            .get(),
        1_000_050
    );
}

#[test]
fn minor_rejects_float_spellings_strings_and_negatives() {
    for bad in [
        "5.0", "1e3", "1E3", "-1", "\"500\"", "true", "null", "[]", "{}",
    ] {
        let err = parse_action_request(&body_with_amount(bad), None)
            .expect_err("non-integer _minor must be rejected");
        assert!(
            matches!(err, ParseError::InvalidMinorUnit { .. }),
            "amount {bad}: got {err:?}"
        );
    }
}

#[test]
fn minor_rejects_above_2pow53_minus_1() {
    for bad in ["9007199254740992", "18446744073709551615"] {
        let err =
            parse_action_request(&body_with_amount(bad), None).expect_err("over-max must fail");
        let ParseError::InvalidMinorUnit { source, .. } = err else {
            panic!("expected InvalidMinorUnit, got {err:?}");
        };
        assert!(
            matches!(source, MinorUnitError::TooLarge(_)),
            "got {source:?} for {bad}"
        );
    }
}

#[test]
fn minor_accepts_zero_and_max() {
    for (literal, expected) in [("0", 0), ("9007199254740991", MinorUnit::MAX)] {
        let request =
            parse_action_request(&body_with_amount(literal), None).expect("boundary must parse");
        assert_eq!(
            request
                .minor_param("amount_minor")
                .expect("present")
                .expect("valid")
                .get(),
            expected
        );
    }
}

#[test]
fn minor_checked_at_any_depth() {
    // Nested object inside params.
    let body = r#"{"request_id":"r1","type":"t","params":{"invoice":{"total_minor":1.5}}}"#;
    let err = parse_action_request(body, None).expect_err("nested float _minor must fail");
    assert!(
        matches!(err, ParseError::InvalidMinorUnit { ref field, .. } if field == "params.invoice.total_minor"),
        "got {err:?}"
    );
    // Object inside an array.
    let body = r#"{"request_id":"r1","type":"t","params":{"lines":[{"fee_minor":"9"}]}}"#;
    let err = parse_action_request(body, None).expect_err("array-nested string _minor must fail");
    assert!(
        matches!(err, ParseError::InvalidMinorUnit { ref field, .. } if field == "params.lines[0].fee_minor"),
        "got {err:?}"
    );
    // Valid nested amount parses.
    let body = r#"{"request_id":"r1","type":"t","params":{"invoice":{"total_minor":42}}}"#;
    parse_action_request(body, None).expect("valid nested _minor must parse");
}

#[test]
fn t01_missing_required_amount_minor_denied_invalid_action() {
    // T01: missing required `amount_minor` (§4.2) fails §4.6 step 2.
    let registry = payment_registry();
    let body = r#"{"request_id":"r1","type":"payment.create","params":{"currency":"INR","vendor":"Acme"}}"#;
    let err = parse_action_request(body, Some(&registry)).expect_err("T01 must fail");
    assert!(
        matches!(err, ParseError::MissingRequiredParam { ref field, .. } if field == "amount_minor"),
        "got {err:?}"
    );
}

#[test]
fn missing_optional_param_is_allowed() {
    let registry = payment_registry();
    let body = r#"{"request_id":"r1","type":"payment.create","params":{"amount_minor":1,"currency":"INR","vendor":"Acme"}}"#;
    parse_action_request(body, Some(&registry)).expect("optional note may be omitted");
}

#[test]
fn unregistered_param_rejected() {
    let registry = payment_registry();
    let body = r#"{"request_id":"r1","type":"payment.create","params":{"amount_minor":1,"currency":"INR","vendor":"Acme","approved":true}}"#;
    let err =
        parse_action_request(body, Some(&registry)).expect_err("unregistered param must fail");
    assert!(
        matches!(err, ParseError::UnregisteredParam { ref field, .. } if field == "approved"),
        "got {err:?}"
    );
}

#[test]
fn param_type_mismatch_rejected() {
    let registry = payment_registry();
    // currency declared string, given integer.
    let body = r#"{"request_id":"r1","type":"payment.create","params":{"amount_minor":1,"currency":42,"vendor":"Acme"}}"#;
    let err = parse_action_request(body, Some(&registry)).expect_err("type mismatch must fail");
    assert!(
        matches!(err, ParseError::ParamTypeMismatch { ref field, expected: "string", actual: "integer", .. } if field == "currency"),
        "got {err:?}"
    );
    // amount_minor float: minor rule fires (with path) before/regardless of type check.
    let body = r#"{"request_id":"r1","type":"payment.create","params":{"amount_minor":1.5,"currency":"INR","vendor":"Acme"}}"#;
    let err = parse_action_request(body, Some(&registry)).expect_err("float _minor must fail");
    assert!(
        matches!(err, ParseError::InvalidMinorUnit { .. }),
        "got {err:?}"
    );
}

#[test]
fn schema_ignores_unknown_action_type() {
    // §4.6 step 1 handles unknown types; schema validation must not run.
    let registry = payment_registry();
    let body = r#"{"request_id":"r1","type":"unknown.thing","params":{"anything":1}}"#;
    parse_action_request(body, Some(&registry)).expect("unknown type parses shape-only");
}

#[test]
fn no_registry_means_shape_only() {
    // Without a registry, any params object is accepted (minor rules aside).
    let body = r#"{"request_id":"r1","type":"payment.create","params":{"whatever":1}}"#;
    parse_action_request(body, None).expect("no registry => shape-only parse");
}

#[test]
fn duplicate_key_fails_before_schema_and_hash() {
    // §4.1: the duplicate-key scan runs before any hashing; a duplicated
    // amount_minor must be a parse failure, not a silent last-wins.
    let registry = payment_registry();
    let body = r#"{"request_id":"r1","type":"payment.create","params":{"amount_minor":1,"amount_minor":2,"currency":"INR","vendor":"Acme"}}"#;
    let err = parse_action_request(body, Some(&registry)).expect_err("duplicate must fail");
    assert!(
        matches!(err, ParseError::DuplicateKey { ref key, .. } if key == "amount_minor"),
        "got {err:?}"
    );
}
