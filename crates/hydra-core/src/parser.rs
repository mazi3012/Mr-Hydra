//! Strict action-request parser (PRD §4.1, §4.6 step 2).
//!
//! Untrusted JSON enters Hydra here and only here. The pipeline is:
//! 1. **Size cap** — bodies over [`MAX_PAYLOAD_BYTES`] (64 KiB) rejected
//!    before any parsing (§4.1; HTTP layer maps to 413).
//! 2. **Duplicate-key scan** — a std-only streaming pass
//!    ([`check_duplicate_keys`]) rejects any repeated object key at any
//!    nesting depth, *before* `serde_json` (which silently keeps the
//!    last duplicate): a duplicated key must never hide a second
//!    meaning of `amount_minor`.
//! 3. **`serde_json` parse** into a [`Value`].
//! 4. **Shape checks** — top level must be an object with exactly
//!    `request_id`, `type`, `params` (unknown fields rejected);
//!    `params` must be an object.
//! 5. **`_minor` validation** — every `*_minor` field at any depth must
//!    be a non-negative integer in `0..=2^53 - 1`.
//! 6. **Schema validation** (registry supplied) — unregistered params,
//!    missing `required` params (T01), declared-type mismatches.
//!    Unregistered action *types* are not a parse failure: §4.6 step 1
//!    denies them as `unknown_action` first, so
//!    [`parse_action_request`] returns the request and the caller
//!    consults the registry itself.

use std::collections::HashSet;

use serde_json::{Map, Value};
use thiserror::Error;

use crate::types::{
    validate_minor_units, ActionRegistry, ActionRequest, MinorUnitError, RequestId,
};

/// Maximum accepted action-request body size in bytes: 64 KiB (§4.1).
pub const MAX_PAYLOAD_BYTES: usize = 64 * 1024;

/// Why an action request was rejected. Every variant is a §4.6 step-2
/// failure and maps to a deny (`rule_id: "invalid_action"`); the HTTP
/// layer additionally maps [`ParseError::PayloadTooLarge`] to 413.
#[derive(Debug, Error)]
pub enum ParseError {
    /// Body exceeded [`MAX_PAYLOAD_BYTES`].
    #[error("payload too large: {size} bytes exceeds the 65536-byte limit")]
    PayloadTooLarge {
        /// Actual body size in bytes.
        size: usize,
    },
    /// The same object key appeared twice within one object (§4.1).
    #[error("duplicate JSON object key {key:?} at byte offset {offset}")]
    DuplicateKey {
        /// The decoded duplicate key.
        key: String,
        /// Byte offset of the second occurrence in the raw body.
        offset: usize,
    },
    /// The raw body is not well-formed JSON (also covers the token
    /// scanner's own structural checks before `serde_json` runs).
    #[error("malformed JSON at byte offset {offset}: {message}")]
    Malformed {
        /// Byte offset where scanning/parsing failed.
        offset: usize,
        /// Human-readable detail.
        message: String,
    },
    /// `serde_json` rejected the body.
    #[error("invalid JSON: {0}")]
    Json(#[from] serde_json::Error),
    /// Top-level value was not a JSON object.
    #[error("action request must be a JSON object, got {0}")]
    NotObject(&'static str),
    /// A field outside `{request_id, type, params}` was present (§4.1).
    #[error("unknown top-level field {field:?}; allowed fields are request_id, type, params")]
    UnknownTopLevelField {
        /// The offending field name.
        field: String,
    },
    /// A required top-level field was absent.
    #[error("missing required top-level field {field:?}")]
    MissingTopLevelField {
        /// The absent field name.
        field: &'static str,
    },
    /// `params` was present but not a JSON object.
    #[error("params must be a JSON object, got {0}")]
    ParamsNotObject(&'static str),
    /// `request_id` failed [`RequestId`] validation.
    #[error("invalid request_id: {0}")]
    InvalidRequestId(#[from] crate::types::InvalidRequestId),
    /// `request_id` was not a JSON string.
    #[error("request_id must be a string, got {0}")]
    RequestIdNotString(&'static str),
    /// `type` was not a JSON string.
    #[error("type must be a string, got {0}")]
    TypeNotString(&'static str),
    /// A `*_minor` field failed [`MinorUnit`] validation (§4.1, T03).
    #[error("invalid minor-unit field {field:?}: {source}")]
    InvalidMinorUnit {
        /// Dotted path to the offending field.
        field: String,
        /// The underlying validation failure.
        #[source]
        source: MinorUnitError,
    },
    /// A params field not registered in the action schema (§4.1).
    #[error("unregistered param {field:?} for action type {action_type:?}")]
    UnregisteredParam {
        /// The offending param name.
        field: String,
        /// The action type whose schema was consulted.
        action_type: String,
    },
    /// A `required: true` param was absent (T01, §4.6 step 2).
    #[error("missing required param {field:?} for action type {action_type:?}")]
    MissingRequiredParam {
        /// The absent param name.
        field: String,
        /// The action type whose schema was consulted.
        action_type: String,
    },
    /// A param value did not match its declared type (§4.2).
    #[error("param {field:?} for action type {action_type:?} must be {expected}, got {actual}")]
    ParamTypeMismatch {
        /// The param name.
        field: String,
        /// The action type whose schema was consulted.
        action_type: String,
        /// Declared type spelling (§4.2).
        expected: &'static str,
        /// Actual JSON kind of the supplied value.
        actual: &'static str,
    },
}

fn kind_of(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(number) => {
            if number.is_f64() {
                "floating-point number"
            } else {
                "integer"
            }
        }
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// Maximum container nesting the duplicate-key scanner descends into.
/// Mirrors `serde_json`'s default recursion limit of 128 and keeps the
/// scanner's explicit stack bounded on hostile input (64 KiB of `[`
/// would otherwise build a 64k-deep stack).
const MAX_DEPTH: usize = 128;

/// Scan raw JSON text and reject any object that repeats a key.
///
/// This is the §4.1 pre-pass: it runs *before* `serde_json` sees the
/// body, because serde silently keeps the last duplicate key. Keys are
/// compared after full JSON string decoding (`\u0061` equals `a`), at
/// every nesting depth, including objects nested inside arrays.
///
/// The scanner tracks string boundaries (decoding escapes) and
/// container nesting, but does not validate numbers, literals, or
/// comma/colon placement — `serde_json` remains the authority on
/// well-formedness and reports [`ParseError::Json`] downstream.
/// Structural failures detected here (unterminated string, invalid
/// escape, lone surrogate, excessive depth, trailing garbage) are
/// [`ParseError::Malformed`]. Never panics on malformed input.
pub fn check_duplicate_keys(raw: &str) -> Result<(), ParseError> {
    let mut scanner = Scanner::new(raw);
    scanner.scan_top_level()
}

enum Frame {
    Object(HashSet<String>),
    Array,
}

struct Scanner<'a> {
    bytes: &'a [u8],
    pos: usize,
    stack: Vec<Frame>,
}

impl<'a> Scanner<'a> {
    fn new(raw: &'a str) -> Self {
        Self {
            bytes: raw.as_bytes(),
            pos: 0,
            stack: Vec::new(),
        }
    }

    fn malformed(&self, offset: usize, message: impl Into<String>) -> ParseError {
        ParseError::Malformed {
            offset,
            message: message.into(),
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b' ' | b'\t' | b'\n' | b'\r') = self.peek() {
            self.pos += 1;
        }
    }

    fn scan_top_level(&mut self) -> Result<(), ParseError> {
        self.skip_ws();
        self.scan_value()?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(self.malformed(self.pos, "trailing characters after JSON value"));
        }
        Ok(())
    }

    fn scan_value(&mut self) -> Result<(), ParseError> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.scan_object(),
            Some(b'[') => self.scan_array(),
            Some(b'"') => {
                self.scan_string()?;
                Ok(())
            }
            Some(_) => {
                let start = self.pos;
                self.skip_atom();
                if self.pos == start {
                    // A delimiter where a value belongs (e.g. `{"a":}`).
                    // `serde_json` would reject this too, but the scanner
                    // must not bless it as a well-formed value.
                    return Err(self.malformed(start, "expected JSON value"));
                }
                Ok(())
            }
            None => Err(self.malformed(self.pos, "unexpected end of input")),
        }
    }

    /// Skip a number or literal without validating it — `serde_json`
    /// checks the spelling later. Stops at the first delimiter.
    fn skip_atom(&mut self) {
        while let Some(byte) = self.peek() {
            if matches!(
                byte,
                b',' | b']' | b'}' | b':' | b' ' | b'\t' | b'\n' | b'\r'
            ) {
                break;
            }
            self.pos += 1;
        }
    }

    fn push_frame(&mut self, frame: Frame, offset: usize) -> Result<(), ParseError> {
        if self.stack.len() >= MAX_DEPTH {
            return Err(self.malformed(offset, "maximum nesting depth exceeded"));
        }
        self.stack.push(frame);
        Ok(())
    }

    fn scan_object(&mut self) -> Result<(), ParseError> {
        let start = self.pos;
        self.pos += 1; // consume '{'
        self.push_frame(Frame::Object(HashSet::new()), start)?;
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.stack.pop();
            return Ok(());
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(self.malformed(self.pos, "expected object key string"));
            }
            let key_offset = self.pos;
            let key = self.scan_string()?;
            if let Some(Frame::Object(seen)) = self.stack.last_mut() {
                if !seen.insert(key.clone()) {
                    return Err(ParseError::DuplicateKey {
                        key,
                        offset: key_offset,
                    });
                }
            }
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(self.malformed(self.pos, "expected ':' after object key"));
            }
            self.pos += 1;
            self.scan_value()?;
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    self.stack.pop();
                    return Ok(());
                }
                _ => {
                    return Err(self.malformed(self.pos, "expected ',' or '}' after object member"));
                }
            }
        }
    }

    fn scan_array(&mut self) -> Result<(), ParseError> {
        let start = self.pos;
        self.pos += 1; // consume '['
        self.push_frame(Frame::Array, start)?;
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.stack.pop();
            return Ok(());
        }
        loop {
            self.scan_value()?;
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    self.stack.pop();
                    return Ok(());
                }
                _ => {
                    return Err(self.malformed(self.pos, "expected ',' or ']' after array element"));
                }
            }
        }
    }

    /// Scan a JSON string starting at the opening quote, returning the
    /// fully decoded contents (escapes resolved, surrogate pairs
    /// combined). Decoding uniformly — for values as well as keys — is
    /// what keeps braces/brackets inside strings from being mistaken
    /// for structure.
    fn scan_string(&mut self) -> Result<String, ParseError> {
        let start = self.pos;
        self.pos += 1; // consume opening quote
        let mut decoded = String::new();
        loop {
            let Some(byte) = self.peek() else {
                return Err(self.malformed(start, "unterminated string"));
            };
            match byte {
                b'"' => {
                    self.pos += 1;
                    return Ok(decoded);
                }
                b'\\' => {
                    let escape_offset = self.pos;
                    self.pos += 1;
                    self.scan_escape(&mut decoded, escape_offset)?;
                }
                0x00..=0x1F => {
                    return Err(self.malformed(self.pos, "unescaped control character in string"));
                }
                _ => {
                    // Copy one UTF-8 scalar. `raw` is a &str, so the
                    // remaining bytes are valid UTF-8 by construction.
                    let rest = std::str::from_utf8(&self.bytes[self.pos..])
                        .map_err(|_| self.malformed(self.pos, "invalid UTF-8"))?;
                    let ch = rest
                        .chars()
                        .next()
                        .ok_or_else(|| self.malformed(start, "unterminated string"))?;
                    decoded.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
    }

    fn scan_escape(&mut self, out: &mut String, escape_offset: usize) -> Result<(), ParseError> {
        let Some(byte) = self.peek() else {
            return Err(self.malformed(escape_offset, "unterminated escape sequence"));
        };
        self.pos += 1;
        match byte {
            b'"' => out.push('"'),
            b'\\' => out.push('\\'),
            b'/' => out.push('/'),
            b'b' => out.push('\u{8}'),
            b'f' => out.push('\u{C}'),
            b'n' => out.push('\n'),
            b'r' => out.push('\r'),
            b't' => out.push('\t'),
            b'u' => {
                let unit = self.scan_hex4(escape_offset)?;
                if (0xD800..0xDC00).contains(&unit) {
                    // High surrogate: a "\uDC00..\uDFFF" must follow.
                    if self.peek() == Some(b'\\') && self.bytes.get(self.pos + 1) == Some(&b'u') {
                        let second_offset = self.pos;
                        self.pos += 2;
                        let low = self.scan_hex4(second_offset)?;
                        if !(0xDC00..0xE000).contains(&low) {
                            return Err(self.malformed(
                                second_offset,
                                "high surrogate not followed by a low surrogate",
                            ));
                        }
                        let combined = 0x1_0000 + (((unit - 0xD800) << 10) | (low - 0xDC00));
                        let ch = char::from_u32(combined).ok_or_else(|| {
                            self.malformed(escape_offset, "invalid supplementary code point")
                        })?;
                        out.push(ch);
                    } else {
                        return Err(
                            self.malformed(escape_offset, "lone high surrogate in string escape")
                        );
                    }
                } else if (0xDC00..0xE000).contains(&unit) {
                    return Err(
                        self.malformed(escape_offset, "lone low surrogate in string escape")
                    );
                } else {
                    let ch = char::from_u32(unit)
                        .ok_or_else(|| self.malformed(escape_offset, "invalid code point"))?;
                    out.push(ch);
                }
            }
            _ => {
                return Err(self.malformed(self.pos - 1, "invalid escape sequence"));
            }
        }
        Ok(())
    }

    fn scan_hex4(&mut self, escape_offset: usize) -> Result<u32, ParseError> {
        let mut value: u32 = 0;
        for _ in 0..4 {
            let Some(byte) = self.peek() else {
                return Err(self.malformed(escape_offset, "truncated \\u escape"));
            };
            let digit = (byte as char)
                .to_digit(16)
                .ok_or_else(|| self.malformed(self.pos, "non-hexadecimal digit in \\u escape"))?;
            value = (value << 4) | digit;
            self.pos += 1;
        }
        Ok(value)
    }
}

/// Parse and strictly validate an action-request body (§4.1).
///
/// `registry` may be `None` for shape-only parsing; when supplied and
/// the action type is registered, `params` is additionally validated
/// against the type's schema (unregistered params, missing required
/// params, declared-type mismatches). An *unregistered* action type is
/// returned as-is: per §4.6 step 1 the caller denies it as
/// `unknown_action` before any schema validation runs.
///
/// # Errors
/// Any failure is a [`ParseError`] (a §4.6 step-2 deny,
/// `invalid_action`; [`ParseError::PayloadTooLarge`] maps to HTTP 413).
pub fn parse_action_request(
    raw: &str,
    registry: Option<&ActionRegistry>,
) -> Result<ActionRequest, ParseError> {
    if raw.len() > MAX_PAYLOAD_BYTES {
        return Err(ParseError::PayloadTooLarge { size: raw.len() });
    }
    check_duplicate_keys(raw)?;
    let value: Value = serde_json::from_str(raw)?;

    let Value::Object(top) = &value else {
        return Err(ParseError::NotObject(kind_of(&value)));
    };
    for field in top.keys() {
        if !matches!(field.as_str(), "request_id" | "type" | "params") {
            return Err(ParseError::UnknownTopLevelField {
                field: field.clone(),
            });
        }
    }
    let request_id_value = top
        .get("request_id")
        .ok_or(ParseError::MissingTopLevelField {
            field: "request_id",
        })?;
    let type_value = top
        .get("type")
        .ok_or(ParseError::MissingTopLevelField { field: "type" })?;
    let params_value = top
        .get("params")
        .ok_or(ParseError::MissingTopLevelField { field: "params" })?;

    let Some(request_id_raw) = request_id_value.as_str() else {
        return Err(ParseError::RequestIdNotString(kind_of(request_id_value)));
    };
    let request_id = RequestId::parse(request_id_raw)?;

    let Some(action_type) = type_value.as_str() else {
        return Err(ParseError::TypeNotString(kind_of(type_value)));
    };

    let Value::Object(params) = params_value else {
        return Err(ParseError::ParamsNotObject(kind_of(params_value)));
    };

    check_minor_units_with_path(params_value)?;
    if let Some(schema) = registry.and_then(|reg| reg.schema(action_type)) {
        validate_params_against_schema(action_type, schema, params)?;
    }

    let request = ActionRequest::new(request_id, action_type.to_owned(), params_value.clone())
        .map_err(|source| ParseError::InvalidMinorUnit {
            field: "params".to_owned(),
            source,
        })?;
    Ok(request)
}

fn check_minor_units_with_path(params: &Value) -> Result<(), ParseError> {
    fn walk(path: &str, value: &Value) -> Result<(), ParseError> {
        match value {
            Value::Object(map) => {
                for (key, field_value) in map {
                    let child_path = format!("{path}.{key}");
                    if key.ends_with("_minor") {
                        crate::types::MinorUnit::from_json(field_value).map_err(|source| {
                            ParseError::InvalidMinorUnit {
                                field: child_path.clone(),
                                source,
                            }
                        })?;
                    }
                    walk(&child_path, field_value)?;
                }
                Ok(())
            }
            Value::Array(items) => {
                for (index, item) in items.iter().enumerate() {
                    walk(&format!("{path}[{index}]"), item)?;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }
    walk("params", params)
}

fn validate_params_against_schema(
    action_type: &str,
    schema: &crate::types::ActionSchema,
    params: &Map<String, Value>,
) -> Result<(), ParseError> {
    for (name, value) in params {
        let Some(spec) = schema.param(name) else {
            return Err(ParseError::UnregisteredParam {
                field: name.clone(),
                action_type: action_type.to_owned(),
            });
        };
        if !spec.kind().matches(value) {
            return Err(ParseError::ParamTypeMismatch {
                field: name.clone(),
                action_type: action_type.to_owned(),
                expected: spec.kind().as_str(),
                actual: kind_of(value),
            });
        }
    }
    for name in schema.param_names() {
        if schema.param(name).is_some_and(|spec| spec.is_required()) && !params.contains_key(name) {
            return Err(ParseError::MissingRequiredParam {
                field: name.clone(),
                action_type: action_type.to_owned(),
            });
        }
    }
    // `_minor` rules apply at every depth, independent of the schema.
    validate_minor_units(&Value::Object(params.clone())).map_err(|source| {
        ParseError::InvalidMinorUnit {
            field: "params".to_owned(),
            source,
        }
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dup_key(raw: &str) -> String {
        match check_duplicate_keys(raw) {
            Err(ParseError::DuplicateKey { key, .. }) => key,
            other => panic!("expected DuplicateKey for {raw:?}, got {other:?}"),
        }
    }

    #[test]
    fn accepts_valid_documents() {
        for raw in [
            "{}",
            "[]",
            r#"{"a":1,"b":[1,2,{"c":null}],"d":{"e":true}}"#,
            r#""just a string""#,
            "42",
            r#"{"a":"} not a brace, [ nor this ]","b":"{"}"#,
        ] {
            check_duplicate_keys(raw).unwrap_or_else(|e| panic!("{raw:?} must scan clean: {e:?}"));
        }
    }

    #[test]
    fn rejects_top_level_duplicate() {
        assert_eq!(dup_key(r#"{"a":1,"a":2}"#), "a");
    }

    #[test]
    fn rejects_nested_and_array_duplicates() {
        assert_eq!(dup_key(r#"{"a":{"b":1,"b":2}}"#), "b");
        assert_eq!(dup_key(r#"[{"x":1},{"x":2,"x":3}]"#), "x");
        assert_eq!(
            dup_key(r#"{"p":{"amount_minor":1,"amount_minor":2}}"#),
            "amount_minor"
        );
    }

    #[test]
    fn same_key_in_sibling_objects_is_fine() {
        check_duplicate_keys(r#"{"a":{"k":1},"b":{"k":2}}"#).expect("siblings may reuse keys");
        check_duplicate_keys(r#"[{"k":1},{"k":2}]"#).expect("array siblings may reuse keys");
    }

    #[test]
    fn duplicate_detection_uses_decoded_keys() {
        // "\u0061" decodes to "a" — must collide with the plain key.
        assert_eq!(dup_key(r#"{"a":1,"\u0061":2}"#), "a");
        // Escaped slash and plain slash collide too.
        assert_eq!(dup_key(r#"{"a/b":1,"a\/b":2}"#), "a/b");
    }

    #[test]
    fn surrogate_pair_keys_compare_decoded() {
        // U+1F600 encoded as a surrogate pair equals the literal emoji key.
        let raw = "{\"\\uD83D\\uDE00\":1,\"\u{1F600}\":2}";
        assert_eq!(dup_key(raw), "\u{1F600}");
    }

    #[test]
    fn braces_inside_strings_do_not_confuse_structure() {
        check_duplicate_keys(r#"{"a":"{\"b\":1}","b":2}"#).expect("string contents ignored");
        assert_eq!(dup_key(r#"{"a":"}","a":2}"#), "a");
    }

    #[test]
    fn malformed_inputs_error_without_panicking() {
        for raw in [
            "",
            "{",
            "[",
            r#"{"a":}"#,
            r#"{"a":1"#,
            r#"{"a":1,}"#,
            r#"{"a" 1}"#,
            r#"{"a":1} trailing"#,
            r#""unterminated"#,
            r#""bad \x escape""#,
            r#""bad \u00zz""#,
            r#""\uD83D lone""#,
            r#""\uDE00 lone low""#,
            "{\"a\":[1,2}",
            "{\"a\":1]",
        ] {
            match check_duplicate_keys(raw) {
                Err(ParseError::Malformed { .. } | ParseError::DuplicateKey { .. }) => {}
                other => panic!("{raw:?}: expected Malformed, got {other:?}"),
            }
        }
    }

    #[test]
    fn deep_nesting_is_capped_not_stack_overflowing() {
        let raw = "[".repeat(5000);
        match check_duplicate_keys(&raw) {
            Err(ParseError::Malformed { .. }) => {}
            other => panic!("expected Malformed for deep nesting, got {other:?}"),
        }
    }

    #[test]
    fn depth_just_under_cap_scans() {
        let mut raw = "[".repeat(100);
        raw.push_str(&"]".repeat(100));
        check_duplicate_keys(&raw).expect("100-deep nesting is within cap");
    }

    #[test]
    fn control_characters_in_strings_rejected() {
        let raw = "{\"a\":\"x\ty\"}"; // literal TAB inside string
        match check_duplicate_keys(raw) {
            Err(ParseError::Malformed { .. }) => {}
            other => panic!("expected Malformed, got {other:?}"),
        }
    }

    #[test]
    fn duplicate_offset_points_at_second_key() {
        let raw = r#"{"amount_minor":1,"amount_minor":2}"#;
        match check_duplicate_keys(raw) {
            Err(ParseError::DuplicateKey { key, offset }) => {
                assert_eq!(key, "amount_minor");
                assert_eq!(&raw[offset..], r#""amount_minor":2}"#);
            }
            other => panic!("expected DuplicateKey, got {other:?}"),
        }
    }
}
