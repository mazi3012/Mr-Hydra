//! Core domain types for Hydra (PRD §4): caller-supplied request IDs,
//! minor-unit amounts, decision/run-state enums, the action-request DTO,
//! and the action-schema registry shapes consumed by the strict parser
//! (§4.1) and, from Phase 2.1, built by the `hydra.yaml` config loader.

use std::collections::BTreeMap;
use std::fmt;

use serde::de::{self, Visitor};
use serde::ser::SerializeMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Value};
use thiserror::Error;

use crate::{canonicalize_value, sha256_hex, CanonicalizeError};

// ---------------------------------------------------------------------
// RequestId (§4.1): caller-supplied, 1..=128 ASCII URL-safe characters.
// ---------------------------------------------------------------------

/// Why a [`RequestId`] was rejected by [`RequestId::parse`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum InvalidRequestId {
    /// The string was empty.
    #[error("request_id must not be empty")]
    Empty,
    /// The string exceeded the 128-character maximum.
    #[error("request_id exceeds the maximum length of 128 characters (got {0})")]
    TooLong(usize),
    /// The string contained a character outside the URL-safe set
    /// (`A-Z a-z 0-9 - . _ ~`, the RFC 3986 unreserved characters).
    #[error(
        "request_id contains invalid character {ch:?} at position {index}; \
         allowed characters are A-Z a-z 0-9 - . _ ~"
    )]
    InvalidChar {
        /// The offending character.
        ch: char,
        /// Its character index within the string.
        index: usize,
    },
}

/// Caller-supplied idempotency key for an action request (§4.1).
///
/// Validated on construction: 1..=128 characters from the RFC 3986
/// unreserved set (`A-Z a-z 0-9 - . _ ~`). Any other byte — whitespace,
/// URL-reserved punctuation, non-ASCII — is rejected so the id is safe to
/// embed in URLs, headers, and log lines without escaping surprises.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RequestId(String);

impl RequestId {
    /// Maximum accepted length, in characters (§4.1).
    pub const MAX_LEN: usize = 128;

    /// Validate `value` and wrap it as a [`RequestId`].
    pub fn parse(value: &str) -> Result<Self, InvalidRequestId> {
        if value.is_empty() {
            return Err(InvalidRequestId::Empty);
        }
        let len = value.chars().count();
        if len > Self::MAX_LEN {
            return Err(InvalidRequestId::TooLong(len));
        }
        for (index, ch) in value.chars().enumerate() {
            if !matches!(ch, 'A'..='Z' | 'a'..='z' | '0'..='9' | '-' | '.' | '_' | '~') {
                return Err(InvalidRequestId::InvalidChar { ch, index });
            }
        }
        Ok(Self(value.to_owned()))
    }

    /// Borrow the validated id as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for RequestId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for RequestId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct RequestIdVisitor;

        impl Visitor<'_> for RequestIdVisitor {
            type Value = RequestId;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a request_id string (1..=128 ASCII URL-safe characters)")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<RequestId, E> {
                RequestId::parse(value).map_err(de::Error::custom)
            }

            fn visit_string<E: de::Error>(self, value: String) -> Result<RequestId, E> {
                RequestId::parse(&value).map_err(de::Error::custom)
            }
        }

        deserializer.deserialize_str(RequestIdVisitor)
    }
}

// ---------------------------------------------------------------------
// Decision (§4.5 wire values) and RunState (§4.9).
// ---------------------------------------------------------------------

/// Policy decision for an action (§4.5). Serializes to the wire values
/// `allow`, `deny`, and `needs_approval`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    /// The action may execute.
    Allow,
    /// The action is refused (§4.6 — every error path lands here).
    Deny,
    /// A human must approve before execution.
    NeedsApproval,
}

impl Decision {
    /// The §4.5 wire value (`allow` / `deny` / `needs_approval`).
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Decision::Allow => "allow",
            Decision::Deny => "deny",
            Decision::NeedsApproval => "needs_approval",
        }
    }
}

impl fmt::Display for Decision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Lifecycle state of one action run (§4.9). Serializes to the exact
/// snake_case names used in the `runs` table and event payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunState {
    /// Decision was `deny`; terminal, nothing executed.
    Denied,
    /// Waiting for a human approval decision.
    PendingApproval,
    /// Human approved (with matching `action_hash`); awaiting execution.
    Approved,
    /// Connector is executing (or an attempt is in flight).
    Executing,
    /// Side effect confirmed successful; terminal.
    Succeeded,
    /// Execution confirmed failed, or approval expired; terminal.
    Failed,
    /// Outcome unknown (crash after intent); operator must resolve.
    NeedsReconciliation,
    /// Retry budget exhausted (5 failures in 60 s); terminal.
    DeadLetter,
}

// ---------------------------------------------------------------------
// MinorUnit (§4.1): any field ending in `_minor`.
// ---------------------------------------------------------------------

/// Why a value was rejected as a [`MinorUnit`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum MinorUnitError {
    /// The value was negative (e.g. `-1`).
    #[error("minor-unit amount must be non-negative, got {0}")]
    Negative(i64),
    /// The value exceeded `2^53 - 1`.
    #[error("minor-unit amount {0} exceeds the maximum of 9007199254740991 (2^53 - 1)")]
    TooLarge(u64),
    /// The JSON value was not an integer at all (float, string, bool, null,
    /// array, or object). Floats such as `10000.50`, `5.0`, or `1e3` land
    /// here even when their numeric value is integral (T03).
    #[error("minor-unit amount must be a JSON integer, got {0}")]
    NotInteger(&'static str),
}

impl MinorUnitError {
    fn kind_of(value: &Value) -> &'static str {
        match value {
            Value::Null => "null",
            Value::Bool(_) => "boolean",
            Value::Number(_) => "floating-point number",
            Value::String(_) => "string",
            Value::Array(_) => "array",
            Value::Object(_) => "object",
        }
    }
}

/// A monetary amount in minor units (cents, paise, ...): a non-negative
/// integer in `0..=2^53 - 1` (§4.1).
///
/// The `2^53 - 1` bound is the largest integer exactly representable in an
/// IEEE-754 double, so amounts survive any JSON pipeline that round-trips
/// through a float (e.g. AGT context maps) without silent precision loss.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MinorUnit(u64);

impl MinorUnit {
    /// Largest accepted amount: `2^53 - 1`.
    pub const MAX: u64 = (1u64 << 53) - 1;

    /// Build from a `u64`, rejecting values above [`MinorUnit::MAX`].
    pub fn from_u64(value: u64) -> Result<Self, MinorUnitError> {
        if value > Self::MAX {
            Err(MinorUnitError::TooLarge(value))
        } else {
            Ok(Self(value))
        }
    }

    /// Build from an `i64`, rejecting negatives and over-max values.
    pub fn from_i64(value: i64) -> Result<Self, MinorUnitError> {
        if value < 0 {
            Err(MinorUnitError::Negative(value))
        } else {
            #[allow(clippy::cast_sign_loss)]
            Self::from_u64(value as u64)
        }
    }

    /// Build from a parsed JSON value. Accepts only non-negative integers
    /// with no fraction/exponent part — `1000050` passes, while
    /// `10000.50`, `5.0`, `1e3`, `"500"`, `-1`, and `9007199254740992`
    /// (§4.1, T03) are rejected.
    pub fn from_json(value: &Value) -> Result<Self, MinorUnitError> {
        let Some(number) = value.as_u64() else {
            // Not a non-negative integer in u64 range. Distinguish a
            // negative integer from every other non-integer kind.
            return Err(match value.as_i64() {
                Some(negative) if negative < 0 => MinorUnitError::Negative(negative),
                _ => MinorUnitError::NotInteger(MinorUnitError::kind_of(value)),
            });
        };
        Self::from_u64(number)
    }

    /// The amount as a `u64`.
    #[must_use]
    pub const fn get(&self) -> u64 {
        self.0
    }
}

impl fmt::Display for MinorUnit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

// ---------------------------------------------------------------------
// ActionRequest (§4.1) and the action-schema registry shapes (§4.2).
// ---------------------------------------------------------------------

/// A validated `POST /v1/actions` body (§4.1).
///
/// Construct only via [`crate::parse_action_request`] (or
/// [`ActionRequest::new`] for already-validated parts) — the constructor
/// re-runs the strict checks so a hand-built request cannot smuggle
/// invalid `_minor` values or a non-object `params` past the parser.
#[derive(Debug, Clone, PartialEq)]
pub struct ActionRequest {
    request_id: RequestId,
    action_type: String,
    params: Value,
}

impl ActionRequest {
    /// Build from already-typed parts, re-validating `params` (must be a
    /// JSON object; every `*_minor` field at any depth must be a valid
    /// [`MinorUnit`]).
    ///
    /// # Errors
    /// Returns [`MinorUnitError`] if a `*_minor` field is invalid.
    /// # Panics
    /// Panics if `params` is not a JSON object (a programmer error; the
    /// parser path reports it as [`crate::ParseError::ParamsNotObject`]
    /// instead of panicking).
    pub fn new(
        request_id: RequestId,
        action_type: String,
        params: Value,
    ) -> Result<Self, MinorUnitError> {
        assert!(
            params.is_object(),
            "ActionRequest::new requires params to be a JSON object"
        );
        validate_minor_units(&params)?;
        Ok(Self {
            request_id,
            action_type,
            params,
        })
    }

    /// Caller-supplied idempotency key.
    #[must_use]
    pub fn request_id(&self) -> &RequestId {
        &self.request_id
    }

    /// Registered action type, e.g. `payment.create`.
    #[must_use]
    pub fn action_type(&self) -> &str {
        &self.action_type
    }

    /// Action parameters (always a JSON object).
    #[must_use]
    pub fn params(&self) -> &Value {
        &self.params
    }

    /// Borrow `params` as a map (always succeeds; checked at construction).
    #[must_use]
    pub fn params_object(&self) -> &Map<String, Value> {
        match &self.params {
            Value::Object(map) => map,
            _ => unreachable!("ActionRequest params is always an object"),
        }
    }

    /// Look up a top-level param by name.
    #[must_use]
    pub fn param(&self, name: &str) -> Option<&Value> {
        self.params_object().get(name)
    }

    /// Look up a `*_minor` param as a validated [`MinorUnit`].
    #[must_use]
    pub fn minor_param(&self, name: &str) -> Option<Result<MinorUnit, MinorUnitError>> {
        self.params_object().get(name).map(MinorUnit::from_json)
    }

    /// The `{"type": ..., "params": ...}` object hashed for `action_hash`
    /// (§4.1), cloned in the exact form Phase 1.3 canonicalizes.
    #[must_use]
    pub fn hash_input(&self) -> Value {
        let mut map = Map::new();
        map.insert("params".to_owned(), self.params.clone());
        map.insert("type".to_owned(), Value::String(self.action_type.clone()));
        Value::Object(map)
    }

    /// The RFC 8785 JCS canonical bytes of this request's
    /// [`hash_input`](Self::hash_input) — the exact bytes stored as the
    /// `payloads` row and hashed for `payload_hash` (§4.8).
    ///
    /// # Errors
    /// Returns [`CanonicalizeError`] if canonicalization fails; in
    /// practice [`Value`]s produced by the strict parser always
    /// canonicalize.
    pub fn canonical_payload_bytes(&self) -> Result<Vec<u8>, CanonicalizeError> {
        canonicalize_value(&self.hash_input())
    }

    /// `action_hash = lowercase_hex(SHA-256(JCS({"type": ..., "params":
    /// ...})))` (§4.1). Equal to `payload_hash` for action payloads
    /// (§4.8).
    ///
    /// # Errors
    /// Returns [`CanonicalizeError`] if canonicalization fails.
    pub fn action_hash(&self) -> Result<String, CanonicalizeError> {
        Ok(sha256_hex(&self.canonical_payload_bytes()?))
    }
}

impl Serialize for ActionRequest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(3))?;
        map.serialize_entry("request_id", &self.request_id)?;
        map.serialize_entry("type", &self.action_type)?;
        map.serialize_entry("params", &self.params)?;
        map.end()
    }
}

/// Reject any `*_minor` field (at any nesting depth) whose value is not a
/// valid [`MinorUnit`]. Used after `serde_json` parsing, before higher
/// layers see the value.
pub(crate) fn validate_minor_units(value: &Value) -> Result<(), MinorUnitError> {
    match value {
        Value::Object(map) => {
            for (key, field_value) in map {
                if key.ends_with("_minor") {
                    MinorUnit::from_json(field_value)?;
                }
                validate_minor_units(field_value)?;
            }
            Ok(())
        }
        Value::Array(items) => {
            for item in items {
                validate_minor_units(item)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Declared type of one action param (§4.2 `type: integer|string|...`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ParamKind {
    /// JSON integer: stored as `u64`/`i64`; a `*_minor` name further
    /// requires the [`MinorUnit`] range rules of §4.1.
    Integer,
    /// JSON string.
    Str,
    /// JSON boolean.
    Bool,
    /// JSON array (contents unchecked beyond their own `*_minor` fields).
    Array,
    /// JSON object (contents unchecked beyond their own `*_minor` fields).
    Object,
    /// Any JSON value.
    Any,
}

impl ParamKind {
    /// The §4.2 config-file spelling (`integer`, `string`, `boolean`,
    /// `array`, `object`, `any`).
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            ParamKind::Integer => "integer",
            ParamKind::Str => "string",
            ParamKind::Bool => "boolean",
            ParamKind::Array => "array",
            ParamKind::Object => "object",
            ParamKind::Any => "any",
        }
    }

    /// Does `value` satisfy this declared param type? For
    /// [`ParamKind::Integer`] this is a pure type check (integer syntax,
    /// any sign/range); the stricter [`MinorUnit`] rules for `*_minor`
    /// names are enforced separately by the parser.
    #[must_use]
    pub fn matches(&self, value: &Value) -> bool {
        match self {
            ParamKind::Integer => value.is_i64() || value.is_u64(),
            ParamKind::Str => value.is_string(),
            ParamKind::Bool => value.is_boolean(),
            ParamKind::Array => value.is_array(),
            ParamKind::Object => value.is_object(),
            ParamKind::Any => true,
        }
    }
}

impl fmt::Display for ParamKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for ParamKind {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for ParamKind {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ParamKindVisitor;

        impl Visitor<'_> for ParamKindVisitor {
            type Value = ParamKind;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a param type: integer, string, boolean, array, object, or any")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<ParamKind, E> {
                match value {
                    "integer" => Ok(ParamKind::Integer),
                    "string" => Ok(ParamKind::Str),
                    "boolean" => Ok(ParamKind::Bool),
                    "array" => Ok(ParamKind::Array),
                    "object" => Ok(ParamKind::Object),
                    "any" => Ok(ParamKind::Any),
                    other => Err(de::Error::custom(format!(
                        "unknown param type {other:?}; expected integer, string, boolean, array, object, or any"
                    ))),
                }
            }

            fn visit_string<E: de::Error>(self, value: String) -> Result<ParamKind, E> {
                self.visit_str(&value)
            }
        }

        deserializer.deserialize_str(ParamKindVisitor)
    }
}

/// One registered param of an action (§4.2 shape:
/// `{ type: integer, required: true }`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParamSpec {
    kind: ParamKind,
    required: bool,
}

impl ParamSpec {
    /// A param spec with an explicit kind and required flag.
    #[must_use]
    pub fn new(kind: ParamKind, required: bool) -> Self {
        Self { kind, required }
    }

    /// Convenience: a required param of this kind.
    #[must_use]
    pub fn required(kind: ParamKind) -> Self {
        Self {
            kind,
            required: true,
        }
    }

    /// Convenience: an optional param of this kind.
    #[must_use]
    pub fn optional(kind: ParamKind) -> Self {
        Self {
            kind,
            required: false,
        }
    }

    /// Declared JSON type.
    #[must_use]
    pub fn kind(&self) -> ParamKind {
        self.kind
    }

    /// Whether the param must be present (§4.6 step 2 vs step 6 split:
    /// missing required → `invalid_action`; missing optional referenced
    /// by a rule → `rule_error`).
    #[must_use]
    pub fn is_required(&self) -> bool {
        self.required
    }
}

/// Schema for one registered action type (§4.2 `actions:` block): the set
/// of allowed params, each with its declared type and required flag.
/// Phase 2.1's config loader builds these from `hydra.yaml`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ActionSchema {
    params: BTreeMap<String, ParamSpec>,
}

impl ActionSchema {
    /// An empty schema (no params allowed).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Register one param. Returns the previous spec if the name was
    /// already registered (the config loader turns that into a startup
    /// error).
    pub fn register(&mut self, name: impl Into<String>, spec: ParamSpec) -> Option<ParamSpec> {
        self.params.insert(name.into(), spec)
    }

    /// Look up a param spec by name.
    #[must_use]
    pub fn param(&self, name: &str) -> Option<&ParamSpec> {
        self.params.get(name)
    }

    /// All registered param names, in deterministic order.
    pub fn param_names(&self) -> impl Iterator<Item = &String> {
        self.params.keys()
    }

    /// Number of registered params.
    #[must_use]
    pub fn len(&self) -> usize {
        self.params.len()
    }

    /// Whether no params are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.params.is_empty()
    }
}

/// The action registry (§4.2 `actions:` block): action type → schema.
/// Phase 2.1's config loader populates it from `hydra.yaml`; Phase 1.2
/// uses it only to drive strict parsing (§4.1/§4.6 step 2). An
/// unregistered `type` is *not* a parse error here — §4.6 step 1 denies
/// it as `unknown_action` before schema validation runs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ActionRegistry {
    actions: BTreeMap<String, ActionSchema>,
}

impl ActionRegistry {
    /// An empty registry (nothing registered; every type unknown).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Register (or replace) the schema for one action type.
    pub fn register(&mut self, action_type: impl Into<String>, schema: ActionSchema) {
        self.actions.insert(action_type.into(), schema);
    }

    /// Look up the schema for an action type.
    #[must_use]
    pub fn schema(&self, action_type: &str) -> Option<&ActionSchema> {
        self.actions.get(action_type)
    }

    /// Whether the action type is registered.
    #[must_use]
    pub fn contains(&self, action_type: &str) -> bool {
        self.actions.contains_key(action_type)
    }

    /// Number of registered action types.
    #[must_use]
    pub fn len(&self) -> usize {
        self.actions.len()
    }

    /// Whether the registry is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.actions.is_empty()
    }
}
