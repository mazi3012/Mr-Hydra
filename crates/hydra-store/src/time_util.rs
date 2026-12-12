//! RFC 3339 UTC timestamp helpers (PRD §4.8).
//!
//! All stored timestamps are second-precision UTC strings such as
//! `2026-12-11T18:19:18Z`. Second precision keeps lexicographic order
//! equal to temporal order, which the rolling-cap windows (§4.4) rely
//! on. Formatting/parsing/arithmetic is delegated to `chrono`; this
//! module only pins the exact wire format.

use chrono::{DateTime, Duration, SecondsFormat, Utc};

/// Format `instant` as an RFC 3339 UTC string with second precision
/// (e.g. `2026-12-11T18:19:18Z`).
#[must_use]
pub fn format_rfc3339(instant: DateTime<Utc>) -> String {
    instant.to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// Current UTC time (the single wall-clock read on the write path).
#[must_use]
pub fn now() -> DateTime<Utc> {
    Utc::now()
}

/// Parse an RFC 3339 timestamp. Rejects anything chrono cannot parse
/// as a full date-time (date-only strings, missing offsets, etc.).
///
/// # Errors
/// Returns the chrono parse error as a string on failure.
pub fn parse_rfc3339(text: &str) -> Result<DateTime<Utc>, String> {
    DateTime::parse_from_rfc3339(text)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|e| e.to_string())
}

/// `instant + delta_seconds` (used for approval expiry, §4.9).
#[must_use]
pub fn add_secs(instant: DateTime<Utc>, delta_seconds: i64) -> DateTime<Utc> {
    instant + Duration::seconds(delta_seconds)
}

/// `instant - delta_seconds` (rolling window lower bounds, §4.4).
#[must_use]
pub fn sub_secs(instant: DateTime<Utc>, delta_seconds: i64) -> DateTime<Utc> {
    instant - Duration::seconds(delta_seconds)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch_formats_and_parses() {
        let epoch = DateTime::from_timestamp(0, 0).expect("epoch exists");
        assert_eq!(format_rfc3339(epoch), "1970-01-01T00:00:00Z");
        assert_eq!(parse_rfc3339("1970-01-01T00:00:00Z").unwrap(), epoch);
    }

    #[test]
    fn known_instant_roundtrips() {
        // 1797292800 = 2026-12-15T00:00:00Z (verified with `date -u`).
        let instant = DateTime::from_timestamp(1_797_292_800, 0).expect("instant exists");
        assert_eq!(format_rfc3339(instant), "2026-12-15T00:00:00Z");
        assert_eq!(parse_rfc3339("2026-12-15T00:00:00Z").unwrap(), instant);
    }

    #[test]
    fn arithmetic_moves_by_whole_seconds() {
        let epoch = DateTime::from_timestamp(0, 0).expect("epoch exists");
        assert_eq!(
            format_rfc3339(add_secs(epoch, 86_400)),
            "1970-01-02T00:00:00Z"
        );
        assert_eq!(
            format_rfc3339(sub_secs(add_secs(epoch, 86_400), 86_400)),
            "1970-01-01T00:00:00Z"
        );
    }

    #[test]
    fn malformed_timestamps_are_errors() {
        assert!(parse_rfc3339("2026-12-15").is_err());
        assert!(parse_rfc3339("not-a-date").is_err());
        assert!(parse_rfc3339("").is_err());
    }

    #[test]
    fn lexicographic_order_matches_temporal_order() {
        // Second-precision UTC strings sort chronologically (§4.4).
        let a = format_rfc3339(DateTime::from_timestamp(1_000, 0).unwrap());
        let b = format_rfc3339(DateTime::from_timestamp(2_000, 0).unwrap());
        assert!(a < b);
    }
}
