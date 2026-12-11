//! Official RFC 8785 (JCS) test vectors from
//! <https://github.com/cyberphone/json-canonicalization> (`testdata/`,
//! master), committed byte-exact under `tests/vectors/` (git blob SHAs
//! verified against the upstream listing at import time).
//!
//! For each vector: canonicalizing the parsed `input-<name>.json` must
//! reproduce both `output-<name>.json` (as text) and the byte-exact
//! `outhex-<name>.txt` (space-separated hex). The outhex files are the
//! authoritative form — they pin escapes and non-ASCII bytes that a
//! text comparison would normalize away.

use hydra_core::{canonicalize, canonicalize_value};
use serde_json::Value;

const VECTORS: [&str; 6] = [
    "arrays",
    "french",
    "structures",
    "unicode",
    "values",
    "weird",
];

fn read_vector(file: &str) -> Vec<u8> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/vectors")
        .join(file);
    std::fs::read(&path).unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()))
}

fn parse_outhex(text: &str) -> Vec<u8> {
    text.split_whitespace()
        .map(|tok| u8::from_str_radix(tok, 16).expect("outhex token must be valid hex"))
        .collect()
}

#[test]
fn rfc8785_official_vectors_match() {
    for name in VECTORS {
        let input = read_vector(&format!("input-{name}.json"));
        let expected_text = read_vector(&format!("output-{name}.json"));
        let expected_hex = read_vector(&format!("outhex-{name}.txt"));
        let expected_hex = String::from_utf8(expected_hex).unwrap();

        // Hydra's canonical entry point for parsed JSON values.
        let value: Value = serde_json::from_slice(&input).unwrap();
        let via_value = canonicalize_value(&value).unwrap();
        assert_eq!(
            via_value,
            parse_outhex(&expected_hex),
            "vector {name}: JCS bytes differ from outhex"
        );
        assert_eq!(
            via_value, expected_text,
            "vector {name}: JCS text differs from output"
        );

        // The generic Serialize path must agree byte-for-byte.
        let via_generic = canonicalize(&value).unwrap();
        assert_eq!(via_generic, via_value, "vector {name}: paths disagree");
    }
}
