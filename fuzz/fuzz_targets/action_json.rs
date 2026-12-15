#![cfg_attr(feature = "libfuzzer", no_main)]
//! Phase 9.2: fuzz the strict action-request parser (section 4.1).
//!
//! The security invariants under fuzz here are the ones that gate 9.2:
//! `parse_action_request` (with and without the registry) and the
//! duplicate-key scanner must return `Ok`/`Err` — never panic, hang,
//! or blow up on stack depth — for arbitrary bytes, including invalid
//! UTF-8, lone surrogates, deep nesting, and duplicate keys (plain or
//! escape-encoded). On `Ok`, the accepted request is pushed through
//! canonicalization and hashing (the payload-bytes path the store
//! persists), which must likewise never panic.
//!
//! Run: `cargo +nightly fuzz run action_json` (seed corpus in
//! `fuzz/corpus/action_json/`).

mod common;

use std::hint::black_box;

use hydra_core::{check_duplicate_keys, parse_action_request};

fn fuzz(data: &[u8]) {
    let raw = common::as_text(data);
    // The scanner alone: the pre-pass must never panic on junk.
    let _ = check_duplicate_keys(&raw);
    // Shape-only parse, then schema-checked parse against the starter
    // registry — both must be total functions of the input.
    for result in [
        parse_action_request(&raw, None),
        parse_action_request(&raw, Some(common::registry())),
    ] {
        if let Ok(action) = result {
            // Accepted actions go through JCS canonicalization +
            // SHA-256 (action_hash) — also must never panic.
            let _ = action.canonical_payload_bytes();
            let _ = action.action_hash();
            black_box(action);
        }
    }
}

#[cfg(feature = "libfuzzer")]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    fuzz(data);
});

/// Plain-build entry point (CI smoke without nightly/libFuzzer):
/// reads each file given on the command line and runs it through
/// [`fuzz`], so a panic on a seed fails the build. With no arguments
/// there is nothing to replay (libFuzzer's runtime drives `fuzz`
/// directly). Excluded when the `libfuzzer` feature supplies `main`.
#[cfg(not(feature = "libfuzzer"))]
fn main() {
    for path in std::env::args().skip(1) {
        let data = std::fs::read(&path).expect("seed file must be readable");
        fuzz(&data);
    }
}
