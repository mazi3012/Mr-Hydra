#![cfg_attr(feature = "libfuzzer", no_main)]
//! Phase 9.2: fuzz the strict `hydra.yaml` loader (section 4.2).
//!
//! `HydraConfig::parse` runs the YAML duplicate-key scanner, the
//! `serde_yaml` decode, and full connector/action cross-validation.
//! All three must return `Ok`/`Err` (fail-closed startup errors) and
//! never panic or hang on arbitrary bytes. On `Ok`, the config is
//! mapped to the action registry (the exact object the strict parser
//! consumes), which must likewise be total.
//!
//! Run: `cargo +nightly fuzz run hydra_config` (seed corpus in
//! `fuzz/corpus/hydra_config/`).

mod common;

use std::hint::black_box;

use hydra_policy::HydraConfig;

fn fuzz(data: &[u8]) {
    let raw = common::as_text(data);
    if let Ok(config) = HydraConfig::parse(&raw) {
        let registry = config.registry();
        black_box(registry.len());
        black_box(config);
    }
}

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

#[cfg(feature = "libfuzzer")]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    fuzz(data);
});
