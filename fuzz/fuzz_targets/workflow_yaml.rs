#![cfg_attr(feature = "libfuzzer", no_main)]
//! Phase 9.2: fuzz the strict workflow loader (section 4.13).
//!
//! `parse_workflow` runs the duplicate-key scanner, the decode, and
//! the shape/confinement validation. The confinement check
//! canonicalizes paths under the workflow directory: fuzz inputs must
//! still be total (no panic on adversarial `prompt_file` values like
//! `/etc/passwd`, `../../etc/passwd`, symlinks, or empty strings).
//! We use the repo root as the workflow dir so the starter seeds'
//! `prompts/`/`samples/` paths resolve; adversarial paths fail closed
//! as `Err` (or resolve inside, harmlessly — the parser never reads
//! file contents). Every outcome must be `Ok`/`Err`.
//!
//! Run: `cargo +nightly fuzz run workflow_yaml` (seed corpus in
//! `fuzz/corpus/workflow_yaml/`).

mod common;

use std::hint::black_box;
use std::path::Path;

use hydra_policy::parse_workflow;

/// Confinement root for fuzzed workflows: the repo root, where the
/// checked-in `examples/` tree lives (seed corpus paths resolve here).
fn workflow_dir() -> &'static Path {
    // `CARGO_MANIFEST_DIR` is the `fuzz/` crate dir at compile time;
    // its parent is the repo root.
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap_or(Path::new("."))
}

fn fuzz(data: &[u8]) {
    let raw = common::as_text(data);
    if let Ok(definition) = parse_workflow(&raw, workflow_dir()) {
        black_box(definition.steps.len());
        black_box(definition);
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
