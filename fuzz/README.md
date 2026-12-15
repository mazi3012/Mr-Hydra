# Fuzzing (Phase 9.2)

PRD §5 Phase 9.2: *"Fuzz action JSON and YAML config parsers."* This
directory is a **separate Cargo workspace** (`fuzz/Cargo.toml`) of
libFuzzer targets over every untrusted-input parser. It is deliberately
outside the shipped workspace: libFuzzer links its own `main` and needs
nightly sanitizer coverage, neither of which may pollute the MSRV 1.81
build or the `hydra` binary (PRD §0/§7 gates run on the root workspace
and never see this crate).

## Targets

| Target | Parser under fuzz | Source |
| --- | --- | --- |
| `action_json` | `hydra_core::parse_action_request` (with/without registry) + `check_duplicate_keys`, then JCS/hash on acceptance (§4.1) | `crates/hydra-core/src/parser.rs` |
| `hydra_config` | `hydra_policy::HydraConfig::parse` + registry build (§4.2) | `crates/hydra-policy/src/config.rs` |
| `rules_yaml` | `Ruleset::parse` + §4.6 evaluation with the mutated ruleset (§4.4) | `crates/hydra-policy/src/rules.rs` |
| `agt_yaml` | `AgtAdapter::load_from_yaml` + gate evaluation (§4.3, pinned `agentmesh`) | `crates/hydra-policy/src/agt.rs` |
| `testfile_yaml` | `parse_test_file` + `run_test_file` (§4.12) | `crates/hydra-policy/src/testfile.rs` |
| `workflow_yaml` | `parse_workflow` incl. §4.13 path confinement | `crates/hydra-policy/src/workflow.rs` |

The invariant every target asserts is **totality**: any input bytes
must produce `Ok`/`Err` — never a panic, hang, abort, or unbounded
memory. A libFuzzer crash (panic/abort/timeout/OOM) is a 9.2 finding.

## Run

Needs nightly (libFuzzer coverage) + `cargo-fuzz` + a C++ compiler
(clang is used by libFuzzer's runtime build):

```bash
rustup toolchain install nightly --profile minimal
cargo install cargo-fuzz --locked
cd fuzz
# --all-features is REQUIRED: it enables this crate's `libfuzzer`
# feature (libfuzzer-sys runtime link). Without it, cargo-fuzz builds
# the plain stdin/replay binaries and libFuzzer's flags are fed to the
# replay `main`, which exits immediately (verified 2026-12-15).
cargo +nightly fuzz run --all-features action_json        # 60s smoke seed
cargo +nightly fuzz run --all-features hydra_config
cargo +nightly fuzz run --all-features rules_yaml
cargo +nightly fuzz run --all-features agt_yaml
cargo +nightly fuzz run --all-features testfile_yaml
cargo +nightly fuzz run --all-features workflow_yaml
```

A timed baseline campaign (60 s per target) ends cleanly with
`-max_total_time=60 -print_final_stats=1` after `--`:

```bash
cargo +nightly fuzz run --all-features action_json -- -max_total_time=60 -print_final_stats=1
```

Each target starts from the checked-in seed corpus in
`fuzz/corpus/<target>/` (valid starter documents plus adversarial
seeds: duplicate keys, escaped-key collisions, float `_minor`,
deep nesting, invalid UTF-8, lone surrogates). libFuzzer grows the
corpus under `fuzz/corpus/<target>/` — commit valuable new seeds;
crash artifacts land in `fuzz/artifacts/<target>/` (minimize, fix,
add the minimized input as a regression seed, see below).

## CI smoke (no nightly)

CI builds every target as a plain binary (the
`libfuzzer-sys` std-library feature off) and replays the seed corpus
through each one, so a regression that panics on a known seed fails
the build without needing nightly:

```bash
cd fuzz
cargo build
for t in action_json hydra_config rules_yaml agt_yaml testfile_yaml workflow_yaml; do
  ./target/debug/$t corpus/$t/*
done
```

For regression seeds, add the minimized crashing input to
`fuzz/corpus/<target>/` and it is replayed on every CI run.

## Results (2026-12-15 baseline)

Ran on nightly (rustc 1.102.0-nightly) with `cargo-fuzz 0.13.2` and
AddressSanitizer, Intel Core i5-6500, Linux x86_64. Each target ran a
60-second campaign (`-max_total_time=60 -print_final_stats=1`, starting
from the checked-in seeds). **No crashes, leaks, OOMs, or timeouts on
any target** — `fuzz/artifacts/` stayed empty. Executions and final
corpus sizes below are from the campaign logs; the checked-in corpus
was then trimmed to the named starter seeds plus a small spread of
coverage-growing campaign inputs per target (121 files, ~1.3 MB), which
CI replays on every run:

| Target | Executions (60 s) | Avg exec/s | Peak RSS | Corpus after campaign | Checked in |
| --- | ---: | ---: | ---: | ---: | ---: |
| `action_json` | 734,578 | 12,042 | 516 MB | 1,248 | 32 |
| `hydra_config` | 304,961 | 4,999 | 231 MB | 1,650 | 20 |
| `rules_yaml` | 192,204 | 3,150 | 248 MB | 1,477 | 17 |
| `agt_yaml` | 296,639 | 4,862 | 228 MB | 1,768 | 17 |
| `testfile_yaml` | 305,792 | 5,012 | 239 MB | 1,707 | 18 |
| `workflow_yaml` | 283,113 | 4,641 | 222 MB | 1,456 | 17 |

Every execution returned `Ok`/`Err` — the totality invariant held across
all six parsers for ~2.12M mutated inputs. The slowest single unit on
every target was under 1 s (libFuzzer stat `slowest_unit_time_sec: 0`)
with no timeout artifacts. The trimmed corpus was replayed through the
stable CI-smoke binaries immediately afterwards: all six targets pass.

Notes from the baseline run:

- The `testfile_yaml` target originally evaluated one fixed action
  after a successful parse; it now re-serializes each parsed case's
  action back to JSON and runs the mutated params through the real
  parser + rules evaluation (the in-memory twin of `run_test_file`'s
  `run_case`), so the campaign actually exercises mutated case actions.
  Three read-only accessors (`TestCase::request_id` / `action_type` /
  `params`) were added to `hydra-policy` for this; expectation
  pass/fail is deliberately not asserted (mutated documents may
  legitimately mismatch — totality is the invariant).
- `cargo fuzz cmin` corpus minimization was attempted first but did not
  complete in this environment (the minimizer's rebuild made no
  progress within the session timeout); the corpus was trimmed by hand
  instead (named seeds always kept, plus a random spread of
  campaign-grown inputs). No campaign finding was lost either way —
  there were no crashes to preserve.

## Fixing a crash

1. Minimize: `cargo +nightly fuzz tmin <target> <artifact>`
2. Reproduce: `cargo +nightly fuzz run <target> <artifact>`
3. Fix the parser (never weaken the target's assertions), re-run the
   campaign, and commit the minimized input as a seed under
   `fuzz/corpus/<target>/` so CI replays it forever.
4. Note the fix in `docs/troubleshooting.md` and save an LTM checkpoint.
