# Contributing

Thanks for helping improve Mr Hydra. This guide covers building, testing, and opening a pull request.

## Prerequisites

- Rust >= 1.81 (workspace MSRV). Any recent stable via [rustup](https://rustup.rs) works.
- Linux, macOS, or another platform Rust supports. CI runs on Ubuntu.

## Build and test

```bash
cargo build --release
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
```

All four must pass before you open a PR; CI (`.github/workflows/ci.yml`) runs the same gates plus a fuzz seed replay. Benchmarks: `cargo bench -p hydra-policy`. Fuzzing needs nightly + libFuzzer — see [`fuzz/README.md`](fuzz/README.md); the stable seed-replay smoke needs no nightly:

```bash
cd fuzz && cargo build
```

Try the end-to-end flow with `bash examples/demo.sh` or follow [`docs/quickstart.md`](docs/quickstart.md).

## Ground rules

- **Fail closed:** any error on the decision, storage, or execution path must produce no side effect. Never weaken, skip, or delete a test to make it pass.
- **One focused change per PR.** No unrelated refactors.
- **Boundary rule:** only `hydra-policy` may depend on `agentmesh` / `serde_yaml`. Verify any new dependency's API against its pinned version in `Cargo.lock` before using it, and keep the MSRV (1.81) build green.
- **Secrets never in git.** Tokens, signing keys, and runtime data under `.hydra/` are gitignored — keep it that way. Never commit `<data_dir>` contents.
- Update `CHANGELOG.md` for user-visible changes, and `README.md` / docs when behaviour changes.

## Pull requests

1. Branch from `main`: `git switch -c <type>/<short-topic>` (for example `fix/runs-list-single-pass`).
2. Keep the diff focused; add or update tests for behaviour changes.
3. Run the gates above. Describe what changed, how you verified it, and any risks.
4. A maintainer reviews and merges. **Merging is a maintainer decision** — contributors do not merge their own PRs, and release tags are cut by maintainers only.

## Reporting issues

Open a GitHub issue with steps to reproduce (include `hydra --version` and your `hydra.yaml` with secrets redacted). For vulnerabilities, follow [`SECURITY.md`](SECURITY.md) instead — do not open a public issue.
