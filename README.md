# Mr-Hydra

The [AGT action-gate prototype](https://github.com/mazi3012/Mr-Hydra/pull/3) provides a Hydra-owned action registry and validation layer, an in-process AGT adapter, a sample Rego policy, and focused tests. [PR #5](https://github.com/mazi3012/Mr-Hydra/pull/5) added shared head schemas, a conformance-tested example executable, and a generic subprocess client. [PR #6](https://github.com/mazi3012/Mr-Hydra/pull/6) added the core-owned RFC 8785/JCS Ed25519 JSONL log and explicit signing-key creation and loading. CLI discovery, the standalone AGT head, and integration of the log with action evaluation and CLI commands remain outstanding.

The prototype validates required fields, integer minor-unit money values, and payload size; keeps trusted context separate from action arguments; binds approval to an action digest; escapes and truncates policy messages; and atomically reserves in-memory daily aggregate limits.

**Still outstanding:** daily reservations are not durable or crash-safe, and the action digest is not a cross-language canonicalization contract. The signed-log library is not yet integrated with action decisions or user-facing CLI commands. This is not a production-ready release. Product scope and intended behavior are documented in `HYDRA_PRD.md`; the AGT spike and prototype limitations are recorded in `docs/decisions/0002-agt-policy-engine-spike.md`.

## Development

The v1 core and CLI use Python 3.11 or newer. Heads are language-agnostic executables communicating through the JSON-lines contract; the example action policy uses Rego through AGT. The prototype requires OPA 1.23.0 on `PATH`. Install the pinned Python dependencies and development tools, then run:

```sh
python -m pip install -e '.[dev]'
make check
```

The daily aggregate counter in this prototype is in-memory and is not crash-safe or suitable for production side effects. Durable reservations and their integration with signed decision logging remain future work.

The action digest uses Python's sorted compact JSON encoding for this single-language prototype; it is not yet a cross-language canonicalization contract.