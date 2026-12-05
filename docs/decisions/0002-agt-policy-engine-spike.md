# 0002: AGT policy-engine spike

- **Status:** Implemented as a local prototype; release not approved
- **Date:** 2026-12-05
- **Recommendation:** Go for a local prototype only, with Hydra-owned hardening; reassess before release.

## Context

Part 0 of `HYDRA_PRD.md` requires an AGT spike before implementation. The experiment used `agt-policies==5.0.0`, `agent-control-specification==0.3.1b1`, Python 3.12.3, and OPA 1.23.0. The AGT packages and ACS report MIT licensing; AGT 5 policy packages are marked Alpha/Beta, while the latest GitHub release tag visible during the spike was v4.1.0. These components are separately versioned and should be pinned independently.

Sources: [AGT releases](https://github.com/microsoft/agent-governance-toolkit/releases), [AGT policy engine](https://github.com/microsoft/agent-governance-toolkit/tree/main/policy-engine), [AGT PyPI package](https://pypi.org/project/agt-policies/5.0.0/), [ACS PyPI package](https://pypi.org/project/agent-control-specification/0.3.1b1/).

## Results

| Case | Observation |
| --- | --- |
| Payment limit | Rego policy denied a payment above the configured limit. |
| Unknown vendor | Denied; a policy message can include the supplied vendor value. |
| Dangerous shell command | Denied by a Rego rule. |
| Unknown action type | Denied with `runtime_error:tool_unknown` when absent from the tool catalog. |
| Missing required policy-target path | Denied with `runtime_error:path_missing`. |
| Missing nested field in Rego | A direct access to an absent `amount` did not raise a runtime error; with a default-allow policy it allowed. A required-field check or host-side schema validation is necessary. |
| Integer vs float | `10000` and `10000.0` produced the same decision. |
| Hostile and long message | Echoed `<script>` input was returned unescaped. A 300-character vendor value produced a 323-character message; no escaping or 200-character truncation was applied. |
| Payment splitting | Five payments of 9,999 were allowed and the sixth was denied when the host supplied the running total in the snapshot. |
| Concurrent cap | Two concurrent evaluations against the same snapshot both allowed. A prototype host-side lock and reservation allowed one and denied the other. |
| Decision identity and audit | Results included matching `input_identity` and `enforced_identity` hashes. They did not provide the shared event sequence, timestamp, hash chain, or signature required by Hydra's log. |
| Latency | 100 warm end-to-end `AgtRuntime` Rego evaluations: p50 21.253 ms, p95 21.624 ms, p99 22.729 ms, max 23.124 ms. This local sample is not a published benchmark; it met the 50 ms target but not the 5 ms p99 stretch target. |

## Recommendation

Proceed with a local prototype only if the owner accepts the following Hydra-owned responsibilities:

- Validate action schemas and required fields before evaluation; do not rely on Rego undefined-field behavior to fail closed.
- Keep the action registry and trusted context in Hydra, and reserve aggregate counters atomically before allowing concurrent side effects.
- Escape and truncate all agent-controlled messages before display or reuse.
- Bind the approved action identity to execution and write the shared timestamped, hash-chained, signed event log in Hydra.
- Keep AGT behind one adapter and pin each separately-versioned package. Recheck release maturity and repeat the benchmark before a public release.

The owner approved a local AGT prototype with Hydra hardening on 2026-12-05. This approval does not authorize a public release or opening a pull request.

## Prototype implementation

The local prototype was merged in [PR #3](https://github.com/mazi3012/Mr-Hydra/pull/3) on 2026-12-05. `src/hydra/action_gate.py` provides the action registry, host-side validation, trusted-context separation, action-digest binding, safe policy messages, and atomic in-memory daily reservations. `src/hydra/agt_adapter.py` isolates the AGT runtime integration; `tests/fixtures/agt/` contains the sample policy and manifest. `tests/test_action_gate.py` and `tests/test_agt_adapter.py` cover the wrapper and integration cases.

The prototype does not implement durable reservations, crash recovery, the shared signed event log, or cross-language canonicalization for action digests. These remain release-blocking gaps; the local prototype approval is not release approval.
