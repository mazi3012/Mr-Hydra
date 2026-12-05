from __future__ import annotations

import json
from collections.abc import Mapping
from copy import deepcopy
from datetime import UTC, datetime
from pathlib import Path

from agt.policies.runtime import AgtRuntime

from .action_gate import PolicyResult


class AgtPolicyEngine:
    """The sole Hydra adapter to the AGT policy runtime."""

    def __init__(self, manifest_path: str | Path) -> None:
        self._runtime = AgtRuntime(manifest_path)

    def evaluate(
        self,
        action_type: str,
        arguments: Mapping[str, object],
        context: Mapping[str, object],
    ) -> PolicyResult:
        now = datetime.now(UTC).isoformat().replace("+00:00", "Z")
        snapshot = {
            "envelope": {
                "agent": {"id": "hydra", "name": "Hydra", "version": "0.1.0"},
                "session": {"id": "hydra-local", "started_at": now},
                "intervention_point": "pre_tool_call",
                "timestamp": now,
                "budgets": {
                    "tool_call_count": 0,
                    "token_count": 0,
                    "elapsed_seconds": 0.0,
                    "cost_usd": 0.0,
                },
            },
            "tool_call": {
                "name": action_type,
                "args": deepcopy(dict(arguments)),
                "id": "hydra-check",
            },
            "hydra_context": json.loads(
                json.dumps(
                    context,
                    sort_keys=True,
                    separators=(",", ":"),
                    allow_nan=False,
                )
            ),
        }
        result = self._runtime.evaluate_intervention_point(
            "pre_tool_call",
            snapshot,
            mode="evaluate_only",
        )
        verdict = str(result.verdict)
        supported_verdict = verdict in {"allow", "deny"}
        return PolicyResult(
            allowed=verdict == "allow",
            reason=result.reason or ("unsupported_verdict" if not supported_verdict else verdict),
            message=result.message or result.detail or result.reason or "",
            rule_id=result.matched_rule,
            audit_entry=dict(result.audit_entry),
        )
