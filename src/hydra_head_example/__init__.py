from __future__ import annotations

import json
import sys
from collections.abc import Sequence


def _manifest() -> dict[str, object]:
    return {
        "name": "example",
        "version": "0.1.0",
        "contract": 1,
        "layer": "action",
        "event_types": ["action.decision"],
        "config_keys": [],
    }


def _error(request_id: str | None, code: str, message: str) -> dict[str, object]:
    return {
        "type": "error",
        "id": request_id,
        "code": code,
        "message": message,
    }


def _handle(
    request: object,
    started: bool,
) -> tuple[dict[str, object], bool, bool]:
    if not isinstance(request, dict):
        return _error(None, "invalid_request", "Request must be a JSON object"), started, False

    raw_id = request.get("id")
    request_id = raw_id if isinstance(raw_id, str) and raw_id else None
    if request_id is None:
        return (
            _error(None, "invalid_request", "Request id must be a non-empty string"),
            started,
            False,
        )
    request_type = request.get("type")

    if request_type == "start":
        if not isinstance(request.get("config"), dict):
            return (
                _error(request_id, "invalid_config", "Head config must be an object"),
                started,
                False,
            )
        return {"type": "status_result", "id": request_id, "status": "ready"}, True, False

    if request_type == "status":
        status = "ready" if started else "unavailable"
        return {"type": "status_result", "id": request_id, "status": status}, started, False

    if request_type == "stop":
        return {"type": "stopped", "id": request_id}, started, True

    if request_type != "check":
        return _error(request_id, "unknown_request", "Unsupported request type"), started, False

    if not started:
        return (
            _error(request_id, "not_started", "Head must be started before check"),
            started,
            False,
        )

    action = request.get("action")
    context = request.get("context")
    action_hash = request.get("action_hash")
    if (
        not isinstance(action, dict)
        or not isinstance(context, dict)
        or not isinstance(action_hash, str)
        or not action_hash
    ):
        return (
            _error(request_id, "invalid_check", "Check requires action, context, and action_hash"),
            started,
            False,
        )

    action_type = action.get("type")
    amount = action.get("amount")
    vendor = action.get("vendor")
    if action_type != "payment.create":
        decision, rule_id, reason = "deny", "unknown_action", "Action type is not registered"
    elif type(amount) is not int or amount < 0:
        decision, rule_id, reason = (
            "deny",
            "invalid_amount",
            "Amount must be non-negative integer minor units",
        )
    elif vendor != "Acme":
        decision, rule_id, reason = "deny", "unknown_vendor", "Vendor is not approved"
    elif amount > 10000:
        decision, rule_id, reason = "deny", "payment_limit", "Payment exceeds the example limit"
    else:
        decision, rule_id, reason = "allow", "payment_allowed", "Payment allowed"

    event = {
        "event_type": "action.decision",
        "layer": "action",
        "subject": action_type if isinstance(action_type, str) else "unknown",
        "action_hash": action_hash,
        "decision": decision,
        "rule_id": rule_id,
        "reason": reason,
    }
    return (
        {
            "type": "decision",
            "id": request_id,
            "decision": decision,
            "rule_id": rule_id,
            "reason": reason,
            "events": [event],
        },
        started,
        False,
    )


def main(argv: Sequence[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    if arguments == ["manifest"]:
        print(json.dumps(_manifest(), separators=(",", ":"), ensure_ascii=False))
        return 0
    if arguments:
        print("usage: hydra-head-example [manifest]", file=sys.stderr)
        return 2

    started = False
    for line in sys.stdin:
        try:
            request = json.loads(line)
        except json.JSONDecodeError:
            response, started, stop = (
                _error(None, "invalid_json", "Request line must contain one JSON object"),
                started,
                False,
            )
        else:
            response, started, stop = _handle(request, started)
        print(json.dumps(response, separators=(",", ":"), ensure_ascii=False), flush=True)
        if stop:
            break
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
