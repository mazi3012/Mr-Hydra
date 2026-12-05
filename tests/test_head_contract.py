import json
import shutil
import subprocess
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator, FormatChecker, ValidationError

SPEC_DIR = Path(__file__).parents[1] / "spec"
MANIFEST_SCHEMA = json.loads((SPEC_DIR / "head-manifest.schema.json").read_text())
PROTOCOL_SCHEMA = json.loads((SPEC_DIR / "head-protocol.schema.json").read_text())
EVENT_SCHEMA = json.loads((SPEC_DIR / "event.schema.json").read_text())


def test_shared_schemas_are_valid_and_signed_events_require_ed25519() -> None:
    for schema in (MANIFEST_SCHEMA, PROTOCOL_SCHEMA, EVENT_SCHEMA):
        Draft202012Validator.check_schema(schema)

    event = {
        "schema_version": 1,
        "seq": 1,
        "ts": "2026-12-05T00:00:00Z",
        "prev_hash": None,
        "hash": "a" * 64,
        "signature": {
            "algorithm": "Ed25519",
            "key_id": "b" * 64,
            "value": "AA==",
        },
        "event_type": "action.decision",
        "layer": "action",
        "subject": "payment.create",
        "action_hash": "action-digest-1",
        "decision": "allow",
        "rule_id": "payment_allowed",
        "reason": "Payment allowed",
    }
    validator = Draft202012Validator(EVENT_SCHEMA, format_checker=FormatChecker())
    validator.validate(event)

    event["signature"]["algorithm"] = "HMAC"
    with pytest.raises(ValidationError):
        validator.validate(event)


def test_example_head_manifest_conforms_to_contract() -> None:
    executable = shutil.which("hydra-head-example")
    assert executable is not None

    result = subprocess.run(
        [executable, "manifest"],
        check=True,
        capture_output=True,
        text=True,
        timeout=5,
    )
    manifest = json.loads(result.stdout)

    Draft202012Validator(MANIFEST_SCHEMA).validate(manifest)
    assert manifest["contract"] == 1
    assert result.stderr == ""


def test_example_head_process_conforms_to_json_lines_protocol() -> None:
    executable = shutil.which("hydra-head-example")
    assert executable is not None
    requests = [
        {
            "type": "start",
            "id": "start-1",
            "config": {},
        },
        {
            "type": "status",
            "id": "status-1",
        },
        {
            "type": "check",
            "id": "allow-1",
            "action": {"type": "payment.create", "amount": 10000, "vendor": "Acme"},
            "context": {},
            "action_hash": "action-digest-1",
        },
        {
            "type": "check",
            "id": "deny-1",
            "action": {"type": "payment.create", "amount": 10001, "vendor": "Acme"},
            "context": {},
            "action_hash": "action-digest-2",
        },
    ]
    request_validator = Draft202012Validator(
        {
            "$schema": PROTOCOL_SCHEMA["$schema"],
            "$defs": PROTOCOL_SCHEMA["$defs"],
            "$ref": "#/$defs/request",
        }
    )
    response_validator = Draft202012Validator(
        {
            "$schema": PROTOCOL_SCHEMA["$schema"],
            "$defs": PROTOCOL_SCHEMA["$defs"],
            "$ref": "#/$defs/response",
        }
    )
    for request in requests:
        request_validator.validate(request)

    input_lines = [json.dumps(request) for request in requests]
    input_lines.extend(
        [
            "{invalid json",
            json.dumps({"type": "stop", "id": "stop-1"}),
        ]
    )
    result = subprocess.run(
        [executable],
        input="\n".join(input_lines) + "\n",
        capture_output=True,
        text=True,
        timeout=5,
    )
    assert result.returncode == 0
    assert result.stderr == ""
    responses = [json.loads(line) for line in result.stdout.splitlines()]

    assert len(responses) == 6
    for response in responses:
        response_validator.validate(response)

    assert [response["id"] for response in responses[:4]] == [
        "start-1",
        "status-1",
        "allow-1",
        "deny-1",
    ]
    assert responses[0]["status"] == "ready"
    assert responses[1]["status"] == "ready"
    assert responses[2]["decision"] == "allow"
    assert responses[2]["events"][0]["action_hash"] == "action-digest-1"
    assert responses[3]["decision"] == "deny"
    assert responses[4]["code"] == "invalid_json"
    assert responses[4]["id"] is None
    assert responses[5] == {"type": "stopped", "id": "stop-1"}
