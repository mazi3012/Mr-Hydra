import base64
import hashlib
import json
import os
import stat
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
import rfc8785
from jsonschema import Draft202012Validator, FormatChecker

from hydra.signed_log import (
    EventLogError,
    EventLogVerificationError,
    SignedEventLog,
    SigningKey,
    default_signing_key_directory,
)

EVENT_SCHEMA = json.loads(
    (Path(__file__).parents[1] / "spec" / "event.schema.json").read_text(encoding="utf-8")
)


def decision_event(subject: str = "payment.create") -> dict[str, object]:
    return {
        "event_type": "action.decision",
        "layer": "action",
        "subject": subject,
        "action_hash": "action-hash",
        "decision": "deny",
        "rule_id": "payment-limit",
        "reason": "Payment exceeds the limit",
    }


def test_signing_key_create_load_and_no_silent_replacement(tmp_path: Path) -> None:
    key_directory = tmp_path / "keys"
    key = SigningKey.create(key_directory)
    loaded = SigningKey.load(key_directory)

    assert key.key_id == loaded.key_id
    assert (key_directory / "signing.pub").read_bytes() == key.export_public_key()
    if os.name != "nt":
        assert stat.S_IMODE(key_directory.stat().st_mode) == 0o700
        assert stat.S_IMODE((key_directory / "signing.key").stat().st_mode) == 0o600

    with pytest.raises(FileExistsError):
        SigningKey.create(key_directory)
    assert SigningKey.load(key_directory).key_id == key.key_id


def test_signing_key_rejects_insecure_directory_and_missing_key(tmp_path: Path) -> None:
    if os.name == "nt":
        pytest.skip("POSIX key-directory permissions are not available on Windows")
    insecure_directory = tmp_path / "insecure"
    insecure_directory.mkdir(mode=0o755)
    insecure_directory.chmod(0o755)

    with pytest.raises(PermissionError, match="accessible by other users"):
        SigningKey.create(insecure_directory)
    with pytest.raises(FileNotFoundError):
        SigningKey.load(tmp_path / "missing")


def test_default_key_directory_uses_xdg_config_home(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))

    assert default_signing_key_directory() == tmp_path / "config" / "hydra" / "keys"


def test_signed_log_appends_jcs_hash_chain_and_verifies_public_key_only(
    tmp_path: Path,
) -> None:
    key = SigningKey.create(tmp_path / "keys")
    log_path = tmp_path / "data" / "events.jsonl"
    log = SignedEventLog(log_path, key)

    first = log.append(decision_event())
    second = log.append_transaction(
        lambda history: {
            **decision_event("shell.exec"),
            "history_count": len(history),
            "future_event_field": {"kept": True},
        }
    )

    assert first["seq"] == 1
    assert first["prev_hash"] is None
    assert second["seq"] == 2
    assert second["prev_hash"] == first["hash"]
    assert second["future_event_field"] == {"kept": True}
    assert log.verify() == 2
    Draft202012Validator(EVENT_SCHEMA, format_checker=FormatChecker()).validate(first)
    assert log_path.read_bytes().splitlines()[0] == rfc8785.dumps(first)
    if os.name != "nt":
        assert stat.S_IMODE(log_path.stat().st_mode) == 0o600
        assert stat.S_IMODE(log_path.with_name("events.jsonl.lock").stat().st_mode) == 0o600

    base_event = {name: value for name, value in first.items() if name not in {"hash", "signature"}}
    digest = hashlib.sha256(rfc8785.dumps(base_event)).digest()
    signature = first["signature"]
    key.public_key.verify(base64.b64decode(signature["value"]), digest)
    assert first["hash"] == digest.hex()

    trusted_public_key = SigningKey.load_public_key(key.directory / "signing.pub")
    assert SignedEventLog(log_path).verify(trusted_public_key) == 2


def test_signed_log_rejects_tampering_and_will_not_extend_invalid_history(
    tmp_path: Path,
) -> None:
    key = SigningKey.create(tmp_path / "keys")
    log_path = tmp_path / "events.jsonl"
    log = SignedEventLog(log_path, key)
    log.append(decision_event())
    original = log_path.read_text(encoding="utf-8")
    event = json.loads(original)
    event["reason"] = "rewritten"
    log_path.write_bytes(rfc8785.dumps(event) + b"\n")

    with pytest.raises(EventLogVerificationError, match="invalid hash"):
        log.verify()
    with pytest.raises(EventLogVerificationError):
        log.append(decision_event("shell.exec"))
    assert log_path.read_text(encoding="utf-8") != original


def test_signed_log_rejects_noncanonical_jsonl_records(tmp_path: Path) -> None:
    key = SigningKey.create(tmp_path / "keys")
    log_path = tmp_path / "events.jsonl"
    log = SignedEventLog(log_path, key)
    log.append(decision_event())
    event = json.loads(log_path.read_text(encoding="utf-8"))
    log_path.write_text(
        json.dumps(event, separators=(",", ": ")) + "\n",
        encoding="utf-8",
    )

    with pytest.raises(EventLogVerificationError, match="not canonical JCS"):
        log.verify()


def test_signed_log_requires_the_trusted_public_key(tmp_path: Path) -> None:
    signing_key = SigningKey.create(tmp_path / "signer")
    other_key = SigningKey.create(tmp_path / "other")
    log = SignedEventLog(tmp_path / "events.jsonl", signing_key)
    log.append(decision_event())

    with pytest.raises(EventLogVerificationError, match="signature metadata"):
        log.verify(other_key.public_key)


def test_signed_log_rejects_incomplete_lines_and_core_owned_fields(tmp_path: Path) -> None:
    key = SigningKey.create(tmp_path / "keys")
    log_path = tmp_path / "events.jsonl"
    log = SignedEventLog(log_path, key)

    with pytest.raises(EventLogError, match="core-owned"):
        log.append({**decision_event(), "seq": 10})

    log_path.write_bytes(b'{"partial":')
    if os.name != "nt":
        log_path.chmod(0o600)
    with pytest.raises(EventLogVerificationError, match="incomplete"):
        log.verify()


def test_signed_log_transaction_does_not_append_on_callback_failure(tmp_path: Path) -> None:
    key = SigningKey.create(tmp_path / "keys")
    log_path = tmp_path / "events.jsonl"
    log = SignedEventLog(log_path, key)
    log.append(decision_event())
    original = log_path.read_bytes()

    def fail(_history: object) -> dict[str, object]:
        raise RuntimeError("policy evaluation failed")

    with pytest.raises(RuntimeError, match="policy evaluation failed"):
        log.append_transaction(fail)

    assert log_path.read_bytes() == original
    assert log.verify() == 1


def test_signed_log_serializes_concurrent_process_appends(tmp_path: Path) -> None:
    key_directory = tmp_path / "keys"
    log_path = tmp_path / "events.jsonl"
    SigningKey.create(key_directory)
    worker = (
        "import sys; from pathlib import Path; "
        "from hydra.signed_log import SignedEventLog, SigningKey; "
        "key = SigningKey.load(Path(sys.argv[1])); "
        "log = SignedEventLog(Path(sys.argv[2]), key); "
        "log.append({'event_type': 'test', 'layer': 'test', 'subject': sys.argv[3], "
        "'action_hash': 'hash', 'decision': 'deny', 'reason': 'test'})"
    )

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(
            pool.map(
                lambda index: subprocess.run(
                    [
                        sys.executable,
                        "-c",
                        worker,
                        str(key_directory),
                        str(log_path),
                        f"worker-{index}",
                    ],
                    check=True,
                    capture_output=True,
                    text=True,
                    timeout=10,
                ),
                range(4),
            )
        )

    assert all(result.returncode == 0 for result in results)
    events = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
    assert [event["seq"] for event in events] == [1, 2, 3, 4]
    assert SignedEventLog(log_path, SigningKey.load(key_directory)).verify() == 4


def test_signed_log_requires_signing_key_to_append(tmp_path: Path) -> None:
    log = SignedEventLog(tmp_path / "events.jsonl")

    with pytest.raises(EventLogError, match="private signing key"):
        log.append(decision_event())
