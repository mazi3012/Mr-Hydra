import shutil
import sys
from pathlib import Path

import pytest

from hydra.head_process import HeadProcess, HeadUnavailableError

FAULTY_HEAD = Path(__file__).parent / "fixtures" / "heads" / "faulty_head.py"


def test_head_process_starts_checks_and_stops_example_executable() -> None:
    executable = shutil.which("hydra-head-example")
    assert executable is not None

    with HeadProcess([executable], {}, timeout_seconds=1) as head:
        assert head.manifest["name"] == "example"
        assert head.status()["status"] == "ready"

        allowed = head.check(
            {"type": "payment.create", "amount": 10000, "vendor": "Acme"},
            {},
            "approved-action",
        )
        denied = head.check(
            {"type": "payment.create", "amount": 10001, "vendor": "Acme"},
            {},
            "denied-action",
        )

    assert allowed["decision"] == "allow"
    assert denied["decision"] == "deny"


@pytest.mark.parametrize("mode", ["crash", "timeout", "bad-json", "wrong-id"])
def test_head_process_fails_closed_on_child_process_failures(mode: str) -> None:
    with pytest.raises(HeadUnavailableError):
        HeadProcess(
            [sys.executable, str(FAULTY_HEAD), mode],
            {},
            timeout_seconds=0.1,
        )


def test_head_process_rejects_malformed_decisions_and_oversized_messages() -> None:
    with HeadProcess(
        [sys.executable, str(FAULTY_HEAD), "bad-event"],
        {},
        timeout_seconds=1,
    ) as head:
        with pytest.raises(HeadUnavailableError, match="invalid decision"):
            head.check({"type": "example"}, {}, "action-hash")

    with HeadProcess(
        [sys.executable, str(FAULTY_HEAD), "oversized"],
        {},
        timeout_seconds=1,
        max_message_bytes=256,
    ) as head:
        with pytest.raises(HeadUnavailableError, match="message limit"):
            head.status()


def test_head_process_rejects_incompatible_manifest() -> None:
    with pytest.raises(HeadUnavailableError, match="manifest"):
        HeadProcess([sys.executable, str(FAULTY_HEAD), "mismatch"], {}, timeout_seconds=1)
