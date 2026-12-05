import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest

from hydra.action_gate import (
    ActionChangedError,
    ActionDefinition,
    ActionGate,
    InvalidContextError,
    PolicyResult,
)


class RecordingPolicy:
    def __init__(self, allowed: bool = True, message: str = "ok") -> None:
        self.allowed = allowed
        self.message = message
        self.calls: list[tuple[str, dict[str, object], dict[str, object]]] = []

    def evaluate(self, action_type, arguments, context):
        self.calls.append((action_type, dict(arguments), dict(context)))
        return PolicyResult(self.allowed, "test_rule", self.message, "test-rule")


def payment_definition(daily_limit_minor: int | None = None) -> ActionDefinition:
    return ActionDefinition(
        required_fields=frozenset({"amount", "vendor"}),
        money_fields=frozenset({"amount"}),
        daily_limit_field="amount" if daily_limit_minor is not None else None,
        daily_limit_minor=daily_limit_minor,
    )


def test_unknown_action_type_is_denied_without_calling_policy() -> None:
    policy = RecordingPolicy()
    gate = ActionGate(policy, {}, max_payload_bytes=1024)

    result = gate.evaluate({"type": "filesystem.write", "path": "/tmp/x"})

    assert not result.allowed
    assert result.reason == "unknown_action_type"
    assert policy.calls == []


def test_missing_required_field_is_denied_before_policy() -> None:
    policy = RecordingPolicy()
    gate = ActionGate(
        policy,
        {"payment.create": payment_definition()},
        max_payload_bytes=1024,
    )

    result = gate.evaluate({"type": "payment.create", "vendor": "Acme"})

    assert not result.allowed
    assert result.reason == "required_field_missing"
    assert policy.calls == []


def test_daily_limit_requires_an_integer_money_field_that_is_required() -> None:
    with pytest.raises(ValueError, match="must also be required"):
        ActionDefinition(
            money_fields=frozenset({"amount"}),
            daily_limit_field="amount",
            daily_limit_minor=50000,
        )


@pytest.mark.parametrize("amount", [10000.0, True])
def test_money_fields_reject_float_and_boolean(amount: object) -> None:
    policy = RecordingPolicy()
    gate = ActionGate(
        policy,
        {"payment.create": payment_definition()},
        max_payload_bytes=1024,
    )

    result = gate.evaluate({"type": "payment.create", "amount": amount, "vendor": "Acme"})

    assert not result.allowed
    assert result.reason == "invalid_money"
    assert policy.calls == []


def test_daily_limit_rejects_negative_amount() -> None:
    policy = RecordingPolicy()
    gate = ActionGate(
        policy,
        {"payment.create": payment_definition(daily_limit_minor=50000)},
        max_payload_bytes=1024,
    )

    result = gate.evaluate({"type": "payment.create", "amount": -1, "vendor": "Acme"})

    assert not result.allowed
    assert result.reason == "invalid_money"
    assert policy.calls == []


def test_payload_limit_is_enforced() -> None:
    policy = RecordingPolicy()
    gate = ActionGate(
        policy,
        {"payment.create": payment_definition()},
        max_payload_bytes=40,
    )

    result = gate.evaluate({"type": "payment.create", "amount": 1, "vendor": "x" * 100})

    assert not result.allowed
    assert result.reason == "payload_too_large"
    assert policy.calls == []


def test_context_is_separate_and_action_hash_is_bound() -> None:
    policy = RecordingPolicy()
    gate = ActionGate(
        policy,
        {"payment.create": payment_definition()},
        max_payload_bytes=1024,
    )
    action = {"type": "payment.create", "amount": 100, "vendor": "Acme"}

    result = gate.evaluate(action, {"approved": True})

    assert result.allowed
    assert policy.calls[0][2]["trusted"] == {"approved": True}
    assert policy.calls[0][2]["counters"] == {}
    gate.assert_action_unchanged(action, result)
    with pytest.raises(ActionChangedError):
        gate.assert_action_unchanged({**action, "amount": 101}, result)


def test_untrusted_policy_message_is_escaped_and_limited() -> None:
    policy = RecordingPolicy(
        allowed=False,
        message=f"Vendor {'<script>' + 'x' * 300 + '</script>'} is blocked",
    )
    gate = ActionGate(
        policy,
        {"payment.create": payment_definition()},
        max_payload_bytes=2048,
    )

    result = gate.evaluate({"type": "payment.create", "amount": 1, "vendor": "untrusted"})

    assert len(result.message) <= 200
    assert "<script>" not in result.message
    assert "&lt;script&gt;" in result.message
    assert result.message.endswith("...")


def test_context_rejects_non_json_values() -> None:
    gate = ActionGate(
        RecordingPolicy(),
        {"payment.create": payment_definition()},
        max_payload_bytes=1024,
    )

    with pytest.raises(InvalidContextError):
        gate.evaluate(
            {"type": "payment.create", "amount": 1, "vendor": "Acme"},
            {"bad": object()},
        )

    with pytest.raises(InvalidContextError):
        gate.evaluate(
            {"type": "payment.create", "amount": 1, "vendor": "Acme"},
            [],
        )


def test_core_import_does_not_load_agt() -> None:
    subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import sys; import hydra.action_gate; import hydra.head_process; "
                "assert not any(name == 'agt' or name.startswith('agt.') "
                "for name in sys.modules)"
            ),
        ],
        check=True,
        capture_output=True,
        text=True,
    )


def test_daily_counter_reservation_is_atomic() -> None:
    policy = RecordingPolicy()
    gate = ActionGate(
        policy,
        {"payment.create": payment_definition(daily_limit_minor=15000)},
        max_payload_bytes=1024,
    )
    barrier = Barrier(2)

    def check_payment() -> bool:
        barrier.wait()
        return gate.evaluate({"type": "payment.create", "amount": 9000, "vendor": "Acme"}).allowed

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(lambda _: check_payment(), range(2)))

    assert sorted(outcomes) == [False, True]
    assert len(policy.calls) == 1
