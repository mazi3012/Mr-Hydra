from pathlib import Path

from hydra.action_gate import ActionDefinition, ActionGate
from hydra.agt_adapter import AgtPolicyEngine

FIXTURE_DIR = Path(__file__).parent / "fixtures" / "agt"


def make_gate() -> ActionGate:
    return ActionGate(
        AgtPolicyEngine(FIXTURE_DIR / "manifest.yaml"),
        {
            "payment.create": ActionDefinition(
                required_fields=frozenset({"amount", "vendor"}),
                money_fields=frozenset({"amount"}),
                daily_limit_field="amount",
                daily_limit_minor=50000,
            ),
            "shell.exec": ActionDefinition(
                required_fields=frozenset({"command"}),
            ),
        },
        max_payload_bytes=65536,
    )


def test_agt_allows_and_denies_payment_policy() -> None:
    gate = make_gate()

    allowed = gate.evaluate({"type": "payment.create", "amount": 10000, "vendor": "Acme"})
    denied = gate.evaluate({"type": "payment.create", "amount": 10001, "vendor": "Acme"})

    assert allowed.allowed
    assert allowed.reason == "payment_allowed"
    assert denied.reason == "payment_limit"
    assert denied.audit_entry["input_identity"]
    assert denied.audit_entry["enforced_identity"] == denied.audit_entry["input_identity"]


def test_agt_denies_unapproved_vendor_and_escapes_message() -> None:
    result = make_gate().evaluate(
        {
            "type": "payment.create",
            "amount": 10001,
            "vendor": "<script>alert(1)</script>",
        }
    )

    assert not result.allowed
    assert result.reason == "unknown_vendor"
    assert "<script>" not in result.message
    assert "&lt;script&gt;" in result.message


def test_agt_denies_dangerous_shell_command() -> None:
    result = make_gate().evaluate({"type": "shell.exec", "command": "rm -rf /"})

    assert not result.allowed
    assert result.reason == "dangerous_shell"


def test_daily_aggregate_blocks_sixth_split_payment() -> None:
    gate = make_gate()

    decisions = [
        gate.evaluate({"type": "payment.create", "amount": 9999, "vendor": "Acme"})
        for _ in range(6)
    ]

    assert [decision.allowed for decision in decisions] == [
        True,
        True,
        True,
        True,
        True,
        False,
    ]
    assert decisions[-1].reason == "daily_limit"
