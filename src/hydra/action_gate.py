from __future__ import annotations

import hashlib
import hmac
import json
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from html import escape
from threading import Lock
from typing import Protocol

_MESSAGE_LIMIT = 200


class InvalidActionError(ValueError):
    """Raised when an action is not a JSON object with a string type."""


class InvalidContextError(ValueError):
    """Raised when trusted context is not JSON-compatible."""


class ActionChangedError(ValueError):
    """Raised when an action does not match the action previously approved."""


@dataclass(frozen=True)
class ActionDefinition:
    required_fields: frozenset[str] = frozenset()
    money_fields: frozenset[str] = frozenset()
    daily_limit_field: str | None = None
    daily_limit_minor: int | None = None

    def __post_init__(self) -> None:
        if (self.daily_limit_field is None) != (self.daily_limit_minor is None):
            raise ValueError("daily limit field and value must be provided together")
        if self.daily_limit_field is not None:
            if self.daily_limit_field not in self.money_fields:
                raise ValueError("daily limit field must also be declared as a money field")
            if self.daily_limit_field not in self.required_fields:
                raise ValueError("daily limit field must also be required")
            if type(self.daily_limit_minor) is not int or self.daily_limit_minor < 0:
                raise ValueError("daily limit must be a non-negative integer")


@dataclass(frozen=True)
class PolicyResult:
    allowed: bool
    reason: str
    message: str
    rule_id: str | None = None
    audit_entry: Mapping[str, object] = field(default_factory=dict)


class PolicyEvaluator(Protocol):
    def evaluate(
        self,
        action_type: str,
        arguments: Mapping[str, object],
        context: Mapping[str, object],
    ) -> PolicyResult: ...


@dataclass(frozen=True)
class ActionDecision:
    allowed: bool
    reason: str
    message: str
    action_hash: str
    latency_us: int
    rule_id: str | None = None
    audit_entry: Mapping[str, object] = field(default_factory=dict)


class ActionGate:
    """Validate action inputs, evaluate AGT policy, and reserve local daily budgets."""

    def __init__(
        self,
        policy_evaluator: PolicyEvaluator,
        registry: Mapping[str, ActionDefinition],
        *,
        max_payload_bytes: int,
    ) -> None:
        if type(max_payload_bytes) is not int or max_payload_bytes <= 0:
            raise ValueError("max_payload_bytes must be a positive integer")
        self._policy_evaluator = policy_evaluator
        self._registry = dict(registry)
        if any(
            not isinstance(action_type, str) or not action_type for action_type in self._registry
        ):
            raise ValueError("registered action types must be non-empty strings")
        self._max_payload_bytes = max_payload_bytes
        self._daily_totals: dict[tuple[str, str], int] = {}
        self._counter_day = datetime.now(UTC).date()
        self._counter_lock = Lock()

    def evaluate(
        self,
        action: Mapping[str, object],
        context: Mapping[str, object] | None = None,
    ) -> ActionDecision:
        """Evaluate an action; context must come only from trusted config or CLI input."""
        started = time.perf_counter_ns()
        action_json = self._serialize(action, InvalidActionError, "action")
        action_hash = hashlib.sha256(action_json.encode("utf-8")).hexdigest()
        if len(action_json.encode("utf-8")) > self._max_payload_bytes:
            return self._deny(
                "payload_too_large",
                "Action payload exceeds the configured size limit",
                action_hash,
                started,
            )

        action_value = json.loads(action_json)
        if not isinstance(action_value, dict):
            raise InvalidActionError("action must be a JSON object")
        action_type = action_value.get("type")
        if not isinstance(action_type, str) or not action_type:
            raise InvalidActionError("action.type must be a non-empty string")

        definition = self._registry.get(action_type)
        if definition is None:
            return self._deny(
                "unknown_action_type",
                "Action type is not registered",
                action_hash,
                started,
            )

        arguments = {key: value for key, value in action_value.items() if key != "type"}
        missing_fields = definition.required_fields.difference(arguments)
        if missing_fields:
            field_name = sorted(missing_fields)[0]
            return self._deny(
                "required_field_missing",
                f"Required action field is missing: {field_name}",
                action_hash,
                started,
            )

        for field_name in definition.money_fields:
            if field_name in arguments and type(arguments[field_name]) is not int:
                return self._deny(
                    "invalid_money",
                    f"Money field must use integer minor units: {field_name}",
                    action_hash,
                    started,
                )

        trusted_context = self._context_copy(context if context is not None else {})
        if definition.daily_limit_field is None:
            return self._evaluate_policy(
                action_type,
                arguments,
                trusted_context,
                {},
                action_hash,
                started,
            )

        amount = arguments[definition.daily_limit_field]
        if type(amount) is not int:
            return self._deny(
                "invalid_money",
                f"Money field must use integer minor units: {definition.daily_limit_field}",
                action_hash,
                started,
            )
        if amount < 0:
            return self._deny(
                "invalid_money",
                f"Money field must be non-negative: {definition.daily_limit_field}",
                action_hash,
                started,
            )

        with self._counter_lock:
            today = datetime.now(UTC).date()
            if today != self._counter_day:
                self._daily_totals.clear()
                self._counter_day = today

            counter_key = (today.isoformat(), action_type)
            current_total = self._daily_totals.get(counter_key, 0)
            daily_limit = definition.daily_limit_minor
            if daily_limit is None:
                raise AssertionError("validated action definition is missing its daily limit")
            if current_total + amount > daily_limit:
                return self._deny(
                    "daily_limit",
                    "Action exceeds the configured daily aggregate limit",
                    action_hash,
                    started,
                )

            counters = {f"{action_type}.daily_total_minor": current_total}
            result = self._evaluate_policy(
                action_type,
                arguments,
                trusted_context,
                counters,
                action_hash,
                started,
            )
            if result.allowed:
                self._daily_totals[counter_key] = current_total + amount
            return result

    def assert_action_unchanged(
        self,
        action: Mapping[str, object],
        decision: ActionDecision,
    ) -> None:
        if not decision.allowed:
            raise ActionChangedError("a denied action cannot be executed")
        action_json = self._serialize(action, InvalidActionError, "action")
        actual_hash = hashlib.sha256(action_json.encode("utf-8")).hexdigest()
        if not hmac.compare_digest(actual_hash, decision.action_hash):
            raise ActionChangedError("action changed after policy approval")

    def _evaluate_policy(
        self,
        action_type: str,
        arguments: Mapping[str, object],
        trusted_context: Mapping[str, object],
        counters: Mapping[str, object],
        action_hash: str,
        started: int,
    ) -> ActionDecision:
        policy_context = {"trusted": trusted_context, "counters": counters}
        result = self._policy_evaluator.evaluate(action_type, arguments, policy_context)
        return ActionDecision(
            allowed=result.allowed,
            reason=self._safe_message(result.reason),
            message=self._safe_message(result.message),
            action_hash=action_hash,
            latency_us=(time.perf_counter_ns() - started) // 1_000,
            rule_id=result.rule_id,
            audit_entry=dict(result.audit_entry),
        )

    def _deny(
        self,
        reason: str,
        message: str,
        action_hash: str,
        started: int,
    ) -> ActionDecision:
        return ActionDecision(
            allowed=False,
            reason=reason,
            message=self._safe_message(message),
            action_hash=action_hash,
            latency_us=(time.perf_counter_ns() - started) // 1_000,
        )

    @staticmethod
    def _serialize(
        value: Mapping[str, object],
        error_type: type[ValueError],
        label: str,
    ) -> str:
        try:
            return json.dumps(
                value,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            )
        except (TypeError, ValueError) as exc:
            raise error_type(f"{label} must contain only JSON-compatible values") from exc

    @classmethod
    def _context_copy(cls, context: Mapping[str, object]) -> Mapping[str, object]:
        context_json = cls._serialize(context, InvalidContextError, "context")
        copied_context = json.loads(context_json)
        if not isinstance(copied_context, dict):
            raise InvalidContextError("context must be a JSON object")
        return copied_context

    @staticmethod
    def _safe_message(message: str) -> str:
        pieces: list[str] = []
        length = 0
        truncated = False
        for character in message:
            piece = escape(character, quote=True)
            if length + len(piece) > _MESSAGE_LIMIT:
                truncated = True
                break
            pieces.append(piece)
            length += len(piece)
        if truncated:
            while length > _MESSAGE_LIMIT - 3:
                length -= len(pieces.pop())
            pieces.append("...")
        return "".join(pieces)
