from __future__ import annotations

import json
import math
import re
import subprocess
import uuid
from collections.abc import Mapping, Sequence
from queue import Empty, Full, Queue
from threading import Event, Lock, Thread
from time import monotonic


class HeadUnavailableError(RuntimeError):
    """Raised when a head cannot be safely started or evaluated."""


_EOF = object()
_HEAD_NAME = re.compile(r"^[a-z][a-z0-9_-]*$")


class _WorkerError:
    def __init__(self, message: str) -> None:
        self.message = message


class HeadProcess:
    """Run a versioned head executable using its JSON-lines process contract."""

    def __init__(
        self,
        command: Sequence[str],
        config: Mapping[str, object],
        *,
        timeout_seconds: float = 2.0,
        max_message_bytes: int = 65_536,
    ) -> None:
        if (
            isinstance(command, (str, bytes))
            or not command
            or any(not isinstance(part, str) or not part for part in command)
        ):
            raise ValueError("head command must be a non-empty sequence of non-empty strings")
        if type(timeout_seconds) not in (int, float) or not math.isfinite(timeout_seconds):
            raise ValueError("head timeout must be a finite positive number")
        if timeout_seconds <= 0:
            raise ValueError("head timeout must be a finite positive number")
        if type(max_message_bytes) is not int or max_message_bytes <= 0:
            raise ValueError("maximum message size must be a positive integer")

        self._command = tuple(command)
        self._config = dict(config)
        self._timeout_seconds = float(timeout_seconds)
        self._max_message_bytes = max_message_bytes
        self.manifest = self._read_manifest()
        try:
            self._process = subprocess.Popen(
                self._command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=None,
                text=True,
                encoding="utf-8",
                bufsize=1,
            )
        except OSError as exc:
            raise HeadUnavailableError(f"Unable to start head executable: {exc}") from exc

        self._closed = False
        self._stop_workers = Event()
        self._exchange_lock = Lock()
        self._outgoing: Queue[str | None] = Queue(maxsize=1)
        self._incoming: Queue[str | object | _WorkerError] = Queue(maxsize=1)
        self._writer = Thread(target=self._write_requests, daemon=True)
        self._reader = Thread(target=self._read_responses, daemon=True)
        self._writer.start()
        self._reader.start()

        try:
            response = self._exchange("start", config=self._config)
            if response["type"] != "status_result" or response["status"] != "ready":
                raise HeadUnavailableError("Head did not become ready after start")
        except (HeadUnavailableError, ValueError):
            self._terminate()
            raise

    def status(self) -> Mapping[str, object]:
        return self._exchange("status")

    def check(
        self,
        action: Mapping[str, object],
        context: Mapping[str, object],
        action_hash: str,
    ) -> Mapping[str, object]:
        if not isinstance(action_hash, str) or not action_hash:
            raise ValueError("action_hash must be a non-empty string")
        return self._exchange(
            "check",
            action=dict(action),
            context=dict(context),
            action_hash=action_hash,
        )

    def close(self) -> None:
        if self._closed:
            return
        try:
            if self._process.poll() is None:
                response = self._exchange("stop")
                if response["type"] != "stopped":
                    raise HeadUnavailableError("Head did not acknowledge stop")
                try:
                    self._process.wait(timeout=self._timeout_seconds)
                except subprocess.TimeoutExpired as exc:
                    raise HeadUnavailableError("Head did not exit after stop") from exc
        finally:
            self._closed = True
            self._terminate()

    def __enter__(self) -> HeadProcess:
        return self

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
        if exc_type is None:
            self.close()
        else:
            self._closed = True
            self._terminate()

    def _read_manifest(self) -> Mapping[str, object]:
        try:
            result = subprocess.run(
                [*self._command, "manifest"],
                check=False,
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=self._timeout_seconds,
            )
        except subprocess.TimeoutExpired as exc:
            raise HeadUnavailableError("Head manifest command timed out") from exc
        except OSError as exc:
            raise HeadUnavailableError(f"Unable to read head manifest: {exc}") from exc

        if result.returncode != 0:
            detail = result.stderr.strip()[:300]
            raise HeadUnavailableError(
                f"Head manifest command exited with status {result.returncode}: {detail}"
            )
        if len(result.stdout.encode("utf-8")) > self._max_message_bytes:
            raise HeadUnavailableError("Head manifest exceeds the configured message size")
        try:
            manifest = json.loads(result.stdout, parse_constant=_reject_json_constant)
        except (json.JSONDecodeError, ValueError) as exc:
            raise HeadUnavailableError("Head manifest is not valid JSON") from exc
        if not isinstance(manifest, dict):
            raise HeadUnavailableError("Head manifest must be a JSON object")
        if (
            not isinstance(manifest.get("name"), str)
            or not _HEAD_NAME.fullmatch(manifest["name"])
            or not isinstance(manifest.get("version"), str)
            or not manifest["version"]
            or type(manifest.get("contract")) is not int
            or manifest.get("contract") != 1
            or not isinstance(manifest.get("layer"), str)
            or not manifest["layer"]
            or not _string_list(manifest.get("event_types"))
            or not _string_list(manifest.get("config_keys"))
        ):
            raise HeadUnavailableError("Head manifest does not satisfy contract version 1")
        return manifest

    def _exchange(self, request_type: str, **fields: object) -> Mapping[str, object]:
        with self._exchange_lock:
            if self._closed or self._process.poll() is not None:
                raise HeadUnavailableError("Head process is not running")
            request_id = uuid.uuid4().hex
            request = {"type": request_type, "id": request_id, **fields}
            try:
                line = json.dumps(
                    request,
                    sort_keys=True,
                    separators=(",", ":"),
                    ensure_ascii=False,
                    allow_nan=False,
                )
            except (TypeError, ValueError) as exc:
                raise ValueError("Head request must contain only JSON-compatible values") from exc
            if len(line.encode("utf-8")) > self._max_message_bytes:
                raise ValueError("Head request exceeds the configured message size")

            deadline = monotonic() + self._timeout_seconds
            try:
                self._outgoing.put(line, timeout=self._remaining(deadline))
                item = self._incoming.get(timeout=self._remaining(deadline))
            except (Full, Empty) as exc:
                self._terminate()
                raise HeadUnavailableError("Head did not respond before the timeout") from exc

            if isinstance(item, _WorkerError):
                self._terminate()
                raise HeadUnavailableError(item.message)
            if item is _EOF:
                self._terminate()
                raise HeadUnavailableError("Head exited without a response")
            if not isinstance(item, str):
                self._terminate()
                raise HeadUnavailableError("Head produced an invalid response")
            try:
                response = json.loads(item, parse_constant=_reject_json_constant)
            except (json.JSONDecodeError, ValueError) as exc:
                self._terminate()
                raise HeadUnavailableError("Head response is not valid JSON") from exc
            return self._validate_response(response, request_type, request_id)

    def _validate_response(
        self,
        response: object,
        request_type: str,
        request_id: str,
    ) -> Mapping[str, object]:
        if not isinstance(response, dict) or response.get("id") != request_id:
            self._terminate()
            raise HeadUnavailableError("Head response has an invalid request id or shape")

        response_type = response.get("type")
        if response_type == "error":
            code = response.get("code")
            message = response.get("message")
            detail = (
                f"{code}: {message}" if isinstance(code, str) and isinstance(message, str) else ""
            )
            self._terminate()
            raise HeadUnavailableError(f"Head returned an error: {detail[:300]}")

        expected_type = {
            "start": "status_result",
            "status": "status_result",
            "check": "decision",
            "stop": "stopped",
        }[request_type]
        if response_type != expected_type:
            self._terminate()
            raise HeadUnavailableError("Head response type does not match the request")
        if response_type == "status_result":
            status = response.get("status")
            if not isinstance(status, str) or status not in {"ready", "unavailable"}:
                self._terminate()
                raise HeadUnavailableError("Head returned an invalid status")
        if response_type == "decision":
            decision = response.get("decision")
            if (
                not isinstance(decision, str)
                or decision not in {"allow", "deny", "quarantine"}
                or not isinstance(response.get("reason"), str)
                or response.get("rule_id") is not None
                and not isinstance(response.get("rule_id"), str)
                or not isinstance(response.get("events"), list)
                or not all(_valid_event(event) for event in response["events"])
            ):
                self._terminate()
                raise HeadUnavailableError("Head returned an invalid decision")
        return response

    def _write_requests(self) -> None:
        while not self._stop_workers.is_set():
            try:
                line = self._outgoing.get(timeout=0.1)
            except Empty:
                continue
            if line is None:
                return
            try:
                if self._process.stdin is None:
                    raise OSError("head stdin is unavailable")
                self._process.stdin.write(line + "\n")
                self._process.stdin.flush()
            except (BrokenPipeError, OSError, ValueError):
                self._put_incoming(_WorkerError("Unable to write request to head"))
                return

    def _read_responses(self) -> None:
        while not self._stop_workers.is_set():
            try:
                if self._process.stdout is None:
                    raise OSError("head stdout is unavailable")
                line = self._process.stdout.readline(self._max_message_bytes + 1)
            except (OSError, ValueError):
                self._put_incoming(_WorkerError("Unable to read response from head"))
                return
            if not line:
                self._put_incoming(_EOF)
                return
            if not line.endswith("\n") or len(line.encode("utf-8")) > self._max_message_bytes:
                self._put_incoming(
                    _WorkerError("Head response exceeds the message limit or is incomplete")
                )
                return
            self._put_incoming(line.rstrip("\r\n"))

    def _put_incoming(self, item: str | object | _WorkerError) -> None:
        while not self._stop_workers.is_set():
            try:
                self._incoming.put(item, timeout=0.1)
                return
            except Full:
                continue

    def _terminate(self) -> None:
        self._stop_workers.set()
        if self._process.poll() is None:
            try:
                self._process.terminate()
            except ProcessLookupError:
                pass
            try:
                self._process.wait(timeout=min(self._timeout_seconds, 0.25))
            except subprocess.TimeoutExpired:
                try:
                    self._process.kill()
                except ProcessLookupError:
                    pass
                self._process.wait()
        for stream in (self._process.stdin, self._process.stdout):
            if stream is not None and not stream.closed:
                stream.close()

    def _remaining(self, deadline: float) -> float:
        remaining = deadline - monotonic()
        if remaining <= 0:
            raise Empty
        return remaining


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"Invalid JSON constant: {value}")


def _string_list(value: object) -> bool:
    return (
        isinstance(value, list)
        and all(isinstance(item, str) and item for item in value)
        and len(value) == len(set(value))
    )


def _valid_event(event: object) -> bool:
    if not isinstance(event, dict):
        return False
    required_strings = ("event_type", "layer", "subject", "action_hash", "reason")
    if any(not isinstance(event.get(key), str) or not event[key] for key in required_strings):
        return False
    decision = event.get("decision")
    if not isinstance(decision, str) or decision not in {"allow", "deny", "quarantine"}:
        return False
    rule_id = event.get("rule_id")
    return rule_id is None or isinstance(rule_id, str)
