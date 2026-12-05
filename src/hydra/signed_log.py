from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
import stat
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import BinaryIO

import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

_PRIVATE_KEY_NAME = "signing.key"
_PUBLIC_KEY_NAME = "signing.pub"
_CORE_EVENT_FIELDS = frozenset({"schema_version", "seq", "ts", "prev_hash", "hash", "signature"})
_HASH_PATTERN = re.compile(r"^[a-f0-9]{64}$")
_MAX_KEY_FILE_BYTES = 16_384


class EventLogError(RuntimeError):
    """Raised when an event cannot be safely written or verified."""


class EventLogVerificationError(EventLogError):
    """Raised when a log record fails structural, chain, hash, or signature checks."""


def default_signing_key_directory() -> Path:
    if os.name == "nt":
        root = os.environ.get("APPDATA")
        base = Path(root) if root else Path.home() / "AppData" / "Roaming"
        return base / "Hydra" / "keys"
    root = os.environ.get("XDG_CONFIG_HOME")
    base = Path(root) if root else Path.home() / ".config"
    return base / "hydra" / "keys"


class SigningKey:
    def __init__(self, private_key: Ed25519PrivateKey, directory: Path) -> None:
        self._private_key = private_key
        self.directory = directory

    @classmethod
    def create(cls, directory: Path | None = None) -> SigningKey:
        key_directory = (
            Path(directory) if directory is not None else default_signing_key_directory()
        )
        _ensure_key_directory(key_directory, create=True)
        private_path = key_directory / _PRIVATE_KEY_NAME
        public_path = key_directory / _PUBLIC_KEY_NAME
        private_key = Ed25519PrivateKey.generate()
        private_bytes = private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        public_bytes = private_key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )

        _write_new_file(private_path, private_bytes, 0o600)
        try:
            _write_new_file(public_path, public_bytes, 0o644)
        except OSError:
            private_path.unlink(missing_ok=True)
            raise
        _sync_directory(key_directory)
        return cls(private_key, key_directory)

    @classmethod
    def load(cls, directory: Path | None = None) -> SigningKey:
        key_directory = (
            Path(directory) if directory is not None else default_signing_key_directory()
        )
        _ensure_key_directory(key_directory, create=False)
        private_data = _read_key_file(key_directory / _PRIVATE_KEY_NAME, private=True)
        public_data = _read_key_file(key_directory / _PUBLIC_KEY_NAME, private=False)
        try:
            loaded_private = serialization.load_pem_private_key(private_data, password=None)
            loaded_public = serialization.load_pem_public_key(public_data)
        except (TypeError, ValueError) as exc:
            raise EventLogError("Signing key files are invalid") from exc
        if not isinstance(loaded_private, Ed25519PrivateKey):
            raise EventLogError("Private signing key must use Ed25519")
        if not isinstance(loaded_public, Ed25519PublicKey):
            raise EventLogError("Public signing key must use Ed25519")
        if _raw_public_key(loaded_private.public_key()) != _raw_public_key(loaded_public):
            raise EventLogError("Private and public signing keys do not match")
        return cls(loaded_private, key_directory)

    @staticmethod
    def load_public_key(path: Path) -> Ed25519PublicKey:
        data = _read_key_file(Path(path), private=False)
        try:
            public_key = serialization.load_pem_public_key(data)
        except (TypeError, ValueError) as exc:
            raise EventLogError("Trusted public key is invalid") from exc
        if not isinstance(public_key, Ed25519PublicKey):
            raise EventLogError("Trusted public key must use Ed25519")
        return public_key

    @property
    def public_key(self) -> Ed25519PublicKey:
        return self._private_key.public_key()

    @property
    def key_id(self) -> str:
        return hashlib.sha256(_raw_public_key(self.public_key)).hexdigest()

    def export_public_key(self) -> bytes:
        return self.public_key.public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )

    def _sign(self, digest: bytes) -> bytes:
        return self._private_key.sign(digest)


class SignedEventLog:
    """Append and verify a single-writer, hash-chained Ed25519 JSONL log."""

    def __init__(self, path: Path, signing_key: SigningKey | None = None) -> None:
        self.path = Path(path)
        self._signing_key = signing_key

    def append(self, event: Mapping[str, object]) -> Mapping[str, object]:
        return self.append_transaction(lambda _history: event)

    def append_transaction(
        self,
        create_event: Callable[[Sequence[Mapping[str, object]]], Mapping[str, object]],
    ) -> Mapping[str, object]:
        """Create and append one event while holding the cross-process log lock."""
        if self._signing_key is None:
            raise EventLogError("A private signing key is required to append events")

        with _exclusive_file_lock(self.path):
            with _open_log(self.path, write=True) as stream:
                history = _read_and_verify(stream, self._signing_key.public_key)
                sequence = len(history) + 1
                previous_hash = history[-1]["hash"] if history else None
                if previous_hash is not None and not isinstance(previous_hash, str):
                    raise EventLogVerificationError("Last log hash is invalid")
                event = create_event(tuple(dict(item) for item in history))
                base_event = _prepare_base_event(event, sequence, previous_hash)
                try:
                    digest = hashlib.sha256(rfc8785.dumps(base_event)).hexdigest()
                except rfc8785.CanonicalizationError as exc:
                    raise EventLogError(
                        "Event contains values that cannot be canonicalized"
                    ) from exc
                signature = self._signing_key._sign(bytes.fromhex(digest))
                signed_event = {
                    **base_event,
                    "hash": digest,
                    "signature": {
                        "algorithm": "Ed25519",
                        "key_id": self._signing_key.key_id,
                        "value": base64.b64encode(signature).decode("ascii"),
                    },
                }
                line = rfc8785.dumps(signed_event) + b"\n"
                stream.seek(0, os.SEEK_END)
                written = stream.write(line)
                if written != len(line):
                    raise OSError("Incomplete event-log write")
                stream.flush()
                os.fsync(stream.fileno())
                _sync_directory(self.path.parent)
                return signed_event

    def verify(self, trusted_public_key: Ed25519PublicKey | None = None) -> int:
        public_key = trusted_public_key
        if public_key is None:
            if self._signing_key is None:
                raise EventLogError("A trusted public key is required to verify events")
            public_key = self._signing_key.public_key
        if not isinstance(public_key, Ed25519PublicKey):
            raise EventLogError("Trusted public key must use Ed25519")

        with _exclusive_file_lock(self.path):
            try:
                with _open_log(self.path, write=False) as stream:
                    return len(_read_and_verify(stream, public_key))
            except FileNotFoundError:
                return 0


def _prepare_base_event(
    event: Mapping[str, object],
    sequence: int,
    previous_hash: str | None,
) -> dict[str, object]:
    if not isinstance(event, Mapping):
        raise EventLogError("Head event must be a JSON object")
    if _CORE_EVENT_FIELDS.intersection(event):
        raise EventLogError("Head event contains core-owned fields")

    event_data = dict(event)
    if "rule_id" not in event_data:
        event_data["rule_id"] = None
    _validate_event_payload(event_data)
    return {
        "schema_version": 1,
        "seq": sequence,
        "ts": datetime.now(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z"),
        "prev_hash": previous_hash,
        **event_data,
    }


def _validate_event_payload(event: Mapping[str, object]) -> None:
    required_strings = ("event_type", "layer", "subject", "action_hash", "reason")
    if any(not isinstance(event.get(key), str) or not event[key] for key in required_strings):
        raise EventLogError("Event is missing a required non-empty string field")
    decision = event.get("decision")
    if not isinstance(decision, str) or decision not in {"allow", "deny", "quarantine"}:
        raise EventLogError("Event decision is invalid")
    rule_id = event.get("rule_id")
    if rule_id is not None and not isinstance(rule_id, str):
        raise EventLogError("Event rule_id must be a string or null")


def _read_and_verify(
    stream: BinaryIO,
    public_key: Ed25519PublicKey,
) -> list[Mapping[str, object]]:
    stream.seek(0)
    history: list[Mapping[str, object]] = []
    previous_hash: str | None = None
    for sequence, line in enumerate(stream, start=1):
        if not line.endswith(b"\n"):
            raise EventLogVerificationError(f"Log record {sequence} is incomplete")
        try:
            event = json.loads(
                line[:-1],
                object_pairs_hook=_reject_duplicate_keys,
                parse_constant=_reject_json_constant,
            )
        except (json.JSONDecodeError, ValueError) as exc:
            raise EventLogVerificationError(f"Log record {sequence} is not valid JSON") from exc
        try:
            canonical_line = rfc8785.dumps(event)
        except rfc8785.CanonicalizationError as exc:
            raise EventLogVerificationError(
                f"Log record {sequence} cannot be canonicalized"
            ) from exc
        if canonical_line != line[:-1]:
            raise EventLogVerificationError(f"Log record {sequence} is not canonical JCS")
        _verify_event(event, sequence, previous_hash, public_key)
        history.append(event)
        previous_hash = event["hash"]
    return history


def _verify_event(
    event: object,
    expected_sequence: int,
    expected_previous_hash: str | None,
    public_key: Ed25519PublicKey,
) -> None:
    if not isinstance(event, dict):
        raise EventLogVerificationError(f"Log record {expected_sequence} is not an object")
    if (
        type(event.get("schema_version")) is not int
        or event.get("schema_version") != 1
        or type(event.get("seq")) is not int
        or event.get("seq") != expected_sequence
        or event.get("prev_hash") != expected_previous_hash
        or not isinstance(event.get("hash"), str)
        or not _HASH_PATTERN.fullmatch(event["hash"])
        or "rule_id" not in event
    ):
        raise EventLogVerificationError(f"Log record {expected_sequence} has invalid chain fields")
    try:
        _validate_event_payload(event)
    except EventLogError as exc:
        raise EventLogVerificationError(
            f"Log record {expected_sequence} has an invalid event payload"
        ) from exc
    if not _valid_timestamp(event.get("ts")):
        raise EventLogVerificationError(f"Log record {expected_sequence} has an invalid timestamp")

    signature = event.get("signature")
    if (
        not isinstance(signature, dict)
        or set(signature) != {"algorithm", "key_id", "value"}
        or signature.get("algorithm") != "Ed25519"
        or signature.get("key_id") != _public_key_id(public_key)
        or not isinstance(signature.get("value"), str)
    ):
        raise EventLogVerificationError(
            f"Log record {expected_sequence} has invalid signature metadata"
        )

    base_event = {key: value for key, value in event.items() if key not in {"hash", "signature"}}
    try:
        digest = hashlib.sha256(rfc8785.dumps(base_event)).digest()
    except rfc8785.CanonicalizationError as exc:
        raise EventLogVerificationError(
            f"Log record {expected_sequence} cannot be canonicalized"
        ) from exc
    if digest.hex() != event["hash"]:
        raise EventLogVerificationError(f"Log record {expected_sequence} has an invalid hash")
    try:
        stored_signature = base64.b64decode(signature["value"], validate=True)
        public_key.verify(stored_signature, digest)
    except (
        binascii.Error,
        InvalidSignature,
        ValueError,
    ) as exc:
        raise EventLogVerificationError(
            f"Log record {expected_sequence} failed hash or signature verification"
        ) from exc


def _valid_timestamp(value: object) -> bool:
    if not isinstance(value, str) or "T" not in value:
        return False
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return False
    return parsed.tzinfo is not None


def _public_key_id(public_key: Ed25519PublicKey) -> str:
    return hashlib.sha256(_raw_public_key(public_key)).hexdigest()


def _raw_public_key(public_key: Ed25519PublicKey) -> bytes:
    return public_key.public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON key: {key}")
        result[key] = value
    return result


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"Invalid JSON constant: {value}")


def _ensure_key_directory(path: Path, *, create: bool) -> None:
    if create:
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
    metadata = path.lstat()
    if not stat.S_ISDIR(metadata.st_mode):
        raise PermissionError("Signing key directory must be a real directory")
    if os.name != "nt" and stat.S_IMODE(metadata.st_mode) & 0o077:
        raise PermissionError("Signing key directory must not be accessible by other users")


def _read_key_file(path: Path, *, private: bool) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags)
    with os.fdopen(descriptor, "rb") as stream:
        metadata = os.fstat(stream.fileno())
        if not stat.S_ISREG(metadata.st_mode):
            raise PermissionError("Signing key path must be a regular file")
        if private and os.name != "nt" and stat.S_IMODE(metadata.st_mode) & 0o077:
            raise PermissionError("Private signing key must have user-only permissions")
        data = stream.read(_MAX_KEY_FILE_BYTES + 1)
    if len(data) > _MAX_KEY_FILE_BYTES:
        raise EventLogError("Signing key file exceeds the configured size limit")
    return data


def _write_new_file(path: Path, content: bytes, mode: int) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags, mode)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
    except OSError:
        path.unlink(missing_ok=True)
        raise


def _sync_directory(path: Path) -> None:
    if os.name == "nt":
        return
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


@contextmanager
def _exclusive_file_lock(path: Path) -> Iterator[None]:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.name != "nt" and stat.S_IMODE(path.parent.stat().st_mode) & 0o022:
        raise PermissionError("Event log directory must not be writable by other users")
    lock_path = path.with_name(path.name + ".lock")
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(lock_path, flags, 0o600)
    with os.fdopen(descriptor, "r+b", buffering=0) as lock_stream:
        metadata = os.fstat(lock_stream.fileno())
        if not stat.S_ISREG(metadata.st_mode):
            raise PermissionError("Event log lock path must be a regular file")
        if os.name != "nt" and stat.S_IMODE(metadata.st_mode) & 0o077:
            raise PermissionError("Event log lock must have user-only permissions")
        if os.name == "nt":
            import msvcrt

            if os.fstat(descriptor).st_size == 0:
                lock_stream.write(b"\0")
            lock_stream.seek(0)
            msvcrt.locking(descriptor, msvcrt.LK_LOCK, 1)
            try:
                yield
            finally:
                lock_stream.seek(0)
                msvcrt.locking(descriptor, msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            fcntl.flock(descriptor, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(descriptor, fcntl.LOCK_UN)


def _open_log(path: Path, *, write: bool) -> BinaryIO:
    if write:
        flags = os.O_RDWR | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(path, flags, 0o600)
    else:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(path, flags)
    metadata = os.fstat(descriptor)
    if not stat.S_ISREG(metadata.st_mode):
        os.close(descriptor)
        raise PermissionError("Event log path must be a regular file")
    if os.name != "nt" and stat.S_IMODE(metadata.st_mode) & 0o077:
        os.close(descriptor)
        raise PermissionError("Event log must have user-only permissions")
    return os.fdopen(descriptor, "r+b" if write else "rb", buffering=0)
