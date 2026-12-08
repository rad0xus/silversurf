from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Iterable, Optional


class WebSocketMessageAnalysisError(Exception):
    """Raised when WebSocket message analysis fails."""


class MessageDirection(str, Enum):
    CLIENT_TO_SERVER = "client_to_server"
    SERVER_TO_CLIENT = "server_to_client"
    UNKNOWN = "unknown"


class MessageFormat(str, Enum):
    JSON = "json"
    TEXT = "text"
    BINARY = "binary"
    UNKNOWN = "unknown"


class MessageSignal(str, Enum):
    AUTHENTICATION_FIELD = "authentication_field"
    SESSION_FIELD = "session_field"
    AUTHORIZATION_FIELD = "authorization_field"
    USER_IDENTIFIER = "user_identifier"
    ROLE_FIELD = "role_field"
    PRIVILEGE_FIELD = "privilege_field"
    SUBSCRIPTION_OPERATION = "subscription_operation"
    STATE_CHANGE_OPERATION = "state_change_operation"
    ERROR_MESSAGE = "error_message"
    STACK_TRACE = "stack_trace"
    INTERNAL_PATH = "internal_path"
    REFLECTION_INDICATOR = "reflection_indicator"
    LARGE_MESSAGE = "large_message"
    REPEATED_MESSAGE = "repeated_message"


@dataclass(frozen=True)
class MessageObservation:
    message_index: int
    direction: MessageDirection
    signal: MessageSignal
    description: str
    field_name: Optional[str] = None


@dataclass
class WebSocketMessageRecord:
    message_index: int
    direction: MessageDirection
    message_format: MessageFormat
    size_bytes: int
    fingerprint: str
    parsed_json: bool
    observations: list[MessageObservation] = field(
        default_factory=list
    )
    warnings: list[str] = field(default_factory=list)


@dataclass
class WebSocketMessageAnalysisReport:
    messages: list[WebSocketMessageRecord] = field(
        default_factory=list
    )
    observations: list[MessageObservation] = field(
        default_factory=list
    )
    warnings: list[str] = field(default_factory=list)

    @property
    def message_count(self) -> int:
        return len(self.messages)

    @property
    def signal_count(self) -> int:
        return len(self.observations)

    def summary(self) -> dict[str, Any]:
        return {
            "message_count": self.message_count,
            "signal_count": self.signal_count,
            "messages": [
                {
                    "message_index": message.message_index,
                    "direction": message.direction.value,
                    "message_format": message.message_format.value,
                    "size_bytes": message.size_bytes,
                    "fingerprint": message.fingerprint,
                    "parsed_json": message.parsed_json,
                    "observations": [
                        {
                            "signal": item.signal.value,
                            "description": item.description,
                            "field_name": item.field_name,
                        }
                        for item in message.observations
                    ],
                    "warnings": list(message.warnings),
                }
                for message in self.messages
            ],
            "observations": [
                {
                    "message_index": item.message_index,
                    "direction": item.direction.value,
                    "signal": item.signal.value,
                    "description": item.description,
                    "field_name": item.field_name,
                }
                for item in self.observations
            ],
            "warnings": list(self.warnings),
        }


class WebSocketMessageAnalyzer:
    """
    Performs bounded, passive analysis of supplied WebSocket messages.

    This analyzer does not establish connections, send messages,
    replay messages, modify application state, or execute payloads.

    Detected fields and message patterns are investigation leads.
    They do not establish authentication or authorization flaws.
    """

    _DEFAULT_MAX_MESSAGES = 500
    _DEFAULT_MAX_MESSAGE_BYTES = 1_000_000
    _DEFAULT_MAX_TOTAL_BYTES = 10_000_000
    _DEFAULT_MAX_JSON_DEPTH = 20
    _DEFAULT_MAX_FIELDS = 5000
    _DEFAULT_LARGE_MESSAGE_BYTES = 256_000

    _AUTHENTICATION_FIELDS = {
        "authorization",
        "auth",
        "authenticate",
        "authentication",
        "login",
        "password",
        "credential",
        "credentials",
        "access_token",
        "refreshtoken",
        "refresh_token",
        "id_token",
    }

    _SESSION_FIELDS = {
        "session",
        "sessionid",
        "session_id",
        "sessiontoken",
        "session_token",
        "cookie",
        "csrf",
        "csrf_token",
    }

    _AUTHORIZATION_FIELDS = {
        "permission",
        "permissions",
        "authorization",
        "access",
        "accesslevel",
        "access_level",
        "scope",
        "scopes",
    }

    _USER_IDENTIFIER_FIELDS = {
        "userid",
        "user_id",
        "accountid",
        "account_id",
        "ownerid",
        "owner_id",
        "customerid",
        "customer_id",
        "profileid",
        "profile_id",
    }

    _ROLE_FIELDS = {
        "role",
        "roles",
        "userrole",
        "user_role",
        "accountrole",
        "account_role",
    }

    _PRIVILEGE_FIELDS = {
        "admin",
        "isadmin",
        "is_admin",
        "privilege",
        "privileges",
        "isprivileged",
        "is_privileged",
        "superuser",
        "is_superuser",
    }

    _SUBSCRIPTION_PATTERN = re.compile(
        r"(?i)\b(?:subscribe|unsubscribe|subscription|channel|topic)\b"
    )

    _STATE_CHANGE_PATTERN = re.compile(
        r"(?i)\b(?:create|update|delete|remove|modify|set|change|"
        r"transfer|purchase|approve|revoke|send|publish)\b"
    )

    _ERROR_PATTERN = re.compile(
        r"(?i)\b(?:error|exception|failed|failure|denied|invalid)\b"
    )

    _STACK_TRACE_PATTERN = re.compile(
        r"(?i)(?:Traceback \(most recent call last\)|"
        r"\bat\s+[\w.$<>]+\s*\([^)]*:\d+:\d+\)|"
        r"\b(?:Exception|Error):\s)"
    )

    _INTERNAL_PATH_PATTERN = re.compile(
        r"(?i)(?:"
        r"(?:/var/www|/home/|/opt/|/srv/|/usr/local/)"
        r"|(?:[A-Z]:\\(?:Users|Windows|inetpub)\\)"
        r")"
    )

    def __init__(
        self,
        max_messages: int = _DEFAULT_MAX_MESSAGES,
        max_message_bytes: int = _DEFAULT_MAX_MESSAGE_BYTES,
        max_total_bytes: int = _DEFAULT_MAX_TOTAL_BYTES,
        max_json_depth: int = _DEFAULT_MAX_JSON_DEPTH,
        max_fields: int = _DEFAULT_MAX_FIELDS,
        large_message_bytes: int = _DEFAULT_LARGE_MESSAGE_BYTES,
    ) -> None:
        limits = (
            ("max_messages", max_messages),
            ("max_message_bytes", max_message_bytes),
            ("max_total_bytes", max_total_bytes),
            ("max_json_depth", max_json_depth),
            ("max_fields", max_fields),
            ("large_message_bytes", large_message_bytes),
        )

        for name, value in limits:
            minimum = 0 if name == "max_json_depth" else 1

            if (
                isinstance(value, bool)
                or not isinstance(value, int)
                or value < minimum
            ):
                raise WebSocketMessageAnalysisError(
                    f"{name} must be an integer greater than or "
                    f"equal to {minimum}."
                )

        self.max_messages = max_messages
        self.max_message_bytes = max_message_bytes
        self.max_total_bytes = max_total_bytes
        self.max_json_depth = max_json_depth
        self.max_fields = max_fields
        self.large_message_bytes = large_message_bytes

    def analyze(
        self,
        messages: Iterable[Any],
    ) -> WebSocketMessageAnalysisReport:
        if isinstance(messages, (str, bytes, bytearray, dict)):
            raise WebSocketMessageAnalysisError(
                "messages must be an iterable of message records."
            )

        try:
            iterator = iter(messages)
        except TypeError as exc:
            raise WebSocketMessageAnalysisError(
                "messages must be iterable."
            ) from exc

        report = WebSocketMessageAnalysisReport()
        total_bytes = 0
        seen_fingerprints: dict[str, int] = {}

        for index, item in enumerate(iterator):
            if index >= self.max_messages:
                report.warnings.append(
                    "Message count limit reached; remaining messages "
                    "were not analyzed."
                )
                break

            payload, direction, message_format = self._extract_message(
                item
            )

            size_bytes = self._measure_size(payload)

            if size_bytes > self.max_message_bytes:
                report.warnings.append(
                    f"Message {index} exceeded the per-message size "
                    "limit and was skipped."
                )
                continue

            if total_bytes + size_bytes > self.max_total_bytes:
                report.warnings.append(
                    "Total message size limit reached; remaining "
                    "messages were not analyzed."
                )
                break

            total_bytes += size_bytes

            fingerprint = self._fingerprint(payload)

            record = WebSocketMessageRecord(
                message_index=index,
                direction=direction,
                message_format=message_format,
                size_bytes=size_bytes,
                fingerprint=fingerprint,
                parsed_json=False,
            )

            if size_bytes >= self.large_message_bytes:
                self._add_observation(
                    report,
                    record,
                    MessageSignal.LARGE_MESSAGE,
                    "The message exceeds the configured large-message "
                    "threshold.",
                )

            if fingerprint in seen_fingerprints:
                self._add_observation(
                    report,
                    record,
                    MessageSignal.REPEATED_MESSAGE,
                    "A message with the same fingerprint was observed "
                    f"previously at index {seen_fingerprints[fingerprint]}.",
                )
            else:
                seen_fingerprints[fingerprint] = index

            if message_format == MessageFormat.JSON:
                self._analyze_json(
                    payload,
                    record,
                    report,
                )
            elif message_format == MessageFormat.TEXT:
                self._analyze_text(
                    payload,
                    record,
                    report,
                )

            report.messages.append(record)

        if not report.messages:
            report.warnings.append(
                "No messages were analyzed."
            )

        report.warnings.append(
            "Message analysis is heuristic. Field names and operation "
            "labels do not prove server-side behavior or authorization "
            "enforcement."
        )

        return report

    def analyze_pair(
        self,
        first: Any,
        second: Any,
    ) -> WebSocketMessageAnalysisReport:
        return self.analyze([first, second])

    def _extract_message(
        self,
        item: Any,
    ) -> tuple[str | bytes, MessageDirection, MessageFormat]:
        direction = MessageDirection.UNKNOWN
        payload = item

        if isinstance(item, dict):
            payload = item.get("data", item.get("payload"))

            raw_direction = item.get("direction")

            if isinstance(raw_direction, str):
                try:
                    direction = MessageDirection(
                        raw_direction.lower()
                    )
                except ValueError:
                    direction = MessageDirection.UNKNOWN

            raw_format = item.get("format")

            if isinstance(raw_format, str):
                try:
                    message_format = MessageFormat(
                        raw_format.lower()
                    )
                except ValueError:
                    message_format = MessageFormat.UNKNOWN
            else:
                message_format = MessageFormat.UNKNOWN

        else:
            raw_direction = getattr(item, "direction", None)

            if isinstance(raw_direction, str):
                try:
                    direction = MessageDirection(
                        raw_direction.lower()
                    )
                except ValueError:
                    direction = MessageDirection.UNKNOWN

            payload = getattr(
                item,
                "data",
                getattr(item, "payload", item),
            )

            message_format = MessageFormat.UNKNOWN

        if isinstance(payload, bytes):
            if message_format == MessageFormat.UNKNOWN:
                try:
                    decoded = payload.decode("utf-8")
                except UnicodeDecodeError:
                    return (
                        payload,
                        direction,
                        MessageFormat.BINARY,
                    )

                payload = decoded

        if not isinstance(payload, (str, bytes)):
            raise WebSocketMessageAnalysisError(
                "Each message payload must be a string or bytes."
            )

        if message_format == MessageFormat.UNKNOWN:
            message_format = self._detect_format(payload)

        return payload, direction, message_format

    @staticmethod
    def _measure_size(payload: str | bytes) -> int:
        if isinstance(payload, bytes):
            return len(payload)

        return len(payload.encode("utf-8", errors="replace"))

    @staticmethod
    def _fingerprint(payload: str | bytes) -> str:
        import hashlib

        if isinstance(payload, str):
            data = payload.encode("utf-8", errors="replace")
        else:
            data = payload

        return hashlib.sha256(data).hexdigest()

    @staticmethod
    def _detect_format(payload: str | bytes) -> MessageFormat:
        if isinstance(payload, bytes):
            return MessageFormat.BINARY

        stripped = payload.strip()

        if not stripped:
            return MessageFormat.TEXT

        if stripped[0] not in {"{", "["}:
            return MessageFormat.TEXT

        try:
            json.loads(stripped)
        except (json.JSONDecodeError, RecursionError):
            return MessageFormat.TEXT

        return MessageFormat.JSON

    def _analyze_json(
        self,
        payload: str | bytes,
        record: WebSocketMessageRecord,
        report: WebSocketMessageAnalysisReport,
    ) -> None:
        try:
            if isinstance(payload, bytes):
                text = payload.decode("utf-8")
            else:
                text = payload

            parsed = json.loads(text)
        except (
            UnicodeDecodeError,
            json.JSONDecodeError,
            RecursionError,
        ):
            record.warnings.append(
                "Message was classified as JSON but could not be parsed."
            )
            return

        record.parsed_json = True

        field_count = 0

        def walk(value: Any, depth: int) -> None:
            nonlocal field_count

            if depth > self.max_json_depth:
                record.warnings.append(
                    "JSON nesting depth limit reached."
                )
                return

            if isinstance(value, dict):
                for key, child in value.items():
                    field_count += 1

                    if field_count > self.max_fields:
                        record.warnings.append(
                            "JSON field count limit reached."
                        )
                        return

                    if isinstance(key, str):
                        self._inspect_field(
                            key,
                            record,
                            report,
                        )

                    walk(child, depth + 1)

            elif isinstance(value, list):
                for child in value:
                    walk(child, depth + 1)

            elif isinstance(value, str):
                self._inspect_text_value(
                    value,
                    record,
                    report,
                )

        walk(parsed, 0)

    def _inspect_field(
        self,
        field_name: str,
        record: WebSocketMessageRecord,
        report: WebSocketMessageAnalysisReport,
    ) -> None:
        normalized = re.sub(
            r"[^a-z0-9]",
            "",
            field_name.lower(),
        )

        field_signals = (
            (
                self._AUTHENTICATION_FIELDS,
                MessageSignal.AUTHENTICATION_FIELD,
                "The message contains a field commonly associated "
                "with authentication.",
            ),
            (
                self._SESSION_FIELDS,
                MessageSignal.SESSION_FIELD,
                "The message contains a field commonly associated "
                "with session or CSRF state.",
            ),
            (
                self._AUTHORIZATION_FIELDS,
                MessageSignal.AUTHORIZATION_FIELD,
                "The message contains a field commonly associated "
                "with authorization or access scope.",
            ),
            (
                self._USER_IDENTIFIER_FIELDS,
                MessageSignal.USER_IDENTIFIER,
                "The message contains a field commonly associated "
                "with a user or account identifier.",
            ),
            (
                self._ROLE_FIELDS,
                MessageSignal.ROLE_FIELD,
                "The message contains a field commonly associated "
                "with roles.",
            ),
            (
                self._PRIVILEGE_FIELDS,
                MessageSignal.PRIVILEGE_FIELD,
                "The message contains a field commonly associated "
                "with privileged access.",
            ),
        )

        for names, signal, description in field_signals:
            normalized_names = {
                re.sub(r"[^a-z0-9]", "", name.lower())
                for name in names
            }

            if normalized in normalized_names:
                self._add_observation(
                    report,
                    record,
                    signal,
                    description,
                    field_name,
                )

    def _analyze_text(
        self,
        payload: str | bytes,
        record: WebSocketMessageRecord,
        report: WebSocketMessageAnalysisReport,
    ) -> None:
        if isinstance(payload, bytes):
            return

        self._inspect_text_value(
            payload,
            record,
            report,
        )

    def _inspect_text_value(
        self,
        value: str,
        record: WebSocketMessageRecord,
        report: WebSocketMessageAnalysisReport,
    ) -> None:
        if self._SUBSCRIPTION_PATTERN.search(value):
            self._add_observation(
                report,
                record,
                MessageSignal.SUBSCRIPTION_OPERATION,
                "The message contains terminology associated with "
                "subscriptions, channels, or topics.",
            )

        if self._STATE_CHANGE_PATTERN.search(value):
            self._add_observation(
                report,
                record,
                MessageSignal.STATE_CHANGE_OPERATION,
                "The message contains terminology associated with "
                "state-changing operations.",
            )

        if self._ERROR_PATTERN.search(value):
            self._add_observation(
                report,
                record,
                MessageSignal.ERROR_MESSAGE,
                "The message contains error-related terminology.",
            )

        if self._STACK_TRACE_PATTERN.search(value):
            self._add_observation(
                report,
                record,
                MessageSignal.STACK_TRACE,
                "The message contains a possible stack trace or "
                "exception detail.",
            )

        if self._INTERNAL_PATH_PATTERN.search(value):
            self._add_observation(
                report,
                record,
                MessageSignal.INTERNAL_PATH,
                "The message contains a string resembling an internal "
                "filesystem path.",
            )

    @staticmethod
    def _add_observation(
        report: WebSocketMessageAnalysisReport,
        record: WebSocketMessageRecord,
        signal: MessageSignal,
        description: str,
        field_name: Optional[str] = None,
    ) -> None:
        observation = MessageObservation(
            message_index=record.message_index,
            direction=record.direction,
            signal=signal,
            description=description,
            field_name=field_name,
        )

        if observation in record.observations:
            return

        record.observations.append(observation)
        report.observations.append(observation)