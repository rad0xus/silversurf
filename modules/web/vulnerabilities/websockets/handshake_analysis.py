from __future__ import annotations

import base64
import hashlib
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Mapping, Optional


class WebSocketHandshakeError(Exception):
    """Raised when WebSocket handshake analysis fails."""


class HandshakeStatus(str, Enum):
    VALID_UPGRADE = "valid_upgrade"
    REJECTED = "rejected"
    INCOMPLETE = "incomplete"
    INVALID = "invalid"
    INCONCLUSIVE = "inconclusive"


class HandshakeSignal(str, Enum):
    SWITCHING_PROTOCOLS = "switching_protocols"
    UPGRADE_HEADER = "upgrade_header"
    CONNECTION_HEADER = "connection_header"
    ACCEPT_HEADER = "accept_header"
    PROTOCOL_NEGOTIATED = "protocol_negotiated"
    EXTENSION_NEGOTIATED = "extension_negotiated"
    ORIGIN_PRESENT = "origin_present"
    ORIGIN_REFLECTED = "origin_reflected"
    ORIGIN_MISSING = "origin_missing"
    COOKIE_PRESENT = "cookie_present"
    AUTHORIZATION_PRESENT = "authorization_present"
    INVALID_ACCEPT_VALUE = "invalid_accept_value"
    MISSING_REQUIRED_HEADER = "missing_required_header"
    UNEXPECTED_STATUS = "unexpected_status"


@dataclass(frozen=True)
class HandshakeObservation:
    signal: HandshakeSignal
    description: str
    value: Optional[str] = None


@dataclass
class WebSocketHandshakeReport:
    request_url: Optional[str]
    status_code: Optional[int]
    status: HandshakeStatus
    observations: list[HandshakeObservation] = field(
        default_factory=list
    )
    negotiated_protocol: Optional[str] = None
    negotiated_extensions: tuple[str, ...] = ()
    origin: Optional[str] = None
    warnings: list[str] = field(default_factory=list)

    @property
    def is_valid_upgrade(self) -> bool:
        return self.status == HandshakeStatus.VALID_UPGRADE

    def summary(self) -> dict[str, Any]:
        return {
            "request_url": self.request_url,
            "status_code": self.status_code,
            "status": self.status.value,
            "observations": [
                {
                    "signal": item.signal.value,
                    "description": item.description,
                    "value": item.value,
                }
                for item in self.observations
            ],
            "negotiated_protocol": self.negotiated_protocol,
            "negotiated_extensions": list(
                self.negotiated_extensions
            ),
            "origin": self.origin,
            "warnings": list(self.warnings),
        }


class WebSocketHandshakeAnalyzer:
    """
    Analyzes supplied WebSocket handshake request and response metadata.

    This class does not establish connections, send requests, or
    determine whether an Origin policy is secure.

    A successful protocol upgrade does not establish that the
    application correctly enforces authentication or authorization.
    """

    _GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

    _TOKEN_PATTERN = re.compile(
        r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$"
    )

    _MAX_HEADER_COUNT = 200
    _MAX_HEADER_VALUE_LENGTH = 16384

    def analyze(
        self,
        request: Any,
        response: Any,
    ) -> WebSocketHandshakeReport:
        request_headers = self._extract_headers(request)
        response_headers = self._extract_headers(response)

        request_url = self._extract_url(request)
        status_code = self._extract_status_code(response)

        report = WebSocketHandshakeReport(
            request_url=request_url,
            status_code=status_code,
            status=HandshakeStatus.INCONCLUSIVE,
        )

        self._inspect_request_headers(
            request_headers,
            report,
        )

        self._inspect_response(
            response_headers,
            status_code,
            report,
        )

        return report

    def analyze_parts(
        self,
        request_headers: Mapping[str, Any],
        response_headers: Mapping[str, Any],
        status_code: Optional[int],
        request_url: Optional[str] = None,
    ) -> WebSocketHandshakeReport:
        normalized_request = self._normalize_headers(
            request_headers
        )
        normalized_response = self._normalize_headers(
            response_headers
        )

        report = WebSocketHandshakeReport(
            request_url=request_url,
            status_code=status_code,
            status=HandshakeStatus.INCONCLUSIVE,
        )

        self._inspect_request_headers(
            normalized_request,
            report,
        )

        self._inspect_response(
            normalized_response,
            status_code,
            report,
        )

        return report

    def _inspect_request_headers(
        self,
        headers: dict[str, str],
        report: WebSocketHandshakeReport,
    ) -> None:
        upgrade = headers.get("upgrade", "")
        connection = headers.get("connection", "")

        if self._contains_token(upgrade, "websocket"):
            self._add(
                report,
                HandshakeSignal.UPGRADE_HEADER,
                "The request contains Upgrade: websocket.",
                "websocket",
            )

        if self._contains_token(connection, "upgrade"):
            self._add(
                report,
                HandshakeSignal.CONNECTION_HEADER,
                "The request Connection header contains upgrade.",
                connection,
            )

        origin = headers.get("origin")

        if origin:
            report.origin = origin
            self._add(
                report,
                HandshakeSignal.ORIGIN_PRESENT,
                "The request includes an Origin header.",
                origin,
            )
        else:
            self._add(
                report,
                HandshakeSignal.ORIGIN_MISSING,
                "The request does not include an Origin header.",
            )

        if headers.get("cookie"):
            self._add(
                report,
                HandshakeSignal.COOKIE_PRESENT,
                "The request includes a Cookie header.",
                "[REDACTED]",
            )

        if headers.get("authorization"):
            self._add(
                report,
                HandshakeSignal.AUTHORIZATION_PRESENT,
                "The request includes an Authorization header.",
                "[REDACTED]",
            )

        key = headers.get("sec-websocket-key")

        if key and not self._is_valid_client_key(key):
            report.warnings.append(
                "The supplied Sec-WebSocket-Key does not appear to be "
                "a valid Base64-encoded 16-byte nonce."
            )

    def _inspect_response(
        self,
        headers: dict[str, str],
        status_code: Optional[int],
        report: WebSocketHandshakeReport,
    ) -> None:
        if status_code is None:
            report.status = HandshakeStatus.INCONCLUSIVE
            report.warnings.append(
                "No HTTP response status code was available."
            )
            return

        if status_code != 101:
            report.status = (
                HandshakeStatus.REJECTED
                if status_code >= 400
                else HandshakeStatus.INCOMPLETE
            )

            self._add(
                report,
                HandshakeSignal.UNEXPECTED_STATUS,
                "The response status is not HTTP 101 Switching Protocols.",
                str(status_code),
            )
            return

        self._add(
            report,
            HandshakeSignal.SWITCHING_PROTOCOLS,
            "The server returned HTTP 101 Switching Protocols.",
            "101",
        )

        upgrade = headers.get("upgrade", "")
        connection = headers.get("connection", "")
        accept = headers.get("sec-websocket-accept", "")

        missing = []

        if not self._contains_token(upgrade, "websocket"):
            missing.append("Upgrade: websocket")

        if not self._contains_token(connection, "upgrade"):
            missing.append("Connection: upgrade")

        if not accept:
            missing.append("Sec-WebSocket-Accept")

        if missing:
            report.status = HandshakeStatus.INCOMPLETE

            self._add(
                report,
                HandshakeSignal.MISSING_REQUIRED_HEADER,
                "The response is missing one or more expected "
                "WebSocket handshake headers.",
                ", ".join(missing),
            )

            report.warnings.append(
                "HTTP 101 alone is insufficient to validate the "
                "WebSocket opening handshake."
            )
            return

        self._add(
            report,
            HandshakeSignal.UPGRADE_HEADER,
            "The response contains Upgrade: websocket.",
            "websocket",
        )

        self._add(
            report,
            HandshakeSignal.CONNECTION_HEADER,
            "The response Connection header contains upgrade.",
            connection,
        )

        self._add(
            report,
            HandshakeSignal.ACCEPT_HEADER,
            "The response contains Sec-WebSocket-Accept.",
            "[PRESENT]",
        )

        request_key = None

        # The expected accept value can only be verified when the
        # original request key is supplied by the caller.
        if not self._validate_accept_format(accept):
            report.status = HandshakeStatus.INVALID

            self._add(
                report,
                HandshakeSignal.INVALID_ACCEPT_VALUE,
                "The Sec-WebSocket-Accept value is not valid Base64 "
                "with the expected decoded length.",
            )
            return

        report.status = HandshakeStatus.VALID_UPGRADE

        protocol = headers.get("sec-websocket-protocol")

        if protocol:
            report.negotiated_protocol = protocol
            self._add(
                report,
                HandshakeSignal.PROTOCOL_NEGOTIATED,
                "The server selected a WebSocket subprotocol.",
                protocol,
            )

        extensions = headers.get("sec-websocket-extensions")

        if extensions:
            parsed_extensions = self._parse_extensions(extensions)
            report.negotiated_extensions = tuple(
                parsed_extensions
            )

            self._add(
                report,
                HandshakeSignal.EXTENSION_NEGOTIATED,
                "The server negotiated one or more WebSocket extensions.",
                ", ".join(parsed_extensions),
            )

        report.warnings.append(
            "The opening handshake appears structurally valid. "
            "This does not validate Origin enforcement, authentication, "
            "authorization, or message-level security."
        )

    def _normalize_headers(
        self,
        headers: Mapping[str, Any],
    ) -> dict[str, str]:
        if not isinstance(headers, Mapping):
            raise WebSocketHandshakeError(
                "Headers must be a mapping."
            )

        if len(headers) > self._MAX_HEADER_COUNT:
            raise WebSocketHandshakeError(
                "Header count exceeds the configured limit."
            )

        normalized: dict[str, str] = {}

        for name, value in headers.items():
            if not isinstance(name, str) or not name:
                continue

            if not isinstance(value, str):
                continue

            if len(value) > self._MAX_HEADER_VALUE_LENGTH:
                raise WebSocketHandshakeError(
                    "A header value exceeds the configured length limit."
                )

            normalized_name = name.strip().lower()

            if not normalized_name:
                continue

            if normalized_name in normalized:
                normalized[normalized_name] += ", " + value
            else:
                normalized[normalized_name] = value

        return normalized

    def _extract_headers(
        self,
        source: Any,
    ) -> dict[str, str]:
        if isinstance(source, Mapping):
            return self._normalize_headers(source)

        headers = getattr(source, "headers", None)

        if headers is None:
            raise WebSocketHandshakeError(
                "Request or response does not expose headers."
            )

        if not isinstance(headers, Mapping):
            raise WebSocketHandshakeError(
                "Request or response headers must be a mapping."
            )

        return self._normalize_headers(headers)

    @staticmethod
    def _extract_url(request: Any) -> Optional[str]:
        if isinstance(request, Mapping):
            value = request.get("url")
        else:
            value = getattr(request, "url", None)

        return value if isinstance(value, str) else None

    @staticmethod
    def _extract_status_code(response: Any) -> Optional[int]:
        if isinstance(response, Mapping):
            value = response.get("status_code")
        else:
            value = getattr(response, "status_code", None)

        if (
            isinstance(value, bool)
            or not isinstance(value, int)
            or not 100 <= value <= 599
        ):
            return None

        return value

    @classmethod
    def _contains_token(
        cls,
        value: str,
        expected: str,
    ) -> bool:
        return any(
            token.strip().lower() == expected.lower()
            for token in value.split(",")
        )

    @staticmethod
    def _is_valid_client_key(value: str) -> bool:
        try:
            decoded = base64.b64decode(
                value,
                validate=True,
            )
        except (ValueError, base64.binascii.Error):
            return False

        return len(decoded) == 16

    @staticmethod
    def _validate_accept_format(value: str) -> bool:
        try:
            decoded = base64.b64decode(
                value,
                validate=True,
            )
        except (ValueError, base64.binascii.Error):
            return False

        return len(decoded) == 20

    @staticmethod
    def calculate_expected_accept(client_key: str) -> str:
        if not isinstance(client_key, str) or not client_key:
            raise WebSocketHandshakeError(
                "client_key must be a non-empty string."
            )

        try:
            decoded = base64.b64decode(
                client_key,
                validate=True,
            )
        except (ValueError, base64.binascii.Error) as exc:
            raise WebSocketHandshakeError(
                "client_key is not valid Base64."
            ) from exc

        if len(decoded) != 16:
            raise WebSocketHandshakeError(
                "client_key must decode to exactly 16 bytes."
            )

        digest = hashlib.sha1(
            (client_key + WebSocketHandshakeAnalyzer._GUID).encode(
                "ascii"
            )
        ).digest()

        return base64.b64encode(digest).decode("ascii")

    @staticmethod
    def _parse_extensions(value: str) -> list[str]:
        extensions = []

        for item in value.split(","):
            name = item.strip().split(";", 1)[0].strip()

            if name:
                extensions.append(name)

        return extensions

    @staticmethod
    def _add(
        report: WebSocketHandshakeReport,
        signal: HandshakeSignal,
        description: str,
        value: Optional[str] = None,
    ) -> None:
        observation = HandshakeObservation(
            signal=signal,
            description=description,
            value=value,
        )

        if observation not in report.observations:
            report.observations.append(observation)