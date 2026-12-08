from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Iterable, Optional
from urllib.parse import urljoin, urlsplit


class WebSocketDiscoveryError(Exception):
    """Raised when WebSocket surface discovery fails."""


class WebSocketScheme(str, Enum):
    WS = "ws"
    WSS = "wss"


class WebSocketSource(str, Enum):
    HTML = "html"
    JAVASCRIPT = "javascript"
    OBSERVED_URL = "observed_url"
    HTTP_RESPONSE = "http_response"


class WebSocketConfidence(str, Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


@dataclass(frozen=True)
class WebSocketEndpoint:
    url: str
    scheme: WebSocketScheme
    source: WebSocketSource
    confidence: WebSocketConfidence
    evidence: str
    requires_scope_validation: bool = True


@dataclass
class WebSocketDiscoveryReport:
    base_url: str
    endpoints: list[WebSocketEndpoint] = field(
        default_factory=list
    )
    warnings: list[str] = field(default_factory=list)

    @property
    def endpoint_count(self) -> int:
        return len(self.endpoints)

    def summary(self) -> dict[str, Any]:
        return {
            "base_url": self.base_url,
            "endpoint_count": self.endpoint_count,
            "endpoints": [
                {
                    "url": endpoint.url,
                    "scheme": endpoint.scheme.value,
                    "source": endpoint.source.value,
                    "confidence": endpoint.confidence.value,
                    "evidence": endpoint.evidence,
                    "requires_scope_validation": (
                        endpoint.requires_scope_validation
                    ),
                }
                for endpoint in self.endpoints
            ],
            "warnings": list(self.warnings),
        }


class WebSocketDiscovery:
    """
    Passively discovers potential WebSocket endpoints from supplied
    HTML, JavaScript, observed URLs, and HTTP response metadata.

    This class does not establish WebSocket connections, send upgrade
    requests, inspect messages, or execute JavaScript.

    Discovered endpoints must be checked against the assessment scope
    before any connection attempt.
    """

    _DEFAULT_MAX_SOURCE_LENGTH = 2_000_000
    _DEFAULT_MAX_ENDPOINTS = 200
    _DEFAULT_MAX_URL_LENGTH = 8192

    _WEBSOCKET_URL_PATTERN = re.compile(
        r"""(?ix)
        (?P<quote>["'`])?
        (?P<url>
            (?:wss?|https?)://
            [^\s"'`<>\\]+
            |
            /[^\s"'`<>\\]*
        )
        (?(quote)(?P=quote))
        """
    )

    _WEBSOCKET_API_PATTERN = re.compile(
        r"""(?ix)
        \bnew\s+WebSocket\s*\(\s*
        (?P<quote>["'`])
        (?P<url>[^"'`]+)
        (?P=quote)
        """
    )

    _WEBSOCKET_PROTOCOL_PATTERN = re.compile(
        r"(?i)\b(?:Sec-WebSocket-Protocol|Upgrade\s*:\s*websocket)\b"
    )

    _WEBSOCKET_PATH_PATTERN = re.compile(
        r"(?i)(?:^|/)(?:ws|websocket|socket|socket\.io)(?:/|$)"
    )

    def __init__(
        self,
        max_source_length: int = _DEFAULT_MAX_SOURCE_LENGTH,
        max_endpoints: int = _DEFAULT_MAX_ENDPOINTS,
        max_url_length: int = _DEFAULT_MAX_URL_LENGTH,
    ) -> None:
        for name, value in (
            ("max_source_length", max_source_length),
            ("max_endpoints", max_endpoints),
            ("max_url_length", max_url_length),
        ):
            if (
                isinstance(value, bool)
                or not isinstance(value, int)
                or value <= 0
            ):
                raise WebSocketDiscoveryError(
                    f"{name} must be a positive integer."
                )

        self.max_source_length = max_source_length
        self.max_endpoints = max_endpoints
        self.max_url_length = max_url_length

    def discover(
        self,
        base_url: str,
        html: Optional[str] = None,
        javascript_sources: Optional[Iterable[str]] = None,
        observed_urls: Optional[Iterable[str]] = None,
        response_headers: Optional[dict[str, Any]] = None,
    ) -> WebSocketDiscoveryReport:
        self._validate_base_url(base_url)

        report = WebSocketDiscoveryReport(
            base_url=base_url
        )

        if html is not None:
            self.discover_from_html(
                base_url,
                html,
                report,
            )

        if javascript_sources is not None:
            for source in javascript_sources:
                self.discover_from_javascript(
                    base_url,
                    source,
                    report,
                )

        if observed_urls is not None:
            for observed_url in observed_urls:
                self.discover_from_url(
                    base_url,
                    observed_url,
                    report,
                )

        if response_headers is not None:
            self.discover_from_response_headers(
                base_url,
                response_headers,
                report,
            )

        if not report.endpoints:
            report.warnings.append(
                "No WebSocket endpoint candidates were identified. "
                "This does not establish that the application does not "
                "use WebSockets."
            )

        report.warnings.append(
            "Endpoint discovery is passive. Validate every candidate "
            "against explicit scope before connecting."
        )

        return report

    def discover_from_html(
        self,
        base_url: str,
        html: str,
        report: Optional[WebSocketDiscoveryReport] = None,
    ) -> WebSocketDiscoveryReport:
        self._validate_base_url(base_url)
        self._validate_source(html, "html")

        if report is None:
            report = WebSocketDiscoveryReport(base_url=base_url)

        for match in self._WEBSOCKET_URL_PATTERN.finditer(html):
            candidate = match.group("url")

            if not self._looks_like_websocket_reference(candidate):
                continue

            self._add_candidate(
                base_url,
                candidate,
                WebSocketSource.HTML,
                WebSocketConfidence.MEDIUM,
                "WebSocket-like URL reference found in HTML.",
                report,
            )

        return report

    def discover_from_javascript(
        self,
        base_url: str,
        source: str,
        report: Optional[WebSocketDiscoveryReport] = None,
    ) -> WebSocketDiscoveryReport:
        self._validate_base_url(base_url)
        self._validate_source(source, "JavaScript")

        if report is None:
            report = WebSocketDiscoveryReport(base_url=base_url)

        for match in self._WEBSOCKET_API_PATTERN.finditer(source):
            candidate = match.group("url")

            self._add_candidate(
                base_url,
                candidate,
                WebSocketSource.JAVASCRIPT,
                WebSocketConfidence.HIGH,
                "URL passed to a JavaScript WebSocket constructor.",
                report,
            )

        for match in self._WEBSOCKET_URL_PATTERN.finditer(source):
            candidate = match.group("url")

            if not self._looks_like_websocket_reference(candidate):
                continue

            self._add_candidate(
                base_url,
                candidate,
                WebSocketSource.JAVASCRIPT,
                WebSocketConfidence.MEDIUM,
                "WebSocket-like URL reference found in JavaScript.",
                report,
            )

        if re.search(r"(?i)\bnew\s+WebSocket\s*\(", source):
            if not report.endpoints:
                report.warnings.append(
                    "JavaScript contains a WebSocket constructor, but "
                    "its endpoint could not be statically resolved."
                )

        return report

    def discover_from_url(
        self,
        base_url: str,
        observed_url: str,
        report: Optional[WebSocketDiscoveryReport] = None,
    ) -> WebSocketDiscoveryReport:
        self._validate_base_url(base_url)

        if not isinstance(observed_url, str) or not observed_url:
            raise WebSocketDiscoveryError(
                "observed_url must be a non-empty string."
            )

        if len(observed_url) > self.max_url_length:
            raise WebSocketDiscoveryError(
                "observed_url exceeds the configured length limit."
            )

        if report is None:
            report = WebSocketDiscoveryReport(base_url=base_url)

        try:
            parsed = urlsplit(observed_url)
            _ = parsed.port
        except ValueError:
            report.warnings.append(
                "An observed URL was skipped because it is malformed."
            )
            return report

        if parsed.scheme.lower() not in {"ws", "wss"}:
            return report

        self._add_candidate(
            base_url,
            observed_url,
            WebSocketSource.OBSERVED_URL,
            WebSocketConfidence.HIGH,
            "An observed URL explicitly uses the ws or wss scheme.",
            report,
        )

        return report

    def discover_from_response_headers(
        self,
        base_url: str,
        headers: dict[str, Any],
        report: Optional[WebSocketDiscoveryReport] = None,
    ) -> WebSocketDiscoveryReport:
        self._validate_base_url(base_url)

        if not isinstance(headers, dict):
            raise WebSocketDiscoveryError(
                "headers must be a dictionary."
            )

        if report is None:
            report = WebSocketDiscoveryReport(base_url=base_url)

        normalized = {
            str(name).strip().lower(): value
            for name, value in headers.items()
            if isinstance(name, str)
        }

        upgrade = normalized.get("upgrade")
        connection = normalized.get("connection")

        upgrade_is_websocket = (
            isinstance(upgrade, str)
            and "websocket" in {
                item.strip().lower()
                for item in upgrade.split(",")
            }
        )

        connection_has_upgrade = (
            isinstance(connection, str)
            and "upgrade" in {
                item.strip().lower()
                for item in connection.split(",")
            }
        )

        if upgrade_is_websocket and connection_has_upgrade:
            report.warnings.append(
                "The supplied HTTP response headers contain WebSocket "
                "upgrade indicators. Verify the status code and complete "
                "handshake before treating this as an established "
                "WebSocket connection."
            )

            self._add_candidate(
                base_url,
                self._derive_websocket_url(base_url),
                WebSocketSource.HTTP_RESPONSE,
                WebSocketConfidence.MEDIUM,
                "HTTP response contains Upgrade: websocket and "
                "Connection: upgrade indicators.",
                report,
            )

        elif upgrade_is_websocket or connection_has_upgrade:
            report.warnings.append(
                "Only part of the expected WebSocket upgrade header "
                "combination was present."
            )

        return report

    def _add_candidate(
        self,
        base_url: str,
        candidate: str,
        source: WebSocketSource,
        confidence: WebSocketConfidence,
        evidence: str,
        report: WebSocketDiscoveryReport,
    ) -> None:
        if len(report.endpoints) >= self.max_endpoints:
            if "Endpoint limit reached." not in report.warnings:
                report.warnings.append("Endpoint limit reached.")
            return

        if not isinstance(candidate, str) or not candidate:
            return

        if len(candidate) > self.max_url_length:
            report.warnings.append(
                "An endpoint candidate exceeded the URL length limit."
            )
            return

        try:
            resolved = self._resolve_candidate(base_url, candidate)
        except WebSocketDiscoveryError:
            report.warnings.append(
                "A malformed or unsupported endpoint candidate was skipped."
            )
            return

        if any(
            endpoint.url == resolved
            for endpoint in report.endpoints
        ):
            return

        parsed = urlsplit(resolved)

        scheme = (
            WebSocketScheme.WSS
            if parsed.scheme.lower() in {"wss", "https"}
            else WebSocketScheme.WS
        )

        report.endpoints.append(
            WebSocketEndpoint(
                url=resolved,
                scheme=scheme,
                source=source,
                confidence=confidence,
                evidence=evidence,
            )
        )

    def _resolve_candidate(
        self,
        base_url: str,
        candidate: str,
    ) -> str:
        candidate = candidate.strip()

        if not candidate:
            raise WebSocketDiscoveryError(
                "Endpoint candidate is empty."
            )

        if any(ord(character) < 32 for character in candidate):
            raise WebSocketDiscoveryError(
                "Endpoint candidate contains control characters."
            )

        if candidate.startswith("//"):
            raise WebSocketDiscoveryError(
                "Protocol-relative endpoint candidates are unsupported."
            )

        try:
            parsed_candidate = urlsplit(candidate)
            _ = parsed_candidate.port
        except ValueError as exc:
            raise WebSocketDiscoveryError(
                "Endpoint candidate is malformed."
            ) from exc

        if parsed_candidate.scheme:
            if parsed_candidate.scheme.lower() not in {
                "ws",
                "wss",
                "http",
                "https",
            }:
                raise WebSocketDiscoveryError(
                    "Unsupported endpoint scheme."
                )

            if not parsed_candidate.hostname:
                raise WebSocketDiscoveryError(
                    "Absolute endpoint candidate has no hostname."
                )

            if (
                parsed_candidate.username is not None
                or parsed_candidate.password is not None
            ):
                raise WebSocketDiscoveryError(
                    "Endpoint candidate contains embedded credentials."
                )

            resolved = candidate

        else:
            resolved = urljoin(base_url, candidate)

            parsed_base = urlsplit(base_url)
            parsed_resolved = urlsplit(resolved)

            scheme = (
                "wss"
                if parsed_base.scheme.lower() == "https"
                else "ws"
            )

            resolved = parsed_resolved._replace(
                scheme=scheme
            ).geturl()

        try:
            parsed = urlsplit(resolved)
            _ = parsed.port
        except ValueError as exc:
            raise WebSocketDiscoveryError(
                "Resolved endpoint is malformed."
            ) from exc

        if parsed.scheme.lower() in {"http", "https"}:
            scheme = (
                "wss"
                if parsed.scheme.lower() == "https"
                else "ws"
            )
            resolved = parsed._replace(
                scheme=scheme
            ).geturl()

        if parsed.scheme.lower() not in {"ws", "wss"}:
            raise WebSocketDiscoveryError(
                "Resolved endpoint must use ws or wss."
            )

        if not parsed.hostname:
            raise WebSocketDiscoveryError(
                "Resolved endpoint has no hostname."
            )

        if parsed.username is not None or parsed.password is not None:
            raise WebSocketDiscoveryError(
                "Resolved endpoint contains embedded credentials."
            )

        return resolved

    @staticmethod
    def _derive_websocket_url(base_url: str) -> str:
        parsed = urlsplit(base_url)

        scheme = (
            "wss"
            if parsed.scheme.lower() == "https"
            else "ws"
        )

        return parsed._replace(
            scheme=scheme,
            path="/",
            query="",
            fragment="",
        ).geturl()

    def _validate_source(
        self,
        source: str,
        source_name: str,
    ) -> None:
        if not isinstance(source, str):
            raise WebSocketDiscoveryError(
                f"{source_name} source must be a string."
            )

        if len(source) > self.max_source_length:
            raise WebSocketDiscoveryError(
                f"{source_name} source exceeds the configured length limit."
            )

    def _validate_base_url(self, base_url: str) -> None:
        if not isinstance(base_url, str) or not base_url:
            raise WebSocketDiscoveryError(
                "base_url must be a non-empty string."
            )

        if len(base_url) > self.max_url_length:
            raise WebSocketDiscoveryError(
                "base_url exceeds the configured length limit."
            )

        if any(ord(character) < 32 for character in base_url):
            raise WebSocketDiscoveryError(
                "base_url contains unsupported control characters."
            )

        try:
            parsed = urlsplit(base_url)
            _ = parsed.port
        except ValueError as exc:
            raise WebSocketDiscoveryError(
                "base_url is malformed."
            ) from exc

        if parsed.scheme.lower() not in {"http", "https"}:
            raise WebSocketDiscoveryError(
                "base_url must use HTTP or HTTPS."
            )

        if (
            not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
        ):
            raise WebSocketDiscoveryError(
                "base_url must contain a hostname and no credentials."
            )

    @staticmethod
    def _looks_like_websocket_reference(value: str) -> bool:
        try:
            parsed = urlsplit(value)
        except ValueError:
            return False

        if parsed.scheme.lower() in {"ws", "wss"}:
            return True

        if parsed.scheme.lower() in {"http", "https"}:
            return True

        return bool(
            WebSocketDiscovery._WEBSOCKET_PATH_PATTERN.search(
                parsed.path or value
            )
        )