from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional
from urllib.parse import parse_qsl, unquote, urlsplit


class ClientSideAnalysisError(Exception):
    """Raised when client-side prototype pollution analysis fails."""


class ClientSourceType(str, Enum):
    URL_QUERY = "url_query"
    URL_FRAGMENT = "url_fragment"
    POST_MESSAGE = "post_message"
    JSON_INPUT = "json_input"
    UNKNOWN = "unknown"


class ClientSignalType(str, Enum):
    PROTOTYPE_PROPERTY = "prototype_property"
    CONSTRUCTOR_PROTOTYPE = "constructor_prototype"
    DYNAMIC_PROPERTY = "dynamic_property"
    INHERITED_PROPERTY_ACCESS = "inherited_property_access"
    POTENTIAL_SOURCE = "potential_source"
    POTENTIAL_SINK = "potential_sink"


@dataclass(frozen=True)
class ClientSourceObservation:
    source_type: ClientSourceType
    location: str
    description: str


@dataclass(frozen=True)
class ClientSignal:
    signal_type: ClientSignalType
    source_name: str
    line_number: Optional[int]
    matched_text: str
    description: str
    confidence: str = "low"


@dataclass
class ClientSideAnalysisReport:
    source_name: str
    sources: list[ClientSourceObservation] = field(default_factory=list)
    signals: list[ClientSignal] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def source_count(self) -> int:
        return len(self.sources)

    @property
    def signal_count(self) -> int:
        return len(self.signals)

    def summary(self) -> dict:
        return {
            "source_name": self.source_name,
            "source_count": self.source_count,
            "signal_count": self.signal_count,
            "sources": [
                {
                    "source_type": item.source_type.value,
                    "location": item.location,
                    "description": item.description,
                }
                for item in self.sources
            ],
            "signals": [
                {
                    "signal_type": item.signal_type.value,
                    "source_name": item.source_name,
                    "line_number": item.line_number,
                    "matched_text": item.matched_text,
                    "description": item.description,
                    "confidence": item.confidence,
                }
                for item in self.signals
            ],
            "warnings": list(self.warnings),
        }


class ClientSidePrototypePollutionAnalyzer:
    """
    Passively analyzes supplied JavaScript and URL data for client-side
    prototype-pollution sources and related property-access patterns.

    This analyzer does not execute JavaScript, mutate prototypes, submit
    requests, or prove that a source reaches an exploitable gadget or sink.
    """

    _DEFAULT_MAX_SOURCE_LENGTH = 2_000_000
    _DEFAULT_MAX_SIGNALS = 500
    _DEFAULT_MAX_SOURCES = 200
    _DEFAULT_CONTEXT_LENGTH = 180

    _SOURCE_PATTERNS = (
        (
            ClientSourceType.URL_QUERY,
            re.compile(
                r"\b(?:location\.search|URLSearchParams)\b"
            ),
            "JavaScript may obtain input from URL query parameters.",
        ),
        (
            ClientSourceType.URL_FRAGMENT,
            re.compile(r"\blocation\.hash\b"),
            "JavaScript may obtain input from the URL fragment.",
        ),
        (
            ClientSourceType.POST_MESSAGE,
            re.compile(
                r"""addEventListener\s*\(\s*["']message["']"""
            ),
            "JavaScript registers a message event handler.",
        ),
        (
            ClientSourceType.JSON_INPUT,
            re.compile(r"\bJSON\.parse\s*\("),
            "JavaScript parses JSON input.",
        ),
    )

    _SIGNAL_PATTERNS = (
        (
            ClientSignalType.PROTOTYPE_PROPERTY,
            re.compile(
                r"""(?:["']__proto__["']|\.{1}__proto__)"""
            ),
            "A reference to the __proto__ property was observed.",
        ),
        (
            ClientSignalType.CONSTRUCTOR_PROTOTYPE,
            re.compile(
                r"""(?:["']constructor["']|\.constructor)"""
                r"""\s*(?:\[\s*["']prototype["']\s*\]|\.\s*prototype)"""
            ),
            "A constructor.prototype access pattern was observed.",
        ),
        (
            ClientSignalType.DYNAMIC_PROPERTY,
            re.compile(
                r"""\[\s*[a-zA-Z_$][\w$]*\s*\]\s*="""
            ),
            "A computed property assignment was observed.",
        ),
        (
            ClientSignalType.INHERITED_PROPERTY_ACCESS,
            re.compile(
                r"\b(?:for\s*\([^)]*\bin\b|Object\.keys|"
                r"Object\.getOwnPropertyNames)\b"
            ),
            "The source contains an object-property enumeration pattern.",
        ),
        (
            ClientSignalType.POTENTIAL_SINK,
            re.compile(
                r"\b(?:innerHTML|outerHTML|insertAdjacentHTML|"
                r"eval|Function)\b"
            ),
            "A potentially sensitive DOM or dynamic-code operation was observed.",
        ),
    )

    def __init__(
        self,
        max_source_length: int = _DEFAULT_MAX_SOURCE_LENGTH,
        max_signals: int = _DEFAULT_MAX_SIGNALS,
        max_sources: int = _DEFAULT_MAX_SOURCES,
        context_length: int = _DEFAULT_CONTEXT_LENGTH,
    ) -> None:
        limits = {
            "max_source_length": max_source_length,
            "max_signals": max_signals,
            "max_sources": max_sources,
            "context_length": context_length,
        }

        for name, value in limits.items():
            if (
                isinstance(value, bool)
                or not isinstance(value, int)
                or value <= 0
            ):
                raise ClientSideAnalysisError(
                    f"{name} must be a positive integer."
                )

        self.max_source_length = max_source_length
        self.max_signals = max_signals
        self.max_sources = max_sources
        self.context_length = context_length

    def analyze_javascript(
        self,
        source: str,
        source_name: str = "inline",
    ) -> ClientSideAnalysisReport:
        if not isinstance(source, str):
            raise ClientSideAnalysisError(
                "source must be a string."
            )

        if not isinstance(source_name, str) or not source_name.strip():
            raise ClientSideAnalysisError(
                "source_name must be a non-empty string."
            )

        report = ClientSideAnalysisReport(
            source_name=source_name,
        )

        if len(source) > self.max_source_length:
            report.warnings.append(
                "Source exceeds the configured length limit and was not analyzed."
            )
            return report

        lines = source.splitlines()

        for source_type, pattern, description in self._SOURCE_PATTERNS:
            for match in pattern.finditer(source):
                if report.source_count >= self.max_sources:
                    report.warnings.append(
                        "The configured source observation limit was reached."
                    )
                    break

                line_number = self._line_number(source, match.start())

                report.sources.append(
                    ClientSourceObservation(
                        source_type=source_type,
                        location=f"line:{line_number}",
                        description=description,
                    )
                )

        for signal_type, pattern, description in self._SIGNAL_PATTERNS:
            for match in pattern.finditer(source):
                if report.signal_count >= self.max_signals:
                    report.warnings.append(
                        "The configured signal observation limit was reached."
                    )
                    return report

                line_number = self._line_number(source, match.start())
                line = (
                    lines[line_number - 1]
                    if 0 < line_number <= len(lines)
                    else ""
                )

                report.signals.append(
                    ClientSignal(
                        signal_type=signal_type,
                        source_name=source_name,
                        line_number=line_number,
                        matched_text=self._context(
                            line,
                            match.group(0),
                        ),
                        description=description,
                    )
                )

        if report.sources and report.signals:
            report.warnings.append(
                "Source and property-related indicators coexist in this file. "
                "Static co-occurrence does not establish data flow between them."
            )

        if any(
            signal.signal_type == ClientSignalType.POTENTIAL_SINK
            for signal in report.signals
        ):
            report.warnings.append(
                "A potential sink was observed. Determine whether attacker-controlled "
                "data reaches it and whether the operation is security-sensitive."
            )

        if not report.sources:
            report.warnings.append(
                "No configured client-side input source was identified. "
                "This does not prove that the application has no such source."
            )

        return report

    def analyze_url(
        self,
        url: str,
    ) -> ClientSideAnalysisReport:
        if not isinstance(url, str) or not url.strip():
            raise ClientSideAnalysisError(
                "url must be a non-empty string."
            )

        try:
            parsed = urlsplit(url)
            _ = parsed.port
        except ValueError as exc:
            raise ClientSideAnalysisError(
                "url is malformed."
            ) from exc

        if parsed.scheme.lower() not in {"http", "https"}:
            raise ClientSideAnalysisError(
                "Only HTTP and HTTPS URLs are supported."
            )

        if not parsed.hostname or parsed.username or parsed.password:
            raise ClientSideAnalysisError(
                "URL must contain a hostname and must not contain credentials."
            )

        report = ClientSideAnalysisReport(
            source_name="url",
        )

        for name, value in parse_qsl(
            parsed.query,
            keep_blank_values=True,
            max_num_fields=self.max_sources,
        ):
            decoded_name = self._decode_bounded(name)
            decoded_value = self._decode_bounded(value)

            if self._contains_prototype_key(decoded_name):
                report.signals.append(
                    ClientSignal(
                        signal_type=ClientSignalType.PROTOTYPE_PROPERTY,
                        source_name="url_query",
                        line_number=None,
                        matched_text=self._bounded_text(decoded_name),
                        description=(
                            "A query parameter name contains a prototype-related "
                            "property indicator."
                        ),
                    )
                )

            if self._contains_prototype_key(decoded_value):
                report.signals.append(
                    ClientSignal(
                        signal_type=ClientSignalType.PROTOTYPE_PROPERTY,
                        source_name="url_query",
                        line_number=None,
                        matched_text=self._bounded_text(decoded_value),
                        description=(
                            "A query parameter value contains a prototype-related "
                            "property indicator."
                        ),
                    )
                )

        if parsed.fragment:
            fragment = self._decode_bounded(parsed.fragment)

            if self._contains_prototype_key(fragment):
                report.signals.append(
                    ClientSignal(
                        signal_type=ClientSignalType.PROTOTYPE_PROPERTY,
                        source_name="url_fragment",
                        line_number=None,
                        matched_text=self._bounded_text(fragment),
                        description=(
                            "The URL fragment contains a prototype-related "
                            "property indicator."
                        ),
                    )
                )

        report.sources.append(
            ClientSourceObservation(
                source_type=ClientSourceType.URL_QUERY,
                location="URL query component",
                description="The URL contains a query component.",
            )
        ) if parsed.query else None

        report.sources.append(
            ClientSourceObservation(
                source_type=ClientSourceType.URL_FRAGMENT,
                location="URL fragment component",
                description="The URL contains a fragment component.",
            )
        ) if parsed.fragment else None

        if not report.sources:
            report.warnings.append(
                "The URL contains no query or fragment component."
            )

        report.warnings.append(
            "URL indicators do not prove that client-side JavaScript consumes "
            "these values or that prototype pollution is possible."
        )

        return report

    @staticmethod
    def _line_number(source: str, offset: int) -> int:
        return source.count("\n", 0, offset) + 1

    def _context(
        self,
        line: str,
        matched_text: str,
    ) -> str:
        normalized = " ".join(line.strip().split())

        if len(normalized) <= self.context_length:
            return normalized

        position = normalized.find(matched_text)

        if position < 0:
            return normalized[: self.context_length]

        half = self.context_length // 2
        start = max(0, position - half)
        end = min(
            len(normalized),
            start + self.context_length,
        )

        excerpt = normalized[start:end]

        if start:
            excerpt = "..." + excerpt

        if end < len(normalized):
            excerpt += "..."

        return excerpt

    @staticmethod
    def _decode_bounded(value: str, passes: int = 3) -> str:
        decoded = value

        for _ in range(passes):
            candidate = unquote(decoded)

            if candidate == decoded:
                break

            decoded = candidate

        return decoded

    @staticmethod
    def _contains_prototype_key(value: str) -> bool:
        lowered = value.lower()

        return (
            "__proto__" in lowered
            or "constructor.prototype" in lowered
        )

    def _bounded_text(self, value: str) -> str:
        if len(value) <= self.context_length:
            return value

        return value[: self.context_length] + "..."