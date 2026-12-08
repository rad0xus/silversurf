from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class ServerSideAnalysisError(Exception):
    """Raised when server-side prototype pollution analysis fails."""


class ServerSourceType(str, Enum):
    JSON_INPUT = "json_input"
    REQUEST_BODY = "request_body"
    QUERY_PARAMETER = "query_parameter"
    COOKIE = "cookie"
    UNKNOWN = "unknown"


class ServerSignalType(str, Enum):
    PROTOTYPE_PROPERTY = "prototype_property"
    CONSTRUCTOR_PROTOTYPE = "constructor_prototype"
    DYNAMIC_PROPERTY = "dynamic_property"
    OBJECT_MERGE = "object_merge"
    RECURSIVE_MERGE = "recursive_merge"
    OBJECT_ASSIGNMENT = "object_assignment"
    PROPERTY_ENUMERATION = "property_enumeration"
    POTENTIAL_POLLUTION_SINK = "potential_pollution_sink"


@dataclass(frozen=True)
class ServerSourceObservation:
    source_type: ServerSourceType
    location: str
    description: str


@dataclass(frozen=True)
class ServerSignal:
    signal_type: ServerSignalType
    source_name: str
    line_number: Optional[int]
    matched_text: str
    description: str
    confidence: str = "low"


@dataclass
class ServerSideAnalysisReport:
    source_name: str
    sources: list[ServerSourceObservation] = field(default_factory=list)
    signals: list[ServerSignal] = field(default_factory=list)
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


class ServerSidePrototypePollutionAnalyzer:
    """
    Passively analyzes supplied server-side source code for patterns
    associated with prototype pollution.

    This analyzer does not execute source code, send requests, modify
    objects, or attempt to pollute a runtime prototype.

    Static indicators do not establish that untrusted input reaches
    a dangerous operation or that the operation affects a shared prototype.
    """

    _DEFAULT_MAX_SOURCE_LENGTH = 2_000_000
    _DEFAULT_MAX_SIGNALS = 500
    _DEFAULT_MAX_SOURCES = 200
    _DEFAULT_CONTEXT_LENGTH = 180

    _SOURCE_PATTERNS = (
        (
            ServerSourceType.JSON_INPUT,
            re.compile(r"\bJSON\.parse\s*\("),
            "The source parses JSON data.",
        ),
        (
            ServerSourceType.REQUEST_BODY,
            re.compile(
                r"\b(?:req|request)\.(?:body|json|data)\b"
            ),
            "The source may read data from an HTTP request body.",
        ),
        (
            ServerSourceType.QUERY_PARAMETER,
            re.compile(
                r"\b(?:req|request)\.(?:query|params)\b"
            ),
            "The source may read HTTP query or route parameters.",
        ),
        (
            ServerSourceType.COOKIE,
            re.compile(
                r"\b(?:req|request)\.cookies?\b"
            ),
            "The source may read request cookie data.",
        ),
    )

    _SIGNAL_PATTERNS = (
        (
            ServerSignalType.PROTOTYPE_PROPERTY,
            re.compile(
                r"""(?:["']__proto__["']|\.{1}__proto__)"""
            ),
            "A reference to the __proto__ property was observed.",
        ),
        (
            ServerSignalType.CONSTRUCTOR_PROTOTYPE,
            re.compile(
                r"""(?:["']constructor["']|\.constructor)"""
                r"""\s*(?:\[\s*["']prototype["']\s*\]|\.\s*prototype)"""
            ),
            "A constructor.prototype access pattern was observed.",
        ),
        (
            ServerSignalType.DYNAMIC_PROPERTY,
            re.compile(
                r"""\[\s*[a-zA-Z_$][\w$]*\s*\]\s*="""
            ),
            "A computed property assignment was observed.",
        ),
        (
            ServerSignalType.OBJECT_MERGE,
            re.compile(
                r"\b(?:merge|extend|assign|defaults)\s*\(",
                re.IGNORECASE,
            ),
            "A potentially relevant object merge operation was observed.",
        ),
        (
            ServerSignalType.RECURSIVE_MERGE,
            re.compile(
                r"\b(?:deepMerge|deepmerge|mergeDeep|recursiveMerge|"
                r"extendDeep|defaultsDeep)\s*\(",
                re.IGNORECASE,
            ),
            "A function commonly associated with recursive merging was observed.",
        ),
        (
            ServerSignalType.OBJECT_ASSIGNMENT,
            re.compile(
                r"\bObject\.assign\s*\("
            ),
            "The source uses Object.assign.",
        ),
        (
            ServerSignalType.PROPERTY_ENUMERATION,
            re.compile(
                r"\b(?:for\s*\([^)]*\bin\b|Object\.keys|"
                r"Object\.entries|Object\.getOwnPropertyNames)\b"
            ),
            "The source enumerates object properties.",
        ),
        (
            ServerSignalType.POTENTIAL_POLLUTION_SINK,
            re.compile(
                r"\b(?:setPrototypeOf|defineProperty|"
                r"defineProperties)\s*\("
            ),
            "The source calls an operation that can affect object properties "
            "or prototypes.",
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
                raise ServerSideAnalysisError(
                    f"{name} must be a positive integer."
                )

        self.max_source_length = max_source_length
        self.max_signals = max_signals
        self.max_sources = max_sources
        self.context_length = context_length

    def analyze(
        self,
        source: str,
        source_name: str = "inline",
    ) -> ServerSideAnalysisReport:
        if not isinstance(source, str):
            raise ServerSideAnalysisError(
                "source must be a string."
            )

        if not isinstance(source_name, str) or not source_name.strip():
            raise ServerSideAnalysisError(
                "source_name must be a non-empty string."
            )

        report = ServerSideAnalysisReport(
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

                line_number = self._line_number(
                    source,
                    match.start(),
                )

                report.sources.append(
                    ServerSourceObservation(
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

                line_number = self._line_number(
                    source,
                    match.start(),
                )

                line = (
                    lines[line_number - 1]
                    if 0 < line_number <= len(lines)
                    else ""
                )

                report.signals.append(
                    ServerSignal(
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
                "Input-source and operation indicators coexist in this source. "
                "Static co-occurrence does not establish data flow."
            )

        if any(
            signal.signal_type
            in {
                ServerSignalType.OBJECT_MERGE,
                ServerSignalType.RECURSIVE_MERGE,
                ServerSignalType.OBJECT_ASSIGNMENT,
            }
            for signal in report.signals
        ):
            report.warnings.append(
                "Inspect the merge implementation, recursive behavior, "
                "property filtering, and handling of inherited properties."
            )

        if any(
            signal.signal_type
            == ServerSignalType.POTENTIAL_POLLUTION_SINK
            for signal in report.signals
        ):
            report.warnings.append(
                "A prototype or property-definition operation was observed. "
                "Determine whether attacker-controlled keys can influence it."
            )

        if not report.sources:
            report.warnings.append(
                "No configured server-side input source was identified. "
                "This does not prove that untrusted input cannot reach the code."
            )

        return report

    def analyze_many(
        self,
        sources: list[tuple[str, str]],
    ) -> list[ServerSideAnalysisReport]:
        if not isinstance(sources, list):
            raise ServerSideAnalysisError(
                "sources must be a list of (source_name, source_text) tuples."
            )

        reports = []

        for index, item in enumerate(sources):
            if not isinstance(item, tuple) or len(item) != 2:
                raise ServerSideAnalysisError(
                    f"Source entry at index {index} must be a two-item tuple."
                )

            source_name, source_text = item

            reports.append(
                self.analyze(
                    source=source_text,
                    source_name=source_name,
                )
            )

        return reports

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

        if start > 0:
            excerpt = "..." + excerpt

        if end < len(normalized):
            excerpt += "..."

        return excerpt