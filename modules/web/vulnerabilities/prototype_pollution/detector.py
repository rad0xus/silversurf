from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class PrototypePollutionDetectionError(Exception):
    """Raised when prototype pollution surface detection fails."""


class PrototypePollutionSurface(str, Enum):
    CLIENT_SIDE = "client_side"
    SERVER_SIDE = "server_side"
    UNKNOWN = "unknown"


class PrototypePollutionIndicator(str, Enum):
    PROTOTYPE_PROPERTY = "prototype_property"
    CONSTRUCTOR_PROPERTY = "constructor_property"
    DYNAMIC_PROPERTY_ASSIGNMENT = "dynamic_property_assignment"
    RECURSIVE_MERGE = "recursive_merge"
    OBJECT_MERGE = "object_merge"
    QUERY_PARAMETER_SOURCE = "query_parameter_source"
    FRAGMENT_SOURCE = "fragment_source"
    POST_MESSAGE_SOURCE = "post_message_source"
    JSON_SOURCE = "json_source"
    UNKNOWN_SOURCE = "unknown_source"


@dataclass(frozen=True)
class PrototypePollutionObservation:
    indicator: PrototypePollutionIndicator
    surface: PrototypePollutionSurface
    line_number: Optional[int]
    matched_text: str
    description: str
    confidence: str = "low"


@dataclass
class PrototypePollutionDetectionReport:
    source_name: str
    surface: PrototypePollutionSurface
    observations: list[PrototypePollutionObservation] = field(
        default_factory=list
    )
    warnings: list[str] = field(default_factory=list)

    @property
    def observation_count(self) -> int:
        return len(self.observations)

    @property
    def has_prototype_indicators(self) -> bool:
        return bool(self.observations)

    def summary(self) -> dict:
        return {
            "source_name": self.source_name,
            "surface": self.surface.value,
            "observation_count": self.observation_count,
            "has_prototype_indicators": self.has_prototype_indicators,
            "observations": [
                {
                    "indicator": item.indicator.value,
                    "surface": item.surface.value,
                    "line_number": item.line_number,
                    "matched_text": item.matched_text,
                    "description": item.description,
                    "confidence": item.confidence,
                }
                for item in self.observations
            ],
            "warnings": list(self.warnings),
        }


class PrototypePollutionDetector:
    """
    Passively identifies prototype-pollution-related syntax in supplied
    JavaScript or source text.

    This detector does not execute JavaScript, modify prototypes, submit
    requests, or establish exploitability.

    A source, a potentially unsafe assignment, and an exploitable gadget
    are separate investigation requirements. A syntax match alone is
    not evidence of a vulnerability.
    """

    _DEFAULT_MAX_SOURCE_LENGTH = 2_000_000
    _DEFAULT_MAX_OBSERVATIONS = 500
    _DEFAULT_CONTEXT_LENGTH = 180

    _PATTERNS = (
        (
            PrototypePollutionIndicator.PROTOTYPE_PROPERTY,
            re.compile(r"""(?:["']__proto__["']|\.{1}__proto__)"""),
            "The source references the __proto__ property.",
            "low",
        ),
        (
            PrototypePollutionIndicator.CONSTRUCTOR_PROPERTY,
            re.compile(
                r"""(?:["']constructor["']|\.{1}constructor)\s*"""
                r"""(?:\[\s*["']prototype["']\s*\]|\.\s*prototype)"""
            ),
            "The source references constructor.prototype.",
            "low",
        ),
        (
            PrototypePollutionIndicator.DYNAMIC_PROPERTY_ASSIGNMENT,
            re.compile(
                r"""\[\s*(?:[a-zA-Z_$][\w$]*|[^]]+)\s*\]\s*="""
            ),
            "The source contains a computed property assignment.",
            "low",
        ),
        (
            PrototypePollutionIndicator.RECURSIVE_MERGE,
            re.compile(
                r"""\b(?:deepMerge|deepmerge|mergeDeep|recursiveMerge|"""
                r"""extendDeep|defaultsDeep)\s*\(""",
                re.IGNORECASE,
            ),
            "The source calls a function commonly associated with deep merging.",
            "low",
        ),
        (
            PrototypePollutionIndicator.OBJECT_MERGE,
            re.compile(
                r"""\b(?:Object\.assign|assign|merge|extend)\s*\("""
            ),
            "The source calls an object merge or assignment operation.",
            "low",
        ),
        (
            PrototypePollutionIndicator.QUERY_PARAMETER_SOURCE,
            re.compile(
                r"""\b(?:location\.search|URLSearchParams|"""
                r"""querySelector\s*\([^)]*\))\b"""
            ),
            "The source may read URL query parameters.",
            "low",
        ),
        (
            PrototypePollutionIndicator.FRAGMENT_SOURCE,
            re.compile(r"""\blocation\.hash\b"""),
            "The source may read the URL fragment.",
            "low",
        ),
        (
            PrototypePollutionIndicator.POST_MESSAGE_SOURCE,
            re.compile(r"""\baddEventListener\s*\(\s*["']message["']"""),
            "The source registers a message event handler.",
            "low",
        ),
        (
            PrototypePollutionIndicator.JSON_SOURCE,
            re.compile(
                r"""\bJSON\.parse\s*\("""
            ),
            "The source parses JSON data.",
            "low",
        ),
    )

    def __init__(
        self,
        max_source_length: int = _DEFAULT_MAX_SOURCE_LENGTH,
        max_observations: int = _DEFAULT_MAX_OBSERVATIONS,
        context_length: int = _DEFAULT_CONTEXT_LENGTH,
    ) -> None:
        limits = {
            "max_source_length": max_source_length,
            "max_observations": max_observations,
            "context_length": context_length,
        }

        for name, value in limits.items():
            if (
                isinstance(value, bool)
                or not isinstance(value, int)
                or value <= 0
            ):
                raise PrototypePollutionDetectionError(
                    f"{name} must be a positive integer."
                )

        self.max_source_length = max_source_length
        self.max_observations = max_observations
        self.context_length = context_length

    def analyze(
        self,
        source: str,
        source_name: str = "inline",
        surface: PrototypePollutionSurface = PrototypePollutionSurface.UNKNOWN,
    ) -> PrototypePollutionDetectionReport:
        if not isinstance(source, str):
            raise PrototypePollutionDetectionError(
                "source must be a string."
            )

        if not isinstance(source_name, str) or not source_name.strip():
            raise PrototypePollutionDetectionError(
                "source_name must be a non-empty string."
            )

        if not isinstance(surface, PrototypePollutionSurface):
            raise PrototypePollutionDetectionError(
                "surface must be a PrototypePollutionSurface."
            )

        report = PrototypePollutionDetectionReport(
            source_name=source_name,
            surface=surface,
        )

        if len(source) > self.max_source_length:
            report.warnings.append(
                "Source exceeds the configured length limit and was not analyzed."
            )
            return report

        lines = source.splitlines()
        observations: list[PrototypePollutionObservation] = []

        for indicator, pattern, description, confidence in self._PATTERNS:
            for match in pattern.finditer(source):
                if len(observations) >= self.max_observations:
                    report.warnings.append(
                        "The configured observation limit was reached."
                    )
                    report.observations = observations
                    return report

                line_number = source.count(
                    "\n",
                    0,
                    match.start(),
                ) + 1

                line = (
                    lines[line_number - 1]
                    if 0 < line_number <= len(lines)
                    else ""
                )

                matched_text = self._extract_context(
                    line,
                    match.group(0),
                )

                observations.append(
                    PrototypePollutionObservation(
                        indicator=indicator,
                        surface=surface,
                        line_number=line_number,
                        matched_text=matched_text,
                        description=description,
                        confidence=confidence,
                    )
                )

        report.observations = observations

        if not observations:
            report.warnings.append(
                "No configured prototype-pollution indicators were identified. "
                "This does not prove that the source is safe."
            )

        if any(
            item.indicator == PrototypePollutionIndicator.PROTOTYPE_PROPERTY
            for item in observations
        ):
            report.warnings.append(
                "A prototype-related property reference was observed. "
                "Determine whether untrusted input can influence the operation."
            )

        if any(
            item.indicator
            in {
                PrototypePollutionIndicator.RECURSIVE_MERGE,
                PrototypePollutionIndicator.OBJECT_MERGE,
            }
            for item in observations
        ):
            report.warnings.append(
                "A merge or assignment operation was observed. Inspect its "
                "implementation and input provenance before assessing risk."
            )

        return report

    def analyze_many(
        self,
        sources: list[tuple[str, str]],
        surface: PrototypePollutionSurface = PrototypePollutionSurface.UNKNOWN,
    ) -> list[PrototypePollutionDetectionReport]:
        if not isinstance(sources, list):
            raise PrototypePollutionDetectionError(
                "sources must be a list of (source_name, source_text) tuples."
            )

        reports = []

        for index, item in enumerate(sources):
            if (
                not isinstance(item, tuple)
                or len(item) != 2
            ):
                raise PrototypePollutionDetectionError(
                    f"Source entry at index {index} must be a two-item tuple."
                )

            source_name, source_text = item

            reports.append(
                self.analyze(
                    source=source_text,
                    source_name=source_name,
                    surface=surface,
                )
            )

        return reports

    def _extract_context(
        self,
        line: str,
        matched_text: str,
    ) -> str:
        """
        Return bounded source context without retaining an entire source file.
        """
        normalized = " ".join(line.strip().split())

        if len(normalized) <= self.context_length:
            return normalized

        position = normalized.find(matched_text)

        if position < 0:
            return normalized[: self.context_length]

        half = self.context_length // 2
        start = max(0, position - half)
        end = min(len(normalized), start + self.context_length)

        excerpt = normalized[start:end]

        if start > 0:
            excerpt = "..." + excerpt

        if end < len(normalized):
            excerpt += "..."

        return excerpt