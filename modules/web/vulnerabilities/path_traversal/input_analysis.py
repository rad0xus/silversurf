from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Iterable, Optional
from urllib.parse import unquote


class PathInputAnalysisError(Exception):
    """Raised when path input analysis fails."""


class PathInputPattern(str, Enum):
    POSIX_ABSOLUTE = "posix_absolute"
    WINDOWS_ABSOLUTE = "windows_absolute"
    RELATIVE_PATH = "relative_path"
    PARENT_DIRECTORY = "parent_directory"
    ENCODED_SEPARATOR = "encoded_separator"
    ENCODED_DOT = "encoded_dot"
    FILE_EXTENSION = "file_extension"
    URL_REFERENCE = "url_reference"
    NULL_BYTE = "null_byte"


@dataclass(frozen=True)
class PathInputSignal:
    pattern: PathInputPattern
    description: str
    confidence: str = "low"


@dataclass(frozen=True)
class PathInputAnalysis:
    original_value: str
    decoded_value: str
    signals: tuple[PathInputSignal, ...] = ()
    decode_passes: int = 0

    @property
    def has_path_indicators(self) -> bool:
        return bool(self.signals)

    def summary(self) -> dict:
        return {
            "original_value": self.original_value,
            "decoded_value": self.decoded_value,
            "decode_passes": self.decode_passes,
            "has_path_indicators": self.has_path_indicators,
            "signals": [
                {
                    "pattern": signal.pattern.value,
                    "description": signal.description,
                    "confidence": signal.confidence,
                }
                for signal in self.signals
            ],
        }


@dataclass
class PathInputBatchAnalysis:
    analyzed_count: int = 0
    skipped_count: int = 0
    analyses: list[PathInputAnalysis] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def indicator_count(self) -> int:
        return sum(
            analysis.has_path_indicators
            for analysis in self.analyses
        )

    def summary(self) -> dict:
        return {
            "analyzed_count": self.analyzed_count,
            "skipped_count": self.skipped_count,
            "indicator_count": self.indicator_count,
            "analyses": [
                analysis.summary()
                for analysis in self.analyses
            ],
            "warnings": list(self.warnings),
        }


class PathTraversalInputAnalyzer:
    """
    Analyzes already-observed input values for path-related syntax.

    This class does not submit traversal payloads, read local files, or
    determine whether the application resolves paths safely. Its output
    is limited to syntactic indicators for later investigation.
    """

    _MAX_VALUE_LENGTH = 4096
    _MAX_DECODE_PASSES = 5

    _PARENT_DIRECTORY = re.compile(r"(?:^|[/\\])\.\.(?:[/\\]|$)")
    _POSIX_ABSOLUTE = re.compile(r"^/")
    _WINDOWS_ABSOLUTE = re.compile(r"^(?:[a-zA-Z]:[\\/]|\\\\)")
    _RELATIVE_PATH = re.compile(r"^(?:\./|\.\\)")
    _ENCODED_SEPARATOR = re.compile(r"%(?:2f|5c)", re.IGNORECASE)
    _ENCODED_DOT = re.compile(r"%2e", re.IGNORECASE)
    _FILE_EXTENSION = re.compile(
        r"\.(?:txt|log|pdf|docx?|xlsx?|csv|json|xml|ya?ml|"
        r"ini|conf|config|php|jsp|asp|aspx|html?)$",
        re.IGNORECASE,
    )
    _URL_REFERENCE = re.compile(r"^(?:https?|ftp|file)://", re.IGNORECASE)

    def __init__(
        self,
        max_value_length: int = _MAX_VALUE_LENGTH,
        max_decode_passes: int = _MAX_DECODE_PASSES,
    ) -> None:
        if (
            isinstance(max_value_length, bool)
            or not isinstance(max_value_length, int)
            or max_value_length <= 0
        ):
            raise PathInputAnalysisError(
                "max_value_length must be a positive integer."
            )

        if (
            isinstance(max_decode_passes, bool)
            or not isinstance(max_decode_passes, int)
            or max_decode_passes < 0
            or max_decode_passes > self._MAX_DECODE_PASSES
        ):
            raise PathInputAnalysisError(
                f"max_decode_passes must be between 0 and {self._MAX_DECODE_PASSES}."
            )

        self.max_value_length = max_value_length
        self.max_decode_passes = max_decode_passes

    def analyze(self, value: str) -> PathInputAnalysis:
        if not isinstance(value, str):
            raise PathInputAnalysisError(
                "Path input value must be a string."
            )

        if len(value) > self.max_value_length:
            raise PathInputAnalysisError(
                "Path input value exceeds the configured length limit."
            )

        decoded, passes = self._decode(value)
        signals = self._identify_patterns(value, decoded)

        return PathInputAnalysis(
            original_value=value,
            decoded_value=decoded,
            signals=tuple(signals),
            decode_passes=passes,
        )

    def analyze_many(
        self,
        values: Iterable[str],
    ) -> PathInputBatchAnalysis:
        if isinstance(values, (str, bytes)):
            raise PathInputAnalysisError(
                "values must be an iterable of strings, not a single string."
            )

        try:
            iterator = iter(values)
        except TypeError as exc:
            raise PathInputAnalysisError(
                "values must be iterable."
            ) from exc

        result = PathInputBatchAnalysis()

        for index, value in enumerate(iterator):
            try:
                analysis = self.analyze(value)
            except PathInputAnalysisError as exc:
                result.skipped_count += 1
                result.warnings.append(
                    f"Value at index {index} was skipped: {exc}"
                )
                continue

            result.analyzed_count += 1
            result.analyses.append(analysis)

        return result

    def _decode(self, value: str) -> tuple[str, int]:
        current = value
        passes = 0

        while passes < self.max_decode_passes:
            if "%" not in current:
                break

            try:
                decoded = unquote(current, errors="replace")
            except (UnicodeDecodeError, ValueError):
                break

            if decoded == current:
                break

            current = decoded
            passes += 1

        return current, passes

    def _identify_patterns(
        self,
        original: str,
        decoded: str,
    ) -> list[PathInputSignal]:
        signals: list[PathInputSignal] = []

        self._add_signal(
            signals,
            PathInputPattern.PARENT_DIRECTORY,
            "Input contains a parent-directory traversal component.",
            self._PARENT_DIRECTORY.search(decoded) is not None,
            "medium",
        )

        self._add_signal(
            signals,
            PathInputPattern.POSIX_ABSOLUTE,
            "Input begins with a POSIX path separator.",
            self._POSIX_ABSOLUTE.search(decoded) is not None,
            "low",
        )

        self._add_signal(
            signals,
            PathInputPattern.WINDOWS_ABSOLUTE,
            "Input resembles an absolute Windows path or UNC path.",
            self._WINDOWS_ABSOLUTE.search(decoded) is not None,
            "low",
        )

        self._add_signal(
            signals,
            PathInputPattern.RELATIVE_PATH,
            "Input begins with a relative path marker.",
            self._RELATIVE_PATH.search(decoded) is not None,
            "low",
        )

        self._add_signal(
            signals,
            PathInputPattern.ENCODED_SEPARATOR,
            "Input contains an encoded path separator.",
            self._ENCODED_SEPARATOR.search(original) is not None,
            "low",
        )

        self._add_signal(
            signals,
            PathInputPattern.ENCODED_DOT,
            "Input contains an encoded dot character.",
            self._ENCODED_DOT.search(original) is not None,
            "low",
        )

        self._add_signal(
            signals,
            PathInputPattern.FILE_EXTENSION,
            "Input ends with a recognized file extension.",
            self._FILE_EXTENSION.search(decoded) is not None,
            "low",
        )

        self._add_signal(
            signals,
            PathInputPattern.URL_REFERENCE,
            "Input resembles a URL or file URI.",
            self._URL_REFERENCE.search(decoded) is not None,
            "low",
        )

        self._add_signal(
            signals,
            PathInputPattern.NULL_BYTE,
            "Input contains a null byte.",
            "\x00" in decoded,
            "medium",
        )

        return signals

    @staticmethod
    def _add_signal(
        signals: list[PathInputSignal],
        pattern: PathInputPattern,
        description: str,
        matched: bool,
        confidence: str,
    ) -> None:
        if matched:
            signals.append(
                PathInputSignal(
                    pattern=pattern,
                    description=description,
                    confidence=confidence,
                )
            )