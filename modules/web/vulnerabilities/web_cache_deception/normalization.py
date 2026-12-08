from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional
from urllib.parse import unquote, urlsplit


class URLNormalizationError(Exception):
    """Raised when URL normalization analysis fails."""


class NormalizationSignal(str, Enum):
    PERCENT_ENCODING = "percent_encoding"
    DOUBLE_ENCODING = "double_encoding"
    ENCODED_SEPARATOR = "encoded_separator"
    ENCODED_DOT = "encoded_dot"
    BACKSLASH = "backslash"
    REPEATED_SEPARATOR = "repeated_separator"
    DOT_SEGMENT = "dot_segment"
    SEMICOLON = "semicolon"
    CASE_DIFFERENCE = "case_difference"
    TRAILING_SLASH = "trailing_slash"
    NORMALIZATION_DIFFERENCE = "normalization_difference"


@dataclass(frozen=True)
class NormalizationObservation:
    original_path: str
    normalized_path: str
    signal: NormalizationSignal
    description: str


@dataclass
class URLNormalizationReport:
    original_path: str
    decoded_paths: list[str] = field(default_factory=list)
    observations: list[NormalizationObservation] = field(
        default_factory=list
    )
    warnings: list[str] = field(default_factory=list)

    @property
    def signal_count(self) -> int:
        return len(self.observations)

    def summary(self) -> dict:
        return {
            "original_path": self.original_path,
            "decoded_paths": list(self.decoded_paths),
            "signal_count": self.signal_count,
            "observations": [
                {
                    "original_path": item.original_path,
                    "normalized_path": item.normalized_path,
                    "signal": item.signal.value,
                    "description": item.description,
                }
                for item in self.observations
            ],
            "warnings": list(self.warnings),
        }


class URLNormalizationAnalyzer:
    """
    Locally analyzes URL path representations for normalization
    differences that may be relevant to cache and origin routing.

    No requests are sent and no server-side normalization behavior
    is inferred from local decoding alone.

    The report describes syntactic transformations, not confirmed
    cache-key discrepancies or security vulnerabilities.
    """

    _DEFAULT_MAX_PATH_LENGTH = 8192
    _DEFAULT_MAX_DECODE_PASSES = 5
    _DEFAULT_MAX_OBSERVATIONS = 100

    _PERCENT_PATTERN = re.compile(r"%[0-9a-fA-F]{2}")
    _ENCODED_SEPARATOR_PATTERN = re.compile(r"(?i)%2f|%5c")
    _ENCODED_DOT_PATTERN = re.compile(r"(?i)%2e")
    _REPEATED_SEPARATOR_PATTERN = re.compile(r"/{2,}|\\{2,}")

    def __init__(
        self,
        max_path_length: int = _DEFAULT_MAX_PATH_LENGTH,
        max_decode_passes: int = _DEFAULT_MAX_DECODE_PASSES,
        max_observations: int = _DEFAULT_MAX_OBSERVATIONS,
    ) -> None:
        if (
            isinstance(max_path_length, bool)
            or not isinstance(max_path_length, int)
            or max_path_length <= 0
        ):
            raise URLNormalizationError(
                "max_path_length must be a positive integer."
            )

        if (
            isinstance(max_decode_passes, bool)
            or not isinstance(max_decode_passes, int)
            or max_decode_passes < 0
        ):
            raise URLNormalizationError(
                "max_decode_passes must be a non-negative integer."
            )

        if (
            isinstance(max_observations, bool)
            or not isinstance(max_observations, int)
            or max_observations <= 0
        ):
            raise URLNormalizationError(
                "max_observations must be a positive integer."
            )

        self.max_path_length = max_path_length
        self.max_decode_passes = max_decode_passes
        self.max_observations = max_observations

    def analyze(self, value: str) -> URLNormalizationReport:
        if not isinstance(value, str) or not value:
            raise URLNormalizationError(
                "value must be a non-empty string."
            )

        if len(value) > self.max_path_length:
            raise URLNormalizationError(
                "value exceeds the configured length limit."
            )

        if any(ord(character) < 32 for character in value):
            raise URLNormalizationError(
                "value contains unsupported control characters."
            )

        path = self._extract_path(value)

        report = URLNormalizationReport(
            original_path=path
        )

        self._inspect_original(path, report)
        self._decode_repeatedly(path, report)

        if not report.observations:
            report.warnings.append(
                "No configured normalization indicators were identified."
            )

        report.warnings.append(
            "Local normalization does not establish how a cache, proxy, "
            "framework, or origin server interprets the path."
        )

        return report

    def analyze_many(
        self,
        values: list[str],
    ) -> list[URLNormalizationReport]:
        if not isinstance(values, list):
            raise URLNormalizationError(
                "values must be a list."
            )

        if len(values) > 100:
            raise URLNormalizationError(
                "A maximum of 100 values can be analyzed at once."
            )

        return [
            self.analyze(value)
            for value in values
        ]

    def _extract_path(self, value: str) -> str:
        if "://" not in value:
            if not value.startswith("/"):
                raise URLNormalizationError(
                    "Input must be an absolute path or HTTP(S) URL."
                )
            return value

        try:
            parsed = urlsplit(value)
            _ = parsed.port
        except ValueError as exc:
            raise URLNormalizationError(
                "URL is malformed."
            ) from exc

        if parsed.scheme.lower() not in {"http", "https"}:
            raise URLNormalizationError(
                "Only HTTP and HTTPS URLs are supported."
            )

        if not parsed.hostname:
            raise URLNormalizationError(
                "URL must contain a hostname."
            )

        if parsed.username is not None or parsed.password is not None:
            raise URLNormalizationError(
                "URL must not contain embedded credentials."
            )

        return parsed.path or "/"

    def _inspect_original(
        self,
        path: str,
        report: URLNormalizationReport,
    ) -> None:
        if self._PERCENT_PATTERN.search(path):
            self._add_observation(
                report,
                path,
                NormalizationSignal.PERCENT_ENCODING,
                "The path contains percent-encoded characters.",
            )

        if self._ENCODED_SEPARATOR_PATTERN.search(path):
            self._add_observation(
                report,
                path,
                NormalizationSignal.ENCODED_SEPARATOR,
                "The path contains an encoded slash or backslash.",
            )

        if self._ENCODED_DOT_PATTERN.search(path):
            self._add_observation(
                report,
                path,
                NormalizationSignal.ENCODED_DOT,
                "The path contains an encoded dot character.",
            )

        if "\\" in path:
            self._add_observation(
                report,
                path,
                NormalizationSignal.BACKSLASH,
                "The path contains backslashes. Components may treat "
                "them as separators differently.",
            )

        if self._REPEATED_SEPARATOR_PATTERN.search(path):
            self._add_observation(
                report,
                path,
                NormalizationSignal.REPEATED_SEPARATOR,
                "The path contains repeated separators.",
            )

        if any(
            segment in {".", ".."}
            for segment in path.split("/")
        ):
            self._add_observation(
                report,
                path,
                NormalizationSignal.DOT_SEGMENT,
                "The path contains a dot or parent-directory segment.",
            )

        if ";" in path:
            self._add_observation(
                report,
                path,
                NormalizationSignal.SEMICOLON,
                "The path contains semicolon-delimited content.",
            )

        if path != path.lower():
            self._add_observation(
                report,
                path.lower(),
                NormalizationSignal.CASE_DIFFERENCE,
                "The path contains uppercase characters. "
                "Path case sensitivity depends on the server and routing layer.",
            )

        if path.endswith("/") and path != "/":
            self._add_observation(
                report,
                path.rstrip("/"),
                NormalizationSignal.TRAILING_SLASH,
                "The path has a trailing slash that may be treated "
                "differently by application and cache components.",
            )

    def _decode_repeatedly(
        self,
        original_path: str,
        report: URLNormalizationReport,
    ) -> None:
        current = original_path

        for _ in range(self.max_decode_passes):
            decoded = unquote(current)

            if decoded == current:
                break

            if len(decoded) > self.max_path_length:
                report.warnings.append(
                    "Decoded path exceeded the configured length limit. "
                    "Further decoding was stopped."
                )
                break

            report.decoded_paths.append(decoded)

            if decoded != original_path:
                self._add_observation(
                    report,
                    decoded,
                    NormalizationSignal.NORMALIZATION_DIFFERENCE,
                    "Percent-decoding changes the path representation. "
                    "The number and order of decoding operations on the "
                    "actual request path must be established separately.",
                )

            if (
                "/" in decoded
                and "/" not in current
            ) or (
                "\\" in decoded
                and "\\" not in current
            ):
                self._add_observation(
                    report,
                    decoded,
                    NormalizationSignal.ENCODED_SEPARATOR,
                    "Decoding introduces a path separator.",
                )

            if "." in decoded and "." not in current:
                self._add_observation(
                    report,
                    decoded,
                    NormalizationSignal.ENCODED_DOT,
                    "Decoding introduces a dot character.",
                )

            current = decoded

    def _add_observation(
        self,
        report: URLNormalizationReport,
        normalized_path: str,
        signal: NormalizationSignal,
        description: str,
    ) -> None:
        if report.signal_count >= self.max_observations:
            if "Observation limit reached." not in report.warnings:
                report.warnings.append(
                    "Observation limit reached."
                )
            return

        key = (signal, normalized_path)

        if any(
            (item.signal, item.normalized_path) == key
            for item in report.observations
        ):
            return

        report.observations.append(
            NormalizationObservation(
                original_path=report.original_path,
                normalized_path=normalized_path,
                signal=signal,
                description=description,
            )
        )