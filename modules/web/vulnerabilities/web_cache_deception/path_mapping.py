from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional
from urllib.parse import unquote, urlsplit


class PathMappingError(Exception):
    """Raised when path mapping analysis fails."""


class PathMappingSignal(str, Enum):
    PATH_EXTENSION = "path_extension"
    SEMICOLON_DELIMITER = "semicolon_delimiter"
    ENCODED_SEPARATOR = "encoded_separator"
    ENCODED_DOT = "encoded_dot"
    REPEATED_SEPARATOR = "repeated_separator"
    PATH_PARAMETER = "path_parameter"
    TRAILING_SEGMENT = "trailing_segment"
    NORMALIZATION_DIFFERENCE = "normalization_difference"


@dataclass(frozen=True)
class PathMappingObservation:
    original_path: str
    analyzed_path: str
    signal: PathMappingSignal
    description: str


@dataclass
class PathMappingReport:
    original_path: str
    observations: list[PathMappingObservation] = field(
        default_factory=list
    )
    decoded_paths: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def signal_count(self) -> int:
        return len(self.observations)

    def summary(self) -> dict:
        return {
            "original_path": self.original_path,
            "signal_count": self.signal_count,
            "decoded_paths": list(self.decoded_paths),
            "observations": [
                {
                    "original_path": item.original_path,
                    "analyzed_path": item.analyzed_path,
                    "signal": item.signal.value,
                    "description": item.description,
                }
                for item in self.observations
            ],
            "warnings": list(self.warnings),
        }


class PathMappingAnalyzer:
    """
    Locally analyzes URL path syntax for possible differences between
    application routing and cache path interpretation.

    This analyzer does not send requests or determine how a particular
    proxy, CDN, framework, or origin server maps a path.

    A syntactic difference is only an investigation lead. Actual
    cache/application mapping differences require controlled,
    authorized observations.
    """

    _DEFAULT_MAX_PATH_LENGTH = 8192
    _DEFAULT_MAX_DECODE_PASSES = 5
    _DEFAULT_MAX_OBSERVATIONS = 100

    _STATIC_EXTENSION_PATTERN = re.compile(
        r"(?i)\.(?:"
        r"css|js|mjs|png|jpg|jpeg|gif|svg|ico|webp|"
        r"woff|woff2|ttf|eot|map|txt|pdf"
        r")$"
    )

    _ENCODED_SEPARATOR_PATTERN = re.compile(
        r"(?i)%2f|%5c"
    )

    _ENCODED_DOT_PATTERN = re.compile(
        r"(?i)%2e"
    )

    _REPEATED_SEPARATOR_PATTERN = re.compile(
        r"/{2,}|\\\\{2,}"
    )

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
            raise PathMappingError(
                "max_path_length must be a positive integer."
            )

        if (
            isinstance(max_decode_passes, bool)
            or not isinstance(max_decode_passes, int)
            or max_decode_passes < 0
        ):
            raise PathMappingError(
                "max_decode_passes must be a non-negative integer."
            )

        if (
            isinstance(max_observations, bool)
            or not isinstance(max_observations, int)
            or max_observations <= 0
        ):
            raise PathMappingError(
                "max_observations must be a positive integer."
            )

        self.max_path_length = max_path_length
        self.max_decode_passes = max_decode_passes
        self.max_observations = max_observations

    def analyze(self, path: str) -> PathMappingReport:
        if not isinstance(path, str) or not path:
            raise PathMappingError(
                "path must be a non-empty string."
            )

        if len(path) > self.max_path_length:
            raise PathMappingError(
                "path exceeds the configured length limit."
            )

        if any(ord(character) < 32 for character in path):
            raise PathMappingError(
                "path contains unsupported control characters."
            )

        if "://" in path:
            try:
                parsed = urlsplit(path)
            except ValueError as exc:
                raise PathMappingError(
                    "URL is malformed."
                ) from exc

            if parsed.scheme.lower() not in {"http", "https"}:
                raise PathMappingError(
                    "Only HTTP and HTTPS URLs are supported."
                )

            if not parsed.hostname:
                raise PathMappingError(
                    "URL must contain a hostname."
                )

            if parsed.username is not None or parsed.password is not None:
                raise PathMappingError(
                    "URL must not contain embedded credentials."
                )

            path = parsed.path or "/"

        elif not path.startswith("/"):
            raise PathMappingError(
                "path must be an absolute URL path."
            )

        report = PathMappingReport(original_path=path)

        self._inspect_original(path, report)
        self._inspect_decoding(path, report)

        if not report.observations:
            report.warnings.append(
                "No configured path-mapping indicators were identified. "
                "This does not establish that application and cache "
                "routing are equivalent."
            )

        report.warnings.append(
            "Path syntax alone cannot establish how the cache or "
            "application interprets the path."
        )

        return report

    def analyze_many(
        self,
        paths: list[str],
    ) -> list[PathMappingReport]:
        if not isinstance(paths, list):
            raise PathMappingError(
                "paths must be a list."
            )

        if len(paths) > 100:
            raise PathMappingError(
                "A maximum of 100 paths can be analyzed at once."
            )

        return [
            self.analyze(path)
            for path in paths
        ]

    def _inspect_original(
        self,
        path: str,
        report: PathMappingReport,
    ) -> None:
        if self._STATIC_EXTENSION_PATTERN.search(path):
            self._add_observation(
                report,
                path,
                PathMappingSignal.PATH_EXTENSION,
                "The path ends with a commonly used static-resource "
                "extension. This does not prove that the cache treats "
                "the resource as static.",
            )

        if ";" in path:
            self._add_observation(
                report,
                path,
                PathMappingSignal.SEMICOLON_DELIMITER,
                "The path contains a semicolon. Some frameworks use "
                "semicolon-delimited path parameters or matrix parameters.",
            )

        if self._ENCODED_SEPARATOR_PATTERN.search(path):
            self._add_observation(
                report,
                path,
                PathMappingSignal.ENCODED_SEPARATOR,
                "The path contains a percent-encoded slash or backslash. "
                "Components may normalize encoded separators differently.",
            )

        if self._ENCODED_DOT_PATTERN.search(path):
            self._add_observation(
                report,
                path,
                PathMappingSignal.ENCODED_DOT,
                "The path contains a percent-encoded dot. "
                "Determine whether normalization occurs before routing "
                "or cache-key construction.",
            )

        if self._REPEATED_SEPARATOR_PATTERN.search(path):
            self._add_observation(
                report,
                path,
                PathMappingSignal.REPEATED_SEPARATOR,
                "The path contains repeated separators. "
                "Different components may normalize them differently.",
            )

        segments = [
            segment
            for segment in path.split("/")
            if segment
        ]

        if any(";" in segment for segment in segments):
            self._add_observation(
                report,
                path,
                PathMappingSignal.PATH_PARAMETER,
                "A path segment contains a semicolon-delimited component. "
                "Inspect framework-specific path parameter handling.",
            )

        if len(segments) >= 2:
            last_segment = segments[-1]

            if "." in last_segment and not self._STATIC_EXTENSION_PATTERN.search(path):
                self._add_observation(
                    report,
                    path,
                    PathMappingSignal.TRAILING_SEGMENT,
                    "The final path segment contains a dot but does not "
                    "match the configured static-extension list.",
                )

    def _inspect_decoding(
        self,
        original_path: str,
        report: PathMappingReport,
    ) -> None:
        current = original_path

        for _ in range(self.max_decode_passes):
            decoded = unquote(current)

            if decoded == current:
                break

            if len(decoded) > self.max_path_length:
                report.warnings.append(
                    "Decoded path exceeded the configured length limit; "
                    "further decoding was stopped."
                )
                break

            report.decoded_paths.append(decoded)

            if decoded != original_path:
                self._add_observation(
                    report,
                    decoded,
                    PathMappingSignal.NORMALIZATION_DIFFERENCE,
                    "Percent-decoding changes the path representation. "
                    "The actual cache and application normalization "
                    "order must be verified separately.",
                )

            if (
                "/" in decoded
                and "/" not in current
                or "\\" in decoded
                and "\\" not in current
            ):
                self._add_observation(
                    report,
                    decoded,
                    PathMappingSignal.ENCODED_SEPARATOR,
                    "Decoding introduces a path separator that was not "
                    "present in the previous representation.",
                )

            if "." in decoded and "." not in current:
                self._add_observation(
                    report,
                    decoded,
                    PathMappingSignal.ENCODED_DOT,
                    "Decoding introduces a dot character that was not "
                    "present in the previous representation.",
                )

            current = decoded

    def _add_observation(
        self,
        report: PathMappingReport,
        analyzed_path: str,
        signal: PathMappingSignal,
        description: str,
    ) -> None:
        if report.signal_count >= self.max_observations:
            if "Observation limit reached." not in report.warnings:
                report.warnings.append(
                    "Observation limit reached."
                )
            return

        key = (signal, analyzed_path)

        if any(
            (item.signal, item.analyzed_path) == key
            for item in report.observations
        ):
            return

        report.observations.append(
            PathMappingObservation(
                original_path=report.original_path,
                analyzed_path=analyzed_path,
                signal=signal,
                description=description,
            )
        )