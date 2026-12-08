from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Iterable, Optional
from urllib.parse import unquote, urlsplit


class PathTraversalDetectionError(Exception):
    """Raised when path traversal surface detection fails."""


class PathInputLocation(str, Enum):
    URL_PARAMETER = "url_parameter"
    FORM_FIELD = "form_field"
    JSON_FIELD = "json_field"
    HEADER = "header"
    UNKNOWN = "unknown"


class PathInputConfidence(str, Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


@dataclass(frozen=True)
class PathInputObservation:
    name: str
    location: PathInputLocation
    confidence: PathInputConfidence
    indicators: tuple[str, ...] = ()
    observed_value_present: bool = False
    source: Optional[str] = None


@dataclass
class PathTraversalDetectionReport:
    source_url: Optional[str] = None
    observations: list[PathInputObservation] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def candidate_count(self) -> int:
        return len(self.observations)

    def summary(self) -> dict:
        return {
            "source_url": self.source_url,
            "candidate_count": self.candidate_count,
            "observations": [
                {
                    "name": item.name,
                    "location": item.location.value,
                    "confidence": item.confidence.value,
                    "indicators": list(item.indicators),
                    "observed_value_present": item.observed_value_present,
                    "source": item.source,
                }
                for item in self.observations
            ],
            "warnings": list(self.warnings),
        }


class PathTraversalDetector:
    """
    Passively identifies application inputs that may accept file paths
    or resource names.

    This detector does not submit requests, inject traversal sequences,
    read files, or confirm path traversal vulnerabilities.
    """

    _HIGH_CONFIDENCE_NAMES = {
        "file",
        "filepath",
        "file_path",
        "filename",
        "file_name",
        "path",
        "document",
        "document_path",
        "download",
        "download_file",
        "upload",
        "attachment",
        "attachment_path",
        "template",
        "template_path",
        "include",
        "include_file",
        "page",
        "resource",
        "resource_path",
        "directory",
        "dir",
        "folder",
    }

    _MEDIUM_CONFIDENCE_TERMS = (
        "file",
        "path",
        "document",
        "download",
        "attachment",
        "template",
        "include",
        "directory",
        "folder",
        "resource",
        "image",
        "avatar",
        "export",
        "report",
        "archive",
        "backup",
    )

    _VALUE_INDICATORS = (
        re.compile(r"(?:^|[/\\])[^/\\]+[/\\][^/\\]+"),
        re.compile(r"\.(?:txt|log|pdf|docx?|xlsx?|csv|json|xml|ya?ml|"
                   r"ini|conf|config|php|jsp|asp|aspx|html?)$", re.IGNORECASE),
        re.compile(r"^(?:file|https?|ftp)://", re.IGNORECASE),
        re.compile(r"^[a-zA-Z]:[\\/]")
    )

    def __init__(
        self,
        max_observations: int = 500,
        max_name_length: int = 256,
        max_value_length: int = 4096,
    ) -> None:
        limits = {
            "max_observations": max_observations,
            "max_name_length": max_name_length,
            "max_value_length": max_value_length,
        }

        for name, value in limits.items():
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise PathTraversalDetectionError(
                    f"{name} must be a positive integer."
                )

        self.max_observations = max_observations
        self.max_name_length = max_name_length
        self.max_value_length = max_value_length

    def analyze(
        self,
        parameters: Optional[Iterable[Any]] = None,
        source_url: Optional[str] = None,
        headers: Optional[dict[str, Any]] = None,
    ) -> PathTraversalDetectionReport:
        report = PathTraversalDetectionReport(
            source_url=self._validate_source_url(source_url)
        )

        observations: dict[tuple[str, PathInputLocation], PathInputObservation] = {}

        if parameters is not None:
            try:
                iterator = iter(parameters)
            except TypeError as exc:
                raise PathTraversalDetectionError(
                    "parameters must be an iterable."
                ) from exc

            for index, parameter in enumerate(iterator):
                if index >= self.max_observations:
                    report.warnings.append(
                        "Parameter processing reached the configured limit."
                    )
                    break

                name, value, location, source = self._read_parameter(parameter)

                if name is None:
                    report.warnings.append(
                        f"Parameter at index {index} has no usable name."
                    )
                    continue

                observation = self._classify(
                    name=name,
                    value=value,
                    location=location,
                    source=source,
                )

                if observation is not None:
                    self._merge_observation(observations, observation)

        if headers is not None:
            if not isinstance(headers, dict):
                raise PathTraversalDetectionError(
                    "headers must be a dictionary."
                )

            for name, value in headers.items():
                if not isinstance(name, str):
                    continue

                observation = self._classify(
                    name=name,
                    value=value,
                    location=PathInputLocation.HEADER,
                    source="HTTP header",
                )

                if observation is not None:
                    self._merge_observation(observations, observation)

        report.observations = list(observations.values())[
            : self.max_observations
        ]

        return report

    def analyze_url(
        self,
        url: str,
    ) -> PathTraversalDetectionReport:
        if not isinstance(url, str) or not url:
            raise PathTraversalDetectionError(
                "url must be a non-empty string."
            )

        try:
            parsed = urlsplit(url)
        except ValueError as exc:
            raise PathTraversalDetectionError(
                f"Invalid URL: {exc}"
            ) from exc

        from urllib.parse import parse_qsl

        parameters = [
            {
                "name": name,
                "value": value,
                "location": PathInputLocation.URL_PARAMETER,
                "source": "URL query",
            }
            for name, value in parse_qsl(
                parsed.query,
                keep_blank_values=True,
                max_num_fields=self.max_observations,
            )
        ]

        return self.analyze(
            parameters=parameters,
            source_url=url,
        )

    def analyze_form_fields(
        self,
        fields: Iterable[Any],
        source_url: Optional[str] = None,
    ) -> PathTraversalDetectionReport:
        parameters = []

        for field_item in fields:
            name = self._get_attribute(field_item, "name")
            value = self._get_attribute(field_item, "value")

            parameters.append(
                {
                    "name": name,
                    "value": value,
                    "location": PathInputLocation.FORM_FIELD,
                    "source": "HTML form",
                }
            )

        return self.analyze(
            parameters=parameters,
            source_url=source_url,
        )

    def _classify(
        self,
        name: str,
        value: Any,
        location: PathInputLocation,
        source: Optional[str],
    ) -> Optional[PathInputObservation]:
        if not isinstance(name, str):
            return None

        normalized_name = self._normalize_name(name)

        if not normalized_name:
            return None

        if len(name) > self.max_name_length:
            return None

        indicators = []

        if normalized_name in self._HIGH_CONFIDENCE_NAMES:
            confidence = PathInputConfidence.HIGH
            indicators.append("Recognized file or path parameter name")
        elif any(
            term in normalized_name
            for term in self._MEDIUM_CONFIDENCE_TERMS
        ):
            confidence = PathInputConfidence.MEDIUM
            indicators.append("File or resource-related parameter name")
        else:
            confidence = PathInputConfidence.LOW

        value_present = value is not None and value != ""

        if value_present:
            value_text = self._safe_value_text(value)

            if value_text is not None:
                value_indicators = self._inspect_value(value_text)

                if value_indicators:
                    indicators.extend(value_indicators)

                    if confidence == PathInputConfidence.LOW:
                        confidence = PathInputConfidence.MEDIUM

        if not indicators:
            return None

        return PathInputObservation(
            name=name,
            location=location,
            confidence=confidence,
            indicators=tuple(dict.fromkeys(indicators)),
            observed_value_present=value_present,
            source=source,
        )

    def _inspect_value(self, value: str) -> tuple[str, ...]:
        if len(value) > self.max_value_length:
            return ()

        indicators = []

        decoded = value

        for _ in range(2):
            next_value = self._safe_unquote(decoded)

            if next_value == decoded:
                break

            decoded = next_value

        for pattern in self._VALUE_INDICATORS:
            if pattern.search(decoded):
                indicators.append(
                    "Value resembles a file path or resource reference"
                )
                break

        if decoded.startswith(("/", "\\")):
            indicators.append("Value begins with a path separator")

        return tuple(dict.fromkeys(indicators))

    @staticmethod
    def _safe_unquote(value: str) -> str:
        try:
            from urllib.parse import unquote

            return unquote(value, errors="replace")
        except (TypeError, ValueError):
            return value

    def _read_parameter(
        self,
        parameter: Any,
    ) -> tuple[
        Optional[str],
        Any,
        PathInputLocation,
        Optional[str],
    ]:
        if isinstance(parameter, dict):
            name = parameter.get("name")
            value = parameter.get("value")
            location = parameter.get("location", PathInputLocation.UNKNOWN)
            source = parameter.get("source")
        else:
            name = self._get_attribute(parameter, "name")
            value = self._get_attribute(parameter, "value")
            location = self._get_attribute(parameter, "location")
            source = self._get_attribute(parameter, "source")

        if isinstance(location, str):
            try:
                location = PathInputLocation(location)
            except ValueError:
                location = PathInputLocation.UNKNOWN

        if not isinstance(location, PathInputLocation):
            location = PathInputLocation.UNKNOWN

        if source is not None and not isinstance(source, str):
            source = None

        return name, value, location, source

    @staticmethod
    def _get_attribute(value: Any, name: str) -> Any:
        if isinstance(value, dict):
            return value.get(name)

        return getattr(value, name, None)

    @staticmethod
    def _normalize_name(name: str) -> str:
        return re.sub(
            r"[^a-z0-9]+",
            "_",
            name.strip().lower(),
        ).strip("_")

    def _safe_value_text(self, value: Any) -> Optional[str]:
        if isinstance(value, str):
            return value

        if isinstance(value, (int, float, bool)):
            return str(value)

        return None

    @staticmethod
    def _merge_observation(
        observations: dict[
            tuple[str, PathInputLocation],
            PathInputObservation,
        ],
        candidate: PathInputObservation,
    ) -> None:
        key = (candidate.name, candidate.location)
        existing = observations.get(key)

        if existing is None:
            observations[key] = candidate
            return

        confidence_order = {
            PathInputConfidence.HIGH: 0,
            PathInputConfidence.MEDIUM: 1,
            PathInputConfidence.LOW: 2,
        }

        confidence = (
            candidate.confidence
            if confidence_order[candidate.confidence]
            < confidence_order[existing.confidence]
            else existing.confidence
        )

        observations[key] = PathInputObservation(
            name=existing.name,
            location=existing.location,
            confidence=confidence,
            indicators=tuple(
                dict.fromkeys(existing.indicators + candidate.indicators)
            ),
            observed_value_present=(
                existing.observed_value_present
                or candidate.observed_value_present
            ),
            source=existing.source or candidate.source,
        )

    @staticmethod
    def _validate_source_url(source_url: Optional[str]) -> Optional[str]:
        if source_url is None:
            return None

        if not isinstance(source_url, str) or not source_url:
            raise PathTraversalDetectionError(
                "source_url must be a non-empty string or None."
            )

        try:
            parsed = urlsplit(source_url)
            _ = parsed.port
        except ValueError as exc:
            raise PathTraversalDetectionError(
                f"Invalid source URL: {exc}"
            ) from exc

        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            raise PathTraversalDetectionError(
                "source_url must be an absolute HTTP(S) URL."
            )

        if parsed.username is not None or parsed.password is not None:
            raise PathTraversalDetectionError(
                "source_url must not contain credentials."
            )

        return source_url