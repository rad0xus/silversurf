from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Iterable, Mapping, Optional
from urllib.parse import urlsplit


class SSRFDetectionError(Exception):
    """Raised when SSRF surface detection fails."""


class SSRFInputLocation(str, Enum):
    URL_QUERY = "url_query"
    FORM_FIELD = "form_field"
    JSON_BODY = "json_body"
    HTTP_HEADER = "http_header"
    COOKIE = "cookie"
    UNKNOWN = "unknown"


class SSRFIndicator(str, Enum):
    URL_PARAMETER_NAME = "url_parameter_name"
    URL_VALUE = "url_value"
    INTERNAL_ADDRESS_REFERENCE = "internal_address_reference"
    CALLBACK_REFERENCE = "callback_reference"
    RESOURCE_FETCH_REFERENCE = "resource_fetch_reference"
    REDIRECT_REFERENCE = "redirect_reference"


@dataclass(frozen=True)
class SSRFInputObservation:
    name: str
    location: SSRFInputLocation
    indicator: SSRFIndicator
    description: str
    value_is_url: bool = False
    value_present: bool = False
    confidence: str = "low"


@dataclass
class SSRFDetectionReport:
    source: str
    observations: list[SSRFInputObservation] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def observation_count(self) -> int:
        return len(self.observations)

    @property
    def has_url_inputs(self) -> bool:
        return any(
            item.value_is_url
            or item.indicator == SSRFIndicator.URL_PARAMETER_NAME
            for item in self.observations
        )

    def summary(self) -> dict:
        return {
            "source": self.source,
            "observation_count": self.observation_count,
            "has_url_inputs": self.has_url_inputs,
            "observations": [
                {
                    "name": item.name,
                    "location": item.location.value,
                    "indicator": item.indicator.value,
                    "description": item.description,
                    "value_is_url": item.value_is_url,
                    "value_present": item.value_present,
                    "confidence": item.confidence,
                }
                for item in self.observations
            ],
            "warnings": list(self.warnings),
        }


class SSRFDetector:
    """
    Passively identifies application inputs that may accept URLs or
    resource references.

    This detector does not submit requests, resolve hostnames, connect
    to supplied URLs, or determine whether the server performs a
    server-side request.

    URL-like input is an investigation lead, not proof of SSRF.
    """

    _DEFAULT_MAX_OBSERVATIONS = 500
    _DEFAULT_MAX_VALUE_LENGTH = 8192

    _URL_PARAMETER_NAMES = {
        "url",
        "uri",
        "link",
        "href",
        "src",
        "source",
        "target",
        "dest",
        "destination",
        "redirect",
        "redirect_url",
        "return",
        "return_url",
        "next",
        "callback",
        "callback_url",
        "webhook",
        "webhook_url",
        "endpoint",
        "host",
        "domain",
        "image",
        "image_url",
        "avatar",
        "feed",
        "feed_url",
        "proxy",
        "proxy_url",
        "fetch",
        "fetch_url",
        "resource",
        "resource_url",
        "download",
        "download_url",
        "import",
        "import_url",
    }

    _INTERNAL_ADDRESS_PATTERN = re.compile(
        r"(?i)(?:"
        r"\blocalhost\b|"
        r"\b127(?:\.\d{1,3}){3}\b|"
        r"\b10(?:\.\d{1,3}){3}\b|"
        r"\b192\.168(?:\.\d{1,3}){2}\b|"
        r"\b172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2}\b|"
        r"\b0\.0\.0\.0\b|"
        r"\[?::1\]?"
        r")"
    )

    _CALLBACK_PATTERN = re.compile(
        r"(?i)\b(?:callback|webhook|notify|notification|"
        r"pingback|trackback|oast|interactsh)\b"
    )

    _FETCH_PATTERN = re.compile(
        r"(?i)\b(?:fetch|import|download|retrieve|"
        r"preview|proxy|scrape|parse|render|load)\b"
    )

    _REDIRECT_PATTERN = re.compile(
        r"(?i)\b(?:redirect|return|continue|next|forward|"
        r"destination|dest|target)\b"
    )

    def __init__(
        self,
        max_observations: int = _DEFAULT_MAX_OBSERVATIONS,
        max_value_length: int = _DEFAULT_MAX_VALUE_LENGTH,
    ) -> None:
        if (
            isinstance(max_observations, bool)
            or not isinstance(max_observations, int)
            or max_observations <= 0
        ):
            raise SSRFDetectionError(
                "max_observations must be a positive integer."
            )

        if (
            isinstance(max_value_length, bool)
            or not isinstance(max_value_length, int)
            or max_value_length <= 0
        ):
            raise SSRFDetectionError(
                "max_value_length must be a positive integer."
            )

        self.max_observations = max_observations
        self.max_value_length = max_value_length

    def analyze_parameters(
        self,
        parameters: Iterable[Any],
        location: SSRFInputLocation = SSRFInputLocation.UNKNOWN,
        source: str = "parameters",
    ) -> SSRFDetectionReport:
        if isinstance(parameters, (str, bytes, Mapping)):
            raise SSRFDetectionError(
                "parameters must be an iterable of parameter observations."
            )

        if not isinstance(location, SSRFInputLocation):
            raise SSRFDetectionError(
                "location must be an SSRFInputLocation."
            )

        report = SSRFDetectionReport(source=source)

        try:
            iterator = iter(parameters)
        except TypeError as exc:
            raise SSRFDetectionError(
                "parameters must be iterable."
            ) from exc

        for parameter in iterator:
            if report.observation_count >= self.max_observations:
                report.warnings.append(
                    "The configured observation limit was reached."
                )
                break

            name, value = self._extract_parameter(parameter)

            self._inspect_input(
                report=report,
                name=name,
                value=value,
                location=location,
            )

        if not report.observations:
            report.warnings.append(
                "No configured URL-input indicators were identified. "
                "This does not prove that the application is not vulnerable to SSRF."
            )

        return report

    def analyze_mapping(
        self,
        values: Mapping[str, Any],
        location: SSRFInputLocation,
        source: str = "mapping",
    ) -> SSRFDetectionReport:
        if not isinstance(values, Mapping):
            raise SSRFDetectionError(
                "values must be a mapping."
            )

        if not isinstance(location, SSRFInputLocation):
            raise SSRFDetectionError(
                "location must be an SSRFInputLocation."
            )

        report = SSRFDetectionReport(source=source)

        for name, value in values.items():
            if report.observation_count >= self.max_observations:
                report.warnings.append(
                    "The configured observation limit was reached."
                )
                break

            self._inspect_input(
                report=report,
                name=name,
                value=value,
                location=location,
            )

        if not report.observations:
            report.warnings.append(
                "No configured URL-input indicators were identified."
            )

        return report

    def analyze_url(
        self,
        url: str,
    ) -> SSRFDetectionReport:
        if not isinstance(url, str) or not url.strip():
            raise SSRFDetectionError(
                "url must be a non-empty string."
            )

        if len(url) > self.max_value_length:
            raise SSRFDetectionError(
                "url exceeds the configured length limit."
            )

        try:
            parsed = urlsplit(url)
            _ = parsed.port
        except ValueError as exc:
            raise SSRFDetectionError(
                "url is malformed."
            ) from exc

        if parsed.scheme.lower() not in {"http", "https"}:
            raise SSRFDetectionError(
                "Only HTTP and HTTPS URLs are supported."
            )

        if (
            not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
        ):
            raise SSRFDetectionError(
                "URL must contain a hostname and must not contain credentials."
            )

        report = SSRFDetectionReport(source="url")

        report.observations.append(
            SSRFInputObservation(
                name="url",
                location=SSRFInputLocation.UNKNOWN,
                indicator=SSRFIndicator.URL_VALUE,
                description=(
                    "The supplied value is an absolute HTTP or HTTPS URL. "
                    "This does not establish that a server fetches it."
                ),
                value_is_url=True,
                value_present=True,
                confidence="low",
            )
        )

        hostname = parsed.hostname.lower()

        if self._INTERNAL_ADDRESS_PATTERN.search(hostname):
            report.observations.append(
                SSRFInputObservation(
                    name="url",
                    location=SSRFInputLocation.UNKNOWN,
                    indicator=SSRFIndicator.INTERNAL_ADDRESS_REFERENCE,
                    description=(
                        "The URL hostname contains a private, loopback, "
                        "or unspecified-address indicator."
                    ),
                    value_is_url=True,
                    value_present=True,
                    confidence="low",
                )
            )

        return report

    def _inspect_input(
        self,
        report: SSRFDetectionReport,
        name: Any,
        value: Any,
        location: SSRFInputLocation,
    ) -> None:
        if not isinstance(name, str) or not name.strip():
            return

        normalized_name = name.strip().lower()
        value_text = self._safe_value(value)

        if normalized_name in self._URL_PARAMETER_NAMES:
            self._add_observation(
                report,
                SSRFInputObservation(
                    name=name,
                    location=location,
                    indicator=SSRFIndicator.URL_PARAMETER_NAME,
                    description=(
                        "The input name commonly represents a URL, "
                        "resource reference, or destination."
                    ),
                    value_is_url=self._is_absolute_http_url(value_text),
                    value_present=value is not None,
                    confidence="low",
                ),
            )

        if value_text is None:
            return

        if self._is_absolute_http_url(value_text):
            self._add_observation(
                report,
                SSRFInputObservation(
                    name=name,
                    location=location,
                    indicator=SSRFIndicator.URL_VALUE,
                    description=(
                        "The supplied input value is an absolute HTTP or HTTPS URL."
                    ),
                    value_is_url=True,
                    value_present=True,
                    confidence="low",
                ),
            )

        if self._INTERNAL_ADDRESS_PATTERN.search(value_text):
            self._add_observation(
                report,
                SSRFInputObservation(
                    name=name,
                    location=location,
                    indicator=SSRFIndicator.INTERNAL_ADDRESS_REFERENCE,
                    description=(
                        "The input contains a private, loopback, or "
                        "unspecified-address indicator."
                    ),
                    value_is_url=self._is_absolute_http_url(value_text),
                    value_present=True,
                    confidence="low",
                ),
            )

        if self._CALLBACK_PATTERN.search(normalized_name):
            self._add_observation(
                report,
                SSRFInputObservation(
                    name=name,
                    location=location,
                    indicator=SSRFIndicator.CALLBACK_REFERENCE,
                    description=(
                        "The input name suggests callback, webhook, "
                        "or notification behavior."
                    ),
                    value_is_url=self._is_absolute_http_url(value_text),
                    value_present=True,
                    confidence="low",
                ),
            )

        if self._FETCH_PATTERN.search(normalized_name):
            self._add_observation(
                report,
                SSRFInputObservation(
                    name=name,
                    location=location,
                    indicator=SSRFIndicator.RESOURCE_FETCH_REFERENCE,
                    description=(
                        "The input name suggests resource retrieval, "
                        "import, preview, or proxy behavior."
                    ),
                    value_is_url=self._is_absolute_http_url(value_text),
                    value_present=True,
                    confidence="low",
                ),
            )

        if self._REDIRECT_PATTERN.search(normalized_name):
            self._add_observation(
                report,
                SSRFInputObservation(
                    name=name,
                    location=location,
                    indicator=SSRFIndicator.REDIRECT_REFERENCE,
                    description=(
                        "The input name suggests redirect or destination behavior. "
                        "This may be an open-redirect surface rather than SSRF."
                    ),
                    value_is_url=self._is_absolute_http_url(value_text),
                    value_present=True,
                    confidence="low",
                ),
            )

    def _add_observation(
        self,
        report: SSRFDetectionReport,
        observation: SSRFInputObservation,
    ) -> None:
        if report.observation_count >= self.max_observations:
            if (
                "The configured observation limit was reached."
                not in report.warnings
            ):
                report.warnings.append(
                    "The configured observation limit was reached."
                )
            return

        key = (
            observation.name,
            observation.location,
            observation.indicator,
        )

        if any(
            (
                item.name,
                item.location,
                item.indicator,
            ) == key
            for item in report.observations
        ):
            return

        report.observations.append(observation)

    def _extract_parameter(
        self,
        parameter: Any,
    ) -> tuple[Optional[str], Any]:
        if isinstance(parameter, Mapping):
            name = parameter.get("name")
            value = parameter.get("value")
            return name, value

        name = getattr(parameter, "name", None)
        value = getattr(parameter, "value", None)

        if name is None:
            name = getattr(parameter, "key", None)

        return name, value

    def _safe_value(self, value: Any) -> Optional[str]:
        if value is None:
            return None

        if isinstance(value, bool):
            return None

        if isinstance(value, (str, int, float)):
            text = str(value)
        else:
            return None

        if len(text) > self.max_value_length:
            return None

        return text

    @staticmethod
    def _is_absolute_http_url(value: Optional[str]) -> bool:
        if not value:
            return False

        try:
            parsed = urlsplit(value)
            _ = parsed.port
        except ValueError:
            return False

        return (
            parsed.scheme.lower() in {"http", "https"}
            and bool(parsed.hostname)
            and parsed.username is None
            and parsed.password is None
        )