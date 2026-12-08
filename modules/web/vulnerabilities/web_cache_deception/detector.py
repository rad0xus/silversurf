from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Iterable, Optional
from urllib.parse import parse_qsl, urlsplit


class WebCacheDeceptionDetectionError(Exception):
    """Raised when web cache deception surface detection fails."""


class CacheDeceptionSignal(str, Enum):
    DYNAMIC_ENDPOINT = "dynamic_endpoint"
    SENSITIVE_PATH = "sensitive_path"
    STATIC_EXTENSION = "static_extension"
    PATH_DELIMITER = "path_delimiter"
    PATH_PARAMETER = "path_parameter"
    CACHE_HEADER = "cache_header"
    PERSONALIZED_CONTENT = "personalized_content"
    AUTHENTICATED_CONTEXT = "authenticated_context"


@dataclass(frozen=True)
class CacheDeceptionObservation:
    url: str
    signal: CacheDeceptionSignal
    description: str
    confidence: str = "low"


@dataclass
class CacheDeceptionDetectionReport:
    url: str
    observations: list[CacheDeceptionObservation] = field(
        default_factory=list
    )
    warnings: list[str] = field(default_factory=list)

    @property
    def observation_count(self) -> int:
        return len(self.observations)

    @property
    def candidate_indicators(self) -> list[CacheDeceptionSignal]:
        return list(dict.fromkeys(
            item.signal for item in self.observations
        ))

    def summary(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "observation_count": self.observation_count,
            "candidate_indicators": [
                item.value for item in self.candidate_indicators
            ],
            "observations": [
                {
                    "url": item.url,
                    "signal": item.signal.value,
                    "description": item.description,
                    "confidence": item.confidence,
                }
                for item in self.observations
            ],
            "warnings": list(self.warnings),
        }


class WebCacheDeceptionDetector:
    """
    Passively identifies URL and response characteristics that may
    warrant a web cache deception investigation.

    This detector does not send requests, manipulate cache keys,
    poison caches, or retrieve other users' content.

    A candidate requires further investigation. Static extensions,
    sensitive-looking paths, and cache headers are not proof of
    web cache deception.
    """

    _DEFAULT_MAX_URL_LENGTH = 8192
    _DEFAULT_MAX_OBSERVATIONS = 100

    _DYNAMIC_PATH_PATTERN = re.compile(
        r"(?i)(?:"
        r"/(?:account|profile|user|users|settings|dashboard|"
        r"api|graphql|inbox|messages|orders|billing|"
        r"preferences|session)(?:/|$)"
        r"|/(?:me|my)(?:/|$)"
        r")"
    )

    _SENSITIVE_PATH_PATTERN = re.compile(
        r"(?i)(?:"
        r"account|profile|dashboard|settings|preferences|"
        r"billing|payment|orders|inbox|messages|private|"
        r"personal|session|token|credential"
        r")"
    )

    _STATIC_EXTENSION_PATTERN = re.compile(
        r"(?i)\.(?:"
        r"css|js|mjs|png|jpg|jpeg|gif|svg|ico|webp|"
        r"woff|woff2|ttf|eot|map|txt|pdf"
        r")$"
    )

    _PATH_DELIMITER_PATTERN = re.compile(
        r"(?i)(?:"
        r";[^/]*$|"
        r"%2f|%5c|"
        r"\\"
        r")"
    )

    _CACHE_HEADER_NAMES = {
        "cache-control",
        "x-cache",
        "x-cache-status",
        "cf-cache-status",
        "age",
        "surrogate-control",
        "vary",
    }

    def __init__(
        self,
        max_url_length: int = _DEFAULT_MAX_URL_LENGTH,
        max_observations: int = _DEFAULT_MAX_OBSERVATIONS,
    ) -> None:
        if (
            isinstance(max_url_length, bool)
            or not isinstance(max_url_length, int)
            or max_url_length <= 0
        ):
            raise WebCacheDeceptionDetectionError(
                "max_url_length must be a positive integer."
            )

        if (
            isinstance(max_observations, bool)
            or not isinstance(max_observations, int)
            or max_observations <= 0
        ):
            raise WebCacheDeceptionDetectionError(
                "max_observations must be a positive integer."
            )

        self.max_url_length = max_url_length
        self.max_observations = max_observations

    def analyze_url(
        self,
        url: str,
    ) -> CacheDeceptionDetectionReport:
        self._validate_url(url)

        report = CacheDeceptionDetectionReport(url=url)

        try:
            parsed = urlsplit(url)
            _ = parsed.port
        except ValueError as exc:
            raise WebCacheDeceptionDetectionError(
                "URL is malformed."
            ) from exc

        path = parsed.path or "/"

        if self._DYNAMIC_PATH_PATTERN.search(path):
            self._add_observation(
                report,
                CacheDeceptionSignal.DYNAMIC_ENDPOINT,
                "The URL path resembles a dynamic application endpoint. "
                "Verify that the endpoint returns user-specific or "
                "otherwise sensitive content.",
            )

        if self._SENSITIVE_PATH_PATTERN.search(path):
            self._add_observation(
                report,
                CacheDeceptionSignal.SENSITIVE_PATH,
                "The URL path contains terminology commonly associated "
                "with account or personal functionality.",
            )

        if self._STATIC_EXTENSION_PATTERN.search(path):
            self._add_observation(
                report,
                CacheDeceptionSignal.STATIC_EXTENSION,
                "The URL path ends with an extension commonly treated "
                "as a static-resource extension by some cache rules.",
            )

        if self._PATH_DELIMITER_PATTERN.search(path):
            self._add_observation(
                report,
                CacheDeceptionSignal.PATH_DELIMITER,
                "The URL path contains a delimiter or encoded separator "
                "that may be interpreted differently by application "
                "and cache components.",
            )

        if parsed.query:
            try:
                parameters = parse_qsl(
                    parsed.query,
                    keep_blank_values=True,
                    max_num_fields=200,
                )
            except ValueError:
                report.warnings.append(
                    "The query string exceeds the parameter parsing limit."
                )
            else:
                if parameters:
                    self._add_observation(
                        report,
                        CacheDeceptionSignal.PATH_PARAMETER,
                        "The URL contains query parameters. Determine "
                        "whether they affect application routing, content, "
                        "or cache-key construction.",
                    )

        if not report.observations:
            report.warnings.append(
                "No configured URL indicators were identified. "
                "This does not rule out web cache deception."
            )

        return report

    def analyze_response(
        self,
        url: str,
        headers: Any,
        body: Optional[str] = None,
        authenticated_context: bool = False,
    ) -> CacheDeceptionDetectionReport:
        self._validate_url(url)

        report = CacheDeceptionDetectionReport(url=url)

        if not isinstance(headers, dict):
            raise WebCacheDeceptionDetectionError(
                "headers must be a dictionary."
            )

        if not isinstance(authenticated_context, bool):
            raise WebCacheDeceptionDetectionError(
                "authenticated_context must be a boolean."
            )

        normalized_headers = {}

        for name, value in headers.items():
            if not isinstance(name, str):
                continue

            if isinstance(value, (str, int, float)):
                normalized_headers[name.lower()] = str(value)

        for name in self._CACHE_HEADER_NAMES:
            if name in normalized_headers:
                self._add_observation(
                    report,
                    CacheDeceptionSignal.CACHE_HEADER,
                    f"The response includes the {name} header. "
                    "Inspect its value and compare cache behavior across "
                    "controlled requests.",
                )

        if authenticated_context:
            self._add_observation(
                report,
                CacheDeceptionSignal.AUTHENTICATED_CONTEXT,
                "The response was obtained in an authenticated context. "
                "This does not establish that the response contains "
                "personalized data or is cacheable.",
            )

        if body is not None:
            if not isinstance(body, str):
                raise WebCacheDeceptionDetectionError(
                    "body must be a string or None."
                )

            if self._looks_personalized(body):
                self._add_observation(
                    report,
                    CacheDeceptionSignal.PERSONALIZED_CONTENT,
                    "The response body contains terminology or markup "
                    "that may indicate account-specific content. "
                    "Inspect the response manually without recording "
                    "unnecessary personal data.",
                )

        if not report.observations:
            report.warnings.append(
                "No configured response indicators were identified."
            )

        report.warnings.append(
            "Header presence and content heuristics do not establish "
            "that a shared cache stored or served the response."
        )

        return report

    def analyze_many(
        self,
        urls: Iterable[str],
    ) -> list[CacheDeceptionDetectionReport]:
        if isinstance(urls, (str, bytes, dict)):
            raise WebCacheDeceptionDetectionError(
                "urls must be an iterable of URL strings."
            )

        try:
            iterator = iter(urls)
        except TypeError as exc:
            raise WebCacheDeceptionDetectionError(
                "urls must be iterable."
            ) from exc

        reports = []

        for index, url in enumerate(iterator):
            reports.append(self.analyze_url(url))

        return reports

    def _add_observation(
        self,
        report: CacheDeceptionDetectionReport,
        signal: CacheDeceptionSignal,
        description: str,
    ) -> None:
        if report.observation_count >= self.max_observations:
            if "Observation limit reached." not in report.warnings:
                report.warnings.append("Observation limit reached.")
            return

        if any(
            item.signal == signal
            for item in report.observations
        ):
            return

        report.observations.append(
            CacheDeceptionObservation(
                url=report.url,
                signal=signal,
                description=description,
            )
        )

    def _validate_url(self, url: str) -> None:
        if not isinstance(url, str) or not url.strip():
            raise WebCacheDeceptionDetectionError(
                "url must be a non-empty string."
            )

        if len(url) > self.max_url_length:
            raise WebCacheDeceptionDetectionError(
                "URL exceeds the configured length limit."
            )

        if any(ord(character) < 32 for character in url):
            raise WebCacheDeceptionDetectionError(
                "URL contains unsupported control characters."
            )

        try:
            parsed = urlsplit(url)
            _ = parsed.port
        except ValueError as exc:
            raise WebCacheDeceptionDetectionError(
                "URL is malformed."
            ) from exc

        if parsed.scheme.lower() not in {"http", "https"}:
            raise WebCacheDeceptionDetectionError(
                "Only HTTP and HTTPS URLs are supported."
            )

        if (
            not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
        ):
            raise WebCacheDeceptionDetectionError(
                "URL must contain a hostname and must not contain credentials."
            )

    @staticmethod
    def _looks_personalized(body: str) -> bool:
        indicators = (
            re.compile(r"(?i)\bmy account\b"),
            re.compile(r"(?i)\baccount settings\b"),
            re.compile(r"(?i)\bpersonal details\b"),
            re.compile(r"(?i)\bprofile information\b"),
            re.compile(r"(?i)\bwelcome back\b"),
            re.compile(r"(?i)\bmy orders\b"),
            re.compile(r"(?i)\bmy messages\b"),
            re.compile(r"(?i)\buser profile\b"),
        )

        return any(pattern.search(body) for pattern in indicators)