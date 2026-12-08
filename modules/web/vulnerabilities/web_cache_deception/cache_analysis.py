from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Mapping, Optional


class CacheAnalysisError(Exception):
    """Raised when cache response analysis fails."""


class CacheStatus(str, Enum):
    HIT = "hit"
    MISS = "miss"
    BYPASS = "bypass"
    DYNAMIC = "dynamic"
    UNKNOWN = "unknown"


class CacheSignal(str, Enum):
    CACHE_HIT = "cache_hit"
    CACHE_MISS = "cache_miss"
    CACHE_BYPASS = "cache_bypass"
    CACHE_AGE = "cache_age"
    CACHEABLE_RESPONSE = "cacheable_response"
    NON_CACHEABLE_RESPONSE = "non_cacheable_response"
    MISSING_PRIVATE_DIRECTIVE = "missing_private_directive"
    AUTHENTICATED_RESPONSE = "authenticated_response"
    VARY_COOKIE = "vary_cookie"
    VARY_AUTHORIZATION = "vary_authorization"
    CACHE_STATUS_CONFLICT = "cache_status_conflict"
    RESPONSE_REUSE = "response_reuse"
    RESPONSE_DIFFERENCE = "response_difference"


@dataclass(frozen=True)
class CacheHeaderObservation:
    name: str
    value: str


@dataclass(frozen=True)
class CacheResponseObservation:
    url: str
    status_code: Optional[int]
    cache_status: CacheStatus
    age_seconds: Optional[int]
    cache_control: tuple[str, ...]
    vary: tuple[str, ...]
    response_fingerprint: Optional[str]
    content_length: Optional[int]
    authenticated_context: bool
    signals: tuple[CacheSignal, ...]
    warnings: tuple[str, ...] = ()


@dataclass
class CacheAnalysisReport:
    observations: list[CacheResponseObservation] = field(
        default_factory=list
    )
    warnings: list[str] = field(default_factory=list)

    @property
    def observation_count(self) -> int:
        return len(self.observations)

    @property
    def cache_hits(self) -> int:
        return sum(
            item.cache_status == CacheStatus.HIT
            for item in self.observations
        )

    @property
    def cache_misses(self) -> int:
        return sum(
            item.cache_status == CacheStatus.MISS
            for item in self.observations
        )

    def summary(self) -> dict[str, Any]:
        return {
            "observation_count": self.observation_count,
            "cache_hits": self.cache_hits,
            "cache_misses": self.cache_misses,
            "observations": [
                {
                    "url": item.url,
                    "status_code": item.status_code,
                    "cache_status": item.cache_status.value,
                    "age_seconds": item.age_seconds,
                    "cache_control": list(item.cache_control),
                    "vary": list(item.vary),
                    "response_fingerprint": item.response_fingerprint,
                    "content_length": item.content_length,
                    "authenticated_context": item.authenticated_context,
                    "signals": [
                        signal.value for signal in item.signals
                    ],
                    "warnings": list(item.warnings),
                }
                for item in self.observations
            ],
            "warnings": list(self.warnings),
        }


class CacheAnalysis:
    """
    Analyzes supplied HTTP response metadata for cache-related behavior.

    This class does not send requests, manipulate cache keys, or interact
    with a cache server.

    Cache headers are advisory evidence. A cache HIT, MISS, or positive
    Age value must be interpreted in the context of the actual caching
    infrastructure and correlated with controlled observations.
    """

    _CACHE_STATUS_HEADERS = (
        "x-cache",
        "x-cache-status",
        "cf-cache-status",
        "cdn-cache",
        "cdn-cache-status",
        "x-proxy-cache",
        "x-served-by",
    )

    _HIT_VALUES = {
        "hit",
        "cached",
        "tcp_hit",
        "refresh_hit",
        "stale",
    }

    _MISS_VALUES = {
        "miss",
        "tcp_miss",
        "refresh_miss",
        "expired",
    }

    _BYPASS_VALUES = {
        "bypass",
        "pass",
        "dynamic",
        "uncacheable",
        "none",
    }

    _CACHE_CONTROL_DIRECTIVES = {
        "public",
        "private",
        "no-cache",
        "no-store",
        "must-revalidate",
        "proxy-revalidate",
        "immutable",
        "must-understand",
        "no-transform",
        "s-maxage",
        "max-age",
        "stale-while-revalidate",
        "stale-if-error",
    }

    _MAX_HEADER_VALUE_LENGTH = 8192
    _MAX_CACHE_CONTROL_DIRECTIVES = 100

    def analyze_response(
        self,
        response: Any,
        authenticated_context: bool = False,
    ) -> CacheResponseObservation:
        """
        Analyze a supplied HttpResponse-like object.

        Expected attributes:
            url
            status_code
            headers
            body
        """
        if not isinstance(authenticated_context, bool):
            raise CacheAnalysisError(
                "authenticated_context must be a boolean."
            )

        url = getattr(response, "url", None)
        status_code = getattr(response, "status_code", None)
        headers = getattr(response, "headers", None)
        body = getattr(response, "body", None)

        if not isinstance(url, str) or not url:
            raise CacheAnalysisError(
                "Response must contain a non-empty URL."
            )

        if (
            isinstance(status_code, bool)
            or not isinstance(status_code, int)
            or not 100 <= status_code <= 599
        ):
            raise CacheAnalysisError(
                "Response must contain a valid HTTP status code."
            )

        if not isinstance(headers, Mapping):
            raise CacheAnalysisError(
                "Response headers must be a mapping."
            )

        normalized_headers = self._normalize_headers(headers)
        warnings: list[str] = []
        signals: list[CacheSignal] = []

        cache_control = self._parse_cache_control(
            normalized_headers.get("cache-control", "")
        )

        vary = self._parse_vary(
            normalized_headers.get("vary", "")
        )

        cache_status = self._classify_cache_status(
            normalized_headers,
            warnings,
        )

        age_seconds = self._parse_age(
            normalized_headers.get("age"),
            warnings,
        )

        content_length = self._get_content_length(
            body,
            normalized_headers,
            warnings,
        )

        fingerprint = self._get_fingerprint(response)

        if cache_status == CacheStatus.HIT:
            signals.append(CacheSignal.CACHE_HIT)

        elif cache_status == CacheStatus.MISS:
            signals.append(CacheSignal.CACHE_MISS)

        elif cache_status == CacheStatus.BYPASS:
            signals.append(CacheSignal.CACHE_BYPASS)

        if age_seconds is not None and age_seconds > 0:
            signals.append(CacheSignal.CACHE_AGE)

        if self._appears_cacheable(
            status_code,
            cache_control,
        ):
            signals.append(CacheSignal.CACHEABLE_RESPONSE)
        else:
            signals.append(CacheSignal.NON_CACHEABLE_RESPONSE)

        if (
            authenticated_context
            and "private" not in cache_control
            and "no-store" not in cache_control
        ):
            signals.append(
                CacheSignal.MISSING_PRIVATE_DIRECTIVE
            )

        if authenticated_context:
            signals.append(CacheSignal.AUTHENTICATED_RESPONSE)

        if "*" in vary:
            warnings.append(
                "Vary: * indicates that the response should not be reused "
                "without revalidation under HTTP caching semantics."
            )

        if "cookie" in vary:
            signals.append(CacheSignal.VARY_COOKIE)

        if "authorization" in vary:
            signals.append(CacheSignal.VARY_AUTHORIZATION)

        if "no-store" in cache_control:
            warnings.append(
                "Cache-Control includes no-store. Verify actual intermediary "
                "behavior rather than assuming all caches enforce it."
            )

        if "private" in cache_control:
            warnings.append(
                "Cache-Control includes private. Shared-cache behavior "
                "must be assessed against the actual infrastructure."
            )

        if age_seconds == 0:
            warnings.append(
                "Age is zero. This does not establish whether the response "
                "was generated by an origin or intermediary."
            )

        if fingerprint is None:
            warnings.append(
                "No response fingerprint was available. Body comparison "
                "cannot be performed from this observation."
            )

        return CacheResponseObservation(
            url=url,
            status_code=status_code,
            cache_status=cache_status,
            age_seconds=age_seconds,
            cache_control=tuple(cache_control),
            vary=tuple(vary),
            response_fingerprint=fingerprint,
            content_length=content_length,
            authenticated_context=authenticated_context,
            signals=tuple(signals),
            warnings=tuple(warnings),
        )

    def compare_responses(
        self,
        baseline: CacheResponseObservation,
        candidate: CacheResponseObservation,
    ) -> CacheAnalysisReport:
        """
        Compare two already collected response observations.

        The comparison does not establish that a shared cache served
        personalized content. It identifies changes that require
        contextual validation.
        """
        if not isinstance(baseline, CacheResponseObservation):
            raise CacheAnalysisError(
                "baseline must be a CacheResponseObservation."
            )

        if not isinstance(candidate, CacheResponseObservation):
            raise CacheAnalysisError(
                "candidate must be a CacheResponseObservation."
            )

        report = CacheAnalysisReport(
            observations=[baseline, candidate]
        )

        if baseline.cache_status == CacheStatus.MISS:
            report.warnings.append(
                "Baseline response was classified as a cache miss."
            )

        if candidate.cache_status == CacheStatus.HIT:
            report.warnings.append(
                "Candidate response was classified as a cache hit. "
                "Verify that the response was served by the intended "
                "shared cache."
            )

        if (
            baseline.response_fingerprint is not None
            and candidate.response_fingerprint is not None
        ):
            if (
                baseline.response_fingerprint
                == candidate.response_fingerprint
            ):
                report.warnings.append(
                    "The response fingerprints match. This alone does not "
                    "prove that a cache served the candidate response."
                )
            else:
                report.warnings.append(
                    "The response fingerprints differ. Determine whether "
                    "the difference is caused by dynamic content, "
                    "personalization, cache variation, or another factor."
                )

        if (
            baseline.cache_status == CacheStatus.MISS
            and candidate.cache_status == CacheStatus.HIT
        ):
            report.warnings.append(
                "A miss-to-hit transition was observed. Correlate it with "
                "the exact URL, cache key, response content, and request "
                "context before drawing conclusions."
            )

        if (
            baseline.authenticated_context
            != candidate.authenticated_context
        ):
            report.warnings.append(
                "The authentication contexts differ. This comparison "
                "cannot isolate cache behavior from authentication effects."
            )

        if baseline.url != candidate.url:
            report.warnings.append(
                "The URLs differ. Determine whether the cache treats them "
                "as equivalent before interpreting the comparison."
            )

        if baseline.vary != candidate.vary:
            report.warnings.append(
                "The Vary headers differ between observations."
            )

        return report

    def analyze_sequence(
        self,
        responses: list[Any],
        authenticated_contexts: Optional[list[bool]] = None,
    ) -> CacheAnalysisReport:
        """
        Analyze a bounded sequence of supplied responses.

        The caller is responsible for collecting responses through
        separately approved and controlled requests.
        """
        if not isinstance(responses, list):
            raise CacheAnalysisError(
                "responses must be a list."
            )

        if len(responses) > 100:
            raise CacheAnalysisError(
                "A maximum of 100 responses can be analyzed at once."
            )

        if authenticated_contexts is None:
            authenticated_contexts = [
                False for _ in responses
            ]

        if not isinstance(authenticated_contexts, list):
            raise CacheAnalysisError(
                "authenticated_contexts must be a list."
            )

        if len(authenticated_contexts) != len(responses):
            raise CacheAnalysisError(
                "authenticated_contexts must match the response count."
            )

        report = CacheAnalysisReport()

        for index, response in enumerate(responses):
            observation = self.analyze_response(
                response,
                authenticated_context=authenticated_contexts[index],
            )

            report.observations.append(observation)

        if len(report.observations) >= 2:
            for previous, current in zip(
                report.observations,
                report.observations[1:],
            ):
                if (
                    previous.response_fingerprint is not None
                    and current.response_fingerprint is not None
                    and previous.response_fingerprint
                    == current.response_fingerprint
                ):
                    report.warnings.append(
                        "Adjacent responses have matching fingerprints. "
                        "This is response reuse evidence only when "
                        "correlated with reliable cache-status observations."
                    )
                    break

        if not report.observations:
            report.warnings.append(
                "No responses were supplied for analysis."
            )

        return report

    def _normalize_headers(
        self,
        headers: Mapping[str, Any],
    ) -> dict[str, str]:
        normalized: dict[str, str] = {}

        for name, value in headers.items():
            if not isinstance(name, str):
                continue

            if not isinstance(value, (str, int, float)):
                continue

            text = str(value)

            if len(text) > self._MAX_HEADER_VALUE_LENGTH:
                text = text[:self._MAX_HEADER_VALUE_LENGTH]

            key = name.strip().lower()

            if not key:
                continue

            if key in normalized:
                normalized[key] = (
                    normalized[key] + ", " + text
                )
            else:
                normalized[key] = text

        return normalized

    def _classify_cache_status(
        self,
        headers: Mapping[str, str],
        warnings: list[str],
    ) -> CacheStatus:
        classifications: set[CacheStatus] = set()

        for header_name in self._CACHE_STATUS_HEADERS:
            value = headers.get(header_name)

            if value is None:
                continue

            tokens = self._extract_cache_tokens(value)

            for token in tokens:
                if token in self._HIT_VALUES:
                    classifications.add(CacheStatus.HIT)

                elif token in self._MISS_VALUES:
                    classifications.add(CacheStatus.MISS)

                elif token in self._BYPASS_VALUES:
                    classifications.add(CacheStatus.BYPASS)

        if len(classifications) > 1:
            warnings.append(
                "Cache-status headers contain conflicting classifications."
            )
            return CacheStatus.UNKNOWN

        if classifications:
            return next(iter(classifications))

        return CacheStatus.UNKNOWN

    @staticmethod
    def _extract_cache_tokens(value: str) -> set[str]:
        tokens = re.findall(
            r"[a-zA-Z_][a-zA-Z0-9_-]*",
            value.lower(),
        )

        return set(tokens)

    def _parse_cache_control(
        self,
        value: str,
    ) -> list[str]:
        if not value:
            return []

        directives = []
        seen = set()

        for raw_directive in value.split(","):
            directive = raw_directive.strip().lower()

            if not directive:
                continue

            name = directive.split("=", 1)[0].strip()

            if not name:
                continue

            if name not in self._CACHE_CONTROL_DIRECTIVES:
                continue

            if directive not in seen:
                directives.append(directive)
                seen.add(directive)

            if len(directives) >= self._MAX_CACHE_CONTROL_DIRECTIVES:
                break

        return directives

    @staticmethod
    def _parse_vary(value: str) -> list[str]:
        if not value:
            return []

        return list(dict.fromkeys(
            token.strip().lower()
            for token in value.split(",")
            if token.strip()
        ))

    @staticmethod
    def _parse_age(
        value: Optional[str],
        warnings: list[str],
    ) -> Optional[int]:
        if value is None:
            return None

        try:
            age = int(value.strip())
        except (ValueError, AttributeError):
            warnings.append(
                "The Age header is not a valid integer."
            )
            return None

        if age < 0:
            warnings.append(
                "The Age header contains a negative value."
            )
            return None

        return age

    @staticmethod
    def _get_content_length(
        body: Any,
        headers: Mapping[str, str],
        warnings: list[str],
    ) -> Optional[int]:
        if isinstance(body, bytes):
            return len(body)

        if isinstance(body, str):
            return len(body.encode("utf-8", errors="replace"))

        declared = headers.get("content-length")

        if declared is not None:
            try:
                length = int(declared.strip())
            except ValueError:
                warnings.append(
                    "Content-Length is not a valid integer."
                )
                return None

            if length >= 0:
                return length

        return None

    @staticmethod
    def _get_fingerprint(
        response: Any,
    ) -> Optional[str]:
        fingerprint = getattr(
            response,
            "normalized_fingerprint",
            None,
        )

        if not isinstance(fingerprint, str) or not fingerprint:
            fingerprint = getattr(
                response,
                "body_fingerprint",
                None,
            )

        if not isinstance(fingerprint, str) or not fingerprint:
            return None

        return fingerprint

    @staticmethod
    def _appears_cacheable(
        status_code: int,
        directives: list[str],
    ) -> bool:
        if "no-store" in directives:
            return False

        if status_code in {200, 203, 204, 206, 300, 301, 308, 404, 410}:
            return True

        if any(
            directive.startswith("max-age=")
            or directive.startswith("s-maxage=")
            for directive in directives
        ):
            return True

        return False