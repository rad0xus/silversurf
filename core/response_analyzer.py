"""
Silversurf - HTTP Response Analyzer

Extracts structured observations from HTTP responses.

Responsibilities:
- Identify response characteristics.
- Extract titles, server information and content types.
- Detect authentication and redirect signals.
- Identify common response markers.
- Generate normalized response fingerprints.
- Support baseline comparisons.
- Avoid treating individual indicators as vulnerability proof.

This module performs analysis only. It does not send requests.
"""

from __future__ import annotations

import hashlib
import html
import re

from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Any

from core.http_client import HttpResponse


class ResponseAnalysisError(RuntimeError):
    """Raised when response analysis cannot be completed."""


@dataclass(frozen=True)
class ResponseObservation:
    """Structured observations extracted from an HTTP response."""

    status_code: int
    reason: str
    url: str

    content_type: str | None
    content_length: int
    declared_content_length: str | None

    server: str | None
    powered_by: str | None

    title: str | None
    redirect_location: str | None

    set_cookie_headers: tuple[str, ...]

    authentication_challenge: str | None

    body_fingerprint: str
    normalized_fingerprint: str

    body_truncated: bool

    elapsed_seconds: float

    markers: tuple[str, ...] = ()

    warnings: tuple[str, ...] = ()


@dataclass(frozen=True)
class ResponseComparison:
    """Differences between a baseline and another response."""

    status_changed: bool
    content_type_changed: bool
    body_length_difference: int
    body_fingerprint_changed: bool
    normalized_fingerprint_changed: bool
    redirect_changed: bool
    title_changed: bool

    baseline_status: int
    candidate_status: int

    baseline_length: int
    candidate_length: int

    observations: tuple[str, ...] = ()


class _TitleParser(HTMLParser):
    """Extract the HTML document title without executing content."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.inside_title = False
        self.parts: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() == "title":
            self.inside_title = True

    def handle_endtag(self, tag):
        if tag.lower() == "title":
            self.inside_title = False

    def handle_data(self, data):
        if self.inside_title:
            self.parts.append(data)

    def get_title(self) -> str | None:
        value = " ".join(self.parts)
        value = re.sub(r"\s+", " ", value).strip()

        return value or None


class ResponseAnalyzer:
    """
    Analyze HTTP responses and compare them against baselines.

    Example:

        analyzer = ResponseAnalyzer()

        observation = analyzer.analyze(response)

        print(observation.status_code)
        print(observation.title)
        print(observation.markers)

        comparison = analyzer.compare(
            baseline,
            candidate,
        )
    """

    DEFAULT_MARKERS = {
        "login": (
            "login",
            "log in",
            "sign in",
            "signin",
        ),
        "authentication_failure": (
            "invalid password",
            "incorrect password",
            "invalid credentials",
            "authentication failed",
            "unauthorized",
        ),
        "authentication_required": (
            "authentication required",
            "please authenticate",
            "session expired",
        ),
        "access_denied": (
            "access denied",
            "permission denied",
            "forbidden",
        ),
        "success": (
            "successfully updated",
            "successfully saved",
            "operation successful",
        ),
        "not_found": (
            "page not found",
            "404 not found",
        ),
        "server_error": (
            "internal server error",
            "application error",
        ),
    }

    SENSITIVE_PATTERNS = (
        re.compile(
            r"(?i)(password|passwd|token|secret|api[_-]?key)"
            r"\s*[:=]\s*[^\s&\"']+"
        ),
        re.compile(
            r"(?i)(authorization:\s*bearer)\s+\S+"
        ),
        re.compile(
            r"(?i)(session(?:id)?|csrf(?:token)?)"
            r"\s*[:=]\s*[^\s&\"']+"
        ),
    )

    def __init__(
        self,
        custom_markers: dict[str, tuple[str, ...]] | None = None,
    ) -> None:

        self.markers = dict(self.DEFAULT_MARKERS)

        if custom_markers:
            for category, values in custom_markers.items():

                if not isinstance(category, str) or not category.strip():
                    raise ValueError("Marker category cannot be empty.")

                if not isinstance(values, (tuple, list)):
                    raise ValueError(
                        f"Markers for {category} must be a list or tuple."
                    )

                normalized = tuple(
                    value.casefold()
                    for value in values
                    if isinstance(value, str) and value.strip()
                )

                self.markers[category] = normalized

    # ---------------------------------------------------------
    # Response extraction
    # ---------------------------------------------------------

    @staticmethod
    def _extract_title(body: str) -> str | None:
        parser = _TitleParser()

        try:
            parser.feed(body)
            parser.close()

            return parser.get_title()

        except Exception:
            return None

    @staticmethod
    def _header(
        headers: dict[str, str],
        name: str,
    ) -> str | None:

        for key, value in headers.items():
            if key.casefold() == name.casefold():
                return value

        return None

    @classmethod
    def _find_markers(cls, body: str, markers) -> tuple[str, ...]:
        """
        Identify configured textual markers.

        A match means only that the text appeared in the response.
        It does not establish the underlying application state.
        """

        normalized_body = body.casefold()
        found = []

        for category, values in markers.items():

            if any(
                marker in normalized_body
                for marker in values
            ):
                found.append(category)

        return tuple(found)

    # ---------------------------------------------------------
    # Fingerprinting
    # ---------------------------------------------------------

    @classmethod
    def _normalize_body(cls, body: str) -> str:
        """
        Normalize obvious dynamic content for comparison.

        This is deliberately conservative. It does not remove
        arbitrary numbers, identifiers or application data.
        """

        normalized = html.unescape(body)

        normalized = re.sub(
            r"(?i)(csrf[_-]?token|authenticity[_-]?token)"
            r"([\"'\s:=]+)[^\"'\s<>]+",
            r"\1\2<REDACTED>",
            normalized,
        )

        normalized = re.sub(
            r"(?i)(nonce\s*=\s*[\"'])[^\"']+",
            r"\1<REDACTED>",
            normalized,
        )

        normalized = re.sub(
            r"(?i)(set-cookie:\s*[^=]+)=([^;]+)",
            r"\1=<REDACTED>",
            normalized,
        )

        normalized = re.sub(
            r"\s+",
            " ",
            normalized,
        ).strip()

        return normalized

    @staticmethod
    def _fingerprint(value: str) -> str:
        return hashlib.sha256(
            value.encode("utf-8", errors="replace")
        ).hexdigest()

    # ---------------------------------------------------------
    # Warnings
    # ---------------------------------------------------------

    @staticmethod
    def _generate_warnings(
        response: HttpResponse,
        headers: dict[str, str],
    ) -> tuple[str, ...]:

        warnings = []

        if response.truncated:
            warnings.append(
                "Response body was truncated; analysis may be incomplete."
            )

        if response.status_code >= 500:
            warnings.append(
                "Server returned an HTTP 5xx response."
            )

        if response.status_code in {401, 403}:
            warnings.append(
                "Response indicates an authentication or authorization boundary."
            )

        if response.status_code in {301, 302, 303, 307, 308}:
            warnings.append(
                "Response is a redirect; inspect the destination separately."
            )

        cache_control = headers.get("cache-control", "")

        if "public" in cache_control.casefold():
            warnings.append(
                "Cache-Control contains public; this alone does not prove caching."
            )

        return tuple(warnings)

    # ---------------------------------------------------------
    # Main analysis
    # ---------------------------------------------------------

    def analyze(
        self,
        response: HttpResponse,
    ) -> ResponseObservation:
        """Convert an HTTP response into structured observations."""

        if not isinstance(response, HttpResponse):
            raise ResponseAnalysisError(
                "Expected an HttpResponse instance."
            )

        headers = {
            key.casefold(): value
            for key, value in response.headers.items()
        }

        body = response.text

        content_type = self._header(
            response.headers,
            "Content-Type",
        )

        declared_length = self._header(
            response.headers,
            "Content-Length",
        )

        title = self._extract_title(body)

        raw_fingerprint = self._fingerprint(body)

        normalized_fingerprint = self._fingerprint(
            self._normalize_body(body)
        )

        markers = self._find_markers(
            body,
            self.markers,
        )

        return ResponseObservation(
            status_code=response.status_code,
            reason=response.reason,
            url=response.url,

            content_type=content_type,
            content_length=len(response.body),
            declared_content_length=declared_length,

            server=self._header(response.headers, "Server"),
            powered_by=self._header(
                response.headers,
                "X-Powered-By",
            ),

            title=title,
            redirect_location=self._header(
                response.headers,
                "Location",
            ),

            set_cookie_headers=tuple(
                value
                for key, value in response.headers.items()
                if key.casefold() == "set-cookie"
            ),

            authentication_challenge=self._header(
                response.headers,
                "WWW-Authenticate",
            ),

            body_fingerprint=raw_fingerprint,
            normalized_fingerprint=normalized_fingerprint,

            body_truncated=response.truncated,

            elapsed_seconds=response.elapsed_seconds,

            markers=markers,

            warnings=self._generate_warnings(
                response,
                headers,
            ),
        )

    # ---------------------------------------------------------
    # Baseline comparison
    # ---------------------------------------------------------

    @staticmethod
    def compare(
        baseline: ResponseObservation,
        candidate: ResponseObservation,
    ) -> ResponseComparison:
        """
        Compare two analyzed responses.

        Differences are observations, not vulnerability verdicts.
        """

        if not isinstance(baseline, ResponseObservation):
            raise ResponseAnalysisError(
                "Baseline must be a ResponseObservation."
            )

        if not isinstance(candidate, ResponseObservation):
            raise ResponseAnalysisError(
                "Candidate must be a ResponseObservation."
            )

        observations = []

        status_changed = (
            baseline.status_code != candidate.status_code
        )

        content_type_changed = (
            baseline.content_type != candidate.content_type
        )

        length_difference = (
            candidate.content_length - baseline.content_length
        )

        body_changed = (
            baseline.body_fingerprint
            != candidate.body_fingerprint
        )

        normalized_changed = (
            baseline.normalized_fingerprint
            != candidate.normalized_fingerprint
        )

        redirect_changed = (
            baseline.redirect_location
            != candidate.redirect_location
        )

        title_changed = baseline.title != candidate.title

        if status_changed:
            observations.append(
                "HTTP status code changed."
            )

        if content_type_changed:
            observations.append(
                "Content-Type changed."
            )

        if length_difference:
            observations.append(
                f"Response body length changed by {length_difference} bytes."
            )

        if body_changed:
            observations.append(
                "Raw response body fingerprint changed."
            )

        if normalized_changed:
            observations.append(
                "Normalized response fingerprint changed."
            )

        if redirect_changed:
            observations.append(
                "Redirect destination changed."
            )

        if title_changed:
            observations.append(
                "HTML document title changed."
            )

        if baseline.body_truncated or candidate.body_truncated:
            observations.append(
                "At least one response was truncated; comparison is incomplete."
            )

        if not observations:
            observations.append(
                "No tracked response differences were detected."
            )

        return ResponseComparison(
            status_changed=status_changed,
            content_type_changed=content_type_changed,
            body_length_difference=length_difference,
            body_fingerprint_changed=body_changed,
            normalized_fingerprint_changed=normalized_changed,
            redirect_changed=redirect_changed,
            title_changed=title_changed,

            baseline_status=baseline.status_code,
            candidate_status=candidate.status_code,

            baseline_length=baseline.content_length,
            candidate_length=candidate.content_length,

            observations=tuple(observations),
        )