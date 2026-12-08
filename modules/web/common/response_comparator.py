from __future__ import annotations

import hashlib
import re

from dataclasses import dataclass, field
from typing import Optional


class ResponseComparisonError(ValueError):
    """Raised when response comparison receives invalid input."""


@dataclass(frozen=True)
class ResponseSnapshot:
    status_code: int
    headers: dict[str, str]
    body: bytes
    url: str = ""
    elapsed_seconds: Optional[float] = None
    truncated: bool = False

    @classmethod
    def from_http_response(cls, response) -> "ResponseSnapshot":
        """
        Build a snapshot from the shared core HttpResponse object.

        The comparator does not issue requests or create an independent
        HTTP client.
        """
        required = ("status_code", "headers", "body")

        if not all(hasattr(response, name) for name in required):
            raise ResponseComparisonError(
                "Object does not satisfy the HttpResponse interface"
            )

        body = response.body

        if isinstance(body, str):
            body = body.encode("utf-8", errors="replace")

        if not isinstance(body, bytes):
            raise ResponseComparisonError(
                "Response body must be bytes or a string"
            )

        return cls(
            status_code=response.status_code,
            headers=dict(response.headers),
            body=body,
            url=getattr(response, "url", ""),
            elapsed_seconds=getattr(response, "elapsed_seconds", None),
            truncated=bool(getattr(response, "truncated", False)),
        )


@dataclass(frozen=True)
class ResponseDifference:
    category: str
    baseline_value: Optional[str]
    candidate_value: Optional[str]
    significant: bool
    description: str


@dataclass(frozen=True)
class ResponseComparison:
    baseline: ResponseSnapshot
    candidate: ResponseSnapshot
    differences: tuple[ResponseDifference, ...]
    baseline_body_hash: str
    candidate_body_hash: str
    body_similarity: Optional[float]
    body_changed: bool
    status_changed: bool
    headers_changed: bool
    truncated_comparison: bool
    warnings: tuple[str, ...] = field(default_factory=tuple)

    @property
    def has_differences(self) -> bool:
        return bool(self.differences)

    @property
    def significant_differences(self) -> tuple[ResponseDifference, ...]:
        return tuple(
            difference
            for difference in self.differences
            if difference.significant
        )

    def summary(self) -> dict[str, object]:
        return {
            "status_changed": self.status_changed,
            "headers_changed": self.headers_changed,
            "body_changed": self.body_changed,
            "body_similarity": self.body_similarity,
            "difference_count": len(self.differences),
            "significant_difference_count": len(
                self.significant_differences
            ),
            "truncated_comparison": self.truncated_comparison,
            "warnings": list(self.warnings),
        }


_IGNORED_HEADERS = frozenset({
    "date",
    "age",
    "connection",
    "keep-alive",
    "transfer-encoding",
    "content-length",
    "server-timing",
    "x-request-id",
    "x-correlation-id",
})

_SENSITIVE_HEADER_NAMES = frozenset({
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "api-key",
})


def _validate_snapshot(snapshot: ResponseSnapshot) -> None:
    if not isinstance(snapshot, ResponseSnapshot):
        raise ResponseComparisonError(
            "Expected a ResponseSnapshot instance"
        )

    if (
        not isinstance(snapshot.status_code, int)
        or isinstance(snapshot.status_code, bool)
        or not 100 <= snapshot.status_code <= 599
    ):
        raise ResponseComparisonError(
            "HTTP status code must be between 100 and 599"
        )

    if not isinstance(snapshot.headers, dict):
        raise ResponseComparisonError(
            "Response headers must be a dictionary"
        )

    if not isinstance(snapshot.body, bytes):
        raise ResponseComparisonError(
            "Response body must be bytes"
        )

    if not isinstance(snapshot.truncated, bool):
        raise ResponseComparisonError(
            "Truncated flag must be a boolean"
        )


def _normalize_headers(
    headers: dict[str, str],
) -> dict[str, str]:
    normalized: dict[str, str] = {}

    for name, value in headers.items():
        if not isinstance(name, str) or not isinstance(value, str):
            continue

        key = name.strip().lower()

        if not key or key in _IGNORED_HEADERS:
            continue

        normalized[key] = value.strip()

    return normalized


def _header_value_for_comparison(
    name: str,
    value: Optional[str],
) -> Optional[str]:
    if value is None:
        return None

    if name in _SENSITIVE_HEADER_NAMES:
        return "<present>" if value else "<empty>"

    return value


def _normalize_body(body: bytes) -> str:
    """
    Normalize common volatile response values.

    This is intentionally conservative. It does not remove arbitrary
    numbers, words, or application-specific content.
    """
    text = body.decode("utf-8", errors="replace")

    text = re.sub(
        r"(?i)(csrf|nonce|authenticity_token)([\"'\s:=]+)[a-z0-9._-]+",
        r"\1\2<NORMALIZED>",
        text,
    )

    text = re.sub(
        r"(?i)(set-cookie|cookie)(\s*:\s*)[^;\r\n]+",
        r"\1\2<NORMALIZED>",
        text,
    )

    text = re.sub(
        r"\s+",
        " ",
        text,
    )

    return text.strip()


def _similarity(first: str, second: str) -> float:
    """
    Calculate a bounded character-level similarity score.

    The score is a comparison aid, not a security confidence value.
    """
    if first == second:
        return 1.0

    if not first and not second:
        return 1.0

    if not first or not second:
        return 0.0

    # Avoid expensive quadratic comparison on unusually large responses.
    maximum_length = 100_000

    first = first[:maximum_length]
    second = second[:maximum_length]

    previous = list(range(len(second) + 1))

    for row_index, first_char in enumerate(first, start=1):
        current = [row_index]

        for column_index, second_char in enumerate(second, start=1):
            substitution_cost = 0 if first_char == second_char else 1

            current.append(
                min(
                    previous[column_index] + 1,
                    current[column_index - 1] + 1,
                    previous[column_index - 1] + substitution_cost,
                )
            )

        previous = current

    distance = previous[-1]
    denominator = max(len(first), len(second))

    return max(0.0, 1.0 - distance / denominator)


def _body_hash(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()


def compare_responses(
    baseline: ResponseSnapshot,
    candidate: ResponseSnapshot,
    include_body_similarity: bool = True,
) -> ResponseComparison:
    """
    Compare two HTTP response snapshots.

    Differences are observations only. A changed response does not
    establish that a vulnerability exists.
    """
    _validate_snapshot(baseline)
    _validate_snapshot(candidate)

    if not isinstance(include_body_similarity, bool):
        raise ResponseComparisonError(
            "include_body_similarity must be a boolean"
        )

    differences: list[ResponseDifference] = []
    warnings: list[str] = []

    if baseline.status_code != candidate.status_code:
        differences.append(
            ResponseDifference(
                category="status",
                baseline_value=str(baseline.status_code),
                candidate_value=str(candidate.status_code),
                significant=True,
                description="HTTP status code changed",
            )
        )

    baseline_headers = _normalize_headers(baseline.headers)
    candidate_headers = _normalize_headers(candidate.headers)

    all_header_names = sorted(
        set(baseline_headers) | set(candidate_headers)
    )

    for name in all_header_names:
        first = baseline_headers.get(name)
        second = candidate_headers.get(name)

        if first == second:
            continue

        differences.append(
            ResponseDifference(
                category="header",
                baseline_value=_header_value_for_comparison(name, first),
                candidate_value=_header_value_for_comparison(name, second),
                significant=name in {
                    "content-security-policy",
                    "access-control-allow-origin",
                    "access-control-allow-credentials",
                    "location",
                    "www-authenticate",
                    "x-frame-options",
                    "strict-transport-security",
                    "cache-control",
                },
                description=f"Response header changed: {name}",
            )
        )

    baseline_hash = _body_hash(baseline.body)
    candidate_hash = _body_hash(candidate.body)

    body_changed = baseline.body != candidate.body

    similarity: Optional[float] = None

    if include_body_similarity:
        baseline_normalized = _normalize_body(baseline.body)
        candidate_normalized = _normalize_body(candidate.body)

        similarity = _similarity(
            baseline_normalized,
            candidate_normalized,
        )

        if baseline_normalized != candidate_normalized:
            differences.append(
                ResponseDifference(
                    category="body",
                    baseline_value=baseline_hash,
                    candidate_value=candidate_hash,
                    significant=True,
                    description="Normalized response body changed",
                )
            )

    if baseline.truncated or candidate.truncated:
        warnings.append(
            "At least one response body was truncated; body comparison "
            "may be incomplete."
        )

    if (
        baseline.elapsed_seconds is not None
        and candidate.elapsed_seconds is not None
    ):
        if (
            baseline.elapsed_seconds < 0
            or candidate.elapsed_seconds < 0
        ):
            warnings.append(
                "A response contains an invalid negative elapsed time."
            )

    if baseline.url and candidate.url and baseline.url != candidate.url:
        differences.append(
            ResponseDifference(
                category="url",
                baseline_value=baseline.url,
                candidate_value=candidate.url,
                significant=True,
                description="Final response URL changed",
            )
        )

    return ResponseComparison(
        baseline=baseline,
        candidate=candidate,
        differences=tuple(differences),
        baseline_body_hash=baseline_hash,
        candidate_body_hash=candidate_hash,
        body_similarity=similarity,
        body_changed=body_changed,
        status_changed=baseline.status_code != candidate.status_code,
        headers_changed=baseline_headers != candidate_headers,
        truncated_comparison=baseline.truncated or candidate.truncated,
        warnings=tuple(warnings),
    )


def compare_http_responses(
    baseline_response,
    candidate_response,
    include_body_similarity: bool = True,
) -> ResponseComparison:
    """Compare two responses produced by the shared core HTTP client."""
    baseline = ResponseSnapshot.from_http_response(baseline_response)
    candidate = ResponseSnapshot.from_http_response(candidate_response)

    return compare_responses(
        baseline,
        candidate,
        include_body_similarity=include_body_similarity,
    )