from __future__ import annotations

import math
import re

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional

from ...common.response_comparator import (
    ResponseComparison,
    compare_http_responses,
)


class AuthenticationResponseError(ValueError):
    """Raised when authentication response analysis fails."""


class AuthenticationDifferenceType(str, Enum):
    STATUS = "status"
    BODY_LENGTH = "body_length"
    BODY_CONTENT = "body_content"
    REDIRECT = "redirect"
    AUTHENTICATION_MARKER = "authentication_marker"
    TIMING = "timing"
    HEADER = "header"


class AuthenticationSignalStrength(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    INCONCLUSIVE = "inconclusive"


@dataclass(frozen=True)
class AuthenticationResponseDifference:
    difference_type: AuthenticationDifferenceType
    baseline_value: Optional[str]
    candidate_value: Optional[str]
    description: str
    strength: AuthenticationSignalStrength = (
        AuthenticationSignalStrength.LOW
    )

    def summary(self) -> dict[str, str]:
        return {
            "difference_type": self.difference_type.value,
            "baseline_value": self.baseline_value or "",
            "candidate_value": self.candidate_value or "",
            "description": self.description,
            "strength": self.strength.value,
        }


@dataclass(frozen=True)
class AuthenticationResponseObservation:
    status_code: int
    body_length: int
    normalized_fingerprint: str
    raw_fingerprint: str
    elapsed_seconds: Optional[float]
    redirect_location: Optional[str]
    authentication_markers: tuple[str, ...]
    warnings: tuple[str, ...] = ()

    def summary(self) -> dict[str, Any]:
        return {
            "status_code": self.status_code,
            "body_length": self.body_length,
            "normalized_fingerprint": self.normalized_fingerprint,
            "raw_fingerprint": self.raw_fingerprint,
            "elapsed_seconds": self.elapsed_seconds,
            "redirect_location": self.redirect_location,
            "authentication_markers": list(
                self.authentication_markers
            ),
            "warnings": list(self.warnings),
        }


@dataclass(frozen=True)
class AuthenticationResponseAnalysis:
    baseline: AuthenticationResponseObservation
    candidate: AuthenticationResponseObservation
    differences: tuple[AuthenticationResponseDifference, ...]
    comparison: ResponseComparison
    potentially_distinguishable: bool
    signal_strength: AuthenticationSignalStrength
    warnings: tuple[str, ...] = field(default_factory=tuple)

    @property
    def has_differences(self) -> bool:
        return bool(self.differences)

    @property
    def timing_difference(self) -> Optional[float]:
        first = self.baseline.elapsed_seconds
        second = self.candidate.elapsed_seconds

        if first is None or second is None:
            return None

        return second - first

    def summary(self) -> dict[str, Any]:
        return {
            "potentially_distinguishable": self.potentially_distinguishable,
            "signal_strength": self.signal_strength.value,
            "difference_count": len(self.differences),
            "differences": [
                difference.summary()
                for difference in self.differences
            ],
            "timing_difference_seconds": self.timing_difference,
            "comparison": self.comparison.summary(),
            "warnings": list(self.warnings),
        }


_AUTHENTICATION_MARKERS = {
    "login": re.compile(r"\b(?:login|log in|sign in|signin)\b", re.I),
    "invalid_credentials": re.compile(
        r"\b(?:invalid credentials|incorrect password|"
        r"wrong password|authentication failed)\b",
        re.I,
    ),
    "unknown_account": re.compile(
        r"\b(?:user not found|unknown user|"
        r"account does not exist|no account found)\b",
        re.I,
    ),
    "locked_account": re.compile(
        r"\b(?:account locked|account disabled|"
        r"too many attempts|temporarily blocked)\b",
        re.I,
    ),
    "password_reset": re.compile(
        r"\b(?:reset password|password reset|"
        r"forgot password|recovery link)\b",
        re.I,
    ),
    "mfa": re.compile(
        r"\b(?:verification code|authenticator|"
        r"two.factor|multi.factor|one.time password)\b",
        re.I,
    ),
    "authenticated": re.compile(
        r"\b(?:logout|log out|sign out|my account|dashboard)\b",
        re.I,
    ),
}


def _get_header(response: Any, name: str) -> Optional[str]:
    headers = getattr(response, "headers", None)

    if not isinstance(headers, dict):
        return None

    expected = name.casefold()

    for key, value in headers.items():
        if isinstance(key, str) and key.casefold() == expected:
            if isinstance(value, str):
                return value.strip()

    return None


def _get_body_text(response: Any) -> str:
    text = getattr(response, "text", None)

    if isinstance(text, str):
        return text

    body = getattr(response, "body", b"")

    if isinstance(body, bytes):
        return body.decode("utf-8", errors="replace")

    if isinstance(body, str):
        return body

    return ""


def _get_fingerprint(
    response: Any,
    normalized: bool,
) -> str:
    attribute = (
        "normalized_fingerprint"
        if normalized
        else "raw_fingerprint"
    )

    # The core analyzer is the authoritative source for fingerprints.
    # A deterministic fallback is used only when no observation exists.
    return str(getattr(response, attribute, "") or "")


def _extract_markers(text: str) -> tuple[str, ...]:
    markers = []

    for marker_name, pattern in _AUTHENTICATION_MARKERS.items():
        if pattern.search(text):
            markers.append(marker_name)

    return tuple(markers)


def _validate_elapsed(value: Any) -> Optional[float]:
    if value is None:
        return None

    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None

    numeric = float(value)

    if not math.isfinite(numeric) or numeric < 0:
        return None

    return numeric


def _observe(response: Any) -> AuthenticationResponseObservation:
    if not hasattr(response, "status_code"):
        raise AuthenticationResponseError(
            "Response is missing status_code"
        )

    status_code = getattr(response, "status_code")

    if (
        not isinstance(status_code, int)
        or isinstance(status_code, bool)
        or not 100 <= status_code <= 599
    ):
        raise AuthenticationResponseError(
            "Response contains an invalid HTTP status code"
        )

    body = getattr(response, "body", b"")

    if isinstance(body, str):
        body_length = len(body.encode("utf-8", errors="replace"))
    elif isinstance(body, bytes):
        body_length = len(body)
    else:
        raise AuthenticationResponseError(
            "Response body must be bytes or a string"
        )

    warnings: list[str] = []

    if bool(getattr(response, "truncated", False)):
        warnings.append(
            "Response body was truncated; content analysis may be incomplete"
        )

    redirect_location = _get_header(response, "Location")
    text = _get_body_text(response)

    return AuthenticationResponseObservation(
        status_code=status_code,
        body_length=body_length,
        normalized_fingerprint=_get_fingerprint(response, True),
        raw_fingerprint=_get_fingerprint(response, False),
        elapsed_seconds=_validate_elapsed(
            getattr(response, "elapsed_seconds", None)
        ),
        redirect_location=redirect_location,
        authentication_markers=_extract_markers(text),
        warnings=tuple(warnings),
    )


def _strength_from_count(
    count: int,
) -> AuthenticationSignalStrength:
    if count >= 3:
        return AuthenticationSignalStrength.HIGH

    if count == 2:
        return AuthenticationSignalStrength.MEDIUM

    if count == 1:
        return AuthenticationSignalStrength.LOW

    return AuthenticationSignalStrength.INCONCLUSIVE


class AuthenticationResponseAnalyzer:
    """
    Compare already-collected authentication responses.

    Intended for controlled, low-volume differential analysis, such as
    comparing responses from an authorized test account and a deliberately
    invalid identity.

    This class does not submit login requests, enumerate usernames, perform
    password guessing, or make HTTP requests.

    Timing differences are recorded as observations only. Reliable timing
    conclusions require multiple comparable samples and a stable baseline.
    """

    def analyze_pair(
        self,
        baseline_response: Any,
        candidate_response: Any,
        timing_threshold_seconds: float = 1.0,
    ) -> AuthenticationResponseAnalysis:
        if (
            isinstance(timing_threshold_seconds, bool)
            or not isinstance(timing_threshold_seconds, (int, float))
            or not math.isfinite(float(timing_threshold_seconds))
            or timing_threshold_seconds < 0
        ):
            raise AuthenticationResponseError(
                "timing_threshold_seconds must be a finite, non-negative number"
            )

        baseline = _observe(baseline_response)
        candidate = _observe(candidate_response)

        try:
            comparison = compare_http_responses(
                baseline_response,
                candidate_response,
            )
        except Exception as exc:
            raise AuthenticationResponseError(
                f"Unable to compare authentication responses: {exc}"
            ) from exc

        differences: list[AuthenticationResponseDifference] = []
        warnings = list(baseline.warnings + candidate.warnings)

        if baseline.status_code != candidate.status_code:
            differences.append(
                AuthenticationResponseDifference(
                    difference_type=AuthenticationDifferenceType.STATUS,
                    baseline_value=str(baseline.status_code),
                    candidate_value=str(candidate.status_code),
                    description="HTTP status code differs",
                    strength=AuthenticationSignalStrength.MEDIUM,
                )
            )

        if baseline.body_length != candidate.body_length:
            differences.append(
                AuthenticationResponseDifference(
                    difference_type=AuthenticationDifferenceType.BODY_LENGTH,
                    baseline_value=str(baseline.body_length),
                    candidate_value=str(candidate.body_length),
                    description="Response body lengths differ",
                    strength=AuthenticationSignalStrength.LOW,
                )
            )

        if (
            baseline.normalized_fingerprint
            and candidate.normalized_fingerprint
            and baseline.normalized_fingerprint
            != candidate.normalized_fingerprint
        ):
            differences.append(
                AuthenticationResponseDifference(
                    difference_type=AuthenticationDifferenceType.BODY_CONTENT,
                    baseline_value=baseline.normalized_fingerprint,
                    candidate_value=candidate.normalized_fingerprint,
                    description="Normalized response fingerprints differ",
                    strength=AuthenticationSignalStrength.MEDIUM,
                )
            )

        if baseline.redirect_location != candidate.redirect_location:
            differences.append(
                AuthenticationResponseDifference(
                    difference_type=AuthenticationDifferenceType.REDIRECT,
                    baseline_value=baseline.redirect_location,
                    candidate_value=candidate.redirect_location,
                    description="Redirect destinations differ",
                    strength=AuthenticationSignalStrength.MEDIUM,
                )
            )

        if (
            baseline.authentication_markers
            != candidate.authentication_markers
        ):
            differences.append(
                AuthenticationResponseDifference(
                    difference_type=(
                        AuthenticationDifferenceType.AUTHENTICATION_MARKER
                    ),
                    baseline_value=", ".join(
                        baseline.authentication_markers
                    ),
                    candidate_value=", ".join(
                        candidate.authentication_markers
                    ),
                    description=(
                        "Authentication-related textual markers differ"
                    ),
                    strength=AuthenticationSignalStrength.LOW,
                )
            )

        timing_difference = None

        if (
            baseline.elapsed_seconds is not None
            and candidate.elapsed_seconds is not None
        ):
            timing_difference = abs(
                candidate.elapsed_seconds - baseline.elapsed_seconds
            )

            if timing_difference >= timing_threshold_seconds:
                differences.append(
                    AuthenticationResponseDifference(
                        difference_type=AuthenticationDifferenceType.TIMING,
                        baseline_value=f"{baseline.elapsed_seconds:.6f}",
                        candidate_value=f"{candidate.elapsed_seconds:.6f}",
                        description=(
                            "Observed response times differ beyond the "
                            "configured threshold; repeated samples are "
                            "required before drawing conclusions"
                        ),
                        strength=AuthenticationSignalStrength.LOW,
                    )
                )

        if baseline_response is candidate_response:
            warnings.append(
                "Baseline and candidate refer to the same response object"
            )

        if baseline_response.url != candidate_response.url:
            warnings.append(
                "Response URLs differ; confirm both samples represent "
                "comparable authentication operations"
            )

        if baseline.warnings or candidate.warnings:
            warnings.append(
                "Incomplete response data reduces comparison reliability"
            )

        meaningful_differences = [
            difference
            for difference in differences
            if difference.difference_type
            != AuthenticationDifferenceType.TIMING
        ]

        signal_strength = _strength_from_count(
            len(meaningful_differences)
        )

        if (
            baseline.normalized_fingerprint
            and candidate.normalized_fingerprint
            and baseline.normalized_fingerprint
            == candidate.normalized_fingerprint
            and baseline.status_code == candidate.status_code
            and baseline.redirect_location == candidate.redirect_location
        ):
            potentially_distinguishable = False
        else:
            potentially_distinguishable = bool(meaningful_differences)

        if not potentially_distinguishable:
            signal_strength = AuthenticationSignalStrength.INCONCLUSIVE

        if timing_difference is not None and not meaningful_differences:
            warnings.append(
                "Timing is the only observed difference; do not treat it "
                "as reliable account-enumeration evidence without repeated "
                "baseline and candidate samples"
            )

        return AuthenticationResponseAnalysis(
            baseline=baseline,
            candidate=candidate,
            differences=tuple(differences),
            comparison=comparison,
            potentially_distinguishable=potentially_distinguishable,
            signal_strength=signal_strength,
            warnings=tuple(dict.fromkeys(warnings)),
        )

    def analyze_samples(
        self,
        baseline_responses: tuple[Any, ...] | list[Any],
        candidate_responses: tuple[Any, ...] | list[Any],
        timing_threshold_seconds: float = 1.0,
    ) -> AuthenticationResponseAnalysis:
        """
        Compare representative samples from two already-collected groups.

        The method requires at least one response in each group. It does
        not calculate statistical timing significance; use repeated
        observations and inspect their distribution separately.
        """
        if not isinstance(baseline_responses, (tuple, list)):
            raise AuthenticationResponseError(
                "baseline_responses must be a tuple or list"
            )

        if not isinstance(candidate_responses, (tuple, list)):
            raise AuthenticationResponseError(
                "candidate_responses must be a tuple or list"
            )

        if not baseline_responses or not candidate_responses:
            raise AuthenticationResponseError(
                "Both sample groups must contain at least one response"
            )

        baseline_observations = tuple(
            _observe(response)
            for response in baseline_responses
        )
        candidate_observations = tuple(
            _observe(response)
            for response in candidate_responses
        )

        # Select the median-length response from each group as a
        # representative comparison. Timing remains advisory only.
        baseline_index = sorted(
            range(len(baseline_observations)),
            key=lambda index: baseline_observations[index].body_length,
        )[len(baseline_observations) // 2]

        candidate_index = sorted(
            range(len(candidate_observations)),
            key=lambda index: candidate_observations[index].body_length,
        )[len(candidate_observations) // 2]

        result = self.analyze_pair(
            baseline_responses[baseline_index],
            candidate_responses[candidate_index],
            timing_threshold_seconds=timing_threshold_seconds,
        )

        sample_warnings = list(result.warnings)

        if len(baseline_responses) < 3 or len(candidate_responses) < 3:
            sample_warnings.append(
                "Fewer than three responses were supplied in at least "
                "one group; sample consistency is difficult to assess"
            )

        baseline_statuses = {
            observation.status_code
            for observation in baseline_observations
        }
        candidate_statuses = {
            observation.status_code
            for observation in candidate_observations
        }

        if len(baseline_statuses) > 1 or len(candidate_statuses) > 1:
            sample_warnings.append(
                "HTTP status codes vary within at least one sample group"
            )

        return AuthenticationResponseAnalysis(
            baseline=result.baseline,
            candidate=result.candidate,
            differences=result.differences,
            comparison=result.comparison,
            potentially_distinguishable=result.potentially_distinguishable,
            signal_strength=result.signal_strength,
            warnings=tuple(dict.fromkeys(sample_warnings)),
        )