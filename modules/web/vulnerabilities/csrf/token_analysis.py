from __future__ import annotations

import hashlib
import hmac
import re
from dataclasses import dataclass
from enum import Enum
from typing import Any, Optional, Sequence


class CSRFTokenAnalysisError(ValueError):
    """Raised when CSRF token analysis receives invalid input."""


class CSRFTokenSignal(str, Enum):
    TOKEN_PRESENT = "token_present"
    TOKEN_MISSING = "token_missing"
    TOKEN_EMPTY = "token_empty"
    TOKEN_REPEATED = "token_repeated"
    TOKEN_LENGTH_LOW = "token_length_low"
    TOKEN_LENGTH_HIGH = "token_length_high"
    TOKEN_FORMAT_SUSPICIOUS = "token_format_suspicious"
    TOKEN_VALUE_MATCHED = "token_value_matched"
    TOKEN_VALUE_CHANGED = "token_value_changed"
    TOKEN_VALUE_STABLE = "token_value_stable"
    TOKEN_NAME_SUSPICIOUS = "token_name_suspicious"


class CSRFTokenStatus(str, Enum):
    PRESENT = "present"
    MISSING = "missing"
    EMPTY = "empty"
    AMBIGUOUS = "ambiguous"
    NEEDS_VALIDATION = "needs_validation"


@dataclass(frozen=True)
class CSRFTokenObservation:
    name: str
    status: CSRFTokenStatus
    value_length: Optional[int]
    value_fingerprint: Optional[str]
    signals: tuple[CSRFTokenSignal, ...]
    warnings: tuple[str, ...]

    def summary(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "status": self.status.value,
            "value_length": self.value_length,
            "value_fingerprint": self.value_fingerprint,
            "signals": sorted(signal.value for signal in self.signals),
            "warnings": list(self.warnings),
        }


@dataclass(frozen=True)
class CSRFTokenComparison:
    baseline: CSRFTokenObservation
    candidate: CSRFTokenObservation
    same_name: bool
    same_value: Optional[bool]
    same_length: Optional[bool]
    signals: tuple[CSRFTokenSignal, ...]
    warnings: tuple[str, ...]

    def summary(self) -> dict[str, Any]:
        return {
            "same_name": self.same_name,
            "same_value": self.same_value,
            "same_length": self.same_length,
            "signals": sorted(signal.value for signal in self.signals),
            "warnings": list(self.warnings),
        }


@dataclass(frozen=True)
class CSRFTokenAnalysis:
    observations: tuple[CSRFTokenObservation, ...]
    token_count: int
    missing_count: int
    empty_count: int
    ambiguous_count: int
    signals: tuple[CSRFTokenSignal, ...]
    warnings: tuple[str, ...]

    @property
    def has_token_candidate(self) -> bool:
        return any(
            observation.status in {
                CSRFTokenStatus.PRESENT,
                CSRFTokenStatus.NEEDS_VALIDATION,
            }
            for observation in self.observations
        )

    def summary(self) -> dict[str, Any]:
        return {
            "token_count": self.token_count,
            "missing_count": self.missing_count,
            "empty_count": self.empty_count,
            "ambiguous_count": self.ambiguous_count,
            "has_token_candidate": self.has_token_candidate,
            "signals": sorted(signal.value for signal in self.signals),
            "warnings": list(self.warnings),
        }


class CSRFTokenAnalyzer:
    """
    Passively inspect supplied CSRF token observations.

    This analyzer does not submit requests, replay tokens, guess token
    values, or establish whether server-side token validation is effective.

    Raw token values are never included in returned observations.
    """

    _DEFAULT_TOKEN_NAMES = {
        "csrf",
        "csrf_token",
        "csrftoken",
        "csrfmiddlewaretoken",
        "authenticity_token",
        "requestverificationtoken",
        "__requestverificationtoken",
        "_token",
        "xsrf",
        "xsrf_token",
        "xsrftoken",
        "nonce",
    }

    _TOKEN_NAME_FRAGMENTS = (
        "csrf",
        "xsrf",
        "authenticity",
        "requestverification",
    )

    _HEX_PATTERN = re.compile(r"^[0-9a-fA-F]+$")
    _BASE64_PATTERN = re.compile(r"^[A-Za-z0-9_+/=-]+$")
    _UUID_PATTERN = re.compile(
        r"^[0-9a-fA-F]{8}-"
        r"[0-9a-fA-F]{4}-"
        r"[1-5][0-9a-fA-F]{3}-"
        r"[89abAB][0-9a-fA-F]{3}-"
        r"[0-9a-fA-F]{12}$"
    )

    def __init__(
        self,
        minimum_length: int = 16,
        maximum_length: int = 4096,
        fingerprint_key: Optional[bytes] = None,
    ) -> None:
        if (
            isinstance(minimum_length, bool)
            or not isinstance(minimum_length, int)
            or minimum_length <= 0
        ):
            raise CSRFTokenAnalysisError(
                "minimum_length must be a positive integer"
            )

        if (
            isinstance(maximum_length, bool)
            or not isinstance(maximum_length, int)
            or maximum_length < minimum_length
        ):
            raise CSRFTokenAnalysisError(
                "maximum_length must be an integer greater than "
                "or equal to minimum_length"
            )

        if fingerprint_key is not None and not isinstance(
            fingerprint_key,
            bytes,
        ):
            raise CSRFTokenAnalysisError(
                "fingerprint_key must be bytes or None"
            )

        self.minimum_length = minimum_length
        self.maximum_length = maximum_length
        self.fingerprint_key = fingerprint_key

    def analyze_value(
        self,
        name: str,
        value: Optional[str],
    ) -> CSRFTokenObservation:
        name = self._validate_name(name)

        signals: set[CSRFTokenSignal] = set()
        warnings: list[str] = []

        if value is None:
            signals.add(CSRFTokenSignal.TOKEN_MISSING)
            warnings.append(
                "No token value was supplied for this observation"
            )

            return CSRFTokenObservation(
                name=name,
                status=CSRFTokenStatus.MISSING,
                value_length=None,
                value_fingerprint=None,
                signals=tuple(sorted(signals, key=lambda item: item.value)),
                warnings=tuple(warnings),
            )

        if not isinstance(value, str):
            raise CSRFTokenAnalysisError(
                "Token value must be a string or None"
            )

        if value == "":
            signals.add(CSRFTokenSignal.TOKEN_EMPTY)
            warnings.append(
                "The supplied token value is empty"
            )

            return CSRFTokenObservation(
                name=name,
                status=CSRFTokenStatus.EMPTY,
                value_length=0,
                value_fingerprint=None,
                signals=tuple(sorted(signals, key=lambda item: item.value)),
                warnings=tuple(warnings),
            )

        if any(ord(character) < 32 for character in value):
            raise CSRFTokenAnalysisError(
                "Token value contains control characters"
            )

        value_length = len(value)
        fingerprint = self._fingerprint(value)

        signals.add(CSRFTokenSignal.TOKEN_PRESENT)

        if value_length < self.minimum_length:
            signals.add(CSRFTokenSignal.TOKEN_LENGTH_LOW)
            warnings.append(
                "Token length is below the configured observation "
                "threshold; length alone does not establish predictability"
            )

        if value_length > self.maximum_length:
            signals.add(CSRFTokenSignal.TOKEN_LENGTH_HIGH)
            warnings.append(
                "Token exceeds the configured maximum observation length"
            )

        if not self._looks_like_common_token_format(value):
            signals.add(CSRFTokenSignal.TOKEN_FORMAT_SUSPICIOUS)
            warnings.append(
                "Token does not match common hexadecimal, base64-like, "
                "or UUID formats; custom formats may be valid"
            )

        if not self._is_token_name(name):
            signals.add(CSRFTokenSignal.TOKEN_NAME_SUSPICIOUS)
            warnings.append(
                "The supplied field name is not a recognized CSRF token name"
            )

        return CSRFTokenObservation(
            name=name,
            status=CSRFTokenStatus.PRESENT,
            value_length=value_length,
            value_fingerprint=fingerprint,
            signals=tuple(sorted(signals, key=lambda item: item.value)),
            warnings=tuple(warnings),
        )

    def analyze_values(
        self,
        values: Sequence[tuple[str, Optional[str]]],
    ) -> CSRFTokenAnalysis:
        if not isinstance(values, (list, tuple)):
            raise CSRFTokenAnalysisError(
                "values must be a list or tuple"
            )

        observations: list[CSRFTokenObservation] = []
        seen_names: set[str] = set()
        signals: set[CSRFTokenSignal] = set()
        warnings: list[str] = []

        for item in values:
            if (
                not isinstance(item, (list, tuple))
                or len(item) != 2
            ):
                raise CSRFTokenAnalysisError(
                    "Each value must contain a name and token value"
                )

            observation = self.analyze_value(
                name=item[0],
                value=item[1],
            )

            normalized_name = observation.name.casefold()

            if normalized_name in seen_names:
                signals.add(CSRFTokenSignal.TOKEN_REPEATED)
                warnings.append(
                    f"Repeated token field name observed: "
                    f"{observation.name}"
                )

            seen_names.add(normalized_name)
            observations.append(observation)
            signals.update(observation.signals)
            warnings.extend(observation.warnings)

        missing_count = sum(
            item.status == CSRFTokenStatus.MISSING
            for item in observations
        )

        empty_count = sum(
            item.status == CSRFTokenStatus.EMPTY
            for item in observations
        )

        ambiguous_count = sum(
            item.status == CSRFTokenStatus.AMBIGUOUS
            for item in observations
        )

        if not observations:
            warnings.append(
                "No token observations were supplied"
            )

        return CSRFTokenAnalysis(
            observations=tuple(observations),
            token_count=len(observations),
            missing_count=missing_count,
            empty_count=empty_count,
            ambiguous_count=ambiguous_count,
            signals=tuple(sorted(signals, key=lambda item: item.value)),
            warnings=tuple(dict.fromkeys(warnings)),
        )

    def compare(
        self,
        baseline: CSRFTokenObservation,
        candidate: CSRFTokenObservation,
    ) -> CSRFTokenComparison:
        if not isinstance(baseline, CSRFTokenObservation):
            raise CSRFTokenAnalysisError(
                "baseline must be a CSRFTokenObservation"
            )

        if not isinstance(candidate, CSRFTokenObservation):
            raise CSRFTokenAnalysisError(
                "candidate must be a CSRFTokenObservation"
            )

        same_name = (
            baseline.name.casefold()
            == candidate.name.casefold()
        )

        if (
            baseline.value_fingerprint is None
            or candidate.value_fingerprint is None
        ):
            same_value: Optional[bool] = None
        else:
            same_value = hmac.compare_digest(
                baseline.value_fingerprint,
                candidate.value_fingerprint,
            )

        if (
            baseline.value_length is None
            or candidate.value_length is None
        ):
            same_length: Optional[bool] = None
        else:
            same_length = (
                baseline.value_length == candidate.value_length
            )

        signals: set[CSRFTokenSignal] = set()
        warnings: list[str] = []

        if same_value is True:
            signals.add(CSRFTokenSignal.TOKEN_VALUE_MATCHED)
            signals.add(CSRFTokenSignal.TOKEN_VALUE_STABLE)
            warnings.append(
                "The observed token values match; determine whether "
                "the observations belong to the same session and context"
            )

        elif same_value is False:
            signals.add(CSRFTokenSignal.TOKEN_VALUE_CHANGED)
            warnings.append(
                "The observed token values differ; determine whether "
                "the change is expected for the application"
            )

        if not same_name:
            warnings.append(
                "The baseline and candidate token field names differ"
            )

        if same_value is None:
            warnings.append(
                "Token values could not be compared because at least "
                "one observation has no fingerprint"
            )

        return CSRFTokenComparison(
            baseline=baseline,
            candidate=candidate,
            same_name=same_name,
            same_value=same_value,
            same_length=same_length,
            signals=tuple(sorted(signals, key=lambda item: item.value)),
            warnings=tuple(dict.fromkeys(warnings)),
        )

    def compare_token_sequences(
        self,
        first: Sequence[tuple[str, Optional[str]]],
        second: Sequence[tuple[str, Optional[str]]],
    ) -> tuple[CSRFTokenComparison, ...]:
        if not isinstance(first, (list, tuple)):
            raise CSRFTokenAnalysisError(
                "first must be a list or tuple"
            )

        if not isinstance(second, (list, tuple)):
            raise CSRFTokenAnalysisError(
                "second must be a list or tuple"
            )

        first_by_name = self._index_values(first)
        second_by_name = self._index_values(second)

        comparisons: list[CSRFTokenComparison] = []

        for name, baseline_value in first_by_name.items():
            if name not in second_by_name:
                candidate = self.analyze_value(
                    name=name,
                    value=None,
                )
            else:
                candidate = self.analyze_value(
                    name=name,
                    value=second_by_name[name],
                )

            baseline = self.analyze_value(
                name=name,
                value=baseline_value,
            )

            comparisons.append(
                self.compare(
                    baseline=baseline,
                    candidate=candidate,
                )
            )

        for name, candidate_value in second_by_name.items():
            if name in first_by_name:
                continue

            baseline = self.analyze_value(
                name=name,
                value=None,
            )
            candidate = self.analyze_value(
                name=name,
                value=candidate_value,
            )

            comparisons.append(
                self.compare(
                    baseline=baseline,
                    candidate=candidate,
                )
            )

        return tuple(comparisons)

    def _fingerprint(self, value: str) -> str:
        encoded = value.encode("utf-8")

        if self.fingerprint_key is not None:
            digest = hmac.new(
                self.fingerprint_key,
                encoded,
                hashlib.sha256,
            ).hexdigest()
        else:
            digest = hashlib.sha256(encoded).hexdigest()

        return digest

    @classmethod
    def _looks_like_common_token_format(
        cls,
        value: str,
    ) -> bool:
        if cls._HEX_PATTERN.fullmatch(value):
            return True

        if cls._BASE64_PATTERN.fullmatch(value):
            return True

        if cls._UUID_PATTERN.fullmatch(value):
            return True

        return False

    @classmethod
    def _is_token_name(cls, name: str) -> bool:
        normalized = name.casefold()

        if normalized in cls._DEFAULT_TOKEN_NAMES:
            return True

        return any(
            fragment in normalized
            for fragment in cls._TOKEN_NAME_FRAGMENTS
        )

    @staticmethod
    def _validate_name(name: str) -> str:
        if not isinstance(name, str) or not name.strip():
            raise CSRFTokenAnalysisError(
                "Token name must be a non-empty string"
            )

        name = name.strip()

        if any(ord(character) < 32 for character in name):
            raise CSRFTokenAnalysisError(
                "Token name contains control characters"
            )

        return name

    def _index_values(
        self,
        values: Sequence[tuple[str, Optional[str]]],
    ) -> dict[str, Optional[str]]:
        indexed: dict[str, Optional[str]] = {}

        for item in values:
            if (
                not isinstance(item, (list, tuple))
                or len(item) != 2
            ):
                raise CSRFTokenAnalysisError(
                    "Each token entry must contain a name and value"
                )

            name = self._validate_name(item[0])
            value = item[1]

            if value is not None and not isinstance(value, str):
                raise CSRFTokenAnalysisError(
                    "Token values must be strings or None"
                )

            normalized_name = name.casefold()

            if normalized_name in indexed:
                raise CSRFTokenAnalysisError(
                    f"Duplicate token name in sequence: {name}"
                )

            indexed[normalized_name] = value

        return indexed

    def summary(self) -> dict[str, Any]:
        return {
            "module": "csrf",
            "component": "token_analysis",
            "mode": "passive_token_analysis",
            "sends_requests": False,
            "replays_tokens": False,
            "stores_raw_token_values": False,
            "limitations": (
                "Token presence, length, format, and value changes do not "
                "establish unpredictability, session binding, server-side "
                "validation, or replay resistance"
            ),
        }