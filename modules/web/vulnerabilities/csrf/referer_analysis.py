from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any, Optional
from urllib.parse import urlsplit


class CSRFRefererAnalysisError(ValueError):
    """Raised when Referer analysis receives invalid input."""


class RefererStatus(str, Enum):
    PRESENT = "present"
    MISSING = "missing"
    INVALID = "invalid"
    SAME_ORIGIN = "same_origin"
    CROSS_ORIGIN = "cross_origin"


class RefererSignal(str, Enum):
    REFERER_MISSING = "referer_missing"
    REFERER_INVALID = "referer_invalid"
    SAME_ORIGIN = "same_origin"
    CROSS_ORIGIN = "cross_origin"
    ORIGIN_MISMATCH = "origin_mismatch"
    REFERER_POLICY_RESTRICTIVE = "referer_policy_restrictive"
    REFERER_POLICY_WEAK = "referer_policy_weak"
    REFERER_POLICY_UNSPECIFIED = "referer_policy_unspecified"


@dataclass(frozen=True)
class CSRFRefererObservation:
    request_url: str
    referer: Optional[str]
    origin: Optional[str]
    status: RefererStatus
    referer_origin: Optional[str]
    request_origin: str
    origin_matches_referer: Optional[bool]
    signals: tuple[RefererSignal, ...]
    warnings: tuple[str, ...]

    def summary(self) -> dict[str, Any]:
        return {
            "request_url": self.request_url,
            "referer_present": self.referer is not None,
            "origin_present": self.origin is not None,
            "status": self.status.value,
            "referer_origin": self.referer_origin,
            "request_origin": self.request_origin,
            "origin_matches_referer": self.origin_matches_referer,
            "signals": sorted(signal.value for signal in self.signals),
            "warnings": list(self.warnings),
        }


@dataclass(frozen=True)
class RefererPolicyObservation:
    policy: Optional[str]
    directives: tuple[str, ...]
    status: str
    signals: tuple[RefererSignal, ...]
    warnings: tuple[str, ...]

    def summary(self) -> dict[str, Any]:
        return {
            "policy": self.policy,
            "directives": list(self.directives),
            "status": self.status,
            "signals": sorted(signal.value for signal in self.signals),
            "warnings": list(self.warnings),
        }


@dataclass(frozen=True)
class CSRFRefererAnalysis:
    observations: tuple[CSRFRefererObservation, ...]
    policy: RefererPolicyObservation
    observation_count: int
    missing_count: int
    invalid_count: int
    cross_origin_count: int
    signals: tuple[RefererSignal, ...]
    warnings: tuple[str, ...]

    @property
    def has_missing_referer(self) -> bool:
        return self.missing_count > 0

    @property
    def has_cross_origin_referer(self) -> bool:
        return self.cross_origin_count > 0

    def summary(self) -> dict[str, Any]:
        return {
            "observation_count": self.observation_count,
            "missing_count": self.missing_count,
            "invalid_count": self.invalid_count,
            "cross_origin_count": self.cross_origin_count,
            "has_missing_referer": self.has_missing_referer,
            "has_cross_origin_referer": self.has_cross_origin_referer,
            "policy": self.policy.summary(),
            "signals": sorted(signal.value for signal in self.signals),
            "warnings": list(self.warnings),
        }


class CSRFRefererAnalyzer:
    """
    Passively analyze Referer and Origin observations relevant to CSRF.

    This component does not send requests or determine whether the
    application actually validates these headers server-side.

    Referer presence, absence, and policy configuration are contextual
    signals, not proof of a CSRF vulnerability.
    """

    _RESTRICTIVE_POLICIES = {
        "no-referrer",
        "same-origin",
        "strict-origin",
        "strict-origin-when-cross-origin",
    }

    _WEAK_POLICIES = {
        "unsafe-url",
        "no-referrer-when-downgrade",
    }

    def analyze_observation(
        self,
        request_url: str,
        referer: Optional[str],
        origin: Optional[str] = None,
    ) -> CSRFRefererObservation:
        request_scheme, request_host, request_port = (
            self._parse_url(request_url, "request_url")
        )

        request_origin = self._format_origin(
            request_scheme,
            request_host,
            request_port,
        )

        signals: set[RefererSignal] = set()
        warnings: list[str] = []

        if referer is None or referer == "":
            status = RefererStatus.MISSING
            referer_origin = None
            signals.add(RefererSignal.REFERER_MISSING)
            warnings.append(
                "Referer is missing; determine whether the application "
                "requires it and whether other CSRF protections exist"
            )

        else:
            try:
                ref_scheme, ref_host, ref_port = self._parse_url(
                    referer,
                    "referer",
                )

                referer_origin = self._format_origin(
                    ref_scheme,
                    ref_host,
                    ref_port,
                )

                if referer_origin == request_origin:
                    status = RefererStatus.SAME_ORIGIN
                    signals.add(RefererSignal.SAME_ORIGIN)
                else:
                    status = RefererStatus.CROSS_ORIGIN
                    signals.add(RefererSignal.CROSS_ORIGIN)

            except CSRFRefererAnalysisError:
                status = RefererStatus.INVALID
                referer_origin = None
                signals.add(RefererSignal.REFERER_INVALID)
                warnings.append(
                    "Referer is not a valid absolute HTTP or HTTPS URL"
                )

        normalized_origin: Optional[str] = None
        origin_matches_referer: Optional[bool] = None

        if origin is not None:
            if not isinstance(origin, str) or not origin.strip():
                raise CSRFRefererAnalysisError(
                    "origin must be a non-empty string or None"
                )

            try:
                origin_scheme, origin_host, origin_port = (
                    self._parse_url(origin, "origin")
                )

                normalized_origin = self._format_origin(
                    origin_scheme,
                    origin_host,
                    origin_port,
                )

                if referer_origin is not None:
                    origin_matches_referer = (
                        normalized_origin == referer_origin
                    )

                    if not origin_matches_referer:
                        signals.add(RefererSignal.ORIGIN_MISMATCH)
                        warnings.append(
                            "Origin and Referer identify different origins; "
                            "investigate request context and intermediary behavior"
                        )

            except CSRFRefererAnalysisError:
                warnings.append(
                    "Origin header could not be normalized"
                )

        if status == RefererStatus.CROSS_ORIGIN:
            warnings.append(
                "Cross-origin Referer observed; determine whether "
                "the application rejects or accepts this request"
            )

        return CSRFRefererObservation(
            request_url=request_url,
            referer=referer,
            origin=normalized_origin,
            status=status,
            referer_origin=referer_origin,
            request_origin=request_origin,
            origin_matches_referer=origin_matches_referer,
            signals=tuple(sorted(signals, key=lambda item: item.value)),
            warnings=tuple(dict.fromkeys(warnings)),
        )

    def analyze_policy(
        self,
        policy: Optional[str],
    ) -> RefererPolicyObservation:
        if policy is None or not policy.strip():
            return RefererPolicyObservation(
                policy=None,
                directives=(),
                status="unspecified",
                signals=(
                    RefererSignal.REFERER_POLICY_UNSPECIFIED,
                ),
                warnings=(
                    "No Referrer-Policy value was supplied; browser "
                    "defaults and other policy sources may apply",
                ),
            )

        if not isinstance(policy, str):
            raise CSRFRefererAnalysisError(
                "policy must be a string or None"
            )

        raw_directives = [
            item.strip().casefold()
            for item in policy.split(",")
            if item.strip()
        ]

        if not raw_directives:
            return RefererPolicyObservation(
                policy=policy,
                directives=(),
                status="invalid",
                signals=(
                    RefererSignal.REFERER_POLICY_UNSPECIFIED,
                ),
                warnings=("Referrer-Policy contains no usable directives",),
            )

        recognized = {
            "no-referrer",
            "no-referrer-when-downgrade",
            "origin",
            "origin-when-cross-origin",
            "same-origin",
            "strict-origin",
            "strict-origin-when-cross-origin",
            "unsafe-url",
        }

        valid_directives = tuple(
            item for item in raw_directives if item in recognized
        )

        unknown_directives = tuple(
            item for item in raw_directives if item not in recognized
        )

        signals: set[RefererSignal] = set()
        warnings: list[str] = []

        if unknown_directives:
            warnings.append(
                "Unrecognized Referrer-Policy directive(s): "
                + ", ".join(unknown_directives)
            )

        # Browsers use the last recognized policy in a policy list.
        effective_policy = (
            valid_directives[-1]
            if valid_directives
            else None
        )

        if effective_policy is None:
            status = "invalid"
            signals.add(RefererSignal.REFERER_POLICY_UNSPECIFIED)
            warnings.append(
                "No recognized Referrer-Policy directive was supplied"
            )

        elif effective_policy in self._RESTRICTIVE_POLICIES:
            status = "restrictive"
            signals.add(
                RefererSignal.REFERER_POLICY_RESTRICTIVE
            )

        elif effective_policy in self._WEAK_POLICIES:
            status = "potentially_permissive"
            signals.add(
                RefererSignal.REFERER_POLICY_WEAK
            )
            warnings.append(
                "The effective policy may disclose more Referer "
                "information than necessary"
            )

        else:
            status = "context_dependent"

        if len(valid_directives) > 1:
            warnings.append(
                "Multiple recognized policies were supplied; "
                "the last recognized directive is treated as effective"
            )

        return RefererPolicyObservation(
            policy=policy,
            directives=valid_directives,
            status=status,
            signals=tuple(sorted(signals, key=lambda item: item.value)),
            warnings=tuple(dict.fromkeys(warnings)),
        )

    def analyze_samples(
        self,
        samples: list[
            tuple[str, Optional[str], Optional[str]]
        ],
        policy: Optional[str] = None,
    ) -> CSRFRefererAnalysis:
        if not isinstance(samples, list):
            raise CSRFRefererAnalysisError(
                "samples must be a list"
            )

        observations: list[CSRFRefererObservation] = []

        for sample in samples:
            if (
                not isinstance(sample, (list, tuple))
                or len(sample) != 3
            ):
                raise CSRFRefererAnalysisError(
                    "Each sample must contain request_url, "
                    "referer, and origin"
                )

            observations.append(
                self.analyze_observation(
                    request_url=sample[0],
                    referer=sample[1],
                    origin=sample[2],
                )
            )

        policy_observation = self.analyze_policy(policy)

        signals = {
            signal
            for observation in observations
            for signal in observation.signals
        }
        signals.update(policy_observation.signals)

        warnings = [
            warning
            for observation in observations
            for warning in observation.warnings
        ]
        warnings.extend(policy_observation.warnings)

        if not observations:
            warnings.append(
                "No Referer observations were supplied"
            )

        return CSRFRefererAnalysis(
            observations=tuple(observations),
            policy=policy_observation,
            observation_count=len(observations),
            missing_count=sum(
                item.status == RefererStatus.MISSING
                for item in observations
            ),
            invalid_count=sum(
                item.status == RefererStatus.INVALID
                for item in observations
            ),
            cross_origin_count=sum(
                item.status == RefererStatus.CROSS_ORIGIN
                for item in observations
            ),
            signals=tuple(sorted(signals, key=lambda item: item.value)),
            warnings=tuple(dict.fromkeys(warnings)),
        )

    @staticmethod
    def _parse_url(
        value: str,
        field_name: str,
    ) -> tuple[str, str, Optional[int]]:
        if not isinstance(value, str) or not value.strip():
            raise CSRFRefererAnalysisError(
                f"{field_name} must be a non-empty URL"
            )

        value = value.strip()

        if any(ord(character) < 32 for character in value):
            raise CSRFRefererAnalysisError(
                f"{field_name} contains control characters"
            )

        try:
            parsed = urlsplit(value)
            port = parsed.port
        except ValueError as exc:
            raise CSRFRefererAnalysisError(
                f"Invalid {field_name}: {exc}"
            ) from exc

        if (
            parsed.scheme.casefold() not in {"http", "https"}
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
        ):
            raise CSRFRefererAnalysisError(
                f"{field_name} must be an absolute HTTP or HTTPS URL "
                "without embedded credentials"
            )

        return (
            parsed.scheme.casefold(),
            parsed.hostname.casefold(),
            port,
        )

    @staticmethod
    def _format_origin(
        scheme: str,
        hostname: str,
        port: Optional[int],
    ) -> str:
        if ":" in hostname and not hostname.startswith("["):
            hostname = f"[{hostname}]"

        if port is None or (
            scheme == "http" and port == 80
        ) or (
            scheme == "https" and port == 443
        ):
            return f"{scheme}://{hostname}"

        return f"{scheme}://{hostname}:{port}"

    def summary(self) -> dict[str, Any]:
        return {
            "module": "csrf",
            "component": "referer_analysis",
            "mode": "passive_header_analysis",
            "sends_requests": False,
            "limitations": (
                "Referer and Origin observations do not establish "
                "server-side validation or CSRF exploitability"
            ),
        }