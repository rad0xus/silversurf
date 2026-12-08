from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any, Optional
from urllib.parse import urlsplit


class CORSDetectionError(ValueError):
    """Raised when CORS detection receives invalid input."""


class CORSSignal(str, Enum):
    ORIGIN_REFLECTION = "origin_reflection"
    NULL_ORIGIN_ACCEPTED = "null_origin_accepted"
    CREDENTIALS_ENABLED = "credentials_enabled"
    WILDCARD_ORIGIN = "wildcard_origin"
    ORIGIN_NOT_REFLECTED = "origin_not_reflected"
    ORIGIN_MISMATCH = "origin_mismatch"
    VARY_ORIGIN_PRESENT = "vary_origin_present"
    PREFLIGHT_RESPONSE = "preflight_response"
    ACCESS_CONTROL_HEADERS_PRESENT = "access_control_headers_present"


class CORSObservationStatus(str, Enum):
    OBSERVED = "observed"
    CANDIDATE = "candidate"
    NEEDS_MANUAL_VALIDATION = "needs_manual_validation"
    INCONCLUSIVE = "inconclusive"


@dataclass(frozen=True)
class CORSResponseObservation:
    request_origin: Optional[str]
    response_origin: Optional[str]
    allow_credentials: Optional[bool]
    vary_origin: bool
    status_code: Optional[int]
    is_preflight: bool
    signals: tuple[CORSSignal, ...]
    warnings: tuple[str, ...]

    def summary(self) -> dict[str, Any]:
        return {
            "request_origin": self.request_origin,
            "response_origin": self.response_origin,
            "allow_credentials": self.allow_credentials,
            "vary_origin": self.vary_origin,
            "status_code": self.status_code,
            "is_preflight": self.is_preflight,
            "signals": sorted(signal.value for signal in self.signals),
            "warnings": list(self.warnings),
        }


@dataclass(frozen=True)
class CORSComparison:
    baseline: CORSResponseObservation
    candidate: CORSResponseObservation
    origin_dependent: bool
    response_origin_changed: bool
    credentials_changed: bool
    status_changed: bool
    signals: tuple[CORSSignal, ...]
    warnings: tuple[str, ...]

    def summary(self) -> dict[str, Any]:
        return {
            "origin_dependent": self.origin_dependent,
            "response_origin_changed": self.response_origin_changed,
            "credentials_changed": self.credentials_changed,
            "status_changed": self.status_changed,
            "signals": sorted(signal.value for signal in self.signals),
            "warnings": list(self.warnings),
        }


@dataclass(frozen=True)
class CORSDetectionReport:
    endpoint: str
    observations: tuple[CORSResponseObservation, ...]
    comparisons: tuple[CORSComparison, ...]
    status: CORSObservationStatus
    warnings: tuple[str, ...]

    @property
    def has_cors_headers(self) -> bool:
        return any(
            observation.signals
            for observation in self.observations
        )

    @property
    def reflects_origin(self) -> bool:
        return any(
            CORSSignal.ORIGIN_REFLECTION in observation.signals
            for observation in self.observations
        )

    @property
    def accepts_null_origin(self) -> bool:
        return any(
            CORSSignal.NULL_ORIGIN_ACCEPTED in observation.signals
            for observation in self.observations
        )

    @property
    def allows_credentials(self) -> bool:
        return any(
            observation.allow_credentials is True
            for observation in self.observations
        )

    def summary(self) -> dict[str, Any]:
        return {
            "endpoint": self.endpoint,
            "observation_count": len(self.observations),
            "comparison_count": len(self.comparisons),
            "has_cors_headers": self.has_cors_headers,
            "reflects_origin": self.reflects_origin,
            "accepts_null_origin": self.accepts_null_origin,
            "allows_credentials": self.allows_credentials,
            "status": self.status.value,
            "warnings": list(self.warnings),
        }


class CORSDetector:
    """
    Analyze supplied HTTP responses for CORS behavior.

    This class does not send requests. The caller supplies responses obtained
    through the shared HTTP client after scope and consent checks.

    Header observations are indicators only. Browser-enforced CORS behavior,
    credential availability, and actual cross-origin data readability require
    separate validation.
    """

    _ACCESS_CONTROL_HEADERS = {
        "access-control-allow-origin",
        "access-control-allow-credentials",
        "access-control-allow-methods",
        "access-control-allow-headers",
        "access-control-expose-headers",
        "access-control-max-age",
    }

    def analyze_response(
        self,
        response: Any,
        request_origin: Optional[str] = None,
        is_preflight: bool = False,
    ) -> CORSResponseObservation:
        if not hasattr(response, "headers"):
            raise CORSDetectionError(
                "Response must expose a headers attribute"
            )

        status_code = getattr(response, "status_code", None)

        if status_code is not None and (
            isinstance(status_code, bool)
            or not isinstance(status_code, int)
            or not 100 <= status_code <= 599
        ):
            raise CORSDetectionError(
                "Response status_code must be a valid HTTP status"
            )

        normalized_headers = self._normalize_headers(response.headers)

        response_origin = self._single_header(
            normalized_headers,
            "access-control-allow-origin",
        )

        credentials_value = self._single_header(
            normalized_headers,
            "access-control-allow-credentials",
        )

        credentials = (
            credentials_value.casefold() == "true"
            if credentials_value is not None
            else None
        )

        vary_values = normalized_headers.get("vary", ())
        vary_tokens = {
            token.strip().casefold()
            for value in vary_values
            for token in value.split(",")
        }
        vary_origin = "origin" in vary_tokens

        signals: set[CORSSignal] = set()
        warnings: list[str] = []

        if any(
            name in normalized_headers
            for name in self._ACCESS_CONTROL_HEADERS
        ):
            signals.add(CORSSignal.ACCESS_CONTROL_HEADERS_PRESENT)

        if is_preflight:
            signals.add(CORSSignal.PREFLIGHT_RESPONSE)

        if vary_origin:
            signals.add(CORSSignal.VARY_ORIGIN_PRESENT)

        if response_origin == "*":
            signals.add(CORSSignal.WILDCARD_ORIGIN)

        if credentials is True:
            signals.add(CORSSignal.CREDENTIALS_ENABLED)

        if response_origin is not None and request_origin is not None:
            normalized_request_origin = self._normalize_origin(
                request_origin,
                allow_null=True,
            )

            if response_origin == normalized_request_origin:
                signals.add(CORSSignal.ORIGIN_REFLECTION)

                if normalized_request_origin == "null":
                    signals.add(CORSSignal.NULL_ORIGIN_ACCEPTED)

            elif response_origin == "*":
                warnings.append(
                    "Wildcard Access-Control-Allow-Origin was observed"
                )

            else:
                signals.add(CORSSignal.ORIGIN_MISMATCH)
                warnings.append(
                    "Access-Control-Allow-Origin does not match "
                    "the supplied request Origin"
                )

        elif response_origin is not None:
            warnings.append(
                "A response origin was observed, but no request Origin "
                "was supplied for comparison"
            )

        if response_origin is None and request_origin is not None:
            signals.add(CORSSignal.ORIGIN_NOT_REFLECTED)

        if credentials is True and response_origin == "*":
            warnings.append(
                "Wildcard origin combined with credential support is not "
                "a valid credentialed CORS authorization in browsers"
            )

        if len(normalized_headers.get(
            "access-control-allow-origin",
            (),
        )) > 1:
            warnings.append(
                "Multiple Access-Control-Allow-Origin values were observed"
            )

        if len(normalized_headers.get(
            "access-control-allow-credentials",
            (),
        )) > 1:
            warnings.append(
                "Multiple Access-Control-Allow-Credentials values were observed"
            )

        if credentials_value is not None and credentials is False:
            if credentials_value.casefold() != "false":
                warnings.append(
                    "Access-Control-Allow-Credentials has a value other "
                    "than the exact token 'true'"
                )

        return CORSResponseObservation(
            request_origin=request_origin,
            response_origin=response_origin,
            allow_credentials=credentials,
            vary_origin=vary_origin,
            status_code=status_code,
            is_preflight=is_preflight,
            signals=tuple(sorted(signals, key=lambda item: item.value)),
            warnings=tuple(dict.fromkeys(warnings)),
        )

    def compare(
        self,
        baseline: CORSResponseObservation,
        candidate: CORSResponseObservation,
    ) -> CORSComparison:
        if not isinstance(baseline, CORSResponseObservation):
            raise CORSDetectionError(
                "baseline must be a CORSResponseObservation"
            )

        if not isinstance(candidate, CORSResponseObservation):
            raise CORSDetectionError(
                "candidate must be a CORSResponseObservation"
            )

        response_origin_changed = (
            baseline.response_origin != candidate.response_origin
        )
        credentials_changed = (
            baseline.allow_credentials != candidate.allow_credentials
        )
        status_changed = (
            baseline.status_code != candidate.status_code
        )

        origin_dependent = (
            response_origin_changed
            or credentials_changed
        )

        signals: set[CORSSignal] = set()

        if candidate.response_origin == candidate.request_origin:
            signals.add(CORSSignal.ORIGIN_REFLECTION)

            if candidate.request_origin == "null":
                signals.add(CORSSignal.NULL_ORIGIN_ACCEPTED)

        if candidate.response_origin == "*":
            signals.add(CORSSignal.WILDCARD_ORIGIN)

        if candidate.allow_credentials is True:
            signals.add(CORSSignal.CREDENTIALS_ENABLED)

        warnings = list(baseline.warnings)
        warnings.extend(candidate.warnings)

        if origin_dependent:
            warnings.append(
                "CORS response behavior changed between the supplied "
                "baseline and candidate observations"
            )

        if status_changed:
            warnings.append(
                "HTTP status changed between observations; investigate "
                "whether the difference is caused by application behavior "
                "rather than CORS policy"
            )

        return CORSComparison(
            baseline=baseline,
            candidate=candidate,
            origin_dependent=origin_dependent,
            response_origin_changed=response_origin_changed,
            credentials_changed=credentials_changed,
            status_changed=status_changed,
            signals=tuple(sorted(signals, key=lambda item: item.value)),
            warnings=tuple(dict.fromkeys(warnings)),
        )

    def analyze_samples(
        self,
        endpoint: str,
        samples: list[tuple[Any, Optional[str], bool]],
        comparisons: Optional[
            list[tuple[int, int]]
        ] = None,
    ) -> CORSDetectionReport:
        endpoint = self._validate_endpoint(endpoint)

        if not isinstance(samples, list) or not samples:
            raise CORSDetectionError(
                "samples must be a non-empty list"
            )

        observations: list[CORSResponseObservation] = []

        for sample in samples:
            if not isinstance(sample, (list, tuple)) or len(sample) != 3:
                raise CORSDetectionError(
                    "Each sample must contain response, request_origin, "
                    "and is_preflight"
                )

            response, request_origin, is_preflight = sample

            if not isinstance(is_preflight, bool):
                raise CORSDetectionError(
                    "is_preflight must be a boolean"
                )

            observations.append(
                self.analyze_response(
                    response=response,
                    request_origin=request_origin,
                    is_preflight=is_preflight,
                )
            )

        comparison_results: list[CORSComparison] = []

        if comparisons is not None:
            if not isinstance(comparisons, list):
                raise CORSDetectionError(
                    "comparisons must be a list of index pairs"
                )

            for pair in comparisons:
                if (
                    not isinstance(pair, (list, tuple))
                    or len(pair) != 2
                    or any(
                        isinstance(index, bool)
                        or not isinstance(index, int)
                        for index in pair
                    )
                ):
                    raise CORSDetectionError(
                        "Each comparison must contain two integer indexes"
                    )

                baseline_index, candidate_index = pair

                if (
                    baseline_index < 0
                    or candidate_index < 0
                    or baseline_index >= len(observations)
                    or candidate_index >= len(observations)
                    or baseline_index == candidate_index
                ):
                    raise CORSDetectionError(
                        "Comparison indexes must reference two "
                        "different existing observations"
                    )

                comparison_results.append(
                    self.compare(
                        observations[baseline_index],
                        observations[candidate_index],
                    )
                )

        warnings: list[str] = []

        if not comparison_results:
            warnings.append(
                "No baseline/candidate comparisons were supplied; "
                "origin-dependent behavior has not been evaluated"
            )

        if any(
            comparison.origin_dependent
            for comparison in comparison_results
        ):
            status = CORSObservationStatus.CANDIDATE
            warnings.append(
                "Origin-dependent response behavior requires review "
                "and browser validation"
            )
        elif any(
            observation.signals
            for observation in observations
        ):
            status = CORSObservationStatus.OBSERVED
        else:
            status = CORSObservationStatus.INCONCLUSIVE

        if any(
            observation.allow_credentials is True
            and observation.response_origin == "*"
            for observation in observations
        ):
            warnings.append(
                "Wildcard origin and credential support were both observed; "
                "this combination does not by itself authorize credentialed "
                "cross-origin reads in browsers"
            )

        if any(
            observation.request_origin is not None
            and observation.response_origin is not None
            and observation.response_origin == observation.request_origin
            for observation in observations
        ):
            status = CORSObservationStatus.NEEDS_MANUAL_VALIDATION
            warnings.append(
                "Origin reflection was observed; determine whether the "
                "reflected origin is trusted and whether sensitive "
                "cross-origin data is readable"
            )

        return CORSDetectionReport(
            endpoint=endpoint,
            observations=tuple(observations),
            comparisons=tuple(comparison_results),
            status=status,
            warnings=tuple(dict.fromkeys(warnings)),
        )

    @staticmethod
    def _normalize_headers(
        headers: Any,
    ) -> dict[str, tuple[str, ...]]:
        if isinstance(headers, dict):
            items = list(headers.items())
        elif isinstance(headers, (list, tuple)):
            items = list(headers)
        else:
            raise CORSDetectionError(
                "Response headers must be a dictionary or sequence "
                "of name/value pairs"
            )

        normalized: dict[str, list[str]] = {}

        for item in items:
            if not isinstance(item, (list, tuple)) or len(item) != 2:
                raise CORSDetectionError(
                    "Each response header must contain a name and value"
                )

            name, value = item

            if not isinstance(name, str) or not isinstance(value, str):
                raise CORSDetectionError(
                    "Response header names and values must be strings"
                )

            if not name or any(ord(char) < 33 for char in name):
                raise CORSDetectionError(
                    "Invalid response header name"
                )

            if any(char in value for char in ("\r", "\n", "\x00")):
                raise CORSDetectionError(
                    "Response header value contains invalid control characters"
                )

            key = name.casefold().strip()
            normalized.setdefault(key, []).append(value.strip())

        return {
            name: tuple(values)
            for name, values in normalized.items()
        }

    @staticmethod
    def _single_header(
        headers: dict[str, tuple[str, ...]],
        name: str,
    ) -> Optional[str]:
        values = headers.get(name, ())

        if not values:
            return None

        if len(values) != 1:
            return None

        return values[0]

    @staticmethod
    def _normalize_origin(
        origin: str,
        allow_null: bool = False,
    ) -> str:
        if not isinstance(origin, str) or not origin:
            raise CORSDetectionError(
                "Origin must be a non-empty string"
            )

        if any(ord(char) < 32 for char in origin):
            raise CORSDetectionError(
                "Origin contains control characters"
            )

        if origin == "null":
            if allow_null:
                return "null"

            raise CORSDetectionError(
                "The null origin is not accepted here"
            )

        try:
            parsed = urlsplit(origin)
            port = parsed.port
        except ValueError as exc:
            raise CORSDetectionError(
                f"Invalid Origin value: {exc}"
            ) from exc

        if (
            parsed.scheme.casefold() not in {"http", "https"}
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.path not in {"", "/"}
            or parsed.query
            or parsed.fragment
        ):
            raise CORSDetectionError(
                "Origin must contain only an HTTP or HTTPS scheme, "
                "host, and optional port"
            )

        scheme = parsed.scheme.casefold()
        hostname = parsed.hostname.casefold()

        if ":" in hostname:
            hostname = f"[{hostname}]"

        if port is None or (
            scheme == "http" and port == 80
        ) or (
            scheme == "https" and port == 443
        ):
            return f"{scheme}://{hostname}"

        return f"{scheme}://{hostname}:{port}"

    @classmethod
    def _validate_endpoint(cls, endpoint: str) -> str:
        if not isinstance(endpoint, str) or not endpoint.strip():
            raise CORSDetectionError(
                "endpoint must be a non-empty URL"
            )

        if any(ord(char) < 32 for char in endpoint):
            raise CORSDetectionError(
                "endpoint contains control characters"
            )

        try:
            parsed = urlsplit(endpoint)
            _ = parsed.port
        except ValueError as exc:
            raise CORSDetectionError(
                f"Invalid endpoint URL: {exc}"
            ) from exc

        if (
            parsed.scheme.casefold() not in {"http", "https"}
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
        ):
            raise CORSDetectionError(
                "endpoint must be an absolute HTTP or HTTPS URL "
                "without embedded credentials"
            )

        return endpoint

    def summary(self) -> dict[str, Any]:
        return {
            "module": "cors",
            "component": "detector",
            "mode": "response_analysis",
            "sends_requests": False,
            "limitations": (
                "Header observations do not establish browser-enforced "
                "cross-origin readability or vulnerability impact"
            ),
        }