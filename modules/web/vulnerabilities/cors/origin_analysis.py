from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any, Optional


class CORSHeaderAnalysisError(ValueError):
    """Raised when CORS header analysis receives invalid input."""


class CORSHeaderSignal(str, Enum):
    ALLOW_ORIGIN_WILDCARD = "allow_origin_wildcard"
    ALLOW_ORIGIN_REFLECTION = "allow_origin_reflection"
    ALLOW_ORIGIN_NULL = "allow_origin_null"
    ALLOW_CREDENTIALS = "allow_credentials"
    ALLOW_METHODS = "allow_methods"
    ALLOW_HEADERS = "allow_headers"
    EXPOSE_HEADERS = "expose_headers"
    MAX_AGE = "max_age"
    VARY_ORIGIN = "vary_origin"
    INVALID_ALLOW_ORIGIN = "invalid_allow_origin"
    DUPLICATE_ALLOW_ORIGIN = "duplicate_allow_origin"
    INVALID_ALLOW_CREDENTIALS = "invalid_allow_credentials"
    DUPLICATE_ALLOW_CREDENTIALS = "duplicate_allow_credentials"


@dataclass(frozen=True)
class CORSHeaderObservation:
    name: str
    present: bool
    values: tuple[str, ...]

    def summary(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "present": self.present,
            "value_count": len(self.values),
        }


@dataclass(frozen=True)
class CORSHeaderIssue:
    signal: CORSHeaderSignal
    severity: str
    description: str
    rationale: str
    requires_contextual_review: bool = True

    def summary(self) -> dict[str, Any]:
        return {
            "signal": self.signal.value,
            "severity": self.severity,
            "description": self.description,
            "rationale": self.rationale,
            "requires_contextual_review": self.requires_contextual_review,
        }


@dataclass(frozen=True)
class CORSHeaderAnalysis:
    allow_origin: CORSHeaderObservation
    allow_credentials: CORSHeaderObservation
    allow_methods: CORSHeaderObservation
    allow_headers: CORSHeaderObservation
    expose_headers: CORSHeaderObservation
    max_age: CORSHeaderObservation
    vary: CORSHeaderObservation
    normalized_allow_origin: Optional[str]
    credentials_enabled: Optional[bool]
    allowed_methods: tuple[str, ...]
    allowed_headers: tuple[str, ...]
    exposed_headers: tuple[str, ...]
    vary_origin: bool
    signals: tuple[CORSHeaderSignal, ...]
    issues: tuple[CORSHeaderIssue, ...]
    warnings: tuple[str, ...]

    @property
    def has_cors_headers(self) -> bool:
        return any(
            observation.present
            for observation in (
                self.allow_origin,
                self.allow_credentials,
                self.allow_methods,
                self.allow_headers,
                self.expose_headers,
                self.max_age,
            )
        )

    @property
    def allows_any_origin(self) -> bool:
        return self.normalized_allow_origin == "*"

    @property
    def allows_null_origin(self) -> bool:
        return self.normalized_allow_origin == "null"

    @property
    def credentialed_wildcard_combination(self) -> bool:
        return (
            self.allows_any_origin
            and self.credentials_enabled is True
        )

    def summary(self) -> dict[str, Any]:
        return {
            "has_cors_headers": self.has_cors_headers,
            "normalized_allow_origin": self.normalized_allow_origin,
            "credentials_enabled": self.credentials_enabled,
            "allows_any_origin": self.allows_any_origin,
            "allows_null_origin": self.allows_null_origin,
            "credentialed_wildcard_combination": (
                self.credentialed_wildcard_combination
            ),
            "allowed_methods": list(self.allowed_methods),
            "allowed_headers": list(self.allowed_headers),
            "exposed_headers": list(self.exposed_headers),
            "vary_origin": self.vary_origin,
            "observations": {
                "allow_origin": self.allow_origin.summary(),
                "allow_credentials": self.allow_credentials.summary(),
                "allow_methods": self.allow_methods.summary(),
                "allow_headers": self.allow_headers.summary(),
                "expose_headers": self.expose_headers.summary(),
                "max_age": self.max_age.summary(),
                "vary": self.vary.summary(),
            },
            "signals": sorted(signal.value for signal in self.signals),
            "issues": [issue.summary() for issue in self.issues],
            "warnings": list(self.warnings),
        }


class CORSHeaderAnalyzer:
    """
    Passively analyze CORS-related response headers.

    This component does not send requests and does not establish whether
    a browser can read sensitive cross-origin responses. Actual behavior
    depends on the request Origin, credentials mode, preflight behavior,
    browser enforcement, and application data.
    """

    _HEADER_NAMES = {
        "allow_origin": "access-control-allow-origin",
        "allow_credentials": "access-control-allow-credentials",
        "allow_methods": "access-control-allow-methods",
        "allow_headers": "access-control-allow-headers",
        "expose_headers": "access-control-expose-headers",
        "max_age": "access-control-max-age",
        "vary": "vary",
    }

    def analyze(
        self,
        headers: (
            dict[str, str]
            | list[tuple[str, str]]
            | tuple[tuple[str, str], ...]
        ),
        request_origin: Optional[str] = None,
    ) -> CORSHeaderAnalysis:
        normalized = self._normalize_headers(headers)

        values = {
            key: tuple(normalized.get(header_name, ()))
            for key, header_name in self._HEADER_NAMES.items()
        }

        signals: set[CORSHeaderSignal] = set()
        issues: list[CORSHeaderIssue] = []
        warnings: list[str] = []

        allow_origin_values = values["allow_origin"]
        allow_credentials_values = values["allow_credentials"]

        normalized_allow_origin: Optional[str] = None
        credentials_enabled: Optional[bool] = None

        if len(allow_origin_values) > 1:
            signals.add(CORSHeaderSignal.DUPLICATE_ALLOW_ORIGIN)
            issues.append(
                CORSHeaderIssue(
                    signal=CORSHeaderSignal.DUPLICATE_ALLOW_ORIGIN,
                    severity="medium",
                    description=(
                        "Multiple Access-Control-Allow-Origin values "
                        "were observed"
                    ),
                    rationale=(
                        "Multiple or conflicting origin values can result "
                        "in invalid or inconsistent CORS behavior"
                    ),
                )
            )

        if len(allow_origin_values) == 1:
            candidate_origin = allow_origin_values[0].strip()

            if self._is_valid_allow_origin(candidate_origin):
                normalized_allow_origin = candidate_origin

                if candidate_origin == "*":
                    signals.add(
                        CORSHeaderSignal.ALLOW_ORIGIN_WILDCARD
                    )

                elif candidate_origin == "null":
                    signals.add(
                        CORSHeaderSignal.ALLOW_ORIGIN_NULL
                    )

                if (
                    request_origin is not None
                    and candidate_origin == request_origin
                    and candidate_origin not in {"*", "null"}
                ):
                    signals.add(
                        CORSHeaderSignal.ALLOW_ORIGIN_REFLECTION
                    )
            else:
                signals.add(
                    CORSHeaderSignal.INVALID_ALLOW_ORIGIN
                )
                issues.append(
                    CORSHeaderIssue(
                        signal=CORSHeaderSignal.INVALID_ALLOW_ORIGIN,
                        severity="medium",
                        description=(
                            "Access-Control-Allow-Origin contains "
                            "an invalid or ambiguous value"
                        ),
                        rationale=(
                            "The value does not match the expected "
                            "single-origin or wildcard format"
                        ),
                    )
                )

        elif len(allow_origin_values) == 0:
            normalized_allow_origin = None

        if len(allow_credentials_values) > 1:
            signals.add(
                CORSHeaderSignal.DUPLICATE_ALLOW_CREDENTIALS
            )
            issues.append(
                CORSHeaderIssue(
                    signal=CORSHeaderSignal.DUPLICATE_ALLOW_CREDENTIALS,
                    severity="medium",
                    description=(
                        "Multiple Access-Control-Allow-Credentials "
                        "values were observed"
                    ),
                    rationale=(
                        "Conflicting values make the effective "
                        "credential policy ambiguous"
                    ),
                )
            )

        if len(allow_credentials_values) == 1:
            credentials_value = allow_credentials_values[0].strip()

            if credentials_value.casefold() == "true":
                credentials_enabled = True
                signals.add(CORSHeaderSignal.ALLOW_CREDENTIALS)

            elif credentials_value.casefold() == "false":
                credentials_enabled = False

            else:
                signals.add(
                    CORSHeaderSignal.INVALID_ALLOW_CREDENTIALS
                )
                issues.append(
                    CORSHeaderIssue(
                        signal=CORSHeaderSignal.INVALID_ALLOW_CREDENTIALS,
                        severity="low",
                        description=(
                            "Access-Control-Allow-Credentials has "
                            "an unrecognized value"
                        ),
                        rationale=(
                            "Browsers require the exact value 'true' "
                            "to enable credentialed CORS responses"
                        ),
                    )
                )

        allowed_methods = self._parse_token_list(
            values["allow_methods"],
            "Access-Control-Allow-Methods",
            warnings,
        )
        allowed_headers = self._parse_token_list(
            values["allow_headers"],
            "Access-Control-Allow-Headers",
            warnings,
        )
        exposed_headers = self._parse_token_list(
            values["expose_headers"],
            "Access-Control-Expose-Headers",
            warnings,
        )

        if values["allow_methods"]:
            signals.add(CORSHeaderSignal.ALLOW_METHODS)

        if values["allow_headers"]:
            signals.add(CORSHeaderSignal.ALLOW_HEADERS)

        if values["expose_headers"]:
            signals.add(CORSHeaderSignal.EXPOSE_HEADERS)

        if values["max_age"]:
            signals.add(CORSHeaderSignal.MAX_AGE)

        vary_tokens = {
            token.strip().casefold()
            for value in values["vary"]
            for token in value.split(",")
            if token.strip()
        }
        vary_origin = "origin" in vary_tokens

        if vary_origin:
            signals.add(CORSHeaderSignal.VARY_ORIGIN)

        if (
            normalized_allow_origin == "*"
            and credentials_enabled is True
        ):
            warnings.append(
                "Wildcard Access-Control-Allow-Origin combined with "
                "Access-Control-Allow-Credentials: true does not authorize "
                "credentialed cross-origin reads in browsers"
            )

        if normalized_allow_origin == "null":
            issues.append(
                CORSHeaderIssue(
                    signal=CORSHeaderSignal.ALLOW_ORIGIN_NULL,
                    severity="medium",
                    description=(
                        "The response explicitly allows the null origin"
                    ),
                    rationale=(
                        "Documents with opaque origins can serialize "
                        "their Origin as null; trust decisions require "
                        "contextual review"
                    ),
                )
            )

        if (
            normalized_allow_origin is not None
            and normalized_allow_origin != "*"
            and not vary_origin
        ):
            warnings.append(
                "A specific Access-Control-Allow-Origin value is present "
                "without Vary: Origin; investigate caching behavior if "
                "the response varies by request origin"
            )

        if request_origin is not None:
            if not isinstance(request_origin, str) or not request_origin:
                raise CORSHeaderAnalysisError(
                    "request_origin must be a non-empty string or None"
                )

            if (
                normalized_allow_origin is not None
                and normalized_allow_origin not in {"*", "null"}
                and normalized_allow_origin != request_origin
            ):
                warnings.append(
                    "The response origin does not match the supplied "
                    "request Origin"
                )

        if (
            normalized_allow_origin is not None
            and normalized_allow_origin != "*"
            and normalized_allow_origin != "null"
            and not self._is_valid_allow_origin(normalized_allow_origin)
        ):
            warnings.append(
                "The effective Access-Control-Allow-Origin value "
                "requires additional validation"
            )

        return CORSHeaderAnalysis(
            allow_origin=self._observation(
                "Access-Control-Allow-Origin",
                allow_origin_values,
            ),
            allow_credentials=self._observation(
                "Access-Control-Allow-Credentials",
                allow_credentials_values,
            ),
            allow_methods=self._observation(
                "Access-Control-Allow-Methods",
                values["allow_methods"],
            ),
            allow_headers=self._observation(
                "Access-Control-Allow-Headers",
                values["allow_headers"],
            ),
            expose_headers=self._observation(
                "Access-Control-Expose-Headers",
                values["expose_headers"],
            ),
            max_age=self._observation(
                "Access-Control-Max-Age",
                values["max_age"],
            ),
            vary=self._observation(
                "Vary",
                values["vary"],
            ),
            normalized_allow_origin=normalized_allow_origin,
            credentials_enabled=credentials_enabled,
            allowed_methods=allowed_methods,
            allowed_headers=allowed_headers,
            exposed_headers=exposed_headers,
            vary_origin=vary_origin,
            signals=tuple(sorted(signals, key=lambda item: item.value)),
            issues=tuple(issues),
            warnings=tuple(dict.fromkeys(warnings)),
        )

    def analyze_response(self, response: Any) -> CORSHeaderAnalysis:
        """Analyze headers from a shared HttpResponse instance."""
        if not hasattr(response, "headers"):
            raise CORSHeaderAnalysisError(
                "Response must expose a headers attribute"
            )

        return self.analyze(response.headers)

    @staticmethod
    def _observation(
        name: str,
        values: tuple[str, ...],
    ) -> CORSHeaderObservation:
        return CORSHeaderObservation(
            name=name,
            present=bool(values),
            values=values,
        )

    @staticmethod
    def _normalize_headers(
        headers: (
            dict[str, str]
            | list[tuple[str, str]]
            | tuple[tuple[str, str], ...]
        ),
    ) -> dict[str, list[str]]:
        if isinstance(headers, dict):
            items = list(headers.items())
        elif isinstance(headers, (list, tuple)):
            items = list(headers)
        else:
            raise CORSHeaderAnalysisError(
                "headers must be a dictionary or sequence of name/value pairs"
            )

        normalized: dict[str, list[str]] = {}

        for item in items:
            if not isinstance(item, (list, tuple)) or len(item) != 2:
                raise CORSHeaderAnalysisError(
                    "Each header entry must contain a name and value"
                )

            name, value = item

            if not isinstance(name, str) or not isinstance(value, str):
                raise CORSHeaderAnalysisError(
                    "Header names and values must be strings"
                )

            if not name or any(
                ord(char) < 33 or ord(char) > 126
                for char in name
            ):
                raise CORSHeaderAnalysisError(
                    "Header name contains invalid characters"
                )

            if any(char in value for char in ("\r", "\n", "\x00")):
                raise CORSHeaderAnalysisError(
                    "Header value contains invalid control characters"
                )

            key = name.casefold().strip()
            normalized.setdefault(key, []).append(value.strip())

        return normalized

    @staticmethod
    def _is_valid_allow_origin(value: str) -> bool:
        if not value or value != value.strip():
            return False

        if value in {"*", "null"}:
            return True

        if any(char in value for char in (" ", "\t", ",", ";")):
            return False

        try:
            from urllib.parse import urlsplit

            parsed = urlsplit(value)
            _ = parsed.port
        except ValueError:
            return False

        return bool(
            parsed.scheme.casefold() in {"http", "https"}
            and parsed.hostname
            and parsed.path in {"", "/"}
            and not parsed.query
            and not parsed.fragment
            and parsed.username is None
            and parsed.password is None
        )

    @staticmethod
    def _parse_token_list(
        values: tuple[str, ...],
        header_name: str,
        warnings: list[str],
    ) -> tuple[str, ...]:
        if not values:
            return ()

        tokens: list[str] = []

        for value in values:
            for raw_token in value.split(","):
                token = raw_token.strip()

                if not token:
                    continue

                if any(
                    ord(char) < 33 or ord(char) > 126
                    for char in token
                ):
                    warnings.append(
                        f"{header_name} contains an invalid token"
                    )
                    continue

                tokens.append(token)

        return tuple(dict.fromkeys(tokens))

    def summary(self) -> dict[str, Any]:
        return {
            "module": "cors",
            "component": "header_analysis",
            "mode": "passive",
            "scope": (
                "Access-Control-Allow-* headers and Vary: Origin"
            ),
            "limitations": (
                "Header analysis alone does not establish browser-enforced "
                "cross-origin access or sensitive data exposure"
            ),
        }