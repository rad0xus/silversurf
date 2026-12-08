from __future__ import annotations

from dataclasses import dataclass
from typing import Optional


class HeaderParsingError(ValueError):
    """Raised when HTTP header data is invalid."""


@dataclass(frozen=True)
class HeaderObservation:
    name: str
    value: str
    category: str
    security_relevant: bool = False


@dataclass(frozen=True)
class HeaderAnalysis:
    observations: tuple[HeaderObservation, ...]

    @property
    def names(self) -> tuple[str, ...]:
        return tuple(item.name for item in self.observations)

    def find(self, name: str) -> tuple[HeaderObservation, ...]:
        normalized = name.lower()
        return tuple(
            item for item in self.observations
            if item.name.lower() == normalized
        )

    def summary(self) -> dict[str, object]:
        return {
            "header_count": len(self.observations),
            "security_relevant_count": sum(
                item.security_relevant for item in self.observations
            ),
            "categories": sorted({
                item.category for item in self.observations
            }),
        }


_SECURITY_HEADERS = {
    "content-security-policy": "content_security_policy",
    "content-security-policy-report-only": "content_security_policy",
    "strict-transport-security": "transport_security",
    "x-content-type-options": "content_type_protection",
    "x-frame-options": "framing_protection",
    "referrer-policy": "referrer_policy",
    "permissions-policy": "permissions_policy",
    "cross-origin-opener-policy": "cross_origin_isolation",
    "cross-origin-embedder-policy": "cross_origin_isolation",
    "cross-origin-resource-policy": "cross_origin_resource_policy",
    "cache-control": "caching",
    "set-cookie": "cookies",
    "access-control-allow-origin": "cors",
    "access-control-allow-credentials": "cors",
    "access-control-allow-methods": "cors",
    "access-control-allow-headers": "cors",
    "access-control-expose-headers": "cors",
    "access-control-max-age": "cors",
    "www-authenticate": "authentication",
    "proxy-authenticate": "authentication",
}


def _normalize_name(name: str) -> str:
    if not isinstance(name, str):
        raise HeaderParsingError("Header name must be a string")

    normalized = name.strip()

    if not normalized:
        raise HeaderParsingError("Header name cannot be empty")

    if any(
        character in normalized
        for character in "\r\n:"
    ):
        raise HeaderParsingError("Invalid HTTP header name")

    if any(ord(character) < 33 or ord(character) > 126 for character in normalized):
        raise HeaderParsingError("Header name contains invalid characters")

    return normalized.lower()


def _validate_value(value: str) -> str:
    if not isinstance(value, str):
        raise HeaderParsingError("Header value must be a string")

    if "\r" in value or "\n" in value:
        raise HeaderParsingError(
            "Header value contains prohibited line breaks"
        )

    return value.strip()


def normalize_headers(
    headers: dict[str, str],
) -> dict[str, str]:
    """
    Normalize header names to lowercase.

    Duplicate names with different casing are combined with a comma.
    This is a convenience representation only: Set-Cookie must be
    preserved as separate values by the underlying HTTP response layer.
    """
    if not isinstance(headers, dict):
        raise HeaderParsingError("Headers must be a dictionary")

    normalized: dict[str, str] = {}

    for name, value in headers.items():
        key = _normalize_name(name)
        item = _validate_value(value)

        if key in normalized:
            normalized[key] = f"{normalized[key]}, {item}"
        else:
            normalized[key] = item

    return normalized


def analyze_headers(
    headers: dict[str, str],
) -> HeaderAnalysis:
    """Classify response headers without making vulnerability claims."""
    normalized = normalize_headers(headers)
    observations: list[HeaderObservation] = []

    for name, value in normalized.items():
        category = _SECURITY_HEADERS.get(name, "general")

        observations.append(
            HeaderObservation(
                name=name,
                value=value,
                category=category,
                security_relevant=category != "general",
            )
        )

    return HeaderAnalysis(observations=tuple(observations))


def get_header(
    headers: dict[str, str],
    name: str,
) -> Optional[str]:
    """Retrieve a header value using case-insensitive matching."""
    if not isinstance(headers, dict):
        raise HeaderParsingError("Headers must be a dictionary")

    normalized_name = _normalize_name(name)

    for key, value in headers.items():
        if _normalize_name(key) == normalized_name:
            return _validate_value(value)

    return None


def get_security_headers(
    headers: dict[str, str],
) -> dict[str, str]:
    """Return only headers classified as security-relevant."""
    normalized = normalize_headers(headers)

    return {
        name: value
        for name, value in normalized.items()
        if name in _SECURITY_HEADERS
    }


def inspect_header_presence(
    headers: dict[str, str],
) -> dict[str, bool]:
    """
    Report the presence of common security headers.

    Presence alone does not establish that a policy is correctly configured
    or effective.
    """
    normalized = normalize_headers(headers)

    expected = (
        "content-security-policy",
        "strict-transport-security",
        "x-content-type-options",
        "x-frame-options",
        "referrer-policy",
        "permissions-policy",
    )

    return {
        name: name in normalized
        for name in expected
    }


def parse_cache_control(
    value: Optional[str],
) -> dict[str, Optional[str]]:
    """Parse Cache-Control directives into a simple lookup dictionary."""
    if value is None:
        return {}

    value = _validate_value(value)
    directives: dict[str, Optional[str]] = {}

    for item in value.split(","):
        item = item.strip()

        if not item:
            continue

        if "=" in item:
            name, directive_value = item.split("=", 1)
            name = name.strip().lower()
            directive_value = directive_value.strip().strip('"')
        else:
            name = item.lower()
            directive_value = None

        if not name:
            continue

        directives[name] = directive_value

    return directives


def parse_vary_header(
    value: Optional[str],
) -> tuple[str, ...]:
    """Parse Vary into normalized header names."""
    if value is None:
        return ()

    value = _validate_value(value)

    return tuple(
        dict.fromkeys(
            item.strip().lower()
            for item in value.split(",")
            if item.strip()
        )
    )


def parse_csp_directives(
    value: Optional[str],
) -> dict[str, tuple[str, ...]]:
    """
    Parse a Content-Security-Policy value into directives.

    This parser preserves directive values and does not determine whether
    the policy is secure or effective in a browser.
    """
    if value is None:
        return {}

    value = _validate_value(value)
    directives: dict[str, tuple[str, ...]] = {}

    for segment in value.split(";"):
        parts = segment.strip().split()

        if not parts:
            continue

        name = parts[0].lower()

        if name in directives:
            # Preserve the first occurrence; browsers generally ignore
            # duplicate directives within a policy.
            continue

        directives[name] = tuple(parts[1:])

    return directives


def parse_hsts_header(
    value: Optional[str],
) -> dict[str, Optional[str]]:
    """Parse Strict-Transport-Security directives."""
    if value is None:
        return {}

    value = _validate_value(value)
    directives: dict[str, Optional[str]] = {}

    for item in value.split(";"):
        item = item.strip()

        if not item:
            continue

        if "=" in item:
            name, directive_value = item.split("=", 1)
            directives[name.strip().lower()] = (
                directive_value.strip().strip('"')
            )
        else:
            directives[item.lower()] = None

    return directives


def parse_allow_origin(
    value: Optional[str],
) -> Optional[str]:
    """Return the normalized Access-Control-Allow-Origin value."""
    if value is None:
        return None

    value = _validate_value(value)

    return value or None


def has_credentialed_cors(
    headers: dict[str, str],
) -> bool:
    """
    Check whether the response advertises credentialed CORS.

    This is only a header-level observation. Browser enforcement and the
    requesting origin must be evaluated separately.
    """
    allow_credentials = get_header(
        headers,
        "Access-Control-Allow-Credentials",
    )
    allow_origin = get_header(
        headers,
        "Access-Control-Allow-Origin",
    )

    return (
        allow_credentials is not None
        and allow_credentials.lower() == "true"
        and allow_origin is not None
        and allow_origin != "*"
    )