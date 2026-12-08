from __future__ import annotations

import ipaddress
import re

from dataclasses import dataclass
from typing import Optional
from urllib.parse import urljoin, urlsplit, urlunsplit


class URLUtilityError(ValueError):
    """Raised when a URL is invalid or cannot be safely normalized."""


@dataclass(frozen=True)
class ParsedURL:
    original: str
    scheme: str
    host: str
    port: int
    path: str
    query: str
    fragment: str
    username: Optional[str] = None
    password: Optional[str] = None

    @property
    def effective_port(self) -> int:
        return self.port

    @property
    def is_secure(self) -> bool:
        return self.scheme == "https"

    @property
    def authority(self) -> str:
        host = _format_host(self.host)

        if self.port == _DEFAULT_PORTS[self.scheme]:
            return host

        return f"{host}:{self.port}"

    @property
    def origin(self) -> str:
        return f"{self.scheme}://{self.authority}"

    @property
    def path_and_query(self) -> str:
        result = self.path or "/"

        if self.query:
            result += f"?{self.query}"

        return result

    @property
    def normalized(self) -> str:
        return urlunsplit(
            (
                self.scheme,
                self.authority,
                self.path or "/",
                self.query,
                self.fragment,
            )
        )


_DEFAULT_PORTS = {
    "http": 80,
    "https": 443,
}

_VALID_SCHEMES = frozenset(_DEFAULT_PORTS)


def _format_host(host: str) -> str:
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return host.encode("idna").decode("ascii").lower()

    if address.version == 6:
        return f"[{address.compressed}]"

    return address.compressed


def _validate_raw_url(url: str) -> str:
    if not isinstance(url, str):
        raise URLUtilityError("URL must be a string")

    if not url:
        raise URLUtilityError("URL cannot be empty")

    if url != url.strip():
        raise URLUtilityError(
            "URL cannot contain leading or trailing whitespace"
        )

    if any(ord(character) < 32 or ord(character) == 127 for character in url):
        raise URLUtilityError("URL contains control characters")

    if "\\" in url:
        raise URLUtilityError("Backslashes are not permitted in URLs")

    return url


def parse_url(
    url: str,
    require_http: bool = True,
    allow_credentials: bool = False,
) -> ParsedURL:
    """
    Parse an absolute URL into normalized components.

    Only HTTP and HTTPS schemes are accepted by default.
    Credentials are rejected by default because URLs containing them
    can accidentally expose authentication material in logs or evidence.
    """
    url = _validate_raw_url(url)

    try:
        parsed = urlsplit(url)
    except ValueError as exc:
        raise URLUtilityError(f"Unable to parse URL: {exc}") from exc

    scheme = parsed.scheme.lower()

    if not scheme:
        raise URLUtilityError("URL must include a scheme")

    if require_http and scheme not in _VALID_SCHEMES:
        raise URLUtilityError(
            "Only HTTP and HTTPS URLs are supported"
        )

    if not parsed.netloc:
        raise URLUtilityError("URL must include a hostname")

    if parsed.hostname is None:
        raise URLUtilityError("URL hostname is missing")

    if parsed.username is not None or parsed.password is not None:
        if not allow_credentials:
            raise URLUtilityError(
                "URLs containing embedded credentials are not permitted"
            )

    try:
        host = parsed.hostname.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise URLUtilityError("Invalid internationalized hostname") from exc

    if not host:
        raise URLUtilityError("URL hostname is empty")

    try:
        address = ipaddress.ip_address(host)
        host = address.compressed
    except ValueError:
        if "%" in host:
            raise URLUtilityError(
                "Percent-encoded hostnames are not permitted"
            )

        if len(host) > 253:
            raise URLUtilityError("Hostname is too long")

        hostname = host.rstrip(".")

        if not hostname:
            raise URLUtilityError("Invalid hostname")

        for label in hostname.split("."):
            if (
                not label
                or len(label) > 63
                or not re.fullmatch(
                    r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?",
                    label,
                )
            ):
                raise URLUtilityError("Invalid hostname")

        host = hostname

    try:
        explicit_port = parsed.port
    except ValueError as exc:
        raise URLUtilityError(f"Invalid URL port: {exc}") from exc

    if scheme in _VALID_SCHEMES:
        port = (
            explicit_port
            if explicit_port is not None
            else _DEFAULT_PORTS[scheme]
        )

        if not 1 <= port <= 65535:
            raise URLUtilityError("URL port is outside the valid range")
    else:
        if explicit_port is None:
            raise URLUtilityError(
                "A port is required for non-HTTP URL schemes"
            )

        port = explicit_port

    return ParsedURL(
        original=url,
        scheme=scheme,
        host=host,
        port=port,
        path=parsed.path or "/",
        query=parsed.query,
        fragment=parsed.fragment,
        username=parsed.username,
        password=parsed.password,
    )


def normalize_url(
    url: str,
    remove_fragment: bool = False,
) -> str:
    """
    Normalize an absolute HTTP(S) URL.

    Hostname casing, IDNA representation, default ports, and empty paths
    are normalized. Query parameter order and path casing are preserved.
    """
    parsed = parse_url(url)

    fragment = "" if remove_fragment else parsed.fragment

    return urlunsplit(
        (
            parsed.scheme,
            parsed.authority,
            parsed.path or "/",
            parsed.query,
            fragment,
        )
    )


def get_origin(url: str) -> str:
    """Return the normalized scheme, hostname, and effective port."""
    return parse_url(url).origin


def get_hostname(url: str) -> str:
    """Return the normalized hostname without IPv6 brackets."""
    return parse_url(url).host


def get_port(url: str) -> int:
    """Return the effective port, including the scheme default."""
    return parse_url(url).port


def get_scheme(url: str) -> str:
    """Return the normalized URL scheme."""
    return parse_url(url).scheme


def get_path(url: str) -> str:
    """Return the URL path, using '/' for an empty path."""
    return parse_url(url).path or "/"


def get_query(url: str) -> str:
    """Return the raw query string without the leading question mark."""
    return parse_url(url).query


def get_fragment(url: str) -> str:
    """Return the fragment without the leading hash."""
    return parse_url(url).fragment


def is_absolute_url(url: str) -> bool:
    """Return whether the input is an absolute HTTP(S) URL."""
    try:
        parse_url(url)
        return True
    except (URLUtilityError, TypeError):
        return False


def is_same_origin(first_url: str, second_url: str) -> bool:
    """
    Compare two URLs using the browser same-origin tuple:
    scheme, normalized hostname, and effective port.
    """
    first = parse_url(first_url)
    second = parse_url(second_url)

    return (
        first.scheme == second.scheme
        and first.host == second.host
        and first.port == second.port
    )


def is_same_host(first_url: str, second_url: str) -> bool:
    """Compare normalized hostnames, ignoring scheme and port."""
    first = parse_url(first_url)
    second = parse_url(second_url)

    return first.host == second.host


def resolve_url(base_url: str, reference: str) -> str:
    """
    Resolve a relative reference against an absolute HTTP(S) base URL.

    The result is parsed and validated, but scope authorization remains
    the responsibility of ScopeManager.
    """
    base = normalize_url(base_url)

    if not isinstance(reference, str):
        raise URLUtilityError("URL reference must be a string")

    if any(
        ord(character) < 32 or ord(character) == 127
        for character in reference
    ):
        raise URLUtilityError(
            "URL reference contains control characters"
        )

    try:
        resolved = urljoin(base, reference)
    except ValueError as exc:
        raise URLUtilityError(
            f"Unable to resolve URL reference: {exc}"
        ) from exc

    return normalize_url(resolved)


def remove_fragment(url: str) -> str:
    """Return a normalized URL without its fragment."""
    return normalize_url(url, remove_fragment=True)


def is_default_port(url: str) -> bool:
    """Return whether the URL uses its scheme's default port."""
    parsed = parse_url(url)

    return parsed.port == _DEFAULT_PORTS[parsed.scheme]


def is_ip_address(host: str) -> bool:
    """Return whether a hostname string represents an IP address."""
    if not isinstance(host, str) or not host:
        return False

    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def normalize_host(host: str) -> str:
    """
    Normalize a hostname or IP address without accepting URL syntax.
    """
    if not isinstance(host, str):
        raise URLUtilityError("Host must be a string")

    host = host.strip()

    if not host:
        raise URLUtilityError("Host cannot be empty")

    if any(character in host for character in "/\\?#@"):
        raise URLUtilityError(
            "Host must not contain URL components"
        )

    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]

    try:
        return ipaddress.ip_address(host).compressed
    except ValueError:
        pass

    try:
        normalized = host.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise URLUtilityError("Invalid hostname") from exc

    normalized = normalized.rstrip(".")

    if not normalized or len(normalized) > 253:
        raise URLUtilityError("Invalid hostname")

    for label in normalized.split("."):
        if (
            not label
            or len(label) > 63
            or not re.fullmatch(
                r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?",
                label,
            )
        ):
            raise URLUtilityError("Invalid hostname")

    return normalized