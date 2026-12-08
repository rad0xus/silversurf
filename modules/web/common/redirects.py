from __future__ import annotations

from dataclasses import dataclass
from typing import Optional
from urllib.parse import urljoin, urlsplit


class RedirectAnalysisError(ValueError):
    """Raised when redirect information cannot be analyzed."""


@dataclass(frozen=True)
class RedirectHop:
    source_url: str
    destination_url: str
    status_code: Optional[int] = None
    location_header: Optional[str] = None
    same_origin: Optional[bool] = None
    scheme_downgrade: bool = False


@dataclass(frozen=True)
class RedirectAnalysis:
    original_url: str
    final_url: str
    hops: tuple[RedirectHop, ...]
    is_redirected: bool
    has_external_redirect: bool
    has_scheme_downgrade: bool
    loop_detected: bool

    @property
    def redirect_count(self) -> int:
        return len(self.hops)

    @property
    def destinations(self) -> tuple[str, ...]:
        return tuple(hop.destination_url for hop in self.hops)

    def summary(self) -> dict[str, object]:
        return {
            "original_url": self.original_url,
            "final_url": self.final_url,
            "redirect_count": self.redirect_count,
            "is_redirected": self.is_redirected,
            "has_external_redirect": self.has_external_redirect,
            "has_scheme_downgrade": self.has_scheme_downgrade,
            "loop_detected": self.loop_detected,
        }


_REDIRECT_STATUS_CODES = frozenset({301, 302, 303, 307, 308})


def _validate_url(url: str) -> str:
    if not isinstance(url, str) or not url.strip():
        raise RedirectAnalysisError("URL must be a non-empty string")

    if url != url.strip():
        raise RedirectAnalysisError("URL contains surrounding whitespace")

    if any(ord(character) < 32 or ord(character) == 127 for character in url):
        raise RedirectAnalysisError("URL contains control characters")

    try:
        parsed = urlsplit(url)
        if parsed.scheme.lower() not in {"http", "https"}:
            raise RedirectAnalysisError("Only HTTP(S) URLs are supported")
        if not parsed.hostname:
            raise RedirectAnalysisError("URL hostname is missing")
        parsed.port
    except ValueError as exc:
        raise RedirectAnalysisError(f"Invalid URL: {exc}") from exc

    return url


def _origin(url: str) -> tuple[str, str, int]:
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").encode("idna").decode("ascii").lower()
    port = parsed.port

    if port is None:
        port = 443 if scheme == "https" else 80

    return scheme, host, port


def _resolve_location(source_url: str, location: str) -> str:
    if not isinstance(location, str) or not location.strip():
        raise RedirectAnalysisError("Redirect Location is empty")

    if any(ord(character) < 32 or ord(character) == 127 for character in location):
        raise RedirectAnalysisError(
            "Redirect Location contains control characters"
        )

    try:
        destination = urljoin(source_url, location.strip())
    except ValueError as exc:
        raise RedirectAnalysisError(
            f"Unable to resolve redirect destination: {exc}"
        ) from exc

    return _validate_url(destination)


def analyze_redirect_chain(
    original_url: str,
    redirect_history: tuple[str, ...] | list[str],
    final_url: Optional[str] = None,
    status_codes: Optional[tuple[int, ...] | list[int]] = None,
) -> RedirectAnalysis:
    """
    Analyze a redirect history supplied by the HTTP client.

    redirect_history must contain the URLs visited before the final response,
    in chronological order. This function does not issue network requests
    or determine whether a destination is authorized.
    """
    original_url = _validate_url(original_url)

    if not isinstance(redirect_history, (tuple, list)):
        raise RedirectAnalysisError(
            "Redirect history must be a tuple or list"
        )

    if status_codes is not None:
        if not isinstance(status_codes, (tuple, list)):
            raise RedirectAnalysisError(
                "Status codes must be a tuple or list"
            )

        if len(status_codes) != len(redirect_history):
            raise RedirectAnalysisError(
                "Status code count must match redirect history length"
            )

        for status in status_codes:
            if (
                not isinstance(status, int)
                or isinstance(status, bool)
                or status not in _REDIRECT_STATUS_CODES
            ):
                raise RedirectAnalysisError(
                    "Redirect history contains an invalid status code"
                )

    visited = [original_url]
    hops: list[RedirectHop] = []
    loop_detected = False
    has_external_redirect = False
    has_scheme_downgrade = False

    current_url = original_url

    for index, next_url in enumerate(redirect_history):
        next_url = _validate_url(next_url)

        source_origin = _origin(current_url)
        destination_origin = _origin(next_url)

        same_origin = source_origin == destination_origin
        scheme_downgrade = (
            source_origin[0] == "https"
            and destination_origin[0] == "http"
        )

        if not same_origin:
            has_external_redirect = True

        if scheme_downgrade:
            has_scheme_downgrade = True

        if next_url in visited:
            loop_detected = True

        status_code = (
            status_codes[index]
            if status_codes is not None
            else None
        )

        hops.append(
            RedirectHop(
                source_url=current_url,
                destination_url=next_url,
                status_code=status_code,
                same_origin=same_origin,
                scheme_downgrade=scheme_downgrade,
            )
        )

        visited.append(next_url)
        current_url = next_url

    if final_url is not None:
        final_url = _validate_url(final_url)

        if final_url != current_url:
            source_origin = _origin(current_url)
            destination_origin = _origin(final_url)

            same_origin = source_origin == destination_origin
            scheme_downgrade = (
                source_origin[0] == "https"
                and destination_origin[0] == "http"
            )

            if not same_origin:
                has_external_redirect = True

            if scheme_downgrade:
                has_scheme_downgrade = True

            if final_url in visited:
                loop_detected = True

            hops.append(
                RedirectHop(
                    source_url=current_url,
                    destination_url=final_url,
                    same_origin=same_origin,
                    scheme_downgrade=scheme_downgrade,
                )
            )

            visited.append(final_url)

        current_url = final_url

    return RedirectAnalysis(
        original_url=original_url,
        final_url=current_url,
        hops=tuple(hops),
        is_redirected=bool(hops),
        has_external_redirect=has_external_redirect,
        has_scheme_downgrade=has_scheme_downgrade,
        loop_detected=loop_detected,
    )


def resolve_redirect(
    source_url: str,
    location_header: str,
) -> str:
    """Resolve and validate a Location header against its source URL."""
    source_url = _validate_url(source_url)
    return _resolve_location(source_url, location_header)


def is_redirect_status(status_code: int) -> bool:
    """Return whether a status code represents a standard HTTP redirect."""
    return (
        isinstance(status_code, int)
        and not isinstance(status_code, bool)
        and status_code in _REDIRECT_STATUS_CODES
    )


def compare_redirect_origins(
    first_url: str,
    second_url: str,
) -> bool:
    """Return whether two URLs share the same scheme, host, and port."""
    first_url = _validate_url(first_url)
    second_url = _validate_url(second_url)

    return _origin(first_url) == _origin(second_url)