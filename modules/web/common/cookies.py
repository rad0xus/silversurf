from __future__ import annotations

from dataclasses import dataclass
from http.cookies import SimpleCookie
from typing import Optional


class CookieParsingError(ValueError):
    """Raised when cookie data cannot be parsed."""


@dataclass(frozen=True)
class CookieObservation:
    name: str
    value: str
    domain: Optional[str] = None
    path: Optional[str] = None
    expires: Optional[str] = None
    max_age: Optional[str] = None
    secure: bool = False
    http_only: bool = False
    same_site: Optional[str] = None
    partitioned: bool = False
    host_only: bool = True
    source: str = "response"

    @property
    def has_expiry(self) -> bool:
        return self.expires is not None or self.max_age is not None

    @property
    def is_session_cookie(self) -> bool:
        return not self.has_expiry


@dataclass(frozen=True)
class CookieAnalysis:
    cookies: tuple[CookieObservation, ...]

    @property
    def names(self) -> tuple[str, ...]:
        return tuple(cookie.name for cookie in self.cookies)

    @property
    def count(self) -> int:
        return len(self.cookies)

    def find(self, name: str) -> tuple[CookieObservation, ...]:
        normalized = name.lower()
        return tuple(
            cookie
            for cookie in self.cookies
            if cookie.name.lower() == normalized
        )

    def summary(self) -> dict[str, object]:
        return {
            "count": self.count,
            "secure_count": sum(cookie.secure for cookie in self.cookies),
            "http_only_count": sum(
                cookie.http_only for cookie in self.cookies
            ),
            "same_site_count": sum(
                cookie.same_site is not None for cookie in self.cookies
            ),
            "session_count": sum(
                cookie.is_session_cookie for cookie in self.cookies
            ),
        }


def _validate_cookie_header(value: str) -> str:
    if not isinstance(value, str):
        raise CookieParsingError("Cookie header must be a string")

    if not value.strip():
        raise CookieParsingError("Cookie header cannot be empty")

    if "\r" in value or "\n" in value:
        raise CookieParsingError(
            "Cookie header contains prohibited line breaks"
        )

    return value.strip()


def _extract_cookie_attributes(morsel) -> CookieObservation:
    same_site = morsel["samesite"].strip() or None

    if same_site is not None:
        same_site = same_site.lower()

    domain = morsel["domain"].strip() or None
    path = morsel["path"].strip() or None
    expires = morsel["expires"].strip() or None
    max_age = morsel["max-age"].strip() or None

    return CookieObservation(
        name=morsel.key,
        value=morsel.value,
        domain=domain,
        path=path,
        expires=expires,
        max_age=max_age,
        secure=bool(morsel["secure"]),
        http_only=bool(morsel["httponly"]),
        same_site=same_site,
        partitioned=bool(morsel["partitioned"]),
        host_only=domain is None,
    )


def parse_set_cookie(
    header_value: str,
) -> tuple[CookieObservation, ...]:
    """
    Parse one Set-Cookie header value.

    Call this separately for each Set-Cookie header. Combining multiple
    Set-Cookie values with commas is unsafe because Expires attributes
    can themselves contain commas.
    """
    value = _validate_cookie_header(header_value)
    parsed = SimpleCookie()

    try:
        parsed.load(value)
    except Exception as exc:
        raise CookieParsingError(
            f"Unable to parse Set-Cookie header: {exc}"
        ) from exc

    if not parsed:
        raise CookieParsingError(
            "No valid cookie could be extracted from Set-Cookie"
        )

    return tuple(
        _extract_cookie_attributes(morsel)
        for morsel in parsed.values()
    )


def parse_set_cookie_headers(
    headers: dict[str, str] | list[tuple[str, str]] | tuple[tuple[str, str], ...],
) -> CookieAnalysis:
    """
    Parse Set-Cookie headers from a header mapping or ordered header pairs.

    A mapping can represent only one value per header name. Prefer an
    ordered sequence of header pairs when the HTTP client preserves
    repeated Set-Cookie fields.
    """
    if isinstance(headers, dict):
        values = [
            value
            for name, value in headers.items()
            if isinstance(name, str)
            and name.lower() == "set-cookie"
        ]
    elif isinstance(headers, (list, tuple)):
        values = []

        for item in headers:
            if (
                not isinstance(item, (list, tuple))
                or len(item) != 2
            ):
                raise CookieParsingError(
                    "Header pairs must contain exactly two values"
                )

            name, value = item

            if isinstance(name, str) and name.lower() == "set-cookie":
                values.append(value)
    else:
        raise CookieParsingError(
            "Headers must be a mapping or sequence of header pairs"
        )

    cookies: list[CookieObservation] = []

    for value in values:
        cookies.extend(parse_set_cookie(value))

    return CookieAnalysis(cookies=tuple(cookies))


def parse_cookie_header(
    header_value: str,
) -> CookieAnalysis:
    """
    Parse a Cookie request header.

    Request Cookie headers contain cookie pairs, not response attributes.
    Security attributes such as Secure and HttpOnly cannot be inferred
    from this header.
    """
    value = _validate_cookie_header(header_value)
    parsed = SimpleCookie()

    try:
        parsed.load(value)
    except Exception as exc:
        raise CookieParsingError(
            f"Unable to parse Cookie header: {exc}"
        ) from exc

    cookies = tuple(
        CookieObservation(
            name=morsel.key,
            value=morsel.value,
            source="request",
        )
        for morsel in parsed.values()
    )

    return CookieAnalysis(cookies=cookies)


def inspect_cookie_security(
    cookies: tuple[CookieObservation, ...],
) -> dict[str, dict[str, object]]:
    """
    Report cookie attribute observations without declaring vulnerabilities.

    Context matters: not every cookie requires identical attributes.
    """
    if not isinstance(cookies, (tuple, list)):
        raise CookieParsingError(
            "Cookies must be a tuple or list"
        )

    results: dict[str, dict[str, object]] = {}

    for cookie in cookies:
        if not isinstance(cookie, CookieObservation):
            raise CookieParsingError(
                "Collection contains an invalid cookie object"
            )

        results[cookie.name] = {
            "secure": cookie.secure,
            "http_only": cookie.http_only,
            "same_site": cookie.same_site,
            "partitioned": cookie.partitioned,
            "host_only": cookie.host_only,
            "has_expiry": cookie.has_expiry,
            "session_cookie": cookie.is_session_cookie,
        }

    return results


def find_session_cookie_candidates(
    cookies: tuple[CookieObservation, ...],
) -> tuple[CookieObservation, ...]:
    """
    Identify cookies whose names suggest session or authentication state.

    This is a naming heuristic only. It does not establish that a cookie
    is an authentication credential.
    """
    if not isinstance(cookies, (tuple, list)):
        raise CookieParsingError(
            "Cookies must be a tuple or list"
        )

    indicators = (
        "session",
        "sess",
        "auth",
        "token",
        "jwt",
        "identity",
        "login",
    )

    return tuple(
        cookie
        for cookie in cookies
        if isinstance(cookie, CookieObservation)
        and any(
            indicator in cookie.name.lower()
            for indicator in indicators
        )
    )