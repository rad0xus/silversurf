from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any, Optional, Sequence

from ...common.cookies import (
    CookieObservation,
    parse_set_cookie_headers,
)


class CSRFCookieAnalysisError(ValueError):
    """Raised when CSRF cookie analysis receives invalid input."""


class SameSiteValue(str, Enum):
    STRICT = "strict"
    LAX = "lax"
    NONE = "none"
    UNSPECIFIED = "unspecified"
    INVALID = "invalid"


class CSRFCookieSignal(str, Enum):
    SESSION_COOKIE = "session_cookie"
    SAMESITE_MISSING = "samesite_missing"
    SAMESITE_NONE = "samesite_none"
    SAMESITE_INVALID = "samesite_invalid"
    SECURE_MISSING = "secure_missing"
    HTTPONLY_MISSING = "httponly_missing"
    DOMAIN_ATTRIBUTE_PRESENT = "domain_attribute_present"
    WIDE_DOMAIN_SCOPE = "wide_domain_scope"
    CROSS_SITE_COOKIE_CANDIDATE = "cross_site_cookie_candidate"


@dataclass(frozen=True)
class CSRFCookieObservation:
    name: str
    domain: Optional[str]
    path: Optional[str]
    same_site: SameSiteValue
    secure: bool
    http_only: bool
    host_only: bool
    persistent: bool
    max_age: Optional[int]
    expires: Optional[str]
    is_session_cookie: bool
    signals: tuple[CSRFCookieSignal, ...]
    warnings: tuple[str, ...]

    def summary(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "domain": self.domain,
            "path": self.path,
            "same_site": self.same_site.value,
            "secure": self.secure,
            "http_only": self.http_only,
            "host_only": self.host_only,
            "persistent": self.persistent,
            "max_age": self.max_age,
            "expires": self.expires,
            "is_session_cookie": self.is_session_cookie,
            "signals": sorted(signal.value for signal in self.signals),
            "warnings": list(self.warnings),
        }


@dataclass(frozen=True)
class CSRFCookieAnalysis:
    cookies: tuple[CSRFCookieObservation, ...]
    cookie_count: int
    session_cookie_count: int
    signals: tuple[CSRFCookieSignal, ...]
    warnings: tuple[str, ...]

    @property
    def has_samesite_none_cookie(self) -> bool:
        return any(
            cookie.same_site == SameSiteValue.NONE
            for cookie in self.cookies
        )

    @property
    def has_session_cookie_without_samesite(self) -> bool:
        return any(
            cookie.is_session_cookie
            and cookie.same_site == SameSiteValue.UNSPECIFIED
            for cookie in self.cookies
        )

    def summary(self) -> dict[str, Any]:
        return {
            "cookie_count": self.cookie_count,
            "session_cookie_count": self.session_cookie_count,
            "has_samesite_none_cookie": self.has_samesite_none_cookie,
            "has_session_cookie_without_samesite": (
                self.has_session_cookie_without_samesite
            ),
            "signals": sorted(signal.value for signal in self.signals),
            "warnings": list(self.warnings),
        }


class CSRFCookieAnalyzer:
    """
    Passively inspect cookie attributes relevant to CSRF analysis.

    This component does not send requests, alter cookies, or determine
    whether a browser will attach a cookie to a particular request.

    SameSite is one part of CSRF defense, not a complete CSRF control.
    """

    _SESSION_COOKIE_NAMES = {
        "session",
        "sessionid",
        "session_id",
        "sid",
        "phpsessid",
        "jsessionid",
        "asp.net_sessionid",
        "connect.sid",
        "laravel_session",
        "ci_session",
        "auth",
        "auth_token",
        "access_token",
        "refresh_token",
    }

    def __init__(
        self,
        session_cookie_names: Optional[set[str]] = None,
    ) -> None:
        if session_cookie_names is None:
            names = self._SESSION_COOKIE_NAMES
        else:
            if not isinstance(session_cookie_names, set):
                raise CSRFCookieAnalysisError(
                    "session_cookie_names must be a set or None"
                )

            names = set()

            for name in session_cookie_names:
                if not isinstance(name, str) or not name.strip():
                    raise CSRFCookieAnalysisError(
                        "Session cookie names must be non-empty strings"
                    )
                names.add(name.strip().casefold())

        self.session_cookie_names = names

    def analyze_headers(
        self,
        headers: Any,
    ) -> CSRFCookieAnalysis:
        set_cookie_headers = self._extract_set_cookie_headers(headers)

        if not set_cookie_headers:
            return CSRFCookieAnalysis(
                cookies=(),
                cookie_count=0,
                session_cookie_count=0,
                signals=(),
                warnings=(
                    "No Set-Cookie headers were supplied",
                ),
            )

        try:
            parsed_cookies = parse_set_cookie_headers(
                set_cookie_headers
            )
        except Exception as exc:
            raise CSRFCookieAnalysisError(
                f"Unable to parse Set-Cookie headers: {exc}"
            ) from exc

        observations: list[CSRFCookieObservation] = []

        for cookie in parsed_cookies:
            observations.append(
                self._analyze_cookie(cookie)
            )

        signals = {
            signal
            for cookie in observations
            for signal in cookie.signals
        }

        warnings = [
            warning
            for cookie in observations
            for warning in cookie.warnings
        ]

        if not observations:
            warnings.append(
                "Set-Cookie headers were supplied, but no cookies "
                "could be parsed"
            )

        warnings.append(
            "Cookie attribute analysis does not establish whether "
            "a browser attaches cookies to a particular cross-site request"
        )

        return CSRFCookieAnalysis(
            cookies=tuple(observations),
            cookie_count=len(observations),
            session_cookie_count=sum(
                cookie.is_session_cookie
                for cookie in observations
            ),
            signals=tuple(sorted(signals, key=lambda item: item.value)),
            warnings=tuple(dict.fromkeys(warnings)),
        )

    def analyze_response(
        self,
        response: Any,
    ) -> CSRFCookieAnalysis:
        if response is None:
            raise CSRFCookieAnalysisError(
                "response cannot be None"
            )

        headers = getattr(response, "headers", None)

        if headers is None:
            raise CSRFCookieAnalysisError(
                "response must expose a headers property"
            )

        return self.analyze_headers(headers)

    def _analyze_cookie(
        self,
        cookie: CookieObservation,
    ) -> CSRFCookieObservation:
        name = getattr(cookie, "name", None)

        if not isinstance(name, str) or not name.strip():
            raise CSRFCookieAnalysisError(
                "Parsed cookie has no valid name"
            )

        name = name.strip()
        normalized_name = name.casefold()

        domain = self._optional_string(
            getattr(cookie, "domain", None)
        )
        path = self._optional_string(
            getattr(cookie, "path", None)
        )

        secure = bool(getattr(cookie, "secure", False))
        http_only = bool(getattr(cookie, "http_only", False))

        raw_same_site = getattr(cookie, "same_site", None)
        same_site = self._normalize_same_site(raw_same_site)

        max_age = self._optional_integer(
            getattr(cookie, "max_age", None)
        )
        expires = self._optional_string(
            getattr(cookie, "expires", None)
        )

        host_only = domain is None
        persistent = (
            max_age is not None
            or expires is not None
        )

        is_session_cookie = (
            normalized_name in self.session_cookie_names
        )

        signals: set[CSRFCookieSignal] = set()
        warnings: list[str] = []

        if is_session_cookie:
            signals.add(CSRFCookieSignal.SESSION_COOKIE)

        if same_site == SameSiteValue.UNSPECIFIED:
            signals.add(CSRFCookieSignal.SAMESITE_MISSING)

            if is_session_cookie:
                warnings.append(
                    "Session cookie has no explicit SameSite attribute; "
                    "actual browser behavior depends on browser defaults"
                )

        elif same_site == SameSiteValue.NONE:
            signals.add(CSRFCookieSignal.SAMESITE_NONE)
            signals.add(
                CSRFCookieSignal.CROSS_SITE_COOKIE_CANDIDATE
            )

            warnings.append(
                "SameSite=None permits cross-site cookie inclusion "
                "subject to browser rules and other cookie attributes"
            )

            if not secure:
                warnings.append(
                    "SameSite=None without Secure may be rejected "
                    "by modern browsers"
                )

        elif same_site == SameSiteValue.INVALID:
            signals.add(CSRFCookieSignal.SAMESITE_INVALID)
            warnings.append(
                "The SameSite attribute has an unrecognized value"
            )

        if not secure:
            signals.add(CSRFCookieSignal.SECURE_MISSING)

            warnings.append(
                "Cookie lacks the Secure attribute; assess whether "
                "it may be transmitted over an insecure connection"
            )

        if not http_only:
            signals.add(CSRFCookieSignal.HTTPONLY_MISSING)

        if domain is not None:
            signals.add(
                CSRFCookieSignal.DOMAIN_ATTRIBUTE_PRESENT
            )

            warnings.append(
                "Cookie uses a Domain attribute; inspect its effective "
                "domain scope and whether sibling subdomains are trusted"
            )

            if domain.startswith("."):
                signals.add(
                    CSRFCookieSignal.WIDE_DOMAIN_SCOPE
                )

        if is_session_cookie and same_site == SameSiteValue.NONE:
            warnings.append(
                "A session cookie with SameSite=None may be included "
                "in cross-site requests; verify browser behavior and "
                "the application's independent CSRF defenses"
            )

        return CSRFCookieObservation(
            name=name,
            domain=domain,
            path=path,
            same_site=same_site,
            secure=secure,
            http_only=http_only,
            host_only=host_only,
            persistent=persistent,
            max_age=max_age,
            expires=expires,
            is_session_cookie=is_session_cookie,
            signals=tuple(sorted(signals, key=lambda item: item.value)),
            warnings=tuple(dict.fromkeys(warnings)),
        )

    @staticmethod
    def _extract_set_cookie_headers(
        headers: Any,
    ) -> list[str]:
        values: list[str] = []

        if isinstance(headers, dict):
            for key, value in headers.items():
                if not isinstance(key, str):
                    continue

                if key.casefold() != "set-cookie":
                    continue

                if isinstance(value, str):
                    values.append(value)
                elif isinstance(value, (list, tuple)):
                    values.extend(
                        item
                        for item in value
                        if isinstance(item, str)
                    )

        elif isinstance(headers, (list, tuple)):
            for item in headers:
                if (
                    isinstance(item, (list, tuple))
                    and len(item) == 2
                    and isinstance(item[0], str)
                    and item[0].casefold() == "set-cookie"
                ):
                    value = item[1]

                    if isinstance(value, str):
                        values.append(value)
                    elif isinstance(value, (list, tuple)):
                        values.extend(
                            entry
                            for entry in value
                            if isinstance(entry, str)
                        )

        else:
            raise CSRFCookieAnalysisError(
                "headers must be a dictionary or sequence of header pairs"
            )

        return values

    @staticmethod
    def _normalize_same_site(
        value: Any,
    ) -> SameSiteValue:
        if value is None:
            return SameSiteValue.UNSPECIFIED

        if not isinstance(value, str):
            return SameSiteValue.INVALID

        normalized = value.strip().casefold()

        if not normalized:
            return SameSiteValue.UNSPECIFIED

        try:
            return SameSiteValue(normalized)
        except ValueError:
            return SameSiteValue.INVALID

    @staticmethod
    def _optional_string(value: Any) -> Optional[str]:
        if value is None:
            return None

        if isinstance(value, str):
            value = value.strip()
            return value or None

        return None

    @staticmethod
    def _optional_integer(value: Any) -> Optional[int]:
        if isinstance(value, bool):
            return None

        if isinstance(value, int):
            return value

        if isinstance(value, str):
            try:
                return int(value.strip())
            except ValueError:
                return None

        return None

    def summary(self) -> dict[str, Any]:
        return {
            "module": "csrf",
            "component": "cookie_analysis",
            "mode": "passive_cookie_analysis",
            "sends_requests": False,
            "modifies_cookies": False,
            "limitations": (
                "SameSite and other cookie attributes are contextual "
                "signals; they do not independently prove or disprove "
                "CSRF vulnerability"
            ),
        }