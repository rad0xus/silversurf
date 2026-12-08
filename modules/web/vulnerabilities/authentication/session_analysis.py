from __future__ import annotations

import hashlib
import math

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional

from ...common.cookies import (
    CookieAnalysis,
    CookieObservation,
    find_session_cookie_candidates,
    inspect_cookie_security,
    parse_set_cookie_headers,
)


class SessionAnalysisError(ValueError):
    """Raised when session analysis receives invalid input."""


class SessionSignal(str, Enum):
    SESSION_COOKIE_PRESENT = "session_cookie_present"
    SECURE_FLAG_MISSING = "secure_flag_missing"
    HTTP_ONLY_FLAG_MISSING = "http_only_flag_missing"
    SAMESITE_MISSING = "samesite_missing"
    SAMESITE_NONE_WITHOUT_SECURE = "samesite_none_without_secure"
    SESSION_COOKIE_ROTATED = "session_cookie_rotated"
    SESSION_COOKIE_REMOVED = "session_cookie_removed"
    SESSION_COOKIE_ATTRIBUTES_CHANGED = "session_cookie_attributes_changed"
    SESSION_COOKIE_PERSISTENT = "session_cookie_persistent"


@dataclass(frozen=True)
class SessionCookieObservation:
    name: str
    value_fingerprint: str
    domain: Optional[str]
    path: Optional[str]
    secure: bool
    http_only: bool
    same_site: Optional[str]
    partitioned: bool
    host_only: bool
    is_session_cookie: bool
    has_expiry: bool
    max_age: Optional[int]
    source: str = "response"

    @classmethod
    def from_cookie(
        cls,
        cookie: CookieObservation,
    ) -> "SessionCookieObservation":
        if not isinstance(cookie, CookieObservation):
            raise SessionAnalysisError(
                "Expected a CookieObservation instance"
            )

        value = cookie.value or ""
        fingerprint = hashlib.sha256(
            value.encode("utf-8", errors="replace")
        ).hexdigest()

        return cls(
            name=cookie.name,
            value_fingerprint=fingerprint,
            domain=cookie.domain,
            path=cookie.path,
            secure=cookie.secure,
            http_only=cookie.http_only,
            same_site=cookie.same_site,
            partitioned=cookie.partitioned,
            host_only=cookie.host_only,
            is_session_cookie=cookie.is_session_cookie,
            has_expiry=cookie.has_expiry,
            max_age=cookie.max_age,
            source=cookie.source,
        )

    def summary(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "value_fingerprint": self.value_fingerprint,
            "domain": self.domain,
            "path": self.path,
            "secure": self.secure,
            "http_only": self.http_only,
            "same_site": self.same_site,
            "partitioned": self.partitioned,
            "host_only": self.host_only,
            "is_session_cookie": self.is_session_cookie,
            "has_expiry": self.has_expiry,
            "max_age": self.max_age,
            "source": self.source,
        }


@dataclass(frozen=True)
class SessionSecurityIssue:
    cookie_name: str
    signal: SessionSignal
    severity: str
    description: str
    rationale: str
    requires_contextual_review: bool = True

    def summary(self) -> dict[str, Any]:
        return {
            "cookie_name": self.cookie_name,
            "signal": self.signal.value,
            "severity": self.severity,
            "description": self.description,
            "rationale": self.rationale,
            "requires_contextual_review": self.requires_contextual_review,
        }


@dataclass(frozen=True)
class SessionLifecycleChange:
    cookie_name: str
    change: SessionSignal
    description: str
    previous_fingerprint: Optional[str] = None
    current_fingerprint: Optional[str] = None

    def summary(self) -> dict[str, Any]:
        return {
            "cookie_name": self.cookie_name,
            "change": self.change.value,
            "description": self.description,
            "previous_fingerprint": self.previous_fingerprint,
            "current_fingerprint": self.current_fingerprint,
        }


@dataclass(frozen=True)
class SessionAnalysis:
    cookies: tuple[SessionCookieObservation, ...]
    session_cookies: tuple[SessionCookieObservation, ...]
    issues: tuple[SessionSecurityIssue, ...]
    signals: tuple[SessionSignal, ...]
    warnings: tuple[str, ...] = ()

    @property
    def has_session_cookies(self) -> bool:
        return bool(self.session_cookies)

    @property
    def has_security_issues(self) -> bool:
        return bool(self.issues)

    def by_name(
        self,
        name: str,
    ) -> tuple[SessionCookieObservation, ...]:
        return tuple(
            cookie
            for cookie in self.cookies
            if cookie.name.casefold() == name.casefold()
        )

    def summary(self) -> dict[str, Any]:
        return {
            "cookie_count": len(self.cookies),
            "session_cookie_count": len(self.session_cookies),
            "issue_count": len(self.issues),
            "has_session_cookies": self.has_session_cookies,
            "has_security_issues": self.has_security_issues,
            "signals": sorted(signal.value for signal in self.signals),
            "warnings": list(self.warnings),
        }


@dataclass(frozen=True)
class SessionLifecycleAnalysis:
    previous: SessionAnalysis
    current: SessionAnalysis
    changes: tuple[SessionLifecycleChange, ...]
    warnings: tuple[str, ...] = ()

    @property
    def session_rotated(self) -> bool:
        return any(
            change.change == SessionSignal.SESSION_COOKIE_ROTATED
            for change in self.changes
        )

    @property
    def session_removed(self) -> bool:
        return any(
            change.change == SessionSignal.SESSION_COOKIE_REMOVED
            for change in self.changes
        )

    def summary(self) -> dict[str, Any]:
        return {
            "session_rotated": self.session_rotated,
            "session_removed": self.session_removed,
            "change_count": len(self.changes),
            "changes": [change.summary() for change in self.changes],
            "warnings": list(self.warnings),
        }


def _validate_headers(headers: Any) -> None:
    if isinstance(headers, dict):
        valid = all(
            isinstance(name, str) and isinstance(value, str)
            for name, value in headers.items()
        )
    elif isinstance(headers, (list, tuple)):
        valid = all(
            isinstance(item, (list, tuple))
            and len(item) == 2
            and isinstance(item[0], str)
            and isinstance(item[1], str)
            for item in headers
        )
    else:
        valid = False

    if not valid:
        raise SessionAnalysisError(
            "Headers must be a dictionary or a sequence of name/value pairs"
        )


def _cookie_key(cookie: SessionCookieObservation) -> str:
    """
    Build a cookie identity key.

    Domain and path are included because cookies with the same name can
    legitimately coexist under different scopes.
    """
    return "|".join((
        cookie.name.casefold(),
        (cookie.domain or "").casefold(),
        cookie.path or "",
    ))


def _analyze_cookie(
    cookie: CookieObservation,
) -> tuple[SessionCookieObservation, tuple[SessionSecurityIssue, ...]]:
    observation = SessionCookieObservation.from_cookie(cookie)

    if not observation.is_session_cookie:
        return observation, ()

    issues: list[SessionSecurityIssue] = []

    if not cookie.secure:
        issues.append(
            SessionSecurityIssue(
                cookie_name=cookie.name,
                signal=SessionSignal.SECURE_FLAG_MISSING,
                severity="medium",
                description="Session-like cookie lacks the Secure attribute",
                rationale=(
                    "Without Secure, a cookie may be sent over an "
                    "unencrypted HTTP connection if one is available"
                ),
            )
        )

    if not cookie.http_only:
        issues.append(
            SessionSecurityIssue(
                cookie_name=cookie.name,
                signal=SessionSignal.HTTP_ONLY_FLAG_MISSING,
                severity="low",
                description="Session-like cookie lacks the HttpOnly attribute",
                rationale=(
                    "Client-side scripts may be able to read the cookie; "
                    "the impact depends on the application and threat model"
                ),
            )
        )

    if not cookie.same_site:
        issues.append(
            SessionSecurityIssue(
                cookie_name=cookie.name,
                signal=SessionSignal.SAMESITE_MISSING,
                severity="low",
                description="Session-like cookie has no explicit SameSite attribute",
                rationale=(
                    "Browser defaults and cookie context affect cross-site "
                    "sending behavior; this alone does not establish CSRF"
                ),
            )
        )
    elif cookie.same_site.casefold() == "none" and not cookie.secure:
        issues.append(
            SessionSecurityIssue(
                cookie_name=cookie.name,
                signal=SessionSignal.SAMESITE_NONE_WITHOUT_SECURE,
                severity="medium",
                description=(
                    "Cookie specifies SameSite=None without Secure"
                ),
                rationale=(
                    "Modern browsers generally require Secure when "
                    "SameSite=None is specified"
                ),
            )
        )

    if not cookie.is_session_cookie:
        issues.append(
            SessionSecurityIssue(
                cookie_name=cookie.name,
                signal=SessionSignal.SESSION_COOKIE_PERSISTENT,
                severity="info",
                description="Session-like cookie has a persistent lifetime",
                rationale=(
                    "A persistent authentication cookie may remain valid "
                    "after the browser session ends; review expiry and "
                    "server-side invalidation behavior"
                ),
            )
        )

    return observation, tuple(issues)


class AuthenticationSessionAnalyzer:
    """
    Analyze session-related cookies and compare session lifecycle states.

    This analyzer works only with supplied HTTP headers and cookie
    observations. It does not authenticate, replay cookies, or send
    requests.

    Cookie-name heuristics identify candidates, not confirmed session
    tokens. Cookie flags alone do not establish a session vulnerability.
    """

    def analyze_headers(
        self,
        headers: dict[str, str] | list[tuple[str, str]] | tuple[
            tuple[str, str], ...
        ],
    ) -> SessionAnalysis:
        _validate_headers(headers)

        try:
            cookie_analysis = parse_set_cookie_headers(headers)
        except Exception as exc:
            raise SessionAnalysisError(
                f"Unable to parse Set-Cookie headers: {exc}"
            ) from exc

        if not isinstance(cookie_analysis, CookieAnalysis):
            raise SessionAnalysisError(
                "Cookie parser returned an unexpected result"
            )

        session_candidates = find_session_cookie_candidates(
            cookie_analysis.cookies
        )

        candidate_keys = {
            (
                cookie.name.casefold(),
                (cookie.domain or "").casefold(),
                cookie.path or "",
            )
            for cookie in session_candidates
        }

        observations: list[SessionCookieObservation] = []
        session_observations: list[SessionCookieObservation] = []
        issues: list[SessionSecurityIssue] = []
        signals: set[SessionSignal] = set()
        warnings: list[str] = []

        try:
            security_analysis = inspect_cookie_security(
                cookie_analysis.cookies
            )
        except Exception as exc:
            raise SessionAnalysisError(
                f"Unable to inspect cookie security: {exc}"
            ) from exc

        for cookie in cookie_analysis.cookies:
            observation, cookie_issues = _analyze_cookie(cookie)
            observations.append(observation)

            key = (
                cookie.name.casefold(),
                (cookie.domain or "").casefold(),
                cookie.path or "",
            )

            is_candidate = key in candidate_keys

            if is_candidate:
                session_observations.append(observation)
                signals.add(SessionSignal.SESSION_COOKIE_PRESENT)

                issues.extend(cookie_issues)

            security_result = security_analysis.get(cookie.name)

            if security_result is None:
                warnings.append(
                    f"Security analysis was unavailable for cookie "
                    f"'{cookie.name}'"
                )

        if not session_observations:
            warnings.append(
                "No session-cookie candidates were identified; "
                "the application may use a differently named token "
                "or another session mechanism"
            )

        if len(session_observations) > 1:
            warnings.append(
                "Multiple session-cookie candidates were identified; "
                "review their individual roles and scopes"
            )

        return SessionAnalysis(
            cookies=tuple(observations),
            session_cookies=tuple(session_observations),
            issues=tuple(issues),
            signals=tuple(sorted(signals, key=lambda item: item.value)),
            warnings=tuple(dict.fromkeys(warnings)),
        )

    def analyze_response(self, response: Any) -> SessionAnalysis:
        """Analyze Set-Cookie headers from a shared HttpResponse."""
        if not hasattr(response, "headers"):
            raise SessionAnalysisError(
                "Response does not expose headers"
            )

        headers = response.headers
        _validate_headers(headers)

        return self.analyze_headers(headers)

    def compare_lifecycle(
        self,
        previous: SessionAnalysis,
        current: SessionAnalysis,
    ) -> SessionLifecycleAnalysis:
        """
        Compare two observed session states.

        A changed cookie value is reported as rotation, but this does not
        prove the old token was invalidated. That requires a separately
        authorized validation step.
        """
        if not isinstance(previous, SessionAnalysis):
            raise SessionAnalysisError(
                "previous must be a SessionAnalysis instance"
            )

        if not isinstance(current, SessionAnalysis):
            raise SessionAnalysisError(
                "current must be a SessionAnalysis instance"
            )

        previous_by_key = {
            _cookie_key(cookie): cookie
            for cookie in previous.session_cookies
        }

        current_by_key = {
            _cookie_key(cookie): cookie
            for cookie in current.session_cookies
        }

        changes: list[SessionLifecycleChange] = []
        warnings: list[str] = []

        for key, old_cookie in previous_by_key.items():
            new_cookie = current_by_key.get(key)

            if new_cookie is None:
                changes.append(
                    SessionLifecycleChange(
                        cookie_name=old_cookie.name,
                        change=SessionSignal.SESSION_COOKIE_REMOVED,
                        description=(
                            "Session-cookie candidate was not present "
                            "in the current observation"
                        ),
                        previous_fingerprint=(
                            old_cookie.value_fingerprint
                        ),
                    )
                )
                continue

            if (
                old_cookie.value_fingerprint
                != new_cookie.value_fingerprint
            ):
                changes.append(
                    SessionLifecycleChange(
                        cookie_name=old_cookie.name,
                        change=SessionSignal.SESSION_COOKIE_ROTATED,
                        description=(
                            "Session-cookie value changed between "
                            "observations"
                        ),
                        previous_fingerprint=(
                            old_cookie.value_fingerprint
                        ),
                        current_fingerprint=(
                            new_cookie.value_fingerprint
                        ),
                    )
                )

            old_attributes = (
                old_cookie.secure,
                old_cookie.http_only,
                old_cookie.same_site,
                old_cookie.partitioned,
                old_cookie.host_only,
                old_cookie.has_expiry,
                old_cookie.max_age,
                old_cookie.domain,
                old_cookie.path,
            )

            new_attributes = (
                new_cookie.secure,
                new_cookie.http_only,
                new_cookie.same_site,
                new_cookie.partitioned,
                new_cookie.host_only,
                new_cookie.has_expiry,
                new_cookie.max_age,
                new_cookie.domain,
                new_cookie.path,
            )

            if old_attributes != new_attributes:
                changes.append(
                    SessionLifecycleChange(
                        cookie_name=old_cookie.name,
                        change=(
                            SessionSignal.SESSION_COOKIE_ATTRIBUTES_CHANGED
                        ),
                        description=(
                            "Session-cookie attributes changed "
                            "between observations"
                        ),
                        previous_fingerprint=(
                            old_cookie.value_fingerprint
                        ),
                        current_fingerprint=(
                            new_cookie.value_fingerprint
                        ),
                    )
                )

        for key, new_cookie in current_by_key.items():
            if key in previous_by_key:
                continue

            changes.append(
                SessionLifecycleChange(
                    cookie_name=new_cookie.name,
                    change=SessionSignal.SESSION_COOKIE_PRESENT,
                    description=(
                        "Session-cookie candidate appeared in "
                        "the current observation"
                    ),
                    current_fingerprint=new_cookie.value_fingerprint,
                )
            )

        if not previous.session_cookies and not current.session_cookies:
            warnings.append(
                "Neither observation contained a recognized "
                "session-cookie candidate"
            )

        if any(
            change.change == SessionSignal.SESSION_COOKIE_ROTATED
            for change in changes
        ):
            warnings.append(
                "Cookie value rotation does not prove that the previous "
                "session was invalidated"
            )

        if any(
            change.change == SessionSignal.SESSION_COOKIE_REMOVED
            for change in changes
        ):
            warnings.append(
                "Cookie absence in a response does not prove server-side "
                "session invalidation"
            )

        return SessionLifecycleAnalysis(
            previous=previous,
            current=current,
            changes=tuple(changes),
            warnings=tuple(warnings),
        )

    def summary(self) -> dict[str, str]:
        return {
            "module": "authentication",
            "component": "session_analysis",
            "mode": "passive",
            "scope": "supplied response headers and cookie observations",
            "limitations": (
                "Cookie attributes and name heuristics are indicators, "
                "not proof of session vulnerabilities"
            ),
        }