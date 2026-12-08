"""
Silversurf - HTTP Response Signatures

Provides a structured signature engine for identifying technologies,
frameworks, server responses and common application indicators.

Signatures are informational indicators, not vulnerability proofs.

Responsibilities:
- Match configured signatures against HTTP responses.
- Support header, body, status-code and cookie indicators.
- Track match confidence and evidence.
- Avoid treating missing indicators as proof of absence.
- Support custom signatures without modifying the engine.

This module performs analysis only. It does not send requests.
"""

from __future__ import annotations

import re

from dataclasses import dataclass
from enum import Enum
from typing import Pattern

from core.http_client import HttpResponse


class SignatureError(RuntimeError):
    """Raised when signature configuration or analysis fails."""


class SignatureCategory(str, Enum):
    SERVER = "server"
    FRAMEWORK = "framework"
    LANGUAGE = "language"
    CMS = "cms"
    APPLICATION = "application"
    AUTHENTICATION = "authentication"
    SECURITY_CONTROL = "security_control"
    ERROR_PAGE = "error_page"
    OTHER = "other"


class SignatureLocation(str, Enum):
    HEADER = "header"
    BODY = "body"
    STATUS = "status"
    COOKIE = "cookie"


@dataclass(frozen=True)
class ResponseSignature:
    """A single configurable response signature."""

    name: str
    category: SignatureCategory
    location: SignatureLocation
    pattern: str

    description: str = ""
    confidence: float = 0.7
    case_sensitive: bool = False

    def __post_init__(self) -> None:
        if not self.name.strip():
            raise ValueError("Signature name cannot be empty.")

        if not self.pattern:
            raise ValueError("Signature pattern cannot be empty.")

        if not 0.0 <= self.confidence <= 1.0:
            raise ValueError(
                "Signature confidence must be between 0 and 1."
            )

        try:
            flags = 0 if self.case_sensitive else re.IGNORECASE
            re.compile(self.pattern, flags)

        except re.error as exc:
            raise ValueError(
                f"Invalid regex in signature '{self.name}': {exc}"
            ) from exc


@dataclass(frozen=True)
class SignatureMatch:
    """Evidence that a response matched a configured signature."""

    signature_name: str
    category: SignatureCategory
    location: SignatureLocation

    matched_value: str
    description: str

    confidence: float


@dataclass(frozen=True)
class SignatureAnalysis:
    """All signature matches from one HTTP response."""

    matches: tuple[SignatureMatch, ...]

    @property
    def detected_categories(self) -> tuple[SignatureCategory, ...]:
        return tuple(
            sorted(
                {match.category for match in self.matches},
                key=lambda category: category.value,
            )
        )

    @property
    def detected_names(self) -> tuple[str, ...]:
        return tuple(
            match.signature_name
            for match in self.matches
        )

    def by_category(
        self,
        category: SignatureCategory,
    ) -> tuple[SignatureMatch, ...]:

        return tuple(
            match
            for match in self.matches
            if match.category == category
        )

    def summary(self) -> dict:
        return {
            "match_count": len(self.matches),
            "detected_categories": [
                category.value
                for category in self.detected_categories
            ],
            "detected_names": list(self.detected_names),
            "matches": [
                {
                    "name": match.signature_name,
                    "category": match.category.value,
                    "location": match.location.value,
                    "matched_value": match.matched_value,
                    "description": match.description,
                    "confidence": match.confidence,
                }
                for match in self.matches
            ],
        }


class ResponseSignatureEngine:
    """
    Match HTTP responses against a collection of signatures.

    Confidence represents the configured strength of an indicator.
    It is not a probability that a technology or vulnerability exists.

    Example:

        engine = ResponseSignatureEngine()

        result = engine.analyze(response)

        for match in result.matches:
            print(match.signature_name, match.matched_value)
    """

    DEFAULT_SIGNATURES = (
        ResponseSignature(
            name="nginx",
            category=SignatureCategory.SERVER,
            location=SignatureLocation.HEADER,
            pattern=r"\bnginx\b",
            description="Server header identifies nginx.",
            confidence=0.85,
        ),
        ResponseSignature(
            name="apache",
            category=SignatureCategory.SERVER,
            location=SignatureLocation.HEADER,
            pattern=r"\bApache\b",
            description="Server header identifies Apache HTTP Server.",
            confidence=0.85,
        ),
        ResponseSignature(
            name="Microsoft IIS",
            category=SignatureCategory.SERVER,
            location=SignatureLocation.HEADER,
            pattern=r"\bMicrosoft-IIS\b",
            description="Server header identifies Microsoft IIS.",
            confidence=0.85,
        ),
        ResponseSignature(
            name="Express",
            category=SignatureCategory.FRAMEWORK,
            location=SignatureLocation.HEADER,
            pattern=r"\bExpress\b",
            description="Response header contains an Express indicator.",
            confidence=0.75,
        ),
        ResponseSignature(
            name="PHP",
            category=SignatureCategory.LANGUAGE,
            location=SignatureLocation.HEADER,
            pattern=r"\bPHP(?:/[\d.]+)?\b",
            description="Response header contains a PHP indicator.",
            confidence=0.8,
        ),
        ResponseSignature(
            name="ASP.NET",
            category=SignatureCategory.FRAMEWORK,
            location=SignatureLocation.HEADER,
            pattern=r"\bASP\.NET\b",
            description="Response header contains an ASP.NET indicator.",
            confidence=0.8,
        ),
        ResponseSignature(
            name="WordPress",
            category=SignatureCategory.CMS,
            location=SignatureLocation.BODY,
            pattern=r"/wp-content/|/wp-includes/",
            description="Response body references WordPress resources.",
            confidence=0.75,
        ),
        ResponseSignature(
            name="Drupal",
            category=SignatureCategory.CMS,
            location=SignatureLocation.BODY,
            pattern=r"Drupal\.settings|/sites/default/files/",
            description="Response body contains a Drupal indicator.",
            confidence=0.75,
        ),
        ResponseSignature(
            name="Joomla",
            category=SignatureCategory.CMS,
            location=SignatureLocation.BODY,
            pattern=r"/media/system/js/|content=\"Joomla!",
            description="Response body contains a Joomla indicator.",
            confidence=0.7,
        ),
        ResponseSignature(
            name="Django CSRF cookie",
            category=SignatureCategory.FRAMEWORK,
            location=SignatureLocation.COOKIE,
            pattern=r"\bcsrftoken\b",
            description="Response sets a cookie commonly associated with Django.",
            confidence=0.65,
        ),
        ResponseSignature(
            name="Laravel session cookie",
            category=SignatureCategory.FRAMEWORK,
            location=SignatureLocation.COOKIE,
            pattern=r"\blaravel_session\b",
            description="Response sets a cookie commonly associated with Laravel.",
            confidence=0.8,
        ),
        ResponseSignature(
            name="ASP.NET session cookie",
            category=SignatureCategory.FRAMEWORK,
            location=SignatureLocation.COOKIE,
            pattern=r"\bASP\.NET_SessionId\b",
            description="Response sets an ASP.NET session cookie.",
            confidence=0.8,
        ),
        ResponseSignature(
            name="JSESSIONID",
            category=SignatureCategory.APPLICATION,
            location=SignatureLocation.COOKIE,
            pattern=r"\bJSESSIONID\b",
            description="Response sets a JSESSIONID cookie.",
            confidence=0.65,
        ),
        ResponseSignature(
            name="Basic authentication",
            category=SignatureCategory.AUTHENTICATION,
            location=SignatureLocation.HEADER,
            pattern=r"^\s*Basic(?:\s|$)",
            description="WWW-Authenticate advertises Basic authentication.",
            confidence=0.95,
        ),
        ResponseSignature(
            name="Bearer authentication",
            category=SignatureCategory.AUTHENTICATION,
            location=SignatureLocation.HEADER,
            pattern=r"^\s*Bearer(?:\s|$)",
            description="WWW-Authenticate advertises Bearer authentication.",
            confidence=0.95,
        ),
        ResponseSignature(
            name="Content Security Policy",
            category=SignatureCategory.SECURITY_CONTROL,
            location=SignatureLocation.HEADER,
            pattern=r".+",
            description="A Content-Security-Policy header is present.",
            confidence=0.9,
        ),
        ResponseSignature(
            name="X-Frame-Options",
            category=SignatureCategory.SECURITY_CONTROL,
            location=SignatureLocation.HEADER,
            pattern=r"^(DENY|SAMEORIGIN)$",
            description="X-Frame-Options contains a recognized restrictive value.",
            confidence=0.9,
        ),
        ResponseSignature(
            name="HSTS",
            category=SignatureCategory.SECURITY_CONTROL,
            location=SignatureLocation.HEADER,
            pattern=r"max-age\s*=\s*\d+",
            description="Strict-Transport-Security contains max-age.",
            confidence=0.9,
        ),
        ResponseSignature(
            name="Apache error page",
            category=SignatureCategory.ERROR_PAGE,
            location=SignatureLocation.BODY,
            pattern=r"Apache/\d[^<\s]*\s+Server at",
            description="Response body resembles an Apache default error page.",
            confidence=0.7,
        ),
        ResponseSignature(
            name="nginx error page",
            category=SignatureCategory.ERROR_PAGE,
            location=SignatureLocation.BODY,
            pattern=r"<center>nginx</center>",
            description="Response body resembles an nginx error page.",
            confidence=0.7,
        ),
        ResponseSignature(
            name="HTTP 404",
            category=SignatureCategory.ERROR_PAGE,
            location=SignatureLocation.STATUS,
            pattern=r"^404$",
            description="HTTP response status is 404.",
            confidence=1.0,
        ),
        ResponseSignature(
            name="HTTP 500",
            category=SignatureCategory.ERROR_PAGE,
            location=SignatureLocation.STATUS,
            pattern=r"^500$",
            description="HTTP response status is 500.",
            confidence=1.0,
        ),
    )

    def __init__(
        self,
        signatures: tuple[ResponseSignature, ...] | list[ResponseSignature] | None = None,
        include_defaults: bool = True,
    ) -> None:

        self._signatures: list[ResponseSignature] = []

        if include_defaults:
            self._signatures.extend(self.DEFAULT_SIGNATURES)

        if signatures:
            for signature in signatures:
                self.add_signature(signature)

    # ---------------------------------------------------------
    # Signature management
    # ---------------------------------------------------------

    def add_signature(
        self,
        signature: ResponseSignature,
    ) -> None:

        if not isinstance(signature, ResponseSignature):
            raise SignatureError(
                "Expected a ResponseSignature instance."
            )

        if any(
            existing.name.casefold() == signature.name.casefold()
            for existing in self._signatures
        ):
            raise SignatureError(
                f"Signature already exists: {signature.name}"
            )

        self._signatures.append(signature)

    def remove_signature(self, name: str) -> bool:

        for index, signature in enumerate(self._signatures):

            if signature.name.casefold() == name.casefold():
                del self._signatures[index]
                return True

        return False

    def get_signatures(self) -> tuple[ResponseSignature, ...]:
        return tuple(self._signatures)

    # ---------------------------------------------------------
    # Response field extraction
    # ---------------------------------------------------------

    @staticmethod
    def _get_header(
        response: HttpResponse,
        name: str,
    ) -> str | None:

        for key, value in response.headers.items():

            if key.casefold() == name.casefold():
                return value

        return None

    @classmethod
    def _get_values(
        cls,
        response: HttpResponse,
        location: SignatureLocation,
    ) -> tuple[str, ...]:

        if location == SignatureLocation.HEADER:
            return tuple(
                f"{key}: {value}"
                for key, value in response.headers.items()
            )

        if location == SignatureLocation.BODY:
            return (response.text,)

        if location == SignatureLocation.STATUS:
            return (str(response.status_code),)

        if location == SignatureLocation.COOKIE:
            return tuple(
                value
                for key, value in response.headers.items()
                if key.casefold() == "set-cookie"
            )

        return ()

    # ---------------------------------------------------------
    # Matching
    # ---------------------------------------------------------

    @staticmethod
    def _compile(
        signature: ResponseSignature,
    ) -> Pattern[str]:

        flags = (
            0
            if signature.case_sensitive
            else re.IGNORECASE
        )

        return re.compile(signature.pattern, flags)

    def analyze(
        self,
        response: HttpResponse,
    ) -> SignatureAnalysis:
        """Identify configured indicators in an HTTP response."""

        if not isinstance(response, HttpResponse):
            raise SignatureError(
                "Expected an HttpResponse instance."
            )

        matches = []

        for signature in self._signatures:

            pattern = self._compile(signature)

            values = self._get_values(
                response,
                signature.location,
            )

            for value in values:

                match = pattern.search(value)

                if not match:
                    continue

                matched_value = match.group(0)

                if signature.location == SignatureLocation.HEADER:
                    header_name = value.split(":", 1)[0]
                    header_value = value.split(":", 1)[1].strip()

                    matched_value = (
                        f"{header_name}: {header_value}"
                    )

                matches.append(
                    SignatureMatch(
                        signature_name=signature.name,
                        category=signature.category,
                        location=signature.location,
                        matched_value=matched_value[:500],
                        description=signature.description,
                        confidence=signature.confidence,
                    )
                )

                # One match per signature is sufficient.
                break

        return SignatureAnalysis(
            matches=tuple(matches)
        )