from __future__ import annotations

import re

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional

from ...common.forms import HTMLForm, FormField, parse_forms


class AuthenticationDetectionError(ValueError):
    """Raised when authentication surface analysis fails."""


class AuthenticationSurfaceType(str, Enum):
    LOGIN = "login"
    REGISTRATION = "registration"
    PASSWORD_RESET = "password_reset"
    PASSWORD_CHANGE = "password_change"
    MFA = "mfa"
    ACCOUNT_RECOVERY = "account_recovery"
    UNKNOWN = "unknown"


class AuthenticationIndicator(str, Enum):
    USERNAME_FIELD = "username_field"
    EMAIL_FIELD = "email_field"
    PASSWORD_FIELD = "password_field"
    CURRENT_PASSWORD_FIELD = "current_password_field"
    NEW_PASSWORD_FIELD = "new_password_field"
    OTP_FIELD = "otp_field"
    RECOVERY_CODE_FIELD = "recovery_code_field"
    RESET_TOKEN_FIELD = "reset_token_field"
    AUTHENTICATION_ACTION = "authentication_action"
    RECOVERY_ACTION = "recovery_action"
    MFA_ACTION = "mfa_action"
    PASSWORD_CONFIRMATION = "password_confirmation"


@dataclass(frozen=True)
class AuthenticationFormObservation:
    form_index: int
    surface_type: AuthenticationSurfaceType
    method: str
    action: str
    indicators: tuple[AuthenticationIndicator, ...]
    field_names: tuple[str, ...]
    confidence: str
    rationale: tuple[str, ...]
    requires_manual_review: bool = True

    def summary(self) -> dict[str, Any]:
        return {
            "form_index": self.form_index,
            "surface_type": self.surface_type.value,
            "method": self.method,
            "action": self.action,
            "indicators": [
                indicator.value for indicator in self.indicators
            ],
            "field_names": list(self.field_names),
            "confidence": self.confidence,
            "rationale": list(self.rationale),
            "requires_manual_review": self.requires_manual_review,
        }


@dataclass(frozen=True)
class AuthenticationDetectionReport:
    observations: tuple[AuthenticationFormObservation, ...]
    total_forms: int
    classified_forms: int
    unclassified_forms: int
    page_url: Optional[str] = None
    warnings: tuple[str, ...] = field(default_factory=tuple)

    @property
    def has_authentication_surface(self) -> bool:
        return bool(self.observations)

    def by_type(
        self,
        surface_type: AuthenticationSurfaceType,
    ) -> tuple[AuthenticationFormObservation, ...]:
        return tuple(
            observation
            for observation in self.observations
            if observation.surface_type == surface_type
        )

    def summary(self) -> dict[str, Any]:
        counts = {
            surface_type.value: 0
            for surface_type in AuthenticationSurfaceType
        }

        for observation in self.observations:
            counts[observation.surface_type.value] += 1

        return {
            "total_forms": self.total_forms,
            "classified_forms": self.classified_forms,
            "unclassified_forms": self.unclassified_forms,
            "has_authentication_surface": self.has_authentication_surface,
            "surface_counts": counts,
            "page_url": self.page_url,
            "warnings": list(self.warnings),
        }


_USERNAME_NAMES = {
    "username",
    "user",
    "userid",
    "user_id",
    "login",
    "loginid",
    "login_id",
    "account",
    "accountname",
    "account_name",
}

_EMAIL_NAMES = {
    "email",
    "emailaddress",
    "email_address",
    "mail",
}

_PASSWORD_NAMES = {
    "password",
    "passwd",
    "pass",
    "pwd",
    "userpassword",
    "user_password",
}

_CURRENT_PASSWORD_NAMES = {
    "currentpassword",
    "current_password",
    "oldpassword",
    "old_password",
    "existingpassword",
    "existing_password",
}

_NEW_PASSWORD_NAMES = {
    "newpassword",
    "new_password",
    "passwordnew",
    "password_new",
}

_CONFIRM_PASSWORD_NAMES = {
    "confirmpassword",
    "confirm_password",
    "passwordconfirmation",
    "password_confirmation",
    "repeatpassword",
    "repeat_password",
}

_OTP_NAMES = {
    "otp",
    "totp",
    "code",
    "verificationcode",
    "verification_code",
    "authcode",
    "auth_code",
    "one_time_code",
    "one-time-code",
}

_RECOVERY_CODE_NAMES = {
    "recoverycode",
    "recovery_code",
    "backupcode",
    "backup_code",
    "recoverykey",
    "recovery_key",
}

_RESET_TOKEN_NAMES = {
    "token",
    "resettoken",
    "reset_token",
    "passwordtoken",
    "password_token",
    "verificationtoken",
    "verification_token",
}

_LOGIN_ACTION_TERMS = (
    "login",
    "log-in",
    "signin",
    "sign-in",
    "authenticate",
    "session",
)

_REGISTRATION_ACTION_TERMS = (
    "register",
    "signup",
    "sign-up",
    "create-account",
)

_RESET_ACTION_TERMS = (
    "reset-password",
    "password-reset",
    "forgot-password",
    "forgot_password",
    "reset",
)

_CHANGE_ACTION_TERMS = (
    "change-password",
    "password-change",
    "update-password",
)

_MFA_ACTION_TERMS = (
    "mfa",
    "2fa",
    "two-factor",
    "two_factor",
    "verify-code",
    "verify-otp",
    "challenge",
)

_RECOVERY_ACTION_TERMS = (
    "recover",
    "recovery",
    "account-recovery",
    "account_recovery",
)


def _normalize_name(value: str) -> str:
    return re.sub(r"[^a-z0-9]", "", value.casefold())


def _get_field_value(field: Any, name: str) -> str:
    value = getattr(field, name, "")

    if value is None:
        return ""

    return str(value).strip()


def _field_names(form: HTMLForm) -> tuple[str, ...]:
    fields = getattr(form, "fields", ())

    if not isinstance(fields, (tuple, list)):
        return ()

    names: list[str] = []

    for form_field in fields:
        name = _get_field_value(form_field, "name")

        if name:
            names.append(name)

    return tuple(names)


def _field_types(form: HTMLForm) -> tuple[tuple[str, str], ...]:
    fields = getattr(form, "fields", ())

    if not isinstance(fields, (tuple, list)):
        return ()

    result: list[tuple[str, str]] = []

    for form_field in fields:
        name = _get_field_value(form_field, "name")
        field_type = _get_field_value(form_field, "input_type").casefold()

        if not field_type:
            field_type = _get_field_value(form_field, "type").casefold()

        if name:
            result.append((name, field_type))

    return tuple(result)


def _classify_indicators(
    form: HTMLForm,
) -> tuple[AuthenticationIndicator, ...]:
    indicators: list[AuthenticationIndicator] = []

    field_types = _field_types(form)

    normalized_fields = {
        _normalize_name(name)
        for name, _ in field_types
    }

    types_by_name = {
        _normalize_name(name): field_type
        for name, field_type in field_types
    }

    if normalized_fields & {
        _normalize_name(name) for name in _USERNAME_NAMES
    }:
        indicators.append(AuthenticationIndicator.USERNAME_FIELD)

    if normalized_fields & {
        _normalize_name(name) for name in _EMAIL_NAMES
    }:
        indicators.append(AuthenticationIndicator.EMAIL_FIELD)

    if any(
        field_type == "password"
        or normalized_name in {
            _normalize_name(name) for name in _PASSWORD_NAMES
        }
        for normalized_name, field_type in types_by_name.items()
    ):
        indicators.append(AuthenticationIndicator.PASSWORD_FIELD)

    if normalized_fields & {
        _normalize_name(name) for name in _CURRENT_PASSWORD_NAMES
    }:
        indicators.append(
            AuthenticationIndicator.CURRENT_PASSWORD_FIELD
        )

    if normalized_fields & {
        _normalize_name(name) for name in _NEW_PASSWORD_NAMES
    }:
        indicators.append(AuthenticationIndicator.NEW_PASSWORD_FIELD)

    if normalized_fields & {
        _normalize_name(name) for name in _CONFIRM_PASSWORD_NAMES
    }:
        indicators.append(
            AuthenticationIndicator.PASSWORD_CONFIRMATION
        )

    if normalized_fields & {
        _normalize_name(name) for name in _OTP_NAMES
    }:
        indicators.append(AuthenticationIndicator.OTP_FIELD)

    if normalized_fields & {
        _normalize_name(name) for name in _RECOVERY_CODE_NAMES
    }:
        indicators.append(AuthenticationIndicator.RECOVERY_CODE_FIELD)

    if normalized_fields & {
        _normalize_name(name) for name in _RESET_TOKEN_NAMES
    }:
        indicators.append(AuthenticationIndicator.RESET_TOKEN_FIELD)

    return tuple(indicators)


def _classify_surface(
    form: HTMLForm,
    indicators: tuple[AuthenticationIndicator, ...],
) -> tuple[AuthenticationSurfaceType, tuple[str, ...], str]:
    method = _get_field_value(form, "method").upper()
    action = _get_field_value(form, "action").casefold()

    normalized_action = action.replace("_", "-")

    rationale: list[str] = []

    has_password = (
        AuthenticationIndicator.PASSWORD_FIELD in indicators
    )
    has_current_password = (
        AuthenticationIndicator.CURRENT_PASSWORD_FIELD in indicators
    )
    has_new_password = (
        AuthenticationIndicator.NEW_PASSWORD_FIELD in indicators
    )
    has_otp = AuthenticationIndicator.OTP_FIELD in indicators
    has_recovery_code = (
        AuthenticationIndicator.RECOVERY_CODE_FIELD in indicators
    )
    has_reset_token = (
        AuthenticationIndicator.RESET_TOKEN_FIELD in indicators
    )

    if any(term in normalized_action for term in _RESET_ACTION_TERMS):
        rationale.append("Form action resembles a password-reset endpoint")
        return (
            AuthenticationSurfaceType.PASSWORD_RESET,
            tuple(rationale),
            "high",
        )

    if has_current_password and has_new_password:
        rationale.append(
            "Form contains current-password and new-password fields"
        )
        return (
            AuthenticationSurfaceType.PASSWORD_CHANGE,
            tuple(rationale),
            "high",
        )

    if has_otp or has_recovery_code or any(
        term in normalized_action for term in _MFA_ACTION_TERMS
    ):
        rationale.append("Form contains an MFA-related indicator")
        return (
            AuthenticationSurfaceType.MFA,
            tuple(rationale),
            "medium",
        )

    if has_reset_token:
        rationale.append("Form contains a reset-token-like field")
        return (
            AuthenticationSurfaceType.PASSWORD_RESET,
            tuple(rationale),
            "medium",
        )

    if any(
        term in normalized_action
        for term in _RECOVERY_ACTION_TERMS
    ):
        rationale.append("Form action resembles account recovery")
        return (
            AuthenticationSurfaceType.ACCOUNT_RECOVERY,
            tuple(rationale),
            "medium",
        )

    if has_password and (
        AuthenticationIndicator.USERNAME_FIELD in indicators
        or AuthenticationIndicator.EMAIL_FIELD in indicators
    ):
        rationale.append(
            "Form combines a password field with an identity field"
        )

        if any(
            term in normalized_action
            for term in _REGISTRATION_ACTION_TERMS
        ):
            rationale.append(
                "Form action resembles account registration"
            )
            return (
                AuthenticationSurfaceType.REGISTRATION,
                tuple(rationale),
                "high",
            )

        if any(
            term in normalized_action
            for term in _CHANGE_ACTION_TERMS
        ):
            rationale.append(
                "Form action resembles password modification"
            )
            return (
                AuthenticationSurfaceType.PASSWORD_CHANGE,
                tuple(rationale),
                "medium",
            )

        if any(
            term in normalized_action
            for term in _LOGIN_ACTION_TERMS
        ):
            rationale.append("Form action resembles login")
            return (
                AuthenticationSurfaceType.LOGIN,
                tuple(rationale),
                "high",
            )

        rationale.append(
            "Field combination resembles a login form; action is inconclusive"
        )
        return (
            AuthenticationSurfaceType.LOGIN,
            tuple(rationale),
            "medium",
        )

    if has_password:
        rationale.append("Form contains a password field")
        return (
            AuthenticationSurfaceType.UNKNOWN,
            tuple(rationale),
            "low",
        )

    if any(
        term in normalized_action
        for term in _REGISTRATION_ACTION_TERMS
    ):
        rationale.append(
            "Form action resembles account registration"
        )
        return (
            AuthenticationSurfaceType.REGISTRATION,
            tuple(rationale),
            "low",
        )

    return (
        AuthenticationSurfaceType.UNKNOWN,
        ("No strong authentication form indicators were identified",),
        "low",
    )


class AuthenticationDetector:
    """
    Identify authentication-related forms from already collected HTML.

    This class is passive: it parses supplied content and does not submit
    forms, authenticate, enumerate accounts, or send HTTP requests.
    """

    def analyze_forms(
        self,
        forms: tuple[HTMLForm, ...] | list[HTMLForm],
        page_url: Optional[str] = None,
    ) -> AuthenticationDetectionReport:
        if not isinstance(forms, (tuple, list)):
            raise AuthenticationDetectionError(
                "forms must be a tuple or list"
            )

        observations: list[AuthenticationFormObservation] = []
        unclassified = 0

        for index, form in enumerate(forms):
            if not isinstance(form, HTMLForm):
                raise AuthenticationDetectionError(
                    f"Invalid form at index {index}"
                )

            indicators = _classify_indicators(form)

            surface_type, rationale, confidence = _classify_surface(
                form,
                indicators,
            )

            if surface_type == AuthenticationSurfaceType.UNKNOWN:
                unclassified += 1
                continue

            observations.append(
                AuthenticationFormObservation(
                    form_index=index,
                    surface_type=surface_type,
                    method=_get_field_value(form, "method").upper(),
                    action=_get_field_value(form, "action"),
                    indicators=indicators,
                    field_names=_field_names(form),
                    confidence=confidence,
                    rationale=rationale,
                )
            )

        return AuthenticationDetectionReport(
            observations=tuple(observations),
            total_forms=len(forms),
            classified_forms=len(observations),
            unclassified_forms=unclassified,
            page_url=page_url,
        )

    def analyze_html(
        self,
        html: str,
        page_url: str,
    ) -> AuthenticationDetectionReport:
        if not isinstance(html, str):
            raise AuthenticationDetectionError(
                "HTML content must be a string"
            )

        if not isinstance(page_url, str) or not page_url.strip():
            raise AuthenticationDetectionError(
                "page_url cannot be empty"
            )

        try:
            forms = parse_forms(html, page_url)
        except Exception as exc:
            raise AuthenticationDetectionError(
                f"Unable to parse authentication forms: {exc}"
            ) from exc

        return self.analyze_forms(
            forms=forms,
            page_url=page_url,
        )