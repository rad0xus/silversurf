from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any, Optional
from urllib.parse import urlsplit

from ...common.forms import HTMLForm, FormField, parse_forms


class CSRFDetectorError(ValueError):
    """Raised when CSRF surface analysis receives invalid input."""


class CSRFSurfaceType(str, Enum):
    STATE_CHANGING_FORM = "state_changing_form"
    GET_FORM = "get_form"
    POTENTIAL_TOKEN_FIELD = "potential_token_field"
    PASSWORD_CHANGE = "password_change"
    EMAIL_CHANGE = "email_change"
    ACCOUNT_CHANGE = "account_change"
    PAYMENT_ACTION = "payment_action"
    UNKNOWN = "unknown"


class CSRFSignal(str, Enum):
    STATE_CHANGING_METHOD = "state_changing_method"
    GET_METHOD_FORM = "get_method_form"
    TOKEN_LIKE_FIELD = "token_like_field"
    PASSWORD_FIELD = "password_field"
    EMAIL_FIELD = "email_field"
    SENSITIVE_ACTION = "sensitive_action"
    EXTERNAL_FORM_ACTION = "external_form_action"
    MISSING_ACTION = "missing_action"


@dataclass(frozen=True)
class CSRFFormObservation:
    form_index: int
    page_url: str
    action: Optional[str]
    method: str
    enctype: str
    surface_type: CSRFSurfaceType
    field_names: tuple[str, ...]
    token_like_fields: tuple[str, ...]
    signals: tuple[CSRFSignal, ...]
    warnings: tuple[str, ...]

    @property
    def appears_state_changing(self) -> bool:
        return self.method in {"POST", "PUT", "PATCH", "DELETE"}

    def summary(self) -> dict[str, Any]:
        return {
            "form_index": self.form_index,
            "page_url": self.page_url,
            "action": self.action,
            "method": self.method,
            "enctype": self.enctype,
            "surface_type": self.surface_type.value,
            "field_names": list(self.field_names),
            "token_like_fields": list(self.token_like_fields),
            "signals": sorted(signal.value for signal in self.signals),
            "warnings": list(self.warnings),
            "appears_state_changing": self.appears_state_changing,
        }


@dataclass(frozen=True)
class CSRFDetectionReport:
    page_url: str
    forms: tuple[CSRFFormObservation, ...]
    total_forms: int
    analyzed_forms: int
    skipped_forms: int
    signals: tuple[CSRFSignal, ...]
    warnings: tuple[str, ...]

    @property
    def state_changing_form_count(self) -> int:
        return sum(
            form.appears_state_changing
            for form in self.forms
        )

    @property
    def token_candidate_count(self) -> int:
        return sum(
            bool(form.token_like_fields)
            for form in self.forms
        )

    def summary(self) -> dict[str, Any]:
        return {
            "page_url": self.page_url,
            "total_forms": self.total_forms,
            "analyzed_forms": self.analyzed_forms,
            "skipped_forms": self.skipped_forms,
            "state_changing_form_count": self.state_changing_form_count,
            "token_candidate_count": self.token_candidate_count,
            "signals": sorted(signal.value for signal in self.signals),
            "warnings": list(self.warnings),
        }


class CSRFDetector:
    """
    Passively identify HTML forms that may perform state-changing actions.

    This detector does not submit forms, send requests, validate CSRF tokens,
    or establish whether a vulnerability exists.
    """

    _STATE_CHANGING_METHODS = {
        "POST",
        "PUT",
        "PATCH",
        "DELETE",
    }

    _TOKEN_FIELD_NAMES = {
        "csrf",
        "csrf_token",
        "csrftoken",
        "csrfmiddlewaretoken",
        "authenticity_token",
        "requestverificationtoken",
        "__requestverificationtoken",
        "_token",
        "xsrf",
        "xsrf_token",
        "xsrftoken",
        "nonce",
    }

    _TOKEN_NAME_FRAGMENTS = (
        "csrf",
        "xsrf",
        "authenticity",
        "requestverification",
        "token",
        "nonce",
    )

    _PASSWORD_FIELD_NAMES = {
        "password",
        "passwd",
        "pass",
        "current_password",
        "new_password",
        "confirm_password",
        "old_password",
    }

    _EMAIL_FIELD_NAMES = {
        "email",
        "email_address",
        "new_email",
        "confirm_email",
    }

    _SENSITIVE_ACTION_TERMS = {
        "delete",
        "remove",
        "logout",
        "signout",
        "sign-out",
        "transfer",
        "payment",
        "checkout",
        "purchase",
        "change",
        "update",
        "reset",
        "password",
        "email",
        "profile",
        "account",
        "subscribe",
        "unsubscribe",
        "invite",
        "role",
        "permission",
    }

    def __init__(self, max_forms: int = 500) -> None:
        if (
            isinstance(max_forms, bool)
            or not isinstance(max_forms, int)
            or max_forms <= 0
        ):
            raise CSRFDetectorError(
                "max_forms must be a positive integer"
            )

        self.max_forms = max_forms

    def analyze_html(
        self,
        html: str,
        page_url: str,
    ) -> CSRFDetectionReport:
        if not isinstance(html, str):
            raise CSRFDetectorError("html must be a string")

        page_url = self._validate_page_url(page_url)

        try:
            parsed_forms = parse_forms(
                html,
                page_url,
            )
        except Exception as exc:
            raise CSRFDetectorError(
                f"Unable to parse HTML forms: {exc}"
            ) from exc

        total_forms = len(parsed_forms)
        selected_forms = parsed_forms[: self.max_forms]
        observations: list[CSRFFormObservation] = []

        for index, form in enumerate(selected_forms):
            if not isinstance(form, HTMLForm):
                continue

            observations.append(
                self._analyze_form(
                    form=form,
                    page_url=page_url,
                    form_index=index,
                )
            )

        skipped_forms = max(
            0,
            total_forms - len(observations),
        )

        signals = {
            signal
            for observation in observations
            for signal in observation.signals
        }

        warnings = [
            warning
            for observation in observations
            for warning in observation.warnings
        ]

        if skipped_forms:
            warnings.append(
                f"{skipped_forms} form(s) were not analyzed because "
                f"the configured limit is {self.max_forms}"
            )

        if not observations:
            warnings.append(
                "No analyzable HTML forms were found"
            )

        warnings.append(
            "Form discovery identifies potential input surfaces only; "
            "it does not establish whether requests are state-changing "
            "or whether CSRF protections are effective"
        )

        return CSRFDetectionReport(
            page_url=page_url,
            forms=tuple(observations),
            total_forms=total_forms,
            analyzed_forms=len(observations),
            skipped_forms=skipped_forms,
            signals=tuple(sorted(signals, key=lambda item: item.value)),
            warnings=tuple(dict.fromkeys(warnings)),
        )

    def analyze_response(self, response: Any) -> CSRFDetectionReport:
        if response is None:
            raise CSRFDetectorError("response cannot be None")

        html = getattr(response, "text", None)
        page_url = getattr(response, "url", None)

        if not isinstance(html, str):
            raise CSRFDetectorError(
                "response must expose a string text property"
            )

        if not isinstance(page_url, str):
            raise CSRFDetectorError(
                "response must expose a string url property"
            )

        return self.analyze_html(
            html=html,
            page_url=page_url,
        )

    def _analyze_form(
        self,
        form: HTMLForm,
        page_url: str,
        form_index: int,
    ) -> CSRFFormObservation:
        method = self._normalize_method(
            getattr(form, "method", None)
        )

        action = self._resolve_action(
            page_url,
            getattr(form, "action", None),
        )

        enctype = self._normalize_enctype(
            getattr(form, "enctype", None)
        )

        fields = getattr(form, "fields", ())
        if not isinstance(fields, (list, tuple)):
            fields = ()

        field_names: list[str] = []
        token_like_fields: list[str] = []
        normalized_names: set[str] = set()
        password_fields: set[str] = set()
        email_fields: set[str] = set()

        for field in fields:
            name = self._get_field_name(field)
            if not name:
                continue

            field_names.append(name)

            normalized = self._normalize_field_name(name)
            normalized_names.add(normalized)

            if self._is_token_like(normalized):
                token_like_fields.append(name)

            if normalized in self._PASSWORD_FIELD_NAMES:
                password_fields.add(normalized)

            if normalized in self._EMAIL_FIELD_NAMES:
                email_fields.add(normalized)

        signals: set[CSRFSignal] = set()
        warnings: list[str] = []

        if method in self._STATE_CHANGING_METHODS:
            signals.add(CSRFSignal.STATE_CHANGING_METHOD)
        elif method == "GET":
            signals.add(CSRFSignal.GET_METHOD_FORM)
            warnings.append(
                "The form uses GET; inspect whether the application "
                "incorrectly performs state-changing operations through GET"
            )

        if token_like_fields:
            signals.add(CSRFSignal.TOKEN_LIKE_FIELD)

        if password_fields:
            signals.add(CSRFSignal.PASSWORD_FIELD)

        if email_fields:
            signals.add(CSRFSignal.EMAIL_FIELD)

        if not action:
            signals.add(CSRFSignal.MISSING_ACTION)
            warnings.append(
                "The form has no resolved action; browser submission "
                "normally targets the current document URL"
            )

        elif self._is_external_action(page_url, action):
            signals.add(CSRFSignal.EXTERNAL_FORM_ACTION)
            warnings.append(
                "The form action is cross-origin; verify whether this "
                "is intentional before investigating further"
            )

        action_terms = self._extract_action_terms(action)

        sensitive_terms = (
            action_terms
            | normalized_names
        ) & self._SENSITIVE_ACTION_TERMS

        if sensitive_terms:
            signals.add(CSRFSignal.SENSITIVE_ACTION)

        surface_type = self._classify_surface(
            method=method,
            action=action,
            field_names=normalized_names,
            password_fields=password_fields,
            email_fields=email_fields,
            sensitive_terms=sensitive_terms,
            token_like_fields=token_like_fields,
        )

        if (
            method in self._STATE_CHANGING_METHODS
            and not token_like_fields
        ):
            warnings.append(
                "No token-like form field was identified; protection "
                "may still be implemented through cookies, headers, "
                "or server-side mechanisms"
            )

        if token_like_fields:
            warnings.append(
                "A token-like field was found, but its unpredictability, "
                "session binding, validation, and replay resistance "
                "have not been tested"
            )

        return CSRFFormObservation(
            form_index=form_index,
            page_url=page_url,
            action=action,
            method=method,
            enctype=enctype,
            surface_type=surface_type,
            field_names=tuple(field_names),
            token_like_fields=tuple(token_like_fields),
            signals=tuple(sorted(signals, key=lambda item: item.value)),
            warnings=tuple(dict.fromkeys(warnings)),
        )

    @classmethod
    def _classify_surface(
        cls,
        method: str,
        action: Optional[str],
        field_names: set[str],
        password_fields: set[str],
        email_fields: set[str],
        sensitive_terms: set[str],
        token_like_fields: list[str],
    ) -> CSRFSurfaceType:
        if password_fields:
            return CSRFSurfaceType.PASSWORD_CHANGE

        if email_fields:
            return CSRFSurfaceType.EMAIL_CHANGE

        if "payment" in sensitive_terms or "transfer" in sensitive_terms:
            return CSRFSurfaceType.PAYMENT_ACTION

        if (
            "account" in sensitive_terms
            or "profile" in sensitive_terms
            or "role" in sensitive_terms
            or "permission" in sensitive_terms
        ):
            return CSRFSurfaceType.ACCOUNT_CHANGE

        if token_like_fields:
            return CSRFSurfaceType.POTENTIAL_TOKEN_FIELD

        if method in cls._STATE_CHANGING_METHODS:
            return CSRFSurfaceType.STATE_CHANGING_FORM

        if method == "GET":
            return CSRFSurfaceType.GET_FORM

        return CSRFSurfaceType.UNKNOWN

    @staticmethod
    def _normalize_method(value: Any) -> str:
        if not isinstance(value, str):
            return "GET"

        method = value.strip().upper()

        if not method:
            return "GET"

        if not method.isalpha():
            return "UNKNOWN"

        return method

    @staticmethod
    def _normalize_enctype(value: Any) -> str:
        if not isinstance(value, str) or not value.strip():
            return "application/x-www-form-urlencoded"

        return value.strip().lower()

    @staticmethod
    def _get_field_name(field: Any) -> Optional[str]:
        if isinstance(field, FormField):
            name = getattr(field, "name", None)
        else:
            name = getattr(field, "name", None)

        if not isinstance(name, str):
            return None

        name = name.strip()

        if not name:
            return None

        return name

    @staticmethod
    def _normalize_field_name(name: str) -> str:
        return name.strip().casefold()

    @classmethod
    def _is_token_like(cls, normalized_name: str) -> bool:
        if normalized_name in cls._TOKEN_FIELD_NAMES:
            return True

        return any(
            fragment in normalized_name
            for fragment in cls._TOKEN_NAME_FRAGMENTS
        )

    @staticmethod
    def _resolve_action(
        page_url: str,
        action: Any,
    ) -> Optional[str]:
        if not isinstance(action, str) or not action.strip():
            return None

        action = action.strip()

        try:
            page = urlsplit(page_url)
            parsed = urlsplit(action)

            if parsed.username is not None or parsed.password is not None:
                return None

            if parsed.scheme and parsed.scheme.casefold() not in {
                "http",
                "https",
            }:
                return None

            if parsed.scheme or parsed.netloc:
                _ = parsed.port
                return action

            if action.startswith("//"):
                return f"{page.scheme}:{action}"

            if action.startswith("/"):
                return f"{page.scheme}://{page.netloc}{action}"

            base_path = page.path.rsplit("/", 1)[0]
            resolved_path = f"{base_path}/{action}" if base_path else f"/{action}"

            return f"{page.scheme}://{page.netloc}{resolved_path}"

        except ValueError:
            return None

    @staticmethod
    def _is_external_action(
        page_url: str,
        action: str,
    ) -> bool:
        try:
            page = urlsplit(page_url)
            target = urlsplit(action)

            page_port = page.port or (
                443 if page.scheme.casefold() == "https" else 80
            )
            target_port = target.port or (
                443 if target.scheme.casefold() == "https" else 80
            )

            return (
                page.scheme.casefold() != target.scheme.casefold()
                or (page.hostname or "").casefold()
                != (target.hostname or "").casefold()
                or page_port != target_port
            )

        except ValueError:
            return True

    @staticmethod
    def _extract_action_terms(
        action: Optional[str],
    ) -> set[str]:
        if not action:
            return set()

        try:
            parsed = urlsplit(action)
        except ValueError:
            return set()

        path_parts = parsed.path.casefold().replace("-", "_").split("/")
        terms: set[str] = set()

        for part in path_parts:
            terms.update(
                token
                for token in part.split("_")
                if token
            )

        return terms

    @staticmethod
    def _validate_page_url(page_url: str) -> str:
        if not isinstance(page_url, str) or not page_url.strip():
            raise CSRFDetectorError(
                "page_url must be a non-empty URL"
            )

        page_url = page_url.strip()

        if any(ord(char) < 32 for char in page_url):
            raise CSRFDetectorError(
                "page_url contains control characters"
            )

        try:
            parsed = urlsplit(page_url)
            _ = parsed.port
        except ValueError as exc:
            raise CSRFDetectorError(
                f"Invalid page URL: {exc}"
            ) from exc

        if (
            parsed.scheme.casefold() not in {"http", "https"}
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
        ):
            raise CSRFDetectorError(
                "page_url must be an absolute HTTP or HTTPS URL "
                "without embedded credentials"
            )

        return page_url

    def summary(self) -> dict[str, Any]:
        return {
            "module": "csrf",
            "component": "detector",
            "mode": "passive_html_analysis",
            "sends_requests": False,
            "submits_forms": False,
            "limitations": (
                "Form discovery does not establish whether an operation "
                "changes state or whether CSRF protections are effective"
            ),
        }