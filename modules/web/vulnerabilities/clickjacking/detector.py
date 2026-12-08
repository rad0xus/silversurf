from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from html.parser import HTMLParser
from typing import Any, Optional
from urllib.parse import urljoin, urlsplit


class ClickjackingDetectionError(ValueError):
    """Raised when clickjacking surface analysis receives invalid input."""


class ClickjackingSurfaceType(str, Enum):
    AUTHENTICATION = "authentication"
    ACCOUNT_MANAGEMENT = "account_management"
    FINANCIAL_ACTION = "financial_action"
    SECURITY_SETTING = "security_setting"
    STATE_CHANGING_FORM = "state_changing_form"
    INTERACTIVE_CONTROL = "interactive_control"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class ClickjackingControl:
    tag: str
    control_type: Optional[str]
    name: Optional[str]
    element_id: Optional[str]
    text: str
    form_action: Optional[str]
    form_method: Optional[str]
    surface_type: ClickjackingSurfaceType
    indicators: tuple[str, ...]

    def summary(self) -> dict[str, Any]:
        return {
            "tag": self.tag,
            "control_type": self.control_type,
            "name": self.name,
            "element_id": self.element_id,
            "text": self.text,
            "form_action": self.form_action,
            "form_method": self.form_method,
            "surface_type": self.surface_type.value,
            "indicators": list(self.indicators),
        }


@dataclass(frozen=True)
class ClickjackingDetectionReport:
    page_url: str
    controls: tuple[ClickjackingControl, ...]
    forms_count: int
    iframe_count: int
    warnings: tuple[str, ...]

    @property
    def has_interactive_surfaces(self) -> bool:
        return bool(self.controls)

    @property
    def sensitive_surface_count(self) -> int:
        return sum(
            control.surface_type != ClickjackingSurfaceType.INTERACTIVE_CONTROL
            and control.surface_type != ClickjackingSurfaceType.UNKNOWN
            for control in self.controls
        )

    def summary(self) -> dict[str, Any]:
        return {
            "page_url": self.page_url,
            "control_count": len(self.controls),
            "forms_count": self.forms_count,
            "iframe_count": self.iframe_count,
            "sensitive_surface_count": self.sensitive_surface_count,
            "has_interactive_surfaces": self.has_interactive_surfaces,
            "warnings": list(self.warnings),
        }


class _ClickjackingHTMLParser(HTMLParser):
    """Extract interactive controls without executing page scripts."""

    _CONTROL_TAGS = {"button", "input", "a"}
    _SENSITIVE_TERMS = {
        "login": ClickjackingSurfaceType.AUTHENTICATION,
        "log-in": ClickjackingSurfaceType.AUTHENTICATION,
        "signin": ClickjackingSurfaceType.AUTHENTICATION,
        "sign-in": ClickjackingSurfaceType.AUTHENTICATION,
        "logout": ClickjackingSurfaceType.AUTHENTICATION,
        "log-out": ClickjackingSurfaceType.AUTHENTICATION,
        "password": ClickjackingSurfaceType.AUTHENTICATION,
        "authenticate": ClickjackingSurfaceType.AUTHENTICATION,
        "delete": ClickjackingSurfaceType.ACCOUNT_MANAGEMENT,
        "remove": ClickjackingSurfaceType.ACCOUNT_MANAGEMENT,
        "close-account": ClickjackingSurfaceType.ACCOUNT_MANAGEMENT,
        "transfer": ClickjackingSurfaceType.FINANCIAL_ACTION,
        "payment": ClickjackingSurfaceType.FINANCIAL_ACTION,
        "purchase": ClickjackingSurfaceType.FINANCIAL_ACTION,
        "checkout": ClickjackingSurfaceType.FINANCIAL_ACTION,
        "send-money": ClickjackingSurfaceType.FINANCIAL_ACTION,
        "change-password": ClickjackingSurfaceType.SECURITY_SETTING,
        "two-factor": ClickjackingSurfaceType.SECURITY_SETTING,
        "2fa": ClickjackingSurfaceType.SECURITY_SETTING,
        "mfa": ClickjackingSurfaceType.SECURITY_SETTING,
        "security": ClickjackingSurfaceType.SECURITY_SETTING,
        "disable-account": ClickjackingSurfaceType.SECURITY_SETTING,
    }

    def __init__(self, page_url: str, max_controls: int = 500) -> None:
        super().__init__(convert_charrefs=True)
        self.page_url = page_url
        self.max_controls = max_controls
        self.controls: list[ClickjackingControl] = []
        self.forms_count = 0
        self.iframe_count = 0
        self._form_stack: list[dict[str, str]] = []
        self._active_control: Optional[dict[str, Any]] = None
        self._text_depth = 0
        self.warnings: list[str] = []

    def handle_starttag(
        self,
        tag: str,
        attrs: list[tuple[str, Optional[str]]],
    ) -> None:
        tag = tag.casefold()
        attributes = {
            key.casefold(): value or ""
            for key, value in attrs
            if isinstance(key, str)
        }

        if tag == "iframe":
            self.iframe_count += 1

        if tag == "form":
            self.forms_count += 1
            raw_action = attributes.get("action", "")
            action = urljoin(self.page_url, raw_action) if raw_action else self.page_url
            method = attributes.get("method", "get").casefold()

            self._form_stack.append({
                "action": action,
                "method": method,
            })

        if tag in self._CONTROL_TAGS:
            self._start_control(tag, attributes)

        if tag in {"button", "a"} and self._active_control is not None:
            self._text_depth += 1

    def handle_startendtag(
        self,
        tag: str,
        attrs: list[tuple[str, Optional[str]]],
    ) -> None:
        self.handle_starttag(tag, attrs)
        self.handle_endtag(tag)

    def handle_data(self, data: str) -> None:
        if self._active_control is not None and data.strip():
            self._active_control["text"].append(data.strip())

    def handle_endtag(self, tag: str) -> None:
        tag = tag.casefold()

        if tag in self._CONTROL_TAGS and self._active_control is not None:
            self._finish_control()

        if tag == "form" and self._form_stack:
            self._form_stack.pop()

    def _start_control(
        self,
        tag: str,
        attributes: dict[str, str],
    ) -> None:
        if len(self.controls) >= self.max_controls:
            if "Interactive control limit reached" not in self.warnings:
                self.warnings.append("Interactive control limit reached")
            return

        if self._active_control is not None:
            self._finish_control()

        form = self._form_stack[-1] if self._form_stack else {}

        control_type = attributes.get("type", "").casefold() or None
        name = attributes.get("name") or None
        element_id = attributes.get("id") or None

        if tag == "input" and control_type in {
            "hidden",
            "submit",
            "button",
            "image",
            "reset",
        }:
            text = attributes.get("value", "")
        else:
            text = attributes.get("aria-label", "")

        self._active_control = {
            "tag": tag,
            "control_type": control_type,
            "name": name,
            "element_id": element_id,
            "text": [text] if text else [],
            "form_action": form.get("action"),
            "form_method": form.get("method"),
            "attributes": attributes,
        }

        if tag == "input":
            self._finish_control()

    def _finish_control(self) -> None:
        if self._active_control is None:
            return

        item = self._active_control
        self._active_control = None

        text = " ".join(item["text"]).strip()
        attributes = item["attributes"]

        indicators = self._get_indicators(
            text=text,
            name=item["name"],
            element_id=item["element_id"],
            control_type=item["control_type"],
            attributes=attributes,
        )

        surface_type = self._classify(indicators)

        self.controls.append(
            ClickjackingControl(
                tag=item["tag"],
                control_type=item["control_type"],
                name=item["name"],
                element_id=item["element_id"],
                text=text[:300],
                form_action=item["form_action"],
                form_method=item["form_method"],
                surface_type=surface_type,
                indicators=tuple(indicators),
            )
        )

    @classmethod
    def _get_indicators(
        cls,
        text: str,
        name: Optional[str],
        element_id: Optional[str],
        control_type: Optional[str],
        attributes: dict[str, str],
    ) -> list[str]:
        values = [
            text,
            name or "",
            element_id or "",
            attributes.get("aria-label", ""),
            attributes.get("title", ""),
            attributes.get("value", ""),
        ]

        combined = " ".join(values).casefold()
        normalized = combined.replace("_", "-").replace(" ", "-")

        indicators = [
            term
            for term in cls._SENSITIVE_TERMS
            if term in normalized
        ]

        if control_type == "password":
            indicators.append("password-input")

        if attributes.get("contenteditable", "").casefold() == "true":
            indicators.append("contenteditable-control")

        return list(dict.fromkeys(indicators))

    @classmethod
    def _classify(
        cls,
        indicators: list[str],
    ) -> ClickjackingSurfaceType:
        if not indicators:
            return ClickjackingSurfaceType.INTERACTIVE_CONTROL

        for surface_type in (
            ClickjackingSurfaceType.AUTHENTICATION,
            ClickjackingSurfaceType.FINANCIAL_ACTION,
            ClickjackingSurfaceType.SECURITY_SETTING,
            ClickjackingSurfaceType.ACCOUNT_MANAGEMENT,
        ):
            if any(
                term in cls._SENSITIVE_TERMS
                and cls._SENSITIVE_TERMS[term] == surface_type
                for term in indicators
            ):
                return surface_type

        return ClickjackingSurfaceType.UNKNOWN


class ClickjackingDetector:
    """
    Passively identify interactive and potentially sensitive page controls.

    This detector does not determine whether a page can be framed, whether
    a user action can be triggered through an overlay, or whether a
    clickjacking vulnerability exists. Those checks require header analysis
    and browser-based manual validation.
    """

    def __init__(self, max_controls: int = 500) -> None:
        if (
            isinstance(max_controls, bool)
            or not isinstance(max_controls, int)
            or max_controls < 1
        ):
            raise ClickjackingDetectionError(
                "max_controls must be a positive integer"
            )

        self.max_controls = max_controls

    @staticmethod
    def _validate_page_url(page_url: str) -> str:
        if not isinstance(page_url, str) or not page_url.strip():
            raise ClickjackingDetectionError(
                "page_url must be a non-empty string"
            )

        if any(ord(char) < 32 for char in page_url):
            raise ClickjackingDetectionError(
                "page_url contains control characters"
            )

        try:
            parsed = urlsplit(page_url)
            _ = parsed.port
        except ValueError as exc:
            raise ClickjackingDetectionError(
                f"Invalid page URL: {exc}"
            ) from exc

        if (
            parsed.scheme.casefold() not in {"http", "https"}
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
        ):
            raise ClickjackingDetectionError(
                "page_url must be an absolute HTTP or HTTPS URL "
                "without embedded credentials"
            )

        return page_url

    def analyze_html(
        self,
        html: str,
        page_url: str,
    ) -> ClickjackingDetectionReport:
        page_url = self._validate_page_url(page_url)

        if not isinstance(html, str):
            raise ClickjackingDetectionError(
                "html must be a string"
            )

        parser = _ClickjackingHTMLParser(
            page_url=page_url,
            max_controls=self.max_controls,
        )

        try:
            parser.feed(html)
            parser.close()
        except Exception as exc:
            raise ClickjackingDetectionError(
                f"Unable to parse HTML: {exc}"
            ) from exc

        if parser._active_control is not None:
            parser._finish_control()

        warnings = list(parser.warnings)

        if not parser.controls:
            warnings.append(
                "No interactive controls were identified in the supplied HTML"
            )

        if parser.iframe_count:
            warnings.append(
                "The page contains iframe elements; inspect their origins "
                "and embedding behavior separately"
            )

        return ClickjackingDetectionReport(
            page_url=page_url,
            controls=tuple(parser.controls),
            forms_count=parser.forms_count,
            iframe_count=parser.iframe_count,
            warnings=tuple(dict.fromkeys(warnings)),
        )

    def analyze_response(self, response: Any) -> ClickjackingDetectionReport:
        """Analyze HTML from a shared HttpResponse instance."""
        if not hasattr(response, "text") or not hasattr(response, "url"):
            raise ClickjackingDetectionError(
                "Response must expose text and url attributes"
            )

        return self.analyze_html(
            html=response.text,
            page_url=response.url,
        )

    def summary(self) -> dict[str, Any]:
        return {
            "module": "clickjacking",
            "component": "detector",
            "mode": "passive",
            "max_controls": self.max_controls,
            "limitations": (
                "Interactive surface discovery does not establish "
                "frameability or clickjacking exploitability"
            ),
        }