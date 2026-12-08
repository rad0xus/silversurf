from __future__ import annotations

from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Optional
from urllib.parse import urljoin, urlsplit


class FormParsingError(ValueError):
    """Raised when form markup cannot be processed safely."""


@dataclass(frozen=True)
class FormField:
    name: Optional[str]
    field_type: str
    value: Optional[str] = None
    required: bool = False
    disabled: bool = False
    readonly: bool = False
    autocomplete: Optional[str] = None
    placeholder: Optional[str] = None
    attributes: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class HTMLForm:
    action: str
    method: str
    enctype: str
    target: Optional[str]
    name: Optional[str]
    form_id: Optional[str]
    fields: tuple[FormField, ...]
    attributes: dict[str, str] = field(default_factory=dict)

    @property
    def field_names(self) -> tuple[str, ...]:
        return tuple(
            item.name
            for item in self.fields
            if item.name is not None
        )

    @property
    def has_password_field(self) -> bool:
        return any(
            item.field_type == "password"
            for item in self.fields
        )

    @property
    def has_file_field(self) -> bool:
        return any(
            item.field_type == "file"
            for item in self.fields
        )

    @property
    def has_submit_field(self) -> bool:
        return any(
            item.field_type in {"submit", "image"}
            for item in self.fields
        )


class _FormHTMLParser(HTMLParser):
    """Extract HTML forms and their associated controls."""

    _CONTROL_TAGS = {"input", "textarea", "select", "button"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.forms: list[dict] = []
        self._current_form: Optional[dict] = None
        self._control_stack: list[dict] = []
        self._select_stack: list[dict] = []

    @staticmethod
    def _attributes(attrs: list[tuple[str, Optional[str]]]) -> dict[str, str]:
        result: dict[str, str] = {}

        for key, value in attrs:
            normalized_key = key.lower()
            result[normalized_key] = value if value is not None else ""

        return result

    def handle_starttag(
        self,
        tag: str,
        attrs: list[tuple[str, Optional[str]]],
    ) -> None:
        tag = tag.lower()
        attributes = self._attributes(attrs)

        if tag == "form":
            self._start_form(attributes)
            return

        if self._current_form is None:
            return

        if tag == "input":
            self._add_input(attributes)
        elif tag == "textarea":
            self._start_textarea(attributes)
        elif tag == "select":
            self._start_select(attributes)
        elif tag == "option":
            self._handle_option(attributes)
        elif tag == "button":
            self._start_button(attributes)

    def handle_startendtag(
        self,
        tag: str,
        attrs: list[tuple[str, Optional[str]]],
    ) -> None:
        self.handle_starttag(tag, attrs)
        self.handle_endtag(tag)

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()

        if self._current_form is None:
            return

        if tag == "textarea":
            self._finish_control("textarea")
        elif tag == "select":
            self._finish_select()
        elif tag == "button":
            self._finish_control("button")
        elif tag == "form":
            self._finish_form()

    def handle_data(self, data: str) -> None:
        if self._control_stack:
            control = self._control_stack[-1]

            if control["tag"] in {"textarea", "button"}:
                control["text"] += data

        if self._select_stack:
            option = self._select_stack[-1].get("current_option")

            if option is not None:
                option["text"] += data

    def _start_form(self, attributes: dict[str, str]) -> None:
        # Malformed nested forms are closed before a new form is started.
        if self._current_form is not None:
            self._finish_form()

        self._current_form = {
            "attributes": attributes,
            "fields": [],
        }

    def _start_control(
        self,
        tag: str,
        attributes: dict[str, str],
    ) -> dict:
        control = {
            "tag": tag,
            "attributes": attributes,
            "text": "",
        }
        self._control_stack.append(control)
        return control

    def _add_input(self, attributes: dict[str, str]) -> None:
        field_type = attributes.get("type", "text").strip().lower()

        if not field_type:
            field_type = "text"

        self._current_form["fields"].append(
            self._make_field(
                attributes,
                field_type=field_type,
                value=attributes.get("value"),
            )
        )

    def _start_textarea(self, attributes: dict[str, str]) -> None:
        self._start_control("textarea", attributes)

    def _start_button(self, attributes: dict[str, str]) -> None:
        self._start_control("button", attributes)

    def _start_select(self, attributes: dict[str, str]) -> None:
        select = {
            "attributes": attributes,
            "options": [],
            "current_option": None,
        }
        self._select_stack.append(select)

    def _handle_option(self, attributes: dict[str, str]) -> None:
        if not self._select_stack:
            return

        select = self._select_stack[-1]

        self._finish_option(select)

        select["current_option"] = {
            "attributes": attributes,
            "text": "",
        }

    def _finish_option(self, select: dict) -> None:
        option = select.get("current_option")

        if option is None:
            return

        attributes = option["attributes"]
        value = attributes.get("value")

        if value is None:
            value = option["text"].strip()

        select["options"].append(
            {
                "value": value,
                "disabled": "disabled" in attributes,
                "selected": "selected" in attributes,
            }
        )
        select["current_option"] = None

    def _finish_select(self) -> None:
        if not self._select_stack:
            return

        select = self._select_stack.pop()
        self._finish_option(select)

        attributes = select["attributes"]
        options = select["options"]

        selected_options = [
            option for option in options
            if option["selected"]
        ]

        if not selected_options:
            selected_options = [
                option for option in options
                if not option["disabled"]
            ][:1]

        values = tuple(
            option["value"]
            for option in selected_options
        )

        self._current_form["fields"].append(
            self._make_field(
                attributes,
                field_type="select-multiple"
                if "multiple" in attributes
                else "select",
                value=",".join(values) if values else None,
            )
        )

    def _finish_control(self, expected_tag: str) -> None:
        if not self._control_stack:
            return

        control = self._control_stack[-1]

        if control["tag"] != expected_tag:
            return

        self._control_stack.pop()

        attributes = control["attributes"]
        text = control["text"].strip()

        if expected_tag == "textarea":
            self._current_form["fields"].append(
                self._make_field(
                    attributes,
                    field_type="textarea",
                    value=text,
                )
            )
            return

        field_type = attributes.get("type", "submit").strip().lower()

        if not field_type:
            field_type = "submit"

        self._current_form["fields"].append(
            self._make_field(
                attributes,
                field_type=field_type,
                value=attributes.get("value") or text or None,
            )
        )

    @staticmethod
    def _make_field(
        attributes: dict[str, str],
        field_type: str,
        value: Optional[str],
    ) -> FormField:
        return FormField(
            name=attributes.get("name") or None,
            field_type=field_type,
            value=value,
            required="required" in attributes,
            disabled="disabled" in attributes,
            readonly="readonly" in attributes,
            autocomplete=attributes.get("autocomplete") or None,
            placeholder=attributes.get("placeholder") or None,
            attributes=dict(attributes),
        )

    def _finish_form(self) -> None:
        if self._current_form is None:
            return

        attributes = self._current_form["attributes"]

        self.forms.append(
            {
                "attributes": attributes,
                "fields": tuple(self._current_form["fields"]),
            }
        )

        self._current_form = None
        self._control_stack.clear()
        self._select_stack.clear()


def parse_forms(
    html: str,
    page_url: str,
) -> tuple[HTMLForm, ...]:
    """
    Extract forms from HTML and resolve their action URLs.

    This function performs parsing only. It does not submit forms,
    generate requests, or determine whether an action is in scope.
    """
    if not isinstance(html, str):
        raise FormParsingError("HTML content must be a string")

    if not isinstance(page_url, str) or not page_url.strip():
        raise FormParsingError("A valid page URL is required")

    try:
        page_parts = urlsplit(page_url)

        if page_parts.scheme.lower() not in {"http", "https"}:
            raise FormParsingError(
                "Page URL must use HTTP or HTTPS"
            )

        if not page_parts.hostname:
            raise FormParsingError(
                "Page URL must contain a hostname"
            )

        parser = _FormHTMLParser()
        parser.feed(html)
        parser.close()

    except FormParsingError:
        raise
    except Exception as exc:
        raise FormParsingError(
            f"Unable to parse HTML forms: {exc}"
        ) from exc

    results: list[HTMLForm] = []

    for parsed_form in parser.forms:
        attributes = parsed_form["attributes"]

        raw_action = attributes.get("action", "").strip()
        raw_method = attributes.get("method", "get").strip().lower()
        raw_enctype = attributes.get(
            "enctype",
            "application/x-www-form-urlencoded",
        ).strip().lower()

        if not raw_method:
            raw_method = "get"

        if not raw_enctype:
            raw_enctype = "application/x-www-form-urlencoded"

        try:
            action = urljoin(page_url, raw_action or page_url)
        except ValueError as exc:
            raise FormParsingError(
                f"Unable to resolve form action: {exc}"
            ) from exc

        results.append(
            HTMLForm(
                action=action,
                method=raw_method,
                enctype=raw_enctype,
                target=attributes.get("target") or None,
                name=attributes.get("name") or None,
                form_id=attributes.get("id") or None,
                fields=parsed_form["fields"],
                attributes=dict(attributes),
            )
        )

    return tuple(results)


def find_forms_by_method(
    forms: tuple[HTMLForm, ...],
    method: str,
) -> tuple[HTMLForm, ...]:
    """Return forms matching an HTTP method, case-insensitively."""
    if not isinstance(method, str) or not method.strip():
        raise FormParsingError("HTTP method cannot be empty")

    normalized_method = method.strip().lower()

    return tuple(
        form for form in forms
        if form.method.lower() == normalized_method
    )


def find_forms_with_field(
    forms: tuple[HTMLForm, ...],
    field_name: str,
) -> tuple[HTMLForm, ...]:
    """Return forms containing a field with the specified name."""
    if not isinstance(field_name, str) or not field_name:
        raise FormParsingError("Field name cannot be empty")

    return tuple(
        form for form in forms
        if field_name in form.field_names
    )