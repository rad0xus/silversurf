from __future__ import annotations

import re

from dataclasses import dataclass
from html.parser import HTMLParser
from typing import Optional
from urllib.parse import parse_qsl, urlsplit


class ParameterParsingError(ValueError):
    """Raised when parameter extraction encounters invalid input."""


@dataclass(frozen=True)
class Parameter:
    name: str
    value: Optional[str]
    source: str
    location: str
    parameter_type: str = "unknown"
    content_type: Optional[str] = None
    occurrence: int = 1

    @property
    def is_empty(self) -> bool:
        return self.value is None or self.value == ""


@dataclass(frozen=True)
class ParameterCollection:
    parameters: tuple[Parameter, ...]

    @property
    def names(self) -> tuple[str, ...]:
        return tuple(dict.fromkeys(
            parameter.name for parameter in self.parameters
        ))

    @property
    def count(self) -> int:
        return len(self.parameters)

    def find(self, name: str) -> tuple[Parameter, ...]:
        return tuple(
            parameter
            for parameter in self.parameters
            if parameter.name == name
        )

    def by_source(self, source: str) -> tuple[Parameter, ...]:
        normalized = source.lower()
        return tuple(
            parameter
            for parameter in self.parameters
            if parameter.source.lower() == normalized
        )

    def summary(self) -> dict[str, object]:
        return {
            "count": self.count,
            "unique_names": len(self.names),
            "names": list(self.names),
            "sources": sorted({
                parameter.source for parameter in self.parameters
            }),
        }


class _HTMLParameterParser(HTMLParser):
    """Extract named controls and their basic attributes from HTML."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parameters: list[Parameter] = []
        self._textarea: Optional[dict[str, str]] = None
        self._select: Optional[dict[str, str]] = None
        self._textarea_value: list[str] = []
        self._select_options: list[tuple[str, bool, bool]] = []

    def handle_starttag(self, tag, attrs) -> None:
        tag = tag.lower()
        attributes = {
            key.lower(): value if value is not None else ""
            for key, value in attrs
        }

        if tag == "input":
            self._add_input(attributes)
        elif tag == "textarea":
            self._textarea = attributes
            self._textarea_value = []
        elif tag == "select":
            self._select = attributes
            self._select_options = []
        elif tag == "option" and self._select is not None:
            self._start_option(attributes)

    def handle_startendtag(self, tag, attrs) -> None:
        self.handle_starttag(tag, attrs)
        self.handle_endtag(tag)

    def handle_data(self, data: str) -> None:
        if self._textarea is not None:
            self._textarea_value.append(data)

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()

        if tag == "textarea" and self._textarea is not None:
            attributes = self._textarea
            name = attributes.get("name", "")

            if name and "disabled" not in attributes:
                self.parameters.append(
                    Parameter(
                        name=name,
                        value="".join(self._textarea_value),
                        source="html",
                        location="textarea",
                        parameter_type="textarea",
                    )
                )

            self._textarea = None
            self._textarea_value = []

        elif tag == "option" and self._select is not None:
            pass

        elif tag == "select" and self._select is not None:
            self._finish_select()

    def _add_input(self, attributes: dict[str, str]) -> None:
        name = attributes.get("name", "")
        field_type = attributes.get("type", "text").lower()

        if not name or "disabled" in attributes:
            return

        if field_type in {"submit", "button", "image", "reset"}:
            return

        if field_type in {"checkbox", "radio"}:
            if "checked" not in attributes:
                return

        self.parameters.append(
            Parameter(
                name=name,
                value=attributes.get("value", ""),
                source="html",
                location="input",
                parameter_type=field_type,
            )
        )

    def _start_option(self, attributes: dict[str, str]) -> None:
        value = attributes.get("value")
        selected = "selected" in attributes
        disabled = "disabled" in attributes

        self._select_options.append((
            value if value is not None else "",
            selected,
            disabled,
        ))

    def _finish_select(self) -> None:
        attributes = self._select or {}
        name = attributes.get("name", "")

        if name and "disabled" not in attributes:
            options = self._select_options

            selected = [
                value
                for value, is_selected, disabled in options
                if is_selected and not disabled
            ]

            if not selected:
                selected = [
                    value
                    for value, _, disabled in options
                    if not disabled
                ][:1]

            if "multiple" in attributes:
                values = selected
            else:
                values = selected[:1]

            for value in values:
                self.parameters.append(
                    Parameter(
                        name=name,
                        value=value,
                        source="html",
                        location="select",
                        parameter_type=(
                            "select-multiple"
                            if "multiple" in attributes
                            else "select"
                        ),
                    )
                )

        self._select = None
        self._select_options = []


def _validate_parameter_name(name: str) -> str:
    if not isinstance(name, str):
        raise ParameterParsingError("Parameter name must be a string")

    if not name:
        raise ParameterParsingError("Parameter name cannot be empty")

    if any(ord(character) < 32 or ord(character) == 127 for character in name):
        raise ParameterParsingError(
            "Parameter name contains control characters"
        )

    return name


def extract_url_parameters(url: str) -> tuple[Parameter, ...]:
    """Extract query parameters while preserving duplicate occurrences."""
    if not isinstance(url, str) or not url:
        raise ParameterParsingError("URL must be a non-empty string")

    try:
        parsed = urlsplit(url)
        pairs = parse_qsl(
            parsed.query,
            keep_blank_values=True,
            strict_parsing=False,
            encoding="utf-8",
            errors="replace",
        )
    except ValueError as exc:
        raise ParameterParsingError(
            f"Unable to parse URL parameters: {exc}"
        ) from exc

    occurrences: dict[str, int] = {}
    results: list[Parameter] = []

    for name, value in pairs:
        name = _validate_parameter_name(name)
        occurrences[name] = occurrences.get(name, 0) + 1

        results.append(
            Parameter(
                name=name,
                value=value,
                source="url",
                location="query",
                occurrence=occurrences[name],
            )
        )

    return tuple(results)


def extract_form_parameters(
    forms: tuple,
) -> tuple[Parameter, ...]:
    """Extract parameter names and default values from parsed HTML forms."""
    if not isinstance(forms, (tuple, list)):
        raise ParameterParsingError("Forms must be a tuple or list")

    results: list[Parameter] = []

    for form_index, form in enumerate(forms, start=1):
        fields = getattr(form, "fields", None)

        if fields is None:
            raise ParameterParsingError(
                "Form object does not expose a fields collection"
            )

        occurrences: dict[str, int] = {}

        for field in fields:
            name = getattr(field, "name", None)

            if name is None:
                continue

            name = _validate_parameter_name(name)

            if getattr(field, "disabled", False):
                continue

            field_type = getattr(field, "field_type", "unknown")

            if field_type in {"submit", "button", "image", "reset"}:
                continue

            occurrences[name] = occurrences.get(name, 0) + 1

            results.append(
                Parameter(
                    name=name,
                    value=getattr(field, "value", None),
                    source="form",
                    location=f"form[{form_index}]",
                    parameter_type=field_type,
                    occurrence=occurrences[name],
                )
            )

    return tuple(results)


def extract_html_parameters(html: str) -> tuple[Parameter, ...]:
    """Extract named input, textarea, and select controls from HTML."""
    if not isinstance(html, str):
        raise ParameterParsingError("HTML content must be a string")

    parser = _HTMLParameterParser()

    try:
        parser.feed(html)
        parser.close()
    except Exception as exc:
        raise ParameterParsingError(
            f"Unable to parse HTML parameters: {exc}"
        ) from exc

    occurrences: dict[str, int] = {}
    results: list[Parameter] = []

    for parameter in parser.parameters:
        occurrences[parameter.name] = (
            occurrences.get(parameter.name, 0) + 1
        )

        results.append(
            Parameter(
                name=parameter.name,
                value=parameter.value,
                source=parameter.source,
                location=parameter.location,
                parameter_type=parameter.parameter_type,
                occurrence=occurrences[parameter.name],
            )
        )

    return tuple(results)


def extract_json_parameters(
    data: object,
    source: str = "json",
    max_depth: int = 20,
) -> tuple[Parameter, ...]:
    """
    Extract keys from an already-parsed JSON object.

    Values are not serialized into parameter records. Nested objects and
    arrays are traversed with bounded depth.
    """
    if not isinstance(max_depth, int) or isinstance(max_depth, bool):
        raise ParameterParsingError("max_depth must be an integer")

    if max_depth < 1:
        raise ParameterParsingError("max_depth must be at least 1")

    if not isinstance(source, str) or not source.strip():
        raise ParameterParsingError("Source label cannot be empty")

    results: list[Parameter] = []

    def visit(value: object, location: str, depth: int) -> None:
        if depth > max_depth:
            return

        if isinstance(value, dict):
            for key, child in value.items():
                if not isinstance(key, str):
                    continue

                name = _validate_parameter_name(key)

                if isinstance(child, (dict, list)):
                    parameter_value = None
                elif child is None:
                    parameter_value = None
                elif isinstance(child, bool):
                    parameter_value = str(child).lower()
                else:
                    parameter_value = str(child)

                results.append(
                    Parameter(
                        name=name,
                        value=parameter_value,
                        source=source,
                        location=location,
                        parameter_type="json",
                    )
                )

                if isinstance(child, (dict, list)):
                    visit(child, f"{location}.{name}", depth + 1)

        elif isinstance(value, list):
            for index, child in enumerate(value):
                if isinstance(child, (dict, list)):
                    visit(child, f"{location}[{index}]", depth + 1)

    visit(data, "$", 1)

    return tuple(results)


def extract_header_parameters(
    headers: dict[str, str],
) -> tuple[Parameter, ...]:
    """
    Extract parameter-like names from request headers.

    Header names are not automatically classified as vulnerable inputs.
    """
    if not isinstance(headers, dict):
        raise ParameterParsingError("Headers must be a dictionary")

    results: list[Parameter] = []

    for name, value in headers.items():
        if not isinstance(name, str) or not isinstance(value, str):
            continue

        normalized_name = name.strip()

        if not normalized_name:
            continue

        results.append(
            Parameter(
                name=normalized_name,
                value=None,
                source="header",
                location="request-header",
                parameter_type="header",
            )
        )

    return tuple(results)


def collect_parameters(
    *collections: tuple[Parameter, ...],
) -> ParameterCollection:
    """Combine extracted parameter collections without deduplicating them."""
    results: list[Parameter] = []

    for collection in collections:
        if not isinstance(collection, (tuple, list)):
            raise ParameterParsingError(
                "Each parameter collection must be a tuple or list"
            )

        for parameter in collection:
            if not isinstance(parameter, Parameter):
                raise ParameterParsingError(
                    "Collection contains an invalid parameter object"
                )

            results.append(parameter)

    return ParameterCollection(parameters=tuple(results))


def find_interesting_parameters(
    parameters: tuple[Parameter, ...],
) -> tuple[Parameter, ...]:
    """
    Identify parameter names that may warrant manual investigation.

    This is a triage heuristic, not a vulnerability detector.
    """
    if not isinstance(parameters, (tuple, list)):
        raise ParameterParsingError(
            "Parameters must be a tuple or list"
        )

    patterns = (
        r"(^|[_-])(id|uid|user|account|profile|role|admin)([_-]|$)",
        r"(^|[_-])(url|uri|redirect|return|next|callback)([_-]|$)",
        r"(^|[_-])(file|path|folder|dir|document)([_-]|$)",
        r"(^|[_-])(token|key|secret|auth|session)([_-]|$)",
        r"(^|[_-])(query|search|filter|sort|order)([_-]|$)",
        r"(^|[_-])(host|domain|ip|port)([_-]|$)",
    )

    compiled = tuple(re.compile(pattern, re.IGNORECASE) for pattern in patterns)

    return tuple(
        parameter
        for parameter in parameters
        if any(
            pattern.search(parameter.name)
            for pattern in compiled
        )
    )