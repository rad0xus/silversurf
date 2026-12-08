from __future__ import annotations

import json
import re

from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Any, Iterable, Optional
from urllib.parse import parse_qsl, urljoin, urlsplit

from core.http_client import HttpResponse


class SurfaceMappingError(Exception):
    """Raised when application surface mapping cannot be completed."""


class SurfaceConfidence:
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


@dataclass
class SurfaceParameter:
    name: str
    location: str
    endpoint: str
    value_present: bool = False
    input_type: Optional[str] = None
    evidence: str = ""


@dataclass
class SurfaceEndpoint:
    url: str
    method: str
    source: str
    content_type: Optional[str] = None
    parameters: list[SurfaceParameter] = field(default_factory=list)
    confidence: str = SurfaceConfidence.MEDIUM
    evidence: list[str] = field(default_factory=list)


@dataclass
class SurfaceResource:
    url: str
    resource_type: str
    source: str
    confidence: str = SurfaceConfidence.MEDIUM


@dataclass
class SurfaceTechnologyClue:
    name: str
    indicator: str
    source: str


@dataclass
class SurfaceMapReport:
    base_url: str
    endpoints: list[SurfaceEndpoint]
    resources: list[SurfaceResource]
    technologies: list[SurfaceTechnologyClue]
    forms_count: int
    links_count: int
    scripts_count: int
    comments_count: int
    warnings: list[str] = field(default_factory=list)

    def get_endpoints(
        self,
        method: Optional[str] = None,
    ) -> list[SurfaceEndpoint]:
        if method is None:
            return list(self.endpoints)

        normalized = method.strip().upper()

        return [
            endpoint
            for endpoint in self.endpoints
            if endpoint.method == normalized
        ]

    def get_parameters(
        self,
        location: Optional[str] = None,
    ) -> list[SurfaceParameter]:
        parameters = [
            parameter
            for endpoint in self.endpoints
            for parameter in endpoint.parameters
        ]

        if location is None:
            return parameters

        normalized = location.strip().lower()

        return [
            parameter
            for parameter in parameters
            if parameter.location.lower() == normalized
        ]

    def get_resources(
        self,
        resource_type: Optional[str] = None,
    ) -> list[SurfaceResource]:
        if resource_type is None:
            return list(self.resources)

        normalized = resource_type.strip().lower()

        return [
            resource
            for resource in self.resources
            if resource.resource_type.lower() == normalized
        ]

    def summary(self) -> dict[str, Any]:
        return {
            "base_url": self.base_url,
            "forms_count": self.forms_count,
            "links_count": self.links_count,
            "scripts_count": self.scripts_count,
            "comments_count": self.comments_count,
            "endpoint_count": len(self.endpoints),
            "resource_count": len(self.resources),
            "technology_clue_count": len(self.technologies),
            "endpoints": [
                {
                    "url": endpoint.url,
                    "method": endpoint.method,
                    "source": endpoint.source,
                    "content_type": endpoint.content_type,
                    "confidence": endpoint.confidence,
                    "evidence": list(endpoint.evidence),
                    "parameters": [
                        {
                            "name": parameter.name,
                            "location": parameter.location,
                            "value_present": parameter.value_present,
                            "input_type": parameter.input_type,
                            "evidence": parameter.evidence,
                        }
                        for parameter in endpoint.parameters
                    ],
                }
                for endpoint in self.endpoints
            ],
            "resources": [
                {
                    "url": resource.url,
                    "resource_type": resource.resource_type,
                    "source": resource.source,
                    "confidence": resource.confidence,
                }
                for resource in self.resources
            ],
            "technologies": [
                {
                    "name": item.name,
                    "indicator": item.indicator,
                    "source": item.source,
                }
                for item in self.technologies
            ],
            "warnings": list(self.warnings),
        }


class _SurfaceHTMLParser(HTMLParser):
    """Extracts application surface indicators from supplied HTML."""

    _INPUT_TYPES = {
        "text",
        "password",
        "email",
        "search",
        "url",
        "number",
        "hidden",
        "tel",
        "date",
        "datetime-local",
        "month",
        "week",
        "time",
        "file",
        "checkbox",
        "radio",
        "submit",
        "reset",
        "button",
    }

    _RESOURCE_ATTRIBUTES = {
        ("script", "src"): "javascript",
        ("img", "src"): "image",
        ("iframe", "src"): "iframe",
        ("frame", "src"): "iframe",
        ("source", "src"): "media",
        ("video", "src"): "media",
        ("audio", "src"): "media",
        ("embed", "src"): "embedded",
        ("object", "data"): "embedded",
        ("link", "href"): "stylesheet_or_link",
    }

    def __init__(
        self,
        base_url: str,
        max_items: int,
    ) -> None:
        super().__init__(convert_charrefs=True)

        self.base_url = base_url
        self.max_items = max_items

        self.forms: list[dict[str, Any]] = []
        self.links: list[str] = []
        self.resources: list[SurfaceResource] = []
        self.comments: list[str] = []
        self.technologies: list[SurfaceTechnologyClue] = []

        self._current_form: Optional[dict[str, Any]] = None
        self._in_form = False
        self._base_href: Optional[str] = None
        self._item_count = 0

    def _can_add(self) -> bool:
        if self._item_count >= self.max_items:
            return False

        self._item_count += 1
        return True

    def _resolve(self, value: str) -> Optional[str]:
        if not value:
            return None

        value = value.strip()

        if not value:
            return None

        try:
            resolved = urljoin(
                self._base_href or self.base_url,
                value,
            )

            parsed = urlsplit(resolved)

            if parsed.scheme.lower() not in ("http", "https"):
                return None

            if not parsed.hostname:
                return None

            if parsed.username or parsed.password:
                return None

            parsed.port

            return resolved

        except (TypeError, ValueError):
            return None

    def handle_starttag(
        self,
        tag: str,
        attrs: list[tuple[str, Optional[str]]],
    ) -> None:
        tag = tag.lower()

        attributes = {
            str(key).lower(): value
            for key, value in attrs
            if key
        }

        if tag == "base":
            href = attributes.get("href")

            if href and self._base_href is None:
                resolved = self._resolve(href)

                if resolved:
                    self._base_href = resolved

        if tag == "form":
            if self._current_form is not None:
                self.handle_endtag("form")

            action = attributes.get("action") or self.base_url
            resolved_action = self._resolve(action)

            self._current_form = {
                "action": resolved_action,
                "method": str(
                    attributes.get("method") or "GET"
                ).upper(),
                "enctype": attributes.get("enctype"),
                "parameters": [],
                "evidence": ["HTML form element observed."],
            }

            self._in_form = True

        elif tag in ("input", "textarea", "select", "button"):
            self._inspect_form_control(tag, attributes)

        elif tag == "a":
            href = attributes.get("href")

            if href and self._can_add():
                resolved = self._resolve(href)

                if resolved:
                    self.links.append(resolved)

        resource_type = self._RESOURCE_ATTRIBUTES.get(
            (tag, "src")
        )

        resource_value = attributes.get("src")

        if resource_type is None:
            resource_type = self._RESOURCE_ATTRIBUTES.get(
                (tag, "href")
            )
            resource_value = attributes.get("href")

        if resource_type is None and tag == "object":
            resource_type = "embedded"
            resource_value = attributes.get("data")

        if resource_type and resource_value and self._can_add():
            resolved = self._resolve(str(resource_value))

            if resolved:
                self.resources.append(
                    SurfaceResource(
                        url=resolved,
                        resource_type=resource_type,
                        source=f"html:{tag}",
                    )
                )

        if tag == "meta":
            self._inspect_meta(attributes)

        if tag == "script":
            script_type = str(
                attributes.get("type") or ""
            ).lower()

            if script_type in (
                "application/ld+json",
                "application/json",
            ):
                self.technologies.append(
                    SurfaceTechnologyClue(
                        name="Embedded JSON",
                        indicator=script_type,
                        source="html:script",
                    )
                )

    def handle_startendtag(
        self,
        tag: str,
        attrs: list[tuple[str, Optional[str]]],
    ) -> None:
        self.handle_starttag(tag, attrs)

        if tag.lower() == "form":
            self.handle_endtag(tag)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "form" and self._current_form is not None:
            self.forms.append(self._current_form)
            self._current_form = None
            self._in_form = False

    def handle_comment(self, data: str) -> None:
        if len(self.comments) < self.max_items:
            self.comments.append(data[:1000])

    def close(self) -> None:
        super().close()

        if self._current_form is not None:
            self.forms.append(self._current_form)
            self._current_form = None
            self._in_form = False

    def _inspect_form_control(
        self,
        tag: str,
        attributes: dict[str, Optional[str]],
    ) -> None:
        if self._current_form is None:
            return

        name = attributes.get("name")

        if not name:
            return

        name = str(name).strip()

        if not name:
            return

        if not self._can_add():
            return

        input_type = str(
            attributes.get("type") or (
                "textarea" if tag == "textarea"
                else "select" if tag == "select"
                else "submit" if tag == "button"
                else "text"
            )
        ).lower()

        if input_type not in self._INPUT_TYPES and input_type not in (
            "textarea",
            "select",
        ):
            input_type = "unknown"

        self._current_form["parameters"].append(
            SurfaceParameter(
                name=name,
                location="form",
                endpoint=self._current_form["action"] or self.base_url,
                value_present=attributes.get("value") is not None,
                input_type=input_type,
                evidence=f"HTML {tag} control.",
            )
        )

    def _inspect_meta(
        self,
        attributes: dict[str, Optional[str]],
    ) -> None:
        name = (
            attributes.get("name")
            or attributes.get("property")
            or attributes.get("http-equiv")
        )

        content = attributes.get("content")

        if not name or not content:
            return

        normalized_name = str(name).strip().lower()
        normalized_content = str(content).strip()

        if normalized_name == "generator":
            self.technologies.append(
                SurfaceTechnologyClue(
                    name="Generator metadata",
                    indicator=normalized_content[:200],
                    source="html:meta:generator",
                )
            )

        elif normalized_name in (
            "application-name",
            "apple-mobile-web-app-title",
        ):
            self.technologies.append(
                SurfaceTechnologyClue(
                    name="Application metadata",
                    indicator=normalized_content[:200],
                    source="html:meta",
                )
            )


class WebSurfaceMapper:
    """
    Maps web application attack surfaces from supplied observations.

    This component performs passive analysis only.

    It identifies:
    - HTML forms and their input parameters.
    - Links and query parameters.
    - JavaScript and other referenced resources.
    - Static API and route references in supplied JavaScript.
    - Technology clues.
    - Potentially interesting application endpoints.

    It does not crawl, fuzz, submit forms, execute JavaScript,
    or send additional HTTP requests.
    """

    _JS_ENDPOINT_PATTERNS = (
        re.compile(
            r"""(?:fetch|axios\.(?:get|post|put|patch|delete)|"""
            r"""XMLHttpRequest)\s*\(\s*['"`]([^'"`]{1,2048})['"`]""",
            re.IGNORECASE,
        ),
        re.compile(
            r"""(?:url|endpoint|apiUrl|baseURL)\s*[:=]\s*"""
            r"""['"`]([^'"`]{1,2048})['"`]""",
            re.IGNORECASE,
        ),
        re.compile(
            r"""['"`]((?:/api/|/graphql|/gql|/rest/|"""
            r"""/v\d+/)[^'"`\s]{0,1024})['"`]""",
            re.IGNORECASE,
        ),
    )

    _JS_PARAMETER_PATTERNS = (
        re.compile(
            r"""(?:searchParams\.get|URLSearchParams)\s*"""
            r"""\(\s*['"`]([^'"`]{1,256})['"`]""",
            re.IGNORECASE,
        ),
    )

    _TECHNOLOGY_PATTERNS = (
        (
            "React",
            re.compile(
                r"__REACT_DEVTOOLS_GLOBAL_HOOK__|React\.createElement",
                re.IGNORECASE,
            ),
        ),
        (
            "Vue.js",
            re.compile(
                r"Vue\.version|createApp\s*\(|__VUE__",
                re.IGNORECASE,
            ),
        ),
        (
            "Angular",
            re.compile(
                r"ng\.core|ɵɵdefineComponent|platformBrowserDynamic",
                re.IGNORECASE,
            ),
        ),
        (
            "jQuery",
            re.compile(
                r"jQuery\s+v?[\d.]+|jquery(?:[-.]min)?\.js",
                re.IGNORECASE,
            ),
        ),
        (
            "Next.js",
            re.compile(
                r"__NEXT_DATA__|/_next/static/",
                re.IGNORECASE,
            ),
        ),
    )

    _INTERESTING_PARAMETER_NAMES = {
        "id",
        "uid",
        "user",
        "username",
        "account",
        "role",
        "admin",
        "file",
        "filename",
        "path",
        "dir",
        "directory",
        "url",
        "uri",
        "redirect",
        "return",
        "returnurl",
        "next",
        "callback",
        "continue",
        "destination",
        "target",
        "host",
        "domain",
        "query",
        "search",
        "filter",
        "sort",
        "page",
        "token",
        "csrf",
        "state",
        "code",
        "key",
        "action",
        "method",
        "debug",
    }

    def __init__(
        self,
        max_html_bytes: int = 2_000_000,
        max_javascript_bytes: int = 2_000_000,
        max_items: int = 1000,
        max_javascript_sources: int = 100,
    ) -> None:
        for name, value in (
            ("max_html_bytes", max_html_bytes),
            ("max_javascript_bytes", max_javascript_bytes),
            ("max_items", max_items),
            ("max_javascript_sources", max_javascript_sources),
        ):
            if (
                isinstance(value, bool)
                or not isinstance(value, int)
                or value <= 0
            ):
                raise ValueError(
                    f"{name} must be a positive integer."
                )

        self.max_html_bytes = max_html_bytes
        self.max_javascript_bytes = max_javascript_bytes
        self.max_items = max_items
        self.max_javascript_sources = max_javascript_sources

    # ---------------------------------------------------------
    # Public API
    # ---------------------------------------------------------

    def map_response(
        self,
        response: HttpResponse,
        javascript_sources: Optional[Iterable[str]] = None,
    ) -> SurfaceMapReport:
        if not isinstance(response, HttpResponse):
            raise SurfaceMappingError(
                "response must be a core.http_client.HttpResponse."
            )

        return self.map_html(
            html=self._extract_body(response),
            base_url=response.url,
            javascript_sources=javascript_sources,
        )

    def map_html(
        self,
        html: str,
        base_url: str,
        javascript_sources: Optional[Iterable[str]] = None,
    ) -> SurfaceMapReport:
        if not isinstance(html, str):
            raise SurfaceMappingError("html must be a string.")

        normalized_base = self._validate_base_url(base_url)
        warnings: list[str] = []

        encoded_html = html.encode(
            "utf-8",
            errors="replace",
        )

        if len(encoded_html) > self.max_html_bytes:
            html = encoded_html[:self.max_html_bytes].decode(
                "utf-8",
                errors="replace",
            )
            warnings.append(
                "HTML exceeded the configured size limit and "
                "was truncated locally."
            )

        parser = _SurfaceHTMLParser(
            base_url=normalized_base,
            max_items=self.max_items,
        )

        try:
            parser.feed(html)
            parser.close()

        except Exception as exc:
            warnings.append(
                f"HTML parsing encountered an error: {type(exc).__name__}"
            )

        endpoints: dict[tuple[str, str], SurfaceEndpoint] = {}
        resources: dict[tuple[str, str], SurfaceResource] = {}
        technologies: dict[str, SurfaceTechnologyClue] = {}

        self._add_query_endpoints(
            parser.links,
            endpoints,
            warnings,
        )

        self._add_form_endpoints(
            parser.forms,
            endpoints,
            warnings,
        )

        self._add_resources(
            parser.resources,
            resources,
        )

        self._add_technologies(
            parser.technologies,
            technologies,
        )

        self._analyze_javascript_sources(
            javascript_sources=javascript_sources,
            base_url=normalized_base,
            endpoints=endpoints,
            technologies=technologies,
            warnings=warnings,
        )

        self._add_link_endpoints(
            parser.links,
            endpoints,
        )

        return SurfaceMapReport(
            base_url=normalized_base,
            endpoints=sorted(
                endpoints.values(),
                key=lambda item: (
                    item.url,
                    item.method,
                    item.source,
                ),
            ),
            resources=sorted(
                resources.values(),
                key=lambda item: (
                    item.resource_type,
                    item.url,
                ),
            ),
            technologies=sorted(
                technologies.values(),
                key=lambda item: item.name.lower(),
            ),
            forms_count=len(parser.forms),
            links_count=len(parser.links),
            scripts_count=sum(
                1
                for resource in parser.resources
                if resource.resource_type == "javascript"
            ),
            comments_count=len(parser.comments),
            warnings=warnings,
        )

    def map_many(
        self,
        responses: Iterable[HttpResponse],
    ) -> list[SurfaceMapReport]:
        reports: list[SurfaceMapReport] = []

        for response in responses:
            reports.append(self.map_response(response))

        return reports

    # ---------------------------------------------------------
    # URL and response validation
    # ---------------------------------------------------------

    @staticmethod
    def _validate_base_url(url: str) -> str:
        if not isinstance(url, str) or not url.strip():
            raise SurfaceMappingError(
                "base_url must be a non-empty URL string."
            )

        if any(ord(char) < 32 or ord(char) == 127 for char in url):
            raise SurfaceMappingError(
                "base_url contains control characters."
            )

        try:
            parsed = urlsplit(url)

            if parsed.scheme.lower() not in ("http", "https"):
                raise SurfaceMappingError(
                    "base_url must use HTTP or HTTPS."
                )

            if not parsed.hostname:
                raise SurfaceMappingError(
                    "base_url must contain a hostname."
                )

            if parsed.username or parsed.password:
                raise SurfaceMappingError(
                    "base_url must not contain credentials."
                )

            parsed.port

        except ValueError as exc:
            raise SurfaceMappingError(
                f"Invalid base URL: {exc}"
            ) from exc

        return url

    def _extract_body(
        self,
        response: HttpResponse,
    ) -> str:
        body = response.body

        if isinstance(body, bytes):
            if len(body) > self.max_html_bytes:
                body = body[:self.max_html_bytes]

            return body.decode("utf-8", errors="replace")

        if isinstance(body, str):
            encoded = body.encode("utf-8", errors="replace")

            if len(encoded) > self.max_html_bytes:
                encoded = encoded[:self.max_html_bytes]

            return encoded.decode("utf-8", errors="replace")

        raise SurfaceMappingError(
            "HTTP response body must be bytes or string."
        )

    # ---------------------------------------------------------
    # Endpoint mapping
    # ---------------------------------------------------------

    def _add_query_endpoints(
        self,
        links: list[str],
        endpoints: dict[tuple[str, str], SurfaceEndpoint],
        warnings: list[str],
    ) -> None:
        for link in links:
            parsed = urlsplit(link)

            if not parsed.query:
                continue

            parameters = self._parse_query_parameters(
                parsed.query,
                link,
            )

            if not parameters:
                continue

            self._add_endpoint(
                endpoints,
                url=self._without_fragment(link),
                method="GET",
                source="html:link",
                parameters=parameters,
                confidence=SurfaceConfidence.MEDIUM,
                evidence=["Query parameters observed in HTML link."],
            )

    def _add_form_endpoints(
        self,
        forms: list[dict[str, Any]],
        endpoints: dict[tuple[str, str], SurfaceEndpoint],
        warnings: list[str],
    ) -> None:
        for form in forms:
            action = form.get("action")

            if not isinstance(action, str) or not action:
                warnings.append(
                    "A form had an invalid or unresolved action URL."
                )
                continue

            method = form.get("method", "GET")

            if method not in ("GET", "POST", "PUT", "PATCH", "DELETE"):
                method = "GET"

            parameters = [
                parameter
                for parameter in form.get("parameters", [])
                if isinstance(parameter, SurfaceParameter)
            ]

            content_type = form.get("enctype")

            self._add_endpoint(
                endpoints,
                url=action,
                method=method,
                source="html:form",
                parameters=parameters,
                content_type=(
                    str(content_type)
                    if content_type
                    else None
                ),
                confidence=SurfaceConfidence.HIGH,
                evidence=list(form.get("evidence", [])),
            )

    def _add_link_endpoints(
        self,
        links: list[str],
        endpoints: dict[tuple[str, str], SurfaceEndpoint],
    ) -> None:
        for link in links:
            self._add_endpoint(
                endpoints,
                url=self._without_fragment(link),
                method="GET",
                source="html:link",
                confidence=SurfaceConfidence.LOW,
                evidence=["Navigational link observed in HTML."],
            )

    def _add_endpoint(
        self,
        endpoints: dict[tuple[str, str], SurfaceEndpoint],
        url: str,
        method: str,
        source: str,
        parameters: Optional[list[SurfaceParameter]] = None,
        content_type: Optional[str] = None,
        confidence: str = SurfaceConfidence.MEDIUM,
        evidence: Optional[list[str]] = None,
    ) -> None:
        normalized_url = self._without_fragment(url)
        normalized_method = method.upper()

        if not self._is_valid_http_url(normalized_url):
            return

        key = (
            normalized_url,
            normalized_method,
        )

        if key not in endpoints:
            endpoints[key] = SurfaceEndpoint(
                url=normalized_url,
                method=normalized_method,
                source=source,
                content_type=content_type,
                confidence=confidence,
                evidence=list(evidence or []),
            )

        endpoint = endpoints[key]

        if confidence == SurfaceConfidence.HIGH:
            endpoint.confidence = SurfaceConfidence.HIGH
        elif (
            confidence == SurfaceConfidence.MEDIUM
            and endpoint.confidence == SurfaceConfidence.LOW
        ):
            endpoint.confidence = SurfaceConfidence.MEDIUM

        if content_type and not endpoint.content_type:
            endpoint.content_type = content_type

        for item in evidence or []:
            if item not in endpoint.evidence:
                endpoint.evidence.append(item)

        for parameter in parameters or []:
            parameter.endpoint = normalized_url

            if not any(
                existing.name == parameter.name
                and existing.location == parameter.location
                and existing.input_type == parameter.input_type
                for existing in endpoint.parameters
            ):
                endpoint.parameters.append(parameter)

    # ---------------------------------------------------------
    # Parameter analysis
    # ---------------------------------------------------------

    def _parse_query_parameters(
        self,
        query: str,
        endpoint: str,
    ) -> list[SurfaceParameter]:
        result: list[SurfaceParameter] = []

        try:
            pairs = parse_qsl(
                query,
                keep_blank_values=True,
                max_num_fields=self.max_items,
            )
        except ValueError:
            return result

        for name, value in pairs:
            if not name:
                continue

            result.append(
                SurfaceParameter(
                    name=name,
                    location="query",
                    endpoint=endpoint,
                    value_present=bool(value),
                    evidence="URL query parameter observed.",
                )
            )

        return result

    def _analyze_javascript_sources(
        self,
        javascript_sources: Optional[Iterable[str]],
        base_url: str,
        endpoints: dict[tuple[str, str], SurfaceEndpoint],
        technologies: dict[str, SurfaceTechnologyClue],
        warnings: list[str],
    ) -> None:
        if javascript_sources is None:
            return

        try:
            iterator = iter(javascript_sources)
        except TypeError:
            warnings.append(
                "javascript_sources must be an iterable of strings."
            )
            return

        processed = 0

        for source in iterator:
            if processed >= self.max_javascript_sources:
                warnings.append(
                    "JavaScript source limit reached; remaining "
                    "sources were ignored."
                )
                break

            processed += 1

            if not isinstance(source, str):
                warnings.append(
                    "A non-string JavaScript source was ignored."
                )
                continue

            encoded = source.encode(
                "utf-8",
                errors="replace",
            )

            if len(encoded) > self.max_javascript_bytes:
                warnings.append(
                    "An oversized JavaScript source was ignored."
                )
                continue

            self._inspect_javascript(
                source=source,
                base_url=base_url,
                endpoints=endpoints,
                technologies=technologies,
            )

    def _inspect_javascript(
        self,
        source: str,
        base_url: str,
        endpoints: dict[tuple[str, str], SurfaceEndpoint],
        technologies: dict[str, SurfaceTechnologyClue],
    ) -> None:
        for pattern in self._JS_ENDPOINT_PATTERNS:
            for match in pattern.finditer(source):
                reference = match.group(1).strip()

                if not reference or reference.startswith(
                    ("javascript:", "data:")
                ):
                    continue

                resolved = self._resolve_reference(
                    reference,
                    base_url,
                )

                if not resolved:
                    continue

                self._add_endpoint(
                    endpoints,
                    url=resolved,
                    method="GET",
                    source="javascript:static",
                    confidence=SurfaceConfidence.LOW,
                    evidence=[
                        "Endpoint-like reference found in supplied "
                        "JavaScript source."
                    ],
                )

        for pattern in self._JS_PARAMETER_PATTERNS:
            for match in pattern.finditer(source):
                name = match.group(1).strip()

                if not name:
                    continue

                self._add_endpoint(
                    endpoints,
                    url=base_url,
                    method="GET",
                    source="javascript:static",
                    parameters=[
                        SurfaceParameter(
                            name=name,
                            location="javascript",
                            endpoint=base_url,
                            evidence=(
                                "Parameter access indicator found "
                                "in supplied JavaScript source."
                            ),
                        )
                    ],
                    confidence=SurfaceConfidence.LOW,
                    evidence=[
                        "JavaScript query-parameter access indicator."
                    ],
                )

        for name, pattern in self._TECHNOLOGY_PATTERNS:
            match = pattern.search(source)

            if match:
                self._add_technology(
                    technologies,
                    name=name,
                    indicator=match.group(0),
                    source="javascript:static",
                )

    # ---------------------------------------------------------
    # Resource and technology mapping
    # ---------------------------------------------------------

    @staticmethod
    def _add_resources(
        observed: list[SurfaceResource],
        resources: dict[tuple[str, str], SurfaceResource],
    ) -> None:
        for resource in observed:
            key = (
                resource.url,
                resource.resource_type,
            )

            resources.setdefault(key, resource)

    @staticmethod
    def _add_technologies(
        observed: list[SurfaceTechnologyClue],
        technologies: dict[str, SurfaceTechnologyClue],
    ) -> None:
        for technology in observed:
            key = technology.name.lower()
            technologies.setdefault(key, technology)

    @staticmethod
    def _add_technology(
        technologies: dict[str, SurfaceTechnologyClue],
        name: str,
        indicator: str,
        source: str,
    ) -> None:
        key = name.lower()

        technologies.setdefault(
            key,
            SurfaceTechnologyClue(
                name=name,
                indicator=indicator[:200],
                source=source,
            ),
        )

    # ---------------------------------------------------------
    # URL helpers
    # ---------------------------------------------------------

    @staticmethod
    def _resolve_reference(
        reference: str,
        base_url: str,
    ) -> Optional[str]:
        try:
            resolved = urljoin(base_url, reference)
            parsed = urlsplit(resolved)

            if parsed.scheme.lower() not in ("http", "https"):
                return None

            if not parsed.hostname:
                return None

            if parsed.username or parsed.password:
                return None

            parsed.port

            return resolved

        except (TypeError, ValueError):
            return None

    @staticmethod
    def _is_valid_http_url(url: str) -> bool:
        try:
            parsed = urlsplit(url)

            if parsed.scheme.lower() not in ("http", "https"):
                return False

            if not parsed.hostname:
                return False

            if parsed.username or parsed.password:
                return False

            parsed.port

            return True

        except (TypeError, ValueError):
            return False

    @staticmethod
    def _without_fragment(url: str) -> str:
        parsed = urlsplit(url)

        return parsed._replace(fragment="").geturl()