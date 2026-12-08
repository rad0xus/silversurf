from __future__ import annotations

from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Optional
from urllib.parse import urljoin


class HTMLParsingError(ValueError):
    """Raised when HTML content cannot be parsed."""


@dataclass(frozen=True)
class HTMLLink:
    url: str
    text: str = ""
    relation: Optional[str] = None
    element_id: Optional[str] = None
    source: str = "a"


@dataclass(frozen=True)
class HTMLScript:
    src: Optional[str] = None
    inline_content: Optional[str] = None
    script_type: Optional[str] = None
    element_id: Optional[str] = None
    async_load: bool = False
    deferred: bool = False


@dataclass(frozen=True)
class HTMLResource:
    url: str
    resource_type: str
    element_id: Optional[str] = None


@dataclass(frozen=True)
class HTMLDocument:
    title: Optional[str]
    links: tuple[HTMLLink, ...]
    scripts: tuple[HTMLScript, ...]
    resources: tuple[HTMLResource, ...]
    forms: tuple[dict[str, str], ...]
    meta_tags: tuple[dict[str, str], ...]
    comments: tuple[str, ...]
    headings: tuple[tuple[str, str], ...]
    document_base: Optional[str] = None

    @property
    def external_script_urls(self) -> tuple[str, ...]:
        return tuple(
            script.src
            for script in self.scripts
            if script.src is not None
        )

    @property
    def inline_script_count(self) -> int:
        return sum(
            script.inline_content is not None
            for script in self.scripts
        )

    @property
    def resource_urls(self) -> tuple[str, ...]:
        return tuple(resource.url for resource in self.resources)


class _DocumentParser(HTMLParser):
    """Extract useful document structure without executing page content."""

    _RESOURCE_ATTRIBUTES = {
        ("img", "src"): "image",
        ("iframe", "src"): "iframe",
        ("frame", "src"): "frame",
        ("source", "src"): "media",
        ("video", "src"): "media",
        ("audio", "src"): "media",
        ("object", "data"): "object",
        ("embed", "src"): "embed",
        ("link", "href"): "stylesheet_or_resource",
    }

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)

        self.title: Optional[str] = None
        self.links: list[HTMLLink] = []
        self.scripts: list[HTMLScript] = []
        self.resources: list[HTMLResource] = []
        self.forms: list[dict[str, str]] = []
        self.meta_tags: list[dict[str, str]] = []
        self.comments: list[str] = []
        self.headings: list[tuple[str, str]] = []

        self.document_base: Optional[str] = None

        self._title_depth = 0
        self._title_parts: list[str] = []

        self._anchor_stack: list[dict] = []
        self._script_stack: list[dict] = []
        self._heading_stack: list[dict] = []
        self._form_depth = 0

    @staticmethod
    def _attributes(
        attrs: list[tuple[str, Optional[str]]],
    ) -> dict[str, str]:
        return {
            key.lower(): value if value is not None else ""
            for key, value in attrs
        }

    def handle_starttag(
        self,
        tag: str,
        attrs: list[tuple[str, Optional[str]]],
    ) -> None:
        tag = tag.lower()
        attributes = self._attributes(attrs)

        if tag == "title":
            self._title_depth += 1

        elif tag == "base":
            href = attributes.get("href")

            if href and self.document_base is None:
                self.document_base = href

        elif tag == "meta":
            self.meta_tags.append(attributes)

        elif tag == "a":
            self._anchor_stack.append({
                "attributes": attributes,
                "text": [],
            })

        elif tag == "script":
            self._script_stack.append({
                "attributes": attributes,
                "content": [],
            })

        elif tag == "form":
            self._form_depth += 1
            self.forms.append(attributes)

        elif tag.startswith("h") and len(tag) == 2 and tag[1] in "123456":
            self._heading_stack.append({
                "tag": tag,
                "text": [],
            })

        elif tag == "link":
            href = attributes.get("href")
            if href:
                self.resources.append(
                    HTMLResource(
                        url=href,
                        resource_type=self._link_resource_type(attributes),
                        element_id=attributes.get("id") or None,
                    )
                )

        resource_type = self._RESOURCE_ATTRIBUTES.get((tag, "src"))

        if resource_type:
            src = attributes.get("src")

            if src:
                self.resources.append(
                    HTMLResource(
                        url=src,
                        resource_type=resource_type,
                        element_id=attributes.get("id") or None,
                    )
                )

        if tag == "object":
            data = attributes.get("data")

            if data:
                self.resources.append(
                    HTMLResource(
                        url=data,
                        resource_type="object",
                        element_id=attributes.get("id") or None,
                    )
                )

        if tag == "script":
            self._record_external_script(attributes)

    def handle_startendtag(
        self,
        tag: str,
        attrs: list[tuple[str, Optional[str]]],
    ) -> None:
        self.handle_starttag(tag, attrs)
        self.handle_endtag(tag)

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()

        if tag == "title" and self._title_depth:
            self._title_depth -= 1

            if self._title_depth == 0 and self.title is None:
                self.title = " ".join(
                    "".join(self._title_parts).split()
                ) or None
                self._title_parts.clear()

        elif tag == "a" and self._anchor_stack:
            anchor = self._anchor_stack.pop()
            attributes = anchor["attributes"]
            href = attributes.get("href")

            if href:
                self.links.append(
                    HTMLLink(
                        url=href,
                        text=" ".join(
                            "".join(anchor["text"]).split()
                        ),
                        relation=attributes.get("rel") or None,
                        element_id=attributes.get("id") or None,
                    )
                )

        elif tag == "script" and self._script_stack:
            script = self._script_stack.pop()
            attributes = script["attributes"]
            content = "".join(script["content"])

            if not attributes.get("src"):
                self.scripts.append(
                    HTMLScript(
                        inline_content=content,
                        script_type=attributes.get("type") or None,
                        element_id=attributes.get("id") or None,
                        async_load="async" in attributes,
                        deferred="defer" in attributes,
                    )
                )

        elif tag == "form" and self._form_depth:
            self._form_depth -= 1

        elif tag.startswith("h") and len(tag) == 2 and tag[1] in "123456":
            if self._heading_stack:
                heading = self._heading_stack.pop()

                self.headings.append((
                    heading["tag"],
                    " ".join("".join(heading["text"]).split()),
                ))

    def handle_data(self, data: str) -> None:
        if self._title_depth:
            self._title_parts.append(data)

        for anchor in self._anchor_stack:
            anchor["text"].append(data)

        for script in self._script_stack:
            script["content"].append(data)

        for heading in self._heading_stack:
            heading["text"].append(data)

    def handle_comment(self, data: str) -> None:
        self.comments.append(data.strip())

    def _record_external_script(
        self,
        attributes: dict[str, str],
    ) -> None:
        src = attributes.get("src")

        if not src:
            return

        self.scripts.append(
            HTMLScript(
                src=src,
                script_type=attributes.get("type") or None,
                element_id=attributes.get("id") or None,
                async_load="async" in attributes,
                deferred="defer" in attributes,
            )
        )

    @staticmethod
    def _link_resource_type(attributes: dict[str, str]) -> str:
        rel = attributes.get("rel", "").lower().split()

        if "stylesheet" in rel:
            return "stylesheet"

        if "icon" in rel:
            return "icon"

        if "preload" in rel:
            return "preload"

        if "manifest" in rel:
            return "manifest"

        return "link"


def _resolve_reference(reference: str, base_url: str) -> str:
    try:
        return urljoin(base_url, reference)
    except ValueError as exc:
        raise HTMLParsingError(
            f"Unable to resolve HTML reference: {exc}"
        ) from exc


def parse_html(
    html: str,
    page_url: str,
    resolve_references: bool = True,
) -> HTMLDocument:
    """
    Parse HTML into a structured document representation.

    Extracted URLs are observations only. This function does not fetch
    resources, execute JavaScript, submit forms, or authorize discovered
    hosts. Callers must perform scope validation before using any URL.
    """
    if not isinstance(html, str):
        raise HTMLParsingError("HTML content must be a string")

    if not isinstance(page_url, str) or not page_url.strip():
        raise HTMLParsingError("A page URL is required")

    if any(
        ord(character) < 32 or ord(character) == 127
        for character in page_url
    ):
        raise HTMLParsingError("Page URL contains control characters")

    parser = _DocumentParser()

    try:
        parser.feed(html)
        parser.close()
    except Exception as exc:
        raise HTMLParsingError(
            f"Unable to parse HTML document: {exc}"
        ) from exc

    base_url = page_url

    if parser.document_base:
        base_url = _resolve_reference(
            parser.document_base,
            page_url,
        )

    if resolve_references:
        links = tuple(
            HTMLLink(
                url=_resolve_reference(link.url, base_url),
                text=link.text,
                relation=link.relation,
                element_id=link.element_id,
                source=link.source,
            )
            for link in parser.links
        )

        resources = tuple(
            HTMLResource(
                url=_resolve_reference(resource.url, base_url),
                resource_type=resource.resource_type,
                element_id=resource.element_id,
            )
            for resource in parser.resources
        )

        scripts = tuple(
            HTMLScript(
                src=(
                    _resolve_reference(script.src, base_url)
                    if script.src
                    else None
                ),
                inline_content=script.inline_content,
                script_type=script.script_type,
                element_id=script.element_id,
                async_load=script.async_load,
                deferred=script.deferred,
            )
            for script in parser.scripts
        )
    else:
        links = tuple(parser.links)
        resources = tuple(parser.resources)
        scripts = tuple(parser.scripts)

    return HTMLDocument(
        title=parser.title,
        links=links,
        scripts=scripts,
        resources=resources,
        forms=tuple(parser.forms),
        meta_tags=tuple(parser.meta_tags),
        comments=tuple(parser.comments),
        headings=tuple(parser.headings),
        document_base=base_url if parser.document_base else None,
    )


def extract_links(
    html: str,
    page_url: str,
) -> tuple[HTMLLink, ...]:
    """Extract links and resolve them against the page URL."""
    return parse_html(html, page_url).links


def extract_scripts(
    html: str,
    page_url: str,
) -> tuple[HTMLScript, ...]:
    """Extract inline and external scripts."""
    return parse_html(html, page_url).scripts


def extract_meta_tags(html: str) -> tuple[dict[str, str], ...]:
    """Extract meta tag attributes without interpreting their contents."""
    if not isinstance(html, str):
        raise HTMLParsingError("HTML content must be a string")

    parser = _DocumentParser()

    try:
        parser.feed(html)
        parser.close()
    except Exception as exc:
        raise HTMLParsingError(
            f"Unable to parse meta tags: {exc}"
        ) from exc

    return tuple(parser.meta_tags)


def extract_comments(html: str) -> tuple[str, ...]:
    """Extract HTML comments as passive observations."""
    if not isinstance(html, str):
        raise HTMLParsingError("HTML content must be a string")

    parser = _DocumentParser()

    try:
        parser.feed(html)
        parser.close()
    except Exception as exc:
        raise HTMLParsingError(
            f"Unable to parse HTML comments: {exc}"
        ) from exc

    return tuple(parser.comments)