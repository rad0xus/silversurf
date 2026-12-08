from __future__ import annotations

import re

from dataclasses import dataclass
from typing import Optional
from urllib.parse import urljoin, urlsplit


class JavaScriptAnalysisError(ValueError):
    """Raised when JavaScript analysis receives invalid input."""


@dataclass(frozen=True)
class JavaScriptReference:
    value: str
    reference_type: str
    source: str
    line: Optional[int] = None


@dataclass(frozen=True)
class JavaScriptFinding:
    category: str
    pattern: str
    description: str
    source: str
    line: Optional[int] = None


@dataclass(frozen=True)
class JavaScriptAnalysis:
    source: str
    external: bool
    references: tuple[JavaScriptReference, ...]
    findings: tuple[JavaScriptFinding, ...]
    line_count: int
    truncated: bool = False

    @property
    def endpoints(self) -> tuple[str, ...]:
        return tuple(
            item.value
            for item in self.references
            if item.reference_type == "endpoint"
        )

    @property
    def urls(self) -> tuple[str, ...]:
        return tuple(
            item.value
            for item in self.references
            if item.reference_type == "url"
        )

    def summary(self) -> dict[str, object]:
        return {
            "source": self.source,
            "external": self.external,
            "line_count": self.line_count,
            "reference_count": len(self.references),
            "endpoint_count": len(self.endpoints),
            "url_count": len(self.urls),
            "finding_count": len(self.findings),
            "truncated": self.truncated,
        }


@dataclass(frozen=True)
class JavaScriptDocumentAnalysis:
    page_url: str
    scripts: tuple[JavaScriptAnalysis, ...]

    @property
    def external_script_count(self) -> int:
        return sum(script.external for script in self.scripts)

    @property
    def inline_script_count(self) -> int:
        return sum(not script.external for script in self.scripts)

    @property
    def all_endpoints(self) -> tuple[str, ...]:
        return tuple(dict.fromkeys(
            endpoint
            for script in self.scripts
            for endpoint in script.endpoints
        ))

    @property
    def all_urls(self) -> tuple[str, ...]:
        return tuple(dict.fromkeys(
            url
            for script in self.scripts
            for url in script.urls
        ))

    def summary(self) -> dict[str, object]:
        return {
            "page_url": self.page_url,
            "script_count": len(self.scripts),
            "external_script_count": self.external_script_count,
            "inline_script_count": self.inline_script_count,
            "unique_endpoint_count": len(self.all_endpoints),
            "unique_url_count": len(self.all_urls),
            "finding_count": sum(
                len(script.findings) for script in self.scripts
            ),
        }


_MAX_SOURCE_LENGTH = 1_000_000

_REFERENCE_PATTERNS = (
    (
        "endpoint",
        re.compile(
            r"""(?ix)
            (?:
                fetch\s*\(\s*|
                axios\s*\.\s*(?:get|post|put|patch|delete)\s*\(\s*|
                XMLHttpRequest\s*\.\s*open\s*\([^,]+,\s*|
                \.open\s*\([^,]+,\s*
            )
            ["'`]([^"'`]+)["'`]
            """
        ),
    ),
    (
        "url",
        re.compile(
            r"""(?ix)
            ["'`](
                https?://[^"'`\s<>]+
            )["'`]
            """
        ),
    ),
    (
        "endpoint",
        re.compile(
            r"""(?ix)
            ["'`](
                /(?:api|graphql|rest|auth|login|logout|admin|user|users|account|accounts|v[0-9]+)/
                [^"'`\s<>]*
            )["'`]
            """
        ),
    ),
)

_SENSITIVE_SOURCE_PATTERNS = (
    (
        "client_storage",
        r"\b(?:localStorage|sessionStorage)\s*\.",
        "JavaScript accesses browser storage",
    ),
    (
        "cookie_access",
        r"\bdocument\s*\.\s*cookie\b",
        "JavaScript accesses document.cookie",
    ),
    (
        "message_listener",
        r"\baddEventListener\s*\(\s*['\"]message['\"]",
        "JavaScript registers a message event listener",
    ),
    (
        "postmessage",
        r"\bpostMessage\s*\(",
        "JavaScript uses postMessage",
    ),
)

_SINK_PATTERNS = (
    (
        "dom_html_sink",
        r"\b(?:innerHTML|outerHTML)\s*=",
        "JavaScript assigns to an HTML-parsing DOM property",
    ),
    (
        "document_write",
        r"\bdocument\s*\.\s*write(?:ln)?\s*\(",
        "JavaScript uses document.write",
    ),
    (
        "dynamic_code",
        r"\b(?:eval|Function)\s*\(",
        "JavaScript contains a dynamic code execution construct",
    ),
    (
        "script_url",
        r"\.src\s*=",
        "JavaScript assigns a script or resource URL property",
    ),
    (
        "html_insertion",
        r"\binsertAdjacentHTML\s*\(",
        "JavaScript uses insertAdjacentHTML",
    ),
)


def _validate_source(source: str) -> str:
    if not isinstance(source, str):
        raise JavaScriptAnalysisError(
            "JavaScript source must be a string"
        )

    return source


def _line_number(source: str, position: int) -> int:
    return source.count("\n", 0, position) + 1


def _extract_references(
    source: str,
    source_name: str,
    base_url: Optional[str],
) -> tuple[JavaScriptReference, ...]:
    references: list[JavaScriptReference] = []
    seen: set[tuple[str, str]] = set()

    for reference_type, pattern in _REFERENCE_PATTERNS:
        for match in pattern.finditer(source):
            value = match.group(1).strip()

            if not value:
                continue

            if value.startswith(("javascript:", "data:")):
                continue

            if reference_type == "url" and base_url:
                try:
                    parsed = urlsplit(value)

                    if parsed.scheme.lower() not in {"http", "https"}:
                        continue

                    value = value
                except ValueError:
                    continue

            elif reference_type == "endpoint" and base_url:
                try:
                    parsed = urlsplit(value)

                    if parsed.scheme or parsed.netloc:
                        if parsed.scheme.lower() not in {"http", "https"}:
                            continue
                    elif value.startswith("//"):
                        value = f"{urlsplit(base_url).scheme}:{value}"
                    else:
                        value = urljoin(base_url, value)
                except ValueError:
                    continue

            identity = (reference_type, value)

            if identity in seen:
                continue

            seen.add(identity)

            references.append(
                JavaScriptReference(
                    value=value,
                    reference_type=reference_type,
                    source=source_name,
                    line=_line_number(source, match.start()),
                )
            )

    return tuple(references)


def _extract_findings(
    source: str,
    source_name: str,
) -> tuple[JavaScriptFinding, ...]:
    findings: list[JavaScriptFinding] = []

    for category, expression, description in (
        *_SENSITIVE_SOURCE_PATTERNS,
        *_SINK_PATTERNS,
    ):
        pattern = re.compile(expression, re.IGNORECASE)

        for match in pattern.finditer(source):
            findings.append(
                JavaScriptFinding(
                    category=category,
                    pattern=expression,
                    description=description,
                    source=source_name,
                    line=_line_number(source, match.start()),
                )
            )

    return tuple(findings)


def analyze_javascript(
    source: str,
    source_name: str = "inline",
    base_url: Optional[str] = None,
    external: bool = False,
    max_source_length: int = _MAX_SOURCE_LENGTH,
) -> JavaScriptAnalysis:
    """
    Perform bounded, static JavaScript inspection.

    This is pattern-based reconnaissance, not JavaScript execution,
    data-flow analysis, or vulnerability confirmation.
    """
    source = _validate_source(source)

    if not isinstance(source_name, str) or not source_name.strip():
        raise JavaScriptAnalysisError(
            "Source name must be a non-empty string"
        )

    if (
        not isinstance(max_source_length, int)
        or isinstance(max_source_length, bool)
        or max_source_length < 1
    ):
        raise JavaScriptAnalysisError(
            "max_source_length must be a positive integer"
        )

    if base_url is not None:
        if not isinstance(base_url, str) or not base_url.strip():
            raise JavaScriptAnalysisError(
                "base_url must be a non-empty URL"
            )

        parsed_base = urlsplit(base_url)

        if (
            parsed_base.scheme.lower() not in {"http", "https"}
            or not parsed_base.hostname
        ):
            raise JavaScriptAnalysisError(
                "base_url must be an absolute HTTP(S) URL"
            )

    truncated = len(source) > max_source_length
    inspected_source = source[:max_source_length]

    references = _extract_references(
        inspected_source,
        source_name,
        base_url,
    )

    findings = _extract_findings(
        inspected_source,
        source_name,
    )

    return JavaScriptAnalysis(
        source=source_name,
        external=external,
        references=references,
        findings=findings,
        line_count=inspected_source.count("\n") + 1
        if inspected_source else 0,
        truncated=truncated,
    )


def analyze_html_scripts(
    document,
    page_url: str,
    max_source_length: int = _MAX_SOURCE_LENGTH,
) -> JavaScriptDocumentAnalysis:
    """
    Analyze scripts already extracted by modules.web.common.html_parser.

    External script URLs are recorded as references only. This function
    does not download external scripts or execute any JavaScript.
    """
    if not isinstance(page_url, str) or not page_url.strip():
        raise JavaScriptAnalysisError(
            "Page URL must be a non-empty string"
        )

    scripts = getattr(document, "scripts", None)

    if scripts is None:
        raise JavaScriptAnalysisError(
            "HTML document does not expose a scripts collection"
        )

    analyses: list[JavaScriptAnalysis] = []

    for index, script in enumerate(scripts, start=1):
        src = getattr(script, "src", None)
        inline_content = getattr(script, "inline_content", None)

        if src:
            try:
                resolved_url = urljoin(page_url, src)
            except ValueError as exc:
                raise JavaScriptAnalysisError(
                    f"Unable to resolve script URL: {exc}"
                ) from exc

            analyses.append(
                JavaScriptAnalysis(
                    source=resolved_url,
                    external=True,
                    references=(
                        JavaScriptReference(
                            value=resolved_url,
                            reference_type="script",
                            source=resolved_url,
                        ),
                    ),
                    findings=(),
                    line_count=0,
                )
            )

        elif inline_content is not None:
            analyses.append(
                analyze_javascript(
                    source=inline_content,
                    source_name=f"inline-script-{index}",
                    base_url=page_url,
                    external=False,
                    max_source_length=max_source_length,
                )
            )

    return JavaScriptDocumentAnalysis(
        page_url=page_url,
        scripts=tuple(analyses),
    )