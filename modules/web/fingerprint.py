from __future__ import annotations

import json
import re

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping, Optional, Sequence
from urllib.parse import urlsplit

from core.http_client import HttpResponse
from core.response_analyzer import ResponseAnalyzer
from core.response_signatures import ResponseSignatureEngine


class FingerprintError(Exception):
    """Raised when technology fingerprinting cannot be completed."""


class FingerprintConfidence:
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


@dataclass(frozen=True)
class TechnologyEvidence:
    source: str
    indicator: str
    description: str = ""


@dataclass
class TechnologyObservation:
    name: str
    category: str
    confidence: str
    evidence: list[TechnologyEvidence] = field(default_factory=list)
    versions: list[str] = field(default_factory=list)

    def add_evidence(self, evidence: TechnologyEvidence) -> None:
        if evidence not in self.evidence:
            self.evidence.append(evidence)

    def add_version(self, version: str) -> None:
        version = version.strip()

        if version and version not in self.versions:
            self.versions.append(version)


@dataclass
class FingerprintReport:
    url: str
    technologies: list[TechnologyObservation]
    server: Optional[str]
    powered_by: Optional[str]
    title: Optional[str]
    response_status: int
    response_observation: Any = None
    signature_analysis: Any = None
    warnings: list[str] = field(default_factory=list)

    def get_by_category(
        self,
        category: str,
    ) -> list[TechnologyObservation]:
        normalized = category.strip().lower()

        return [
            item
            for item in self.technologies
            if item.category.lower() == normalized
        ]

    def get_technology(
        self,
        name: str,
    ) -> Optional[TechnologyObservation]:
        normalized = name.strip().lower()

        for item in self.technologies:
            if item.name.lower() == normalized:
                return item

        return None

    def summary(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "response_status": self.response_status,
            "server": self.server,
            "powered_by": self.powered_by,
            "title": self.title,
            "technologies": [
                {
                    "name": item.name,
                    "category": item.category,
                    "confidence": item.confidence,
                    "versions": list(item.versions),
                    "evidence": [
                        {
                            "source": evidence.source,
                            "indicator": evidence.indicator,
                            "description": evidence.description,
                        }
                        for evidence in item.evidence
                    ],
                }
                for item in self.technologies
            ],
            "warnings": list(self.warnings),
        }


@dataclass(frozen=True)
class _FingerprintRule:
    name: str
    category: str
    location: str
    pattern: str
    confidence: str
    description: str = ""
    version_pattern: Optional[str] = None


class _HTMLMetadataParser:
    """Extracts passive HTML metadata without executing JavaScript."""

    def __init__(self) -> None:
        from html.parser import HTMLParser

        class Parser(HTMLParser):
            def __init__(self, outer: _HTMLMetadataParser) -> None:
                super().__init__(convert_charrefs=True)
                self.outer = outer
                self.in_title = False
                self.title_parts: list[str] = []

            def handle_starttag(self, tag: str, attrs: list) -> None:
                attributes = {
                    str(key).lower(): value
                    for key, value in attrs
                    if key
                }

                tag = tag.lower()

                if tag == "title":
                    self.in_title = True

                elif tag == "meta":
                    name = (
                        attributes.get("name")
                        or attributes.get("property")
                        or attributes.get("http-equiv")
                    )

                    content = attributes.get("content")

                    if name and content:
                        self.outer.meta[str(name).lower()] = str(content)

                elif tag == "script":
                    src = attributes.get("src")

                    if src:
                        self.outer.script_urls.append(str(src))

                elif tag == "link":
                    href = attributes.get("href")
                    rel = attributes.get("rel", "")

                    if href:
                        self.outer.links.append(
                            {
                                "href": str(href),
                                "rel": str(rel),
                            }
                        )

            def handle_endtag(self, tag: str) -> None:
                if tag.lower() == "title":
                    self.in_title = False

            def handle_data(self, data: str) -> None:
                if self.in_title:
                    self.title_parts.append(data)

        self.meta: dict[str, str] = {}
        self.script_urls: list[str] = []
        self.links: list[dict[str, str]] = []
        self.title: Optional[str] = None
        self._parser = Parser(self)

    def feed(self, html: str) -> None:
        self._parser.feed(html)
        self._parser.close()

        title = " ".join(
            part.strip()
            for part in self._parser.title_parts
            if part.strip()
        )

        self.title = title or None


class WebFingerprinter:
    """
    Passive technology fingerprinting for HTTP responses.

    This component does not send requests, crawl websites, execute
    JavaScript, or attempt vulnerability exploitation.

    It combines:
    - HTTP response headers.
    - Cookies.
    - HTML metadata.
    - Static JavaScript indicators.
    - Configurable technology signatures.
    - Shared response analysis and signature engines.
    """

    DEFAULT_SIGNATURE_PATH = (
        Path(__file__).resolve().parents[2]
        / "data"
        / "patterns"
        / "technology_signatures.json"
    )

    _BUILTIN_RULES = (
        _FingerprintRule(
            "nginx",
            "web_server",
            "header:server",
            r"\bnginx\b",
            FingerprintConfidence.HIGH,
            "Server header identifies nginx.",
            r"\bnginx/([\d.]+)",
        ),
        _FingerprintRule(
            "Apache",
            "web_server",
            "header:server",
            r"\bApache\b",
            FingerprintConfidence.HIGH,
            "Server header identifies Apache.",
            r"\bApache/([\d.]+)",
        ),
        _FingerprintRule(
            "Microsoft IIS",
            "web_server",
            "header:server",
            r"\bMicrosoft-IIS\b",
            FingerprintConfidence.HIGH,
            "Server header identifies Microsoft IIS.",
            r"\bMicrosoft-IIS/([\d.]+)",
        ),
        _FingerprintRule(
            "Express",
            "web_framework",
            "header:x-powered-by",
            r"\bExpress\b",
            FingerprintConfidence.HIGH,
            "X-Powered-By identifies Express.",
        ),
        _FingerprintRule(
            "PHP",
            "programming_language",
            "header:x-powered-by",
            r"\bPHP\b",
            FingerprintConfidence.HIGH,
            "X-Powered-By identifies PHP.",
            r"\bPHP/([\d.]+)",
        ),
        _FingerprintRule(
            "ASP.NET",
            "web_framework",
            "header:x-powered-by",
            r"\bASP\.NET\b",
            FingerprintConfidence.HIGH,
            "X-Powered-By identifies ASP.NET.",
        ),
        _FingerprintRule(
            "WordPress",
            "cms",
            "body",
            r"/wp-content/|/wp-includes/|wp-json",
            FingerprintConfidence.MEDIUM,
            "WordPress resource or API path observed.",
        ),
        _FingerprintRule(
            "Drupal",
            "cms",
            "body",
            r"/sites/(?:default|all)/|drupalSettings",
            FingerprintConfidence.MEDIUM,
            "Drupal resource path or JavaScript variable observed.",
        ),
        _FingerprintRule(
            "Joomla",
            "cms",
            "body",
            r"/media/system/js/|/components/com_",
            FingerprintConfidence.MEDIUM,
            "Joomla resource path observed.",
        ),
        _FingerprintRule(
            "jQuery",
            "javascript_library",
            "body",
            r"jquery(?:[-.]min)?\.js|jQuery\s+v?[\d.]+",
            FingerprintConfidence.MEDIUM,
            "jQuery script reference or version banner observed.",
            r"jQuery\s+v?([\d.]+)",
        ),
        _FingerprintRule(
            "React",
            "javascript_framework",
            "body",
            r"react(?:-dom)?(?:\.production)?(?:\.min)?\.js|"
            r"__REACT_DEVTOOLS_GLOBAL_HOOK__|data-reactroot",
            FingerprintConfidence.MEDIUM,
            "React-related script or DOM indicator observed.",
        ),
        _FingerprintRule(
            "Vue.js",
            "javascript_framework",
            "body",
            r"vue(?:\.runtime)?(?:\.global)?(?:\.prod)?(?:\.min)?\.js|"
            r"data-v-[a-f0-9]+",
            FingerprintConfidence.MEDIUM,
            "Vue-related script or DOM indicator observed.",
        ),
        _FingerprintRule(
            "Angular",
            "javascript_framework",
            "body",
            r"ng-version=|angular(?:\.min)?\.js|"
            r"ng-app(?:=|\s)",
            FingerprintConfidence.MEDIUM,
            "Angular-related DOM or script indicator observed.",
        ),
        _FingerprintRule(
            "Next.js",
            "web_framework",
            "body",
            r"__NEXT_DATA__|/_next/static/",
            FingerprintConfidence.HIGH,
            "Next.js runtime or static asset indicator observed.",
        ),
        _FingerprintRule(
            "Laravel",
            "web_framework",
            "cookie:laravel_session",
            r".+",
            FingerprintConfidence.MEDIUM,
            "Laravel session cookie name observed.",
        ),
        _FingerprintRule(
            "Django",
            "web_framework",
            "cookie:csrftoken",
            r".+",
            FingerprintConfidence.LOW,
            "Django-compatible CSRF cookie name observed.",
        ),
        _FingerprintRule(
            "Flask",
            "web_framework",
            "cookie:session",
            r".+",
            FingerprintConfidence.LOW,
            "Generic session cookie; Flask is only one possible source.",
        ),
        _FingerprintRule(
            "ASP.NET",
            "web_framework",
            "cookie:asp.net_sessionid",
            r".+",
            FingerprintConfidence.MEDIUM,
            "ASP.NET session cookie observed.",
        ),
    )

    _CONFIDENCE_ORDER = {
        FingerprintConfidence.LOW: 1,
        FingerprintConfidence.MEDIUM: 2,
        FingerprintConfidence.HIGH: 3,
    }

    def __init__(
        self,
        signature_engine: Optional[ResponseSignatureEngine] = None,
        response_analyzer: Optional[ResponseAnalyzer] = None,
        signature_path: Optional[Path | str] = None,
        max_body_bytes: int = 2_000_000,
        max_signatures: int = 500,
        max_script_sources: int = 100,
    ) -> None:
        if (
            isinstance(max_body_bytes, bool)
            or not isinstance(max_body_bytes, int)
            or max_body_bytes <= 0
        ):
            raise ValueError("max_body_bytes must be a positive integer.")

        if (
            isinstance(max_signatures, bool)
            or not isinstance(max_signatures, int)
            or max_signatures <= 0
        ):
            raise ValueError("max_signatures must be a positive integer.")

        if (
            isinstance(max_script_sources, bool)
            or not isinstance(max_script_sources, int)
            or max_script_sources <= 0
        ):
            raise ValueError(
                "max_script_sources must be a positive integer."
            )

        self.signature_engine = (
            signature_engine or ResponseSignatureEngine()
        )

        self.response_analyzer = (
            response_analyzer or ResponseAnalyzer()
        )

        self.signature_path = Path(
            signature_path or self.DEFAULT_SIGNATURE_PATH
        )

        self.max_body_bytes = max_body_bytes
        self.max_signatures = max_signatures
        self.max_script_sources = max_script_sources

        self._custom_rules: list[_FingerprintRule] = []
        self._load_warnings: list[str] = []

        self._load_custom_signatures()

    # ---------------------------------------------------------
    # Public API
    # ---------------------------------------------------------

    def fingerprint(
        self,
        response: HttpResponse,
        html: Optional[str] = None,
        javascript_sources: Optional[Iterable[str]] = None,
    ) -> FingerprintReport:
        """
        Fingerprint a supplied HTTP response.

        Optional HTML and JavaScript sources must already have been
        obtained by an authorized upstream workflow.
        """

        if not isinstance(response, HttpResponse):
            raise FingerprintError(
                "response must be a core.http_client.HttpResponse."
            )

        warnings = list(self._load_warnings)

        try:
            response_observation = self.response_analyzer.analyze(
                response
            )
        except Exception as exc:
            response_observation = None
            warnings.append(
                f"Shared response analysis failed: {type(exc).__name__}"
            )

        try:
            signature_analysis = self.signature_engine.analyze(
                response
            )
        except Exception as exc:
            signature_analysis = None
            warnings.append(
                f"Response signature analysis failed: {type(exc).__name__}"
            )

        headers = self._normalize_headers(response.headers)

        server = self._get_header(headers, "server")
        powered_by = self._get_header(headers, "x-powered-by")

        body = self._get_body_text(response, warnings)

        if html is not None:
            if not isinstance(html, str):
                raise FingerprintError("html must be a string.")

            if len(html.encode("utf-8", errors="replace")) > self.max_body_bytes:
                warnings.append(
                    "Supplied HTML exceeded the configured size limit."
                )
            else:
                body = html

        parser = _HTMLMetadataParser()

        try:
            parser.feed(body)
        except Exception as exc:
            warnings.append(
                f"HTML metadata parsing failed: {type(exc).__name__}"
            )

        technologies: dict[str, TechnologyObservation] = {}

        self._inspect_rules(
            headers=headers,
            body=body,
            cookies=self._extract_cookie_names(headers),
            technologies=technologies,
        )

        self._inspect_html_metadata(
            parser=parser,
            technologies=technologies,
        )

        self._inspect_javascript_sources(
            javascript_sources=javascript_sources,
            technologies=technologies,
            warnings=warnings,
        )

        self._inspect_response_signatures(
            signature_analysis=signature_analysis,
            technologies=technologies,
            warnings=warnings,
        )

        technologies_list = sorted(
            technologies.values(),
            key=lambda item: (
                -self._CONFIDENCE_ORDER.get(item.confidence, 0),
                item.category,
                item.name.lower(),
            ),
        )

        return FingerprintReport(
            url=response.url,
            technologies=technologies_list,
            server=server,
            powered_by=powered_by,
            title=parser.title or self._observation_title(
                response_observation
            ),
            response_status=response.status_code,
            response_observation=response_observation,
            signature_analysis=signature_analysis,
            warnings=warnings,
        )

    def fingerprint_many(
        self,
        responses: Iterable[HttpResponse],
    ) -> list[FingerprintReport]:
        reports: list[FingerprintReport] = []

        for response in responses:
            reports.append(self.fingerprint(response))

        return reports

    def get_loaded_custom_signature_count(self) -> int:
        return len(self._custom_rules)

    # ---------------------------------------------------------
    # Signature loading
    # ---------------------------------------------------------

    def _load_custom_signatures(self) -> None:
        if not self.signature_path.exists():
            self._load_warnings.append(
                f"Technology signature file not found: "
                f"{self.signature_path}"
            )
            return

        try:
            with self.signature_path.open(
                "r",
                encoding="utf-8",
            ) as handle:
                data = json.load(handle)

        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            self._load_warnings.append(
                f"Could not load technology signatures: {exc}"
            )
            return

        entries = self._extract_signature_entries(data)

        if entries is None:
            self._load_warnings.append(
                "Technology signature file has an unsupported structure."
            )
            return

        for index, entry in enumerate(entries):
            if index >= self.max_signatures:
                self._load_warnings.append(
                    "Technology signature limit reached; remaining "
                    "signatures were ignored."
                )
                break

            rule = self._parse_custom_rule(entry)

            if rule is not None:
                self._custom_rules.append(rule)

    @staticmethod
    def _extract_signature_entries(
        data: Any,
    ) -> Optional[list[Any]]:
        if isinstance(data, list):
            return data

        if not isinstance(data, dict):
            return None

        for key in ("signatures", "technologies", "rules"):
            entries = data.get(key)

            if isinstance(entries, list):
                return entries

        return None

    @staticmethod
    def _parse_custom_rule(
        entry: Any,
    ) -> Optional[_FingerprintRule]:
        if not isinstance(entry, dict):
            return None

        name = entry.get("name")
        category = entry.get("category")

        if not isinstance(name, str) or not name.strip():
            return None

        if not isinstance(category, str) or not category.strip():
            return None

        location = entry.get("location", "body")
        pattern = entry.get("pattern")
        confidence = entry.get(
            "confidence",
            FingerprintConfidence.MEDIUM,
        )

        match = entry.get("match")

        if isinstance(match, dict):
            location = match.get("location", location)
            pattern = match.get("pattern", pattern)

        if not isinstance(location, str):
            return None

        if not isinstance(pattern, str) or not pattern:
            return None

        if confidence not in (
            FingerprintConfidence.LOW,
            FingerprintConfidence.MEDIUM,
            FingerprintConfidence.HIGH,
        ):
            confidence = FingerprintConfidence.MEDIUM

        version_pattern = entry.get("version_pattern")

        if not isinstance(version_pattern, str):
            version_pattern = None

        description = entry.get("description", "")

        if not isinstance(description, str):
            description = ""

        try:
            re.compile(pattern)

            if version_pattern:
                re.compile(version_pattern)

        except re.error:
            return None

        return _FingerprintRule(
            name=name.strip(),
            category=category.strip(),
            location=location.strip().lower(),
            pattern=pattern,
            confidence=confidence,
            description=description,
            version_pattern=version_pattern,
        )

    # ---------------------------------------------------------
    # Technology analysis
    # ---------------------------------------------------------

    def _inspect_rules(
        self,
        headers: Mapping[str, str],
        body: str,
        cookies: set[str],
        technologies: dict[str, TechnologyObservation],
    ) -> None:
        rules = (*self._BUILTIN_RULES, *self._custom_rules)

        for rule in rules:
            value = self._resolve_rule_value(
                rule.location,
                headers,
                body,
                cookies,
            )

            if value is None:
                continue

            try:
                match = re.search(
                    rule.pattern,
                    value,
                    re.IGNORECASE,
                )
            except re.error:
                continue

            if not match:
                continue

            observation = self._get_or_create(
                technologies,
                rule.name,
                rule.category,
                rule.confidence,
            )

            observation.add_evidence(
                TechnologyEvidence(
                    source=rule.location,
                    indicator=match.group(0)[:200],
                    description=rule.description,
                )
            )

            if rule.version_pattern:
                try:
                    version_match = re.search(
                        rule.version_pattern,
                        value,
                        re.IGNORECASE,
                    )

                    if version_match and version_match.groups():
                        observation.add_version(
                            version_match.group(1)
                        )

                except re.error:
                    pass

    @staticmethod
    def _resolve_rule_value(
        location: str,
        headers: Mapping[str, str],
        body: str,
        cookies: set[str],
    ) -> Optional[str]:
        normalized = location.strip().lower()

        if normalized == "body":
            return body

        if normalized.startswith("header:"):
            header_name = normalized.split(":", 1)[1].strip()
            return headers.get(header_name)

        if normalized.startswith("cookie:"):
            cookie_name = normalized.split(":", 1)[1].strip()

            if cookie_name in cookies:
                return cookie_name

            return None

        if normalized == "headers":
            return "\n".join(
                f"{name}: {value}"
                for name, value in headers.items()
            )

        return None

    def _inspect_html_metadata(
        self,
        parser: _HTMLMetadataParser,
        technologies: dict[str, TechnologyObservation],
    ) -> None:
        generator = parser.meta.get("generator")

        if generator:
            self._inspect_generator(
                generator,
                technologies,
            )

        for link in parser.links:
            href = link["href"].lower()
            rel = link["rel"].lower()

            if "manifest" in rel and href.endswith(".webmanifest"):
                self._add_observation(
                    technologies,
                    "Web App Manifest",
                    "web_technology",
                    FingerprintConfidence.MEDIUM,
                    "html:link",
                    href,
                    "Web application manifest reference observed.",
                )

        for script_url in parser.script_urls:
            self._inspect_script_url(
                script_url,
                technologies,
            )

    def _inspect_generator(
        self,
        generator: str,
        technologies: dict[str, TechnologyObservation],
    ) -> None:
        candidates = (
            ("WordPress", "cms", r"wordpress\s*([\d.]*)"),
            ("Drupal", "cms", r"drupal\s*([\d.]*)"),
            ("Joomla", "cms", r"joomla!?\s*([\d.]*)"),
            ("Hugo", "static_site_generator", r"hugo\s*([\d.]*)"),
            ("Jekyll", "static_site_generator", r"jekyll\s*([\d.]*)"),
        )

        for name, category, pattern in candidates:
            match = re.search(
                pattern,
                generator,
                re.IGNORECASE,
            )

            if not match:
                continue

            observation = self._get_or_create(
                technologies,
                name,
                category,
                FingerprintConfidence.HIGH,
            )

            observation.add_evidence(
                TechnologyEvidence(
                    source="html:meta:generator",
                    indicator=generator[:200],
                    description="HTML generator metadata observed.",
                )
            )

            if match.groups() and match.group(1):
                observation.add_version(match.group(1))

    def _inspect_script_url(
        self,
        script_url: str,
        technologies: dict[str, TechnologyObservation],
    ) -> None:
        value = script_url.lower()

        candidates = (
            ("jQuery", "javascript_library", r"jquery(?:[-.]min)?\.js"),
            ("React", "javascript_framework", r"react(?:-dom)?"),
            ("Vue.js", "javascript_framework", r"vue(?:\.runtime)?"),
            ("Angular", "javascript_framework", r"angular(?:\.min)?\.js"),
            ("Next.js", "web_framework", r"/_next/"),
        )

        for name, category, pattern in candidates:
            if re.search(pattern, value, re.IGNORECASE):
                self._add_observation(
                    technologies,
                    name,
                    category,
                    FingerprintConfidence.MEDIUM,
                    "html:script",
                    script_url,
                    "Technology-related script URL observed.",
                )

    def _inspect_javascript_sources(
        self,
        javascript_sources: Optional[Iterable[str]],
        technologies: dict[str, TechnologyObservation],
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
            if processed >= self.max_script_sources:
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

            if len(source.encode("utf-8", errors="replace")) > self.max_body_bytes:
                warnings.append(
                    "An oversized JavaScript source was ignored."
                )
                continue

            self._inspect_javascript_text(
                source,
                technologies,
            )

    def _inspect_javascript_text(
        self,
        source: str,
        technologies: dict[str, TechnologyObservation],
    ) -> None:
        indicators = (
            (
                "jQuery",
                "javascript_library",
                r"jQuery\s+v?([\d.]+)|"
                r"jquery(?:[-.]min)?\.js",
            ),
            (
                "React",
                "javascript_framework",
                r"__REACT_DEVTOOLS_GLOBAL_HOOK__|"
                r"React\.createElement|"
                r"react-dom",
            ),
            (
                "Vue.js",
                "javascript_framework",
                r"Vue\.version|"
                r"createApp\s*\(|"
                r"__VUE__",
            ),
            (
                "Angular",
                "javascript_framework",
                r"ng\.core|"
                r"ɵɵdefineComponent|"
                r"platformBrowserDynamic",
            ),
        )

        for name, category, pattern in indicators:
            match = re.search(
                pattern,
                source,
                re.IGNORECASE,
            )

            if not match:
                continue

            observation = self._get_or_create(
                technologies,
                name,
                category,
                FingerprintConfidence.MEDIUM,
            )

            observation.add_evidence(
                TechnologyEvidence(
                    source="javascript:static",
                    indicator=match.group(0)[:200],
                    description="Static JavaScript indicator observed.",
                )
            )

            if name == "jQuery" and match.lastindex:
                observation.add_version(match.group(1))

    # ---------------------------------------------------------
    # Shared response signature integration
    # ---------------------------------------------------------

    def _inspect_response_signatures(
        self,
        signature_analysis: Any,
        technologies: dict[str, TechnologyObservation],
        warnings: list[str],
    ) -> None:
        if signature_analysis is None:
            return

        matches = getattr(signature_analysis, "matches", None)

        if matches is None:
            return

        try:
            iterator = iter(matches)
        except TypeError:
            warnings.append(
                "Response signature analysis returned an "
                "unsupported matches structure."
            )
            return

        for match in iterator:
            signature = getattr(match, "signature", None)

            if signature is None:
                continue

            name = getattr(signature, "name", None)

            if not isinstance(name, str) or not name.strip():
                continue

            category = getattr(signature, "category", None)

            if hasattr(category, "value"):
                category = category.value

            category_text = (
                str(category)
                if category is not None
                else "technology"
            )

            confidence = getattr(match, "confidence", None)

            if hasattr(confidence, "value"):
                confidence = confidence.value

            if confidence not in self._CONFIDENCE_ORDER:
                confidence = FingerprintConfidence.MEDIUM

            matched_value = getattr(match, "matched_value", None)

            if matched_value is None:
                matched_value = getattr(match, "value", None)

            if not isinstance(matched_value, str):
                matched_value = name

            self._add_observation(
                technologies,
                name,
                category_text,
                confidence,
                "response_signature",
                matched_value,
                "Shared response signature matched.",
            )

    # ---------------------------------------------------------
    # Helpers
    # ---------------------------------------------------------

    @staticmethod
    def _normalize_headers(
        headers: Any,
    ) -> dict[str, str]:
        normalized: dict[str, str] = {}

        if not isinstance(headers, Mapping):
            return normalized

        for key, value in headers.items():
            if not isinstance(key, str):
                continue

            name = key.strip().lower()

            if not name:
                continue

            if isinstance(value, (list, tuple)):
                text = ", ".join(
                    str(item)
                    for item in value
                    if item is not None
                )
            elif value is None:
                continue
            else:
                text = str(value)

            normalized[name] = text

        return normalized

    @staticmethod
    def _get_header(
        headers: Mapping[str, str],
        name: str,
    ) -> Optional[str]:
        value = headers.get(name.lower())

        if not value:
            return None

        return value.strip() or None

    def _extract_cookie_names(
        self,
        headers: Mapping[str, str],
    ) -> set[str]:
        result: set[str] = set()

        for header_name, header_value in headers.items():
            if header_name == "set-cookie":
                first_part = header_value.split(";", 1)[0]

                if "=" in first_part:
                    cookie_name = first_part.split("=", 1)[0].strip()

                    if cookie_name:
                        result.add(cookie_name.lower())

            elif header_name == "cookie":
                for item in header_value.split(";"):
                    if "=" in item:
                        cookie_name = item.split("=", 1)[0].strip()

                        if cookie_name:
                            result.add(cookie_name.lower())

        return result

    def _get_body_text(
        self,
        response: HttpResponse,
        warnings: list[str],
    ) -> str:
        body = response.body

        if isinstance(body, bytes):
            if len(body) > self.max_body_bytes:
                warnings.append(
                    "Response body exceeded the fingerprinting size "
                    "limit and was truncated locally."
                )
                body = body[:self.max_body_bytes]

            return body.decode("utf-8", errors="replace")

        if isinstance(body, str):
            encoded = body.encode("utf-8", errors="replace")

            if len(encoded) > self.max_body_bytes:
                warnings.append(
                    "Response body exceeded the fingerprinting size "
                    "limit and was truncated locally."
                )
                encoded = encoded[:self.max_body_bytes]

            return encoded.decode("utf-8", errors="replace")

        warnings.append(
            "Response body had an unsupported type; body "
            "fingerprinting was skipped."
        )

        return ""

    @staticmethod
    def _observation_title(
        observation: Any,
    ) -> Optional[str]:
        if observation is None:
            return None

        title = getattr(observation, "title", None)

        return title if isinstance(title, str) else None

    @classmethod
    def _get_or_create(
        cls,
        technologies: dict[str, TechnologyObservation],
        name: str,
        category: str,
        confidence: str,
    ) -> TechnologyObservation:
        key = name.strip().lower()

        if key not in technologies:
            technologies[key] = TechnologyObservation(
                name=name.strip(),
                category=category.strip(),
                confidence=confidence,
            )
            return technologies[key]

        observation = technologies[key]

        current_rank = cls._CONFIDENCE_ORDER.get(
            observation.confidence,
            0,
        )

        new_rank = cls._CONFIDENCE_ORDER.get(
            confidence,
            0,
        )

        if new_rank > current_rank:
            observation.confidence = confidence

        return observation

    @classmethod
    def _add_observation(
        cls,
        technologies: dict[str, TechnologyObservation],
        name: str,
        category: str,
        confidence: str,
        source: str,
        indicator: str,
        description: str,
    ) -> None:
        observation = cls._get_or_create(
            technologies,
            name,
            category,
            confidence,
        )

        observation.add_evidence(
            TechnologyEvidence(
                source=source,
                indicator=indicator[:200],
                description=description,
            )
        )