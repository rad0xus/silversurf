from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Iterable, Optional
from urllib.parse import urljoin, urlsplit, urlunsplit


class GraphQLDiscoveryError(Exception):
    """Raised when GraphQL endpoint discovery cannot be completed."""


class GraphQLDiscoverySource(str, Enum):
    HTML = "html"
    JAVASCRIPT = "javascript"
    URL = "url"
    RESPONSE = "response"
    COMMON_PATH = "common_path"


class GraphQLCandidateConfidence(str, Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


@dataclass(frozen=True)
class GraphQLEndpointCandidate:
    url: str
    source: GraphQLDiscoverySource
    confidence: GraphQLCandidateConfidence
    indicators: tuple[str, ...] = ()
    requires_validation: bool = True


@dataclass
class GraphQLDiscoveryReport:
    base_url: str
    candidates: list[GraphQLEndpointCandidate] = field(default_factory=list)
    rejected_references: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def candidate_count(self) -> int:
        return len(self.candidates)

    def summary(self) -> dict:
        return {
            "base_url": self.base_url,
            "candidate_count": self.candidate_count,
            "candidates": [
                {
                    "url": candidate.url,
                    "source": candidate.source.value,
                    "confidence": candidate.confidence.value,
                    "indicators": list(candidate.indicators),
                    "requires_validation": candidate.requires_validation,
                }
                for candidate in self.candidates
            ],
            "rejected_reference_count": len(self.rejected_references),
            "warnings": list(self.warnings),
        }


class GraphQLDiscovery:
    """
    Passively identifies potential GraphQL endpoints from supplied application
    content and references.

    This class does not make HTTP requests, execute GraphQL operations, or
    perform endpoint brute forcing. Candidate endpoints require later
    validation through the shared HTTP client and approved task workflow.
    """

    _COMMON_PATHS = (
        "/graphql",
        "/graphql/",
        "/api/graphql",
        "/api/graphql/",
        "/v1/graphql",
        "/v2/graphql",
        "/query",
        "/gql",
    )

    _GRAPHQL_PATH_PATTERN = re.compile(
        r"""(?ix)
        (?:
            ["'`](?P<quoted>
                /(?:[a-z0-9._~!$&'()*+,;=:@%/-]*)
                (?:graphql|gql|query)
                /?
            )["'`]
            |
            (?P<absolute>
                https?://[^\s"'<>]+
                (?:graphql|gql|query)
                /?
            )
        )
        """
    )

    _GRAPHQL_INDICATORS = (
        re.compile(r"\b__typename\b", re.IGNORECASE),
        re.compile(r"\b__schema\b", re.IGNORECASE),
        re.compile(r"\b__type\b", re.IGNORECASE),
        re.compile(r"\bquery\s*[\w({]", re.IGNORECASE),
        re.compile(r"\bmutation\s*[\w({]", re.IGNORECASE),
        re.compile(r"\bgraphql\b", re.IGNORECASE),
        re.compile(r"\bapollo\b", re.IGNORECASE),
        re.compile(r"\burql\b", re.IGNORECASE),
        re.compile(r"\bRelay\b"),
    )

    def __init__(
        self,
        common_paths: Optional[Iterable[str]] = None,
        max_source_length: int = 2_000_000,
    ) -> None:
        if isinstance(max_source_length, bool) or not isinstance(
            max_source_length, int
        ):
            raise GraphQLDiscoveryError(
                "max_source_length must be an integer."
            )

        if max_source_length <= 0:
            raise GraphQLDiscoveryError(
                "max_source_length must be greater than zero."
            )

        paths = self._COMMON_PATHS if common_paths is None else tuple(common_paths)

        if not paths:
            raise GraphQLDiscoveryError(
                "At least one common path must be configured."
            )

        self.max_source_length = max_source_length
        self.common_paths = tuple(
            self._validate_common_path(path) for path in paths
        )

    def discover(
        self,
        base_url: str,
        html: Optional[str] = None,
        javascript_sources: Optional[Iterable[str]] = None,
        observed_urls: Optional[Iterable[str]] = None,
        response_text: Optional[str] = None,
        include_common_paths: bool = True,
    ) -> GraphQLDiscoveryReport:
        """
        Build a deduplicated list of candidate GraphQL endpoints.

        Supplied content is treated as untrusted input. Relative references
        are resolved against base_url. No candidate is automatically probed.
        """
        normalized_base = self._normalize_base_url(base_url)
        report = GraphQLDiscoveryReport(base_url=normalized_base)

        candidates: dict[str, GraphQLEndpointCandidate] = {}

        if html is not None:
            self._validate_source(html, "html")
            self._inspect_source(
                html,
                normalized_base,
                GraphQLDiscoverySource.HTML,
                candidates,
                report,
            )

        if javascript_sources is not None:
            for source in javascript_sources:
                self._validate_source(source, "javascript")
                self._inspect_source(
                    source,
                    normalized_base,
                    GraphQLDiscoverySource.JAVASCRIPT,
                    candidates,
                    report,
                )

        if observed_urls is not None:
            for reference in observed_urls:
                self._validate_reference(reference)
                self._add_reference(
                    reference,
                    normalized_base,
                    GraphQLDiscoverySource.URL,
                    GraphQLCandidateConfidence.MEDIUM,
                    ("Observed application URL",),
                    candidates,
                    report,
                )

        if response_text is not None:
            self._validate_source(response_text, "response")
            self._inspect_source(
                response_text,
                normalized_base,
                GraphQLDiscoverySource.RESPONSE,
                candidates,
                report,
            )

        if include_common_paths:
            for path in self.common_paths:
                self._add_reference(
                    path,
                    normalized_base,
                    GraphQLDiscoverySource.COMMON_PATH,
                    GraphQLCandidateConfidence.LOW,
                    ("Conventional GraphQL endpoint path",),
                    candidates,
                    report,
                )

        report.candidates = sorted(
            candidates.values(),
            key=lambda item: (
                item.confidence.value,
                item.url,
            ),
        )

        return report

    def discover_from_html(
        self,
        html: str,
        page_url: str,
        include_common_paths: bool = False,
    ) -> GraphQLDiscoveryReport:
        return self.discover(
            base_url=page_url,
            html=html,
            include_common_paths=include_common_paths,
        )

    def discover_from_javascript(
        self,
        sources: Iterable[str],
        page_url: str,
        include_common_paths: bool = False,
    ) -> GraphQLDiscoveryReport:
        return self.discover(
            base_url=page_url,
            javascript_sources=sources,
            include_common_paths=include_common_paths,
        )

    def _inspect_source(
        self,
        source: str,
        base_url: str,
        source_type: GraphQLDiscoverySource,
        candidates: dict[str, GraphQLEndpointCandidate],
        report: GraphQLDiscoveryReport,
    ) -> None:
        for match in self._GRAPHQL_PATH_PATTERN.finditer(source):
            reference = match.group("quoted") or match.group("absolute")

            if not reference:
                continue

            self._add_reference(
                reference,
                base_url,
                source_type,
                GraphQLCandidateConfidence.HIGH,
                ("GraphQL-related endpoint reference in supplied content",),
                candidates,
                report,
            )

        indicators = self._find_indicators(source)

        if indicators:
            report.warnings.append(
                f"{source_type.value} content contains GraphQL-related "
                f"indicators ({', '.join(indicators)}), but no endpoint "
                "reference was necessarily identified."
            )

    def _add_reference(
        self,
        reference: str,
        base_url: str,
        source_type: GraphQLDiscoverySource,
        confidence: GraphQLCandidateConfidence,
        indicators: tuple[str, ...],
        candidates: dict[str, GraphQLEndpointCandidate],
        report: GraphQLDiscoveryReport,
    ) -> None:
        try:
            normalized = self._resolve_endpoint(reference, base_url)
        except GraphQLDiscoveryError:
            report.rejected_references.append(reference)
            return

        existing = candidates.get(normalized)

        if existing is None:
            candidates[normalized] = GraphQLEndpointCandidate(
                url=normalized,
                source=source_type,
                confidence=confidence,
                indicators=indicators,
            )
            return

        merged_indicators = tuple(
            dict.fromkeys(existing.indicators + indicators)
        )

        source_priority = {
            GraphQLDiscoverySource.HTML: 0,
            GraphQLDiscoverySource.JAVASCRIPT: 0,
            GraphQLDiscoverySource.RESPONSE: 1,
            GraphQLDiscoverySource.URL: 2,
            GraphQLDiscoverySource.COMMON_PATH: 3,
        }

        selected_source = (
            source_type
            if source_priority[source_type] < source_priority[existing.source]
            else existing.source
        )

        confidence_priority = {
            GraphQLCandidateConfidence.HIGH: 0,
            GraphQLCandidateConfidence.MEDIUM: 1,
            GraphQLCandidateConfidence.LOW: 2,
        }

        selected_confidence = (
            confidence
            if confidence_priority[confidence]
            < confidence_priority[existing.confidence]
            else existing.confidence
        )

        candidates[normalized] = GraphQLEndpointCandidate(
            url=normalized,
            source=selected_source,
            confidence=selected_confidence,
            indicators=merged_indicators,
        )

    @staticmethod
    def _find_indicators(source: str) -> tuple[str, ...]:
        found = []

        for pattern in GraphQLDiscovery._GRAPHQL_INDICATORS:
            match = pattern.search(source)

            if match:
                found.append(match.group(0))

        return tuple(found)

    def _validate_source(self, source: str, name: str) -> None:
        if not isinstance(source, str):
            raise GraphQLDiscoveryError(
                f"{name} source must be a string."
            )

        if len(source) > self.max_source_length:
            raise GraphQLDiscoveryError(
                f"{name} source exceeds max_source_length."
            )

    @staticmethod
    def _validate_reference(reference: str) -> None:
        if not isinstance(reference, str):
            raise GraphQLDiscoveryError(
                "Endpoint references must be strings."
            )

        if not reference or reference != reference.strip():
            raise GraphQLDiscoveryError(
                "Endpoint reference is empty or contains surrounding whitespace."
            )

        if any(ord(character) < 32 or ord(character) == 127 for character in reference):
            raise GraphQLDiscoveryError(
                "Endpoint reference contains control characters."
            )

    @classmethod
    def _validate_common_path(cls, path: str) -> str:
        if not isinstance(path, str):
            raise GraphQLDiscoveryError(
                "Common endpoint paths must be strings."
            )

        if not path.startswith("/") or path.startswith("//"):
            raise GraphQLDiscoveryError(
                f"Common endpoint path must be an absolute path: {path!r}"
            )

        if "?" in path or "#" in path or "\\" in path:
            raise GraphQLDiscoveryError(
                f"Common endpoint path contains unsupported characters: {path!r}"
            )

        if any(ord(character) < 32 or ord(character) == 127 for character in path):
            raise GraphQLDiscoveryError(
                "Common endpoint path contains control characters."
            )

        return path

    @classmethod
    def _normalize_base_url(cls, base_url: str) -> str:
        if not isinstance(base_url, str) or not base_url:
            raise GraphQLDiscoveryError(
                "base_url must be a non-empty string."
            )

        if base_url != base_url.strip():
            raise GraphQLDiscoveryError(
                "base_url must not contain surrounding whitespace."
            )

        try:
            parsed = urlsplit(base_url)
            port = parsed.port
        except ValueError as exc:
            raise GraphQLDiscoveryError(
                f"Invalid base URL: {exc}"
            ) from exc

        if (
            parsed.scheme.lower() not in {"http", "https"}
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
        ):
            raise GraphQLDiscoveryError(
                "base_url must be an HTTP(S) origin or URL without credentials, query, or fragment."
            )

        if any(ord(character) < 32 or ord(character) == 127 for character in base_url):
            raise GraphQLDiscoveryError(
                "base_url contains control characters."
            )

        host = parsed.hostname.lower()

        if ":" in host:
            host = f"[{host}]"

        default_port = (
            parsed.scheme.lower() == "http" and port == 80
        ) or (
            parsed.scheme.lower() == "https" and port == 443
        )

        netloc = host if port is None or default_port else f"{host}:{port}"

        return urlunsplit(
            (
                parsed.scheme.lower(),
                netloc,
                parsed.path.rstrip("/"),
                "",
                "",
            )
        )

    @classmethod
    def _resolve_endpoint(cls, reference: str, base_url: str) -> str:
        cls._validate_reference(reference)

        try:
            resolved = urljoin(base_url.rstrip("/") + "/", reference)
            parsed = urlsplit(resolved)
            port = parsed.port
        except ValueError as exc:
            raise GraphQLDiscoveryError(
                f"Invalid endpoint reference: {exc}"
            ) from exc

        if (
            parsed.scheme.lower() not in {"http", "https"}
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
        ):
            raise GraphQLDiscoveryError(
                "Endpoint must resolve to an HTTP(S) URL without credentials."
            )

        if any(ord(character) < 32 or ord(character) == 127 for character in resolved):
            raise GraphQLDiscoveryError(
                "Resolved endpoint contains control characters."
            )

        host = parsed.hostname.lower()

        if ":" in host:
            host = f"[{host}]"

        default_port = (
            parsed.scheme.lower() == "http" and port == 80
        ) or (
            parsed.scheme.lower() == "https" and port == 443
        )

        netloc = host if port is None or default_port else f"{host}:{port}"

        return urlunsplit(
            (
                parsed.scheme.lower(),
                netloc,
                parsed.path or "/",
                parsed.query,
                "",
            )
        )