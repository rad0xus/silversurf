from __future__ import annotations

import json
import logging

from dataclasses import asdict, dataclass, is_dataclass
from enum import Enum
from typing import Any, Iterable, Optional
from urllib.parse import urlsplit, urlunsplit

from core.evidence import EvidenceSensitivity, EvidenceStore, EvidenceType
from core.findings import FindingStore
from core.http_client import HTTPClient, HttpResponse
from core.orchestrator import AssessmentOrchestrator, TaskDefinition
from core.scope import ScopeManager

from discovery.web_discovery import WebDiscovery

from .fingerprint import (
    FingerprintError,
    FingerprintReport,
    WebFingerprinter,
)
from .surface_mapper import (
    SurfaceMapReport,
    SurfaceMappingError,
    WebSurfaceMapper,
)


class WebOrchestratorError(Exception):
    """Raised when web assessment orchestration fails."""


@dataclass
class WebAnalysisResult:
    target: str
    response_status: int
    fingerprint: FingerprintReport
    surface_map: SurfaceMapReport
    evidence_ids: list[str]
    warnings: list[str]

    def summary(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "response_status": self.response_status,
            "fingerprint": self.fingerprint.summary(),
            "surface_map": self.surface_map.summary(),
            "evidence_ids": list(self.evidence_ids),
            "warnings": list(self.warnings),
        }


@dataclass
class WebDiscoveryResult:
    target: str
    report: Any
    evidence_id: Optional[str]
    warnings: list[str]

    def summary(self) -> dict[str, Any]:
        report_summary = _safe_summary(self.report)

        return {
            "target": self.target,
            "report": report_summary,
            "evidence_id": self.evidence_id,
            "warnings": list(self.warnings),
        }


class WebOrchestrator:
    """
    Coordinates web discovery, fingerprinting, surface mapping,
    and evidence collection.

    Responsibilities:
    - Reuse the shared HTTP client and scope manager.
    - Delegate minimal HTTP discovery to WebDiscovery.
    - Coordinate passive fingerprinting and surface mapping.
    - Register web task handlers with AssessmentOrchestrator.
    - Schedule web tasks through the shared task queue.
    - Obtain explicit consent before active web discovery.
    - Store structured observations in the shared EvidenceStore.

    This class does not:
    - Create its own HTTP client.
    - Bypass scope enforcement.
    - Run vulnerability tests automatically.
    - Treat technology fingerprints as vulnerabilities.
    - Create confirmed findings from passive observations.
    - Execute shell commands or exploitation payloads.

    Vulnerability-specific investigation is delegated to the
    corresponding modules and decision engine.
    """

    RESPONSE_HANDLER = "web.analyze_response"
    DISCOVERY_HANDLER = "web.discover_services"

    def __init__(
        self,
        http_client: HTTPClient,
        scope_manager: ScopeManager,
        evidence_store: EvidenceStore,
        finding_store: FindingStore,
        assessment_orchestrator: AssessmentOrchestrator,
        web_discovery: Optional[WebDiscovery] = None,
        fingerprinter: Optional[WebFingerprinter] = None,
        surface_mapper: Optional[WebSurfaceMapper] = None,
        logger: Optional[logging.Logger] = None,
    ) -> None:
        required_components = {
            "http_client": http_client,
            "scope_manager": scope_manager,
            "evidence_store": evidence_store,
            "finding_store": finding_store,
            "assessment_orchestrator": assessment_orchestrator,
        }

        for name, component in required_components.items():
            if component is None:
                raise ValueError(
                    f"{name} must be provided."
                )

        self.http_client = http_client
        self.scope_manager = scope_manager
        self.evidence_store = evidence_store
        self.finding_store = finding_store
        self.assessment_orchestrator = assessment_orchestrator

        self.web_discovery = (
            web_discovery
            or WebDiscovery(
                http_client=http_client,
                scope_manager=scope_manager,
            )
        )

        self.fingerprinter = (
            fingerprinter
            or WebFingerprinter()
        )

        self.surface_mapper = (
            surface_mapper
            or WebSurfaceMapper()
        )

        self.logger = logger or logging.getLogger(
            "silversurf.web"
        )

        self._handlers_registered = False

    # ---------------------------------------------------------
    # Handler registration
    # ---------------------------------------------------------

    def register_handlers(self) -> None:
        """
        Register web task handlers with the shared assessment
        orchestrator.

        Registration does not schedule or execute tasks.
        """

        if self._handlers_registered:
            return

        self.assessment_orchestrator.register_handler(
            self.RESPONSE_HANDLER,
            self._handle_response_task,
        )

        self.assessment_orchestrator.register_handler(
            self.DISCOVERY_HANDLER,
            self._handle_discovery_task,
        )

        self._handlers_registered = True

        self.logger.info(
            "Web assessment task handlers registered."
        )

    # ---------------------------------------------------------
    # Task scheduling
    # ---------------------------------------------------------

    def schedule_response_analysis(
        self,
        response: HttpResponse,
        javascript_sources: Optional[Iterable[str]] = None,
        prerequisites: tuple[str, ...] = (),
        timeout_seconds: float = 120.0,
    ) -> Any:
        """
        Schedule passive analysis of an already collected response.

        The response is supplied by an earlier approved task.
        No additional HTTP request is made by this task.

        Response objects are kept in in-memory task metadata.
        They are not intended to be serialized as task definitions.
        """

        self._require_registered_handlers()

        if not isinstance(response, HttpResponse):
            raise WebOrchestratorError(
                "response must be an HttpResponse."
            )

        target = self._validate_target(response.url)

        sources = self._normalize_javascript_sources(
            javascript_sources
        )

        definition = TaskDefinition(
            name="Web response analysis",
            target=target,
            rationale=(
                "Fingerprint the supplied HTTP response and map "
                "its observable application surface."
            ),
            handler=self.RESPONSE_HANDLER,
            expected_artifact=None,
            prerequisites=prerequisites,
            timeout_seconds=timeout_seconds,
            deduplication_key=(
                f"web-response-analysis:{target}:"
                f"{getattr(response, 'status_code', 'unknown')}:"
                f"{getattr(response, 'elapsed_seconds', 'unknown')}"
            ),
            metadata={
                "response": response,
                "javascript_sources": sources,
            },
        )

        return self.assessment_orchestrator.schedule_task(
            definition
        )

    def schedule_service_discovery(
        self,
        inventory: Any,
        target: str,
        prerequisites: tuple[str, ...] = (),
        timeout_seconds: float = 300.0,
    ) -> Any:
        """
        Schedule minimal HTTP discovery for a supplied service
        inventory.

        Active discovery requires explicit approval at execution
        time, not merely when the task is scheduled.
        """

        self._require_registered_handlers()

        normalized_target = self._validate_target(target)

        if inventory is None:
            inventory = None

        definition = TaskDefinition(
            name="Web service discovery",
            target=normalized_target,
            rationale=(
                "Identify reachable HTTP and HTTPS services from "
                "the approved network service inventory."
            ),
            handler=self.DISCOVERY_HANDLER,
            expected_artifact=None,
            prerequisites=prerequisites,
            timeout_seconds=timeout_seconds,
            deduplication_key=(
                f"web-discovery:{normalized_target}"
            ),
            metadata={
                "inventory": inventory,
            },
        )

        return self.assessment_orchestrator.schedule_task(
            definition
        )

    # ---------------------------------------------------------
    # Task handlers
    # ---------------------------------------------------------

    def _handle_response_task(
        self,
        task: Any,
        context: Any,
    ) -> WebAnalysisResult:
        context.check()

        metadata = getattr(task, "metadata", {})

        if not isinstance(metadata, dict):
            raise WebOrchestratorError(
                "Response analysis task metadata is invalid."
            )

        response = metadata.get("response")

        javascript_sources = metadata.get(
            "javascript_sources"
        )

        if not isinstance(response, HttpResponse):
            raise WebOrchestratorError(
                "Response analysis task has no valid HTTP response."
            )

        return self.analyze_response(
            response=response,
            javascript_sources=javascript_sources,
            task_id=getattr(task, "task_id", None),
            context=context,
        )

    def _handle_discovery_task(
        self,
        task: Any,
        context: Any,
    ) -> WebDiscoveryResult:
        context.check()

        metadata = getattr(task, "metadata", {})

        if not isinstance(metadata, dict):
            raise WebOrchestratorError(
                "Discovery task metadata is invalid."
            )

        inventory = metadata.get("inventory")
        if inventory is None:
            for prerequisite_id in task.prerequisites:
                prerequisite = self.assessment_orchestrator.task_queue.get_task(prerequisite_id)
                result = getattr(prerequisite, "result", None)
                if isinstance(result, dict):
                    inventory = result.get("inventory")
                    if inventory is not None:
                        break

        target = self._validate_target(
            getattr(task, "target", "")
        )

        approved = self.assessment_orchestrator.request_consent(
            action="HTTP service discovery",
            target=target,
            command=(
                "Perform minimal HTTP/HTTPS discovery using "
                "the supplied service inventory."
            ),
            rationale=(
                "Determine which in-scope HTTP and HTTPS services "
                "respond and collect their initial responses."
            ),
            impact=(
                "Sends bounded HTTP requests to identified web "
                "service candidates. Requests may appear in "
                "application and network logs."
            ),
            output_path="EvidenceStore-managed web discovery record",
        )

        if not approved:
            return {
                "status": "SKIPPED",
                "reason": "HTTP service discovery consent was denied.",
            }

        context.check()

        try:
            report = self.web_discovery.discover(
                inventory,
                approved=True,
                context=context,
            )

        except Exception as exc:
            self.logger.exception(
                "Web service discovery failed."
            )

            raise WebOrchestratorError(
                f"Web service discovery failed: {exc}"
            ) from exc

        context.check()

        evidence_id = self._store_discovery_evidence(
            target=target,
            report=report,
            task_id=getattr(task, "task_id", None),
        )

        # Schedule passive response analysis for each responding probe
        scheduled_analysis = []
        for probe in getattr(report, "responding", ()):
            response = getattr(probe, "response", None)
            if response is None:
                continue
            if not self.scope_manager.is_in_scope(response.url):
                continue
            try:
                scheduled_analysis.append(
                    self.schedule_response_analysis(
                        response=response,
                        prerequisites=(getattr(task, "task_id", ""),),
                        timeout_seconds=min(120.0, context.remaining_seconds),
                    )
                )
            except Exception as exc:
                self.logger.warning(
                    "Could not schedule web response analysis: %s", exc
                )

        return WebDiscoveryResult(
            target=target,
            report=report,
            evidence_id=evidence_id,
            warnings=[
                f"Scheduled {len(scheduled_analysis)} passive response analysis task(s)."
            ] if scheduled_analysis else [],
        )

    # ---------------------------------------------------------
    # Web response analysis
    # ---------------------------------------------------------

    def analyze_response(
        self,
        response: HttpResponse,
        javascript_sources: Optional[Iterable[str]] = None,
        task_id: Optional[str] = None,
        branch_id: Optional[str] = None,
        context: Any = None,
    ) -> WebAnalysisResult:
        """
        Fingerprint and map an already collected HTTP response.

        This operation is passive. It does not issue HTTP requests.
        """

        if not isinstance(response, HttpResponse):
            raise WebOrchestratorError(
                "response must be an HttpResponse."
            )

        target = self._validate_target(response.url)

        if context is not None:
            context.check()

        sources = self._normalize_javascript_sources(
            javascript_sources
        )

        try:
            fingerprint = self.fingerprinter.fingerprint(
                response,
                javascript_sources=sources,
            )

            if context is not None:
                context.check()

            surface_map = self.surface_mapper.map_response(
                response,
                javascript_sources=sources,
            )

        except (
            FingerprintError,
            SurfaceMappingError,
        ) as exc:
            raise WebOrchestratorError(
                f"Web response analysis failed: {exc}"
            ) from exc

        if context is not None:
            context.check()

        warnings = [
            *fingerprint.warnings,
            *surface_map.warnings,
        ]

        result = WebAnalysisResult(
            target=target,
            response_status=response.status_code,
            fingerprint=fingerprint,
            surface_map=surface_map,
            evidence_ids=[],
            warnings=warnings,
        )

        evidence_id = self._store_analysis_evidence(
            result=result,
            task_id=task_id,
            branch_id=branch_id,
        )

        result.evidence_ids.append(evidence_id)

        self.logger.info(
            "Web response analysis completed for %s",
            target,
        )

        return result

    # ---------------------------------------------------------
    # Evidence collection
    # ---------------------------------------------------------

    def _store_analysis_evidence(
        self,
        result: WebAnalysisResult,
        task_id: Optional[str],
        branch_id: Optional[str],
    ) -> str:
        safe_summary = self._sanitize_summary(
            result.summary()
        )

        content = json.dumps(
            safe_summary,
            indent=2,
            ensure_ascii=False,
            allow_nan=False,
        )

        record = self.evidence_store.add(
            evidence_type=EvidenceType.HTTP_OBSERVATION,
            title="Web application fingerprint and surface map",
            target=result.target,
            source="modules.web.orchestrator",
            content=content,
            sensitivity=EvidenceSensitivity.INTERNAL,
            task_id=task_id,
            branch_id=branch_id,
            notes=(
                "Passive analysis of an HTTP response supplied "
                "by an upstream assessment task. Technology and "
                "surface indicators are observations, not "
                "confirmed vulnerabilities."
            ),
            metadata={
                "response_status": result.response_status,
                "technology_count": len(
                    result.fingerprint.technologies
                ),
                "endpoint_count": len(
                    result.surface_map.endpoints
                ),
                "resource_count": len(
                    result.surface_map.resources
                ),
            },
        )

        return record.evidence_id

    def _store_discovery_evidence(
        self,
        target: str,
        report: Any,
        task_id: Optional[str],
    ) -> Optional[str]:
        summary = _safe_summary(report)

        if summary is None:
            self.logger.warning(
                "Web discovery report did not expose a safe summary; "
                "the report was returned without persisting it."
            )
            return None

        content = json.dumps(
            self._sanitize_summary(summary),
            indent=2,
            ensure_ascii=False,
            allow_nan=False,
        )

        record = self.evidence_store.add(
            evidence_type=EvidenceType.HTTP_OBSERVATION,
            title="Web service discovery",
            target=target,
            source="modules.web.orchestrator",
            content=content,
            sensitivity=EvidenceSensitivity.INTERNAL,
            task_id=task_id,
            notes=(
                "Minimal HTTP/HTTPS service discovery using "
                "the approved service inventory."
            ),
            metadata={
                "discovery_report_type": type(report).__name__,
            },
        )

        return record.evidence_id

    # ---------------------------------------------------------
    # Scope and input validation
    # ---------------------------------------------------------

    def _validate_target(self, target: str) -> str:
        if not isinstance(target, str) or not target.strip():
            raise WebOrchestratorError(
                "A valid target URL is required."
            )

        if any(
            ord(character) < 32 or ord(character) == 127
            for character in target
        ):
            raise WebOrchestratorError(
                "Target contains control characters."
            )

        try:
            parsed = urlsplit(target)

            if parsed.scheme.lower() not in ("http", "https"):
                raise WebOrchestratorError(
                    "Web target must use HTTP or HTTPS."
                )

            if not parsed.hostname:
                raise WebOrchestratorError(
                    "Web target must contain a hostname."
                )

            if parsed.username or parsed.password:
                raise WebOrchestratorError(
                    "Web target must not contain credentials."
                )

            parsed.port

        except ValueError as exc:
            raise WebOrchestratorError(
                f"Invalid web target: {exc}"
            ) from exc

        if not self.scope_manager.is_in_scope(target):
            explanation = self.scope_manager.explain(target)

            raise WebOrchestratorError(
                f"Target is outside the authorized scope: "
                f"{explanation}"
            )

        return target

    @staticmethod
    def _normalize_javascript_sources(
        sources: Optional[Iterable[str]],
    ) -> tuple[str, ...]:
        if sources is None:
            return ()

        if isinstance(sources, (str, bytes)):
            raise WebOrchestratorError(
                "javascript_sources must be an iterable of strings, "
                "not a single string."
            )

        try:
            iterator = iter(sources)
        except TypeError as exc:
            raise WebOrchestratorError(
                "javascript_sources must be iterable."
            ) from exc

        result: list[str] = []

        for source in iterator:
            if not isinstance(source, str):
                raise WebOrchestratorError(
                    "Every JavaScript source must be a string."
                )

            result.append(source)

        return tuple(result)

    def _require_registered_handlers(self) -> None:
        if not self._handlers_registered:
            raise WebOrchestratorError(
                "Web task handlers have not been registered. "
                "Call register_handlers() first."
            )

    # ---------------------------------------------------------
    # Safe evidence serialization
    # ---------------------------------------------------------

    @staticmethod
    def _sanitize_summary(value: Any) -> Any:
        """
        Remove URL query strings and fragments from persisted
        summaries to avoid storing token-like query values.
        """

        if isinstance(value, dict):
            result: dict[str, Any] = {}

            for key, item in value.items():
                if isinstance(key, str) and key.lower() in (
                    "url",
                    "base_url",
                    "endpoint",
                    "target_url",
                ):
                    if isinstance(item, str):
                        result[key] = (
                            WebOrchestrator._remove_url_secrets(item)
                        )
                        continue

                result[key] = WebOrchestrator._sanitize_summary(
                    item
                )

            return result

        if isinstance(value, list):
            return [
                WebOrchestrator._sanitize_summary(item)
                for item in value
            ]

        if isinstance(value, tuple):
            return [
                WebOrchestrator._sanitize_summary(item)
                for item in value
            ]

        if isinstance(value, Enum):
            return value.value

        if isinstance(value, float):
            if value != value or value in (
                float("inf"),
                float("-inf"),
            ):
                return None

        if value is None or isinstance(
            value,
            (str, int, float, bool),
        ):
            return value

        return str(value)

    @staticmethod
    def _remove_url_secrets(url: str) -> str:
        try:
            parsed = urlsplit(url)

            if parsed.scheme.lower() not in ("http", "https"):
                return url

            return urlunsplit(
                (
                    parsed.scheme,
                    parsed.netloc,
                    parsed.path,
                    "",
                    "",
                )
            )

        except ValueError:
            return "[invalid-url]"


def _safe_summary(value: Any) -> Optional[Any]:
    """
    Obtain a structured summary without serializing arbitrary
    runtime objects or raw HTTP response bodies.
    """

    if value is None:
        return None

    summary_method = getattr(value, "summary", None)

    if callable(summary_method):
        try:
            result = summary_method()

            if isinstance(result, (dict, list, tuple)):
                return result

        except Exception:
            return None

    if is_dataclass(value) and not isinstance(value, type):
        try:
            result = asdict(value)

            if isinstance(result, dict):
                return result

        except Exception:
            return None

    return None