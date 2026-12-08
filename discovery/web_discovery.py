from __future__ import annotations

import ipaddress
import re
import time

from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import urlsplit

from core.http_client import HTTPClient, HTTPClientError, HttpResponse
from core.scope import ScopeManager
from discovery.service_detector import (
    ServiceInventory,
    ServiceObservation,
)


class WebDiscoveryError(Exception):
    """Raised when web service discovery cannot be completed."""


class WebProbeStatus:
    RESPONDED = "responded"
    FAILED = "failed"
    SKIPPED = "skipped"


@dataclass(frozen=True)
class WebCandidate:
    host: str
    port: int
    transport: str
    scheme: str
    source: str
    confidence: str

    @property
    def origin(self) -> str:
        host = self.host

        try:
            address = ipaddress.ip_address(host)
            if address.version == 6:
                host = f"[{host}]"
        except ValueError:
            pass

        default_port = (
            self.scheme == "http" and self.port == 80
        ) or (
            self.scheme == "https" and self.port == 443
        )

        if default_port:
            return f"{self.scheme}://{host}"

        return f"{self.scheme}://{host}:{self.port}"


@dataclass(frozen=True)
class WebProbeResult:
    candidate: WebCandidate
    status: str
    requested_url: str
    final_url: Optional[str]
    http_status: Optional[int]
    reason: Optional[str]
    content_type: Optional[str]
    server: Optional[str]
    powered_by: Optional[str]
    title: Optional[str]
    elapsed_seconds: Optional[float]
    redirect_history: tuple[str, ...]
    truncated: bool
    error: Optional[str] = None
    response: Optional[HttpResponse] = field(default=None, repr=False, compare=False)

    @property
    def responded(self) -> bool:
        return self.status == WebProbeStatus.RESPONDED

    def summary(self) -> dict:
        return {
            "host": self.candidate.host,
            "port": self.candidate.port,
            "scheme": self.candidate.scheme,
            "origin": self.candidate.origin,
            "source": self.candidate.source,
            "confidence": self.candidate.confidence,
            "status": self.status,
            "requested_url": self.requested_url,
            "final_url": self.final_url,
            "http_status": self.http_status,
            "reason": self.reason,
            "content_type": self.content_type,
            "server": self.server,
            "powered_by": self.powered_by,
            "title": self.title,
            "elapsed_seconds": self.elapsed_seconds,
            "redirect_history": list(self.redirect_history),
            "truncated": self.truncated,
            "error": self.error,
        }


@dataclass(frozen=True)
class WebDiscoveryReport:
    results: tuple[WebProbeResult, ...]
    started_at: float
    finished_at: float
    warnings: tuple[str, ...]

    @property
    def responding(self) -> tuple[WebProbeResult, ...]:
        return tuple(
            result for result in self.results if result.responded
        )

    @property
    def failed(self) -> tuple[WebProbeResult, ...]:
        return tuple(
            result
            for result in self.results
            if result.status == WebProbeStatus.FAILED
        )

    @property
    def skipped(self) -> tuple[WebProbeResult, ...]:
        return tuple(
            result
            for result in self.results
            if result.status == WebProbeStatus.SKIPPED
        )

    @property
    def origins(self) -> tuple[str, ...]:
        return tuple(
            dict.fromkeys(
                result.candidate.origin
                for result in self.responding
            )
        )

    def summary(self) -> dict:
        return {
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "elapsed_seconds": max(
                0.0,
                self.finished_at - self.started_at,
            ),
            "candidate_count": len(self.results),
            "responding_count": len(self.responding),
            "failed_count": len(self.failed),
            "skipped_count": len(self.skipped),
            "origins": list(self.origins),
            "results": [
                result.summary() for result in self.results
            ],
            "warnings": list(self.warnings),
        }


class WebDiscovery:
    """
    Discover HTTP(S) services from an existing service inventory.

    This component performs a minimal HTTP request to each selected
    candidate. It does not crawl, enumerate directories, fuzz virtual
    hosts, or perform vulnerability tests.

    The orchestrator must obtain explicit consent before calling
    discover() with approved=True.
    """

    WEB_PROTOCOLS = {
        "http",
        "https",
    }

    WEB_PORTS = {
        80,
        81,
        443,
        3000,
        5000,
        7000,
        7001,
        8000,
        8008,
        8080,
        8081,
        8088,
        8443,
        8888,
        9000,
        9090,
        9443,
    }

    def __init__(
        self,
        http_client: HTTPClient,
        scope_manager: ScopeManager,
        request_timeout: Optional[float] = None,
        follow_redirects: bool = False,
    ) -> None:
        if not isinstance(http_client, HTTPClient):
            raise TypeError("http_client must be an HTTPClient")

        if not isinstance(scope_manager, ScopeManager):
            raise TypeError("scope_manager must be a ScopeManager")

        if request_timeout is not None:
            if (
                isinstance(request_timeout, bool)
                or not isinstance(request_timeout, (int, float))
                or request_timeout <= 0
            ):
                raise ValueError(
                    "request_timeout must be a positive number"
                )

        self.http_client = http_client
        self.scope_manager = scope_manager
        self.request_timeout = request_timeout
        self.follow_redirects = bool(follow_redirects)

    @staticmethod
    def _host_for_url(host: str) -> str:
        try:
            address = ipaddress.ip_address(host)

            if address.version == 6:
                return f"[{address.compressed}]"

            return address.compressed

        except ValueError:
            if not re.fullmatch(
                r"[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?",
                host,
            ):
                raise WebDiscoveryError(
                    f"Invalid host for URL construction: {host}"
                )

            return host

    @staticmethod
    def _scheme_for_service(
        service: ServiceObservation,
    ) -> Optional[str]:
        if service.protocol.value == "https":
            return "https"

        if service.protocol.value == "http":
            return "http"

        if service.tunnel and service.tunnel.lower() == "ssl":
            return "https"

        if service.port in {443, 8443, 9443}:
            return "https"

        if service.port in WebDiscovery.WEB_PORTS:
            return "http"

        return None

    def build_candidates(
        self,
        inventory: ServiceInventory,
    ) -> tuple[WebCandidate, ...]:
        if not isinstance(inventory, ServiceInventory):
            raise TypeError("inventory must be a ServiceInventory")

        candidates = []
        seen = set()

        for service in inventory.observations:
            scheme = self._scheme_for_service(service)

            if scheme is None:
                continue

            host = service.host.strip()

            if not host:
                continue

            if not self.scope_manager.is_in_scope(host):
                continue

            key = (
                host.lower(),
                service.port,
                service.transport.lower(),
                scheme,
            )

            if key in seen:
                continue

            seen.add(key)

            if service.protocol.value in self.WEB_PROTOCOLS:
                source = "nmap-service-detection"
                confidence = "high"
            elif service.tunnel and service.tunnel.lower() == "ssl":
                source = "nmap-tls-tunnel"
                confidence = "medium"
            else:
                source = "conventional-port"
                confidence = "low"

            candidates.append(
                WebCandidate(
                    host=host,
                    port=service.port,
                    transport=service.transport,
                    scheme=scheme,
                    source=source,
                    confidence=confidence,
                )
            )

        return tuple(
            sorted(
                candidates,
                key=lambda item: (
                    item.host,
                    item.port,
                    item.scheme,
                ),
            )
        )

    @staticmethod
    def _extract_title(response: HttpResponse) -> Optional[str]:
        body = response.text

        if not body:
            return None

        match = re.search(
            r"<title\b[^>]*>(.*?)</title\s*>",
            body,
            re.IGNORECASE | re.DOTALL,
        )

        if not match:
            return None

        title = re.sub(r"\s+", " ", match.group(1)).strip()

        return title[:300] if title else None

    @staticmethod
    def _get_header(
        response: HttpResponse,
        header_name: str,
    ) -> Optional[str]:
        value = response.header(header_name)

        if not isinstance(value, str):
            return None

        value = value.strip()

        return value[:500] if value else None

    def _build_result(
        self,
        candidate: WebCandidate,
        response: HttpResponse,
        requested_url: str,
    ) -> WebProbeResult:
        final_url = response.url

        return WebProbeResult(
            candidate=candidate,
            status=WebProbeStatus.RESPONDED,
            requested_url=requested_url,
            final_url=final_url,
            http_status=response.status_code,
            reason=response.reason,
            content_type=self._get_header(
                response,
                "Content-Type",
            ),
            server=self._get_header(response, "Server"),
            powered_by=self._get_header(
                response,
                "X-Powered-By",
            ),
            title=self._extract_title(response),
            elapsed_seconds=response.elapsed_seconds,
            redirect_history=tuple(response.redirect_history),
            truncated=response.truncated,
            response=response,
        )

    def _probe(
        self,
        candidate: WebCandidate,
        context=None,
    ) -> WebProbeResult:
        host = self._host_for_url(candidate.host)

        requested_url = (
            f"{candidate.scheme}://{host}:{candidate.port}/"
        )

        if (
            candidate.scheme == "http" and candidate.port == 80
        ) or (
            candidate.scheme == "https" and candidate.port == 443
        ):
            requested_url = f"{candidate.scheme}://{host}/"

        if not self.scope_manager.is_in_scope(candidate.host):
            return WebProbeResult(
                candidate=candidate,
                status=WebProbeStatus.SKIPPED,
                requested_url=requested_url,
                final_url=None,
                http_status=None,
                reason=None,
                content_type=None,
                server=None,
                powered_by=None,
                title=None,
                elapsed_seconds=None,
                redirect_history=(),
                truncated=False,
                error="Host is outside authorized scope",
            )

        try:
            response = self.http_client.request(
                method="GET",
                url=requested_url,
                headers={
                    "Accept": (
                        "text/html,application/xhtml+xml,"
                        "application/json;q=0.9,*/*;q=0.8"
                    ),
                    "Range": "bytes=0-65535",
                },
                follow_redirects=self.follow_redirects,
                timeout=self.request_timeout,
                context=context,
            )

            if not self.scope_manager.is_in_scope(response.url):
                return WebProbeResult(
                    candidate=candidate,
                    status=WebProbeStatus.SKIPPED,
                    requested_url=requested_url,
                    final_url=response.url,
                    http_status=response.status_code,
                    reason=response.reason,
                    content_type=self._get_header(response, "Content-Type"),
                    server=self._get_header(response, "Server"),
                    powered_by=self._get_header(response, "X-Powered-By"),
                    title=self._extract_title(response),
                    elapsed_seconds=response.elapsed_seconds,
                    redirect_history=tuple(response.redirect_history),
                    truncated=response.truncated,
                    error="Final response URL is outside authorized scope",
                    response=None,
                )

            return self._build_result(
                candidate,
                response,
                requested_url,
            )

        except HTTPClientError as exc:
            return WebProbeResult(
                candidate=candidate,
                status=WebProbeStatus.FAILED,
                requested_url=requested_url,
                final_url=None,
                http_status=None,
                reason=None,
                content_type=None,
                server=None,
                powered_by=None,
                title=None,
                elapsed_seconds=None,
                redirect_history=(),
                truncated=False,
                error=str(exc),
            )

    def discover(
        self,
        inventory: ServiceInventory,
        approved: bool = False,
        context=None,
    ) -> WebDiscoveryReport:
        """
        Probe discovered web-service candidates sequentially.

        approved=True must only be supplied after the orchestrator has
        obtained consent for the discovery request and target scope.
        """
        if approved is not True:
            raise WebDiscoveryError(
                "Web discovery requires explicit orchestrator approval"
            )

        candidates = self.build_candidates(inventory)

        started_at = time.time()
        results = []
        warnings = []

        for candidate in candidates:
            if context is not None:
                context.check()

            result = self._probe(
                candidate,
                context=context,
            )

            results.append(result)

            if result.status == WebProbeStatus.FAILED:
                warnings.append(
                    f"Probe failed for {candidate.origin}: "
                    f"{result.error}"
                )

        finished_at = time.time()

        if not candidates:
            warnings.append(
                "No in-scope web-service candidates were identified "
                "from the service inventory."
            )

        return WebDiscoveryReport(
            results=tuple(results),
            started_at=started_at,
            finished_at=finished_at,
            warnings=tuple(warnings),
        )