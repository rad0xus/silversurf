"""
Silversurf - Application Entry Point

Initializes the assessment environment and connects core components.

This file intentionally contains no scanning or exploitation logic.
Individual modules register their task handlers through the
AssessmentOrchestrator.
"""

from __future__ import annotations

import json
import sys
import time
import uuid

from dataclasses import replace
from pathlib import Path
from urllib.parse import urlsplit

from core.cli import CLIError, main_cli
from core.config import ConfigError, load_config
from core.consent import ConsentManager
from core.console import Console
from core.evidence import EvidenceSensitivity, EvidenceStore, EvidenceType
from core.findings import FindingStore
from core.http_client import HTTPClient
from core.instructions import InstructionCategory
from core.instructions import InstructionManager
from core.logger import SilversurfLogger
from core.orchestrator import AssessmentOrchestrator, TaskDefinition
from core.scope import ScopeManager
from core.task_queue import TaskQueue
from core.task_runner import TaskRunner
from core.workspace import WorkspaceManager
from discovery.nmap_parser import NmapParser
from discovery.nmap_runner import NmapRunner, NmapScanRequest
from discovery.service_detector import ServiceDetector
from discovery.web_discovery import WebDiscovery
from modules.web.orchestrator import WebOrchestrator
from network.connectivity import ConnectivityManager
from network.routing import RoutingInspector
from network.vpn_check import VPNManager


VERSION = "0.1.0"

PROJECT_ROOT = Path(__file__).resolve().parent


class SilversurfApplication:
    """Builds and manages a single Silversurf assessment session."""

    def __init__(self, options) -> None:

        self.options = options

        self.console = Console(
            color=not options.no_color,
            debug=options.debug,
        )

        self.config = None
        self.scope_manager = None
        self.workspace_manager = None
        self.consent_manager = None
        self.task_queue = None
        self.task_runner = None
        self.evidence_store = None
        self.finding_store = None
        self.instruction_manager = None
        self.http_client = None
        self.logger_manager = None
        self.logger = None
        self.orchestrator = None
        self.nmap_runner = None
        self.nmap_parser = None
        self.service_detector = None
        self.web_discovery = None
        self.web_orchestrator = None

    # ---------------------------------------------------------
    # Startup
    # ---------------------------------------------------------

    def initialize(self) -> None:

        self.console.banner("SILVERSURF")

        self.console.warning(
            "Use Silversurf only against systems for which "
            "you have explicit authorization."
        )

        self.console.info(
            "Initializing assessment environment..."
        )

        self._load_configuration()
        self._initialize_scope()
        self._initialize_workspace()
        self._initialize_logging()
        self._initialize_services()
        self._initialize_orchestrator()

        self.orchestrator.initialize()

        disclaimer = self.instruction_manager.get_by_category(
            InstructionCategory.DISCLAIMER
        )
        if disclaimer:
            self.console.section("DISCLAIMER")
            self.console.info(disclaimer[0].content)

        self.console.success(
            "Assessment environment initialized."
        )

    def _load_configuration(self) -> None:

        try:
            self.config = load_config(
                self.options.config
            )

            overrides = {}

            if self.options.workspace is not None:
                overrides["workspace_root"] = (
                    self.options.workspace
                )

            if self.options.log_level:
                overrides["log_level"] = (
                    self.options.log_level
                )

            if self.options.verify_tls is not None:
                overrides["verify_tls"] = (
                    self.options.verify_tls
                )

            if overrides:
                self.config = replace(
                    self.config,
                    **overrides,
                )

            self.config.validate()

        except (ConfigError, TypeError, ValueError) as exc:

            raise RuntimeError(
                f"Configuration error: {exc}"
            ) from exc

    def _initialize_scope(self) -> None:

        try:
            self.scope_manager = ScopeManager.from_target(
                self.options.target
            )

        except Exception as exc:

            raise RuntimeError(
                f"Could not initialize target scope: {exc}"
            ) from exc

    def _initialize_workspace(self) -> None:

        try:

            self.workspace_manager = WorkspaceManager(
                self.config.workspace_root,
                self.options.target,
            )

        except Exception as exc:

            raise RuntimeError(
                f"Could not initialize workspace: {exc}"
            ) from exc

    def _initialize_logging(self) -> None:

        try:

            self.logger_manager = SilversurfLogger(
                log_directory=(
                    self.workspace_manager.get_path("logs")
                ),
                level=self.config.log_level,
                console=False,
            )

            self.logger = self.logger_manager.get_logger(
                "application"
            )

        except Exception as exc:

            raise RuntimeError(
                f"Could not initialize logging: {exc}"
            ) from exc

    def _initialize_services(self) -> None:

        paths = self.workspace_manager

        try:

            self.consent_manager = ConsentManager()

            self.task_queue = TaskQueue()

            self.task_runner = TaskRunner(
                self.task_queue
            )

            self.evidence_store = EvidenceStore(
                paths.get_path("evidence"),
                paths.get_path("tmp"),
            )

            self.finding_store = FindingStore(
                paths.get_path("findings"),
                self.evidence_store,
            )

            self.instruction_manager = InstructionManager(
                instructions_directory=PROJECT_ROOT / "instructions",
                modules_directory=PROJECT_ROOT / "modules",
                strict=True,
            )

            self.http_client = HTTPClient(
                self.config,
                self.scope_manager,
            )

        except Exception as exc:

            raise RuntimeError(
                f"Could not initialize assessment services: {exc}"
            ) from exc

    def _initialize_orchestrator(self) -> None:

        self.orchestrator = AssessmentOrchestrator(
            target=self.options.target,
            config=self.config,
            scope_manager=self.scope_manager,
            workspace_manager=self.workspace_manager,
            consent_manager=self.consent_manager,
            task_queue=self.task_queue,
            task_runner=self.task_runner,
            evidence_store=self.evidence_store,
            finding_store=self.finding_store,
            instruction_manager=self.instruction_manager,
            http_client=self.http_client,
            logger=self.logger,
        )

    # ---------------------------------------------------------
    # Execution
    # ---------------------------------------------------------

    def run(self) -> int:

        try:

            self.initialize()

            self._display_assessment_summary()

            preflight = self._network_preflight()
            self.console.section("NETWORK PREFLIGHT")
            self.console.info(json.dumps(preflight, indent=2, ensure_ascii=False))

            self._register_pipeline_handlers()
            self._schedule_pipeline()

            records = self.orchestrator.run_until_blocked()

            self.console.section("ASSESSMENT SUMMARY")
            summary = self.orchestrator.get_summary()
            self.console.info(json.dumps(summary, indent=2, ensure_ascii=False, default=str))

            failed = summary["tasks"]["counts"].get("failed", 0)
            cancelled = summary["tasks"]["counts"].get("cancelled", 0)
            blocked = sum(1 for task in self.task_queue.get_blocked_tasks())
            if failed or cancelled or blocked:
                self.console.warning(
                    f"Assessment completed with failures or blocked work: "
                    f"failed={failed}, cancelled={cancelled}, blocked={blocked}"
                )
                return 2

            return 0

        except KeyboardInterrupt:

            self.console.warning(
                "Assessment interrupted by user."
            )

            if self.orchestrator is not None:
                self.orchestrator.cancel()

            return 130

        except Exception as exc:

            self.console.error(str(exc))

            if self.logger is not None:
                self.logger.exception(
                    "Application startup or execution failed."
                )

            return 1

        finally:
            self.shutdown()

    def _display_assessment_summary(self) -> None:

        self.console.section("ASSESSMENT")

        self.console.key_value(
            "Target",
            self.options.target,
        )

        self.console.key_value(
            "Workspace",
            str(self.workspace_manager.get_path("root")),
        )

        self.console.key_value(
            "TLS verification",
            str(self.config.verify_tls),
        )

        self.console.key_value(
            "Scope entries",
            str(len(self.scope_manager.get_entries())),
        )

        self.console.key_value(
            "Instructions loaded",
            str(len(self.instruction_manager.get_all())),
        )

    # ---------------------------------------------------------
    # Shutdown
    # ---------------------------------------------------------

    def shutdown(self) -> None:

        if self.logger_manager is not None:

            try:
                self.logger_manager.close()

            except Exception:
                pass

    # ---------------------------------------------------------
    # Assessment pipeline
    # ---------------------------------------------------------

    def _network_preflight(self) -> dict:
        observations = {}
        target_host = self._network_target()

        try:
            connectivity = ConnectivityManager()
            report = connectivity.inspect(ping_target=target_host)
            observations["connectivity"] = report.summary()
        except Exception as exc:
            observations["connectivity"] = {"warning": str(exc)}

        try:
            vpn = VPNManager().inspect()
            observations["vpn"] = vpn.summary()
        except Exception as exc:
            observations["vpn"] = {"warning": str(exc)}

        try:
            routing = RoutingInspector().get_route(target_host)
            observations["routing"] = routing.summary()
        except Exception as exc:
            observations["routing"] = {"warning": str(exc)}

        self.evidence_store.add(
            evidence_type=EvidenceType.OTHER,
            title="Network preflight observations",
            target=target_host,
            source="main.network_preflight",
            content=__import__("json").dumps(observations, indent=2, ensure_ascii=False),
            sensitivity=EvidenceSensitivity.INTERNAL,
        )
        return observations

    def _network_target(self) -> str:
        target = self.options.target.strip()
        if "://" in target:
            parsed = urlsplit(target)
            if parsed.hostname:
                return parsed.hostname
        if "/" in target:
            return target
        return target

    def _web_target(self) -> str:
        target = self.options.target.strip()
        if "://" in target:
            parsed = urlsplit(target)
            if parsed.scheme.lower() in {"http", "https"} and parsed.hostname:
                return f"{parsed.scheme.lower()}://{parsed.netloc}"
        host = self._network_target()
        try:
            import ipaddress
            address = ipaddress.ip_address(host)
            if address.version == 6:
                host = f"[{host}]"
        except Exception:
            pass
        return f"http://{host}"

    def _register_pipeline_handlers(self) -> None:
        self.nmap_runner = NmapRunner(
            output_directory=self.workspace_manager.paths.nmap,
            scope_manager=self.scope_manager,
            nmap_binary=self.config.nmap_binary,
            default_timeout=1800.0,
        )
        self.nmap_parser = NmapParser()
        self.service_detector = ServiceDetector()

        self.orchestrator.register_handler("nmap.initial_scan", self._handle_nmap_task)
        self.orchestrator.register_handler("discovery.service_inventory", self._handle_service_inventory_task)

        self.web_discovery = WebDiscovery(
            http_client=self.http_client,
            scope_manager=self.scope_manager,
            request_timeout=self.config.request_timeout_seconds,
            follow_redirects=False,
        )
        self.web_orchestrator = WebOrchestrator(
            http_client=self.http_client,
            scope_manager=self.scope_manager,
            evidence_store=self.evidence_store,
            finding_store=self.finding_store,
            assessment_orchestrator=self.orchestrator,
            web_discovery=self.web_discovery,
            logger=self.logger,
        )
        self.web_orchestrator.register_handlers()

    def _handle_nmap_task(self, task, context) -> dict:
        context.check()
        target = self._network_target()
        if not self.scope_manager.is_in_scope(target):
            raise RuntimeError(f"Nmap target is outside scope: {target}")

        request = NmapScanRequest(
            target=target,
            reason="Conservative TCP service discovery",
            output_name=f"initial-{uuid.uuid4().hex[:8]}",
            extra_args=("-sT", "--top-ports", "1000", "-T4"),
            timeout=min(1800.0, context.remaining_seconds),
        )
        command = self.nmap_runner.build_command(request)
        command_text = " ".join(command)
        output_prefix = self.workspace_manager.paths.nmap / request.output_name

        approved = self.orchestrator.request_consent(
            action="Conservative initial TCP Nmap scan",
            target=target,
            command=command_text,
            rationale="Identify reachable TCP services for authorized assessment follow-up.",
            impact="Generates bounded network traffic to the approved target and writes scan artifacts.",
            output_path=str(output_prefix),
        )
        if not approved:
            return {"status": "SKIPPED", "reason": "User denied Nmap consent"}

        context.check()
        result = self.nmap_runner.run(request, approved=True, context=context)

        parsed = None
        if result.xml_path.is_file():
            try:
                parsed = self.nmap_parser.parse_file(result.xml_path)
                for host in parsed.hosts:
                    for address in host.addresses:
                        if address.address_type in {"ipv4", "ipv6"} and not self.scope_manager.is_in_scope(address.address):
                            raise RuntimeError(f"Parsed host is outside scope: {address.address}")
            except Exception as exc:
                self.logger.warning("Nmap XML parse warning: %s", exc)

        record = self.evidence_store.add(
            evidence_type=EvidenceType.OTHER,
            title="Initial Nmap TCP scan",
            target=target,
            source="discovery.nmap_runner",
            content=__import__("json").dumps(result.summary(), indent=2, ensure_ascii=False),
            sensitivity=EvidenceSensitivity.INTERNAL,
            task_id=task.task_id,
            metadata={"return_code": result.return_code, "partial": not result.successful},
        )

        return {
            "status": "COMPLETED" if result.successful else "PARTIAL",
            "nmap_result": result,
            "nmap_scan": parsed,
            "evidence_id": record.evidence_id,
        }

    def _handle_service_inventory_task(self, task, context) -> dict:
        context.check()
        prerequisite_id = task.prerequisites[0]
        nmap_task = self.task_queue.get_task(prerequisite_id)
        nmap_result = nmap_task.result or {}
        scan = nmap_result.get("nmap_scan")
        if scan is None:
            return {"status": "SKIPPED", "reason": "Nmap XML was unavailable"}

        inventory = self.service_detector.detect_scan(scan, include_non_open=False)
        for host_inventory in inventory.hosts:
            if not self.scope_manager.is_in_scope(host_inventory.host):
                raise RuntimeError(f"Service inventory host is outside scope: {host_inventory.host}")

        record = self.evidence_store.add(
            evidence_type=EvidenceType.OTHER,
            title="Service inventory",
            target=self.options.target,
            source="discovery.service_detector",
            content=__import__("json").dumps(inventory.summary(), indent=2, allow_nan=False),
            sensitivity=EvidenceSensitivity.INTERNAL,
            task_id=task.task_id,
        )
        return {"status": "COMPLETED", "inventory": inventory, "evidence_id": record.evidence_id}

    def _schedule_pipeline(self) -> tuple:
        nmap_task = self.orchestrator.schedule_task(TaskDefinition(
            name="Initial Nmap TCP scan",
            target=self._network_target(),
            rationale="Discover reachable services within the authorized target scope.",
            handler="nmap.initial_scan",
            expected_artifact="Nmap XML/NMAP/GNMAP artifacts in workspace/nmap",
            timeout_seconds=1800.0,
            deduplication_key="nmap-initial",
        ))

        service_task = self.orchestrator.schedule_task(TaskDefinition(
            name="Service inventory",
            target=self._network_target(),
            rationale="Parse open services and classify them conservatively.",
            handler="discovery.service_inventory",
            expected_artifact=None,
            prerequisites=(nmap_task.task_id,),
            timeout_seconds=300.0,
            deduplication_key="service-inventory",
        ))

        web_task = self.web_orchestrator.schedule_service_discovery(
            inventory=None,
            target=self._web_target(),
            prerequisites=(service_task.task_id,),
        )
        return nmap_task, service_task, web_task


def main(argv=None) -> int:
    """Application entry point."""

    try:

        options = main_cli(argv)

        if options.show_version:

            print(f"Silversurf {VERSION}")
            return 0

        application = SilversurfApplication(options)

        return application.run()

    except SystemExit as exc:

        return int(exc.code or 0)

    except Exception as exc:

        print(
            f"Silversurf startup error: {exc}",
            file=sys.stderr,
        )

        return 1


if __name__ == "__main__":
    raise SystemExit(main())