"""
Silversurf - Assessment Orchestrator

Coordinates assessment components and controls the execution lifecycle.

Responsibilities:
- Initialize and connect core assessment services.
- Register task handlers.
- Build and manage the assessment task queue.
- Enforce scope and consent checks before active operations.
- Execute tasks sequentially.
- Preserve assessment state and expose execution summaries.

The orchestrator does not implement individual scanning modules.
"""

from __future__ import annotations

import logging
import threading

from dataclasses import dataclass, field
from typing import Any, Callable

from core.config import SilversurfConfig
from core.consent import ConsentManager, ConsentRequest
from core.evidence import EvidenceStore
from core.findings import FindingStore
from core.http_client import HTTPClient
from core.instructions import InstructionManager
from core.scope import ScopeManager
from core.task_queue import Task, TaskQueue, TaskStatus
from core.task_runner import (
    NeedsUserInput,
    TaskExecutionContext,
    TaskRunner,
)
from core.workspace import WorkspaceManager


class OrchestratorError(Exception):
    """Raised when assessment orchestration fails."""


@dataclass
class AssessmentState:
    """Tracks the lifecycle and high-level state of an assessment."""

    target: str
    initialized: bool = False
    running: bool = False
    paused: bool = False
    completed: bool = False
    cancelled: bool = False
    current_task_id: str | None = None
    started_at: float | None = None
    finished_at: float | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class TaskDefinition:
    """Describes a task before it is added to the execution queue."""

    name: str
    target: str
    rationale: str
    handler: str
    expected_artifact: str | None = None
    prerequisites: tuple[str, ...] = ()
    timeout_seconds: float = 300.0
    deduplication_key: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


class AssessmentOrchestrator:
    """
    Coordinates the Silversurf assessment workflow.

    Components are injected to keep orchestration testable and to avoid
    silently constructing duplicate state managers.

    The caller is responsible for constructing the components using the
    same ScopeManager, WorkspaceManager and SilversurfConfig instances.
    """

    def __init__(
        self,
        target: str,
        config: SilversurfConfig,
        scope_manager: ScopeManager,
        workspace_manager: WorkspaceManager,
        consent_manager: ConsentManager,
        task_queue: TaskQueue,
        task_runner: TaskRunner,
        evidence_store: EvidenceStore,
        finding_store: FindingStore,
        instruction_manager: InstructionManager,
        http_client: HTTPClient,
        logger: logging.Logger | None = None,
    ) -> None:

        if not isinstance(target, str) or not target.strip():
            raise OrchestratorError(
                "Assessment target cannot be empty."
            )

        self.target = target.strip()

        self.config = config
        self.scope_manager = scope_manager
        self.workspace_manager = workspace_manager
        self.consent_manager = consent_manager
        self.task_queue = task_queue
        self.task_runner = task_runner
        self.evidence_store = evidence_store
        self.finding_store = finding_store
        self.instruction_manager = instruction_manager
        self.http_client = http_client

        self.logger = logger or logging.getLogger(
            "silversurf.orchestrator"
        )

        self.state = AssessmentState(
            target=self.target
        )

        self._lock = threading.RLock()
        self._handlers: dict[str, Callable] = {}
        self._initialized = False

    # ---------------------------------------------------------
    # Initialization
    # ---------------------------------------------------------

    def initialize(self) -> None:
        """
        Initialize the assessment workspace and instructions.

        This method does not launch scans or perform network requests.
        """

        with self._lock:

            if self._initialized:
                return

            try:
                self.logger.info(
                    "Initializing assessment for %s",
                    self.target,
                )

                self.workspace_manager.create()

                self.instruction_manager.load()

                self._validate_component_consistency()

                self.state.initialized = True
                self.state.metadata["scope"] = (
                    self.scope_manager.summary()
                )

                self._initialized = True

                self.logger.info(
                    "Assessment initialized successfully."
                )

            except Exception as exc:

                self.logger.exception(
                    "Assessment initialization failed."
                )

                raise OrchestratorError(
                    f"Could not initialize assessment: {exc}"
                ) from exc

    def _validate_component_consistency(self) -> None:
        """
        Validate basic relationships between injected components.

        Detailed workspace and scope consistency checks belong in their
        respective managers and the integration test suite.
        """

        if self.scope_manager is None:
            raise OrchestratorError(
                "Scope manager is required."
            )

        if self.workspace_manager is None:
            raise OrchestratorError(
                "Workspace manager is required."
            )

        if self.task_queue is None or self.task_runner is None:
            raise OrchestratorError(
                "Task queue and task runner are required."
            )

        if self.evidence_store is None:
            raise OrchestratorError(
                "Evidence store is required."
            )

        if self.finding_store is None:
            raise OrchestratorError(
                "Finding store is required."
            )

        if self.http_client is None:
            raise OrchestratorError(
                "HTTP client is required."
            )

    # ---------------------------------------------------------
    # Handler registration
    # ---------------------------------------------------------

    def register_handler(
        self,
        name: str,
        handler: Callable[
            [Task, TaskExecutionContext],
            Any
        ],
    ) -> None:
        """
        Register a task handler with the orchestrator and runner.

        Handler contract:

            def handler(task, context):
                context.check()
                return result
        """

        if not isinstance(name, str) or not name.strip():
            raise OrchestratorError(
                "Handler name cannot be empty."
            )

        if not callable(handler):
            raise OrchestratorError(
                "Task handler must be callable."
            )

        normalized_name = name.strip()

        with self._lock:

            if normalized_name in self._handlers:
                raise OrchestratorError(
                    f"Handler already registered: {normalized_name}"
                )

            try:
                self.task_runner.register_handler(
                    normalized_name,
                    handler,
                )

            except Exception as exc:
                raise OrchestratorError(
                    f"Could not register handler "
                    f"{normalized_name}: {exc}"
                ) from exc

            self._handlers[normalized_name] = handler

            self.logger.debug(
                "Registered task handler: %s",
                normalized_name,
            )

    def unregister_handler(self, name: str) -> None:

        normalized_name = name.strip()

        with self._lock:

            if normalized_name not in self._handlers:
                raise OrchestratorError(
                    f"Unknown handler: {normalized_name}"
                )

            self.task_runner.unregister_handler(
                normalized_name
            )

            del self._handlers[normalized_name]

    # ---------------------------------------------------------
    # Task scheduling
    # ---------------------------------------------------------

    def schedule_task(
        self,
        definition: TaskDefinition,
    ) -> Task:

        if not self._initialized:
            raise OrchestratorError(
                "Initialize the assessment before scheduling tasks."
            )

        if not isinstance(definition, TaskDefinition):
            raise OrchestratorError(
                "Expected a TaskDefinition."
            )

        if definition.handler not in self._handlers:
            raise OrchestratorError(
                f"No registered handler for "
                f"'{definition.handler}'."
            )

        if not self._is_target_authorized(definition.target):
            raise OrchestratorError(
                f"Task target is outside the authorized scope: "
                f"{definition.target}"
            )

        if definition.timeout_seconds <= 0:
            raise OrchestratorError(
                "Task timeout must be greater than zero."
            )

        metadata = dict(definition.metadata)

        if "handler" in metadata:
            raise OrchestratorError(
                "'handler' is a reserved task metadata key."
            )

        metadata["handler"] = definition.handler

        try:

            task = self.task_queue.add_task(
                name=definition.name,
                target=definition.target,
                rationale=definition.rationale,
                expected_artifact=(
                    definition.expected_artifact
                    if definition.expected_artifact is not None
                    else "No file artifact"
                ),
                prerequisites=tuple(definition.prerequisites),
                timeout_seconds=definition.timeout_seconds,
                deduplication_key=definition.deduplication_key,
                metadata=metadata,
            )

            self.logger.info(
                "Scheduled task '%s' for %s",
                definition.name,
                definition.target,
            )

            return task

        except Exception as exc:

            raise OrchestratorError(
                f"Could not schedule task "
                f"'{definition.name}': {exc}"
            ) from exc

    def schedule_tasks(
        self,
        definitions: list[TaskDefinition],
    ) -> list[Task]:

        scheduled: list[Task] = []

        for definition in definitions:
            scheduled.append(
                self.schedule_task(definition)
            )

        return scheduled

    # ---------------------------------------------------------
    # Scope enforcement
    # ---------------------------------------------------------

    def _is_target_authorized(self, target: str) -> bool:

        try:
            return bool(
                self.scope_manager.is_in_scope(target)
            )

        except Exception as exc:

            self.logger.warning(
                "Scope validation failed for target: %s",
                target,
            )

            raise OrchestratorError(
                f"Could not validate target scope: {exc}"
            ) from exc

    def validate_target(self, target: str) -> None:
        """Raise an exception when a target is outside authorized scope."""

        if not self._is_target_authorized(target):
            explanation = self.scope_manager.explain(target)

            raise OrchestratorError(
                f"Target is not authorized: {target}. "
                f"{explanation}"
            )

    # ---------------------------------------------------------
    # Consent enforcement
    # ---------------------------------------------------------

    def request_consent(
        self,
        action: str,
        target: str,
        command: str,
        rationale: str,
        impact: str,
        output_path: str,
    ) -> bool:
        """
        Request explicit user approval before an active operation.

        Approval is not automatically inherited by other tasks.
        """

        self.validate_target(target)

        try:
            request = ConsentRequest(
                action=action,
                target=target,
                command=command,
                rationale=rationale,
                impact=impact,
                output_path=output_path,
            )

            decision = self.consent_manager.request(request)

            approved = getattr(decision, "approved", False)

            if not approved:
                self.logger.warning(
                    "Consent denied for action '%s' on %s",
                    action,
                    target,
                )
                return False

            self.logger.info(
                "Consent granted for action '%s' on %s",
                action,
                target,
            )
            return True

        except Exception as exc:
            self.logger.exception("Consent request failed.")
            raise OrchestratorError(
                f"Consent request failed: {exc}"
            ) from exc

    # ---------------------------------------------------------
    # Execution lifecycle
    # ---------------------------------------------------------

    def run_next(self):
        """Execute the next dependency-ready task."""

        self._require_initialized()

        with self._lock:

            if self.state.cancelled:
                raise OrchestratorError(
                    "Assessment has been cancelled."
                )

            if self.state.completed:
                return None

            if self.state.paused:
                raise OrchestratorError(
                    "Assessment is paused."
                )

            self.state.running = True
            if self.state.started_at is None:
                import time
                self.state.started_at = time.time()

        try:

            task = self.task_queue.get_next_ready()

            if task is None:

                self._refresh_state()

                return None

            self.state.current_task_id = task.task_id

            self.logger.info(
                "Executing task '%s' (%s)",
                task.name,
                task.task_id,
            )

            record = self.task_runner.run_task(
                task.task_id
            )

            self._refresh_state()

            return record

        except NeedsUserInput:

            self.state.paused = True

            self.logger.info(
                "Assessment requires user input."
            )

            raise

        except Exception:

            self.logger.exception(
                "Task execution encountered an error."
            )

            self._refresh_state()

            raise

        finally:

            with self._lock:
                self.state.running = False

    def run_until_blocked(self) -> list[Any]:
        """
        Execute ready tasks sequentially.

        Stops when no task is ready, the assessment is paused,
        cancellation is requested, or execution cannot continue.

        Independent-task continuation after failures is handled by
        the task-runner integration and queue policy.
        """

        self._require_initialized()

        records: list[Any] = []

        while True:

            if self.state.cancelled or self.state.paused:
                break

            try:
                record = self.run_next()

            except NeedsUserInput:
                break

            except Exception:
                self.logger.exception(
                    "Assessment execution stopped after an error."
                )
                break

            if record is None:
                break

            records.append(record)

            self._refresh_state()

        return records

    # ---------------------------------------------------------
    # Pause and resume
    # ---------------------------------------------------------

    def pause(self) -> None:

        with self._lock:

            if not self.state.initialized:
                raise OrchestratorError(
                    "Assessment has not been initialized."
                )

            if self.state.running:
                raise OrchestratorError(
                    "Cannot pause while a task is executing."
                )

            self.state.paused = True

            self.logger.info(
                "Assessment paused."
            )

    def resume_task(
        self,
        task_id: str,
    ) -> None:
        """
        Resume a task waiting for user input.

        The current TaskRunner resumes the handler from its beginning.
        Handlers must therefore be idempotent until checkpoint support
        is implemented.
        """

        self._require_initialized()

        with self._lock:

            if self.state.cancelled:
                raise OrchestratorError(
                    "Cannot resume a cancelled assessment."
                )

            try:
                self.task_queue.resume_task(task_id)

            except Exception as exc:
                raise OrchestratorError(
                    f"Could not resume task {task_id}: {exc}"
                ) from exc

            self.state.paused = False
            self.state.completed = False

            self.logger.info(
                "Resumed task %s",
                task_id,
            )

    # ---------------------------------------------------------
    # Cancellation
    # ---------------------------------------------------------

    def cancel(self) -> None:
        """Request cooperative cancellation of the current task."""

        with self._lock:

            if self.state.cancelled:
                return

            self.state.cancelled = True
            self.state.paused = False

            if self.state.current_task_id:
                self.task_runner.request_cancellation(self.state.current_task_id)

            for task in self.task_queue.get_all_tasks():
                if task.status == TaskStatus.PENDING:
                    self.task_queue.cancel_task(task.task_id, "Assessment cancelled.")

            self.logger.warning(
                "Assessment cancellation requested."
            )

    # ---------------------------------------------------------
    # State and reporting
    # ---------------------------------------------------------

    def _refresh_state(self) -> None:

        with self._lock:

            self.state.current_task_id = None

            tasks = self.task_queue.get_all_tasks()

            if not tasks:
                self.state.completed = False
                return

            statuses = {
                task.status
                for task in tasks
            }

            terminal_statuses = {
                TaskStatus.COMPLETED,
                TaskStatus.FAILED,
                TaskStatus.SKIPPED,
                TaskStatus.CANCELLED,
            }

            self.state.completed = all(
                status in terminal_statuses
                for status in statuses
            )

            if self.state.completed:
                self.state.finished_at = (
                    self.state.finished_at
                    or __import__("time").time()
                )

    def _require_initialized(self) -> None:

        if not self._initialized:
            raise OrchestratorError(
                "Assessment has not been initialized."
            )

    def get_state(self) -> dict[str, Any]:

        return {
            "target": self.state.target,
            "initialized": self.state.initialized,
            "running": self.state.running,
            "paused": self.state.paused,
            "completed": self.state.completed,
            "cancelled": self.state.cancelled,
            "current_task_id": self.state.current_task_id,
            "started_at": self.state.started_at,
            "finished_at": self.state.finished_at,
            "metadata": dict(self.state.metadata),
        }

    def get_summary(self) -> dict[str, Any]:

        self._refresh_state()

        return {
            "assessment": self.get_state(),
            "scope": self.scope_manager.summary(),
            "workspace": self.workspace_manager.summary(),
            "tasks": self.task_queue.summary(),
            "execution": self.task_runner.execution_summary(),
            "evidence": self.evidence_store.summary(),
            "findings": self.finding_store.summary(),
            "consent": self.consent_manager.summary(),
            "instructions": self.instruction_manager.summary(),
        }

    def get_pending_tasks(self) -> list[Task]:

        return self.task_queue.get_tasks_by_status(
            TaskStatus.PENDING
        )

    def get_blocked_tasks(self) -> list[Task]:

        return self.task_queue.get_blocked_tasks()

    def get_evidence(self):
        return self.evidence_store.get_all()

    def get_findings(self):
        return self.finding_store.get_all()