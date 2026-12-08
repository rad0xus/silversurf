"""
Silversurf - Sequential Task Queue

Responsibilities:
- Maintain an ordered, dependency-aware task queue.
- Prevent duplicate task scheduling.
- Enforce sequential execution.
- Track task lifecycle and timestamps.
- Support dynamic task insertion.
- Support manual checkpoints and resumable tasks.
- Preserve task execution evidence and errors.

This module schedules work. It does not execute commands.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class TaskQueueError(RuntimeError):
    """Raised when a queue operation violates queue rules."""


class TaskStatus(Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    SKIPPED = "skipped"
    CANCELLED = "cancelled"
    NEEDS_USER_INPUT = "needs_user_input"


TERMINAL_STATUSES = {
    TaskStatus.COMPLETED,
    TaskStatus.FAILED,
    TaskStatus.SKIPPED,
    TaskStatus.CANCELLED,
}


@dataclass
class Task:
    """Represents one independently executable assessment task."""

    task_id: str
    name: str
    target: str
    rationale: str
    expected_artifact: str

    prerequisites: tuple[str, ...] = ()
    timeout_seconds: float = 60.0
    deduplication_key: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    status: TaskStatus = TaskStatus.PENDING

    result: Any = None
    error: str | None = None
    user_input_reason: str | None = None

    created_at: str = field(default_factory=lambda: _timestamp())
    started_at: str | None = None
    completed_at: str | None = None

    def __post_init__(self) -> None:
        required = {
            "task_id": self.task_id,
            "name": self.name,
            "target": self.target,
            "rationale": self.rationale,
            "expected_artifact": self.expected_artifact,
        }

        for field_name, value in required.items():
            if not isinstance(value, str) or not value.strip():
                raise ValueError(
                    f"Task requires a non-empty {field_name}."
                )

        if (
            isinstance(self.timeout_seconds, bool)
            or not isinstance(self.timeout_seconds, (int, float))
            or self.timeout_seconds <= 0
        ):
            raise ValueError("Task timeout must be a positive number.")

        if len(set(self.prerequisites)) != len(self.prerequisites):
            raise ValueError("Duplicate task prerequisites are not allowed.")

        if self.task_id in self.prerequisites:
            raise ValueError("A task cannot depend on itself.")


def _timestamp() -> str:
    return datetime.now(timezone.utc).isoformat()


class TaskQueue:
    """
    Ordered, sequential and dependency-aware task queue.

    Only one task may be running at a time.

    Tasks whose prerequisites are incomplete remain pending.
    Tasks whose prerequisites cannot complete require intervention.
    """

    def __init__(self) -> None:
        self._tasks: dict[str, Task] = {}
        self._order: list[str] = []
        self._deduplication_index: dict[str, str] = {}
        self._sequence = 0

    # ---------------------------------------------------------
    # Task creation
    # ---------------------------------------------------------

    def _generate_id(self) -> str:
        self._sequence += 1
        return f"task-{self._sequence:04d}"

    def add_task(
        self,
        name: str,
        target: str,
        rationale: str,
        expected_artifact: str,
        prerequisites: tuple[str, ...] = (),
        timeout_seconds: float = 60.0,
        deduplication_key: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> Task:
        """
        Add a task to the queue.

        Returns the existing task if its deduplication key
        already exists.

        All prerequisites must already exist in the queue.
        """

        if deduplication_key is not None:
            if (
                not isinstance(deduplication_key, str)
                or not deduplication_key.strip()
            ):
                raise TaskQueueError(
                    "Deduplication key cannot be empty."
                )

            existing_id = self._deduplication_index.get(
                deduplication_key
            )

            if existing_id is not None:
                return self._tasks[existing_id]

        prerequisites = tuple(prerequisites)

        for prerequisite in prerequisites:
            if prerequisite not in self._tasks:
                raise TaskQueueError(
                    f"Unknown prerequisite: {prerequisite}"
                )

        task = Task(
            task_id=self._generate_id(),
            name=name,
            target=target,
            rationale=rationale,
            expected_artifact=expected_artifact,
            prerequisites=prerequisites,
            timeout_seconds=timeout_seconds,
            deduplication_key=deduplication_key,
            metadata=dict(metadata or {}),
        )

        self._tasks[task.task_id] = task
        self._order.append(task.task_id)

        if deduplication_key is not None:
            self._deduplication_index[deduplication_key] = task.task_id

        return task

    # ---------------------------------------------------------
    # Retrieval
    # ---------------------------------------------------------

    def get_task(self, task_id: str) -> Task:
        """Retrieve a task by ID."""

        try:
            return self._tasks[task_id]

        except KeyError as exc:
            raise TaskQueueError(
                f"Task does not exist: {task_id}"
            ) from exc

    def get_all_tasks(self) -> tuple[Task, ...]:
        """Return tasks in insertion order."""

        return tuple(
            self._tasks[task_id]
            for task_id in self._order
        )

    def get_tasks_by_status(
        self,
        status: TaskStatus,
    ) -> tuple[Task, ...]:
        """Retrieve tasks matching a particular status."""

        return tuple(
            task
            for task in self.get_all_tasks()
            if task.status == status
        )

    def get_next_ready(self) -> Task | None:
        """
        Return the earliest pending task whose prerequisites
        have all completed successfully.

        Does not change task status or execute anything.
        """

        if self._running_task() is not None:
            return None

        for task in self.get_all_tasks():

            if task.status != TaskStatus.PENDING:
                continue

            prerequisites = [
                self._tasks[task_id]
                for task_id in task.prerequisites
            ]

            if all(
                prerequisite.status == TaskStatus.COMPLETED
                for prerequisite in prerequisites
            ):
                return task

        return None

    def _running_task(self) -> Task | None:
        running = [
            task
            for task in self._tasks.values()
            if task.status == TaskStatus.RUNNING
        ]

        if len(running) > 1:
            raise TaskQueueError(
                "Queue invariant violated: multiple tasks are running."
            )

        return running[0] if running else None

    # ---------------------------------------------------------
    # Lifecycle transitions
    # ---------------------------------------------------------

    def start_task(self, task_id: str) -> Task:
        """Mark a ready task as running."""

        task = self.get_task(task_id)

        if task.status != TaskStatus.PENDING:
            raise TaskQueueError(
                f"Cannot start task in status: {task.status.value}"
            )

        running = self._running_task()

        if running is not None:
            raise TaskQueueError(
                f"Task {running.task_id} is already running."
            )

        for prerequisite_id in task.prerequisites:
            prerequisite = self.get_task(prerequisite_id)

            if prerequisite.status != TaskStatus.COMPLETED:
                raise TaskQueueError(
                    f"Prerequisite {prerequisite_id} "
                    f"is not completed."
                )

        task.status = TaskStatus.RUNNING
        task.started_at = _timestamp()
        task.error = None

        return task

    def complete_task(
        self,
        task_id: str,
        result: Any = None,
    ) -> Task:
        """Mark a running task as successfully completed."""

        task = self._require_running(task_id)

        task.status = TaskStatus.COMPLETED
        task.result = result
        task.completed_at = _timestamp()

        return task

    def fail_task(
        self,
        task_id: str,
        error: str,
    ) -> Task:
        """Mark a running task as failed."""

        if not isinstance(error, str) or not error.strip():
            raise TaskQueueError("Failure reason cannot be empty.")

        task = self._require_running(task_id)

        task.status = TaskStatus.FAILED
        task.error = error
        task.completed_at = _timestamp()

        return task

    def skip_task(
        self,
        task_id: str,
        reason: str,
    ) -> Task:
        """Skip a task that has not started."""

        task = self.get_task(task_id)

        if task.status != TaskStatus.PENDING:
            raise TaskQueueError(
                "Only pending tasks can be skipped."
            )

        if not isinstance(reason, str) or not reason.strip():
            raise TaskQueueError("Skip reason cannot be empty.")

        task.status = TaskStatus.SKIPPED
        task.error = reason
        task.completed_at = _timestamp()

        return task

    def skip_running_task(
        self,
        task_id: str,
        reason: str,
    ) -> Task:
        """Skip a running task."""

        if not isinstance(reason, str) or not reason.strip():
            raise TaskQueueError("Skip reason cannot be empty.")

        task = self._require_running(task_id)
        task.status = TaskStatus.SKIPPED
        task.error = reason
        task.completed_at = _timestamp()

        return task

    def cancel_task(
        self,
        task_id: str,
        reason: str,
    ) -> Task:
        """
        Cancel a pending or running task.

        Actual subprocess cancellation is the responsibility
        of the task runner.
        """

        task = self.get_task(task_id)

        if task.status not in {
            TaskStatus.PENDING,
            TaskStatus.RUNNING,
        }:
            raise TaskQueueError(
                f"Cannot cancel task in status: {task.status.value}"
            )

        if not isinstance(reason, str) or not reason.strip():
            raise TaskQueueError("Cancellation reason cannot be empty.")

        task.status = TaskStatus.CANCELLED
        task.error = reason
        task.completed_at = _timestamp()

        return task

    def require_user_input(
        self,
        task_id: str,
        reason: str,
    ) -> Task:
        """
        Pause a task at a manual investigation checkpoint.

        The queue can continue processing independent tasks.
        """

        task = self.get_task(task_id)

        if task.status not in {
            TaskStatus.PENDING,
            TaskStatus.RUNNING,
        }:
            raise TaskQueueError(
                f"Cannot pause task in status: {task.status.value}"
            )

        if not isinstance(reason, str) or not reason.strip():
            raise TaskQueueError(
                "Manual checkpoint reason cannot be empty."
            )

        task.status = TaskStatus.NEEDS_USER_INPUT
        task.user_input_reason = reason

        return task

    def resume_task(self, task_id: str) -> Task:
        """Return a manual-checkpoint task to pending status."""

        task = self.get_task(task_id)

        if task.status != TaskStatus.NEEDS_USER_INPUT:
            raise TaskQueueError(
                "Only tasks awaiting user input can be resumed."
            )

        task.status = TaskStatus.PENDING
        task.user_input_reason = None

        return task

    def _require_running(self, task_id: str) -> Task:
        task = self.get_task(task_id)

        if task.status != TaskStatus.RUNNING:
            raise TaskQueueError(
                f"Task {task_id} is not running."
            )

        return task

    # ---------------------------------------------------------
    # Dependency inspection
    # ---------------------------------------------------------

    def get_blocked_tasks(self) -> tuple[Task, ...]:
        """
        Return pending tasks whose prerequisites cannot currently
        complete because at least one prerequisite failed,
        was skipped, or was cancelled.

        These tasks are not silently executed.
        """

        blocked = []

        for task in self.get_all_tasks():

            if task.status != TaskStatus.PENDING:
                continue

            for prerequisite_id in task.prerequisites:
                prerequisite = self.get_task(prerequisite_id)

                if prerequisite.status in {
                    TaskStatus.FAILED,
                    TaskStatus.SKIPPED,
                    TaskStatus.CANCELLED,
                    TaskStatus.NEEDS_USER_INPUT,
                }:
                    blocked.append(task)
                    break

        return tuple(blocked)

    def block_dependants(self) -> tuple[Task, ...]:
        """Mark pending descendants of failed/cancelled/manual tasks as skipped/blocked."""

        changed: list[Task] = []

        for task in tuple(self.get_all_tasks()):
            if task.status != TaskStatus.PENDING:
                continue

            for prerequisite_id in task.prerequisites:
                prerequisite = self.get_task(prerequisite_id)

                if prerequisite.status in {
                    TaskStatus.FAILED,
                    TaskStatus.CANCELLED,
                    TaskStatus.NEEDS_USER_INPUT,
                }:
                    reason = (
                        f"Blocked by prerequisite {prerequisite_id} "
                        f"in status {prerequisite.status.value}."
                    )
                    task.status = TaskStatus.SKIPPED
                    task.error = reason
                    task.completed_at = _timestamp()
                    changed.append(task)
                    break

                if prerequisite.status == TaskStatus.SKIPPED:
                    reason = (
                        f"Blocked by skipped prerequisite {prerequisite_id}."
                    )
                    task.status = TaskStatus.SKIPPED
                    task.error = reason
                    task.completed_at = _timestamp()
                    changed.append(task)
                    break

        return tuple(changed)

    # ---------------------------------------------------------
    # Queue reporting
    # ---------------------------------------------------------

    def is_empty(self) -> bool:
        return not self._tasks

    def is_complete(self) -> bool:
        """
        True only when every task has reached a terminal status.

        Manual checkpoints and pending tasks mean the queue
        is not complete.
        """

        return all(
            task.status in TERMINAL_STATUSES
            for task in self._tasks.values()
        )

    def summary(self) -> dict[str, Any]:
        """Return queue state for CLI and reporting integration."""

        counts = {
            status.value: 0
            for status in TaskStatus
        }

        for task in self._tasks.values():
            counts[task.status.value] += 1

        return {
            "total": len(self._tasks),
            "counts": counts,
            "running_task": (
                self._running_task().task_id
                if self._running_task()
                else None
            ),
            "is_complete": self.is_complete(),
        }