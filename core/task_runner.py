"""
Silversurf - Task Execution Engine

Responsibilities:
- Execute queued tasks sequentially.
- Dispatch tasks to registered handlers.
- Enforce task lifecycle transitions.
- Provide cooperative cancellation and timeout context.
- Handle manual investigation checkpoints.
- Capture execution results and failures.

Handlers must cooperate with cancellation and deadline checks.
Python threads are deliberately not used to pretend that arbitrary
Python functions can be forcibly terminated safely.
"""

from __future__ import annotations

import threading
import time
import traceback

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable

from core.task_queue import (
    Task,
    TaskQueue,
    TaskQueueError,
    TaskStatus,
)


class TaskExecutionError(RuntimeError):
    """Raised when task execution cannot proceed."""


class TaskCancelled(Exception):
    """Raised when a handler detects a cancellation request."""


class TaskTimedOut(Exception):
    """Raised when a handler exceeds its execution deadline."""


class NeedsUserInput(Exception):
    """Raised when a task reaches a manual investigation checkpoint."""


@dataclass
class TaskExecutionContext:
    """Runtime context supplied to every task handler."""

    task_id: str
    target: str
    timeout_seconds: float
    cancellation_event: threading.Event

    started_monotonic: float = field(default_factory=time.monotonic)

    @property
    def deadline(self) -> float:
        return self.started_monotonic + self.timeout_seconds

    @property
    def remaining_seconds(self) -> float:
        return max(0.0, self.deadline - time.monotonic())

    @property
    def cancellation_requested(self) -> bool:
        return self.cancellation_event.is_set()

    def check(self) -> None:
        """
        Check cancellation and timeout.

        Long-running handlers must call this periodically.
        """

        if self.cancellation_requested:
            raise TaskCancelled("Task cancellation requested.")

        if time.monotonic() >= self.deadline:
            raise TaskTimedOut(
                f"Task exceeded its {self.timeout_seconds}-second timeout."
            )

    def wait(self, seconds: float) -> None:
        """
        Wait interruptibly while respecting the task deadline.
        """

        if seconds < 0:
            raise ValueError("Wait duration cannot be negative.")

        self.check()

        duration = min(seconds, self.remaining_seconds)

        if self.cancellation_event.wait(duration):
            raise TaskCancelled("Task cancellation requested.")

        self.check()


@dataclass(frozen=True)
class TaskExecutionRecord:
    """Immutable summary of one execution attempt."""

    task_id: str
    handler_name: str
    status: str
    started_at: str
    completed_at: str
    duration_seconds: float
    error: str | None = None


class TaskRunner:
    """
    Sequential task dispatcher.

    Each task must specify a registered handler name in:

        task.metadata["handler"]

    Handler contract:

        def my_handler(task: Task, context: TaskExecutionContext):
            context.check()
            return {"result": "example"}

    A handler can pause for human investigation:

        raise NeedsUserInput("Inspect the response manually.")

    Handlers must not silently launch background work that outlives
    their task execution context.
    """

    def __init__(self, queue: TaskQueue) -> None:
        self.queue = queue

        self._handlers: dict[
            str,
            Callable[[Task, TaskExecutionContext], Any],
        ] = {}

        self._records: list[TaskExecutionRecord] = []

        self._active_context: TaskExecutionContext | None = None
        self._active_task_id: str | None = None

        self._lock = threading.RLock()
        self._running = False

    # ---------------------------------------------------------
    # Handler registration
    # ---------------------------------------------------------

    def register_handler(
        self,
        name: str,
        handler: Callable[[Task, TaskExecutionContext], Any],
    ) -> None:
        """Register a task handler."""

        if not isinstance(name, str) or not name.strip():
            raise TaskExecutionError(
                "Handler name cannot be empty."
            )

        if not callable(handler):
            raise TaskExecutionError(
                "Task handler must be callable."
            )

        if name in self._handlers:
            raise TaskExecutionError(
                f"Handler already registered: {name}"
            )

        self._handlers[name] = handler

    def unregister_handler(self, name: str) -> None:
        """Remove a registered handler."""

        if self._active_task_id is not None:
            raise TaskExecutionError(
                "Cannot modify handlers during task execution."
            )

        self._handlers.pop(name, None)

    def registered_handlers(self) -> tuple[str, ...]:
        """Return registered handler names."""

        return tuple(sorted(self._handlers))

    # ---------------------------------------------------------
    # Cancellation
    # ---------------------------------------------------------

    def request_cancellation(self, task_id: str) -> bool:
        """
        Request cooperative cancellation of the active task.

        Returns False if the requested task is not currently running.

        The handler must call context.check() or context.wait()
        to observe the cancellation request.
        """

        with self._lock:
            if self._active_task_id != task_id:
                return False

            if self._active_context is None:
                return False

            self._active_context.cancellation_event.set()

            return True

    # ---------------------------------------------------------
    # Execution
    # ---------------------------------------------------------

    def run_task(self, task_id: str) -> TaskExecutionRecord:
        """Execute one specific pending task."""

        with self._lock:
            if self._running:
                raise TaskExecutionError(
                    "Another task is already being executed."
                )

            task = self.queue.get_task(task_id)

            if task.status != TaskStatus.PENDING:
                raise TaskExecutionError(
                    f"Task is not pending: {task.status.value}"
                )

            handler_name = task.metadata.get("handler")

            if not isinstance(handler_name, str):
                raise TaskExecutionError(
                    f"Task {task_id} has no valid handler name "
                    "in metadata['handler']."
                )

            handler = self._handlers.get(handler_name)

            if handler is None:
                raise TaskExecutionError(
                    f"No handler registered for: {handler_name}"
                )

            self._running = True

        try:
            return self._execute(task, handler_name, handler)

        finally:
            with self._lock:
                self._active_context = None
                self._active_task_id = None
                self._running = False

    def run_next(self) -> TaskExecutionRecord | None:
        """
        Execute the earliest ready task.

        Returns None when no task is currently ready.
        """

        task = self.queue.get_next_ready()

        if task is None:
            return None

        return self.run_task(task.task_id)

    def run_until_blocked(
        self,
        max_tasks: int | None = None,
    ) -> tuple[TaskExecutionRecord, ...]:
        """
        Execute ready tasks sequentially until:

        - No task is ready.
        - A manual checkpoint blocks progress.
        - A task fails.
        - The maximum execution count is reached.

        Independent tasks can continue after another task fails.
        """

        if max_tasks is not None:
            if (
                isinstance(max_tasks, bool)
                or not isinstance(max_tasks, int)
                or max_tasks <= 0
            ):
                raise ValueError(
                    "max_tasks must be a positive integer or None."
                )

        records = []

        while max_tasks is None or len(records) < max_tasks:

            task = self.queue.get_next_ready()

            if task is None:
                break

            record = self.run_task(task.task_id)
            records.append(record)

            self.queue.block_dependants()

            if record.status == TaskStatus.CANCELLED.value:
                break

        return tuple(records)

    # ---------------------------------------------------------
    # Internal execution lifecycle
    # ---------------------------------------------------------

    def _execute(
        self,
        task: Task,
        handler_name: str,
        handler: Callable[[Task, TaskExecutionContext], Any],
    ) -> TaskExecutionRecord:

        started_at = datetime.now(timezone.utc).isoformat()
        started_monotonic = time.monotonic()

        context = TaskExecutionContext(
            task_id=task.task_id,
            target=task.target,
            timeout_seconds=task.timeout_seconds,
            cancellation_event=threading.Event(),
        )

        with self._lock:
            self._active_context = context
            self._active_task_id = task.task_id

        try:
            self.queue.start_task(task.task_id)

            context.check()

            result = handler(task, context)

            # Detect a handler that returned after its deadline
            # or ignored a cancellation request.
            context.check()

            if isinstance(result, dict) and result.get("status") in {"SKIPPED", "OUT_OF_SCOPE", "BLOCKED"}:
                reason = str(result.get("reason") or result.get("status", "Task skipped"))
                self.queue.skip_running_task(task.task_id, reason)
                status = TaskStatus.SKIPPED.value
                error = reason
            else:
                self.queue.complete_task(task.task_id, result=result)
                status = TaskStatus.COMPLETED.value
                error = None

        except NeedsUserInput as exc:
            self._pause_for_user(task, str(exc))

            status = TaskStatus.NEEDS_USER_INPUT.value
            error = str(exc)

        except TaskCancelled as exc:
            self._fail_or_cancel(task, str(exc), cancelled=True)

            status = TaskStatus.CANCELLED.value
            error = str(exc)

        except TaskTimedOut as exc:
            self._fail_or_cancel(task, str(exc))

            status = TaskStatus.FAILED.value
            error = str(exc)

        except Exception as exc:
            error = (
                f"{type(exc).__name__}: {exc}\n"
                f"{traceback.format_exc()}"
            )

            self._fail_or_cancel(task, error)

            status = TaskStatus.FAILED.value

        completed_at = datetime.now(timezone.utc).isoformat()

        record = TaskExecutionRecord(
            task_id=task.task_id,
            handler_name=handler_name,
            status=status,
            started_at=started_at,
            completed_at=completed_at,
            duration_seconds=round(
                time.monotonic() - started_monotonic,
                4,
            ),
            error=error,
        )

        self._records.append(record)

        return record

    def _pause_for_user(
        self,
        task: Task,
        reason: str,
    ) -> None:
        """Transition a running task into a manual checkpoint."""

        if not reason.strip():
            reason = "Manual investigation required."

        current = self.queue.get_task(task.task_id)

        if current.status == TaskStatus.RUNNING:
            self.queue.require_user_input(
                task.task_id,
                reason,
            )

    def _fail_or_cancel(
        self,
        task: Task,
        reason: str,
        cancelled: bool = False,
    ) -> None:
        """
        Safely transition the task if it is still running.

        The queue may already have been updated by another
        cancellation path.
        """

        current = self.queue.get_task(task.task_id)

        if current.status != TaskStatus.RUNNING:
            return

        if cancelled:
            self.queue.cancel_task(
                task.task_id,
                reason,
            )

        else:
            self.queue.fail_task(
                task.task_id,
                reason,
            )

    # ---------------------------------------------------------
    # Reporting
    # ---------------------------------------------------------

    def get_records(self) -> tuple[TaskExecutionRecord, ...]:
        """Return execution history."""

        return tuple(self._records)

    def execution_summary(self) -> dict[str, Any]:
        """Return execution statistics."""

        counts = {
            "completed": 0,
            "failed": 0,
            "cancelled": 0,
            "needs_user_input": 0,
        }

        for record in self._records:
            if record.status in counts:
                counts[record.status] += 1

        return {
            "total_executions": len(self._records),
            "counts": counts,
            "active_task": self._active_task_id,
        }