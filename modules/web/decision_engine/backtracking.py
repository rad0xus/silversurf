from __future__ import annotations

import time

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional


class BacktrackingError(ValueError):
    """Raised when a backtracking operation is invalid."""


class BacktrackReason(str, Enum):
    NEW_EVIDENCE = "new_evidence"
    HYPOTHESIS_DISPROVED = "hypothesis_disproved"
    PREREQUISITE_CHANGED = "prerequisite_changed"
    MANUAL_REVIEW = "manual_review"
    DEAD_END = "dead_end"
    INVALID_ASSUMPTION = "invalid_assumption"
    OTHER = "other"


@dataclass(frozen=True)
class BacktrackingEvent:
    event_id: str
    branch_id: str
    previous_branch_id: Optional[str]
    reason: BacktrackReason
    explanation: str
    evidence_ids: tuple[str, ...] = ()
    next_action: Optional[str] = None
    metadata: dict[str, Any] = field(default_factory=dict)
    created_at: float = field(default_factory=time.time)

    def __post_init__(self) -> None:
        if not isinstance(self.event_id, str) or not self.event_id.strip():
            raise BacktrackingError("Event ID cannot be empty")

        if not isinstance(self.branch_id, str) or not self.branch_id.strip():
            raise BacktrackingError("Branch ID cannot be empty")

        if self.previous_branch_id is not None:
            if (
                not isinstance(self.previous_branch_id, str)
                or not self.previous_branch_id.strip()
            ):
                raise BacktrackingError("Invalid previous branch ID")

        if not isinstance(self.reason, BacktrackReason):
            raise BacktrackingError("Invalid backtracking reason")

        if (
            not isinstance(self.explanation, str)
            or not self.explanation.strip()
        ):
            raise BacktrackingError("Explanation cannot be empty")

        if not isinstance(self.evidence_ids, tuple):
            raise BacktrackingError("evidence_ids must be a tuple")

        if not all(
            isinstance(item, str) and item.strip()
            for item in self.evidence_ids
        ):
            raise BacktrackingError("Invalid evidence ID")

        if self.next_action is not None:
            if not isinstance(self.next_action, str):
                raise BacktrackingError("next_action must be a string")

        if not isinstance(self.metadata, dict):
            raise BacktrackingError("metadata must be a dictionary")

        if not isinstance(self.created_at, (int, float)):
            raise BacktrackingError("created_at must be numeric")

    def summary(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "branch_id": self.branch_id,
            "previous_branch_id": self.previous_branch_id,
            "reason": self.reason.value,
            "explanation": self.explanation,
            "evidence_ids": list(self.evidence_ids),
            "next_action": self.next_action,
            "metadata": dict(self.metadata),
            "created_at": self.created_at,
        }


class BacktrackingManager:
    """
    Record and inspect investigation backtracking.

    Backtracking records changes in investigation direction. It does not
    execute tasks, alter findings, or automatically reopen completed
    branches. Branch state changes remain the responsibility of
    BranchManager.
    """

    def __init__(self, branch_manager) -> None:
        if branch_manager is None:
            raise BacktrackingError("BranchManager is required")

        if not callable(getattr(branch_manager, "get_branch", None)):
            raise BacktrackingError(
                "branch_manager must provide get_branch()"
            )

        self._branch_manager = branch_manager
        self._events: dict[str, BacktrackingEvent] = {}
        self._event_order: list[str] = []
        self._branch_events: dict[str, list[str]] = {}

    def record(
        self,
        branch_id: str,
        reason: BacktrackReason,
        explanation: str,
        previous_branch_id: Optional[str] = None,
        evidence_ids: tuple[str, ...] | list[str] = (),
        next_action: Optional[str] = None,
        metadata: Optional[dict[str, Any]] = None,
    ) -> BacktrackingEvent:
        """Record a backtracking event for an existing branch."""
        branch = self._branch_manager.get_branch(branch_id)

        if branch is None:
            raise BacktrackingError(
                f"Branch does not exist: {branch_id}"
            )

        if previous_branch_id is not None:
            previous = self._branch_manager.get_branch(
                previous_branch_id
            )

            if previous is None:
                raise BacktrackingError(
                    f"Previous branch does not exist: {previous_branch_id}"
                )

            if previous.target != branch.target:
                raise BacktrackingError(
                    "Backtracking cannot cross assessment targets"
                )

        if not isinstance(reason, BacktrackReason):
            raise BacktrackingError("Invalid backtracking reason")

        if not isinstance(evidence_ids, (tuple, list)):
            raise BacktrackingError(
                "evidence_ids must be a tuple or list"
            )

        if not all(
            isinstance(item, str) and item.strip()
            for item in evidence_ids
        ):
            raise BacktrackingError("Invalid evidence ID")

        if next_action is not None:
            if not isinstance(next_action, str):
                raise BacktrackingError("next_action must be a string")

        if metadata is not None and not isinstance(metadata, dict):
            raise BacktrackingError("metadata must be a dictionary")

        # Import locally to avoid coupling this module to a particular
        # event ID implementation elsewhere in the project.
        from uuid import uuid4

        event = BacktrackingEvent(
            event_id=uuid4().hex,
            branch_id=branch_id,
            previous_branch_id=previous_branch_id,
            reason=reason,
            explanation=explanation,
            evidence_ids=tuple(dict.fromkeys(evidence_ids)),
            next_action=next_action,
            metadata=dict(metadata or {}),
        )

        self._events[event.event_id] = event
        self._event_order.append(event.event_id)

        self._branch_events.setdefault(branch_id, []).append(
            event.event_id
        )

        return event

    def get_event(
        self,
        event_id: str,
    ) -> Optional[BacktrackingEvent]:
        return self._events.get(event_id)

    def get_all(self) -> tuple[BacktrackingEvent, ...]:
        return tuple(
            self._events[event_id]
            for event_id in self._event_order
        )

    def get_for_branch(
        self,
        branch_id: str,
    ) -> tuple[BacktrackingEvent, ...]:
        if self._branch_manager.get_branch(branch_id) is None:
            raise BacktrackingError(
                f"Branch does not exist: {branch_id}"
            )

        event_ids = self._branch_events.get(branch_id, [])

        return tuple(
            self._events[event_id]
            for event_id in event_ids
        )

    def get_by_reason(
        self,
        reason: BacktrackReason,
    ) -> tuple[BacktrackingEvent, ...]:
        if not isinstance(reason, BacktrackReason):
            raise BacktrackingError("Invalid backtracking reason")

        return tuple(
            event
            for event in self.get_all()
            if event.reason == reason
        )

    def get_timeline(
        self,
        branch_id: str,
        include_descendants: bool = False,
    ) -> tuple[BacktrackingEvent, ...]:
        """
        Return events associated with a branch.

        When include_descendants is enabled, events belonging to child
        branches are included recursively.
        """
        branch = self._branch_manager.get_branch(branch_id)

        if branch is None:
            raise BacktrackingError(
                f"Branch does not exist: {branch_id}"
            )

        if not isinstance(include_descendants, bool):
            raise BacktrackingError(
                "include_descendants must be a boolean"
            )

        branch_ids = {branch_id}

        if include_descendants:
            pending = [branch_id]

            while pending:
                current_id = pending.pop()

                for child in self._branch_manager.get_children(current_id):
                    if child.branch_id in branch_ids:
                        continue

                    branch_ids.add(child.branch_id)
                    pending.append(child.branch_id)

        events = [
            event
            for event in self.get_all()
            if event.branch_id in branch_ids
        ]

        return tuple(
            sorted(events, key=lambda event: event.created_at)
        )

    def get_latest(
        self,
        branch_id: Optional[str] = None,
    ) -> Optional[BacktrackingEvent]:
        if branch_id is None:
            if not self._event_order:
                return None

            return self._events[self._event_order[-1]]

        events = self.get_for_branch(branch_id)

        if not events:
            return None

        return events[-1]

    def summary(self) -> dict[str, Any]:
        reason_counts = {
            reason.value: 0
            for reason in BacktrackReason
        }

        for event in self._events.values():
            reason_counts[event.reason.value] += 1

        return {
            "total_events": len(self._events),
            "branches_with_backtracking": len(self._branch_events),
            "reason_counts": reason_counts,
        }