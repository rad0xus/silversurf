from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional
from uuid import uuid4


class BranchError(ValueError):
    """Raised when an investigation branch operation is invalid."""


class BranchStatus(str, Enum):
    PENDING = "pending"
    READY = "ready"
    RUNNING = "running"
    NEEDS_USER_INPUT = "needs_user_input"
    COMPLETED = "completed"
    BLOCKED = "blocked"
    DISPROVED = "disproved"
    CANCELLED = "cancelled"
    FAILED = "failed"


@dataclass
class InvestigationBranch:
    branch_id: str
    name: str
    module: str
    target: str
    hypothesis: str
    rationale: str
    prerequisite_ids: tuple[str, ...] = ()
    parent_branch_id: Optional[str] = None
    related_evidence_ids: tuple[str, ...] = ()
    related_finding_ids: tuple[str, ...] = ()
    status: BranchStatus = BranchStatus.PENDING
    user_input_reason: Optional[str] = None
    next_action: Optional[str] = None
    metadata: dict[str, Any] = field(default_factory=dict)
    created_at: Optional[float] = None
    updated_at: Optional[float] = None

    def __post_init__(self) -> None:
        if not self.branch_id or not self.branch_id.strip():
            raise BranchError("Branch ID cannot be empty")

        for field_name in (
            "name",
            "module",
            "target",
            "hypothesis",
            "rationale",
        ):
            value = getattr(self, field_name)

            if not isinstance(value, str) or not value.strip():
                raise BranchError(
                    f"Branch {field_name} cannot be empty"
                )

        if not isinstance(self.status, BranchStatus):
            raise BranchError("Invalid branch status")

        if not isinstance(self.prerequisite_ids, tuple):
            raise BranchError("prerequisite_ids must be a tuple")

        if not isinstance(self.related_evidence_ids, tuple):
            raise BranchError("related_evidence_ids must be a tuple")

        if not isinstance(self.related_finding_ids, tuple):
            raise BranchError("related_finding_ids must be a tuple")

        if not isinstance(self.metadata, dict):
            raise BranchError("Branch metadata must be a dictionary")

        for collection_name in (
            "prerequisite_ids",
            "related_evidence_ids",
            "related_finding_ids",
        ):
            values = getattr(self, collection_name)

            if not all(
                isinstance(value, str) and value.strip()
                for value in values
            ):
                raise BranchError(
                    f"{collection_name} contains an invalid ID"
                )

        if self.parent_branch_id is not None:
            if (
                not isinstance(self.parent_branch_id, str)
                or not self.parent_branch_id.strip()
            ):
                raise BranchError("Invalid parent branch ID")

    def summary(self) -> dict[str, Any]:
        return {
            "branch_id": self.branch_id,
            "name": self.name,
            "module": self.module,
            "target": self.target,
            "hypothesis": self.hypothesis,
            "rationale": self.rationale,
            "parent_branch_id": self.parent_branch_id,
            "prerequisite_ids": list(self.prerequisite_ids),
            "related_evidence_ids": list(self.related_evidence_ids),
            "related_finding_ids": list(self.related_finding_ids),
            "status": self.status.value,
            "user_input_reason": self.user_input_reason,
            "next_action": self.next_action,
            "metadata": dict(self.metadata),
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


_TERMINAL_STATUSES = {
    BranchStatus.COMPLETED,
    BranchStatus.DISPROVED,
    BranchStatus.CANCELLED,
    BranchStatus.FAILED,
}

_ALLOWED_TRANSITIONS = {
    BranchStatus.PENDING: {
        BranchStatus.READY,
        BranchStatus.BLOCKED,
        BranchStatus.CANCELLED,
    },
    BranchStatus.READY: {
        BranchStatus.RUNNING,
        BranchStatus.BLOCKED,
        BranchStatus.CANCELLED,
    },
    BranchStatus.RUNNING: {
        BranchStatus.NEEDS_USER_INPUT,
        BranchStatus.COMPLETED,
        BranchStatus.BLOCKED,
        BranchStatus.DISPROVED,
        BranchStatus.CANCELLED,
        BranchStatus.FAILED,
    },
    BranchStatus.NEEDS_USER_INPUT: {
        BranchStatus.READY,
        BranchStatus.BLOCKED,
        BranchStatus.CANCELLED,
    },
    BranchStatus.BLOCKED: {
        BranchStatus.PENDING,
        BranchStatus.READY,
        BranchStatus.CANCELLED,
    },
}


class BranchManager:
    """
    Manage contextual investigation branches.

    Branches represent hypotheses and their investigation state. They do
    not execute tests themselves. Scheduling and execution remain the
    responsibility of the core task queue and task runner.
    """

    def __init__(self) -> None:
        self._branches: dict[str, InvestigationBranch] = {}
        self._creation_order: list[str] = []

    def create_branch(
        self,
        name: str,
        module: str,
        target: str,
        hypothesis: str,
        rationale: str,
        prerequisite_ids: tuple[str, ...] = (),
        parent_branch_id: Optional[str] = None,
        metadata: Optional[dict[str, Any]] = None,
    ) -> InvestigationBranch:
        """Create a branch, optionally linked to a parent investigation."""
        if parent_branch_id is not None:
            parent = self.get_branch(parent_branch_id)

            if parent is None:
                raise BranchError(
                    f"Parent branch does not exist: {parent_branch_id}"
                )

            if parent.target != target:
                raise BranchError(
                    "Child branch target must match its parent target"
                )

        if not isinstance(prerequisite_ids, tuple):
            raise BranchError("prerequisite_ids must be a tuple")

        if len(set(prerequisite_ids)) != len(prerequisite_ids):
            raise BranchError("Duplicate prerequisite IDs are not allowed")

        if not all(
            isinstance(item, str) and item.strip()
            for item in prerequisite_ids
        ):
            raise BranchError("Invalid prerequisite ID")

        branch_id = uuid4().hex
        now = __import__("time").time()

        branch = InvestigationBranch(
            branch_id=branch_id,
            name=name,
            module=module,
            target=target,
            hypothesis=hypothesis,
            rationale=rationale,
            prerequisite_ids=prerequisite_ids,
            parent_branch_id=parent_branch_id,
            metadata=dict(metadata or {}),
            created_at=now,
            updated_at=now,
        )

        self._branches[branch_id] = branch
        self._creation_order.append(branch_id)

        return branch

    def get_branch(
        self,
        branch_id: str,
    ) -> Optional[InvestigationBranch]:
        return self._branches.get(branch_id)

    def get_all(self) -> tuple[InvestigationBranch, ...]:
        return tuple(
            self._branches[branch_id]
            for branch_id in self._creation_order
        )

    def get_by_status(
        self,
        status: BranchStatus,
    ) -> tuple[InvestigationBranch, ...]:
        if not isinstance(status, BranchStatus):
            raise BranchError("Invalid branch status")

        return tuple(
            branch
            for branch in self.get_all()
            if branch.status == status
        )

    def get_children(
        self,
        parent_branch_id: str,
    ) -> tuple[InvestigationBranch, ...]:
        if parent_branch_id not in self._branches:
            raise BranchError(
                f"Branch does not exist: {parent_branch_id}"
            )

        return tuple(
            branch
            for branch in self.get_all()
            if branch.parent_branch_id == parent_branch_id
        )

    def get_ancestors(
        self,
        branch_id: str,
    ) -> tuple[InvestigationBranch, ...]:
        """Return ancestors from the immediate parent to the root."""
        branch = self.get_branch(branch_id)

        if branch is None:
            raise BranchError(f"Branch does not exist: {branch_id}")

        ancestors: list[InvestigationBranch] = []
        parent_id = branch.parent_branch_id
        visited = {branch_id}

        while parent_id is not None:
            if parent_id in visited:
                raise BranchError("Cycle detected in branch ancestry")

            visited.add(parent_id)
            parent = self.get_branch(parent_id)

            if parent is None:
                raise BranchError(
                    f"Missing parent branch: {parent_id}"
                )

            ancestors.append(parent)
            parent_id = parent.parent_branch_id

        return tuple(ancestors)

    def transition(
        self,
        branch_id: str,
        new_status: BranchStatus,
        reason: Optional[str] = None,
        next_action: Optional[str] = None,
    ) -> InvestigationBranch:
        """Change branch state after validating the transition."""
        branch = self.get_branch(branch_id)

        if branch is None:
            raise BranchError(f"Branch does not exist: {branch_id}")

        if not isinstance(new_status, BranchStatus):
            raise BranchError("Invalid branch status")

        if new_status == branch.status:
            return branch

        allowed = _ALLOWED_TRANSITIONS.get(branch.status, set())

        if new_status not in allowed:
            raise BranchError(
                f"Invalid branch transition: "
                f"{branch.status.value} -> {new_status.value}"
            )

        if new_status == BranchStatus.NEEDS_USER_INPUT:
            if not isinstance(reason, str) or not reason.strip():
                raise BranchError(
                    "A reason is required when requesting user input"
                )

        if next_action is not None and not isinstance(next_action, str):
            raise BranchError("next_action must be a string")

        branch.status = new_status
        branch.updated_at = __import__("time").time()
        branch.next_action = next_action

        if new_status == BranchStatus.NEEDS_USER_INPUT:
            branch.user_input_reason = reason
        elif new_status == BranchStatus.READY:
            branch.user_input_reason = None

        return branch

    def mark_ready(
        self,
        branch_id: str,
        prerequisite_evaluation,
    ) -> InvestigationBranch:
        """
        Mark a branch ready only when its prerequisites permit progression.

        The supplied evaluation must expose a boolean can_proceed field.
        """
        if not hasattr(prerequisite_evaluation, "can_proceed"):
            raise BranchError(
                "Invalid prerequisite evaluation object"
            )

        if prerequisite_evaluation.can_proceed is not True:
            return self.transition(
                branch_id,
                BranchStatus.BLOCKED,
                reason="Prerequisites are not satisfied",
            )

        branch = self.get_branch(branch_id)

        if branch is None:
            raise BranchError(f"Branch does not exist: {branch_id}")

        if branch.status not in {
            BranchStatus.PENDING,
            BranchStatus.BLOCKED,
            BranchStatus.NEEDS_USER_INPUT,
        }:
            raise BranchError(
                f"Branch cannot become ready from {branch.status.value}"
            )

        return self.transition(branch_id, BranchStatus.READY)

    def attach_evidence(
        self,
        branch_id: str,
        evidence_ids: tuple[str, ...] | list[str],
    ) -> InvestigationBranch:
        branch = self.get_branch(branch_id)

        if branch is None:
            raise BranchError(f"Branch does not exist: {branch_id}")

        if not isinstance(evidence_ids, (tuple, list)):
            raise BranchError("evidence_ids must be a tuple or list")

        if not all(
            isinstance(item, str) and item.strip()
            for item in evidence_ids
        ):
            raise BranchError("Invalid evidence ID")

        branch.related_evidence_ids = tuple(
            dict.fromkeys(
                branch.related_evidence_ids + tuple(evidence_ids)
            )
        )
        branch.updated_at = __import__("time").time()

        return branch

    def attach_finding(
        self,
        branch_id: str,
        finding_ids: tuple[str, ...] | list[str],
    ) -> InvestigationBranch:
        branch = self.get_branch(branch_id)

        if branch is None:
            raise BranchError(f"Branch does not exist: {branch_id}")

        if not isinstance(finding_ids, (tuple, list)):
            raise BranchError("finding_ids must be a tuple or list")

        if not all(
            isinstance(item, str) and item.strip()
            for item in finding_ids
        ):
            raise BranchError("Invalid finding ID")

        branch.related_finding_ids = tuple(
            dict.fromkeys(
                branch.related_finding_ids + tuple(finding_ids)
            )
        )
        branch.updated_at = __import__("time").time()

        return branch

    def set_next_action(
        self,
        branch_id: str,
        action: Optional[str],
    ) -> InvestigationBranch:
        branch = self.get_branch(branch_id)

        if branch is None:
            raise BranchError(f"Branch does not exist: {branch_id}")

        if action is not None:
            if not isinstance(action, str) or not action.strip():
                raise BranchError(
                    "Next action must be a non-empty string or None"
                )

        branch.next_action = action
        branch.updated_at = __import__("time").time()

        return branch

    def get_ready_branches(self) -> tuple[InvestigationBranch, ...]:
        return self.get_by_status(BranchStatus.READY)

    def get_waiting_branches(self) -> tuple[InvestigationBranch, ...]:
        return self.get_by_status(BranchStatus.NEEDS_USER_INPUT)

    def get_active_branches(self) -> tuple[InvestigationBranch, ...]:
        active = {
            BranchStatus.READY,
            BranchStatus.RUNNING,
            BranchStatus.NEEDS_USER_INPUT,
        }

        return tuple(
            branch
            for branch in self.get_all()
            if branch.status in active
        )

    def summary(self) -> dict[str, Any]:
        counts = {
            status.value: 0
            for status in BranchStatus
        }

        for branch in self._branches.values():
            counts[branch.status.value] += 1

        return {
            "total_branches": len(self._branches),
            "status_counts": counts,
            "active_branches": len(self.get_active_branches()),
            "root_branches": sum(
                branch.parent_branch_id is None
                for branch in self._branches.values()
            ),
        }