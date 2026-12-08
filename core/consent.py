"""
Silversurf - Explicit User Consent

Centralized approval mechanism for potentially intrusive actions.

Rules:
- No active operation is approved automatically.
- Missing, invalid, or ambiguous input means denial.
- Consent applies only to the exact action presented.
- Approval of one action does not authorize subsequent actions.
- Every decision is recorded in memory for audit integration.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Callable


class ConsentStatus(Enum):
    APPROVED = "approved"
    DENIED = "denied"
    INVALID = "invalid"


@dataclass(frozen=True)
class ConsentRequest:
    """Details presented to the user before an operation."""

    action: str
    target: str
    rationale: str
    impact: str
    command: str
    output_path: str

    def validate(self) -> None:
        """Reject incomplete consent requests."""

        required = {
            "action": self.action,
            "target": self.target,
            "rationale": self.rationale,
            "impact": self.impact,
            "command": self.command,
            "output_path": self.output_path,
        }

        for field, value in required.items():
            if not isinstance(value, str) or not value.strip():
                raise ValueError(
                    f"Consent request requires a non-empty {field}."
                )


@dataclass(frozen=True)
class ConsentDecision:
    """Immutable record of a user's consent decision."""

    status: ConsentStatus
    action: str
    target: str
    timestamp: str
    reason: str

    @property
    def approved(self) -> bool:
        return self.status == ConsentStatus.APPROVED


class ConsentManager:
    """
    Requests and records explicit user approval.

    An input function can be injected for testing.

    Example:
        consent = ConsentManager()

        decision = consent.request(
            ConsentRequest(
                action="Nmap full TCP scan",
                target="10.10.10.5",
                rationale="Identify reachable TCP ports.",
                impact="Network traffic will be generated.",
                command="nmap -sS -p- 10.10.10.5",
                output_path="workspaces/target/nmap/initial",
            )
        )

        if decision.approved:
            # Execute the approved operation.
            pass
    """

    def __init__(
        self,
        input_fn: Callable[[str], str] = input,
    ) -> None:
        self._input = input_fn
        self._decisions: list[ConsentDecision] = []

    def request(self, request: ConsentRequest) -> ConsentDecision:
        """
        Present an operation and request explicit approval.

        Only an exact 'yes' response approves the operation.
        Any other response denies it.
        """

        try:
            request.validate()

        except (ValueError, TypeError) as exc:
            return self._record(
                status=ConsentStatus.INVALID,
                action=getattr(request, "action", "unknown"),
                target=getattr(request, "target", "unknown"),
                reason=f"Invalid consent request: {exc}",
            )

        print()
        print("=" * 65)
        print("SILVERSURF - USER APPROVAL REQUIRED")
        print("=" * 65)
        print(f"Action       : {request.action}")
        print(f"Target       : {request.target}")
        print(f"Rationale    : {request.rationale}")
        print(f"Expected impact: {request.impact}")
        print(f"Command      : {request.command}")
        print(f"Output       : {request.output_path}")
        print("=" * 65)
        print("Approval applies only to this exact operation.")
        print("A separate approval will be requested for subsequent tests.")
        print()

        try:
            response = self._input(
                "Proceed with this operation? Type 'yes' to approve: "
            )

        except (EOFError, KeyboardInterrupt):
            return self._record(
                status=ConsentStatus.DENIED,
                action=request.action,
                target=request.target,
                reason="Approval input was interrupted or unavailable.",
            )

        if not isinstance(response, str):
            return self._record(
                status=ConsentStatus.INVALID,
                action=request.action,
                target=request.target,
                reason="Approval response was not text.",
            )

        if response.strip().lower() == "yes":
            return self._record(
                status=ConsentStatus.APPROVED,
                action=request.action,
                target=request.target,
                reason="Explicit user approval received.",
            )

        return self._record(
            status=ConsentStatus.DENIED,
            action=request.action,
            target=request.target,
            reason="Explicit approval was not received.",
        )

    def _record(
        self,
        status: ConsentStatus,
        action: str,
        target: str,
        reason: str,
    ) -> ConsentDecision:
        """Create and retain a consent decision."""

        decision = ConsentDecision(
            status=status,
            action=action,
            target=target,
            timestamp=datetime.now(timezone.utc).isoformat(),
            reason=reason,
        )

        self._decisions.append(decision)

        return decision

    def get_decisions(self) -> tuple[ConsentDecision, ...]:
        """Return an immutable snapshot of consent history."""

        return tuple(self._decisions)

    def approved_count(self) -> int:
        """Return the number of approved operations."""

        return sum(
            decision.approved
            for decision in self._decisions
        )

    def denied_count(self) -> int:
        """Return the number of denied operations."""

        return sum(
            decision.status == ConsentStatus.DENIED
            for decision in self._decisions
        )

    def summary(self) -> list[dict[str, str]]:
        """Return consent history in a serialization-friendly format."""

        return [
            {
                "status": decision.status.value,
                "action": decision.action,
                "target": decision.target,
                "timestamp": decision.timestamp,
                "reason": decision.reason,
            }
            for decision in self._decisions
        ]