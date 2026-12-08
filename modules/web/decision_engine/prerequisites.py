from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional


class PrerequisiteError(ValueError):
    """Raised when a prerequisite definition or evaluation is invalid."""


class PrerequisiteStatus(str, Enum):
    SATISFIED = "satisfied"
    NOT_SATISFIED = "not_satisfied"
    UNKNOWN = "unknown"
    BLOCKED = "blocked"


@dataclass(frozen=True)
class Prerequisite:
    """
    A condition that must be established before an investigation proceeds.

    Examples:
    - An application exposes a URL input.
    - A state-changing endpoint has been identified.
    - A response contains a redirect location.
    - A WebSocket handshake has been observed.

    Prerequisites describe required evidence or application behavior.
    They do not perform tests or issue requests.
    """

    prerequisite_id: str
    description: str
    field_path: str
    expected_value: Any = True
    required: bool = True
    rationale: str = ""
    evidence_required: bool = False
    accepted_values: tuple[Any, ...] = ()

    def __post_init__(self) -> None:
        if (
            not isinstance(self.prerequisite_id, str)
            or not self.prerequisite_id.strip()
        ):
            raise PrerequisiteError("Prerequisite ID cannot be empty")

        if (
            not isinstance(self.description, str)
            or not self.description.strip()
        ):
            raise PrerequisiteError(
                "Prerequisite description cannot be empty"
            )

        if (
            not isinstance(self.field_path, str)
            or not self.field_path.strip()
        ):
            raise PrerequisiteError(
                "Prerequisite field_path cannot be empty"
            )

        if self.field_path.startswith(".") or self.field_path.endswith("."):
            raise PrerequisiteError("Invalid prerequisite field_path")

        if any(not part for part in self.field_path.split(".")):
            raise PrerequisiteError(
                "Prerequisite field_path contains an empty segment"
            )

        if not isinstance(self.required, bool):
            raise PrerequisiteError("required must be a boolean")

        if not isinstance(self.evidence_required, bool):
            raise PrerequisiteError(
                "evidence_required must be a boolean"
            )

        if not isinstance(self.accepted_values, tuple):
            raise PrerequisiteError(
                "accepted_values must be a tuple"
            )


@dataclass(frozen=True)
class PrerequisiteResult:
    prerequisite_id: str
    status: PrerequisiteStatus
    observed_value: Any = None
    expected_value: Any = None
    reason: str = ""
    evidence_ids: tuple[str, ...] = ()

    @property
    def satisfied(self) -> bool:
        return self.status == PrerequisiteStatus.SATISFIED

    @property
    def blocks_progress(self) -> bool:
        return (
            self.status != PrerequisiteStatus.SATISFIED
        )

    def summary(self) -> dict[str, Any]:
        return {
            "prerequisite_id": self.prerequisite_id,
            "status": self.status.value,
            "reason": self.reason,
            "evidence_ids": list(self.evidence_ids),
        }


@dataclass(frozen=True)
class PrerequisiteEvaluation:
    results: tuple[PrerequisiteResult, ...]
    can_proceed: bool
    required_count: int
    satisfied_count: int
    unsatisfied_count: int
    unknown_count: int
    blocked_count: int
    missing_evidence_count: int = 0
    warnings: tuple[str, ...] = field(default_factory=tuple)

    @property
    def all_satisfied(self) -> bool:
        return self.unsatisfied_count == 0 and self.unknown_count == 0

    @property
    def failed_prerequisites(self) -> tuple[PrerequisiteResult, ...]:
        return tuple(
            result
            for result in self.results
            if result.status == PrerequisiteStatus.NOT_SATISFIED
        )

    @property
    def unresolved_prerequisites(self) -> tuple[PrerequisiteResult, ...]:
        return tuple(
            result
            for result in self.results
            if result.status in {
                PrerequisiteStatus.UNKNOWN,
                PrerequisiteStatus.BLOCKED,
            }
        )

    def summary(self) -> dict[str, Any]:
        return {
            "can_proceed": self.can_proceed,
            "required_count": self.required_count,
            "satisfied_count": self.satisfied_count,
            "unsatisfied_count": self.unsatisfied_count,
            "unknown_count": self.unknown_count,
            "blocked_count": self.blocked_count,
            "missing_evidence_count": self.missing_evidence_count,
            "warnings": list(self.warnings),
        }


def _resolve_path(
    context: dict[str, Any],
    field_path: str,
) -> tuple[bool, Any]:
    """Resolve a dotted path through dictionaries, lists, and objects."""
    current: Any = context

    for segment in field_path.split("."):
        if isinstance(current, dict):
            if segment not in current:
                return False, None

            current = current[segment]
            continue

        if isinstance(current, (list, tuple)):
            if not segment.isdigit():
                return False, None

            index = int(segment)

            if index >= len(current):
                return False, None

            current = current[index]
            continue

        try:
            current = getattr(current, segment)
        except (AttributeError, TypeError):
            return False, None

    return True, current


class PrerequisiteEvaluator:
    """
    Evaluate investigation prerequisites against collected context.

    Evidence IDs can be supplied per prerequisite. When a prerequisite
    requires evidence, a matching value without evidence is not enough
    to permit progression.
    """

    def __init__(self) -> None:
        self._prerequisites: dict[str, Prerequisite] = {}

    def register(self, prerequisite: Prerequisite) -> None:
        if not isinstance(prerequisite, Prerequisite):
            raise PrerequisiteError(
                "Expected a Prerequisite instance"
            )

        if prerequisite.prerequisite_id in self._prerequisites:
            raise PrerequisiteError(
                "Prerequisite already registered: "
                f"{prerequisite.prerequisite_id}"
            )

        self._prerequisites[
            prerequisite.prerequisite_id
        ] = prerequisite

    def register_many(
        self,
        prerequisites: tuple[Prerequisite, ...] | list[Prerequisite],
    ) -> None:
        if not isinstance(prerequisites, (tuple, list)):
            raise PrerequisiteError(
                "Prerequisites must be a tuple or list"
            )

        identifiers: set[str] = set()

        for prerequisite in prerequisites:
            if not isinstance(prerequisite, Prerequisite):
                raise PrerequisiteError(
                    "Collection contains an invalid prerequisite"
                )

            identifier = prerequisite.prerequisite_id

            if (
                identifier in identifiers
                or identifier in self._prerequisites
            ):
                raise PrerequisiteError(
                    f"Duplicate prerequisite ID: {identifier}"
                )

            identifiers.add(identifier)

        for prerequisite in prerequisites:
            self.register(prerequisite)

    def unregister(self, prerequisite_id: str) -> bool:
        if (
            not isinstance(prerequisite_id, str)
            or not prerequisite_id.strip()
        ):
            raise PrerequisiteError(
                "Prerequisite ID cannot be empty"
            )

        return (
            self._prerequisites.pop(prerequisite_id, None)
            is not None
        )

    def get(
        self,
        prerequisite_id: str,
    ) -> Optional[Prerequisite]:
        return self._prerequisites.get(prerequisite_id)

    def get_all(self) -> tuple[Prerequisite, ...]:
        return tuple(self._prerequisites.values())

    def evaluate(
        self,
        context: dict[str, Any],
        evidence_by_prerequisite: Optional[
            dict[str, tuple[str, ...] | list[str]]
        ] = None,
        selected_ids: Optional[tuple[str, ...] | list[str]] = None,
    ) -> PrerequisiteEvaluation:
        if not isinstance(context, dict):
            raise PrerequisiteError(
                "Evaluation context must be a dictionary"
            )

        if evidence_by_prerequisite is None:
            evidence_by_prerequisite = {}

        if not isinstance(evidence_by_prerequisite, dict):
            raise PrerequisiteError(
                "evidence_by_prerequisite must be a dictionary"
            )

        if selected_ids is None:
            prerequisites = tuple(self._prerequisites.values())
        else:
            if not isinstance(selected_ids, (tuple, list)):
                raise PrerequisiteError(
                    "selected_ids must be a tuple or list"
                )

            if len(set(selected_ids)) != len(selected_ids):
                raise PrerequisiteError(
                    "selected_ids contains duplicates"
                )

            missing_ids = [
                identifier
                for identifier in selected_ids
                if identifier not in self._prerequisites
            ]

            if missing_ids:
                raise PrerequisiteError(
                    "Unknown prerequisite IDs: "
                    + ", ".join(missing_ids)
                )

            prerequisites = tuple(
                self._prerequisites[identifier]
                for identifier in selected_ids
            )

        results: list[PrerequisiteResult] = []
        warnings: list[str] = []

        required_count = 0
        satisfied_count = 0
        unsatisfied_count = 0
        unknown_count = 0
        blocked_count = 0
        missing_evidence_count = 0

        for prerequisite in prerequisites:
            evidence_ids = evidence_by_prerequisite.get(
                prerequisite.prerequisite_id,
                (),
            )

            if not isinstance(evidence_ids, (tuple, list)):
                raise PrerequisiteError(
                    "Evidence IDs must be supplied as a tuple or list"
                )

            if not all(
                isinstance(item, str) and item.strip()
                for item in evidence_ids
            ):
                raise PrerequisiteError(
                    "Evidence IDs must be non-empty strings"
                )

            evidence_ids = tuple(dict.fromkeys(evidence_ids))

            if prerequisite.required:
                required_count += 1

            exists, observed = _resolve_path(
                context,
                prerequisite.field_path,
            )

            if not exists:
                status = PrerequisiteStatus.UNKNOWN
                reason = (
                    "Required context field is missing: "
                    f"{prerequisite.field_path}"
                )

            elif prerequisite.accepted_values:
                matched = observed in prerequisite.accepted_values

                if matched:
                    status = PrerequisiteStatus.SATISFIED
                    reason = "Observed value matches an accepted value"
                else:
                    status = PrerequisiteStatus.NOT_SATISFIED
                    reason = "Observed value does not match accepted values"

            else:
                matched = observed == prerequisite.expected_value

                if matched:
                    status = PrerequisiteStatus.SATISFIED
                    reason = "Observed value matches expected value"
                else:
                    status = PrerequisiteStatus.NOT_SATISFIED
                    reason = "Observed value does not match expected value"

            if (
                status == PrerequisiteStatus.SATISFIED
                and prerequisite.evidence_required
                and not evidence_ids
            ):
                status = PrerequisiteStatus.BLOCKED
                reason = (
                    "The condition matched, but supporting evidence "
                    "has not been attached"
                )
                missing_evidence_count += 1

            if prerequisite.required:
                if status == PrerequisiteStatus.SATISFIED:
                    satisfied_count += 1
                elif status == PrerequisiteStatus.NOT_SATISFIED:
                    unsatisfied_count += 1
                elif status == PrerequisiteStatus.UNKNOWN:
                    unknown_count += 1
                elif status == PrerequisiteStatus.BLOCKED:
                    blocked_count += 1

            elif status != PrerequisiteStatus.SATISFIED:
                warnings.append(
                    f"Optional prerequisite "
                    f"'{prerequisite.prerequisite_id}' is {status.value}"
                )

            results.append(
                PrerequisiteResult(
                    prerequisite_id=prerequisite.prerequisite_id,
                    status=status,
                    observed_value=observed if exists else None,
                    expected_value=(
                        prerequisite.accepted_values
                        if prerequisite.accepted_values
                        else prerequisite.expected_value
                    ),
                    reason=reason,
                    evidence_ids=evidence_ids,
                )
            )

        can_proceed = (
            unsatisfied_count == 0
            and unknown_count == 0
            and blocked_count == 0
        )

        return PrerequisiteEvaluation(
            results=tuple(results),
            can_proceed=can_proceed,
            required_count=required_count,
            satisfied_count=satisfied_count,
            unsatisfied_count=unsatisfied_count,
            unknown_count=unknown_count,
            blocked_count=blocked_count,
            missing_evidence_count=missing_evidence_count,
            warnings=tuple(warnings),
        )

    def summary(self) -> dict[str, int]:
        required = sum(
            prerequisite.required
            for prerequisite in self._prerequisites.values()
        )

        return {
            "total_prerequisites": len(self._prerequisites),
            "required_prerequisites": required,
            "optional_prerequisites": (
                len(self._prerequisites) - required
            ),
        }