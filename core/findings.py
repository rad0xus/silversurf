"""
Silversurf - Finding Management

Maintains structured security findings separately from raw evidence.

A finding represents an assessment conclusion or investigative lead.
It must reference supporting evidence and retain its validation state.

The module does not independently confirm vulnerabilities.
"""

from __future__ import annotations

import json
import os
import re
import tempfile

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from threading import RLock
from typing import Any


class FindingError(RuntimeError):
    """Raised when finding creation or management fails."""


class FindingStatus(str, Enum):
    OBSERVED = "observed"
    HYPOTHESIS = "hypothesis"
    CANDIDATE = "candidate"
    NEEDS_MANUAL_VALIDATION = "needs_manual_validation"
    CONFIRMED = "confirmed"
    DISPROVED = "disproved"
    BLOCKED = "blocked"
    OUT_OF_SCOPE = "out_of_scope"
    FAILED = "failed"
    SKIPPED = "skipped"


class FindingSeverity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"
    UNASSESSED = "unassessed"


class FindingConfidence(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


@dataclass(frozen=True)
class Finding:
    """Structured security finding or investigative lead."""

    finding_id: str

    title: str
    description: str

    target: str
    category: str

    status: FindingStatus
    severity: FindingSeverity
    confidence: FindingConfidence

    evidence_ids: tuple[str, ...]

    created_at: str
    updated_at: str

    rationale: str = ""
    impact: str = ""
    affected_component: str = ""

    validation_steps: tuple[str, ...] = ()
    validation_result: str = ""

    preconditions: tuple[str, ...] = ()
    next_actions: tuple[str, ...] = ()
    stop_condition: str = ""

    task_id: str | None = None
    branch_id: str | None = None

    tags: tuple[str, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)


class FindingStore:
    """
    Persist and manage findings inside a workspace directory.

    Example:

        store = FindingStore(workspace.paths.findings)

        finding = store.create(
            title="Potential exposed administrative endpoint",
            description="An administrative route was discovered.",
            target="https://example.test",
            category="access_control",
            status=FindingStatus.HYPOTHESIS,
            evidence_ids=("EVD-000001",),
        )

        store.update_status(
            finding.finding_id,
            FindingStatus.NEEDS_MANUAL_VALIDATION,
        )
    """

    ID_PATTERN = re.compile(r"^FND-([0-9]{6})$")

    ALLOWED_TRANSITIONS = {
        FindingStatus.OBSERVED: {
            FindingStatus.HYPOTHESIS,
            FindingStatus.CANDIDATE,
            FindingStatus.NEEDS_MANUAL_VALIDATION,
            FindingStatus.BLOCKED,
            FindingStatus.OUT_OF_SCOPE,
            FindingStatus.SKIPPED,
        },
        FindingStatus.HYPOTHESIS: {
            FindingStatus.CANDIDATE,
            FindingStatus.NEEDS_MANUAL_VALIDATION,
            FindingStatus.DISPROVED,
            FindingStatus.BLOCKED,
            FindingStatus.OUT_OF_SCOPE,
            FindingStatus.FAILED,
            FindingStatus.SKIPPED,
        },
        FindingStatus.CANDIDATE: {
            FindingStatus.NEEDS_MANUAL_VALIDATION,
            FindingStatus.CONFIRMED,
            FindingStatus.DISPROVED,
            FindingStatus.BLOCKED,
            FindingStatus.OUT_OF_SCOPE,
            FindingStatus.FAILED,
            FindingStatus.SKIPPED,
        },
        FindingStatus.NEEDS_MANUAL_VALIDATION: {
            FindingStatus.CANDIDATE,
            FindingStatus.CONFIRMED,
            FindingStatus.DISPROVED,
            FindingStatus.BLOCKED,
            FindingStatus.OUT_OF_SCOPE,
            FindingStatus.FAILED,
            FindingStatus.SKIPPED,
        },
        FindingStatus.BLOCKED: {
            FindingStatus.HYPOTHESIS,
            FindingStatus.CANDIDATE,
            FindingStatus.NEEDS_MANUAL_VALIDATION,
            FindingStatus.DISPROVED,
            FindingStatus.OUT_OF_SCOPE,
            FindingStatus.SKIPPED,
        },
        FindingStatus.FAILED: {
            FindingStatus.HYPOTHESIS,
            FindingStatus.CANDIDATE,
            FindingStatus.NEEDS_MANUAL_VALIDATION,
            FindingStatus.SKIPPED,
        },
        FindingStatus.CONFIRMED: set(),
        FindingStatus.DISPROVED: set(),
        FindingStatus.OUT_OF_SCOPE: set(),
        FindingStatus.SKIPPED: set(),
    }

    def __init__(
        self,
        findings_directory: str | Path,
        evidence_store=None,
    ) -> None:

        self.findings_directory = Path(
            findings_directory
        ).expanduser().resolve()

        self.evidence_store = evidence_store

        self.findings_directory.mkdir(
            parents=True,
            exist_ok=True,
        )

        self._findings: dict[str, Finding] = {}
        self._sequence = 0
        self._lock = RLock()

        self._load_existing()

    # ---------------------------------------------------------
    # Serialization
    # ---------------------------------------------------------

    @staticmethod
    def _serialize(finding: Finding) -> dict:

        data = asdict(finding)

        data["status"] = finding.status.value
        data["severity"] = finding.severity.value
        data["confidence"] = finding.confidence.value

        return data

    @staticmethod
    def _deserialize(data: dict) -> Finding:

        try:
            return Finding(
                finding_id=data["finding_id"],

                title=data["title"],
                description=data["description"],

                target=data["target"],
                category=data["category"],

                status=FindingStatus(data["status"]),
                severity=FindingSeverity(data["severity"]),
                confidence=FindingConfidence(data["confidence"]),

                evidence_ids=tuple(data.get("evidence_ids", ())),

                created_at=data["created_at"],
                updated_at=data["updated_at"],

                rationale=data.get("rationale", ""),
                impact=data.get("impact", ""),
                affected_component=data.get(
                    "affected_component",
                    "",
                ),

                validation_steps=tuple(
                    data.get("validation_steps", ())
                ),
                validation_result=data.get(
                    "validation_result",
                    "",
                ),

                preconditions=tuple(
                    data.get("preconditions", ())
                ),
                next_actions=tuple(
                    data.get("next_actions", ())
                ),
                stop_condition=data.get(
                    "stop_condition",
                    "",
                ),

                task_id=data.get("task_id"),
                branch_id=data.get("branch_id"),

                tags=tuple(data.get("tags", ())),
                metadata=data.get("metadata", {}),
            )

        except (KeyError, TypeError, ValueError) as exc:
            raise FindingError(
                f"Invalid finding record: {exc}"
            ) from exc

    def _load_existing(self) -> None:

        for path in sorted(
            self.findings_directory.glob("FND-*.json")
        ):

            try:
                with path.open(
                    "r",
                    encoding="utf-8",
                ) as handle:
                    data = json.load(handle)

                finding = self._deserialize(data)

                if finding.finding_id in self._findings:
                    raise FindingError(
                        f"Duplicate finding ID: {finding.finding_id}"
                    )

                self._findings[finding.finding_id] = finding

                match = self.ID_PATTERN.fullmatch(
                    finding.finding_id
                )

                if match:
                    self._sequence = max(
                        self._sequence,
                        int(match.group(1)),
                    )

            except FindingError:
                raise

            except Exception as exc:
                raise FindingError(
                    f"Unable to load {path.name}: {exc}"
                ) from exc

    # ---------------------------------------------------------
    # Persistence
    # ---------------------------------------------------------

    @staticmethod
    def _atomic_write(path: Path, payload: bytes) -> None:

        temporary_path = None

        try:
            descriptor, temporary_name = tempfile.mkstemp(
                prefix=".silversurf-",
                suffix=".tmp",
                dir=path.parent,
            )

            temporary_path = Path(temporary_name)

            with os.fdopen(descriptor, "wb") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())

            os.replace(
                temporary_path,
                path,
            )

        except Exception:

            if temporary_path is not None:
                try:
                    temporary_path.unlink(missing_ok=True)
                except OSError:
                    pass

            raise

    def _persist(self, finding: Finding) -> None:

        path = self.findings_directory / (
            f"{finding.finding_id}.json"
        )

        payload = json.dumps(
            self._serialize(finding),
            indent=2,
            ensure_ascii=False,
            sort_keys=True,
        ).encode("utf-8")

        self._atomic_write(path, payload)

    # ---------------------------------------------------------
    # Validation
    # ---------------------------------------------------------

    @staticmethod
    def _require_text(
        value: str,
        field_name: str,
    ) -> None:

        if not isinstance(value, str) or not value.strip():
            raise FindingError(
                f"{field_name} cannot be empty."
            )

    @staticmethod
    def _normalize_string_tuple(
        values,
        field_name: str,
    ) -> tuple[str, ...]:

        if values is None:
            return ()

        if isinstance(values, str):
            raise FindingError(
                f"{field_name} must be a sequence of strings."
            )

        try:
            normalized = tuple(values)

        except TypeError as exc:
            raise FindingError(
                f"Invalid {field_name}."
            ) from exc

        if any(
            not isinstance(value, str) or not value.strip()
            for value in normalized
        ):
            raise FindingError(
                f"{field_name} must contain non-empty strings."
            )

        return normalized

    def _validate_evidence(
        self,
        evidence_ids: tuple[str, ...],
    ) -> None:

        if len(set(evidence_ids)) != len(evidence_ids):
            raise FindingError(
                "Evidence references must be unique."
            )

        if self.evidence_store is None:
            return

        for evidence_id in evidence_ids:

            if self.evidence_store.get(evidence_id) is None:
                raise FindingError(
                    f"Referenced evidence does not exist: {evidence_id}"
                )

    # ---------------------------------------------------------
    # Creation
    # ---------------------------------------------------------

    def create(
        self,
        title: str,
        description: str,
        target: str,
        category: str,
        evidence_ids: tuple[str, ...] | list[str],
        status: FindingStatus = FindingStatus.OBSERVED,
        severity: FindingSeverity = FindingSeverity.UNASSESSED,
        confidence: FindingConfidence = FindingConfidence.LOW,
        rationale: str = "",
        impact: str = "",
        affected_component: str = "",
        validation_steps: tuple[str, ...] | list[str] = (),
        validation_result: str = "",
        preconditions: tuple[str, ...] | list[str] = (),
        next_actions: tuple[str, ...] | list[str] = (),
        stop_condition: str = "",
        task_id: str | None = None,
        branch_id: str | None = None,
        tags: tuple[str, ...] | list[str] = (),
        metadata: dict[str, Any] | None = None,
    ) -> Finding:

        self._require_text(title, "Title")
        self._require_text(description, "Description")
        self._require_text(target, "Target")
        self._require_text(category, "Category")

        if not isinstance(status, FindingStatus):
            raise FindingError("Invalid finding status.")

        if not isinstance(severity, FindingSeverity):
            raise FindingError("Invalid finding severity.")

        if not isinstance(confidence, FindingConfidence):
            raise FindingError("Invalid finding confidence.")

        if metadata is not None and not isinstance(metadata, dict):
            raise FindingError("Metadata must be a dictionary.")

        evidence_ids = self._normalize_string_tuple(
            evidence_ids,
            "evidence_ids",
        )

        validation_steps = self._normalize_string_tuple(
            validation_steps,
            "validation_steps",
        )

        preconditions = self._normalize_string_tuple(
            preconditions,
            "preconditions",
        )

        next_actions = self._normalize_string_tuple(
            next_actions,
            "next_actions",
        )

        tags = self._normalize_string_tuple(
            tags,
            "tags",
        )

        self._validate_evidence(evidence_ids)

        for field_name, value in (
            ("rationale", rationale),
            ("impact", impact),
            ("affected_component", affected_component),
            ("validation_result", validation_result),
            ("stop_condition", stop_condition),
        ):
            if not isinstance(value, str):
                raise FindingError(
                    f"{field_name} must be a string."
                )

        with self._lock:

            self._sequence += 1
            finding_id = f"FND-{self._sequence:06d}"

            timestamp = datetime.now(
                timezone.utc
            ).isoformat()

            finding = Finding(
                finding_id=finding_id,

                title=title.strip(),
                description=description.strip(),

                target=target.strip(),
                category=category.strip(),

                status=status,
                severity=severity,
                confidence=confidence,

                evidence_ids=evidence_ids,

                created_at=timestamp,
                updated_at=timestamp,

                rationale=rationale,
                impact=impact,
                affected_component=affected_component,

                validation_steps=validation_steps,
                validation_result=validation_result,

                preconditions=preconditions,
                next_actions=next_actions,
                stop_condition=stop_condition,

                task_id=task_id,
                branch_id=branch_id,

                tags=tags,
                metadata=metadata or {},
            )

            try:
                self._persist(finding)

            except Exception as exc:
                self._sequence -= 1

                raise FindingError(
                    f"Unable to persist finding: {exc}"
                ) from exc

            self._findings[finding_id] = finding

            return finding

    # ---------------------------------------------------------
    # Retrieval
    # ---------------------------------------------------------

    def get(self, finding_id: str) -> Finding | None:

        with self._lock:
            return self._findings.get(finding_id)

    def get_all(self) -> tuple[Finding, ...]:

        with self._lock:
            return tuple(
                self._findings[key]
                for key in sorted(self._findings)
            )

    def find(
        self,
        target: str | None = None,
        status: FindingStatus | None = None,
        severity: FindingSeverity | None = None,
        category: str | None = None,
        task_id: str | None = None,
        branch_id: str | None = None,
    ) -> tuple[Finding, ...]:

        with self._lock:

            results = []

            for finding in self._findings.values():

                if target is not None and finding.target != target:
                    continue

                if status is not None and finding.status != status:
                    continue

                if severity is not None and finding.severity != severity:
                    continue

                if category is not None and finding.category != category:
                    continue

                if task_id is not None and finding.task_id != task_id:
                    continue

                if branch_id is not None and finding.branch_id != branch_id:
                    continue

                results.append(finding)

            return tuple(results)

    # ---------------------------------------------------------
    # Updates
    # ---------------------------------------------------------

    def update_status(
        self,
        finding_id: str,
        new_status: FindingStatus,
        validation_result: str | None = None,
    ) -> Finding:

        if not isinstance(new_status, FindingStatus):
            raise FindingError("Invalid finding status.")

        if (
            validation_result is not None
            and not isinstance(validation_result, str)
        ):
            raise FindingError(
                "Validation result must be a string."
            )

        with self._lock:

            current = self._findings.get(finding_id)

            if current is None:
                raise FindingError(
                    f"Finding not found: {finding_id}"
                )

            if new_status == current.status:
                return current

            allowed = self.ALLOWED_TRANSITIONS[current.status]

            if new_status not in allowed:
                raise FindingError(
                    f"Invalid status transition: "
                    f"{current.status.value} -> {new_status.value}"
                )

            updated = Finding(
                **{
                    **asdict(current),
                    "status": new_status,
                    "validation_result": (
                        validation_result
                        if validation_result is not None
                        else current.validation_result
                    ),
                    "updated_at": datetime.now(
                        timezone.utc
                    ).isoformat(),
                }
            )

            try:
                self._persist(updated)

            except Exception as exc:
                raise FindingError(
                    f"Unable to update finding: {exc}"
                ) from exc

            self._findings[finding_id] = updated

            return updated

    # ---------------------------------------------------------
    # Summary
    # ---------------------------------------------------------

    def summary(self) -> dict:

        findings = self.get_all()

        status_counts = {
            status.value: 0
            for status in FindingStatus
        }

        severity_counts = {
            severity.value: 0
            for severity in FindingSeverity
        }

        for finding in findings:
            status_counts[finding.status.value] += 1
            severity_counts[finding.severity.value] += 1

        return {
            "total": len(findings),
            "by_status": status_counts,
            "by_severity": severity_counts,
        }