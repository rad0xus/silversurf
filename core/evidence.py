"""
Silversurf - Evidence Management

Stores structured, traceable evidence collected during an assessment.

Evidence is kept separate from vulnerability findings:
- Evidence records what was actually observed.
- Findings interpret evidence and describe security impact.

Responsibilities:
- Assign stable evidence identifiers.
- Preserve source, target, timestamp and collection context.
- Store sanitized metadata and content.
- Optionally retain raw artifacts in the workspace.
- Support evidence lookup and export.
- Prevent evidence paths from escaping the workspace.

This module does not execute scans or make vulnerability decisions.
"""

from __future__ import annotations

import hashlib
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


class EvidenceError(RuntimeError):
    """Raised when evidence cannot be stored or retrieved."""


class EvidenceType(str, Enum):
    HTTP_REQUEST = "http_request"
    HTTP_RESPONSE = "http_response"
    HTTP_OBSERVATION = "http_observation"
    COMMAND_OUTPUT = "command_output"
    SCAN_RESULT = "scan_result"
    SCREENSHOT = "screenshot"
    MANUAL_NOTE = "manual_note"
    CONFIGURATION = "configuration"
    OTHER = "other"


class EvidenceSensitivity(str, Enum):
    PUBLIC = "public"
    INTERNAL = "internal"
    SENSITIVE = "sensitive"
    SECRET = "secret"


@dataclass(frozen=True)
class EvidenceRecord:
    """Metadata describing one collected evidence item."""

    evidence_id: str
    evidence_type: EvidenceType

    title: str
    target: str
    source: str

    collected_at: str

    content: str | None
    artifact_path: str | None

    sha256: str | None

    sensitivity: EvidenceSensitivity

    task_id: str | None = None
    branch_id: str | None = None
    notes: str = ""

    metadata: dict[str, Any] = field(default_factory=dict)


class EvidenceStore:
    """
    Store and retrieve assessment evidence.

    Expected workspace layout:

        workspace/
            evidence/
            tmp/

    The evidence directory contains sanitized evidence records.
    Raw artifacts should be stored separately when explicitly enabled.

    Example:

        store = EvidenceStore(
            evidence_directory=workspace.paths.evidence,
            raw_directory=workspace.paths.tmp,
        )

        record = store.add(
            evidence_type=EvidenceType.HTTP_OBSERVATION,
            title="Initial response",
            target="https://example.test",
            source="http_discovery",
            content="HTTP 200 response observed.",
        )
    """

    SENSITIVE_KEY_PATTERN = re.compile(
        r"(?i)"
        r"(password|passwd|secret|token|api[_-]?key|"
        r"authorization|cookie|session|credential|private[_-]?key)"
    )

    SENSITIVE_VALUE_PATTERNS = (
        re.compile(
            r"(?i)(authorization\s*:\s*bearer\s+)[^\s,;]+"
        ),
        re.compile(
            r"(?i)(password|passwd|secret|token|api[_-]?key)"
            r"(\s*[=:]\s*)"
            r"([^\s&;,\"']+)"
        ),
        re.compile(
            r"(?i)(set-cookie\s*:\s*[^=;\s]+)=([^;\r\n]+)"
        ),
    )

    ID_PATTERN = re.compile(r"^EVD-([0-9]{6})$")

    def __init__(
        self,
        evidence_directory: str | Path,
        raw_directory: str | Path | None = None,
        retain_raw: bool = False,
    ) -> None:

        self.evidence_directory = Path(
            evidence_directory
        ).expanduser().resolve()

        self.raw_directory = (
            Path(raw_directory).expanduser().resolve()
            if raw_directory is not None
            else None
        )

        self.retain_raw = retain_raw

        self._records: dict[str, EvidenceRecord] = {}
        self._sequence = 0
        self._lock = RLock()

        self.evidence_directory.mkdir(
            parents=True,
            exist_ok=True,
        )

        if self.retain_raw and self.raw_directory is None:
            raise EvidenceError(
                "Raw retention requires a raw artifact directory."
            )

        if self.retain_raw and self.raw_directory is not None:
            self.raw_directory.mkdir(
                parents=True,
                exist_ok=True,
            )

        self._load_existing_records()

    # ---------------------------------------------------------
    # Serialization and loading
    # ---------------------------------------------------------

    def _load_existing_records(self) -> None:
        """Load previously persisted evidence metadata."""

        for path in sorted(
            self.evidence_directory.glob("EVD-*.json")
        ):

            try:
                with path.open(
                    "r",
                    encoding="utf-8",
                ) as handle:
                    data = json.load(handle)

                record = self._record_from_dict(data)

                if record.evidence_id in self._records:
                    raise EvidenceError(
                        f"Duplicate evidence ID: {record.evidence_id}"
                    )

                self._records[record.evidence_id] = record

                match = self.ID_PATTERN.fullmatch(
                    record.evidence_id
                )

                if match:
                    self._sequence = max(
                        self._sequence,
                        int(match.group(1)),
                    )

            except EvidenceError:
                raise

            except Exception as exc:
                raise EvidenceError(
                    f"Unable to load evidence record {path.name}: {exc}"
                ) from exc

    @staticmethod
    def _record_from_dict(data: dict) -> EvidenceRecord:

        if not isinstance(data, dict):
            raise EvidenceError(
                "Evidence record must contain a JSON object."
            )

        try:
            return EvidenceRecord(
                evidence_id=data["evidence_id"],
                evidence_type=EvidenceType(data["evidence_type"]),
                title=data["title"],
                target=data["target"],
                source=data["source"],
                collected_at=data["collected_at"],
                content=data.get("content"),
                artifact_path=data.get("artifact_path"),
                sha256=data.get("sha256"),
                sensitivity=EvidenceSensitivity(
                    data["sensitivity"]
                ),
                task_id=data.get("task_id"),
                branch_id=data.get("branch_id"),
                notes=data.get("notes", ""),
                metadata=data.get("metadata", {}),
            )

        except (KeyError, TypeError, ValueError) as exc:
            raise EvidenceError(
                f"Invalid evidence record: {exc}"
            ) from exc

    @staticmethod
    def _serialize(record: EvidenceRecord) -> dict:

        data = asdict(record)

        data["evidence_type"] = record.evidence_type.value
        data["sensitivity"] = record.sensitivity.value

        return data

    # ---------------------------------------------------------
    # Sanitization
    # ---------------------------------------------------------

    @classmethod
    def _sanitize_text(cls, value: str) -> str:

        sanitized = value

        for pattern in cls.SENSITIVE_VALUE_PATTERNS:
            sanitized = pattern.sub(
                lambda match: (
                    match.group(1)
                    + (
                        match.group(2)
                        if match.lastindex and match.lastindex >= 2
                        else ""
                    )
                    + "<REDACTED>"
                ),
                sanitized,
            )

        return sanitized

    @classmethod
    def _sanitize_metadata(
        cls,
        metadata: Any,
    ) -> Any:
        """
        Recursively sanitize metadata.

        Values under sensitive-looking keys are redacted entirely.
        """

        if isinstance(metadata, dict):
            sanitized = {}

            for key, value in metadata.items():

                if not isinstance(key, str):
                    key = str(key)

                if cls.SENSITIVE_KEY_PATTERN.search(key):
                    sanitized[key] = "<REDACTED>"
                else:
                    sanitized[key] = cls._sanitize_metadata(value)

            return sanitized

        if isinstance(metadata, list):
            return [
                cls._sanitize_metadata(item)
                for item in metadata
            ]

        if isinstance(metadata, tuple):
            return [
                cls._sanitize_metadata(item)
                for item in metadata
            ]

        if isinstance(metadata, str):
            return cls._sanitize_text(metadata)

        if metadata is None or isinstance(
            metadata,
            (bool, int, float),
        ):
            return metadata

        return str(metadata)

    # ---------------------------------------------------------
    # Identifiers and paths
    # ---------------------------------------------------------

    def _next_id(self) -> str:

        self._sequence += 1

        return f"EVD-{self._sequence:06d}"

    @staticmethod
    def _sha256(content: bytes) -> str:

        return hashlib.sha256(content).hexdigest()

    def _validate_artifact_name(self, filename: str) -> str:

        if not isinstance(filename, str) or not filename.strip():
            raise EvidenceError(
                "Artifact filename cannot be empty."
            )

        if filename in {".", ".."}:
            raise EvidenceError(
                "Invalid artifact filename."
            )

        if Path(filename).name != filename:
            raise EvidenceError(
                "Artifact filename must not contain directory components."
            )

        if "/" in filename or "\\" in filename:
            raise EvidenceError(
                "Artifact filename must not contain path separators."
            )

        return filename

    def _artifact_path(self, filename: str) -> Path:

        if self.raw_directory is None:
            raise EvidenceError(
                "Raw artifact directory is not configured."
            )

        filename = self._validate_artifact_name(filename)

        path = self.raw_directory / filename

        if path.parent.resolve() != self.raw_directory:
            raise EvidenceError(
                "Artifact path escapes the configured directory."
            )

        return path

    # ---------------------------------------------------------
    # Atomic persistence
    # ---------------------------------------------------------

    @staticmethod
    def _atomic_write(path: Path, content: bytes) -> None:
        """Write a file atomically within its destination directory."""

        temporary_path = None

        try:
            descriptor, temporary_name = tempfile.mkstemp(
                prefix=".silversurf-",
                suffix=".tmp",
                dir=path.parent,
            )

            temporary_path = Path(temporary_name)

            with os.fdopen(descriptor, "wb") as handle:
                handle.write(content)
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

    def _persist_record(self, record: EvidenceRecord) -> None:

        filename = f"{record.evidence_id}.json"

        path = self.evidence_directory / filename

        serialized = json.dumps(
            self._serialize(record),
            indent=2,
            ensure_ascii=False,
            sort_keys=True,
        ).encode("utf-8")

        self._atomic_write(path, serialized)

    # ---------------------------------------------------------
    # Evidence creation
    # ---------------------------------------------------------

    def add(
        self,
        evidence_type: EvidenceType,
        title: str,
        target: str,
        source: str,
        content: str | bytes | None = None,
        artifact: bytes | None = None,
        artifact_filename: str | None = None,
        sensitivity: EvidenceSensitivity = EvidenceSensitivity.INTERNAL,
        task_id: str | None = None,
        branch_id: str | None = None,
        notes: str = "",
        metadata: dict[str, Any] | None = None,
    ) -> EvidenceRecord:
        """
        Create and persist an evidence record.

        `content` is stored as sanitized text.

        `artifact` is written only when raw retention is enabled.
        Raw artifacts are not automatically sanitized.

        Do not pass secrets or credentials as raw artifacts unless
        their retention is explicitly authorized.
        """

        if not isinstance(evidence_type, EvidenceType):
            raise EvidenceError(
                "Invalid evidence type."
            )

        if not isinstance(sensitivity, EvidenceSensitivity):
            raise EvidenceError(
                "Invalid evidence sensitivity."
            )

        for field_name, value in (
            ("title", title),
            ("target", target),
            ("source", source),
        ):
            if not isinstance(value, str) or not value.strip():
                raise EvidenceError(
                    f"{field_name} cannot be empty."
                )

        if content is not None and not isinstance(
            content,
            (str, bytes),
        ):
            raise EvidenceError(
                "Evidence content must be text, bytes or None."
            )

        if artifact is not None and not isinstance(artifact, bytes):
            raise EvidenceError(
                "Artifact must be bytes."
            )

        if artifact_filename is not None and artifact is None:
            raise EvidenceError(
                "An artifact filename requires an artifact."
            )

        if artifact is not None and not self.retain_raw:
            raise EvidenceError(
                "Raw artifact retention is disabled."
            )

        if metadata is not None and not isinstance(metadata, dict):
            raise EvidenceError(
                "Metadata must be a dictionary."
            )

        if not isinstance(notes, str):
            raise EvidenceError(
                "Notes must be a string."
            )

        raw_bytes = (
            content.encode("utf-8", errors="replace")
            if isinstance(content, str)
            else content
        )

        sanitized_content = None

        if raw_bytes is not None:
            sanitized_content = self._sanitize_text(
                raw_bytes.decode(
                    "utf-8",
                    errors="replace",
                )
            )

        sanitized_metadata = self._sanitize_metadata(
            metadata or {}
        )

        sanitized_notes = self._sanitize_text(notes)

        with self._lock:

            evidence_id = self._next_id()

            artifact_path = None
            artifact_hash = None

            if artifact is not None:

                filename = artifact_filename or (
                    f"{evidence_id}.bin"
                )

                path = self._artifact_path(filename)

                if path.exists():
                    raise EvidenceError(
                        f"Artifact already exists: {filename}"
                    )

                artifact_hash = self._sha256(artifact)

                self._atomic_write(path, artifact)

                artifact_path = str(path)

            content_hash = (
                self._sha256(
                    sanitized_content.encode("utf-8")
                )
                if sanitized_content is not None
                else None
            )

            record = EvidenceRecord(
                evidence_id=evidence_id,
                evidence_type=evidence_type,

                title=self._sanitize_text(title),
                target=self._sanitize_text(target),
                source=self._sanitize_text(source),

                collected_at=datetime.now(
                    timezone.utc
                ).isoformat(),

                content=sanitized_content,
                artifact_path=artifact_path,

                sha256=artifact_hash or content_hash,

                sensitivity=sensitivity,

                task_id=task_id,
                branch_id=branch_id,

                notes=sanitized_notes,
                metadata=sanitized_metadata,
            )

            try:
                self._persist_record(record)

            except Exception as exc:

                if artifact_path is not None:
                    try:
                        Path(artifact_path).unlink(missing_ok=True)
                    except OSError:
                        pass

                self._sequence -= 1

                raise EvidenceError(
                    f"Unable to persist evidence: {exc}"
                ) from exc

            self._records[evidence_id] = record

            return record

    # ---------------------------------------------------------
    # Retrieval
    # ---------------------------------------------------------

    def get(self, evidence_id: str) -> EvidenceRecord | None:

        with self._lock:
            return self._records.get(evidence_id)

    def get_all(self) -> tuple[EvidenceRecord, ...]:

        with self._lock:
            return tuple(
                self._records[key]
                for key in sorted(self._records)
            )

    def find(
        self,
        target: str | None = None,
        evidence_type: EvidenceType | None = None,
        task_id: str | None = None,
        branch_id: str | None = None,
    ) -> tuple[EvidenceRecord, ...]:

        with self._lock:

            records = self._records.values()

            results = []

            for record in records:

                if target is not None and record.target != target:
                    continue

                if (
                    evidence_type is not None
                    and record.evidence_type != evidence_type
                ):
                    continue

                if task_id is not None and record.task_id != task_id:
                    continue

                if (
                    branch_id is not None
                    and record.branch_id != branch_id
                ):
                    continue

                results.append(record)

            return tuple(results)

    # ---------------------------------------------------------
    # Export
    # ---------------------------------------------------------

    def export_json(
        self,
        destination: str | Path,
    ) -> Path:
        """Export all evidence metadata to a JSON file."""

        destination = Path(destination).expanduser().resolve()

        payload = [
            self._serialize(record)
            for record in self.get_all()
        ]

        serialized = json.dumps(
            payload,
            indent=2,
            ensure_ascii=False,
            sort_keys=True,
        ).encode("utf-8")

        destination.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        try:
            self._atomic_write(
                destination,
                serialized,
            )

        except Exception as exc:
            raise EvidenceError(
                f"Unable to export evidence: {exc}"
            ) from exc

        return destination

    # ---------------------------------------------------------
    # Summary
    # ---------------------------------------------------------

    def summary(self) -> dict:

        records = self.get_all()

        type_counts = {
            evidence_type.value: 0
            for evidence_type in EvidenceType
        }

        sensitivity_counts = {
            sensitivity.value: 0
            for sensitivity in EvidenceSensitivity
        }

        for record in records:
            type_counts[record.evidence_type.value] += 1
            sensitivity_counts[record.sensitivity.value] += 1

        return {
            "total": len(records),
            "by_type": type_counts,
            "by_sensitivity": sensitivity_counts,
            "raw_retention_enabled": self.retain_raw,
        }