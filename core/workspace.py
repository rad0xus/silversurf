"""
Silversurf - Workspace Management

Creates and manages isolated per-target workspaces.

Directory layout:

workspaces/
└── target-name/
    ├── nmap/
    ├── evidence/
    ├── findings/
    ├── logs/
    ├── reports/
    └── tmp/

Workspace creation is explicit. Constructing a manager does not
create directories or modify the filesystem.
"""

from __future__ import annotations

import hashlib
import re

from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit


class WorkspaceError(RuntimeError):
    """Raised when workspace operations fail."""


@dataclass(frozen=True)
class WorkspacePaths:
    """Resolved paths belonging to one target workspace."""

    root: Path
    nmap: Path
    evidence: Path
    findings: Path
    logs: Path
    reports: Path
    tmp: Path


class WorkspaceManager:
    """Manages the filesystem workspace for one assessment target."""

    DIRECTORIES = (
        "nmap",
        "evidence",
        "findings",
        "logs",
        "reports",
        "tmp",
    )

    def __init__(
        self,
        workspace_root: str | Path,
        target: str,
    ) -> None:
        if not isinstance(target, str) or not target.strip():
            raise WorkspaceError("Workspace target cannot be empty.")

        self.base_path = Path(workspace_root).expanduser().resolve()
        self.target = target.strip()
        self.workspace_name = self._make_workspace_name(self.target)
        self.root = self.base_path / self.workspace_name

        self.paths = WorkspacePaths(
            root=self.root,
            nmap=self.root / "nmap",
            evidence=self.root / "evidence",
            findings=self.root / "findings",
            logs=self.root / "logs",
            reports=self.root / "reports",
            tmp=self.root / "tmp",
        )

    @staticmethod
    def _make_workspace_name(target: str) -> str:
        """Generate a filesystem-safe, collision-resistant target name."""

        candidate = target.strip()

        if "://" in candidate:
            parsed = urlsplit(candidate)
            candidate = parsed.hostname or candidate

        else:
            candidate = candidate.split("/", 1)[0]

            if candidate.startswith("[") and "]" in candidate:
                candidate = candidate[1:candidate.index("]")]

            elif candidate.count(":") == 1:
                candidate = candidate.rsplit(":", 1)[0]

        safe_name = re.sub(
            r"[^a-zA-Z0-9._-]+",
            "_",
            candidate,
        ).strip("._-")

        if not safe_name:
            safe_name = "target"

        # Hash the original target to distinguish different inputs
        # that normalize to the same filesystem-safe name.
        digest = hashlib.sha256(
            target.strip().encode("utf-8")
        ).hexdigest()[:8]

        return f"{safe_name[:48]}-{digest}"

    def create(self) -> WorkspacePaths:
        """
        Create the workspace directory structure.

        Call this only after the CLI has obtained the user's
        approval to create or use the selected workspace.
        """

        try:
            self.base_path.mkdir(parents=True, exist_ok=True)

            if self.root.exists() and not self.root.is_dir():
                raise WorkspaceError(
                    f"Workspace path exists but is not a directory: {self.root}"
                )

            self.root.mkdir(exist_ok=True)

            for directory in self.DIRECTORIES:
                path = self.root / directory

                if path.exists() and not path.is_dir():
                    raise WorkspaceError(
                        f"Workspace component is not a directory: {path}"
                    )

                path.mkdir(exist_ok=True)

        except OSError as exc:
            raise WorkspaceError(
                f"Could not create workspace at {self.root}: {exc}"
            ) from exc

        return self.paths

    def exists(self) -> bool:
        """Check whether the target workspace already exists."""

        return self.root.is_dir()

    def get_path(self, category: str) -> Path:
        """Return a known workspace directory."""

        if category == "root":
            return self.paths.root

        if category not in self.DIRECTORIES:
            raise WorkspaceError(
                f"Unknown workspace category: {category}"
            )

        return self.root / category

    def get_artifact_path(
        self,
        category: str,
        filename: str,
    ) -> Path:
        """
        Return a path for an artifact inside a workspace category.

        Nested paths and absolute paths are rejected to prevent
        accidental writes outside the selected category.
        """

        if category not in self.DIRECTORIES:
            raise WorkspaceError(
                f"Unknown workspace category: {category}"
            )

        if not isinstance(filename, str) or not filename.strip():
            raise WorkspaceError("Artifact filename cannot be empty.")

        relative = Path(filename)

        if relative.is_absolute() or len(relative.parts) != 1:
            raise WorkspaceError(
                "Artifact filename must be a single filename, not a path."
            )

        if filename in {".", ".."}:
            raise WorkspaceError("Invalid artifact filename.")

        destination = self.root / category / relative

        if destination.parent.resolve() != (
            self.root / category
        ).resolve():
            raise WorkspaceError("Artifact path escapes its workspace.")

        return destination

    def summary(self) -> dict[str, str]:
        """Return workspace paths in a serialization-friendly format."""

        return {
            "target": self.target,
            "workspace": str(self.paths.root),
            "nmap": str(self.paths.nmap),
            "evidence": str(self.paths.evidence),
            "findings": str(self.paths.findings),
            "logs": str(self.paths.logs),
            "reports": str(self.paths.reports),
            "tmp": str(self.paths.tmp),
        }