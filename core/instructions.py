"""
Silversurf - Instruction Management

Loads and presents contextual instructions during an assessment.

Instructions guide the operator through manual investigation,
validation checkpoints and decision branches.

They do not authorize testing or replace explicit consent.
"""

from __future__ import annotations

import re

from dataclasses import dataclass
from enum import Enum
from pathlib import Path


class InstructionError(RuntimeError):
    """Raised when instruction loading or retrieval fails."""


class InstructionCategory(str, Enum):
    DISCLAIMER = "disclaimer"
    STARTUP = "startup"
    SCOPE = "scope"
    GENERAL = "general"
    MANUAL_TESTING = "manual_testing"
    MODULE = "module"
    CHECKPOINT = "checkpoint"


@dataclass(frozen=True)
class Instruction:
    """One loaded instruction document."""

    instruction_id: str
    category: InstructionCategory
    title: str
    content: str
    source_path: Path

    module: str | None = None
    tags: tuple[str, ...] = ()


class InstructionManager:
    """
    Load and retrieve instruction documents.

    Expected directory layout:

        instructions/
            disclaimer.txt
            startup.txt
            scope.txt
            general.txt
            manual_testing.txt
            modules/
                authentication/
                    instructions.txt
                csrf/
                    instructions.txt

    Module instructions are discovered recursively.
    """

    DEFAULT_FILES = {
        "disclaimer.txt": InstructionCategory.DISCLAIMER,
        "startup.txt": InstructionCategory.STARTUP,
        "scope.txt": InstructionCategory.SCOPE,
        "instructions.txt": InstructionCategory.GENERAL,
        "manual_testing.txt": InstructionCategory.MANUAL_TESTING,
    }

    MODULE_INSTRUCTION_FILENAME = "instructions.txt"

    def __init__(
        self,
        instructions_directory: str | Path,
        modules_directory: str | Path | None = None,
        strict: bool = False,
    ) -> None:

        self.instructions_directory = Path(
            instructions_directory
        ).expanduser().resolve()

        if isinstance(modules_directory, bool):
            strict = modules_directory
            modules_directory = None

        if modules_directory is None:
            resolved_modules = self.instructions_directory.parent / "modules"
        else:
            resolved_modules = Path(modules_directory).expanduser()

        if not resolved_modules.is_absolute():
            resolved_modules = Path.cwd() / resolved_modules

        self.modules_directory = resolved_modules.resolve()

        self.strict = strict
        self._instructions: dict[str, Instruction] = {}
        self.warnings: list[str] = []

        if not self.instructions_directory.exists():
            if strict:
                raise InstructionError(
                    "Instructions directory does not exist: "
                    f"{self.instructions_directory}"
                )

            self.warnings.append(
                f"Instructions directory does not exist: "
                f"{self.instructions_directory}"
            )
            return

        if not self.instructions_directory.is_dir():
            raise InstructionError(
                "Instructions path is not a directory."
            )

        self.load()

    # ---------------------------------------------------------
    # Loading
    # ---------------------------------------------------------

    @staticmethod
    def _normalize_id(value: str) -> str:

        normalized = value.casefold().strip()

        normalized = re.sub(
            r"[^a-z0-9_-]+",
            "_",
            normalized,
        )

        return normalized.strip("_")

    @staticmethod
    def _read_file(path: Path) -> str:

        try:
            return path.read_text(
                encoding="utf-8"
            ).strip()

        except (OSError, UnicodeError) as exc:
            raise InstructionError(
                f"Unable to read instruction file {path}: {exc}"
            ) from exc

    def _create_instruction(
        self,
        path: Path,
        category: InstructionCategory,
        module: str | None = None,
    ) -> Instruction:

        content = self._read_file(path)

        if not content:
            raise InstructionError(
                f"Instruction file is empty: {path}"
            )

        if category == InstructionCategory.MODULE:
            instruction_id = self._normalize_id(module or path.parent.name)
        else:
            relative = path.relative_to(self.instructions_directory)
            instruction_id = self._normalize_id(
                str(relative.with_suffix(""))
            )

        title = (
            content.splitlines()[0]
            .lstrip("# ")
            .strip()
        )

        if not title:
            title = path.stem.replace("_", " ").title()

        return Instruction(
            instruction_id=instruction_id,
            category=category,
            title=title,
            content=content,
            source_path=path,
            module=module,
        )

    def load(self) -> tuple[Instruction, ...]:
        """Load or reload all available instruction documents."""

        loaded: dict[str, Instruction] = {}
        self.warnings = []

        for filename, category in self.DEFAULT_FILES.items():

            path = self.instructions_directory / filename

            if not path.is_file():
                message = f"Required instruction file is missing: {filename}"

                if self.strict:
                    raise InstructionError(message)

                self.warnings.append(message)
                continue

            instruction = self._create_instruction(path, category)
            loaded[instruction.instruction_id] = instruction

        if self.modules_directory.exists():

            if not self.modules_directory.is_dir():
                raise InstructionError(
                    "Module instructions path is not a directory."
                )

            modules_directory = self.modules_directory.resolve()

            for path in sorted(
                modules_directory.rglob(self.MODULE_INSTRUCTION_FILENAME)
            ):

                if not path.is_file():
                    continue

                resolved = path.resolve()

                try:
                    module_relative = resolved.parent.relative_to(modules_directory)
                except ValueError as exc:
                    raise InstructionError(
                        "Module instruction resolves outside its directory."
                    ) from exc

                module = module_relative.as_posix().replace("/", "_")

                try:
                    content = self._read_file(resolved)
                except InstructionError:
                    raise

                if not content:
                    if self.strict:
                        raise InstructionError(
                            f"Instruction file is empty: {resolved}"
                        )
                    self.warnings.append(
                        f"Instruction file is empty: {resolved}"
                    )
                    continue

                instruction = self._create_instruction(
                    resolved,
                    InstructionCategory.MODULE,
                    module=module,
                )

                if instruction.instruction_id in loaded:
                    raise InstructionError(
                        "Duplicate instruction identifier: "
                        f"{instruction.instruction_id}"
                    )

                loaded[instruction.instruction_id] = instruction

        elif self.strict:
            raise InstructionError(
                f"Modules directory does not exist: {self.modules_directory}"
            )

        self._instructions = loaded

        return self.get_all()

    # ---------------------------------------------------------
    # Retrieval
    # ---------------------------------------------------------

    def get(
        self,
        instruction_id: str,
    ) -> Instruction | None:

        normalized = self._normalize_id(instruction_id)

        return self._instructions.get(normalized)

    def get_by_category(
        self,
        category: InstructionCategory,
    ) -> tuple[Instruction, ...]:

        if not isinstance(category, InstructionCategory):
            raise InstructionError(
                "Invalid instruction category."
            )

        return tuple(
            instruction
            for instruction in self._instructions.values()
            if instruction.category == category
        )

    def get_module(
        self,
        module: str,
    ) -> Instruction | None:

        normalized = self._normalize_id(module)

        matches = [
            instruction
            for instruction in self._instructions.values()
            if (
                instruction.category == InstructionCategory.MODULE
                and self._normalize_id(instruction.module or "")
                == normalized
            )
        ]

        if len(matches) > 1:
            raise InstructionError(
                f"Ambiguous module instruction name: {module}"
            )

        return matches[0] if matches else None

    def get_all(self) -> tuple[Instruction, ...]:

        return tuple(
            self._instructions[key]
            for key in sorted(self._instructions)
        )

    # ---------------------------------------------------------
    # Presentation
    # ---------------------------------------------------------

    def render(
        self,
        instruction_id: str,
    ) -> str:

        instruction = self.get(instruction_id)

        if instruction is None:
            raise InstructionError(
                f"Instruction not found: {instruction_id}"
            )

        return (
            f"\n{'=' * 72}\n"
            f"{instruction.title}\n"
            f"{'=' * 72}\n\n"
            f"{instruction.content}\n"
            f"\n{'=' * 72}\n"
        )

    def render_module(
        self,
        module: str,
    ) -> str:

        instruction = self.get_module(module)

        if instruction is None:
            raise InstructionError(
                f"No instructions found for module: {module}"
            )

        return self.render(
            instruction.instruction_id
        )

    def summary(self) -> dict:

        category_counts = {
            category.value: 0
            for category in InstructionCategory
        }

        for instruction in self._instructions.values():
            category_counts[instruction.category.value] += 1

        return {
            "directory": str(self.instructions_directory),
            "total": len(self._instructions),
            "by_category": category_counts,
            "instruction_ids": sorted(self._instructions),
        }