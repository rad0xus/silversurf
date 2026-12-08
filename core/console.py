"""
Silversurf - Console Interface

Centralized terminal output and operator interaction.

Responsibilities:
- Consistent terminal presentation.
- Status, warning, error and informational messages.
- Task and finding summaries.
- Explicit operator confirmations.
- Graceful handling of non-interactive environments.

This module does not execute commands or authorize actions.
"""

from __future__ import annotations

import sys

from enum import Enum
from typing import TextIO


class ConsoleError(RuntimeError):
    """Raised when console interaction fails."""


class MessageLevel(str, Enum):
    INFO = "info"
    SUCCESS = "success"
    WARNING = "warning"
    ERROR = "error"
    DEBUG = "debug"


class Console:
    """Central terminal interface for Silversurf."""

    def __init__(
        self,
        output: TextIO | None = None,
        error_output: TextIO | None = None,
        interactive: bool | None = None,
        color: bool = True,
        debug: bool = False,
    ) -> None:

        self.output = output or sys.stdout
        self.error_output = error_output or sys.stderr

        self.interactive = (
            sys.stdin.isatty()
            if interactive is None
            else interactive
        )

        self.color_enabled = color
        self.debug_enabled = debug

        self._colors = {
            "reset": "\033[0m",
            "red": "\033[31m",
            "green": "\033[32m",
            "yellow": "\033[33m",
            "blue": "\033[34m",
            "cyan": "\033[36m",
            "magenta": "\033[35m",
            "bold": "\033[1m",
            "dim": "\033[2m",
        }

    # ---------------------------------------------------------
    # Low-level output
    # ---------------------------------------------------------

    def _style(
        self,
        text: str,
        color: str | None = None,
        bold: bool = False,
    ) -> str:

        if not self.color_enabled:
            return text

        codes = []

        if bold:
            codes.append(self._colors["bold"])

        if color and color in self._colors:
            codes.append(self._colors[color])

        if not codes:
            return text

        return (
            "".join(codes)
            + text
            + self._colors["reset"]
        )

    def write(
        self,
        message: str,
        end: str = "\n",
        stream: TextIO | None = None,
    ) -> None:

        if not isinstance(message, str):
            message = str(message)

        destination = stream or self.output

        try:
            destination.write(message + end)
            destination.flush()

        except (OSError, ValueError) as exc:
            raise ConsoleError(
                f"Unable to write to terminal: {exc}"
            ) from exc

    def print(
        self,
        message: str = "",
        color: str | None = None,
        bold: bool = False,
        end: str = "\n",
    ) -> None:

        self.write(
            self._style(
                str(message),
                color=color,
                bold=bold,
            ),
            end=end,
        )

    # ---------------------------------------------------------
    # Message levels
    # ---------------------------------------------------------

    def info(self, message: str) -> None:
        self.print(
            f"[INFO] {message}",
            color="cyan",
        )

    def success(self, message: str) -> None:
        self.print(
            f"[SUCCESS] {message}",
            color="green",
        )

    def warning(self, message: str) -> None:
        self.print(
            f"[WARNING] {message}",
            color="yellow",
        )

    def error(self, message: str) -> None:
        self.print(
            f"[ERROR] {message}",
            color="red",
            bold=True,
        )

    def debug(self, message: str) -> None:

        if self.debug_enabled:
            self.print(
                f"[DEBUG] {message}",
                color="dim",
            )

    def status(
        self,
        label: str,
        value: str,
    ) -> None:

        self.print(
            f"{label:<22} : {value}",
            color="cyan",
        )

    # ---------------------------------------------------------
    # Layout
    # ---------------------------------------------------------

    def banner(
        self,
        version: str | None = None,
    ) -> None:

        title = "SILVERSURF"

        if version:
            title += f"  v{version}"

        self.print()
        self.print(
            "=" * 64,
            color="cyan",
        )
        self.print(
            title.center(64),
            color="cyan",
            bold=True,
        )
        self.print(
            "Modular Reconnaissance & Enumeration Framework".center(64),
            color="dim",
        )
        self.print(
            "=" * 64,
            color="cyan",
        )
        self.print()

    def section(self, title: str) -> None:

        self.print()
        self.print(
            f"--- {title} ---",
            color="blue",
            bold=True,
        )

    def separator(self, width: int = 64) -> None:

        if width < 1:
            raise ValueError(
                "Separator width must be positive."
            )

        self.print("-" * width, color="dim")

    # ---------------------------------------------------------
    # Lists and summaries
    # ---------------------------------------------------------

    def bullet(
        self,
        message: str,
        indent: int = 0,
    ) -> None:

        self.print(
            f"{' ' * max(0, indent)}- {message}"
        )

    def key_value(
        self,
        key: str,
        value,
        indent: int = 0,
    ) -> None:

        self.print(
            f"{' ' * max(0, indent)}{key}: {value}"
        )

    def task_summary(self, summary: dict) -> None:

        self.section("TASK QUEUE")

        for key, value in summary.items():
            self.key_value(
                key.replace("_", " ").title(),
                value,
                indent=2,
            )

    def finding_summary(self, summary: dict) -> None:

        self.section("FINDINGS")

        self.key_value(
            "Total",
            summary.get("total", 0),
            indent=2,
        )

        for category in ("by_status", "by_severity"):

            values = summary.get(category, {})

            if not isinstance(values, dict):
                continue

            self.print(
                f"  {category.replace('_', ' ').title()}:"
            )

            for key, value in values.items():
                self.key_value(
                    key.replace("_", " ").title(),
                    value,
                    indent=4,
                )

    # ---------------------------------------------------------
    # Operator interaction
    # ---------------------------------------------------------

    def prompt(
        self,
        message: str,
        default: str | None = None,
    ) -> str:

        if not self.interactive:
            raise ConsoleError(
                "Interactive input is unavailable."
            )

        suffix = (
            f" [{default}]"
            if default is not None
            else ""
        )

        try:
            value = input(
                self._style(
                    f"{message}{suffix}: ",
                    color="cyan",
                    bold=True,
                )
            )

        except (EOFError, KeyboardInterrupt) as exc:
            raise ConsoleError(
                "Operator input was interrupted."
            ) from exc

        value = value.strip()

        if not value and default is not None:
            return default

        return value

    def confirm(
        self,
        message: str,
        default: bool = False,
    ) -> bool:
        """
        Request an explicit yes/no confirmation.

        Only an explicit 'y' or 'yes' approves.
        Non-interactive environments always deny.
        """

        if not self.interactive:
            self.warning(
                "Confirmation denied: terminal is non-interactive."
            )
            return False

        try:
            answer = input(
                self._style(
                    f"{message} [y/N]: ",
                    color="yellow",
                    bold=True,
                )
            ).strip().casefold()

        except (EOFError, KeyboardInterrupt):
            self.warning(
                "Confirmation interrupted; action denied."
            )
            return False

        return answer in {"y", "yes"}

    def choose(
        self,
        message: str,
        options: list[str] | tuple[str, ...],
    ) -> int | None:
        """
        Display numbered choices.

        Returns a zero-based index or None when cancelled.
        """

        if not self.interactive:
            raise ConsoleError(
                "Interactive selection is unavailable."
            )

        if not options:
            raise ConsoleError(
                "No choices were provided."
            )

        if any(
            not isinstance(option, str) or not option.strip()
            for option in options
        ):
            raise ConsoleError(
                "Every choice must be a non-empty string."
            )

        self.section(message)

        for index, option in enumerate(options, start=1):
            self.print(
                f"  {index}. {option}"
            )

        while True:

            try:
                answer = self.prompt(
                    "Select a number, or q to cancel"
                )

            except ConsoleError:
                return None

            if answer.casefold() == "q":
                return None

            if answer.isdigit():

                selection = int(answer)

                if 1 <= selection <= len(options):
                    return selection - 1

            self.warning(
                "Invalid selection. Enter a listed number or q."
            )

    # ---------------------------------------------------------
    # Exceptions
    # ---------------------------------------------------------

    def exception(
        self,
        message: str,
        exc: Exception,
    ) -> None:

        self.error(
            f"{message}: {type(exc).__name__}: {exc}"
        )