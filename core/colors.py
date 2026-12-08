"""
Silversurf - Terminal Colors

Centralized terminal color and formatting utilities.

This module contains no application logic and performs no terminal I/O.
"""

from __future__ import annotations

import os

from enum import Enum


class Color(str, Enum):
    RESET = "\033[0m"
    BLACK = "\033[30m"
    RED = "\033[31m"
    GREEN = "\033[32m"
    YELLOW = "\033[33m"
    BLUE = "\033[34m"
    MAGENTA = "\033[35m"
    CYAN = "\033[36m"
    WHITE = "\033[37m"
    GRAY = "\033[90m"

    BOLD = "\033[1m"
    DIM = "\033[2m"
    UNDERLINE = "\033[4m"


class Colors:
    """Apply ANSI terminal formatting when supported."""

    RESET = Color.RESET.value

    RED = Color.RED.value
    GREEN = Color.GREEN.value
    YELLOW = Color.YELLOW.value
    BLUE = Color.BLUE.value
    MAGENTA = Color.MAGENTA.value
    CYAN = Color.CYAN.value
    WHITE = Color.WHITE.value
    GRAY = Color.GRAY.value

    BOLD = Color.BOLD.value
    DIM = Color.DIM.value
    UNDERLINE = Color.UNDERLINE.value

    def __init__(
        self,
        enabled: bool | None = None,
    ) -> None:

        if enabled is None:
            enabled = self._detect_support()

        self.enabled = bool(enabled)

    @staticmethod
    def _detect_support() -> bool:
        """Determine whether ANSI formatting is appropriate."""

        if os.environ.get("NO_COLOR") is not None:
            return False

        if os.environ.get("TERM", "").casefold() == "dumb":
            return False

        if os.environ.get("CLICOLOR_FORCE"):
            return True

        return (
            hasattr(os, "isatty")
            and os.isatty(1)
        )

    def apply(
        self,
        text: str,
        *styles: Color | str,
    ) -> str:

        value = str(text)

        if not self.enabled or not styles:
            return value

        codes = []

        for style in styles:

            if isinstance(style, Color):
                codes.append(style.value)

            elif isinstance(style, str):
                codes.append(style)

            else:
                raise ValueError(
                    f"Unsupported terminal style: {style!r}"
                )

        return (
            "".join(codes)
            + value
            + self.RESET
        )

    def red(self, text: str) -> str:
        return self.apply(text, Color.RED)

    def green(self, text: str) -> str:
        return self.apply(text, Color.GREEN)

    def yellow(self, text: str) -> str:
        return self.apply(text, Color.YELLOW)

    def blue(self, text: str) -> str:
        return self.apply(text, Color.BLUE)

    def cyan(self, text: str) -> str:
        return self.apply(text, Color.CYAN)

    def magenta(self, text: str) -> str:
        return self.apply(text, Color.MAGENTA)

    def gray(self, text: str) -> str:
        return self.apply(text, Color.GRAY)

    def bold(self, text: str) -> str:
        return self.apply(text, Color.BOLD)

    def dim(self, text: str) -> str:
        return self.apply(text, Color.DIM)

    def underline(self, text: str) -> str:
        return self.apply(text, Color.UNDERLINE)