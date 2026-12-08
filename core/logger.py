"""
Silversurf - Logging System

Provides centralized application logging with:
- Console and file handlers.
- Structured assessment context.
- Consistent timestamps and severity levels.
- Secret redaction.
- Per-workspace log files.
- No duplicate handlers when initialized repeatedly.

Never log raw credentials, session tokens or private keys.
"""

from __future__ import annotations

import logging
import re
import threading

from pathlib import Path
from typing import Any


class SensitiveDataFilter(logging.Filter):
    """Redact common secret patterns before log records are emitted."""

    PATTERNS = (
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
        re.compile(
            r"(?i)(-----BEGIN [A-Z ]*PRIVATE KEY-----)"
            r".*?"
            r"(-----END [A-Z ]*PRIVATE KEY-----)"
        ),
    )

    def filter(self, record: logging.LogRecord) -> bool:

        try:
            message = record.getMessage()

            for pattern in self.PATTERNS:

                if pattern.groups == 2:
                    message = pattern.sub(
                        r"\1<REDACTED>",
                        message,
                    )

                elif pattern.groups == 3:
                    message = pattern.sub(
                        r"\1\2<REDACTED>",
                        message,
                    )

                else:
                    message = pattern.sub(
                        r"\1<REDACTED>\2",
                        message,
                    )

            record.msg = message
            record.args = ()

        except Exception:
            record.msg = "<LOG MESSAGE REDACTED>"
            record.args = ()

        return True


class SilversurfLogger:
    """
    Central logger manager.

    Example:

        logger_manager = SilversurfLogger(
            log_directory=workspace.paths.logs,
            level="INFO",
        )

        logger = logger_manager.get_logger("orchestrator")

        logger.info("Assessment initialized.")
    """

    FORMAT = (
        "%(asctime)s | "
        "%(levelname)-8s | "
        "%(name)s | "
        "%(message)s"
    )

    DATE_FORMAT = "%Y-%m-%d %H:%M:%S"

    VALID_LEVELS = {
        "DEBUG",
        "INFO",
        "WARNING",
        "ERROR",
        "CRITICAL",
    }

    def __init__(
        self,
        log_directory: str | Path | None = None,
        level: str = "INFO",
        console: bool = True,
        filename: str = "silversurf.log",
    ) -> None:

        self.log_directory = (
            Path(log_directory).expanduser().resolve()
            if log_directory is not None
            else None
        )

        self.level = self._validate_level(level)
        self.console_enabled = console

        if (
            not isinstance(filename, str)
            or not filename.strip()
            or Path(filename).name != filename
            or "/" in filename
            or "\\" in filename
        ):
            raise ValueError(
                "Log filename must be a simple filename."
            )

        self.filename = filename

        self._loggers: dict[str, logging.Logger] = {}
        self._lock = threading.RLock()

        self._filter = SensitiveDataFilter()

        if self.log_directory is not None:
            self.log_directory.mkdir(
                parents=True,
                exist_ok=True,
            )

    # ---------------------------------------------------------
    # Validation
    # ---------------------------------------------------------

    @classmethod
    def _validate_level(cls, level: str) -> int:

        if not isinstance(level, str):
            raise ValueError(
                "Logging level must be a string."
            )

        normalized = level.upper().strip()

        if normalized not in cls.VALID_LEVELS:
            raise ValueError(
                f"Unsupported logging level: {level}"
            )

        return getattr(logging, normalized)

    # ---------------------------------------------------------
    # Handler creation
    # ---------------------------------------------------------

    def _create_formatter(self) -> logging.Formatter:

        return logging.Formatter(
            fmt=self.FORMAT,
            datefmt=self.DATE_FORMAT,
        )

    def _create_handlers(
        self,
        logger_name: str,
    ) -> list[logging.Handler]:

        handlers: list[logging.Handler] = []

        formatter = self._create_formatter()

        if self.console_enabled:

            console_handler = logging.StreamHandler()

            console_handler.setFormatter(formatter)
            console_handler.addFilter(self._filter)

            handlers.append(console_handler)

        if self.log_directory is not None:

            log_path = (
                self.log_directory / self.filename
            )

            file_handler = logging.FileHandler(
                log_path,
                encoding="utf-8",
            )

            file_handler.setFormatter(formatter)
            file_handler.addFilter(self._filter)

            handlers.append(file_handler)

        return handlers

    # ---------------------------------------------------------
    # Logger access
    # ---------------------------------------------------------

    def get_logger(
        self,
        name: str = "silversurf",
    ) -> logging.Logger:

        if not isinstance(name, str) or not name.strip():
            raise ValueError(
                "Logger name cannot be empty."
            )

        normalized_name = name.strip()

        with self._lock:

            if normalized_name in self._loggers:
                return self._loggers[normalized_name]

            logger_name = (
                normalized_name
                if normalized_name.startswith("silversurf")
                else f"silversurf.{normalized_name}"
            )

            logger = logging.getLogger(logger_name)

            logger.setLevel(self.level)

            # Prevent duplicate output through root handlers.
            logger.propagate = False

            for handler in list(logger.handlers):
                logger.removeHandler(handler)
                handler.close()

            for handler in self._create_handlers(logger_name):
                handler.setLevel(self.level)
                logger.addHandler(handler)

            self._loggers[normalized_name] = logger

            return logger

    # ---------------------------------------------------------
    # Context updates
    # ---------------------------------------------------------

    def set_level(self, level: str) -> None:

        validated = self._validate_level(level)

        with self._lock:

            self.level = validated

            for logger in self._loggers.values():

                logger.setLevel(validated)

                for handler in logger.handlers:
                    handler.setLevel(validated)

    # ---------------------------------------------------------
    # Shutdown
    # ---------------------------------------------------------

    def close(self) -> None:
        """Flush and close all managed handlers."""

        with self._lock:

            for logger in self._loggers.values():

                for handler in list(logger.handlers):

                    try:
                        handler.flush()
                        handler.close()

                    finally:
                        logger.removeHandler(handler)

            self._loggers.clear()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.close()