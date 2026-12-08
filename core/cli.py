"""
Silversurf - Command Line Interface

Defines and parses command-line arguments.

This module handles argument parsing only. Assessment initialization,
scope authorization, consent and task execution belong to main.py
and AssessmentOrchestrator.
"""

from __future__ import annotations

import argparse
import sys

from dataclasses import dataclass
from pathlib import Path
from typing import Sequence


VERSION = "0.1.0"


class CLIError(Exception):
    """Raised when command-line configuration is invalid."""


@dataclass(frozen=True)
class CLIOptions:
    """Normalized command-line options."""

    target: str
    workspace: Path | None
    config: Path | None
    log_level: str
    verify_tls: bool | None
    no_color: bool
    debug: bool
    show_version: bool = False


class SilversurfArgumentParser(argparse.ArgumentParser):
    """Argument parser that reports errors through CLIError."""

    def error(self, message: str) -> None:
        raise CLIError(message)


def build_parser() -> argparse.ArgumentParser:
    """Build the Silversurf command-line argument parser."""

    parser = SilversurfArgumentParser(
        prog="silversurf",
        description=(
            "Silversurf - Modular reconnaissance and "
            "web security assessment framework."
        ),
        epilog=(
            "Only assess systems for which you have explicit "
            "authorization. Discovered hosts are not automatically "
            "included in the authorized scope."
        ),
    )

    parser.add_argument(
        "target",
        nargs="?",
        help=(
            "Initial assessment target: hostname, IP address, "
            "or URL."
        ),
    )

    parser.add_argument(
        "-w",
        "--workspace",
        type=Path,
        default=None,
        help=(
            "Assessment workspace root. Defaults to the "
            "configured workspace directory."
        ),
    )

    parser.add_argument(
        "-c",
        "--config",
        type=Path,
        default=None,
        help="Path to a Silversurf JSON configuration file.",
    )

    parser.add_argument(
        "--log-level",
        choices=[
            "DEBUG",
            "INFO",
            "WARNING",
            "ERROR",
            "CRITICAL",
        ],
        default=None,
        help="Override the configured logging level.",
    )

    tls_group = parser.add_mutually_exclusive_group()

    tls_group.add_argument(
        "--verify-tls",
        dest="verify_tls",
        action="store_true",
        default=None,
        help="Enable TLS certificate verification.",
    )

    tls_group.add_argument(
        "--no-verify-tls",
        dest="verify_tls",
        action="store_false",
        help=(
            "Disable TLS certificate verification. "
            "Use only when necessary in an authorized lab."
        ),
    )

    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI terminal colors.",
    )

    parser.add_argument(
        "--debug",
        action="store_true",
        help="Enable debug-level diagnostic output.",
    )

    parser.add_argument(
        "--version",
        action="store_true",
        help="Display the Silversurf version.",
    )

    return parser


def parse_args(
    argv: Sequence[str] | None = None,
) -> CLIOptions:
    """
    Parse arguments and return normalized CLI options.

    The target is optional only when --version is requested.
    """

    parser = build_parser()

    try:
        namespace = parser.parse_args(argv)

    except CLIError:
        raise

    if namespace.version:

        return CLIOptions(
            target="",
            workspace=None,
            config=None,
            log_level="INFO",
            verify_tls=None,
            no_color=namespace.no_color,
            debug=namespace.debug,
            show_version=True,
        )

    if not namespace.target:
        raise CLIError(
            "An assessment target is required."
        )

    target = namespace.target.strip()

    if not target:
        raise CLIError(
            "Assessment target cannot be empty."
        )

    if any(ord(char) < 32 for char in target):
        raise CLIError(
            "Assessment target contains invalid control characters."
        )

    workspace = (
        namespace.workspace.expanduser()
        if namespace.workspace is not None
        else None
    )

    config = (
        namespace.config.expanduser()
        if namespace.config is not None
        else None
    )

    log_level = (
        namespace.log_level
        or ("DEBUG" if namespace.debug else "INFO")
    )

    return CLIOptions(
        target=target,
        workspace=workspace,
        config=config,
        log_level=log_level,
        verify_tls=namespace.verify_tls,
        no_color=namespace.no_color,
        debug=namespace.debug,
    )


def main_cli(
    argv: Sequence[str] | None = None,
) -> CLIOptions:
    """
    Parse command-line arguments and handle CLI-level errors.

    Assessment execution is intentionally not performed here.
    """

    try:
        return parse_args(argv)

    except CLIError as exc:

        print(
            f"Error: {exc}",
            file=sys.stderr,
        )

        raise SystemExit(2) from exc