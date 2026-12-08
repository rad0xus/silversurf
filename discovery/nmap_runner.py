from __future__ import annotations

import ipaddress
import math
import os
import re
import shutil
import signal
import subprocess
import tempfile
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Optional, Sequence

from core.scope import ScopeManager
from core.task_runner import TaskCancelled


class NmapRunnerError(Exception):
    """Raised when an Nmap scan cannot be prepared or executed."""


class NmapExecutionError(NmapRunnerError):
    """Raised when Nmap exits unsuccessfully."""


class NmapTimeoutError(NmapRunnerError):
    """Raised when an Nmap scan exceeds its timeout."""


class NmapCancelledError(NmapRunnerError):
    """Raised when an Nmap scan is cancelled."""


@dataclass(frozen=True)
class NmapScanRequest:
    target: str
    reason: str
    output_name: str
    extra_args: tuple[str, ...] = ()
    timeout: Optional[float] = None


@dataclass(frozen=True)
class NmapScanResult:
    target: str
    command: tuple[str, ...]
    output_prefix: Path
    xml_path: Path
    normal_path: Path
    grepable_path: Path
    return_code: int
    started_at: float
    finished_at: float
    elapsed_seconds: float
    stdout: str
    stderr: str
    artifacts: tuple[Path, ...]

    @property
    def successful(self) -> bool:
        return self.return_code == 0 and self.xml_path.is_file()

    def summary(self) -> dict:
        return {
            "target": self.target,
            "command": list(self.command),
            "output_prefix": str(self.output_prefix),
            "xml_path": str(self.xml_path),
            "normal_path": str(self.normal_path),
            "grepable_path": str(self.grepable_path),
            "return_code": self.return_code,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "elapsed_seconds": self.elapsed_seconds,
            "artifacts": [str(path) for path in self.artifacts],
            "successful": self.successful,
        }


class NmapRunner:
    """
    Execute controlled Nmap scans and preserve their output artifacts.

    Consent must be obtained by the orchestrator before calling run().
    This runner independently enforces target scope and prevents custom
    arguments from replacing the managed target or output destinations.
    """

    _OUTPUT_ARGUMENTS = {
        "-oN",
        "-oX",
        "-oG",
        "-oA",
        "-oS",
        "--output",
        "--output-filename",
    }

    _TARGET_ARGUMENTS = {
        "-iL",
        "-iR",
        "--exclude",
        "--excludefile",
    }

    _MANAGED_ARGUMENTS = {
        "-oN",
        "-oX",
        "-oG",
        "-oA",
        "-oS",
        "-iL",
        "-iR",
        "--exclude",
        "--excludefile",
        "--resume",
        "--append-output",
        "--datadir",
        "--servicedb",
        "--versiondb",
        "--script",
        "--script-args",
        "--script-args-file",
    }

    def __init__(
        self,
        output_directory: Path | str,
        scope_manager: ScopeManager,
        nmap_binary: str = "nmap",
        default_timeout: float = 1800.0,
        command_prefix: Optional[Sequence[str]] = None,
    ) -> None:
        if not isinstance(scope_manager, ScopeManager):
            raise TypeError("scope_manager must be a ScopeManager")

        if (
            isinstance(default_timeout, bool)
            or not isinstance(default_timeout, (int, float))
            or not math.isfinite(default_timeout)
            or default_timeout <= 0
        ):
            raise ValueError(
                "default_timeout must be a finite positive number"
            )

        if not isinstance(nmap_binary, str) or not nmap_binary.strip():
            raise ValueError("nmap_binary must be a non-empty string")

        self.output_directory = Path(output_directory).expanduser()
        self.scope_manager = scope_manager
        self.nmap_binary = nmap_binary.strip()
        self.default_timeout = float(default_timeout)

        self.command_prefix = tuple(command_prefix or ())

        for argument in self.command_prefix:
            if not isinstance(argument, str) or not argument:
                raise ValueError(
                    "command_prefix must contain non-empty strings"
                )

    @staticmethod
    def _validate_target(target: str) -> str:
        if not isinstance(target, str):
            raise ValueError("Target must be a string")

        target = target.strip()

        if not target:
            raise ValueError("Target cannot be empty")

        if any(ord(character) < 32 for character in target):
            raise ValueError("Target contains control characters")

        if any(character.isspace() for character in target):
            raise ValueError("Target cannot contain whitespace")

        if target.startswith("-"):
            raise ValueError("Target cannot begin with '-'")

        if any(character in target for character in "\\"):
            raise ValueError("Target cannot contain a backslash")

        if "/" in target:
            try:
                ipaddress.ip_network(target, strict=False)
                return target
            except ValueError:
                raise ValueError("Target must be a hostname, IP address, or CIDR network")

        if len(target) > 253:
            raise ValueError("Hostname is too long")

        hostname = target.rstrip(".")

        if not hostname:
            raise ValueError("Invalid hostname")

        try:
            hostname = hostname.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise ValueError("Invalid internationalized hostname") from exc

        labels = hostname.split(".")

        for label in labels:
            if (
                not label
                or len(label) > 63
                or not re.fullmatch(
                    r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?",
                    label,
                )
            ):
                raise ValueError("Invalid hostname")

        return target

    @staticmethod
    def _validate_output_name(output_name: str) -> str:
        if not isinstance(output_name, str):
            raise ValueError("output_name must be a string")

        output_name = output_name.strip()

        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,99}", output_name):
            raise ValueError(
                "output_name must contain only letters, numbers, "
                "underscores, hyphens, and periods"
            )

        if output_name in {".", ".."}:
            raise ValueError("Invalid output name")

        return output_name

    @staticmethod
    def _validate_reason(reason: str) -> str:
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError("A scan reason is required")

        reason = reason.strip()

        if len(reason) > 1000:
            raise ValueError("Scan reason is too long")

        if any(ord(character) < 32 for character in reason):
            raise ValueError("Scan reason contains control characters")

        return reason

    @classmethod
    def _validate_extra_args(
        cls,
        extra_args: Optional[Sequence[str]],
    ) -> tuple[str, ...]:
        if extra_args is None:
            return ()

        if isinstance(extra_args, (str, bytes)):
            raise ValueError(
                "extra_args must be a sequence of individual arguments"
            )

        validated = []

        for argument in extra_args:
            if not isinstance(argument, str) or not argument:
                raise ValueError(
                    "Every custom Nmap argument must be a non-empty string"
                )

            if any(ord(character) < 32 for character in argument):
                raise ValueError(
                    "Custom Nmap arguments cannot contain control characters"
                )

            if argument.startswith("@"):
                raise ValueError(
                    "Nmap response-file arguments are not permitted"
                )

            option = argument.split("=", 1)[0]

            if option in cls._MANAGED_ARGUMENTS:
                raise ValueError(
                    f"Custom argument is managed by Silversurf: {option}"
                )

            if argument in {"--", "-"}:
                raise ValueError(
                    "Custom argument is not permitted: "
                    f"{argument}"
                )

            validated.append(argument)

        return tuple(validated)

    def _resolve_nmap_binary(self) -> str:
        binary = shutil.which(self.nmap_binary)

        if not binary:
            raise NmapRunnerError(
                f"Nmap executable not found: {self.nmap_binary}"
            )

        return binary

    def _prepare_output_directory(self) -> Path:
        try:
            self.output_directory.mkdir(
                parents=True,
                exist_ok=True,
            )

            resolved = self.output_directory.resolve(strict=True)

            if not resolved.is_dir():
                raise NmapRunnerError(
                    "Nmap output path is not a directory"
                )

            return resolved

        except OSError as exc:
            raise NmapRunnerError(
                f"Unable to prepare Nmap output directory: {exc}"
            ) from exc

    def build_command(
        self,
        request: NmapScanRequest,
        output_directory: Optional[Path] = None,
    ) -> tuple[str, ...]:
        target = self._validate_target(request.target)
        output_name = self._validate_output_name(request.output_name)
        reason = self._validate_reason(request.reason)
        extra_args = self._validate_extra_args(request.extra_args)

        if not self.scope_manager.is_in_scope(target):
            raise NmapRunnerError(
                f"Target is outside authorized scope: {target}"
            )

        output_dir = (
            output_directory
            if output_directory is not None
            else self.output_directory
        )

        output_prefix = output_dir / output_name

        command = [
            *self.command_prefix,
            self._resolve_nmap_binary(),
            "--reason",
            *extra_args,
            "-oA",
            str(output_prefix),
            target,
        ]

        if not reason:
            raise NmapRunnerError("A scan reason is required")

        return tuple(command)

    @staticmethod
    def _artifact_paths(output_prefix: Path) -> tuple[Path, Path, Path]:
        return (
            output_prefix.with_suffix(".xml"),
            output_prefix.with_suffix(".nmap"),
            output_prefix.with_suffix(".gnmap"),
        )

    @staticmethod
    def _terminate_process(
        process: subprocess.Popen,
        grace_seconds: float = 3.0,
    ) -> None:
        if process.poll() is not None:
            return

        try:
            if os.name == "posix":
                os.killpg(process.pid, signal.SIGTERM)
            else:
                process.terminate()

            process.wait(timeout=grace_seconds)

        except subprocess.TimeoutExpired:
            try:
                if os.name == "posix":
                    os.killpg(process.pid, signal.SIGKILL)
                else:
                    process.kill()
            except ProcessLookupError:
                pass

            try:
                process.wait(timeout=grace_seconds)
            except subprocess.TimeoutExpired:
                pass

        except ProcessLookupError:
            pass

    def run(
        self,
        request: NmapScanRequest,
        approved: bool = False,
        context=None,
    ) -> NmapScanResult:
        """
        Execute a scan.

        approved=True must only be supplied after the orchestrator has
        obtained explicit consent for this exact target and scan command.
        """
        if approved is not True:
            raise NmapRunnerError(
                "Scan execution requires explicit orchestrator approval"
            )

        if not isinstance(request, NmapScanRequest):
            raise TypeError("request must be an NmapScanRequest")

        target = self._validate_target(request.target)
        output_name = self._validate_output_name(request.output_name)
        reason = self._validate_reason(request.reason)
        extra_args = self._validate_extra_args(request.extra_args)

        if not self.scope_manager.is_in_scope(target):
            raise NmapRunnerError(
                f"Target is outside authorized scope: {target}"
            )

        timeout = (
            request.timeout
            if request.timeout is not None
            else self.default_timeout
        )

        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or not math.isfinite(timeout)
            or timeout <= 0
        ):
            raise ValueError("Scan timeout must be finite and positive")

        timeout = float(timeout)

        if context is not None:
            context.check()
            remaining = context.remaining_seconds

            if remaining is not None:
                timeout = min(timeout, remaining)

            if timeout <= 0:
                raise NmapTimeoutError(
                    "No execution time remains for the Nmap scan"
                )

        output_directory = self._prepare_output_directory()
        output_prefix = output_directory / output_name

        xml_path, normal_path, grepable_path = (
            self._artifact_paths(output_prefix)
        )

        expected_paths = (
            xml_path,
            normal_path,
            grepable_path,
        )

        for path in expected_paths:
            if path.exists():
                raise NmapRunnerError(
                    f"Refusing to overwrite an existing scan artifact: {path}"
                )

        command = self.build_command(
            NmapScanRequest(
                target=target,
                reason=reason,
                output_name=output_name,
                extra_args=extra_args,
                timeout=timeout,
            ),
            output_directory=output_directory,
        )

        started_at = time.time()
        start_clock = time.monotonic()

        process = None
        stdout = ""
        stderr = ""

        try:
            with tempfile.TemporaryFile(mode="w+b") as stdout_file, tempfile.TemporaryFile(mode="w+b") as stderr_file:
                process = subprocess.Popen(
                    command,
                    stdin=subprocess.DEVNULL,
                    stdout=stdout_file,
                    stderr=stderr_file,
                    start_new_session=(os.name == "posix"),
                )

                while process.poll() is None:
                    if context is not None:
                        context.check()

                    elapsed = time.monotonic() - start_clock

                    if elapsed >= timeout:
                        self._terminate_process(process)
                        raise NmapTimeoutError(
                            f"Nmap scan exceeded timeout of {timeout} seconds"
                        )

                    time.sleep(min(0.2, max(0.01, timeout - elapsed)))

                stdout_file.flush()
                stderr_file.flush()
                stdout_file.seek(0)
                stderr_file.seek(0)
                stdout = stdout_file.read(1024 * 1024).decode("utf-8", "replace")
                stderr = stderr_file.read(1024 * 1024).decode("utf-8", "replace")

        except TaskCancelled as exc:
            if process is not None:
                self._terminate_process(process)
            raise NmapCancelledError("Nmap scan was cancelled") from exc

        except NmapTimeoutError:
            raise

        except Exception as exc:
            if process is not None:
                self._terminate_process(process)
            raise NmapRunnerError(f"Unable to execute Nmap: {exc}") from exc

        finished_at = time.time()
        elapsed_seconds = time.monotonic() - start_clock

        return_code = process.returncode

        artifacts = tuple(
            path
            for path in expected_paths
            if path.is_file()
        )

        result = NmapScanResult(
            target=target,
            command=command,
            output_prefix=output_prefix,
            xml_path=xml_path,
            normal_path=normal_path,
            grepable_path=grepable_path,
            return_code=return_code,
            started_at=started_at,
            finished_at=finished_at,
            elapsed_seconds=elapsed_seconds,
            stdout=stdout,
            stderr=stderr,
            artifacts=artifacts,
        )

        if return_code != 0:
            return result

        if not xml_path.is_file():
            raise NmapExecutionError(
                "Nmap exited successfully but did not create its XML artifact"
            )

        return result