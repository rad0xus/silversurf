"""
Silversurf - Hosts File Manager

Manages local hostname mappings for authorized assessment environments.

Responsibilities:
- Read and parse the system hosts file.
- Look up existing hostname mappings.
- Detect conflicting mappings.
- Add or remove mappings only after explicit caller authorization.
- Preserve unrelated hosts-file entries.
- Avoid duplicate entries and unsafe shell operations.

This module never modifies DNS configuration.
"""

from __future__ import annotations

import ipaddress
import os
import shutil
import tempfile
import threading

from dataclasses import dataclass
from pathlib import Path


class HostsFileError(Exception):
    """Raised when hosts-file operations fail."""


@dataclass(frozen=True)
class HostsEntry:
    address: str
    hostnames: tuple[str, ...]
    line_number: int
    comment: str | None = None


@dataclass(frozen=True)
class HostsLookup:
    hostname: str
    addresses: tuple[str, ...]
    entries: tuple[HostsEntry, ...]

    @property
    def found(self) -> bool:
        return bool(self.addresses)


@dataclass(frozen=True)
class HostsChange:
    operation: str
    address: str
    hostname: str
    changed: bool
    message: str


class HostsFileManager:
    """
    Safely inspect and optionally modify a hosts file.

    Modifications require authorized=True. The caller must obtain
    explicit user approval before passing this flag.

    Default path:
        Linux: /etc/hosts
        Windows: C:\\Windows\\System32\\drivers\\etc\\hosts

    The manager does not elevate privileges. Permission failures are
    reported to the caller.
    """

    def __init__(
        self,
        hosts_path: str | Path | None = None,
    ) -> None:

        if hosts_path is None:
            hosts_path = self._default_hosts_path()

        self.hosts_path = Path(
            hosts_path
        ).expanduser()

        self._lock = threading.RLock()

    # ---------------------------------------------------------
    # Platform and path handling
    # ---------------------------------------------------------

    @staticmethod
    def _default_hosts_path() -> Path:

        import platform

        if platform.system().lower() == "windows":

            root = os.environ.get(
                "SystemRoot",
                r"C:\Windows",
            )

            return (
                Path(root)
                / "System32"
                / "drivers"
                / "etc"
                / "hosts"
            )

        return Path("/etc/hosts")

    def _validate_file(self) -> Path:

        try:
            resolved = self.hosts_path.resolve(
                strict=True
            )

        except OSError as exc:

            raise HostsFileError(
                f"Hosts file does not exist or cannot be resolved: {exc}"
            ) from exc

        if not resolved.is_file():
            raise HostsFileError(
                "Hosts path is not a regular file."
            )

        if resolved.is_symlink():
            raise HostsFileError(
                "Refusing to operate on a symbolic-link hosts file."
            )

        return resolved

    # ---------------------------------------------------------
    # Input validation
    # ---------------------------------------------------------

    @staticmethod
    def _normalize_address(address: str) -> str:

        if not isinstance(address, str):
            raise HostsFileError(
                "IP address must be a string."
            )

        try:
            return str(
                ipaddress.ip_address(address.strip())
            )

        except ValueError as exc:

            raise HostsFileError(
                f"Invalid IP address: {address}"
            ) from exc

    @staticmethod
    def _normalize_hostname(hostname: str) -> str:

        if not isinstance(hostname, str):
            raise HostsFileError(
                "Hostname must be a string."
            )

        normalized = hostname.strip().rstrip(".").lower()

        if not normalized or len(normalized) > 253:
            raise HostsFileError(
                "Invalid hostname length."
            )

        if any(
            ord(character) < 33
            for character in normalized
        ):
            raise HostsFileError(
                "Hostname contains whitespace or control characters."
            )

        if "/" in normalized or "\\" in normalized:
            raise HostsFileError(
                "Hostname contains invalid path characters."
            )

        labels = normalized.split(".")

        for label in labels:

            if (
                not label
                or len(label) > 63
                or label.startswith("-")
                or label.endswith("-")
                or not all(
                    character.isalnum() or character == "-"
                    for character in label
                )
            ):
                raise HostsFileError(
                    f"Invalid hostname: {hostname}"
                )

        return normalized

    # ---------------------------------------------------------
    # Reading and parsing
    # ---------------------------------------------------------

    def _read_lines(self) -> list[str]:

        path = self._validate_file()

        try:

            with path.open(
                "r",
                encoding="utf-8",
                errors="strict",
                newline="",
            ) as file:
                return file.readlines()

        except (OSError, UnicodeError) as exc:

            raise HostsFileError(
                f"Could not read hosts file: {exc}"
            ) from exc

    @staticmethod
    def _parse_line(
        line: str,
        line_number: int,
    ) -> HostsEntry | None:

        stripped = line.strip()

        if not stripped or stripped.startswith("#"):
            return None

        content, separator, comment = stripped.partition("#")

        fields = content.split()

        if len(fields) < 2:
            return None

        try:
            address = str(
                ipaddress.ip_address(fields[0])
            )

        except ValueError:
            return None

        hostnames = tuple(
            hostname.lower().rstrip(".")
            for hostname in fields[1:]
        )

        return HostsEntry(
            address=address,
            hostnames=hostnames,
            line_number=line_number,
            comment=(
                comment.strip()
                if separator and comment.strip()
                else None
            ),
        )

    def get_entries(self) -> list[HostsEntry]:

        entries = []

        with self._lock:

            lines = self._read_lines()

            for line_number, line in enumerate(
                lines,
                start=1,
            ):

                entry = self._parse_line(
                    line,
                    line_number,
                )

                if entry is not None:
                    entries.append(entry)

        return entries

    # ---------------------------------------------------------
    # Lookup
    # ---------------------------------------------------------

    def lookup(
        self,
        hostname: str,
    ) -> HostsLookup:

        normalized = self._normalize_hostname(
            hostname
        )

        matching_entries = tuple(
            entry
            for entry in self.get_entries()
            if normalized in entry.hostnames
        )

        addresses = tuple(
            dict.fromkeys(
                entry.address
                for entry in matching_entries
            )
        )

        return HostsLookup(
            hostname=normalized,
            addresses=addresses,
            entries=matching_entries,
        )

    def lookup_address(
        self,
        address: str,
    ) -> tuple[HostsEntry, ...]:

        normalized = self._normalize_address(
            address
        )

        return tuple(
            entry
            for entry in self.get_entries()
            if entry.address == normalized
        )

    # ---------------------------------------------------------
    # Atomic file replacement
    # ---------------------------------------------------------

    def _write_lines(
        self,
        lines: list[str],
    ) -> None:

        path = self._validate_file()

        temporary_path = None

        try:

            original_stat = path.stat()

            file_descriptor, temporary_name = tempfile.mkstemp(
                prefix=".silversurf-hosts-",
                suffix=".tmp",
                dir=str(path.parent),
                text=True,
            )

            temporary_path = Path(temporary_name)

            with os.fdopen(
                file_descriptor,
                "w",
                encoding="utf-8",
                newline="",
            ) as temporary_file:

                temporary_file.writelines(lines)
                temporary_file.flush()
                os.fsync(temporary_file.fileno())

            os.chmod(
                temporary_path,
                original_stat.st_mode,
            )

            # Avoid replacing a file that changed after it was read.
            current_stat = path.stat()

            if (
                current_stat.st_ino != original_stat.st_ino
                or current_stat.st_mtime_ns != original_stat.st_mtime_ns
                or current_stat.st_size != original_stat.st_size
            ):
                raise HostsFileError(
                    "Hosts file changed during the operation. "
                    "No changes were applied."
                )

            os.replace(
                temporary_path,
                path,
            )

            temporary_path = None

        except HostsFileError:
            raise

        except OSError as exc:

            raise HostsFileError(
                f"Could not update hosts file: {exc}"
            ) from exc

        finally:

            if temporary_path is not None:

                try:
                    temporary_path.unlink(
                        missing_ok=True
                    )

                except OSError:
                    pass

    # ---------------------------------------------------------
    # Add mapping
    # ---------------------------------------------------------

    def add(
        self,
        address: str,
        hostname: str,
        *,
        authorized: bool = False,
    ) -> HostsChange:
        """
        Add a hostname mapping.

        authorized must be True only after the application has obtained
        explicit approval for this exact modification.
        """

        if authorized is not True:
            raise HostsFileError(
                "Hosts-file modification requires explicit authorization."
            )

        normalized_address = self._normalize_address(
            address
        )

        normalized_hostname = self._normalize_hostname(
            hostname
        )

        with self._lock:

            lines = self._read_lines()

            entries = [
                self._parse_line(line, number)
                for number, line in enumerate(
                    lines,
                    start=1,
                )
            ]

            valid_entries = [
                entry
                for entry in entries
                if entry is not None
            ]

            for entry in valid_entries:

                if (
                    normalized_hostname in entry.hostnames
                    and entry.address == normalized_address
                ):
                    return HostsChange(
                        operation="add",
                        address=normalized_address,
                        hostname=normalized_hostname,
                        changed=False,
                        message="Mapping already exists.",
                    )

            conflicting_addresses = [
                entry.address
                for entry in valid_entries
                if normalized_hostname in entry.hostnames
            ]

            if conflicting_addresses:
                raise HostsFileError(
                    f"Hostname already maps to "
                    f"{', '.join(conflicting_addresses)}. "
                    "Resolve the conflict explicitly before adding "
                    "another mapping."
                )

            if lines and not lines[-1].endswith(("\n", "\r")):
                lines[-1] += "\n"

            lines.append(
                f"{normalized_address}\t{normalized_hostname}\n"
            )

            self._write_lines(lines)

            return HostsChange(
                operation="add",
                address=normalized_address,
                hostname=normalized_hostname,
                changed=True,
                message="Mapping added successfully.",
            )

    # ---------------------------------------------------------
    # Remove mapping
    # ---------------------------------------------------------

    def remove(
        self,
        address: str,
        hostname: str,
        *,
        authorized: bool = False,
    ) -> HostsChange:
        """
        Remove one hostname from one matching address entry.

        Other hostnames on the same line and unrelated comments are
        preserved.
        """

        if authorized is not True:
            raise HostsFileError(
                "Hosts-file modification requires explicit authorization."
            )

        normalized_address = self._normalize_address(
            address
        )

        normalized_hostname = self._normalize_hostname(
            hostname
        )

        with self._lock:

            lines = self._read_lines()

            updated_lines = []
            changed = False

            for line_number, line in enumerate(
                lines,
                start=1,
            ):

                entry = self._parse_line(
                    line,
                    line_number,
                )

                if (
                    entry is None
                    or entry.address != normalized_address
                    or normalized_hostname not in entry.hostnames
                ):
                    updated_lines.append(line)
                    continue

                remaining_hostnames = [
                    item
                    for item in entry.hostnames
                    if item != normalized_hostname
                ]

                comment = (
                    f"  # {entry.comment}"
                    if entry.comment
                    else ""
                )

                if remaining_hostnames:

                    updated_lines.append(
                        f"{entry.address}\t"
                        f"{' '.join(remaining_hostnames)}"
                        f"{comment}\n"
                    )

                else:

                    # Preserve a comment-only line if one existed.
                    if entry.comment:
                        updated_lines.append(
                            f"# {entry.comment}\n"
                        )

                changed = True

            if not changed:

                return HostsChange(
                    operation="remove",
                    address=normalized_address,
                    hostname=normalized_hostname,
                    changed=False,
                    message="Mapping was not found.",
                )

            self._write_lines(updated_lines)

            return HostsChange(
                operation="remove",
                address=normalized_address,
                hostname=normalized_hostname,
                changed=True,
                message="Mapping removed successfully.",
            )