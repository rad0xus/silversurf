"""
Silversurf - Scope Management

Responsible for:
- Establishing the initial authorized target.
- Maintaining explicitly authorized scope entries.
- Validating discovered hosts and URLs.
- Preventing implicit scope expansion.

Important:
- The initial target is automatically in scope.
- Discovered hosts are NOT automatically in scope.
- Additional scope must be explicitly authorized.
- DNS resolution is deliberately not performed here.

This module is a safety boundary, not a vulnerability detector.
"""

from __future__ import annotations

import ipaddress
import re

from dataclasses import dataclass
from enum import Enum
from urllib.parse import urlsplit


class ScopeError(ValueError):
    """Raised when a scope entry or target is invalid."""


class ScopeEntryType(Enum):
    IP = "ip"
    NETWORK = "network"
    DOMAIN = "domain"
    WILDCARD_DOMAIN = "wildcard_domain"


@dataclass(frozen=True)
class ScopeEntry:
    """
    Represents one explicitly authorized scope entry.

    value:
        Normalized IP, network or domain.

    entry_type:
        Type of scope entry.

    source:
        Where authorization came from.
        For example: initial_target or user_approved.

    note:
        Optional explanation.
    """

    value: str
    entry_type: ScopeEntryType
    source: str
    note: str = ""


class ScopeManager:
    """
    Central authority for target scope validation.

    Example:

        scope = ScopeManager.from_target("10.10.10.5")

        scope.is_in_scope("10.10.10.5")       # True
        scope.is_in_scope("10.10.10.6")       # False

        scope.add_authorized("10.10.10.0/24")

        scope.is_in_scope("10.10.10.6")       # True

    Wildcard domains must be explicitly authorized:

        scope.add_authorized("*.example.com")

        scope.is_in_scope("app.example.com")  # True
        scope.is_in_scope("example.com")      # False
    """

    def __init__(self) -> None:
        self._entries: list[ScopeEntry] = []

    # ---------------------------------------------------------
    # Initialization
    # ---------------------------------------------------------

    @classmethod
    def from_target(cls, target: str) -> "ScopeManager":
        """
        Create a scope manager using the initial target.

        The initial target is automatically authorized.

        Accepted examples:
            10.10.10.5
            10.10.10.0/24
            example.com
            https://example.com
            http://example.com:8080/login
        """

        if not isinstance(target, str) or not target.strip():
            raise ScopeError("Initial target cannot be empty.")

        manager = cls()

        manager.add_authorized(
            target,
            source="initial_target",
            note="Target supplied at startup.",
        )

        return manager

    # ---------------------------------------------------------
    # Normalization
    # ---------------------------------------------------------

    @staticmethod
    def _normalize_domain(domain: str) -> str:
        """
        Normalize and validate a hostname.

        IDNA encoding is used to normalize internationalized
        domain names.

        This function does not perform DNS resolution.
        """

        domain = domain.strip().rstrip(".").lower()

        if not domain:
            raise ScopeError("Hostname cannot be empty.")

        try:
            domain = domain.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise ScopeError("Invalid internationalized hostname.") from exc

        if len(domain) > 253:
            raise ScopeError("Hostname exceeds maximum length.")

        labels = domain.split(".")

        for label in labels:
            if not label or len(label) > 63:
                raise ScopeError("Invalid hostname label.")

            if not re.fullmatch(
                r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?",
                label,
            ):
                raise ScopeError(f"Invalid hostname label: {label}")

        return domain

    @staticmethod
    def _extract_host(candidate: str) -> str:
        """
        Extract a hostname or IP address from a URL or host input.

        Supports:
            example.com
            example.com:443
            https://example.com/path
            https://example.com:8443/path
            10.10.10.5
            [2001:db8::1]
            https://[2001:db8::1]:8443/

        Returns a normalized hostname or IP string.
        """

        candidate = candidate.strip()

        if not candidate:
            raise ScopeError("Target cannot be empty.")

        # Handle plain IP addresses before URL parsing.
        try:
            return str(ipaddress.ip_address(candidate))
        except ValueError:
            pass

        # Handle bracketed IPv6 addresses with a port.
        if candidate.startswith("["):
            closing_bracket = candidate.find("]")

            if closing_bracket == -1:
                raise ScopeError("Malformed bracketed IPv6 address.")

            address = candidate[1:closing_bracket]

            try:
                return str(ipaddress.ip_address(address))
            except ValueError as exc:
                raise ScopeError("Invalid IPv6 address.") from exc

        # A URL with a scheme can be parsed directly.
        if "://" in candidate:
            parsed = urlsplit(candidate)

        else:
            # Allows host:port and host/path inputs.
            parsed = urlsplit("//" + candidate)

        try:
            parsed.port
        except ValueError as exc:
            raise ScopeError(f"Malformed target port: {exc}") from exc

        if parsed.username is not None or parsed.password is not None:
            raise ScopeError("Credentials are not permitted in scope targets.")

        host = parsed.hostname

        if not host:
            raise ScopeError("Could not extract a hostname from target.")

        # urlsplit removes IPv6 brackets.
        try:
            return str(ipaddress.ip_address(host))
        except ValueError:
            return ScopeManager._normalize_domain(host)

    @staticmethod
    def _parse_entry(value: str) -> ScopeEntry:
        """
        Parse a user-supplied scope entry.

        Supported:
            IP address
            CIDR network
            Exact domain
            Explicit wildcard domain

        Wildcard matching is intentionally limited to
        subdomains, not the apex domain.
        """

        if not isinstance(value, str) or not value.strip():
            raise ScopeError("Scope entry cannot be empty.")

        value = value.strip()

        # CIDR network.
        try:
            network = ipaddress.ip_network(value, strict=False)

            return ScopeEntry(
                value=str(network),
                entry_type=ScopeEntryType.NETWORK,
                source="user_approved",
            )

        except ValueError:
            pass

        # Wildcard domain.
        if value.startswith("*."):
            domain = ScopeManager._normalize_domain(value[2:])

            return ScopeEntry(
                value=domain,
                entry_type=ScopeEntryType.WILDCARD_DOMAIN,
                source="user_approved",
            )

        # Exact IP or domain.
        host = ScopeManager._extract_host(value)

        try:
            ipaddress.ip_address(host)

            return ScopeEntry(
                value=host,
                entry_type=ScopeEntryType.IP,
                source="user_approved",
            )

        except ValueError:
            return ScopeEntry(
                value=host,
                entry_type=ScopeEntryType.DOMAIN,
                source="user_approved",
            )

    # ---------------------------------------------------------
    # Scope modification
    # ---------------------------------------------------------

    def add_authorized(
        self,
        value: str,
        source: str = "user_approved",
        note: str = "",
    ) -> ScopeEntry:
        """
        Add an explicitly authorized scope entry.

        This method should only be called after the user
        explicitly approves the additional target.

        Discovered hosts must never be added automatically.
        """

        entry = self._parse_entry(value)

        # Preserve the actual authorization source.
        entry = ScopeEntry(
            value=entry.value,
            entry_type=entry.entry_type,
            source=source,
            note=note,
        )

        # Avoid duplicate entries.
        if entry in self._entries:
            return entry

        self._entries.append(entry)

        return entry

    def get_entries(self) -> tuple[ScopeEntry, ...]:
        """Return an immutable snapshot of current scope entries."""

        return tuple(self._entries)

    # ---------------------------------------------------------
    # Scope validation
    # ---------------------------------------------------------

    def is_in_scope(self, candidate: str) -> bool:
        """
        Check whether a candidate host or URL is authorized.

        This method only checks the explicitly configured
        scope entries. It does not resolve DNS.

        Returns:
            True  - candidate matches an authorized entry.
            False - candidate is outside authorized scope.
        """

        if not candidate or not candidate.strip():
            return False

        try:
            host = self._extract_host(candidate)
        except ScopeError:
            return False

        # Is the candidate an IP address?
        try:
            candidate_ip = ipaddress.ip_address(host)

        except ValueError:
            candidate_ip = None

        for entry in self._entries:

            # Exact IP match.
            if entry.entry_type == ScopeEntryType.IP:
                if candidate_ip is not None:
                    if candidate_ip == ipaddress.ip_address(entry.value):
                        return True

            # CIDR network match.
            elif entry.entry_type == ScopeEntryType.NETWORK:
                if candidate_ip is not None:
                    network = ipaddress.ip_network(entry.value)

                    if candidate_ip in network:
                        return True

            # Exact domain match.
            elif entry.entry_type == ScopeEntryType.DOMAIN:
                if candidate_ip is None and host == entry.value:
                    return True

            # Explicit wildcard subdomain match.
            elif entry.entry_type == ScopeEntryType.WILDCARD_DOMAIN:
                if candidate_ip is None:
                    if host.endswith("." + entry.value):
                        return True

        return False

    def explain(self, candidate: str) -> str:
        """
        Return a human-readable explanation of a scope decision.

        Useful for CLI output and audit logs.
        """

        if self.is_in_scope(candidate):
            return f"[IN SCOPE] {candidate}"

        return (
            f"[OUT OF SCOPE] {candidate} "
            "has not been explicitly authorized."
        )

    # ---------------------------------------------------------
    # Scope reporting
    # ---------------------------------------------------------

    def summary(self) -> list[dict[str, str]]:
        """
        Return scope entries in a serialization-friendly format.

        Useful for workspace metadata and reports.
        """

        return [
            {
                "value": entry.value,
                "type": entry.entry_type.value,
                "source": entry.source,
                "note": entry.note,
            }
            for entry in self._entries
        ]