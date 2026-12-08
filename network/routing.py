"""
Silversurf - Routing Inspection

Read-only routing diagnostics for Linux assessment environments.

Responsibilities:
- Inspect IPv4 and IPv6 routing tables.
- Resolve the route selected for a specific destination.
- Identify the outgoing interface and preferred source address.
- Detect route changes between observations.
- Help distinguish VPN routing from ordinary network routing.

This module does not modify routes, configure interfaces, or establish
VPN connections.
"""

from __future__ import annotations

import ipaddress
import re
import shutil
import subprocess

from dataclasses import dataclass
from typing import Sequence


class RoutingError(Exception):
    """Raised when routing inspection fails."""


@dataclass(frozen=True)
class RouteDecision:
    destination: str
    gateway: str | None
    interface: str | None
    source: str | None
    preferred_source: str | None
    route_type: str | None
    metric: int | None
    raw_output: str

    @property
    def has_route(self) -> bool:
        return self.route_type not in {
            "unreachable",
            "prohibit",
            "blackhole",
            "throw",
        } and self.interface is not None

    def summary(self) -> dict:
        return {
            "destination": self.destination,
            "gateway": self.gateway,
            "interface": self.interface,
            "source": self.source,
            "preferred_source": self.preferred_source,
            "route_type": self.route_type,
            "metric": self.metric,
            "has_route": self.has_route,
        }


@dataclass(frozen=True)
class RouteSnapshot:
    destination: str
    decision: RouteDecision

    def summary(self) -> dict:
        return {
            "destination": self.destination,
            "decision": self.decision.summary(),
        }


@dataclass(frozen=True)
class RouteChange:
    field: str
    previous: str | int | None
    current: str | int | None


class RoutingInspector:
    """
    Inspects kernel routing decisions without changing network state.

    Uses `ip route get` rather than attempting to infer the selected
    route from interface names or a default route alone.
    """

    def __init__(
        self,
        command_timeout: float = 5.0,
    ) -> None:

        if command_timeout <= 0:
            raise RoutingError(
                "Command timeout must be positive."
            )

        self.command_timeout = float(command_timeout)

        if shutil.which("ip") is None:
            raise RoutingError(
                "The Linux 'ip' command is required."
            )

    # ---------------------------------------------------------
    # Validation
    # ---------------------------------------------------------

    @staticmethod
    def _validate_destination(
        destination: str,
    ) -> str:

        if not isinstance(destination, str):
            raise RoutingError(
                "Destination must be a string."
            )

        destination = destination.strip()

        if not destination:
            raise RoutingError(
                "Destination cannot be empty."
            )

        if any(
            ord(character) < 33
            for character in destination
        ):
            raise RoutingError(
                "Destination contains invalid characters."
            )

        try:
            return str(
                ipaddress.ip_address(destination)
            )

        except ValueError:
            pass

        if len(destination) > 253:
            raise RoutingError(
                "Destination hostname is too long."
            )

        hostname = destination.rstrip(".")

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
                raise RoutingError(
                    "Invalid destination hostname."
                )

        return hostname

    # ---------------------------------------------------------
    # Command execution
    # ---------------------------------------------------------

    def _run(
        self,
        arguments: Sequence[str],
    ) -> subprocess.CompletedProcess:

        command = [
            shutil.which("ip"),
            *arguments,
        ]

        try:

            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=self.command_timeout,
                check=False,
                shell=False,
            )

        except subprocess.TimeoutExpired as exc:

            raise RoutingError(
                "Routing inspection command timed out."
            ) from exc

        except OSError as exc:

            raise RoutingError(
                f"Could not inspect routing table: {exc}"
            ) from exc

        if result.returncode != 0:

            raise RoutingError(
                result.stderr.strip()
                or "Routing inspection failed."
            )

        return result

    # ---------------------------------------------------------
    # Route parsing
    # ---------------------------------------------------------

    @staticmethod
    def _parse_route_output(
        destination: str,
        output: str,
    ) -> RouteDecision:

        fields = output.strip().split()

        if not fields:
            raise RoutingError(
                "The routing command returned empty output."
            )

        gateway = None
        interface = None
        source = None
        preferred_source = None
        route_type = None
        metric = None

        route_types = {
            "unicast",
            "local",
            "broadcast",
            "multicast",
            "unreachable",
            "prohibit",
            "blackhole",
            "throw",
            "anycast",
            "nat",
        }

        index = 0

        if fields[0] in route_types:
            route_type = fields[0]
            index = 1

        while index < len(fields):

            token = fields[index]

            if token == "via" and index + 1 < len(fields):
                gateway = fields[index + 1]
                index += 2
                continue

            if token == "dev" and index + 1 < len(fields):
                interface = fields[index + 1]
                index += 2
                continue

            if token == "src" and index + 1 < len(fields):
                source = fields[index + 1]
                index += 2
                continue

            if token == "prefsrc" and index + 1 < len(fields):
                preferred_source = fields[index + 1]
                index += 2
                continue

            if token == "metric" and index + 1 < len(fields):

                try:
                    metric = int(fields[index + 1])

                except ValueError:
                    metric = None

                index += 2
                continue

            index += 1

        return RouteDecision(
            destination=destination,
            gateway=gateway,
            interface=interface,
            source=source,
            preferred_source=preferred_source,
            route_type=route_type,
            metric=metric,
            raw_output=output.strip(),
        )

    # ---------------------------------------------------------
    # Route lookup
    # ---------------------------------------------------------

    def get_route(
        self,
        destination: str,
    ) -> RouteDecision:

        normalized = self._validate_destination(
            destination
        )

        try:
            address = ipaddress.ip_address(normalized)
            family = "-6" if address.version == 6 else "-4"

        except ValueError:
            # Hostnames are resolved by the operating system's
            # route lookup. The result may depend on DNS and
            # address-selection policy.
            family = "-4"

        result = self._run(
            [
                family,
                "route",
                "get",
                normalized,
            ]
        )

        return self._parse_route_output(
            normalized,
            result.stdout,
        )

    def get_ipv4_route(
        self,
        destination: str,
    ) -> RouteDecision:

        normalized = self._validate_destination(
            destination
        )

        try:
            address = ipaddress.ip_address(normalized)

        except ValueError:
            address = None

        if address is not None and address.version != 4:
            raise RoutingError(
                "An IPv4 address is required."
            )

        result = self._run(
            [
                "-4",
                "route",
                "get",
                normalized,
            ]
        )

        return self._parse_route_output(
            normalized,
            result.stdout,
        )

    def get_ipv6_route(
        self,
        destination: str,
    ) -> RouteDecision:

        normalized = self._validate_destination(
            destination
        )

        try:
            address = ipaddress.ip_address(normalized)

        except ValueError:
            address = None

        if address is not None and address.version != 6:
            raise RoutingError(
                "An IPv6 address is required."
            )

        result = self._run(
            [
                "-6",
                "route",
                "get",
                normalized,
            ]
        )

        return self._parse_route_output(
            normalized,
            result.stdout,
        )

    # ---------------------------------------------------------
    # Route comparison
    # ---------------------------------------------------------

    @staticmethod
    def compare(
        previous: RouteSnapshot,
        current: RouteSnapshot,
    ) -> list[RouteChange]:
        """
        Compare two observations of the same destination.

        A route change is an observation, not proof of VPN
        disconnection or network compromise.
        """

        if previous.destination != current.destination:
            raise RoutingError(
                "Cannot compare snapshots for different destinations."
            )

        fields = (
            "gateway",
            "interface",
            "source",
            "preferred_source",
            "route_type",
            "metric",
        )

        changes = []

        for field_name in fields:

            old_value = getattr(
                previous.decision,
                field_name,
            )

            new_value = getattr(
                current.decision,
                field_name,
            )

            if old_value != new_value:

                changes.append(
                    RouteChange(
                        field=field_name,
                        previous=old_value,
                        current=new_value,
                    )
                )

        return changes

    # ---------------------------------------------------------
    # Snapshot
    # ---------------------------------------------------------

    def snapshot(
        self,
        destination: str,
    ) -> RouteSnapshot:

        decision = self.get_route(destination)

        return RouteSnapshot(
            destination=decision.destination,
            decision=decision,
        )