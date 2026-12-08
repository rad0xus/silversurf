"""
Silversurf - Network Connectivity and VPN Preflight

Read-only network diagnostics for authorized assessments.

Responsibilities:
- Discover network interfaces.
- Inspect routing information.
- Identify likely VPN interfaces without assuming tun0.
- Check reachability with a bounded ping.
- Distinguish routing availability from ICMP reachability.

This module never establishes, disconnects, or modifies VPN connections.
It does not automatically conclude that a failed ping means the VPN
is disconnected.
"""

from __future__ import annotations

import ipaddress
import platform
import re
import shutil
import subprocess

from dataclasses import dataclass, field
from typing import Sequence


class ConnectivityError(Exception):
    """Raised when network diagnostics cannot be completed."""


@dataclass(frozen=True)
class NetworkInterface:
    name: str
    state: str
    addresses: tuple[str, ...] = ()
    mac_address: str | None = None
    likely_vpn: bool = False


@dataclass(frozen=True)
class Route:
    destination: str
    gateway: str | None
    interface: str | None
    source: str | None = None
    metric: int | None = None
    default: bool = False


@dataclass(frozen=True)
class PingResult:
    target: str
    attempted: bool
    reachable: bool
    packets_sent: int
    packets_received: int
    packet_loss_percent: float | None
    output: str = ""
    error: str | None = None


@dataclass
class ConnectivityReport:
    platform: str
    interfaces: list[NetworkInterface] = field(
        default_factory=list
    )
    routes: list[Route] = field(default_factory=list)
    default_route_available: bool = False
    likely_vpn_interfaces: list[str] = field(
        default_factory=list
    )
    ping_result: PingResult | None = None
    warnings: list[str] = field(default_factory=list)

    @property
    def vpn_interface_available(self) -> bool:
        return bool(self.likely_vpn_interfaces)

    @property
    def routing_available(self) -> bool:
        return self.default_route_available

    def summary(self) -> dict:
        return {
            "platform": self.platform,
            "interface_count": len(self.interfaces),
            "interfaces": [
                {
                    "name": item.name,
                    "state": item.state,
                    "addresses": list(item.addresses),
                    "likely_vpn": item.likely_vpn,
                }
                for item in self.interfaces
            ],
            "default_route_available": (
                self.default_route_available
            ),
            "likely_vpn_interfaces": list(
                self.likely_vpn_interfaces
            ),
            "ping": (
                {
                    "target": self.ping_result.target,
                    "attempted": self.ping_result.attempted,
                    "reachable": self.ping_result.reachable,
                    "packets_sent": self.ping_result.packets_sent,
                    "packets_received": (
                        self.ping_result.packets_received
                    ),
                    "packet_loss_percent": (
                        self.ping_result.packet_loss_percent
                    ),
                    "error": self.ping_result.error,
                }
                if self.ping_result
                else None
            ),
            "warnings": list(self.warnings),
        }


class ConnectivityManager:
    """
    Performs bounded, read-only network preflight checks.

    Linux is the primary supported assessment platform.

    Commands are executed with argument lists, never through a shell.
    """

    VPN_INTERFACE_PATTERNS = (
        re.compile(r"^tun\d*$", re.IGNORECASE),
        re.compile(r"^tap\d*$", re.IGNORECASE),
        re.compile(r"^wg\d*$", re.IGNORECASE),
        re.compile(r"^tailscale\d*$", re.IGNORECASE),
        re.compile(r"^zt[a-z0-9]+$", re.IGNORECASE),
        re.compile(r"^vpn\d*$", re.IGNORECASE),
        re.compile(r"^ppp\d*$", re.IGNORECASE),
    )

    def __init__(
        self,
        command_timeout: float = 5.0,
        ping_count: int = 3,
        ping_timeout_seconds: int = 4,
    ) -> None:

        if command_timeout <= 0:
            raise ConnectivityError(
                "Command timeout must be positive."
            )

        if not 1 <= ping_count <= 5:
            raise ConnectivityError(
                "Ping count must be between 1 and 5."
            )

        if not 1 <= ping_timeout_seconds <= 10:
            raise ConnectivityError(
                "Ping timeout must be between 1 and 10 seconds."
            )

        self.command_timeout = float(command_timeout)
        self.ping_count = ping_count
        self.ping_timeout_seconds = ping_timeout_seconds

        self.system = platform.system().lower()

    # ---------------------------------------------------------
    # Command execution
    # ---------------------------------------------------------

    def _run_command(
        self,
        argv: Sequence[str],
        timeout: float | None = None,
    ) -> subprocess.CompletedProcess:

        if not argv:
            raise ConnectivityError(
                "Cannot execute an empty command."
            )

        executable = shutil.which(argv[0])

        if executable is None:
            raise ConnectivityError(
                f"Required command not found: {argv[0]}"
            )

        command = [executable, *argv[1:]]

        try:

            return subprocess.run(
                command,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=(
                    timeout
                    if timeout is not None
                    else self.command_timeout
                ),
                check=False,
                shell=False,
            )

        except subprocess.TimeoutExpired as exc:

            raise ConnectivityError(
                f"Command timed out: {argv[0]}"
            ) from exc

        except OSError as exc:

            raise ConnectivityError(
                f"Could not execute {argv[0]}: {exc}"
            ) from exc

    # ---------------------------------------------------------
    # Interface discovery
    # ---------------------------------------------------------

    @classmethod
    def _is_likely_vpn_interface(
        cls,
        interface_name: str,
    ) -> bool:

        return any(
            pattern.match(interface_name)
            for pattern in cls.VPN_INTERFACE_PATTERNS
        )

    @staticmethod
    def _parse_interface_addresses(
        output: str,
    ) -> dict[str, list[str]]:

        addresses: dict[str, list[str]] = {}

        current_interface = None

        for line in output.splitlines():

            if not line.strip():
                continue

            match = re.match(
                r"^\d+:\s+([^:@]+)(?:@[^:]+)?:",
                line,
            )

            if match:
                current_interface = match.group(1)
                addresses.setdefault(
                    current_interface,
                    [],
                )
                continue

            if current_interface is None:
                continue

            address_match = re.search(
                r"\binet6?\s+([0-9a-fA-F:.]+)/\d+",
                line,
            )

            if address_match:

                address = address_match.group(1)

                try:
                    normalized = str(
                        ipaddress.ip_address(address)
                    )

                except ValueError:
                    continue

                if normalized not in addresses[current_interface]:
                    addresses[current_interface].append(
                        normalized
                    )

        return addresses

    def discover_interfaces(
        self,
    ) -> list[NetworkInterface]:

        if self.system != "linux":
            raise ConnectivityError(
                "Interface discovery currently supports Linux only."
            )

        result = self._run_command(
            ["ip", "-brief", "address", "show"]
        )

        if result.returncode != 0:
            raise ConnectivityError(
                f"Interface discovery failed: "
                f"{result.stderr.strip()}"
            )

        interfaces = []

        for line in result.stdout.splitlines():

            fields = line.split()

            if len(fields) < 2:
                continue

            name = fields[0].split("@", 1)[0]
            state = fields[1].upper()

            addresses = []

            for field in fields[2:]:

                if "/" not in field:
                    continue

                try:
                    address = str(
                        ipaddress.ip_interface(field).ip
                    )

                except ValueError:
                    continue

                addresses.append(address)

            interfaces.append(
                NetworkInterface(
                    name=name,
                    state=state,
                    addresses=tuple(addresses),
                    likely_vpn=(
                        self._is_likely_vpn_interface(name)
                    ),
                )
            )

        return interfaces

    # ---------------------------------------------------------
    # Routing discovery
    # ---------------------------------------------------------

    @staticmethod
    def _parse_route_line(
        line: str,
    ) -> Route | None:

        fields = line.split()

        if not fields:
            return None

        destination = fields[0]

        gateway = None
        interface = None
        source = None
        metric = None

        try:

            if destination != "default":
                ipaddress.ip_network(
                    destination,
                    strict=False,
                )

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

                if token == "metric" and index + 1 < len(fields):

                    try:
                        metric = int(fields[index + 1])

                    except ValueError:
                        metric = None

                    index += 2
                    continue

                index += 1

        except ValueError:
            return None

        return Route(
            destination=destination,
            gateway=gateway,
            interface=interface,
            source=source,
            metric=metric,
            default=(destination == "default"),
        )

    def discover_routes(self) -> list[Route]:

        if self.system != "linux":
            raise ConnectivityError(
                "Route discovery currently supports Linux only."
            )

        result = self._run_command(
            ["ip", "-4", "route", "show", "table", "main"]
        )

        if result.returncode != 0:
            raise ConnectivityError(
                f"Route discovery failed: "
                f"{result.stderr.strip()}"
            )

        routes = []

        for line in result.stdout.splitlines():

            route = self._parse_route_line(line)

            if route is not None:
                routes.append(route)

        return routes

    # ---------------------------------------------------------
    # Ping preflight
    # ---------------------------------------------------------

    @staticmethod
    def _validate_ping_target(target: str) -> str:

        if not isinstance(target, str) or not target.strip():
            raise ConnectivityError(
                "Ping target cannot be empty."
            )

        normalized = target.strip()

        if any(
            ord(character) < 33
            for character in normalized
        ):
            raise ConnectivityError(
                "Ping target contains invalid characters."
            )

        try:
            return str(
                ipaddress.ip_address(normalized)
            )

        except ValueError:
            pass

        if len(normalized) > 253:
            raise ConnectivityError(
                "Ping hostname is too long."
            )

        hostname = normalized.rstrip(".")

        if not hostname:
            raise ConnectivityError(
                "Invalid ping hostname."
            )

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
                raise ConnectivityError(
                    "Invalid ping hostname."
                )

        return hostname

    def ping(
        self,
        target: str,
    ) -> PingResult:

        normalized_target = self._validate_ping_target(
            target
        )

        if self.system != "linux":
            raise ConnectivityError(
                "Ping preflight currently supports Linux only."
            )

        ping_binary = shutil.which("ping")

        if ping_binary is None:
            raise ConnectivityError(
                "Required command not found: ping"
            )

        argv = [
            ping_binary,
            "-n",
            "-c",
            str(self.ping_count),
            "-W",
            str(self.ping_timeout_seconds),
            normalized_target,
        ]

        try:

            result = subprocess.run(
                argv,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=(
                    self.ping_count
                    * self.ping_timeout_seconds
                    + 3
                ),
                check=False,
                shell=False,
            )

        except subprocess.TimeoutExpired:

            return PingResult(
                target=normalized_target,
                attempted=True,
                reachable=False,
                packets_sent=self.ping_count,
                packets_received=0,
                packet_loss_percent=100.0,
                error="Ping command timed out.",
            )

        except OSError as exc:

            raise ConnectivityError(
                f"Could not execute ping: {exc}"
            ) from exc

        output = (
            result.stdout
            + "\n"
            + result.stderr
        ).strip()

        sent = self.ping_count
        received = 0

        statistics = re.search(
            r"(\d+)\s+packets transmitted,\s*"
            r"(\d+)\s+(?:packets )?received",
            output,
            re.IGNORECASE,
        )

        if statistics:

            sent = int(statistics.group(1))
            received = int(statistics.group(2))

        loss = (
            ((sent - received) / sent) * 100
            if sent > 0
            else None
        )

        return PingResult(
            target=normalized_target,
            attempted=True,
            reachable=(received > 0),
            packets_sent=sent,
            packets_received=received,
            packet_loss_percent=loss,
            output=output,
            error=(
                None
                if received > 0
                else "No ICMP echo replies received."
            ),
        )

    # ---------------------------------------------------------
    # Full preflight
    # ---------------------------------------------------------

    def inspect(
        self,
        ping_target: str | None = None,
    ) -> ConnectivityReport:

        if self.system != "linux":
            raise ConnectivityError(
                "Network preflight currently supports Linux only."
            )

        report = ConnectivityReport(
            platform=platform.platform()
        )

        try:
            report.interfaces = self.discover_interfaces()

        except ConnectivityError as exc:
            report.warnings.append(
                f"Interface discovery: {exc}"
            )

        try:
            report.routes = self.discover_routes()

            report.default_route_available = any(
                route.default
                for route in report.routes
            )

        except ConnectivityError as exc:
            report.warnings.append(
                f"Route discovery: {exc}"
            )

        report.likely_vpn_interfaces = [
            interface.name
            for interface in report.interfaces
            if (
                interface.likely_vpn
                and interface.state in {"UP", "UNKNOWN"}
            )
        ]

        if not report.likely_vpn_interfaces:

            report.warnings.append(
                "No interface matching common VPN naming "
                "patterns was identified. This does not prove "
                "that a VPN connection is absent."
            )

        if not report.default_route_available:

            report.warnings.append(
                "No default route was found in the main "
                "IPv4 routing table."
            )

        if ping_target is not None:

            report.ping_result = self.ping(
                ping_target
            )

            if not report.ping_result.reachable:

                report.warnings.append(
                    "Ping received no replies. ICMP may be "
                    "filtered; this alone does not establish "
                    "that the network or VPN is unavailable."
                )

        return report