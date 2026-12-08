# network/vpn_manager.py

from __future__ import annotations

import ipaddress
import json
import re
import shutil
import subprocess
from dataclasses import dataclass
from enum import Enum
from typing import Optional, Sequence


class VPNError(Exception):
    """Raised when VPN inspection fails."""


class VPNStatus(str, Enum):
    CONNECTED = "connected"
    DISCONNECTED = "disconnected"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class VPNInterface:
    name: str
    state: str
    addresses: tuple[str, ...]
    interface_type: Optional[str] = None

    @property
    def is_active(self) -> bool:
        return self.state.upper() in {"UP", "UNKNOWN"}


@dataclass(frozen=True)
class VPNRoute:
    destination: str
    gateway: Optional[str]
    interface: Optional[str]
    source: Optional[str]
    raw: str


@dataclass(frozen=True)
class VPNReport:
    status: VPNStatus
    interfaces: tuple[VPNInterface, ...]
    default_routes: tuple[VPNRoute, ...]
    detected_interface_names: tuple[str, ...]
    warnings: tuple[str, ...]

    @property
    def connected(self) -> Optional[bool]:
        if self.status == VPNStatus.CONNECTED:
            return True
        if self.status == VPNStatus.DISCONNECTED:
            return False
        return None

    def summary(self) -> dict:
        return {
            "status": self.status.value,
            "connected": self.connected,
            "interfaces": [
                {
                    "name": interface.name,
                    "state": interface.state,
                    "addresses": list(interface.addresses),
                    "interface_type": interface.interface_type,
                }
                for interface in self.interfaces
            ],
            "default_routes": [
                {
                    "destination": route.destination,
                    "gateway": route.gateway,
                    "interface": route.interface,
                    "source": route.source,
                }
                for route in self.default_routes
            ],
            "detected_interface_names": list(
                self.detected_interface_names
            ),
            "warnings": list(self.warnings),
        }


class VPNManager:
    """
    Read-only VPN inspection for Linux systems.

    This manager does not connect, disconnect, configure, or modify VPNs.
    Interface-name matching is heuristic and must not be treated as proof
    that traffic is routed through a VPN.
    """

    DEFAULT_INTERFACE_PATTERNS = (
        r"^tun\d*$",
        r"^tap\d*$",
        r"^wg\d*$",
        r"^ppp\d*$",
        r"^zt[a-z0-9]*$",
        r"^tailscale\d*$",
        r"^nordlynx\d*$",
        r"^proton\d*$",
        r"^mullvad\d*$",
        r"^warp\d*$",
        r"^vpn\d*$",
    )

    def __init__(
        self,
        command_timeout: float = 5.0,
        interface_patterns: Optional[Sequence[str]] = None,
    ) -> None:
        if (
            isinstance(command_timeout, bool)
            or not isinstance(command_timeout, (int, float))
            or command_timeout <= 0
        ):
            raise ValueError("command_timeout must be a positive number")

        self.command_timeout = float(command_timeout)

        patterns = (
            interface_patterns
            if interface_patterns is not None
            else self.DEFAULT_INTERFACE_PATTERNS
        )

        compiled_patterns = []

        for pattern in patterns:
            if not isinstance(pattern, str) or not pattern:
                raise ValueError(
                    "Every interface pattern must be a non-empty string"
                )

            try:
                compiled_patterns.append(re.compile(pattern, re.IGNORECASE))
            except re.error as exc:
                raise ValueError(
                    f"Invalid VPN interface pattern: {pattern}"
                ) from exc

        self._interface_patterns = tuple(compiled_patterns)

    @staticmethod
    def _require_linux() -> None:
        import platform

        if platform.system().lower() != "linux":
            raise VPNError(
                "VPNManager currently supports Linux systems only"
            )

    @staticmethod
    def _get_ip_binary() -> str:
        binary = shutil.which("ip")

        if not binary:
            raise VPNError(
                "The 'ip' command was not found. Install iproute2."
            )

        return binary

    def _run_command(self, arguments: Sequence[str]) -> str:
        if not arguments:
            raise VPNError("Cannot execute an empty command")

        binary = shutil.which(arguments[0])

        if not binary:
            raise VPNError(
                f"Required command was not found: {arguments[0]}"
            )

        command = [binary, *arguments[1:]]

        try:
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=self.command_timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise VPNError(
                f"Command timed out: {arguments[0]}"
            ) from exc
        except OSError as exc:
            raise VPNError(
                f"Unable to execute command: {arguments[0]}"
            ) from exc

        if result.returncode != 0:
            message = result.stderr.strip() or result.stdout.strip()

            raise VPNError(
                f"Command failed ({result.returncode}): "
                f"{arguments[0]}: {message}"
            )

        return result.stdout

    def _matches_vpn_name(self, interface_name: str) -> bool:
        return any(
            pattern.search(interface_name)
            for pattern in self._interface_patterns
        )

    @staticmethod
    def _parse_addresses(interface_data: dict) -> tuple[str, ...]:
        addresses = []

        for address_info in interface_data.get("addr_info", []):
            local_address = address_info.get("local")
            prefix_length = address_info.get("prefixlen")

            if not isinstance(local_address, str):
                continue

            try:
                address = ipaddress.ip_address(local_address)
            except ValueError:
                continue

            if isinstance(prefix_length, int):
                addresses.append(f"{address}/{prefix_length}")
            else:
                addresses.append(str(address))

        return tuple(addresses)

    def discover_interfaces(self) -> tuple[VPNInterface, ...]:
        """
        Discover interfaces whose names match configured VPN patterns.

        The result is heuristic. An interface may be VPN-related without
        matching these patterns, and a matching name does not prove that
        the interface carries VPN traffic.
        """
        self._require_linux()

        output = self._run_command(
            [self._get_ip_binary(), "-j", "-details", "address", "show"]
        )

        try:
            interface_data = json.loads(output)
        except json.JSONDecodeError as exc:
            raise VPNError(
                "The ip command returned invalid JSON"
            ) from exc

        if not isinstance(interface_data, list):
            raise VPNError(
                "Unexpected interface data returned by ip"
            )

        interfaces = []

        for item in interface_data:
            if not isinstance(item, dict):
                continue

            name = item.get("ifname")

            if not isinstance(name, str) or not self._matches_vpn_name(name):
                continue

            state = item.get("operstate", "UNKNOWN")

            if not isinstance(state, str):
                state = "UNKNOWN"

            interface_type = item.get("link_type")

            if not isinstance(interface_type, str):
                interface_type = None

            interfaces.append(
                VPNInterface(
                    name=name,
                    state=state.upper(),
                    addresses=self._parse_addresses(item),
                    interface_type=interface_type,
                )
            )

        return tuple(interfaces)

    @staticmethod
    def _parse_route_line(line: str) -> Optional[VPNRoute]:
        tokens = line.strip().split()

        if not tokens:
            return None

        destination = tokens[0]

        if destination not in {"default", "0.0.0.0/0", "::/0"}:
            return None

        gateway = None
        interface = None
        source = None

        index = 1

        while index < len(tokens):
            token = tokens[index]

            if token == "via" and index + 1 < len(tokens):
                gateway = tokens[index + 1]
                index += 2
                continue

            if token == "dev" and index + 1 < len(tokens):
                interface = tokens[index + 1]
                index += 2
                continue

            if token == "src" and index + 1 < len(tokens):
                source = tokens[index + 1]
                index += 2
                continue

            index += 1

        return VPNRoute(
            destination=destination,
            gateway=gateway,
            interface=interface,
            source=source,
            raw=line.strip(),
        )

    def discover_default_routes(self) -> tuple[VPNRoute, ...]:
        """
        Discover IPv4 and IPv6 default routes from the main routing tables.

        Policy routing and other routing tables may affect actual traffic.
        """
        self._require_linux()

        ip_binary = self._get_ip_binary()
        routes = []

        for family in ("-4", "-6"):
            try:
                output = self._run_command(
                    [ip_binary, family, "route", "show", "table", "main"]
                )
            except VPNError:
                continue

            for line in output.splitlines():
                route = self._parse_route_line(line)

                if route is not None:
                    routes.append(route)

        return tuple(routes)

    def inspect(self) -> VPNReport:
        """
        Produce a read-only VPN status report.

        CONNECTED means a matching active interface was detected.
        It does not prove that the assessment target uses that interface.
        """
        self._require_linux()

        warnings = []

        try:
            interfaces = self.discover_interfaces()
        except VPNError as exc:
            return VPNReport(
                status=VPNStatus.UNKNOWN,
                interfaces=(),
                default_routes=(),
                detected_interface_names=(),
                warnings=(str(exc),),
            )

        try:
            routes = self.discover_default_routes()
        except VPNError as exc:
            routes = ()
            warnings.append(str(exc))

        active_interfaces = tuple(
            interface
            for interface in interfaces
            if interface.is_active
        )

        detected_names = tuple(
            interface.name for interface in interfaces
        )

        if active_interfaces:
            status = VPNStatus.CONNECTED
            warnings.append(
                "A VPN-like interface is active. Verify the actual route "
                "to the assessment target before scanning."
            )
        elif interfaces:
            status = VPNStatus.DISCONNECTED
            warnings.append(
                "VPN-like interfaces were found, but none reported an "
                "active state."
            )
        else:
            status = VPNStatus.UNKNOWN
            warnings.append(
                "No VPN-like interface was detected. This does not prove "
                "that a VPN is disconnected; interface naming varies."
            )

        if routes:
            vpn_route_interfaces = {
                route.interface
                for route in routes
                if route.interface in detected_names
            }

            if not vpn_route_interfaces:
                warnings.append(
                    "No main-table default route was found through a "
                    "detected VPN-like interface. Target-specific routes "
                    "may still use one."
                )
        else:
            warnings.append(
                "No IPv4 or IPv6 default route was discovered in the "
                "main routing tables."
            )

        return VPNReport(
            status=status,
            interfaces=interfaces,
            default_routes=routes,
            detected_interface_names=detected_names,
            warnings=tuple(warnings),
        )

    def is_connected(self) -> Optional[bool]:
        """
        Return True or False when status can be inferred, otherwise None.

        This checks interface state only, not target-specific routing.
        """
        return self.inspect().connected

    def get_interface(self, name: str) -> Optional[VPNInterface]:
        if not isinstance(name, str) or not name.strip():
            raise ValueError("Interface name must be a non-empty string")

        normalized_name = name.strip()

        for interface in self.discover_interfaces():
            if interface.name == normalized_name:
                return interface

        return None

    def get_route_for_target(self, target: str) -> VPNRoute:
        """
        Inspect the kernel-selected route for a target address.

        Only literal IPv4 and IPv6 addresses are accepted. This avoids
        triggering DNS resolution from this read-only inspection method.
        """
        self._require_linux()

        if not isinstance(target, str) or not target.strip():
            raise ValueError("Target must be a non-empty IP address")

        try:
            address = ipaddress.ip_address(target.strip())
        except ValueError as exc:
            raise ValueError(
                "Target must be a literal IPv4 or IPv6 address"
            ) from exc

        family = "-4" if address.version == 4 else "-6"

        output = self._run_command(
            [
                self._get_ip_binary(),
                family,
                "route",
                "get",
                str(address),
            ]
        )

        lines = output.splitlines()

        if not lines:
            raise VPNError(
                f"No route information returned for {address}"
            )

        tokens = lines[0].strip().split()

        gateway = None
        interface = None
        source = None

        index = 1

        while index < len(tokens):
            token = tokens[index]

            if token == "via" and index + 1 < len(tokens):
                gateway = tokens[index + 1]
                index += 2
                continue

            if token == "dev" and index + 1 < len(tokens):
                interface = tokens[index + 1]
                index += 2
                continue

            if token == "src" and index + 1 < len(tokens):
                source = tokens[index + 1]
                index += 2
                continue

            index += 1

        return VPNRoute(
            destination=str(address),
            gateway=gateway,
            interface=interface,
            source=source,
            raw=lines[0].strip(),
        )