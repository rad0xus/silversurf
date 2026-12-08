from __future__ import annotations

import ipaddress
import math
import xml.etree.ElementTree as ET

from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional


class NmapParserError(Exception):
    """Raised when Nmap XML cannot be parsed or validated."""


@dataclass(frozen=True)
class NmapAddress:
    address: str
    address_type: str
    vendor: Optional[str] = None


@dataclass(frozen=True)
class NmapScriptResult:
    script_id: str
    output: str
    elements: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class NmapPort:
    protocol: str
    port_number: int
    state: str
    reason: Optional[str] = None
    service_name: Optional[str] = None
    product: Optional[str] = None
    version: Optional[str] = None
    extra_info: Optional[str] = None
    tunnel: Optional[str] = None
    service_method: Optional[str] = None
    service_confidence: Optional[int] = None
    scripts: tuple[NmapScriptResult, ...] = ()

    @property
    def is_open(self) -> bool:
        return self.state == "open"

    @property
    def is_filtered(self) -> bool:
        return self.state in {"filtered", "open|filtered"}

    @property
    def service_fingerprint(self) -> str:
        parts = [
            self.service_name,
            self.product,
            self.version,
            self.extra_info,
        ]

        return " ".join(
            part.strip()
            for part in parts
            if isinstance(part, str) and part.strip()
        )


@dataclass(frozen=True)
class NmapHost:
    addresses: tuple[NmapAddress, ...]
    hostnames: tuple[str, ...]
    status: str
    status_reason: Optional[str]
    ports: tuple[NmapPort, ...]
    operating_system: Optional[str] = None
    os_accuracy: Optional[int] = None
    uptime_seconds: Optional[int] = None
    distance: Optional[int] = None
    mac_address: Optional[str] = None
    vendor: Optional[str] = None

    @property
    def primary_ip(self) -> Optional[str]:
        for address in self.addresses:
            if address.address_type in {"ipv4", "ipv6"}:
                return address.address

        return None

    @property
    def open_ports(self) -> tuple[NmapPort, ...]:
        return tuple(port for port in self.ports if port.is_open)

    @property
    def filtered_ports(self) -> tuple[NmapPort, ...]:
        return tuple(port for port in self.ports if port.is_filtered)

    @property
    def closed_ports(self) -> tuple[NmapPort, ...]:
        return tuple(
            port for port in self.ports if port.state == "closed"
        )


@dataclass(frozen=True)
class NmapScanMetadata:
    scanner: Optional[str] = None
    nmap_version: Optional[str] = None
    arguments: Optional[str] = None
    start_timestamp: Optional[int] = None
    finish_timestamp: Optional[int] = None
    elapsed_seconds: Optional[float] = None
    exit_status: Optional[str] = None
    exit_message: Optional[str] = None


@dataclass(frozen=True)
class NmapScan:
    metadata: NmapScanMetadata
    hosts: tuple[NmapHost, ...]
    scan_types: tuple[str, ...] = ()
    protocols: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()

    @property
    def live_hosts(self) -> tuple[NmapHost, ...]:
        return tuple(
            host for host in self.hosts if host.status == "up"
        )

    @property
    def down_hosts(self) -> tuple[NmapHost, ...]:
        return tuple(
            host for host in self.hosts if host.status == "down"
        )

    @property
    def open_ports(self) -> tuple[tuple[NmapHost, NmapPort], ...]:
        return tuple(
            (host, port)
            for host in self.hosts
            for port in host.open_ports
        )

    def summary(self) -> dict:
        return {
            "scanner": self.metadata.scanner,
            "nmap_version": self.metadata.nmap_version,
            "start_timestamp": self.metadata.start_timestamp,
            "finish_timestamp": self.metadata.finish_timestamp,
            "elapsed_seconds": self.metadata.elapsed_seconds,
            "host_count": len(self.hosts),
            "live_host_count": len(self.live_hosts),
            "down_host_count": len(self.down_hosts),
            "open_port_count": len(self.open_ports),
            "hosts": [
                {
                    "primary_ip": host.primary_ip,
                    "hostnames": list(host.hostnames),
                    "status": host.status,
                    "open_ports": [
                        {
                            "protocol": port.protocol,
                            "port": port.port_number,
                            "service": port.service_name,
                            "product": port.product,
                            "version": port.version,
                        }
                        for port in host.open_ports
                    ],
                }
                for host in self.hosts
            ],
            "warnings": list(self.warnings),
        }


class NmapParser:
    """
    Parse Nmap XML output into structured scan observations.

    Parsed observations are not vulnerability findings. Service names,
    version strings, OS guesses, and script output require validation
    before they are used to make security conclusions.
    """

    def __init__(
        self,
        max_xml_bytes: int = 50 * 1024 * 1024,
    ) -> None:
        if (
            isinstance(max_xml_bytes, bool)
            or not isinstance(max_xml_bytes, int)
            or max_xml_bytes <= 0
        ):
            raise ValueError("max_xml_bytes must be a positive integer")

        self.max_xml_bytes = max_xml_bytes

    @staticmethod
    def _optional_text(element: Optional[ET.Element]) -> Optional[str]:
        if element is None:
            return None

        value = (element.text or "").strip()

        return value or None

    @staticmethod
    def _optional_int(value: Optional[str]) -> Optional[int]:
        if value is None:
            return None

        try:
            return int(value)
        except (TypeError, ValueError):
            return None

    @staticmethod
    def _optional_float(value: Optional[str]) -> Optional[float]:
        if value is None:
            return None

        try:
            result = float(value)
        except (TypeError, ValueError):
            return None

        if not math.isfinite(result):
            return None

        return result

    @staticmethod
    def _parse_timestamp(value: Optional[str]) -> Optional[int]:
        if value is None:
            return None

        try:
            timestamp = int(value)
        except (TypeError, ValueError):
            return None

        return timestamp if timestamp >= 0 else None

    @staticmethod
    def _parse_addresses(host_element: ET.Element) -> tuple[NmapAddress, ...]:
        addresses = []

        for element in host_element.findall("address"):
            address = element.get("addr")
            address_type = element.get("addrtype")

            if not address or not address_type:
                continue

            try:
                parsed = ipaddress.ip_address(address)
            except ValueError:
                if address_type in {"ipv4", "ipv6"}:
                    continue
                parsed = None

            if parsed is not None:
                expected_type = (
                    "ipv4" if parsed.version == 4 else "ipv6"
                )

                if address_type != expected_type:
                    continue

                address = str(parsed)

            addresses.append(
                NmapAddress(
                    address=address,
                    address_type=address_type,
                    vendor=element.get("vendor"),
                )
            )

        return tuple(addresses)

    @staticmethod
    def _parse_hostnames(host_element: ET.Element) -> tuple[str, ...]:
        names = []

        hostnames_element = host_element.find("hostnames")

        if hostnames_element is None:
            return ()

        for element in hostnames_element.findall("hostname"):
            name = element.get("name")

            if isinstance(name, str) and name.strip():
                names.append(name.strip())

        return tuple(dict.fromkeys(names))

    @staticmethod
    def _parse_scripts(
        parent: ET.Element,
    ) -> tuple[NmapScriptResult, ...]:
        scripts = []

        for element in parent.findall("script"):
            script_id = element.get("id")

            if not script_id:
                continue

            script_elements = []

            for child in element.iter("elem"):
                key = child.get("key")

                if key is None:
                    key = ""

                script_elements.append(
                    (key, (child.text or "").strip())
                )

            scripts.append(
                NmapScriptResult(
                    script_id=script_id,
                    output=element.get("output", ""),
                    elements=tuple(script_elements),
                )
            )

        return tuple(scripts)

    def _parse_port(self, element: ET.Element) -> Optional[NmapPort]:
        protocol = element.get("protocol")
        port_number = self._optional_int(element.get("portid"))

        if protocol not in {"tcp", "udp", "sctp"}:
            return None

        if port_number is None or not 0 <= port_number <= 65535:
            return None

        state_element = element.find("state")

        if state_element is None:
            return None

        state = state_element.get("state")

        if not state:
            return None

        state_reason = state_element.get("reason")
        service_element = element.find("service")

        service_name = None
        product = None
        version = None
        extra_info = None
        tunnel = None
        service_method = None
        service_confidence = None

        if service_element is not None:
            service_name = service_element.get("name")
            product = service_element.get("product")
            version = service_element.get("version")
            extra_info = service_element.get("extrainfo")
            tunnel = service_element.get("tunnel")
            service_method = service_element.get("method")
            service_confidence = self._optional_int(
                service_element.get("conf")
            )

        return NmapPort(
            protocol=protocol,
            port_number=port_number,
            state=state,
            reason=state_reason,
            service_name=service_name,
            product=product,
            version=version,
            extra_info=extra_info,
            tunnel=tunnel,
            service_method=service_method,
            service_confidence=service_confidence,
            scripts=self._parse_scripts(element),
        )

    def _parse_os(
        self,
        host_element: ET.Element,
    ) -> tuple[Optional[str], Optional[int]]:
        os_element = host_element.find("os")

        if os_element is None:
            return None, None

        matches = []

        for match in os_element.findall("osmatch"):
            name = match.get("name")
            accuracy = self._optional_int(match.get("accuracy"))

            if name:
                matches.append((name, accuracy))

        if not matches:
            return None, None

        matches.sort(
            key=lambda item: (
                item[1] if item[1] is not None else -1
            ),
            reverse=True,
        )

        return matches[0]

    def _parse_uptime(
        self,
        host_element: ET.Element,
    ) -> Optional[int]:
        uptime = host_element.find("uptime")

        if uptime is None:
            return None

        return self._optional_int(uptime.get("seconds"))

    def _parse_distance(
        self,
        host_element: ET.Element,
    ) -> Optional[int]:
        distance = host_element.find("distance")

        if distance is None:
            return None

        return self._optional_int(distance.get("value"))

    def _parse_host(self, element: ET.Element) -> NmapHost:
        status_element = element.find("status")

        status = (
            status_element.get("state", "unknown")
            if status_element is not None
            else "unknown"
        )

        status_reason = (
            status_element.get("reason")
            if status_element is not None
            else None
        )

        ports_element = element.find("ports")
        ports = []

        if ports_element is not None:
            for port_element in ports_element.findall("port"):
                port = self._parse_port(port_element)

                if port is not None:
                    ports.append(port)

        operating_system, os_accuracy = self._parse_os(element)

        addresses = self._parse_addresses(element)

        mac_address = None
        vendor = None

        for address in addresses:
            if address.address_type == "mac":
                mac_address = address.address
                vendor = address.vendor
                break

        return NmapHost(
            addresses=addresses,
            hostnames=self._parse_hostnames(element),
            status=status,
            status_reason=status_reason,
            ports=tuple(
                sorted(
                    ports,
                    key=lambda port: (
                        port.protocol,
                        port.port_number,
                    ),
                )
            ),
            operating_system=operating_system,
            os_accuracy=os_accuracy,
            uptime_seconds=self._parse_uptime(element),
            distance=self._parse_distance(element),
            mac_address=mac_address,
            vendor=vendor,
        )

    def parse_file(self, xml_path: Path | str) -> NmapScan:
        path = Path(xml_path).expanduser()

        try:
            if path.is_symlink():
                raise NmapParserError(
                    "Refusing to parse a symbolic-link XML file"
                )

            resolved_path = path.resolve(strict=True)

            if not resolved_path.is_file():
                raise NmapParserError(
                    f"Nmap XML path is not a file: {resolved_path}"
                )

            file_size = resolved_path.stat().st_size

            if file_size > self.max_xml_bytes:
                raise NmapParserError(
                    f"Nmap XML exceeds size limit of "
                    f"{self.max_xml_bytes} bytes"
                )

            with resolved_path.open("rb") as file:
                content = file.read(self.max_xml_bytes + 1)

        except NmapParserError:
            raise
        except OSError as exc:
            raise NmapParserError(
                f"Unable to read Nmap XML: {exc}"
            ) from exc

        if len(content) > self.max_xml_bytes:
            raise NmapParserError(
                f"Nmap XML exceeds size limit of "
                f"{self.max_xml_bytes} bytes"
            )

        return self.parse_string(content)

    def parse_string(self, content: bytes | str) -> NmapScan:
        if isinstance(content, str):
            try:
                content = content.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise NmapParserError(
                    "Nmap XML contains invalid text encoding"
                ) from exc

        if not isinstance(content, bytes):
            raise TypeError("content must be bytes or str")

        if not content:
            raise NmapParserError("Nmap XML is empty")

        if len(content) > self.max_xml_bytes:
            raise NmapParserError(
                f"Nmap XML exceeds size limit of "
                f"{self.max_xml_bytes} bytes"
            )

        if b"<!DOCTYPE" in content.upper():
            raise NmapParserError(
                "DOCTYPE declarations are not permitted in Nmap XML"
            )

        try:
            root = ET.fromstring(content)
        except ET.ParseError as exc:
            raise NmapParserError(
                f"Invalid Nmap XML: {exc}"
            ) from exc

        if root.tag != "nmaprun":
            raise NmapParserError(
                "XML root element is not 'nmaprun'"
            )

        warnings = []

        runstats = root.find("runstats")
        finished = (
            runstats.find("finished")
            if runstats is not None
            else None
        )

        exit_status = (
            finished.get("exit")
            if finished is not None
            else None
        )

        exit_message = (
            finished.get("errormsg")
            if finished is not None
            else None
        )

        if exit_status and exit_status != "success":
            warnings.append(
                f"Nmap reported scan exit status: {exit_status}"
            )

        if exit_message:
            warnings.append(
                f"Nmap reported: {exit_message}"
            )

        hosts = tuple(
            self._parse_host(element)
            for element in root.findall("host")
        )

        if not hosts:
            warnings.append(
                "No host elements were present in the XML output"
            )

        scan_info = root.findall("scaninfo")

        scan_types = tuple(
            dict.fromkeys(
                element.get("type")
                for element in scan_info
                if element.get("type")
            )
        )

        protocols = tuple(
            dict.fromkeys(
                element.get("protocol")
                for element in scan_info
                if element.get("protocol")
            )
        )

        elapsed = self._optional_float(
            finished.get("elapsed")
            if finished is not None
            else None
        )

        metadata = NmapScanMetadata(
            scanner=root.get("scanner"),
            nmap_version=root.get("version"),
            arguments=root.get("args"),
            start_timestamp=self._parse_timestamp(
                root.get("start")
            ),
            finish_timestamp=self._parse_timestamp(
                finished.get("time")
                if finished is not None
                else None
            ),
            elapsed_seconds=elapsed,
            exit_status=exit_status,
            exit_message=exit_message,
        )

        return NmapScan(
            metadata=metadata,
            hosts=hosts,
            scan_types=scan_types,
            protocols=protocols,
            warnings=tuple(warnings),
        )