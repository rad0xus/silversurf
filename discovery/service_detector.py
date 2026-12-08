from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Optional

from discovery.nmap_parser import NmapHost, NmapPort, NmapScan


class ServiceCategory(str, Enum):
    WEB = "web"
    REMOTE_ACCESS = "remote_access"
    FILE_TRANSFER = "file_transfer"
    FILE_SHARING = "file_sharing"
    DIRECTORY_SERVICES = "directory_services"
    DATABASE = "database"
    MAIL = "mail"
    DNS = "dns"
    NETWORK_SERVICE = "network_service"
    UNKNOWN = "unknown"


class ServiceProtocol(str, Enum):
    HTTP = "http"
    HTTPS = "https"
    FTP = "ftp"
    SSH = "ssh"
    SMB = "smb"
    NFS = "nfs"
    LDAP = "ldap"
    LDAPS = "ldaps"
    DNS = "dns"
    SMTP = "smtp"
    IMAP = "imap"
    POP3 = "pop3"
    RDP = "rdp"
    MYSQL = "mysql"
    POSTGRESQL = "postgresql"
    MSSQL = "mssql"
    REDIS = "redis"
    VNC = "vnc"
    WINRM = "winrm"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class ServiceObservation:
    host: str
    port: int
    transport: str
    category: ServiceCategory
    protocol: ServiceProtocol
    service_name: Optional[str]
    product: Optional[str]
    version: Optional[str]
    tunnel: Optional[str]
    confidence: str
    detection_basis: tuple[str, ...]
    scripts: tuple[str, ...]

    @property
    def endpoint(self) -> str:
        return f"{self.host}:{self.port}/{self.transport}"

    @property
    def is_web_service(self) -> bool:
        return self.category == ServiceCategory.WEB

    @property
    def is_tls(self) -> bool:
        return (
            self.tunnel == "ssl"
            or self.protocol == ServiceProtocol.HTTPS
            or self.protocol == ServiceProtocol.LDAPS
        )

    def summary(self) -> dict:
        return {
            "host": self.host,
            "port": self.port,
            "transport": self.transport,
            "endpoint": self.endpoint,
            "category": self.category.value,
            "protocol": self.protocol.value,
            "service_name": self.service_name,
            "product": self.product,
            "version": self.version,
            "tunnel": self.tunnel,
            "confidence": self.confidence,
            "detection_basis": list(self.detection_basis),
            "scripts": list(self.scripts),
            "is_web_service": self.is_web_service,
            "is_tls": self.is_tls,
        }


@dataclass(frozen=True)
class HostServiceInventory:
    host: str
    observations: tuple[ServiceObservation, ...]

    @property
    def web_services(self) -> tuple[ServiceObservation, ...]:
        return tuple(
            item for item in self.observations if item.is_web_service
        )

    @property
    def services_by_category(
        self,
    ) -> dict[ServiceCategory, tuple[ServiceObservation, ...]]:
        result = {}

        for category in ServiceCategory:
            matching = tuple(
                item
                for item in self.observations
                if item.category == category
            )

            if matching:
                result[category] = matching

        return result

    def summary(self) -> dict:
        return {
            "host": self.host,
            "service_count": len(self.observations),
            "web_service_count": len(self.web_services),
            "services": [
                item.summary() for item in self.observations
            ],
        }


@dataclass(frozen=True)
class ServiceInventory:
    hosts: tuple[HostServiceInventory, ...]

    @property
    def observations(self) -> tuple[ServiceObservation, ...]:
        return tuple(
            observation
            for host in self.hosts
            for observation in host.observations
        )

    @property
    def web_services(self) -> tuple[ServiceObservation, ...]:
        return tuple(
            item for item in self.observations if item.is_web_service
        )

    def get_host(self, address: str) -> Optional[HostServiceInventory]:
        for host in self.hosts:
            if host.host == address:
                return host

        return None

    def summary(self) -> dict:
        return {
            "host_count": len(self.hosts),
            "service_count": len(self.observations),
            "web_service_count": len(self.web_services),
            "hosts": [host.summary() for host in self.hosts],
        }


class ServiceDetector:
    """
    Classify Nmap service observations into actionable service categories.

    Classification uses Nmap service metadata and conventional port
    numbers. It does not prove that a service is vulnerable or that a
    particular protocol is actually available to an application client.
    """

    _SERVICE_RULES = {
        "http": (
            ServiceCategory.WEB,
            ServiceProtocol.HTTP,
        ),
        "https": (
            ServiceCategory.WEB,
            ServiceProtocol.HTTPS,
        ),
        "http-proxy": (
            ServiceCategory.WEB,
            ServiceProtocol.HTTP,
        ),
        "http-alt": (
            ServiceCategory.WEB,
            ServiceProtocol.HTTP,
        ),
        "ssl/http": (
            ServiceCategory.WEB,
            ServiceProtocol.HTTPS,
        ),
        "ftp": (
            ServiceCategory.FILE_TRANSFER,
            ServiceProtocol.FTP,
        ),
        "ssh": (
            ServiceCategory.REMOTE_ACCESS,
            ServiceProtocol.SSH,
        ),
        "microsoft-ds": (
            ServiceCategory.FILE_SHARING,
            ServiceProtocol.SMB,
        ),
        "netbios-ssn": (
            ServiceCategory.FILE_SHARING,
            ServiceProtocol.SMB,
        ),
        "smb": (
            ServiceCategory.FILE_SHARING,
            ServiceProtocol.SMB,
        ),
        "nfs": (
            ServiceCategory.FILE_SHARING,
            ServiceProtocol.NFS,
        ),
        "ldap": (
            ServiceCategory.DIRECTORY_SERVICES,
            ServiceProtocol.LDAP,
        ),
        "ldaps": (
            ServiceCategory.DIRECTORY_SERVICES,
            ServiceProtocol.LDAPS,
        ),
        "domain": (
            ServiceCategory.DNS,
            ServiceProtocol.DNS,
        ),
        "dns": (
            ServiceCategory.DNS,
            ServiceProtocol.DNS,
        ),
        "smtp": (
            ServiceCategory.MAIL,
            ServiceProtocol.SMTP,
        ),
        "submission": (
            ServiceCategory.MAIL,
            ServiceProtocol.SMTP,
        ),
        "smtps": (
            ServiceCategory.MAIL,
            ServiceProtocol.SMTP,
        ),
        "imap": (
            ServiceCategory.MAIL,
            ServiceProtocol.IMAP,
        ),
        "imaps": (
            ServiceCategory.MAIL,
            ServiceProtocol.IMAP,
        ),
        "pop3": (
            ServiceCategory.MAIL,
            ServiceProtocol.POP3,
        ),
        "pop3s": (
            ServiceCategory.MAIL,
            ServiceProtocol.POP3,
        ),
        "ms-wbt-server": (
            ServiceCategory.REMOTE_ACCESS,
            ServiceProtocol.RDP,
        ),
        "rdp": (
            ServiceCategory.REMOTE_ACCESS,
            ServiceProtocol.RDP,
        ),
        "mysql": (
            ServiceCategory.DATABASE,
            ServiceProtocol.MYSQL,
        ),
        "postgresql": (
            ServiceCategory.DATABASE,
            ServiceProtocol.POSTGRESQL,
        ),
        "ms-sql-s": (
            ServiceCategory.DATABASE,
            ServiceProtocol.MSSQL,
        ),
        "ms-sql-m": (
            ServiceCategory.DATABASE,
            ServiceProtocol.MSSQL,
        ),
        "redis": (
            ServiceCategory.DATABASE,
            ServiceProtocol.REDIS,
        ),
        "vnc": (
            ServiceCategory.REMOTE_ACCESS,
            ServiceProtocol.VNC,
        ),
        "winrm": (
            ServiceCategory.REMOTE_ACCESS,
            ServiceProtocol.WINRM,
        ),
        "wsman": (
            ServiceCategory.REMOTE_ACCESS,
            ServiceProtocol.WINRM,
        ),
    }

    _PORT_RULES = {
        20: (ServiceCategory.FILE_TRANSFER, ServiceProtocol.FTP),
        21: (ServiceCategory.FILE_TRANSFER, ServiceProtocol.FTP),
        22: (ServiceCategory.REMOTE_ACCESS, ServiceProtocol.SSH),
        25: (ServiceCategory.MAIL, ServiceProtocol.SMTP),
        53: (ServiceCategory.DNS, ServiceProtocol.DNS),
        80: (ServiceCategory.WEB, ServiceProtocol.HTTP),
        110: (ServiceCategory.MAIL, ServiceProtocol.POP3),
        111: (ServiceCategory.NETWORK_SERVICE, ServiceProtocol.UNKNOWN),
        123: (ServiceCategory.NETWORK_SERVICE, ServiceProtocol.UNKNOWN),
        135: (ServiceCategory.NETWORK_SERVICE, ServiceProtocol.UNKNOWN),
        137: (ServiceCategory.FILE_SHARING, ServiceProtocol.SMB),
        138: (ServiceCategory.FILE_SHARING, ServiceProtocol.SMB),
        139: (ServiceCategory.FILE_SHARING, ServiceProtocol.SMB),
        143: (ServiceCategory.MAIL, ServiceProtocol.IMAP),
        161: (ServiceCategory.NETWORK_SERVICE, ServiceProtocol.UNKNOWN),
        389: (
            ServiceCategory.DIRECTORY_SERVICES,
            ServiceProtocol.LDAP,
        ),
        443: (ServiceCategory.WEB, ServiceProtocol.HTTPS),
        445: (ServiceCategory.FILE_SHARING, ServiceProtocol.SMB),
        465: (ServiceCategory.MAIL, ServiceProtocol.SMTP),
        500: (ServiceCategory.NETWORK_SERVICE, ServiceProtocol.UNKNOWN),
        514: (ServiceCategory.NETWORK_SERVICE, ServiceProtocol.UNKNOWN),
        587: (ServiceCategory.MAIL, ServiceProtocol.SMTP),
        631: (ServiceCategory.NETWORK_SERVICE, ServiceProtocol.UNKNOWN),
        636: (
            ServiceCategory.DIRECTORY_SERVICES,
            ServiceProtocol.LDAPS,
        ),
        993: (ServiceCategory.MAIL, ServiceProtocol.IMAP),
        995: (ServiceCategory.MAIL, ServiceProtocol.POP3),
        1433: (ServiceCategory.DATABASE, ServiceProtocol.MSSQL),
        1521: (ServiceCategory.DATABASE, ServiceProtocol.UNKNOWN),
        2049: (ServiceCategory.FILE_SHARING, ServiceProtocol.NFS),
        2375: (ServiceCategory.NETWORK_SERVICE, ServiceProtocol.UNKNOWN),
        2376: (ServiceCategory.NETWORK_SERVICE, ServiceProtocol.UNKNOWN),
        3000: (ServiceCategory.WEB, ServiceProtocol.HTTP),
        3306: (ServiceCategory.DATABASE, ServiceProtocol.MYSQL),
        3389: (ServiceCategory.REMOTE_ACCESS, ServiceProtocol.RDP),
        5432: (
            ServiceCategory.DATABASE,
            ServiceProtocol.POSTGRESQL,
        ),
        5900: (ServiceCategory.REMOTE_ACCESS, ServiceProtocol.VNC),
        5985: (ServiceCategory.REMOTE_ACCESS, ServiceProtocol.WINRM),
        5986: (ServiceCategory.REMOTE_ACCESS, ServiceProtocol.WINRM),
        6379: (ServiceCategory.DATABASE, ServiceProtocol.REDIS),
        8000: (ServiceCategory.WEB, ServiceProtocol.HTTP),
        8008: (ServiceCategory.WEB, ServiceProtocol.HTTP),
        8080: (ServiceCategory.WEB, ServiceProtocol.HTTP),
        8081: (ServiceCategory.WEB, ServiceProtocol.HTTP),
        8443: (ServiceCategory.WEB, ServiceProtocol.HTTPS),
        8888: (ServiceCategory.WEB, ServiceProtocol.HTTP),
        9200: (ServiceCategory.DATABASE, ServiceProtocol.UNKNOWN),
        9300: (ServiceCategory.DATABASE, ServiceProtocol.UNKNOWN),
    }

    @staticmethod
    def _normalize_service_name(
        service_name: Optional[str],
    ) -> Optional[str]:
        if not isinstance(service_name, str):
            return None

        normalized = service_name.strip().lower()

        return normalized or None

    @staticmethod
    def _normalize_tunnel(tunnel: Optional[str]) -> Optional[str]:
        if not isinstance(tunnel, str):
            return None

        normalized = tunnel.strip().lower()

        return normalized or None

    @staticmethod
    def _get_host_address(host: NmapHost) -> Optional[str]:
        return host.primary_ip or (
            host.hostnames[0] if host.hostnames else None
        )

    def _classify(
        self,
        port: NmapPort,
    ) -> tuple[
        ServiceCategory,
        ServiceProtocol,
        str,
        tuple[str, ...],
    ]:
        service_name = self._normalize_service_name(
            port.service_name
        )

        tunnel = self._normalize_tunnel(port.tunnel)

        basis = []

        if service_name in self._SERVICE_RULES:
            category, protocol = self._SERVICE_RULES[service_name]
            basis.append(f"nmap-service:{service_name}")
            confidence = "high"

        elif port.port_number in self._PORT_RULES:
            category, protocol = self._PORT_RULES[port.port_number]
            basis.append(f"conventional-port:{port.port_number}")
            confidence = "low"

        else:
            category = ServiceCategory.UNKNOWN
            protocol = ServiceProtocol.UNKNOWN
            confidence = "low"

        if tunnel == "ssl":
            basis.append("nmap-tunnel:ssl")

            if protocol == ServiceProtocol.HTTP:
                protocol = ServiceProtocol.HTTPS

            elif protocol == ServiceProtocol.LDAP:
                protocol = ServiceProtocol.LDAPS

        if port.product:
            basis.append("nmap-product-metadata")

        if port.version:
            basis.append("nmap-version-metadata")

        if (
            port.service_method == "probed"
            and port.service_confidence is not None
            and port.service_confidence >= 8
        ):
            basis.append("nmap-probed-service")

            if confidence != "high":
                confidence = "medium"

        return category, protocol, confidence, tuple(basis)

    def detect_port(
        self,
        host: NmapHost,
        port: NmapPort,
        include_non_open: bool = False,
    ) -> Optional[ServiceObservation]:
        if not isinstance(host, NmapHost):
            raise TypeError("host must be an NmapHost")

        if not isinstance(port, NmapPort):
            raise TypeError("port must be an NmapPort")

        if not include_non_open and not port.is_open:
            return None

        host_address = self._get_host_address(host)

        if not host_address:
            return None

        category, protocol, confidence, basis = self._classify(port)

        return ServiceObservation(
            host=host_address,
            port=port.port_number,
            transport=port.protocol,
            category=category,
            protocol=protocol,
            service_name=port.service_name,
            product=port.product,
            version=port.version,
            tunnel=port.tunnel,
            confidence=confidence,
            detection_basis=basis,
            scripts=tuple(
                script.script_id for script in port.scripts
            ),
        )

    def detect_host(
        self,
        host: NmapHost,
        include_non_open: bool = False,
    ) -> HostServiceInventory:
        if not isinstance(host, NmapHost):
            raise TypeError("host must be an NmapHost")

        host_address = self._get_host_address(host)

        if not host_address:
            raise ValueError(
                "Cannot build service inventory without a host address"
            )

        observations = []

        for port in host.ports:
            observation = self.detect_port(
                host,
                port,
                include_non_open=include_non_open,
            )

            if observation is not None:
                observations.append(observation)

        return HostServiceInventory(
            host=host_address,
            observations=tuple(
                sorted(
                    observations,
                    key=lambda item: (
                        item.port,
                        item.transport,
                    ),
                )
            ),
        )

    def detect_scan(
        self,
        scan: NmapScan,
        include_non_open: bool = False,
        include_down_hosts: bool = False,
    ) -> ServiceInventory:
        if not isinstance(scan, NmapScan):
            raise TypeError("scan must be an NmapScan")

        inventories = []

        for host in scan.hosts:
            if not include_down_hosts and host.status != "up":
                continue

            if not self._get_host_address(host):
                continue

            inventories.append(
                self.detect_host(
                    host,
                    include_non_open=include_non_open,
                )
            )

        return ServiceInventory(
            hosts=tuple(inventories)
        )