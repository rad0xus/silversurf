from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Iterable, Optional
from urllib.parse import unquote, urlsplit


class SSRFURLAnalysisError(Exception):
    """Raised when URL input analysis fails."""


class URLInputSignal(str, Enum):
    ABSOLUTE_URL = "absolute_url"
    SCHEME_RELATIVE_URL = "scheme_relative_url"
    NON_HTTP_SCHEME = "non_http_scheme"
    PRIVATE_IPV4 = "private_ipv4"
    LOOPBACK_ADDRESS = "loopback_address"
    LINK_LOCAL_ADDRESS = "link_local_address"
    UNSPECIFIED_ADDRESS = "unspecified_address"
    IPV6_ADDRESS = "ipv6_address"
    LOCALHOST_NAME = "localhost_name"
    INTERNAL_HOSTNAME = "internal_hostname"
    URL_CREDENTIALS = "url_credentials"
    REDIRECT_PARAMETER = "redirect_parameter"
    ENCODED_URL = "encoded_url"


@dataclass(frozen=True)
class URLInputObservation:
    input_name: str
    signal: URLInputSignal
    description: str
    confidence: str = "low"


@dataclass
class URLInputAnalysis:
    input_name: str
    value_present: bool
    is_absolute_url: bool = False
    scheme: Optional[str] = None
    hostname: Optional[str] = None
    port: Optional[int] = None
    observations: list[URLInputObservation] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def signal_count(self) -> int:
        return len(self.observations)

    def summary(self) -> dict:
        return {
            "input_name": self.input_name,
            "value_present": self.value_present,
            "is_absolute_url": self.is_absolute_url,
            "scheme": self.scheme,
            "hostname": self.hostname,
            "port": self.port,
            "signal_count": self.signal_count,
            "observations": [
                {
                    "input_name": item.input_name,
                    "signal": item.signal.value,
                    "description": item.description,
                    "confidence": item.confidence,
                }
                for item in self.observations
            ],
            "warnings": list(self.warnings),
        }


class SSRFURLInputAnalyzer:
    """
    Analyzes supplied application input values for URL-related SSRF leads.

    This analyzer performs local string and URL parsing only. It does not
    resolve hostnames, make network requests, follow redirects, or access
    internal services.

    URL syntax and address classification are indicators, not proof that
    an application performs server-side requests.
    """

    _DEFAULT_MAX_VALUE_LENGTH = 8192
    _DEFAULT_MAX_DECODE_PASSES = 3

    _REDIRECT_NAMES = {
        "redirect",
        "redirect_url",
        "return",
        "return_url",
        "next",
        "continue",
        "destination",
        "dest",
        "target",
        "forward",
        "callback",
    }

    _INTERNAL_HOST_SUFFIXES = (
        ".local",
        ".internal",
        ".localhost",
        ".test",
        ".lan",
        ".home",
    )

    def __init__(
        self,
        max_value_length: int = _DEFAULT_MAX_VALUE_LENGTH,
        max_decode_passes: int = _DEFAULT_MAX_DECODE_PASSES,
    ) -> None:
        if (
            isinstance(max_value_length, bool)
            or not isinstance(max_value_length, int)
            or max_value_length <= 0
        ):
            raise SSRFURLAnalysisError(
                "max_value_length must be a positive integer."
            )

        if (
            isinstance(max_decode_passes, bool)
            or not isinstance(max_decode_passes, int)
            or max_decode_passes < 0
        ):
            raise SSRFURLAnalysisError(
                "max_decode_passes must be a non-negative integer."
            )

        self.max_value_length = max_value_length
        self.max_decode_passes = max_decode_passes

    def analyze(
        self,
        value: Any,
        input_name: str = "unknown",
    ) -> URLInputAnalysis:
        if not isinstance(input_name, str) or not input_name.strip():
            raise SSRFURLAnalysisError(
                "input_name must be a non-empty string."
            )

        if value is None:
            return URLInputAnalysis(
                input_name=input_name,
                value_present=False,
                warnings=["Input value is absent."],
            )

        if not isinstance(value, str):
            raise SSRFURLAnalysisError(
                "URL input value must be a string or None."
            )

        if len(value) > self.max_value_length:
            raise SSRFURLAnalysisError(
                "Input value exceeds the configured length limit."
            )

        if any(ord(character) < 32 for character in value):
            raise SSRFURLAnalysisError(
                "Input value contains unsupported control characters."
            )

        report = URLInputAnalysis(
            input_name=input_name,
            value_present=True,
        )

        candidate = value.strip()

        if not candidate:
            report.warnings.append("Input value is empty or whitespace.")
            return report

        decoded = self._decode_bounded(candidate)

        if decoded != candidate:
            self._add_signal(
                report,
                URLInputSignal.ENCODED_URL,
                "The input changes after percent-decoding. "
                "Determine where and how the application decodes it.",
            )

        if candidate.startswith("//"):
            self._add_signal(
                report,
                URLInputSignal.SCHEME_RELATIVE_URL,
                "The input begins with a scheme-relative URL reference.",
            )

        try:
            parsed = urlsplit(decoded)
            port = parsed.port
        except ValueError:
            report.warnings.append(
                "The decoded value could not be parsed as a valid URL."
            )
            return report

        if not parsed.scheme:
            self._inspect_host_like_value(decoded, report)
            self._inspect_redirect_name(input_name, report)
            return report

        scheme = parsed.scheme.lower()

        report.scheme = scheme

        if scheme not in {"http", "https"}:
            self._add_signal(
                report,
                URLInputSignal.NON_HTTP_SCHEME,
                "The input uses a non-HTTP scheme. "
                "Whether the application accepts it requires separate validation.",
            )

        if not parsed.hostname:
            report.warnings.append(
                "A scheme is present, but no hostname could be extracted."
            )
            return report

        hostname = parsed.hostname.rstrip(".").lower()

        report.hostname = hostname
        report.port = port
        report.is_absolute_url = True

        self._add_signal(
            report,
            URLInputSignal.ABSOLUTE_URL,
            "The input contains an absolute URL with a hostname.",
        )

        if parsed.username is not None or parsed.password is not None:
            self._add_signal(
                report,
                URLInputSignal.URL_CREDENTIALS,
                "The URL contains embedded user information. "
                "Treat it as potentially sensitive and do not reproduce it in evidence.",
            )

        self._classify_hostname(hostname, report)
        self._inspect_redirect_name(input_name, report)

        return report

    def analyze_many(
        self,
        values: Iterable[tuple[str, Any]],
    ) -> list[URLInputAnalysis]:
        if isinstance(values, (str, bytes, dict)):
            raise SSRFURLAnalysisError(
                "values must be an iterable of (input_name, value) pairs."
            )

        try:
            iterator = iter(values)
        except TypeError as exc:
            raise SSRFURLAnalysisError(
                "values must be iterable."
            ) from exc

        reports = []

        for index, item in enumerate(iterator):
            if not isinstance(item, tuple) or len(item) != 2:
                raise SSRFURLAnalysisError(
                    f"Entry at index {index} must be a two-item tuple."
                )

            input_name, value = item

            reports.append(
                self.analyze(
                    value=value,
                    input_name=input_name,
                )
            )

        return reports

    def _inspect_host_like_value(
        self,
        value: str,
        report: URLInputAnalysis,
    ) -> None:
        candidate = value.strip()

        if not candidate:
            return

        if candidate.startswith("[") and candidate.endswith("]"):
            candidate = candidate[1:-1]

        host = candidate

        if ":" in candidate:
            try:
                address = ipaddress.ip_address(candidate)
            except ValueError:
                address = None

            if address is not None:
                self._classify_ip(address, report)
                return

        if "/" in candidate or "@" in candidate:
            return

        if candidate.lower() == "localhost":
            self._add_signal(
                report,
                URLInputSignal.LOCALHOST_NAME,
                "The input contains the localhost hostname.",
            )
            return

        if candidate.lower().endswith(self._INTERNAL_HOST_SUFFIXES):
            self._add_signal(
                report,
                URLInputSignal.INTERNAL_HOSTNAME,
                "The input uses a hostname suffix commonly associated "
                "with private environments.",
            )

        try:
            address = ipaddress.ip_address(candidate)
        except ValueError:
            return

        self._classify_ip(address, report)

    def _classify_hostname(
        self,
        hostname: str,
        report: URLInputAnalysis,
    ) -> None:
        if hostname == "localhost":
            self._add_signal(
                report,
                URLInputSignal.LOCALHOST_NAME,
                "The URL hostname is localhost.",
            )
            return

        if hostname.endswith(self._INTERNAL_HOST_SUFFIXES):
            self._add_signal(
                report,
                URLInputSignal.INTERNAL_HOSTNAME,
                "The URL hostname uses a suffix commonly associated "
                "with private environments.",
            )

        try:
            address = ipaddress.ip_address(hostname)
        except ValueError:
            return

        self._classify_ip(address, report)

    def _classify_ip(
        self,
        address: ipaddress.IPv4Address | ipaddress.IPv6Address,
        report: URLInputAnalysis,
    ) -> None:
        if isinstance(address, ipaddress.IPv6Address):
            self._add_signal(
                report,
                URLInputSignal.IPV6_ADDRESS,
                "The input contains an IPv6 address.",
            )

        if address.is_loopback:
            self._add_signal(
                report,
                URLInputSignal.LOOPBACK_ADDRESS,
                "The input contains a loopback address.",
            )

        if address.is_link_local:
            self._add_signal(
                report,
                URLInputSignal.LINK_LOCAL_ADDRESS,
                "The input contains a link-local address.",
            )

        if address.is_unspecified:
            self._add_signal(
                report,
                URLInputSignal.UNSPECIFIED_ADDRESS,
                "The input contains an unspecified address.",
            )

        if address.is_private:
            self._add_signal(
                report,
                URLInputSignal.PRIVATE_IPV4,
                "The input contains an address classified as private "
                "by Python's ipaddress module.",
            )

    def _inspect_redirect_name(
        self,
        input_name: str,
        report: URLInputAnalysis,
    ) -> None:
        if input_name.strip().lower() in self._REDIRECT_NAMES:
            self._add_signal(
                report,
                URLInputSignal.REDIRECT_PARAMETER,
                "The input name is commonly associated with redirects. "
                "This may indicate an open-redirect surface rather than SSRF.",
            )

    def _decode_bounded(self, value: str) -> str:
        decoded = value

        for _ in range(self.max_decode_passes):
            candidate = unquote(decoded)

            if candidate == decoded:
                break

            if len(candidate) > self.max_value_length:
                raise SSRFURLAnalysisError(
                    "Decoded input exceeds the configured length limit."
                )

            decoded = candidate

        return decoded

    @staticmethod
    def _add_signal(
        report: URLInputAnalysis,
        signal: URLInputSignal,
        description: str,
    ) -> None:
        if any(
            item.signal == signal
            for item in report.observations
        ):
            return

        report.observations.append(
            URLInputObservation(
                input_name=report.input_name,
                signal=signal,
                description=description,
            )
        )