"""
Silversurf - Application Configuration

Centralized configuration for:
- HTTP behavior
- Request safety limits
- Workspace paths
- Nmap executable
- Wordlist discovery
- Logging

Configuration can be loaded from a JSON file.
Unknown configuration keys are rejected deliberately.
"""

from __future__ import annotations

import json
import math
from urllib.parse import urlsplit

from dataclasses import asdict, dataclass, fields
from pathlib import Path
from typing import Any


class ConfigError(ValueError):
    """Raised when application configuration is invalid."""


@dataclass
class SilversurfConfig:
    """
    Application-wide configuration.

    Security-sensitive defaults are intentionally conservative.
    """

    # ---------------------------------------------------------
    # Workspace
    # ---------------------------------------------------------

    workspace_root: Path = Path("workspaces")

    # ---------------------------------------------------------
    # HTTP client
    # ---------------------------------------------------------

    user_agent: str = "Silversurf/1.0.0"

    request_timeout_seconds: float = 10.0

    max_response_bytes: int = 2 * 1024 * 1024

    max_redirects: int = 5

    allow_redirects: bool = False

    verify_tls: bool = True

    http_proxy: str | None = None

    # Minimum delay between sequential requests.
    request_interval_seconds: float = 1.0

    # ---------------------------------------------------------
    # Network tools
    # ---------------------------------------------------------

    nmap_binary: str = "nmap"

    wordlist_root: Path = Path("/usr/share/seclists")

    # ---------------------------------------------------------
    # Logging and evidence
    # ---------------------------------------------------------

    log_level: str = "INFO"

    retain_raw_http: bool = False

    # ---------------------------------------------------------
    # Validation
    # ---------------------------------------------------------

    def __post_init__(self) -> None:
        self.workspace_root = Path(self.workspace_root).expanduser()
        self.wordlist_root = Path(self.wordlist_root).expanduser()

        self.validate()

    def validate(self) -> None:
        """Validate all configuration values."""

        if not isinstance(self.user_agent, str) or not self.user_agent.strip():
            raise ConfigError("user_agent must be a non-empty string.")

        if (
            isinstance(self.request_timeout_seconds, bool)
            or not isinstance(self.request_timeout_seconds, (int, float))
            or self.request_timeout_seconds <= 0
            or not math.isfinite(float(self.request_timeout_seconds))
        ):
            raise ConfigError(
                "request_timeout_seconds must be a positive finite number."
            )

        if (
            isinstance(self.max_response_bytes, bool)
            or not isinstance(self.max_response_bytes, int)
            or self.max_response_bytes <= 0
        ):
            raise ConfigError(
                "max_response_bytes must be a positive integer."
            )

        if (
            isinstance(self.max_redirects, bool)
            or not isinstance(self.max_redirects, int)
            or self.max_redirects < 0
        ):
            raise ConfigError(
                "max_redirects must be a non-negative integer."
            )

        if not isinstance(self.allow_redirects, bool):
            raise ConfigError("allow_redirects must be a boolean.")

        if not isinstance(self.verify_tls, bool):
            raise ConfigError("verify_tls must be a boolean.")

        if not isinstance(self.retain_raw_http, bool):
            raise ConfigError("retain_raw_http must be a boolean.")

        if (
            isinstance(self.request_interval_seconds, bool)
            or not isinstance(self.request_interval_seconds, (int, float))
            or self.request_interval_seconds < 0
            or not math.isfinite(float(self.request_interval_seconds))
        ):
            raise ConfigError("request_interval_seconds must be finite.")

        if not isinstance(self.workspace_root, Path):
            raise ConfigError("workspace_root must be a valid path.")

        if not isinstance(self.wordlist_root, Path):
            raise ConfigError("wordlist_root must be a valid path.")

        if not isinstance(self.nmap_binary, str) or not self.nmap_binary.strip():
            raise ConfigError("nmap_binary must be a non-empty string.")

        if self.http_proxy is not None:
            if not isinstance(self.http_proxy, str) or not self.http_proxy.strip():
                raise ConfigError("http_proxy must be a non-empty URL or None.")
            try:
                parsed = urlsplit(self.http_proxy)
                if parsed.scheme not in {"http", "https"} or not parsed.hostname:
                    raise ConfigError("http_proxy must be a valid HTTP or HTTPS URL.")
                if parsed.username or parsed.password:
                    raise ConfigError("http_proxy must not contain credentials.")
                parsed.port
            except ValueError as exc:
                raise ConfigError(f"Invalid http_proxy URL: {exc}") from exc

        allowed_log_levels = {
            "DEBUG",
            "INFO",
            "WARNING",
            "ERROR",
            "CRITICAL",
        }

        if (
            not isinstance(self.log_level, str)
            or self.log_level.upper() not in allowed_log_levels
        ):
            raise ConfigError(
                f"log_level must be one of: "
                f"{', '.join(sorted(allowed_log_levels))}."
            )

        self.log_level = self.log_level.upper()

    # ---------------------------------------------------------
    # Serialization
    # ---------------------------------------------------------

    def to_dict(self) -> dict[str, Any]:
        """Convert configuration into JSON-compatible data."""

        data = asdict(self)

        data["workspace_root"] = str(self.workspace_root)
        data["wordlist_root"] = str(self.wordlist_root)

        return data

    # ---------------------------------------------------------
    # Loading
    # ---------------------------------------------------------

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "SilversurfConfig":
        """
        Construct configuration from a dictionary.

        Unknown keys are rejected to catch spelling mistakes
        and prevent silently ignored configuration options.
        """

        if not isinstance(data, dict):
            raise ConfigError("Configuration must be a JSON object.")

        allowed_keys = {
            field.name
            for field in fields(cls)
        }

        unknown_keys = set(data.keys()) - allowed_keys

        if unknown_keys:
            names = ", ".join(sorted(unknown_keys))

            raise ConfigError(
                f"Unknown configuration option(s): {names}"
            )

        try:
            return cls(**data)

        except (TypeError, ValueError) as exc:
            raise ConfigError(
                f"Invalid configuration: {exc}"
            ) from exc

    @classmethod
    def from_file(cls, config_path: str | Path) -> "SilversurfConfig":
        """
        Load configuration from a JSON file.

        Raises ConfigError if the file is missing, malformed,
        or contains invalid configuration.
        """

        path = Path(config_path).expanduser()

        if not path.exists():
            raise ConfigError(
                f"Configuration file does not exist: {path}"
            )

        if not path.is_file():
            raise ConfigError(
                f"Configuration path is not a file: {path}"
            )

        try:
            with path.open("r", encoding="utf-8") as file:
                data = json.load(file)

        except json.JSONDecodeError as exc:
            raise ConfigError(
                f"Invalid JSON in configuration file: {exc}"
            ) from exc

        except OSError as exc:
            raise ConfigError(
                f"Could not read configuration file: {exc}"
            ) from exc

        return cls.from_dict(data)


def load_config(
    config_path: str | Path | None = None,
) -> SilversurfConfig:
    """
    Load application configuration.

    If no path is supplied, return validated defaults.
    """

    if config_path is None:
        return SilversurfConfig()

    return SilversurfConfig.from_file(config_path)