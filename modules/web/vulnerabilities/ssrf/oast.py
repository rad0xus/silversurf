from __future__ import annotations

import secrets
import string
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional
from urllib.parse import quote, urlsplit, urlunsplit


class OASTError(Exception):
    """Raised when OAST configuration or tracking fails."""


class OASTRegistrationStatus(str, Enum):
    REGISTERED = "registered"
    EXPIRED = "expired"
    OBSERVED = "observed"
    CANCELLED = "cancelled"


class OASTInteractionType(str, Enum):
    DNS = "dns"
    HTTP = "http"
    HTTPS = "https"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class OASTRegistration:
    token: str
    callback_url: str
    created_at: str
    purpose: str
    status: OASTRegistrationStatus = OASTRegistrationStatus.REGISTERED


@dataclass(frozen=True)
class OASTInteraction:
    token: str
    interaction_type: OASTInteractionType
    observed_at: str
    source_description: Optional[str] = None
    evidence_reference: Optional[str] = None


@dataclass
class OASTReport:
    provider_url: str
    registrations: list[OASTRegistration] = field(default_factory=list)
    interactions: list[OASTInteraction] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def registration_count(self) -> int:
        return len(self.registrations)

    @property
    def interaction_count(self) -> int:
        return len(self.interactions)

    @property
    def observed_tokens(self) -> set[str]:
        return {item.token for item in self.interactions}

    def summary(self) -> dict[str, Any]:
        return {
            "provider_url": self.provider_url,
            "registration_count": self.registration_count,
            "interaction_count": self.interaction_count,
            "registrations": [
                {
                    **asdict(item),
                    "status": item.status.value,
                }
                for item in self.registrations
            ],
            "interactions": [
                {
                    **asdict(item),
                    "interaction_type": item.interaction_type.value,
                }
                for item in self.interactions
            ],
            "warnings": list(self.warnings),
        }


class OASTManager:
    """
    Manages identifiers for an explicitly configured OAST provider.

    This class does not contact the provider, create remote sessions,
    run a listener, or send requests to targets.

    The caller must independently configure and authorize the provider.
    Registration requires explicit approval. Interactions must be
    supplied by the user or an approved provider integration.
    """

    _DEFAULT_MAX_REGISTRATIONS = 100
    _DEFAULT_TOKEN_LENGTH = 24

    def __init__(
        self,
        provider_url: str,
        max_registrations: int = _DEFAULT_MAX_REGISTRATIONS,
        token_length: int = _DEFAULT_TOKEN_LENGTH,
    ) -> None:
        if not isinstance(provider_url, str) or not provider_url.strip():
            raise OASTError("provider_url must be a non-empty string.")

        if (
            isinstance(max_registrations, bool)
            or not isinstance(max_registrations, int)
            or max_registrations <= 0
        ):
            raise OASTError(
                "max_registrations must be a positive integer."
            )

        if (
            isinstance(token_length, bool)
            or not isinstance(token_length, int)
            or not 16 <= token_length <= 64
        ):
            raise OASTError(
                "token_length must be an integer between 16 and 64."
            )

        self.provider_url = self._validate_provider_url(provider_url)
        self.max_registrations = max_registrations
        self.token_length = token_length

        self._registrations: dict[str, OASTRegistration] = {}
        self._interactions: list[OASTInteraction] = []

    def register(
        self,
        purpose: str,
        approved: bool = False,
    ) -> OASTRegistration:
        """
        Create a local callback identifier.

        approved must represent an explicit user approval obtained
        by the application before calling this method.
        """
        if approved is not True:
            raise OASTError(
                "Explicit approval is required before registering an OAST identifier."
            )

        if not isinstance(purpose, str) or not purpose.strip():
            raise OASTError("purpose must be a non-empty string.")

        if len(purpose) > 256:
            raise OASTError("purpose exceeds the maximum length.")

        if len(self._registrations) >= self.max_registrations:
            raise OASTError(
                "The configured OAST registration limit has been reached."
            )

        token = self._generate_token()
        callback_url = self._build_callback_url(token)

        registration = OASTRegistration(
            token=token,
            callback_url=callback_url,
            created_at=self._now(),
            purpose=purpose.strip(),
        )

        self._registrations[token] = registration
        return registration

    def record_interaction(
        self,
        token: str,
        interaction_type: OASTInteractionType,
        source_description: Optional[str] = None,
        evidence_reference: Optional[str] = None,
        observed_at: Optional[str] = None,
    ) -> OASTInteraction:
        """
        Record an interaction reported by an approved OAST provider
        or entered manually by the user.

        This method does not verify the provider's report independently.
        """
        if not isinstance(token, str) or token not in self._registrations:
            raise OASTError("Unknown OAST registration token.")

        if not isinstance(interaction_type, OASTInteractionType):
            raise OASTError(
                "interaction_type must be an OASTInteractionType."
            )

        if source_description is not None:
            if not isinstance(source_description, str):
                raise OASTError(
                    "source_description must be a string or None."
                )
            if len(source_description) > 512:
                raise OASTError(
                    "source_description exceeds the maximum length."
                )

        if evidence_reference is not None:
            if not isinstance(evidence_reference, str):
                raise OASTError(
                    "evidence_reference must be a string or None."
                )
            if len(evidence_reference) > 128:
                raise OASTError(
                    "evidence_reference exceeds the maximum length."
                )

        timestamp = observed_at or self._now()

        if not isinstance(timestamp, str) or not timestamp.strip():
            raise OASTError(
                "observed_at must be a non-empty timestamp string."
            )

        interaction = OASTInteraction(
            token=token,
            interaction_type=interaction_type,
            observed_at=timestamp,
            source_description=source_description,
            evidence_reference=evidence_reference,
        )

        self._interactions.append(interaction)
        self._mark_observed(token)

        return interaction

    def cancel(self, token: str) -> OASTRegistration:
        registration = self._registrations.get(token)

        if registration is None:
            raise OASTError("Unknown OAST registration token.")

        if registration.status == OASTRegistrationStatus.OBSERVED:
            raise OASTError(
                "A registration with recorded interactions cannot be cancelled."
            )

        updated = OASTRegistration(
            token=registration.token,
            callback_url=registration.callback_url,
            created_at=registration.created_at,
            purpose=registration.purpose,
            status=OASTRegistrationStatus.CANCELLED,
        )

        self._registrations[token] = updated
        return updated

    def expire(self, token: str) -> OASTRegistration:
        registration = self._registrations.get(token)

        if registration is None:
            raise OASTError("Unknown OAST registration token.")

        if registration.status == OASTRegistrationStatus.OBSERVED:
            raise OASTError(
                "A registration with recorded interactions cannot be expired."
            )

        updated = OASTRegistration(
            token=registration.token,
            callback_url=registration.callback_url,
            created_at=registration.created_at,
            purpose=registration.purpose,
            status=OASTRegistrationStatus.EXPIRED,
        )

        self._registrations[token] = updated
        return updated

    def get_registration(
        self,
        token: str,
    ) -> Optional[OASTRegistration]:
        return self._registrations.get(token)

    def get_interactions(
        self,
        token: Optional[str] = None,
    ) -> list[OASTInteraction]:
        if token is None:
            return list(self._interactions)

        if token not in self._registrations:
            raise OASTError("Unknown OAST registration token.")

        return [
            item
            for item in self._interactions
            if item.token == token
        ]

    def get_report(self) -> OASTReport:
        report = OASTReport(
            provider_url=self.provider_url,
            registrations=list(self._registrations.values()),
            interactions=list(self._interactions),
        )

        if not self._registrations:
            report.warnings.append(
                "No OAST identifiers have been registered."
            )

        if self._registrations and not self._interactions:
            report.warnings.append(
                "No interactions have been recorded. "
                "This does not establish that the target is not vulnerable."
            )

        report.warnings.append(
            "Recorded interactions are observations, not automatic proof "
            "of SSRF. Correlate them with the exact test, target behavior, "
            "and independent evidence."
        )

        return report

    def _build_callback_url(self, token: str) -> str:
        parsed = urlsplit(self.provider_url)
        encoded_token = quote(token, safe="")

        base_path = parsed.path.rstrip("/")
        callback_path = f"{base_path}/{encoded_token}"

        return urlunsplit(
            (
                parsed.scheme,
                parsed.netloc,
                callback_path,
                "",
                "",
            )
        )

    def _generate_token(self) -> str:
        alphabet = string.ascii_lowercase + string.digits

        while True:
            token = "".join(
                secrets.choice(alphabet)
                for _ in range(self.token_length)
            )

            if token not in self._registrations:
                return token

    def _mark_observed(self, token: str) -> None:
        registration = self._registrations[token]

        if registration.status != OASTRegistrationStatus.REGISTERED:
            return

        self._registrations[token] = OASTRegistration(
            token=registration.token,
            callback_url=registration.callback_url,
            created_at=registration.created_at,
            purpose=registration.purpose,
            status=OASTRegistrationStatus.OBSERVED,
        )

    @staticmethod
    def _validate_provider_url(value: str) -> str:
        candidate = value.strip()

        if any(ord(character) < 32 for character in candidate):
            raise OASTError(
                "Provider URL contains unsupported control characters."
            )

        try:
            parsed = urlsplit(candidate)
            _ = parsed.port
        except ValueError as exc:
            raise OASTError("Provider URL is malformed.") from exc

        if parsed.scheme.lower() != "https":
            raise OASTError(
                "OAST provider URL must use HTTPS."
            )

        if not parsed.hostname:
            raise OASTError(
                "OAST provider URL must contain a hostname."
            )

        if parsed.username is not None or parsed.password is not None:
            raise OASTError(
                "Provider URL must not contain embedded credentials."
            )

        if parsed.query or parsed.fragment:
            raise OASTError(
                "Provider URL must not contain a query string or fragment."
            )

        if parsed.hostname.lower() == "localhost":
            raise OASTError(
                "A localhost address cannot be used as the OAST provider."
            )

        try:
            import ipaddress

            address = ipaddress.ip_address(parsed.hostname)

            if not address.is_global:
                raise OASTError(
                    "OAST provider IP address must be globally routable."
                )
        except ValueError:
            pass

        return urlunsplit(
            (
                "https",
                parsed.netloc,
                parsed.path.rstrip("/"),
                "",
                "",
            )
        )

    @staticmethod
    def _now() -> str:
        return datetime.now(timezone.utc).isoformat()