from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional, Sequence


class GraphQLAuthorizationError(Exception):
    """Raised when GraphQL authorization analysis fails."""


class GraphQLAccessOutcome(str, Enum):
    ALLOWED = "allowed"
    DENIED = "denied"
    NOT_FOUND = "not_found"
    ERROR = "error"
    INCONCLUSIVE = "inconclusive"


class GraphQLAuthorizationStatus(str, Enum):
    CONSISTENT = "consistent"
    POTENTIAL_BYPASS = "potential_bypass"
    INCONSISTENT = "inconsistent"
    INCONCLUSIVE = "inconclusive"


@dataclass(frozen=True)
class GraphQLAccessObservation:
    """
    Records the outcome of an already-performed GraphQL operation.

    principal identifies the authorized test identity or role. It must not
    contain credentials, session tokens, or other authentication secrets.
    """

    principal: str
    operation_name: Optional[str]
    field_name: str
    outcome: GraphQLAccessOutcome
    response_fingerprint: Optional[str] = None
    returned_data: bool = False
    expected_access: Optional[bool] = None
    evidence_id: Optional[str] = None
    notes: str = ""


@dataclass(frozen=True)
class GraphQLAuthorizationSignal:
    status: GraphQLAuthorizationStatus
    field_name: str
    principals: tuple[str, ...]
    description: str
    evidence_ids: tuple[str, ...] = ()


@dataclass
class GraphQLAuthorizationAnalysis:
    observations_analyzed: int = 0
    signals: list[GraphQLAuthorizationSignal] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def signal_count(self) -> int:
        return len(self.signals)

    @property
    def potential_bypass_count(self) -> int:
        return sum(
            signal.status == GraphQLAuthorizationStatus.POTENTIAL_BYPASS
            for signal in self.signals
        )

    def summary(self) -> dict:
        return {
            "observations_analyzed": self.observations_analyzed,
            "signal_count": self.signal_count,
            "potential_bypass_count": self.potential_bypass_count,
            "signals": [
                {
                    "status": signal.status.value,
                    "field_name": signal.field_name,
                    "principals": list(signal.principals),
                    "description": signal.description,
                    "evidence_ids": list(signal.evidence_ids),
                }
                for signal in self.signals
            ],
            "warnings": list(self.warnings),
        }


class GraphQLAuthorizationAnalyzer:
    """
    Compares supplied GraphQL access observations across authorized test
    identities.

    The analyzer does not send requests, enumerate identifiers, execute
    mutations, or establish authorization vulnerabilities by itself.

    A potential bypass requires an observation that explicitly records
    unexpected access. The caller must establish expected permissions from
    the application's intended access-control model.
    """

    def analyze(
        self,
        observations: Sequence[GraphQLAccessObservation],
    ) -> GraphQLAuthorizationAnalysis:
        if isinstance(observations, (str, bytes)) or not isinstance(
            observations, Sequence
        ):
            raise GraphQLAuthorizationError(
                "observations must be a sequence of GraphQLAccessObservation objects."
            )

        result = GraphQLAuthorizationAnalysis(
            observations_analyzed=len(observations)
        )

        grouped: dict[str, list[GraphQLAccessObservation]] = {}

        for index, observation in enumerate(observations):
            if not isinstance(observation, GraphQLAccessObservation):
                result.warnings.append(
                    f"Observation at index {index} has an invalid type and was skipped."
                )
                result.observations_analyzed -= 1
                continue

            validation_error = self._validate_observation(observation)

            if validation_error:
                result.warnings.append(
                    f"Observation at index {index} was skipped: {validation_error}"
                )
                result.observations_analyzed -= 1
                continue

            grouped.setdefault(observation.field_name, []).append(observation)

        for field_name, field_observations in grouped.items():
            self._analyze_field(
                field_name,
                field_observations,
                result,
            )

        return result

    def _analyze_field(
        self,
        field_name: str,
        observations: list[GraphQLAccessObservation],
        result: GraphQLAuthorizationAnalysis,
    ) -> None:
        unexpected_access = [
            observation
            for observation in observations
            if observation.expected_access is False
            and observation.outcome == GraphQLAccessOutcome.ALLOWED
            and observation.returned_data
        ]

        unexpected_denial = [
            observation
            for observation in observations
            if observation.expected_access is True
            and observation.outcome in {
                GraphQLAccessOutcome.DENIED,
                GraphQLAccessOutcome.NOT_FOUND,
            }
        ]

        if unexpected_access:
            principals = tuple(
                dict.fromkeys(
                    observation.principal
                    for observation in unexpected_access
                )
            )

            evidence_ids = self._collect_evidence_ids(unexpected_access)

            result.signals.append(
                GraphQLAuthorizationSignal(
                    status=GraphQLAuthorizationStatus.POTENTIAL_BYPASS,
                    field_name=field_name,
                    principals=principals,
                    description=(
                        "An observation returned data to a principal whose "
                        "expected access was explicitly recorded as denied. "
                        "Verify the intended permission model and confirm "
                        "that the returned data belongs to the protected "
                        "resource."
                    ),
                    evidence_ids=evidence_ids,
                )
            )

        if unexpected_denial:
            principals = tuple(
                dict.fromkeys(
                    observation.principal
                    for observation in unexpected_denial
                )
            )

            evidence_ids = self._collect_evidence_ids(unexpected_denial)

            result.signals.append(
                GraphQLAuthorizationSignal(
                    status=GraphQLAuthorizationStatus.INCONSISTENT,
                    field_name=field_name,
                    principals=principals,
                    description=(
                        "An observation denied access to a principal whose "
                        "expected access was explicitly recorded as allowed. "
                        "Review role configuration, resource ownership, "
                        "and test conditions."
                    ),
                    evidence_ids=evidence_ids,
                )
            )

        self._check_unexpected_data_variation(
            field_name,
            observations,
            result,
        )

        if not unexpected_access and not unexpected_denial:
            if any(
                observation.expected_access is None
                or observation.outcome == GraphQLAccessOutcome.INCONCLUSIVE
                for observation in observations
            ):
                result.warnings.append(
                    f"Authorization expectations or outcomes for "
                    f"{field_name!r} are incomplete."
                )

    def _check_unexpected_data_variation(
        self,
        field_name: str,
        observations: list[GraphQLAccessObservation],
        result: GraphQLAuthorizationAnalysis,
    ) -> None:
        """
        Detects response differences that may warrant review.

        Different response fingerprints do not prove an authorization flaw.
        Differences can be caused by legitimate principal-specific data,
        dynamic values, errors, or response normalization.
        """
        comparable = [
            observation
            for observation in observations
            if observation.response_fingerprint
            and observation.outcome == GraphQLAccessOutcome.ALLOWED
            and observation.returned_data
        ]

        if len(comparable) < 2:
            return

        fingerprints = {
            observation.response_fingerprint
            for observation in comparable
        }

        if len(fingerprints) <= 1:
            return

        principals = tuple(
            dict.fromkeys(
                observation.principal
                for observation in comparable
            )
        )

        result.signals.append(
            GraphQLAuthorizationSignal(
                status=GraphQLAuthorizationStatus.INCONCLUSIVE,
                field_name=field_name,
                principals=principals,
                description=(
                    "Authorized principals received different response "
                    "fingerprints for this field. Review normalized response "
                    "content and resource ownership before drawing an "
                    "authorization conclusion."
                ),
                evidence_ids=self._collect_evidence_ids(comparable),
            )
        )

    @staticmethod
    def _validate_observation(
        observation: GraphQLAccessObservation,
    ) -> Optional[str]:
        if not isinstance(observation.principal, str) or not observation.principal.strip():
            return "principal must be a non-empty string."

        if not isinstance(observation.field_name, str) or not observation.field_name.strip():
            return "field_name must be a non-empty string."

        if not isinstance(observation.outcome, GraphQLAccessOutcome):
            return "outcome must be a GraphQLAccessOutcome."

        if observation.expected_access is not None and not isinstance(
            observation.expected_access, bool
        ):
            return "expected_access must be True, False, or None."

        if not isinstance(observation.returned_data, bool):
            return "returned_data must be a boolean."

        if (
            observation.operation_name is not None
            and not isinstance(observation.operation_name, str)
        ):
            return "operation_name must be a string or None."

        if (
            observation.response_fingerprint is not None
            and not isinstance(observation.response_fingerprint, str)
        ):
            return "response_fingerprint must be a string or None."

        if (
            observation.evidence_id is not None
            and not isinstance(observation.evidence_id, str)
        ):
            return "evidence_id must be a string or None."

        if not isinstance(observation.notes, str):
            return "notes must be a string."

        return None

    @staticmethod
    def _collect_evidence_ids(
        observations: Sequence[GraphQLAccessObservation],
    ) -> tuple[str, ...]:
        return tuple(
            dict.fromkeys(
                observation.evidence_id
                for observation in observations
                if observation.evidence_id
            )
        )