from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional

from .introspection import (
    GraphQLIntrospectionAnalysis,
    GraphQLTypeObservation,
)


class GraphQLSchemaAnalysisError(Exception):
    """Raised when GraphQL schema analysis fails."""


class GraphQLSchemaRisk(str, Enum):
    SENSITIVE_FIELD = "sensitive_field"
    ADMINISTRATIVE_FIELD = "administrative_field"
    INTERNAL_TYPE = "internal_type"
    MUTATION_SURFACE = "mutation_surface"
    SUBSCRIPTION_SURFACE = "subscription_surface"
    CUSTOM_SCALAR = "custom_scalar"
    DEPRECATED_FIELD = "deprecated_field"
    DESCRIPTION_DISCLOSURE = "description_disclosure"


@dataclass(frozen=True)
class GraphQLSchemaSignal:
    risk: GraphQLSchemaRisk
    type_name: Optional[str]
    member_name: Optional[str]
    description: str
    confidence: str = "low"


@dataclass
class GraphQLSchemaAnalysis:
    endpoint: Optional[str] = None
    type_count: int = 0
    field_count: int = 0
    query_root: Optional[str] = None
    mutation_root: Optional[str] = None
    subscription_root: Optional[str] = None
    signals: list[GraphQLSchemaSignal] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def signal_count(self) -> int:
        return len(self.signals)

    def summary(self) -> dict:
        return {
            "endpoint": self.endpoint,
            "type_count": self.type_count,
            "field_count": self.field_count,
            "query_root": self.query_root,
            "mutation_root": self.mutation_root,
            "subscription_root": self.subscription_root,
            "signal_count": self.signal_count,
            "signals": [
                {
                    "risk": signal.risk.value,
                    "type_name": signal.type_name,
                    "member_name": signal.member_name,
                    "description": signal.description,
                    "confidence": signal.confidence,
                }
                for signal in self.signals
            ],
            "warnings": list(self.warnings),
        }


class GraphQLSchemaAnalyzer:
    """
    Performs passive structural and heuristic analysis of an observed
    GraphQL schema.

    Signals identify areas for manual review. Field names, descriptions,
    mutations, and custom scalars do not independently establish a
    vulnerability or an authorization weakness.
    """

    _SENSITIVE_TERMS = (
        "password",
        "passwd",
        "secret",
        "token",
        "credential",
        "api_key",
        "apikey",
        "private_key",
        "authorization",
        "access_token",
        "refresh_token",
        "session",
    )

    _ADMIN_TERMS = (
        "admin",
        "administrator",
        "role",
        "permission",
        "privilege",
        "user_role",
        "grant",
        "revoke",
        "moderator",
    )

    _INTERNAL_TYPE_TERMS = (
        "internal",
        "debug",
        "config",
        "configuration",
        "system",
        "environment",
        "audit",
        "log",
        "secret",
        "credential",
    )

    def analyze(
        self,
        introspection: GraphQLIntrospectionAnalysis,
    ) -> GraphQLSchemaAnalysis:
        if not isinstance(introspection, GraphQLIntrospectionAnalysis):
            raise GraphQLSchemaAnalysisError(
                "introspection must be a GraphQLIntrospectionAnalysis instance."
            )

        result = GraphQLSchemaAnalysis(
            endpoint=introspection.endpoint,
            type_count=len(introspection.types),
            query_root=introspection.query_type,
            mutation_root=introspection.mutation_type,
            subscription_root=introspection.subscription_type,
            warnings=list(introspection.warnings),
        )

        if not introspection.schema_observed:
            result.warnings.append(
                "No usable schema was observed. Structural analysis was skipped."
            )
            return result

        if not introspection.types:
            result.warnings.append(
                "The schema contains no usable type observations."
            )

        self._analyze_roots(introspection, result)

        for graph_type in introspection.types:
            self._analyze_type(graph_type, result)

        return result

    def _analyze_roots(
        self,
        introspection: GraphQLIntrospectionAnalysis,
        result: GraphQLSchemaAnalysis,
    ) -> None:
        if introspection.mutation_type:
            result.signals.append(
                GraphQLSchemaSignal(
                    risk=GraphQLSchemaRisk.MUTATION_SURFACE,
                    type_name=introspection.mutation_type,
                    member_name=None,
                    description=(
                        "The schema exposes a mutation root. Review individual "
                        "operations for authorization, state-change impact, "
                        "and CSRF protections."
                    ),
                    confidence="medium",
                )
            )

        if introspection.subscription_type:
            result.signals.append(
                GraphQLSchemaSignal(
                    risk=GraphQLSchemaRisk.SUBSCRIPTION_SURFACE,
                    type_name=introspection.subscription_type,
                    member_name=None,
                    description=(
                        "The schema exposes a subscription root. Review "
                        "subscription authorization and data exposure manually."
                    ),
                    confidence="low",
                )
            )

    def _analyze_type(
        self,
        graph_type: GraphQLTypeObservation,
        result: GraphQLSchemaAnalysis,
    ) -> None:
        if not isinstance(graph_type, GraphQLTypeObservation):
            result.warnings.append(
                "An invalid type observation was skipped."
            )
            return

        type_name = graph_type.name or ""
        normalized_type = type_name.lower()

        result.field_count += len(graph_type.fields)

        if self._contains_term(
            normalized_type,
            self._INTERNAL_TYPE_TERMS,
        ):
            result.signals.append(
                GraphQLSchemaSignal(
                    risk=GraphQLSchemaRisk.INTERNAL_TYPE,
                    type_name=type_name,
                    member_name=None,
                    description=(
                        "The type name contains an internal or operational "
                        "indicator. Review whether the type exposes "
                        "unintended implementation details."
                    ),
                    confidence="low",
                )
            )

        if graph_type.kind == "SCALAR" and type_name not in {
            "String",
            "Int",
            "Float",
            "Boolean",
            "ID",
        }:
            result.signals.append(
                GraphQLSchemaSignal(
                    risk=GraphQLSchemaRisk.CUSTOM_SCALAR,
                    type_name=type_name,
                    member_name=None,
                    description=(
                        "A custom scalar is defined. Review its serialization "
                        "and validation behavior if it is used by sensitive "
                        "operations."
                    ),
                    confidence="low",
                )
            )

        for field_name in graph_type.fields:
            normalized_field = field_name.lower()

            if self._contains_term(
                normalized_field,
                self._SENSITIVE_TERMS,
            ):
                result.signals.append(
                    GraphQLSchemaSignal(
                        risk=GraphQLSchemaRisk.SENSITIVE_FIELD,
                        type_name=type_name,
                        member_name=field_name,
                        description=(
                            "The field name suggests sensitive information. "
                            "Review data classification and field-level "
                            "authorization."
                        ),
                        confidence="low",
                    )
                )

            if self._contains_term(
                normalized_field,
                self._ADMIN_TERMS,
            ):
                result.signals.append(
                    GraphQLSchemaSignal(
                        risk=GraphQLSchemaRisk.ADMINISTRATIVE_FIELD,
                        type_name=type_name,
                        member_name=field_name,
                        description=(
                            "The field name suggests an administrative or "
                            "permission-related operation. Review authorization "
                            "requirements and role enforcement."
                        ),
                        confidence="low",
                    )
                )

        description = graph_type.description

        if description and self._contains_term(
            description.lower(),
            self._INTERNAL_TYPE_TERMS,
        ):
            result.signals.append(
                GraphQLSchemaSignal(
                    risk=GraphQLSchemaRisk.DESCRIPTION_DISCLOSURE,
                    type_name=type_name,
                    member_name=None,
                    description=(
                        "The type description contains internal or operational "
                        "terminology. Review whether the disclosed information "
                        "is sensitive."
                    ),
                    confidence="low",
                )
            )

    @staticmethod
    def _contains_term(value: str, terms: tuple[str, ...]) -> bool:
        normalized = value.replace("-", "_").replace(" ", "_")

        return any(term in normalized for term in terms)