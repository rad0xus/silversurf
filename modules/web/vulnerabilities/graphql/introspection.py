from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional


class GraphQLIntrospectionError(Exception):
    """Raised when GraphQL introspection analysis fails."""


class IntrospectionStatus(str, Enum):
    ENABLED = "enabled"
    DISABLED = "disabled"
    PARTIAL = "partial"
    ERROR = "error"
    INCONCLUSIVE = "inconclusive"


@dataclass(frozen=True)
class GraphQLTypeObservation:
    name: Optional[str]
    kind: Optional[str]
    description: Optional[str] = None
    fields: tuple[str, ...] = ()
    interfaces: tuple[str, ...] = ()
    enum_values: tuple[str, ...] = ()
    possible_types: tuple[str, ...] = ()


@dataclass(frozen=True)
class GraphQLDirectiveObservation:
    name: str
    locations: tuple[str, ...] = ()
    arguments: tuple[str, ...] = ()


@dataclass
class GraphQLIntrospectionAnalysis:
    status: IntrospectionStatus
    endpoint: Optional[str] = None
    query_type: Optional[str] = None
    mutation_type: Optional[str] = None
    subscription_type: Optional[str] = None
    types: list[GraphQLTypeObservation] = field(default_factory=list)
    directives: list[GraphQLDirectiveObservation] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    schema_observed: bool = False

    @property
    def type_count(self) -> int:
        return len(self.types)

    @property
    def has_mutations(self) -> bool:
        return self.mutation_type is not None

    @property
    def has_subscriptions(self) -> bool:
        return self.subscription_type is not None

    def summary(self) -> dict:
        return {
            "status": self.status.value,
            "endpoint": self.endpoint,
            "schema_observed": self.schema_observed,
            "query_type": self.query_type,
            "mutation_type": self.mutation_type,
            "subscription_type": self.subscription_type,
            "type_count": self.type_count,
            "directive_count": len(self.directives),
            "has_mutations": self.has_mutations,
            "has_subscriptions": self.has_subscriptions,
            "errors": list(self.errors),
            "warnings": list(self.warnings),
        }


class GraphQLIntrospectionAnalyzer:
    """
    Analyzes supplied GraphQL introspection responses.

    This class does not send requests or execute GraphQL operations.
    Introspection availability is an observation, not automatically a
    vulnerability. The caller is responsible for obtaining consent before
    requesting introspection data.
    """

    _DEFAULT_MAX_RESPONSE_BYTES = 2_000_000
    _DEFAULT_MAX_TYPES = 10_000
    _DEFAULT_MAX_FIELDS_PER_TYPE = 2_000
    _DEFAULT_MAX_DESCRIPTION_LENGTH = 2_000

    def __init__(
        self,
        max_response_bytes: int = _DEFAULT_MAX_RESPONSE_BYTES,
        max_types: int = _DEFAULT_MAX_TYPES,
        max_fields_per_type: int = _DEFAULT_MAX_FIELDS_PER_TYPE,
        max_description_length: int = _DEFAULT_MAX_DESCRIPTION_LENGTH,
    ) -> None:
        limits = {
            "max_response_bytes": max_response_bytes,
            "max_types": max_types,
            "max_fields_per_type": max_fields_per_type,
            "max_description_length": max_description_length,
        }

        for name, value in limits.items():
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise GraphQLIntrospectionError(
                    f"{name} must be a positive integer."
                )

        self.max_response_bytes = max_response_bytes
        self.max_types = max_types
        self.max_fields_per_type = max_fields_per_type
        self.max_description_length = max_description_length

    def analyze(
        self,
        response: Any,
        endpoint: Optional[str] = None,
    ) -> GraphQLIntrospectionAnalysis:
        """
        Analyze an already-obtained response body.

        response may be:
        - A JSON string.
        - A bytes object containing JSON.
        - A parsed dictionary representing the GraphQL response.
        """
        analysis = GraphQLIntrospectionAnalysis(
            status=IntrospectionStatus.INCONCLUSIVE,
            endpoint=endpoint,
        )

        try:
            payload = self._parse_response(response)
        except GraphQLIntrospectionError as exc:
            analysis.status = IntrospectionStatus.ERROR
            analysis.errors.append(str(exc))
            return analysis

        if not isinstance(payload, dict):
            analysis.status = IntrospectionStatus.ERROR
            analysis.errors.append(
                "GraphQL response must be a JSON object."
            )
            return analysis

        errors = payload.get("errors")
        data = payload.get("data")

        if errors is not None:
            if not isinstance(errors, list):
                analysis.warnings.append(
                    "The response contains a non-list errors property."
                )
            else:
                for error in errors[:50]:
                    message = self._extract_error_message(error)

                    if message:
                        analysis.errors.append(message)

        if not isinstance(data, dict):
            analysis.status = (
                IntrospectionStatus.ERROR
                if analysis.errors
                else IntrospectionStatus.INCONCLUSIVE
            )

            if data is None and not analysis.errors:
                analysis.warnings.append(
                    "The response contains no usable GraphQL data."
                )

            return analysis

        schema = data.get("__schema")

        if schema is None:
            analysis.status = (
                IntrospectionStatus.DISABLED
                if analysis.errors
                else IntrospectionStatus.INCONCLUSIVE
            )

            if analysis.errors:
                analysis.warnings.append(
                    "The response contains GraphQL errors but no usable "
                    "__schema object. This does not independently prove "
                    "that introspection is disabled."
                )
            else:
                analysis.warnings.append(
                    "No __schema object was present in the response."
                )

            return analysis

        if not isinstance(schema, dict):
            analysis.status = IntrospectionStatus.ERROR
            analysis.errors.append(
                "The __schema property is not a JSON object."
            )
            return analysis

        analysis.schema_observed = True

        self._analyze_root_types(schema, analysis)
        self._analyze_types(schema, analysis)
        self._analyze_directives(schema, analysis)

        if analysis.errors:
            analysis.status = IntrospectionStatus.PARTIAL
        else:
            analysis.status = IntrospectionStatus.ENABLED

        return analysis

    def analyze_http_response(
        self,
        response: Any,
    ) -> GraphQLIntrospectionAnalysis:
        """
        Convenience adapter for the project's shared HttpResponse object.
        """
        if not hasattr(response, "body"):
            raise GraphQLIntrospectionError(
                "HTTP response object does not expose a body attribute."
            )

        endpoint = getattr(response, "url", None)
        body = response.body

        if getattr(response, "truncated", False):
            analysis = GraphQLIntrospectionAnalysis(
                status=IntrospectionStatus.INCONCLUSIVE,
                endpoint=endpoint,
            )
            analysis.warnings.append(
                "The HTTP response body was truncated. Introspection "
                "analysis may be incomplete."
            )
            return analysis

        return self.analyze(body, endpoint=endpoint)

    def _parse_response(self, response: Any) -> dict:
        if isinstance(response, bytes):
            if len(response) > self.max_response_bytes:
                raise GraphQLIntrospectionError(
                    "Response exceeds the configured size limit."
                )

            try:
                response = response.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise GraphQLIntrospectionError(
                    "Response body is not valid UTF-8."
                ) from exc

        if isinstance(response, str):
            encoded_length = len(response.encode("utf-8"))

            if encoded_length > self.max_response_bytes:
                raise GraphQLIntrospectionError(
                    "Response exceeds the configured size limit."
                )

            try:
                response = json.loads(response)
            except json.JSONDecodeError as exc:
                raise GraphQLIntrospectionError(
                    f"Response is not valid JSON: {exc.msg}."
                ) from exc

        if not isinstance(response, dict):
            raise GraphQLIntrospectionError(
                "Response must be JSON text, bytes, or a dictionary."
            )

        return response

    @staticmethod
    def _extract_error_message(error: Any) -> Optional[str]:
        if not isinstance(error, dict):
            return None

        message = error.get("message")

        if not isinstance(message, str):
            return None

        message = re.sub(r"[\r\n\t]+", " ", message).strip()

        if not message:
            return None

        return message[:500]

    @staticmethod
    def _analyze_root_types(
        schema: dict,
        analysis: GraphQLIntrospectionAnalysis,
    ) -> None:
        root_properties = (
            ("queryType", "query_type"),
            ("mutationType", "mutation_type"),
            ("subscriptionType", "subscription_type"),
        )

        for source_key, target_key in root_properties:
            root_type = schema.get(source_key)

            if root_type is None:
                continue

            if not isinstance(root_type, dict):
                analysis.warnings.append(
                    f"{source_key} is not a valid object."
                )
                continue

            name = root_type.get("name")

            if isinstance(name, str) and name:
                setattr(analysis, target_key, name)
            else:
                analysis.warnings.append(
                    f"{source_key} does not contain a valid type name."
                )

    def _analyze_types(
        self,
        schema: dict,
        analysis: GraphQLIntrospectionAnalysis,
    ) -> None:
        raw_types = schema.get("types")

        if not isinstance(raw_types, list):
            analysis.warnings.append(
                "The introspection response does not contain a valid types list."
            )
            return

        if len(raw_types) > self.max_types:
            analysis.warnings.append(
                "The type list exceeds the configured limit and was truncated."
            )
            raw_types = raw_types[: self.max_types]

        for raw_type in raw_types:
            if not isinstance(raw_type, dict):
                analysis.warnings.append(
                    "An invalid type entry was ignored."
                )
                continue

            name = raw_type.get("name")
            kind = raw_type.get("kind")
            description = raw_type.get("description")

            if name is not None and not isinstance(name, str):
                analysis.warnings.append(
                    "A type with a non-string name was ignored."
                )
                continue

            if kind is not None and not isinstance(kind, str):
                analysis.warnings.append(
                    f"Type {name!r} has an invalid kind."
                )
                continue

            if description is not None and not isinstance(description, str):
                description = None
                analysis.warnings.append(
                    f"Type {name!r} has an invalid description."
                )

            if description is not None:
                description = description[: self.max_description_length]

            fields = self._extract_named_entries(
                raw_type.get("fields"),
                name,
                "fields",
                analysis,
            )

            interfaces = self._extract_named_entries(
                raw_type.get("interfaces"),
                name,
                "interfaces",
                analysis,
            )

            enum_values = self._extract_named_entries(
                raw_type.get("enumValues"),
                name,
                "enumValues",
                analysis,
            )

            possible_types = self._extract_named_entries(
                raw_type.get("possibleTypes"),
                name,
                "possibleTypes",
                analysis,
            )

            analysis.types.append(
                GraphQLTypeObservation(
                    name=name,
                    kind=kind,
                    description=description,
                    fields=fields,
                    interfaces=interfaces,
                    enum_values=enum_values,
                    possible_types=possible_types,
                )
            )

    def _extract_named_entries(
        self,
        entries: Any,
        type_name: Optional[str],
        property_name: str,
        analysis: GraphQLIntrospectionAnalysis,
    ) -> tuple[str, ...]:
        if entries is None:
            return ()

        if not isinstance(entries, list):
            analysis.warnings.append(
                f"{property_name} for type {type_name!r} is not a list."
            )
            return ()

        if len(entries) > self.max_fields_per_type:
            analysis.warnings.append(
                f"{property_name} for type {type_name!r} exceeds the "
                "configured limit and was truncated."
            )
            entries = entries[: self.max_fields_per_type]

        names = []

        for entry in entries:
            if not isinstance(entry, dict):
                continue

            name = entry.get("name")

            if isinstance(name, str) and name:
                names.append(name)

        return tuple(names)

    def _analyze_directives(
        self,
        schema: dict,
        analysis: GraphQLIntrospectionAnalysis,
    ) -> None:
        raw_directives = schema.get("directives")

        if raw_directives is None:
            return

        if not isinstance(raw_directives, list):
            analysis.warnings.append(
                "The directives property is not a list."
            )
            return

        for raw_directive in raw_directives:
            if not isinstance(raw_directive, dict):
                continue

            name = raw_directive.get("name")

            if not isinstance(name, str) or not name:
                continue

            locations = self._extract_named_entries(
                raw_directive.get("locations"),
                f"directive {name}",
                "locations",
                analysis,
            )

            arguments = self._extract_named_entries(
                raw_directive.get("args"),
                f"directive {name}",
                "arguments",
                analysis,
            )

            analysis.directives.append(
                GraphQLDirectiveObservation(
                    name=name,
                    locations=locations,
                    arguments=arguments,
                )
            )