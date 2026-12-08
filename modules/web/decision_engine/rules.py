from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional


class RuleError(ValueError):
    """Raised when a decision rule is invalid."""


class RuleOperator(str, Enum):
    EXISTS = "exists"
    EQUALS = "equals"
    NOT_EQUALS = "not_equals"
    CONTAINS = "contains"
    NOT_CONTAINS = "not_contains"
    MATCHES_ANY = "matches_any"
    GREATER_THAN = "greater_than"
    LESS_THAN = "less_than"
    IN = "in"
    NOT_IN = "not_in"


class RulePriority(str, Enum):
    LOW = "low"
    NORMAL = "normal"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass(frozen=True)
class RuleCondition:
    """
    A single condition evaluated against structured assessment context.

    Paths use dot notation, for example:
        response.status_code
        form.has_password_field
        headers.content_type

    Conditions never execute arbitrary Python expressions.
    """

    field_path: str
    operator: RuleOperator
    expected_value: Any = None

    def __post_init__(self) -> None:
        if not isinstance(self.field_path, str) or not self.field_path.strip():
            raise RuleError("Condition field_path cannot be empty")

        if self.field_path.startswith(".") or self.field_path.endswith("."):
            raise RuleError("Invalid condition field_path")

        if any(not part for part in self.field_path.split(".")):
            raise RuleError("Condition field_path contains an empty segment")

        if not isinstance(self.operator, RuleOperator):
            raise RuleError("Condition operator must be a RuleOperator")

        if self.operator in {
            RuleOperator.CONTAINS,
            RuleOperator.NOT_CONTAINS,
            RuleOperator.MATCHES_ANY,
            RuleOperator.IN,
            RuleOperator.NOT_IN,
        }:
            if not isinstance(self.expected_value, (list, tuple, set, str)):
                raise RuleError(
                    f"{self.operator.value} requires a collection or string"
                )

    def evaluate(self, context: dict[str, Any]) -> bool:
        """Evaluate this condition against a dictionary context."""
        if not isinstance(context, dict):
            raise RuleError("Rule context must be a dictionary")

        exists, actual = _resolve_path(context, self.field_path)

        if self.operator == RuleOperator.EXISTS:
            expected = True if self.expected_value is None else bool(
                self.expected_value
            )
            return exists is expected

        if not exists:
            return False

        expected = self.expected_value

        if self.operator == RuleOperator.EQUALS:
            return actual == expected

        if self.operator == RuleOperator.NOT_EQUALS:
            return actual != expected

        if self.operator == RuleOperator.CONTAINS:
            try:
                return expected in actual
            except TypeError:
                return False

        if self.operator == RuleOperator.NOT_CONTAINS:
            try:
                return expected not in actual
            except TypeError:
                return False

        if self.operator == RuleOperator.MATCHES_ANY:
            try:
                return any(item in actual for item in expected)
            except TypeError:
                return False

        if self.operator == RuleOperator.GREATER_THAN:
            try:
                return actual > expected
            except TypeError:
                return False

        if self.operator == RuleOperator.LESS_THAN:
            try:
                return actual < expected
            except TypeError:
                return False

        if self.operator == RuleOperator.IN:
            try:
                return actual in expected
            except TypeError:
                return False

        if self.operator == RuleOperator.NOT_IN:
            try:
                return actual not in expected
            except TypeError:
                return False

        raise RuleError(
            f"Unsupported rule operator: {self.operator.value}"
        )


@dataclass(frozen=True)
class DecisionRule:
    """A reusable rule that identifies a possible investigation path."""

    rule_id: str
    name: str
    description: str
    conditions: tuple[RuleCondition, ...]
    module: str
    priority: RulePriority = RulePriority.NORMAL
    rationale: str = ""
    instructions: Optional[str] = None
    tags: tuple[str, ...] = field(default_factory=tuple)
    enabled: bool = True
    require_all_conditions: bool = True

    def __post_init__(self) -> None:
        if not isinstance(self.rule_id, str) or not self.rule_id.strip():
            raise RuleError("Rule ID cannot be empty")

        if not isinstance(self.name, str) or not self.name.strip():
            raise RuleError("Rule name cannot be empty")

        if not isinstance(self.description, str):
            raise RuleError("Rule description must be a string")

        if not isinstance(self.module, str) or not self.module.strip():
            raise RuleError("Rule module cannot be empty")

        if not isinstance(self.conditions, tuple):
            raise RuleError("Rule conditions must be a tuple")

        if not self.conditions:
            raise RuleError("A decision rule needs at least one condition")

        if not all(
            isinstance(condition, RuleCondition)
            for condition in self.conditions
        ):
            raise RuleError("Rule contains an invalid condition")

        if not isinstance(self.priority, RulePriority):
            raise RuleError("Invalid rule priority")

        if not isinstance(self.enabled, bool):
            raise RuleError("Rule enabled flag must be a boolean")

        if not isinstance(self.require_all_conditions, bool):
            raise RuleError(
                "require_all_conditions must be a boolean"
            )


@dataclass(frozen=True)
class RuleMatch:
    """Result of evaluating one decision rule."""

    rule_id: str
    rule_name: str
    module: str
    priority: RulePriority
    matched_conditions: tuple[str, ...]
    failed_conditions: tuple[str, ...]
    rationale: str
    instructions: Optional[str] = None
    tags: tuple[str, ...] = ()

    @property
    def fully_matched(self) -> bool:
        return not self.failed_conditions

    def summary(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "module": self.module,
            "priority": self.priority.value,
            "matched_conditions": list(self.matched_conditions),
            "failed_conditions": list(self.failed_conditions),
            "fully_matched": self.fully_matched,
            "rationale": self.rationale,
            "tags": list(self.tags),
        }


@dataclass(frozen=True)
class RuleEvaluation:
    """Collection of rule matches produced from one context evaluation."""

    evaluated_count: int
    matches: tuple[RuleMatch, ...]
    skipped_count: int = 0

    @property
    def matched_count(self) -> int:
        return len(self.matches)

    @property
    def has_matches(self) -> bool:
        return bool(self.matches)

    def by_module(self, module: str) -> tuple[RuleMatch, ...]:
        return tuple(
            match
            for match in self.matches
            if match.module == module
        )

    def summary(self) -> dict[str, Any]:
        return {
            "evaluated_count": self.evaluated_count,
            "matched_count": self.matched_count,
            "skipped_count": self.skipped_count,
            "matched_modules": sorted({
                match.module for match in self.matches
            }),
        }


def _resolve_path(
    context: dict[str, Any],
    field_path: str,
) -> tuple[bool, Any]:
    """Resolve a dotted path through dictionaries and object attributes."""
    current: Any = context

    for segment in field_path.split("."):
        if isinstance(current, dict):
            if segment not in current:
                return False, None

            current = current[segment]
            continue

        if isinstance(current, (list, tuple)):
            if not segment.isdigit():
                return False, None

            index = int(segment)

            if index >= len(current):
                return False, None

            current = current[index]
            continue

        if hasattr(current, segment):
            try:
                current = getattr(current, segment)
            except Exception:
                return False, None
            continue

        return False, None

    return True, current


class RuleEngine:
    """
    Register and evaluate contextual decision rules.

    Rules identify investigation candidates. A match is not proof of a
    vulnerability and must not automatically create a confirmed finding.
    """

    def __init__(self) -> None:
        self._rules: dict[str, DecisionRule] = {}

    def register(self, rule: DecisionRule) -> None:
        """Register a rule using its unique rule ID."""
        if not isinstance(rule, DecisionRule):
            raise RuleError("Expected a DecisionRule instance")

        if rule.rule_id in self._rules:
            raise RuleError(
                f"Rule already registered: {rule.rule_id}"
            )

        self._rules[rule.rule_id] = rule

    def register_many(
        self,
        rules: tuple[DecisionRule, ...] | list[DecisionRule],
    ) -> None:
        """Register multiple rules, validating duplicates before mutation."""
        if not isinstance(rules, (tuple, list)):
            raise RuleError("Rules must be a tuple or list")

        identifiers: set[str] = set()

        for rule in rules:
            if not isinstance(rule, DecisionRule):
                raise RuleError("Collection contains an invalid rule")

            if rule.rule_id in identifiers or rule.rule_id in self._rules:
                raise RuleError(
                    f"Duplicate rule ID: {rule.rule_id}"
                )

            identifiers.add(rule.rule_id)

        for rule in rules:
            self.register(rule)

    def unregister(self, rule_id: str) -> bool:
        """Remove a registered rule."""
        if not isinstance(rule_id, str) or not rule_id.strip():
            raise RuleError("Rule ID cannot be empty")

        return self._rules.pop(rule_id, None) is not None

    def get(self, rule_id: str) -> Optional[DecisionRule]:
        """Retrieve a rule by ID."""
        return self._rules.get(rule_id)

    def get_all(self) -> tuple[DecisionRule, ...]:
        """Return all registered rules."""
        return tuple(self._rules.values())

    def get_enabled(self) -> tuple[DecisionRule, ...]:
        """Return only enabled rules."""
        return tuple(
            rule
            for rule in self._rules.values()
            if rule.enabled
        )

    def evaluate(
        self,
        context: dict[str, Any],
        module: Optional[str] = None,
    ) -> RuleEvaluation:
        """
        Evaluate enabled rules against structured context.

        When require_all_conditions is true, every condition must match.
        Otherwise, at least one condition must match.
        """
        if not isinstance(context, dict):
            raise RuleError("Evaluation context must be a dictionary")

        if module is not None:
            if not isinstance(module, str) or not module.strip():
                raise RuleError("Module filter cannot be empty")

        matches: list[RuleMatch] = []
        evaluated_count = 0
        skipped_count = 0

        for rule in self._rules.values():
            if not rule.enabled:
                skipped_count += 1
                continue

            if module is not None and rule.module != module:
                skipped_count += 1
                continue

            evaluated_count += 1

            matched_conditions: list[str] = []
            failed_conditions: list[str] = []

            for condition in rule.conditions:
                if condition.evaluate(context):
                    matched_conditions.append(condition.field_path)
                else:
                    failed_conditions.append(condition.field_path)

            if rule.require_all_conditions:
                is_match = not failed_conditions
            else:
                is_match = bool(matched_conditions)

            if not is_match:
                continue

            matches.append(
                RuleMatch(
                    rule_id=rule.rule_id,
                    rule_name=rule.name,
                    module=rule.module,
                    priority=rule.priority,
                    matched_conditions=tuple(matched_conditions),
                    failed_conditions=tuple(failed_conditions),
                    rationale=rule.rationale,
                    instructions=rule.instructions,
                    tags=rule.tags,
                )
            )

        priority_order = {
            RulePriority.CRITICAL: 0,
            RulePriority.HIGH: 1,
            RulePriority.NORMAL: 2,
            RulePriority.LOW: 3,
        }

        matches.sort(
            key=lambda match: (
                priority_order[match.priority],
                match.rule_id,
            )
        )

        return RuleEvaluation(
            evaluated_count=evaluated_count,
            matches=tuple(matches),
            skipped_count=skipped_count,
        )

    def summary(self) -> dict[str, int]:
        """Return registration statistics."""
        enabled = sum(rule.enabled for rule in self._rules.values())

        return {
            "total_rules": len(self._rules),
            "enabled_rules": enabled,
            "disabled_rules": len(self._rules) - enabled,
        }