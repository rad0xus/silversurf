from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from .rules import (
    DecisionRule,
    RuleCondition,
    RuleOperator,
    RulePriority,
)


class KeywordRuleError(ValueError):
    """Raised when a keyword rule is invalid."""


@dataclass(frozen=True)
class KeywordRule:
    """
    A keyword-based indicator for identifying potentially interesting
    application behavior or investigation surfaces.

    Keyword matches are leads only. They do not establish a vulnerability.
    """

    rule_id: str
    name: str
    description: str
    keywords: tuple[str, ...]
    field_paths: tuple[str, ...]
    module: str
    priority: RulePriority = RulePriority.NORMAL
    rationale: str = ""
    instructions: Optional[str] = None
    tags: tuple[str, ...] = ()
    case_sensitive: bool = False
    enabled: bool = True

    def __post_init__(self) -> None:
        if not isinstance(self.rule_id, str) or not self.rule_id.strip():
            raise KeywordRuleError("Rule ID cannot be empty")

        if not isinstance(self.name, str) or not self.name.strip():
            raise KeywordRuleError("Rule name cannot be empty")

        if not isinstance(self.description, str):
            raise KeywordRuleError("Description must be a string")

        if not isinstance(self.module, str) or not self.module.strip():
            raise KeywordRuleError("Module cannot be empty")

        if not isinstance(self.keywords, tuple) or not self.keywords:
            raise KeywordRuleError("At least one keyword is required")

        if not all(
            isinstance(keyword, str) and keyword.strip()
            for keyword in self.keywords
        ):
            raise KeywordRuleError("Keywords must be non-empty strings")

        if not isinstance(self.field_paths, tuple) or not self.field_paths:
            raise KeywordRuleError("At least one field path is required")

        if not all(
            isinstance(path, str) and path.strip()
            for path in self.field_paths
        ):
            raise KeywordRuleError(
                "Field paths must be non-empty strings"
            )

        if not isinstance(self.priority, RulePriority):
            raise KeywordRuleError("Invalid rule priority")

        if not isinstance(self.case_sensitive, bool):
            raise KeywordRuleError("case_sensitive must be a boolean")

        if not isinstance(self.enabled, bool):
            raise KeywordRuleError("enabled must be a boolean")

        if len(set(self.keywords)) != len(self.keywords):
            raise KeywordRuleError("Duplicate keywords are not allowed")

        if len(set(self.field_paths)) != len(self.field_paths):
            raise KeywordRuleError("Duplicate field paths are not allowed")


@dataclass(frozen=True)
class KeywordMatch:
    """A keyword match observed in one context field."""

    rule_id: str
    keyword: str
    field_path: str
    matched_text: str


@dataclass(frozen=True)
class KeywordEvaluation:
    """Results from evaluating a collection of keyword rules."""

    evaluated_count: int
    matches: tuple[KeywordMatch, ...]
    skipped_count: int = 0

    @property
    def matched_count(self) -> int:
        return len(self.matches)

    @property
    def has_matches(self) -> bool:
        return bool(self.matches)

    def by_rule(self, rule_id: str) -> tuple[KeywordMatch, ...]:
        return tuple(
            match
            for match in self.matches
            if match.rule_id == rule_id
        )

    def summary(self) -> dict[str, int]:
        return {
            "evaluated_count": self.evaluated_count,
            "match_count": self.matched_count,
            "skipped_count": self.skipped_count,
            "matched_rule_count": len({
                match.rule_id for match in self.matches
            }),
        }


def _resolve_text(context: dict, field_path: str) -> Optional[str]:
    """Resolve a dotted context path and return its value as text."""
    current = context

    for segment in field_path.split("."):
        if isinstance(current, dict):
            if segment not in current:
                return None

            current = current[segment]
            continue

        if isinstance(current, (list, tuple)):
            if not segment.isdigit():
                return None

            index = int(segment)

            if index >= len(current):
                return None

            current = current[index]
            continue

        return None

    if isinstance(current, str):
        return current

    if isinstance(current, (list, tuple)):
        if all(isinstance(item, str) for item in current):
            return "\n".join(current)

    return None


class KeywordRuleEngine:
    """
    Evaluate keyword rules against explicitly selected text fields.

    This engine performs literal matching only. It does not execute
    regular expressions, inspect remote resources, or issue requests.
    """

    def __init__(self) -> None:
        self._rules: dict[str, KeywordRule] = {}

    def register(self, rule: KeywordRule) -> None:
        if not isinstance(rule, KeywordRule):
            raise KeywordRuleError("Expected a KeywordRule instance")

        if rule.rule_id in self._rules:
            raise KeywordRuleError(
                f"Keyword rule already registered: {rule.rule_id}"
            )

        self._rules[rule.rule_id] = rule

    def register_many(
        self,
        rules: tuple[KeywordRule, ...] | list[KeywordRule],
    ) -> None:
        if not isinstance(rules, (tuple, list)):
            raise KeywordRuleError("Rules must be a tuple or list")

        identifiers: set[str] = set()

        for rule in rules:
            if not isinstance(rule, KeywordRule):
                raise KeywordRuleError(
                    "Collection contains an invalid keyword rule"
                )

            if rule.rule_id in identifiers or rule.rule_id in self._rules:
                raise KeywordRuleError(
                    f"Duplicate keyword rule ID: {rule.rule_id}"
                )

            identifiers.add(rule.rule_id)

        for rule in rules:
            self.register(rule)

    def unregister(self, rule_id: str) -> bool:
        if not isinstance(rule_id, str) or not rule_id.strip():
            raise KeywordRuleError("Rule ID cannot be empty")

        return self._rules.pop(rule_id, None) is not None

    def get(self, rule_id: str) -> Optional[KeywordRule]:
        return self._rules.get(rule_id)

    def get_all(self) -> tuple[KeywordRule, ...]:
        return tuple(self._rules.values())

    def evaluate(
        self,
        context: dict,
        module: Optional[str] = None,
    ) -> KeywordEvaluation:
        if not isinstance(context, dict):
            raise KeywordRuleError("Context must be a dictionary")

        if module is not None:
            if not isinstance(module, str) or not module.strip():
                raise KeywordRuleError("Module filter cannot be empty")

        matches: list[KeywordMatch] = []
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

            for field_path in rule.field_paths:
                text = _resolve_text(context, field_path)

                if text is None:
                    continue

                searchable_text = (
                    text if rule.case_sensitive else text.casefold()
                )

                for keyword in rule.keywords:
                    searchable_keyword = (
                        keyword
                        if rule.case_sensitive
                        else keyword.casefold()
                    )

                    if searchable_keyword not in searchable_text:
                        continue

                    matches.append(
                        KeywordMatch(
                            rule_id=rule.rule_id,
                            keyword=keyword,
                            field_path=field_path,
                            matched_text=keyword,
                        )
                    )

        return KeywordEvaluation(
            evaluated_count=evaluated_count,
            matches=tuple(matches),
            skipped_count=skipped_count,
        )

    def to_decision_rules(self) -> tuple[DecisionRule, ...]:
        """
        Convert keyword rules into ordinary DecisionRule instances.

        Each generated rule matches when at least one configured keyword
        appears in at least one configured field.
        """
        converted: list[DecisionRule] = []

        for keyword_rule in self._rules.values():
            if not keyword_rule.enabled:
                continue

            conditions: list[RuleCondition] = []

            for field_path in keyword_rule.field_paths:
                for keyword in keyword_rule.keywords:
                    expected = (
                        keyword
                        if keyword_rule.case_sensitive
                        else keyword.casefold()
                    )

                    conditions.append(
                        RuleCondition(
                            field_path=field_path,
                            operator=RuleOperator.CONTAINS,
                            expected_value=expected,
                        )
                    )

            converted.append(
                DecisionRule(
                    rule_id=keyword_rule.rule_id,
                    name=keyword_rule.name,
                    description=keyword_rule.description,
                    conditions=tuple(conditions),
                    module=keyword_rule.module,
                    priority=keyword_rule.priority,
                    rationale=keyword_rule.rationale,
                    instructions=keyword_rule.instructions,
                    tags=keyword_rule.tags,
                    enabled=True,
                    require_all_conditions=False,
                )
            )

        return tuple(converted)

    def summary(self) -> dict[str, int]:
        enabled = sum(rule.enabled for rule in self._rules.values())

        return {
            "total_rules": len(self._rules),
            "enabled_rules": enabled,
            "disabled_rules": len(self._rules) - enabled,
        }