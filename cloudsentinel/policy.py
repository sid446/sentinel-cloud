"""Declarative policy-as-code engine with three-valued logic.

A condition evaluates to True (violation), False (compliant) or None (unknown
because data is missing). Unknowns are reported as coverage gaps.
"""

from __future__ import annotations

import json
from pathlib import Path

from .inventory import Inventory
from .models import Finding, Resource, Severity

DEFAULT_RULES = Path(__file__).parent / "rules" / "rules.json"
_MISSING = object()

OPERATORS = {
    "eq": lambda actual, expected: actual == expected,
    "ne": lambda actual, expected: actual != expected,
    "gt": lambda actual, expected: actual is not None and actual > expected,
    "lt": lambda actual, expected: actual is not None and actual < expected,
    "in": lambda actual, expected: actual in expected,
    "truthy": lambda actual, _: bool(actual),
    "falsy": lambda actual, _: not actual,
}


class RuleError(ValueError):
    pass


def load_rules(path: str | Path = DEFAULT_RULES) -> list:
    with open(path, encoding="utf-8") as handle:
        rules = json.load(handle)
    seen = set()
    for rule in rules:
        missing = {"id", "title", "severity", "resource_type", "condition"} - rule.keys()
        if missing:
            raise RuleError(f"rule {rule.get('id', '?')} is missing {sorted(missing)}")
        if rule["id"] in seen:
            raise RuleError(f"duplicate rule id {rule['id']}")
        seen.add(rule["id"])
        Severity.parse(rule["severity"])
        _validate(rule["condition"], rule["id"])
    return rules


def _validate(condition: dict, rule_id: str) -> None:
    if "all" in condition or "any" in condition:
        for child in condition.get("all", condition.get("any")):
            _validate(child, rule_id)
    elif "not" in condition:
        _validate(condition["not"], rule_id)
    elif condition.get("op") not in OPERATORS or "field" not in condition:
        raise RuleError(f"rule {rule_id} has an invalid condition: {condition}")


def _lookup(resource: Resource, path: str):
    node = {"config": resource.config, "derived": resource.derived, "tags": resource.tags}
    for part in path.split("."):
        if not isinstance(node, dict) or part not in node:
            return _MISSING
        node = node[part]
    return node


def evaluate(condition: dict, resource: Resource) -> bool | None:
    if "all" in condition:
        results = [evaluate(c, resource) for c in condition["all"]]
        if False in results:
            return False
        return None if None in results else True
    if "any" in condition:
        results = [evaluate(c, resource) for c in condition["any"]]
        if True in results:
            return True
        return None if None in results else False
    if "not" in condition:
        result = evaluate(condition["not"], resource)
        return None if result is None else not result
    actual = _lookup(resource, condition["field"])
    if actual is _MISSING:
        return None
    return OPERATORS[condition["op"]](actual, condition.get("value"))


def run(inventory: Inventory, rules: list) -> tuple[list, list]:
    findings, gaps = [], []
    for rule in rules:
        for resource in inventory.of_type(rule["resource_type"]):
            result = evaluate(rule["condition"], resource)
            if result is None:
                gaps.append({"rule_id": rule["id"], "resource_id": resource.id})
            elif result:
                findings.append(
                    Finding(
                        rule_id=rule["id"],
                        title=rule["title"],
                        severity=Severity.parse(rule["severity"]),
                        resource_id=resource.id,
                        resource_name=resource.name,
                        resource_type=resource.type,
                        description=rule.get("description", ""),
                        controls=rule.get("controls", []),
                        remediation=rule.get("remediation", "manual"),
                    )
                )
    return findings, gaps
