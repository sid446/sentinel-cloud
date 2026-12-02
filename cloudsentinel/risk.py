"""Context-aware risk scoring: severity x exposure x data value + attack paths."""

from __future__ import annotations

from .graph import INTERNET
from .models import Severity

BASE = {Severity.CRITICAL: 45, Severity.HIGH: 30, Severity.MEDIUM: 15, Severity.LOW: 5}
DATA_WEIGHT = {"restricted": 1.5, "confidential": 1.25}


def related_nodes(finding, inventory) -> set:
    """A security group problem matters wherever the group is attached."""
    nodes = {finding.resource_id}
    if finding.resource_type == "aws.ec2.security_group":
        nodes |= {
            r.id
            for r in inventory.resources.values()
            if finding.resource_id in r.config.get("security_groups", [])
        }
    return nodes


def score(findings: list, inventory, paths: list) -> None:
    for finding in findings:
        nodes = related_nodes(finding, inventory)
        through = [p for p in paths if nodes.intersection([INTERNET] + [e.target for e in p])]
        exposed = any(p[0].target in nodes for p in paths)
        resource = inventory.resources[finding.resource_id]

        value = BASE[finding.severity]
        value *= 1.5 if exposed else 1.0
        value *= DATA_WEIGHT.get(resource.sensitivity, 1.0)
        value += min(len(through) * 8, 30)

        finding.path_count = len(through)
        finding.score = min(round(value), 100)
    findings.sort(key=lambda f: (-f.score, -f.severity, f.rule_id, f.resource_id))


def posture_score(findings: list, paths: list) -> int:
    """0-100, higher is better. Diminishing penalty so big accounts do not all read zero."""
    total = sum(f.score for f in findings) + 25 * len(paths)
    return round(100 / (1 + total / 400))
