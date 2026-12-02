"""Orchestrates one analysis: inventory -> rules -> graph -> risk -> detection."""

from __future__ import annotations

import copy
from datetime import datetime, timezone

from . import detection, inventory, policy, remediation, risk
from .graph import AttackGraph
from .models import Severity


def _path_keys(snapshot: dict) -> set:
    graph = AttackGraph(inventory.build(snapshot))
    return {tuple(e.target for e in p) for p in graph.attack_paths()}


def _what_if(snapshot: dict, finding, baseline: set) -> int:
    """How many attack paths disappear if only this one finding is fixed?"""
    fix = remediation.FIXES.get(finding.remediation)
    if not fix or not baseline:
        return 0
    changed = copy.deepcopy(snapshot)
    for raw in changed["resources"]:
        if raw["id"] == finding.resource_id:
            fix["simulate"](raw.setdefault("config", {}))
    return len(baseline - _path_keys(changed))


def analyze(snapshot: dict, events: list | None = None, rules: list | None = None) -> dict:
    inv = inventory.build(snapshot)
    findings, gaps = policy.run(inv, rules if rules is not None else policy.load_rules())
    graph = AttackGraph(inv)
    paths = graph.attack_paths()
    risk.score(findings, inv, paths)

    baseline = {tuple(e.target for e in p) for p in paths}
    plans = []
    for finding in findings:
        resource = inv.resources[finding.resource_id]
        fix = remediation.FIXES.get(finding.remediation, {})
        plans.append(
            {
                "fingerprint": finding.fingerprint,
                "rule_id": finding.rule_id,
                "resource": finding.resource_name,
                "summary": fix.get("summary", finding.title),
                "paths_broken": _what_if(snapshot, finding, baseline),
                "score": finding.score,
                "commands": remediation.commands_for(finding.remediation, resource),
            }
        )
    plans.sort(key=lambda p: (-p["paths_broken"], -p["score"]))

    risky = {node for p in paths for node in (e.target for e in p)}
    alerts = detection.detect(events or [], risky)

    counts = {s.name: sum(f.severity == s for f in findings) for s in reversed(Severity)}
    return {
        "account_id": inv.account_id,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "summary": {
            "posture_score": risk.posture_score(findings, paths),
            "resources": len(inv.resources),
            "findings": len(findings),
            "severity": counts,
            "attack_paths": len(paths),
            "paths_truncated": graph.truncated,
            "alerts": len(alerts),
            "coverage_gaps": len(gaps),
        },
        "findings": [f.to_dict() for f in findings],
        "attack_paths": [graph.describe(p) for p in paths],
        "remediations": plans,
        "alerts": alerts,
        "coverage_gaps": gaps,
        "collection_errors": snapshot.get("collection_errors", []),
    }
