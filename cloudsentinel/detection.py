"""Threat detection over CloudTrail-style events, with correlation and context."""

from __future__ import annotations

import json
from collections import defaultdict, deque
from datetime import datetime, timedelta
from pathlib import Path

from .inventory import WORLD
from .models import Severity

DENIED_THRESHOLD = 5
DENIED_WINDOW = timedelta(minutes=5)
CHAIN_WINDOW = timedelta(hours=1)
CHAIN_TACTICS = 3


def load_events(path: str | Path) -> list:
    events = []
    with open(path, encoding="utf-8-sig") as handle:
        for number, line in enumerate(handle, 1):
            if line.strip():
                try:
                    events.append(json.loads(line))
                except json.JSONDecodeError as error:
                    raise ValueError(f"{path}: line {number} is not valid JSON") from error
    return events


def _time(event: dict) -> datetime:
    return datetime.fromisoformat(event["eventTime"].replace("Z", "+00:00"))


def _actor(event: dict) -> str:
    identity = event.get("userIdentity", {})
    # Assumed-role sessions are attributed to the underlying role.
    issuer = identity.get("sessionContext", {}).get("sessionIssuer", {})
    return issuer.get("arn") or identity.get("arn") or identity.get("type", "unknown")


def _opens_to_world(event: dict) -> bool:
    permissions = (event.get("requestParameters") or {}).get("ipPermissions", {})
    for item in permissions.get("items", []):
        ranges = item.get("ipRanges", {}).get("items", [])
        ranges6 = item.get("ipv6Ranges", {}).get("items", [])
        cidrs = [r.get("cidrIp") for r in ranges] + [r.get("cidrIpv6") for r in ranges6]
        if any(c in WORLD for c in cidrs):
            return True
    return False


def _succeeded(event: dict) -> bool:
    return not event.get("errorCode")


def _match_single(event: dict):
    """Yield (detection id, title, severity, tactic, ATT&CK technique)."""
    name = event.get("eventName")
    identity = event.get("userIdentity", {})
    login_ok = (event.get("responseElements") or {}).get("ConsoleLogin") == "Success"

    if identity.get("type") == "Root" and event.get("eventType") != "AwsServiceEvent":
        yield "DET-001", "Root account used", Severity.HIGH, "initial-access", "T1078.004"
    if (
        name == "ConsoleLogin"
        and login_ok
        and identity.get("type") != "AssumedRole"
        and (event.get("additionalEventData") or {}).get("MFAUsed") == "No"
    ):
        yield "DET-002", "Console login without MFA", Severity.MEDIUM, "initial-access", "T1078.004"
    if not _succeeded(event):
        return
    if name in ("StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors"):
        yield "DET-003", f"Audit logging changed ({name})", Severity.CRITICAL, "defense-evasion", "T1562.008"
    if name == "AuthorizeSecurityGroupIngress" and _opens_to_world(event):
        yield "DET-004", "Security group opened to the internet", Severity.HIGH, "defense-evasion", "T1562.007"
    if name == "CreateAccessKey":
        yield "DET-005", "New access key created", Severity.MEDIUM, "persistence", "T1098.001"
    if name == "CreateUser":
        yield "DET-006", "New IAM user created", Severity.MEDIUM, "persistence", "T1136.003"
    if name in ("AttachUserPolicy", "AttachRolePolicy", "PutUserPolicy", "PutRolePolicy"):
        yield "DET-007", "IAM permissions added", Severity.HIGH, "privilege-escalation", "T1098.003"


def _alert(rule, event, title, severity, tactic, technique) -> dict:
    return {
        "rule_id": rule,
        "title": title,
        "severity": severity.name,
        "tactic": tactic,
        "technique": technique,
        "actor": _actor(event),
        "source_ip": event.get("sourceIPAddress", ""),
        "time": event["eventTime"],
        "on_attack_path": False,
    }


def detect(events: list, risky_nodes: set = frozenset()) -> list:
    alerts, seen = [], set()
    denied = defaultdict(deque)
    bursting = set()

    for event in sorted(events, key=_time):
        # Log delivery is at-least-once, so drop repeats.
        event_id = event.get("eventID")
        if event_id:
            if event_id in seen:
                continue
            seen.add(event_id)

        for match in _match_single(event):
            alerts.append(_alert(match[0], event, *match[1:]))

        if event.get("errorCode") in ("AccessDenied", "Client.UnauthorizedOperation"):
            actor, now = _actor(event), _time(event)
            window = denied[actor]
            window.append(now)
            while window and now - window[0] > DENIED_WINDOW:
                window.popleft()
            if len(window) < DENIED_THRESHOLD:
                bursting.discard(actor)
            elif actor not in bursting:
                bursting.add(actor)
                alerts.append(
                    _alert("DET-008", event, "Burst of denied API calls (enumeration)",
                           Severity.HIGH, "discovery", "T1580")
                )

    alerts += _correlate(alerts)
    for alert in alerts:
        if alert["actor"] in risky_nodes:
            alert["on_attack_path"] = True
            raised = min(Severity.parse(alert["severity"]) + 1, Severity.CRITICAL)
            alert["severity"] = Severity(raised).name
    alerts.sort(key=lambda a: (-Severity.parse(a["severity"]), a["time"]))
    return alerts


def _correlate(alerts: list) -> list:
    """Several different tactics from one actor in a short window is one incident."""
    by_actor = defaultdict(list)
    for alert in alerts:
        by_actor[alert["actor"]].append(alert)

    incidents = []
    for actor, items in by_actor.items():
        items.sort(key=lambda a: a["time"])
        for index, first in enumerate(items):
            start = datetime.fromisoformat(first["time"].replace("Z", "+00:00"))
            window = [
                a for a in items[index:]
                if datetime.fromisoformat(a["time"].replace("Z", "+00:00")) - start <= CHAIN_WINDOW
            ]
            tactics = list(dict.fromkeys(a["tactic"] for a in window))
            if len(tactics) >= CHAIN_TACTICS:
                incidents.append(
                    {
                        **first,
                        "rule_id": "INC-001",
                        "title": f"Multi-stage attack: {' > '.join(tactics)}",
                        "severity": Severity.CRITICAL.name,
                        "tactic": "correlated",
                        "technique": ",".join(dict.fromkeys(a["technique"] for a in window)),
                    }
                )
                break
    return incidents
