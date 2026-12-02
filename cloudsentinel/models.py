"""Core domain types shared by every stage of the pipeline."""

from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from enum import IntEnum


class Severity(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: str) -> "Severity":
        return cls[value.upper()]


def fingerprint(rule_id: str, resource_id: str) -> str:
    """Stable identity of a problem across scans, used for drift tracking."""
    return hashlib.sha256(f"{rule_id}|{resource_id}".encode()).hexdigest()[:16]


@dataclass
class Resource:
    id: str
    type: str
    name: str
    region: str = "global"
    config: dict = field(default_factory=dict)
    tags: dict = field(default_factory=dict)
    derived: dict = field(default_factory=dict)

    @property
    def sensitivity(self) -> str:
        return str(self.tags.get("data_classification", "")).lower()

    @property
    def is_crown_jewel(self) -> bool:
        return self.sensitivity in ("restricted", "confidential")


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: Severity
    resource_id: str
    resource_name: str
    resource_type: str
    description: str
    controls: list
    remediation: str
    score: int = 0
    path_count: int = 0

    @property
    def fingerprint(self) -> str:
        return fingerprint(self.rule_id, self.resource_id)

    def to_dict(self) -> dict:
        data = asdict(self)
        data["severity"] = self.severity.name
        data["fingerprint"] = self.fingerprint
        return data
