"""Loads a normalised cloud snapshot and computes derived security facts.

A key that is absent from ``config`` means "the collector could not read it".
Derived facts are only set when their inputs are known, so missing data shows up
as a coverage gap and never silently passes a rule.
"""

from __future__ import annotations

import json
from pathlib import Path

from . import iam
from .models import Resource

WORLD = ("0.0.0.0/0", "::/0")
SENSITIVE_PORTS = (22, 3389, 1433, 3306, 5432, 6379, 9200, 27017)


class SnapshotError(ValueError):
    pass


class Inventory:
    def __init__(self, account_id: str, resources: list):
        self.account_id = account_id
        self.resources = {r.id: r for r in resources}

    def of_type(self, resource_type: str) -> list:
        return [r for r in self.resources.values() if r.type == resource_type]

    def get(self, resource_id: str | None) -> Resource | None:
        return self.resources.get(resource_id) if resource_id else None


def load_file(path: str | Path) -> dict:
    with open(path, encoding="utf-8-sig") as handle:
        return json.load(handle)


def build(snapshot: dict) -> Inventory:
    if not isinstance(snapshot, dict) or "account_id" not in snapshot:
        raise SnapshotError("snapshot must be an object with 'account_id' and 'resources'")
    resources, seen = [], set()
    for index, raw in enumerate(snapshot.get("resources", [])):
        missing = [k for k in ("id", "type", "name") if k not in raw]
        if missing:
            raise SnapshotError(f"resource #{index} is missing {', '.join(missing)}")
        if raw["id"] in seen:
            raise SnapshotError(f"duplicate resource id: {raw['id']}")
        seen.add(raw["id"])
        resources.append(
            Resource(
                id=raw["id"],
                type=raw["type"],
                name=raw["name"],
                region=raw.get("region", "global"),
                config=dict(raw.get("config", {})),
                tags=dict(raw.get("tags", {})),
            )
        )
    inventory = Inventory(str(snapshot["account_id"]), resources)
    _derive(inventory)
    return inventory


def covers(rule: dict, port: int) -> bool:
    """Does a security group ingress rule include a TCP port?"""
    protocol = str(rule.get("protocol", "tcp"))
    if protocol == "-1":
        return True
    if protocol != "tcp":
        return False
    return rule.get("from_port", 0) <= port <= rule.get("to_port", 65535)


def _derive(inventory: Inventory) -> None:
    for group in inventory.of_type("aws.ec2.security_group"):
        if "ingress" not in group.config:
            continue
        world = [r for r in group.config["ingress"] if r.get("cidr") in WORLD]
        group.derived["open_to_internet"] = bool(world)
        group.derived["exposed_sensitive_ports"] = [
            p for p in SENSITIVE_PORTS if any(covers(r, p) for r in world)
        ]

    for bucket in inventory.of_type("aws.s3.bucket"):
        cfg = bucket.config
        if cfg.get("public_access_block") is True:
            bucket.derived["is_public"] = False
        elif "public_access_block" in cfg and "policy" in cfg:
            public = iam.is_public_policy(cfg["policy"]) or bool(cfg.get("acl_public"))
            bucket.derived["is_public"] = public
        bucket.derived["holds_sensitive_data"] = bucket.is_crown_jewel

    for principal in inventory.of_type("aws.iam.role") + inventory.of_type("aws.iam.user"):
        if "policies" in principal.config:
            principal.derived["is_admin"] = iam.is_admin(principal.config["policies"])
        if "trust_policy" in principal.config:
            principal.derived["external_principals"] = iam.external_principals(
                principal.config["trust_policy"], inventory.account_id
            )

    for user in inventory.of_type("aws.iam.user"):
        if "access_keys" in user.config:
            ages = [k.get("age_days", 0) for k in user.config["access_keys"] if k.get("active")]
            user.derived["oldest_key_days"] = max(ages, default=0)

    for resource in list(inventory.resources.values()):
        if resource.type not in ("aws.ec2.instance", "aws.rds.instance"):
            continue
        groups = [inventory.get(g) for g in resource.config.get("security_groups", [])]
        if any(g and g.derived.get("open_to_internet") for g in groups):
            resource.derived["sg_open_to_internet"] = True
        elif "security_groups" in resource.config and all(
            g and "open_to_internet" in g.derived for g in groups
        ):
            resource.derived["sg_open_to_internet"] = False
