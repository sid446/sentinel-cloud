"""Attack path analysis: model the account as a directed graph of attacker moves.

An edge A -> B means "an attacker controlling A can reach or act as B". A path
from the internet to sensitive data or to account admin is a real attack story,
which is far more useful than a flat list of misconfigurations.
"""

from __future__ import annotations

from dataclasses import dataclass

from . import iam
from .inventory import Inventory, covers

INTERNET = "internet"
ADMIN = "account-admin"
MAX_DEPTH = 8
MAX_PATHS = 500

SELF_ESCALATION = {
    "aws.iam.role": ("iam:AttachRolePolicy", "iam:PutRolePolicy"),
    "aws.iam.user": ("iam:AttachUserPolicy", "iam:PutUserPolicy"),
}


@dataclass(frozen=True)
class Edge:
    source: str
    target: str
    kind: str
    detail: str


class AttackGraph:
    def __init__(self, inventory: Inventory):
        self.inventory = inventory
        self.edges: dict = {}
        self.truncated = False
        self._network_edges()
        self._workload_edges()
        self._identity_edges()
        self._data_edges()

    def _add(self, source: str, target: str, kind: str, detail: str) -> None:
        bucket = self.edges.setdefault(source, {})
        bucket.setdefault(target, Edge(source, target, kind, detail))

    def _network_edges(self) -> None:
        inv = self.inventory
        for vm in inv.of_type("aws.ec2.instance"):
            if vm.config.get("public_ip") and vm.derived.get("sg_open_to_internet"):
                self._add(INTERNET, vm.id, "network", "public IP with internet-open security group")
        for fn in inv.of_type("aws.lambda.function"):
            if fn.config.get("url_auth_type") == "NONE":
                self._add(INTERNET, fn.id, "network", "unauthenticated function URL")
        for bucket in inv.of_type("aws.s3.bucket"):
            if bucket.derived.get("is_public"):
                self._add(INTERNET, bucket.id, "data", "anonymous read")
        for db in inv.of_type("aws.rds.instance"):
            if db.config.get("publicly_accessible") and db.derived.get("sg_open_to_internet"):
                self._add(INTERNET, db.id, "network", "publicly accessible database")
            self._database_reachability(db)

    def _database_reachability(self, db) -> None:
        port = db.config.get("port", 5432)
        allowed_sources = set()
        for group_id in db.config.get("security_groups", []):
            group = self.inventory.get(group_id)
            for rule in (group.config.get("ingress", []) if group else []):
                if rule.get("source_group") and covers(rule, port):
                    allowed_sources.add(rule["source_group"])
        for vm in self.inventory.of_type("aws.ec2.instance"):
            if allowed_sources.intersection(vm.config.get("security_groups", [])):
                self._add(vm.id, db.id, "network", f"security group allows port {port}")

    def _workload_edges(self) -> None:
        inv = self.inventory
        for workload in inv.of_type("aws.ec2.instance") + inv.of_type("aws.lambda.function"):
            role = inv.get(workload.config.get("role"))
            if role:
                self._add(workload.id, role.id, "identity", "uses role credentials")

    def _principals(self) -> list:
        return self.inventory.of_type("aws.iam.role") + self.inventory.of_type("aws.iam.user")

    def _identity_edges(self) -> None:
        roles = self.inventory.of_type("aws.iam.role")
        for principal in self._principals():
            policies = principal.config.get("policies", [])
            if principal.derived.get("is_admin"):
                self._add(principal.id, ADMIN, "privilege", "administrator policy")
            for action in SELF_ESCALATION[principal.type]:
                if iam.is_allowed(policies, action, principal.id):
                    self._add(principal.id, ADMIN, "escalation", f"can grant itself access ({action})")
            can_launch = any(
                iam.is_allowed(policies, a, "*") for a in ("lambda:CreateFunction", "ec2:RunInstances")
            )
            for role in roles:
                if role.id == principal.id:
                    continue
                grant = iam.trust_grant(
                    role.config.get("trust_policy"), principal.id, self.inventory.account_id
                )
                if grant == "direct" or (
                    grant == "delegated" and iam.is_allowed(policies, "sts:AssumeRole", role.id)
                ):
                    self._add(principal.id, role.id, "identity", "can assume role")
                if can_launch and iam.is_allowed(policies, "iam:PassRole", role.id):
                    self._add(principal.id, role.id, "escalation", "can pass role to new compute")

    def _data_edges(self) -> None:
        inv = self.inventory
        buckets = inv.of_type("aws.s3.bucket")
        secrets = inv.of_type("aws.secretsmanager.secret")
        for principal in self._principals():
            policies = principal.config.get("policies", [])
            for bucket in buckets:
                if iam.is_allowed(policies, "s3:GetObject", f"{bucket.id}/object"):
                    self._add(principal.id, bucket.id, "data", "s3:GetObject")
            for secret in secrets:
                if iam.is_allowed(policies, "secretsmanager:GetSecretValue", secret.id):
                    self._add(principal.id, secret.id, "data", "secretsmanager:GetSecretValue")
        for secret in secrets:
            database = inv.get(secret.config.get("grants_access_to"))
            if database:
                self._add(secret.id, database.id, "credential", "holds database credentials")

    def targets(self) -> set:
        return {ADMIN} | {r.id for r in self.inventory.resources.values() if r.is_crown_jewel}

    def attack_paths(self) -> list:
        """All simple paths from the internet to a target, shortest first."""
        targets, paths = self.targets(), []
        self.truncated = False
        # Breadth-first so that hitting the cap drops the longest paths, not random ones.
        queue = [(INTERNET, [], {INTERNET})]
        for node, trail, visited in queue:
            if len(trail) >= MAX_DEPTH:
                continue
            for target, edge in self.edges.get(node, {}).items():
                if target in visited:
                    continue
                step = trail + [edge]
                if target in targets:
                    if len(paths) >= MAX_PATHS:
                        self.truncated = True
                        return paths
                    paths.append(step)
                if target != ADMIN:
                    queue.append((target, step, visited | {target}))
        return paths

    def label(self, node: str) -> str:
        if node == INTERNET:
            return "Internet"
        if node == ADMIN:
            return "Account admin"
        resource = self.inventory.get(node)
        return resource.name if resource else node

    def describe(self, path: list) -> dict:
        target = path[-1].target
        resource = self.inventory.get(target)
        critical = target == ADMIN or (resource and resource.sensitivity == "restricted")
        return {
            "severity": "CRITICAL" if critical else "HIGH",
            "target": self.label(target),
            "nodes": [INTERNET] + [e.target for e in path],
            "steps": [
                {
                    "from": self.label(e.source),
                    "to": self.label(e.target),
                    "kind": e.kind,
                    "detail": e.detail,
                }
                for e in path
            ],
        }
