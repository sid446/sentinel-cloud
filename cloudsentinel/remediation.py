"""Remediation planning. Nothing here ever changes a cloud account.

Each fix has two halves: ``simulate`` edits a copy of the snapshot so we can
measure how many attack paths it would break, and ``commands`` renders the AWS
CLI calls for a human to review and run.
"""

from __future__ import annotations

import re

from . import iam
from .inventory import SENSITIVE_PORTS, WORLD, covers

# Resource names come from the cloud account, which is untrusted input. Refuse to
# build a command line from anything outside this character set.
SAFE_TOKEN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,254}$")
PAB = "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true"


def _safe(value: str) -> str:
    if not SAFE_TOKEN.match(str(value)):
        raise ValueError(f"unsafe identifier: {value!r}")
    return str(value)


def _short_id(resource) -> str:
    return _safe(resource.id.rsplit("/", 1)[-1])


def _region(resource) -> str:
    return "" if resource.region == "global" else f" --region {_safe(resource.region)}"


def _is_sensitive_world_rule(rule: dict) -> bool:
    return rule.get("cidr") in WORLD and any(covers(rule, p) for p in SENSITIVE_PORTS)


def _sg_commands(r) -> list:
    commands = []
    for rule in filter(_is_sensitive_world_rule, r.config.get("ingress", [])):
        protocol = "-1" if str(rule.get("protocol")) == "-1" else "tcp"
        parts = [f"IpProtocol={protocol}"]
        if protocol != "-1":
            parts.append(f"FromPort={int(rule['from_port'])},ToPort={int(rule['to_port'])}")
        if rule["cidr"] == "::/0":
            parts.append("Ipv6Ranges=[{CidrIpv6=::/0}]")
        else:
            parts.append("IpRanges=[{CidrIp=0.0.0.0/0}]")
        commands.append(
            f"aws ec2 revoke-security-group-ingress --group-id {_short_id(r)} "
            f"--ip-permissions '{','.join(parts)}'{_region(r)}"
        )
    return commands


def _sim_sg(config: dict) -> None:
    config["ingress"] = [r for r in config.get("ingress", []) if not _is_sensitive_world_rule(r)]


def _sim_least_privilege(config: dict) -> None:
    def dangerous(stmt: dict) -> bool:
        return stmt.get("Effect") == "Allow" and "*" in iam.as_list(stmt.get("Action"))

    config["policies"] = [
        {**doc, "Statement": [s for s in iam.statements(doc) if not dangerous(s)]}
        for doc in config.get("policies", [])
    ]


def _setter(**values):
    return lambda config: config.update(values)


FIXES = {
    "s3_block_public": {
        "summary": "Turn on S3 Block Public Access",
        "simulate": _setter(public_access_block=True),
        "commands": lambda r: [
            f"aws s3api put-public-access-block --bucket {_safe(r.name)} "
            f"--public-access-block-configuration {PAB}"
        ],
    },
    "s3_encrypt": {
        "summary": "Set default encryption to SSE-KMS",
        "simulate": _setter(encryption="aws:kms"),
        "commands": lambda r: [
            f"aws s3api put-bucket-encryption --bucket {_safe(r.name)} "
            "--server-side-encryption-configuration "
            "'Rules=[{ApplyServerSideEncryptionByDefault={SSEAlgorithm=aws:kms}}]'"
        ],
    },
    "s3_versioning": {
        "summary": "Enable bucket versioning",
        "simulate": _setter(versioning=True),
        "commands": lambda r: [
            f"aws s3api put-bucket-versioning --bucket {_safe(r.name)} "
            "--versioning-configuration Status=Enabled"
        ],
    },
    "sg_close_sensitive": {
        "summary": "Remove internet access to admin and database ports",
        "simulate": _sim_sg,
        "commands": _sg_commands,
    },
    "ec2_imdsv2": {
        "summary": "Require IMDSv2",
        "simulate": _setter(imdsv2_required=True),
        "commands": lambda r: [
            f"aws ec2 modify-instance-metadata-options --instance-id {_short_id(r)} "
            f"--http-tokens required --http-endpoint enabled{_region(r)}"
        ],
    },
    "iam_least_privilege": {
        "summary": "Replace wildcard permissions with least privilege",
        "simulate": _sim_least_privilege,
        "commands": lambda r: [
            "# Manual: review IAM Access Analyzer output and attach a scoped policy first."
        ],
    },
    "rds_private": {
        "summary": "Disable public accessibility",
        "simulate": _setter(publicly_accessible=False),
        "commands": lambda r: [
            f"aws rds modify-db-instance --db-instance-identifier {_safe(r.name)} "
            f"--no-publicly-accessible --apply-immediately{_region(r)}"
        ],
    },
    "rds_backups": {
        "summary": "Keep backups for 7 days",
        "simulate": _setter(backup_retention_days=7),
        "commands": lambda r: [
            f"aws rds modify-db-instance --db-instance-identifier {_safe(r.name)} "
            f"--backup-retention-period 7{_region(r)}"
        ],
    },
    "lambda_url_auth": {
        "summary": "Require IAM authentication on the function URL",
        "simulate": _setter(url_auth_type="AWS_IAM"),
        "commands": lambda r: [
            f"aws lambda update-function-url-config --function-name {_safe(r.name)} "
            f"--auth-type AWS_IAM{_region(r)}"
        ],
    },
    "trail_start": {
        "summary": "Start CloudTrail logging",
        "simulate": _setter(is_logging=True),
        "commands": lambda r: [
            f"aws cloudtrail start-logging --name {_safe(r.name)}{_region(r)}"
        ],
    },
    "trail_harden": {
        "summary": "Make the trail multi-region with log validation",
        "simulate": _setter(multi_region=True, log_validation=True),
        "commands": lambda r: [
            f"aws cloudtrail update-trail --name {_safe(r.name)} "
            f"--is-multi-region-trail --enable-log-file-validation{_region(r)}"
        ],
    },
}


def commands_for(key: str, resource) -> list:
    fix = FIXES.get(key)
    if not fix:
        return ["# Manual remediation: see the finding description."]
    try:
        return fix["commands"](resource)
    except (ValueError, KeyError, TypeError) as error:
        return [f"# Command not generated, review by hand ({type(error).__name__})."]
