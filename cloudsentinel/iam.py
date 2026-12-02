"""A deliberately small IAM policy evaluator.

Supported: Allow/Deny, explicit deny precedence, Action/NotAction,
Resource/NotResource, ``*`` and ``?`` wildcards, trust-policy principals.

Not supported: SCPs, permission boundaries, session policies, policy variables
and condition operators. An Allow with a Condition is treated as possibly
allowed and a Deny with a Condition as not applying, so the analysis errs
towards reporting a risk rather than hiding one.
"""

from __future__ import annotations

import re
from functools import lru_cache


def as_list(value) -> list:
    if value is None:
        return []
    if isinstance(value, (str, dict)):
        return [value]
    return list(value)


@lru_cache(maxsize=4096)
def _compile(pattern: str, ignore_case: bool) -> re.Pattern:
    regex = re.escape(pattern).replace(r"\*", ".*").replace(r"\?", ".")
    return re.compile(regex, re.IGNORECASE if ignore_case else 0)


def wildcard_match(pattern: str, value: str, ignore_case: bool = False) -> bool:
    return _compile(pattern, ignore_case).fullmatch(value) is not None


def statements(document: dict | None) -> list:
    return as_list((document or {}).get("Statement"))


def _element_matches(stmt: dict, key: str, value: str, ignore_case: bool) -> bool:
    if key in stmt:
        return any(wildcard_match(p, value, ignore_case) for p in as_list(stmt[key]))
    negated = "Not" + key
    if negated in stmt:
        return not any(wildcard_match(p, value, ignore_case) for p in as_list(stmt[negated]))
    # Trust and resource policies may omit Resource; identity policies never omit Action.
    return key == "Resource"


def _applies(stmt: dict, action: str, resource: str) -> bool:
    return _element_matches(stmt, "Action", action, True) and _element_matches(
        stmt, "Resource", resource, False
    )


def is_allowed(policies: list, action: str, resource: str) -> bool:
    allowed = False
    for document in policies:
        for stmt in statements(document):
            if not _applies(stmt, action, resource):
                continue
            if stmt.get("Effect") == "Deny":
                if "Condition" not in stmt:
                    return False
            elif stmt.get("Effect") == "Allow":
                allowed = True
    return allowed


def is_admin(policies: list) -> bool:
    """True when an unconditional-or-conditional ``*`` on ``*`` grant is in effect."""
    granted = any(
        stmt.get("Effect") == "Allow"
        and any(a in ("*", "*:*") for a in as_list(stmt.get("Action")))
        and "*" in as_list(stmt.get("Resource"))
        for document in policies
        for stmt in statements(document)
    )
    return granted and is_allowed(policies, "iam:CreateUser", "*")


def principals(stmt: dict) -> list:
    principal = stmt.get("Principal")
    if principal == "*":
        return ["*"]
    if isinstance(principal, dict):
        return as_list(principal.get("AWS"))
    return []


def is_public_policy(document: dict | None, action: str = "s3:GetObject") -> bool:
    return any(
        stmt.get("Effect") == "Allow"
        and "*" in principals(stmt)
        and "Condition" not in stmt
        and _element_matches(stmt, "Action", action, True)
        for stmt in statements(document)
    )


def trust_grant(trust: dict | None, principal_arn: str, account_id: str) -> str | None:
    """How a trust policy admits a principal.

    ``direct``    the principal is named, so no identity policy is needed (same account).
    ``delegated`` the account or ``*`` is named, so the caller also needs sts:AssumeRole.
    ``None``      not trusted.
    """
    result = None
    delegated = {"*", account_id, f"arn:aws:iam::{account_id}:root"}
    for stmt in statements(trust):
        if stmt.get("Effect") != "Allow" or not _element_matches(
            stmt, "Action", "sts:AssumeRole", True
        ):
            continue
        named = principals(stmt)
        if principal_arn in named:
            return "direct"
        if delegated.intersection(named):
            result = "delegated"
    return result


def external_principals(trust: dict | None, account_id: str) -> list:
    """Principals outside the account that may assume the role without any condition."""
    found = []
    for stmt in statements(trust):
        if stmt.get("Effect") != "Allow" or "Condition" in stmt:
            continue
        for principal in principals(stmt):
            match = re.search(r"(?:^|::)(\d{12})(?::|$)", principal)
            if principal == "*" or (match and match.group(1) != account_id):
                found.append(principal)
    return found
