import pytest

from cloudsentinel import iam, inventory, policy, remediation
from cloudsentinel.models import Resource


def doc(effect, action, resource, **extra):
    return {"Statement": [{"Effect": effect, "Action": action, "Resource": resource, **extra}]}


# -- IAM ----------------------------------------------------------------------
def test_explicit_deny_wins():
    policies = [doc("Allow", "s3:*", "*"), doc("Deny", "s3:GetObject", "*")]
    assert not iam.is_allowed(policies, "s3:GetObject", "arn:aws:s3:::b/key")
    assert iam.is_allowed(policies, "s3:PutObject", "arn:aws:s3:::b/key")


def test_conditional_deny_does_not_hide_risk():
    policies = [doc("Allow", "s3:*", "*"), doc("Deny", "s3:*", "*", Condition={"Bool": {}})]
    assert iam.is_allowed(policies, "s3:GetObject", "arn:aws:s3:::b/key")


def test_action_is_case_insensitive_but_resource_is_not():
    policies = [doc("Allow", "S3:getobject", "arn:aws:s3:::Data/*")]
    assert iam.is_allowed(policies, "s3:GetObject", "arn:aws:s3:::Data/x")
    assert not iam.is_allowed(policies, "s3:GetObject", "arn:aws:s3:::data/x")


def test_brackets_are_literal_not_character_classes():
    assert not iam.wildcard_match("file[1]", "file1")
    assert iam.wildcard_match("file[1]", "file[1]")


def test_trust_direct_and_delegated():
    named = {"Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                            "Principal": {"AWS": "arn:aws:iam::111122223333:role/a"}}]}
    root = {"Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                           "Principal": {"AWS": "arn:aws:iam::111122223333:root"}}]}
    arn = "arn:aws:iam::111122223333:role/a"
    assert iam.trust_grant(named, arn, "111122223333") == "direct"
    assert iam.trust_grant(root, arn, "111122223333") == "delegated"
    assert iam.trust_grant(root, arn, "999999999999") is None


# -- Rules --------------------------------------------------------------------
def test_missing_data_is_unknown_not_compliant():
    bucket = Resource(id="b", type="aws.s3.bucket", name="b")
    check = {"field": "config.versioning", "op": "falsy"}
    assert policy.evaluate(check, bucket) is None
    assert policy.evaluate({"not": check}, bucket) is None
    assert policy.evaluate({"any": [check, {"field": "config.x", "op": "truthy"}]}, bucket) is None


def test_explicit_null_is_a_known_value():
    bucket = Resource(id="b", type="aws.s3.bucket", name="b", config={"encryption": None})
    assert policy.evaluate({"field": "config.encryption", "op": "ne", "value": "aws:kms"}, bucket)


def test_shipped_rules_are_valid_and_reference_known_fixes():
    for rule in policy.load_rules():
        assert rule["remediation"] == "manual" or rule["remediation"] in remediation.FIXES


def test_duplicate_resource_ids_are_rejected():
    item = {"id": "x", "type": "t", "name": "n"}
    with pytest.raises(inventory.SnapshotError):
        inventory.build({"account_id": "1", "resources": [item, item]})


# -- Remediation safety -------------------------------------------------------
@pytest.mark.parametrize("name", ["x; rm -rf /", "$(whoami)", "a'b", "--profile", "a b", "a\nb"])
def test_hostile_resource_names_never_reach_a_command(name):
    bucket = Resource(id="b", type="aws.s3.bucket", name=name)
    commands = remediation.commands_for("s3_versioning", bucket)
    assert len(commands) == 1 and commands[0].startswith("#")
    assert name not in commands[0]
