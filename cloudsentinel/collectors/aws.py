"""Read-only AWS collector for one account and one region (IAM and S3 are global).

Only Get/List/Describe calls are made. Run it with the AWS managed
``SecurityAudit`` policy. When a call fails, the matching key is left out of the
resource so the rule engine reports a coverage gap instead of assuming "safe".
"""

from __future__ import annotations

from datetime import datetime, timezone


class _Collector:
    def __init__(self, session, region: str):
        self.session = session
        self.region = region
        self.errors: list = []
        self.resources: list = []
        self.account = session.client("sts").get_caller_identity()["Account"]

    def client(self, service: str):
        return self.session.client(service, region_name=self.region)

    def add(self, rid, rtype, name, config, tags=None, region=None) -> None:
        self.resources.append(
            {"id": rid, "type": rtype, "name": name, "region": region or self.region,
             "config": config, "tags": {t["Key"]: t["Value"] for t in tags or []}}
        )

    def pages(self, client, operation: str, key: str, **kwargs):
        for page in client.get_paginator(operation).paginate(**kwargs):
            yield from page.get(key, [])

    def attempt(self, label: str, call, absent_codes: tuple = (), absent_value=None):
        """Return (known, value). ``absent_codes`` mean "known to be not configured"."""
        try:
            return True, call()
        except Exception as error:  # botocore raises many unrelated types
            code = getattr(error, "response", {}).get("Error", {}).get("Code", "")
            if code in absent_codes:
                return True, absent_value
            self.errors.append(f"{label}: {code or type(error).__name__}")
            return False, None

    # -- S3 ------------------------------------------------------------------
    def s3(self) -> None:
        import json

        s3 = self.client("s3")
        for bucket in s3.list_buckets().get("Buckets", []):
            name, config = bucket["Name"], {}

            def fetch(key, call, transform, absent=(), default=None):
                # Parse inside attempt() so one odd response only loses one key.
                known, value = self.attempt(
                    f"s3 {name} {key}", lambda: transform(call()), absent, default)
                if known:
                    config[key] = value

            fetch("public_access_block",
                  lambda: s3.get_public_access_block(Bucket=name),
                  lambda v: all(v["PublicAccessBlockConfiguration"].values()),
                  ("NoSuchPublicAccessBlockConfiguration",), False)
            fetch("policy",
                  lambda: s3.get_bucket_policy(Bucket=name),
                  lambda v: json.loads(v["Policy"]),
                  ("NoSuchBucketPolicy",))
            fetch("acl_public",
                  lambda: s3.get_bucket_acl(Bucket=name),
                  lambda v: any(
                      g["Grantee"].get("URI", "").endswith(("AllUsers", "AuthenticatedUsers"))
                      for g in v["Grants"]))
            fetch("encryption",
                  lambda: s3.get_bucket_encryption(Bucket=name),
                  lambda v: v["ServerSideEncryptionConfiguration"]["Rules"][0]
                  ["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"],
                  ("ServerSideEncryptionConfigurationNotFoundError",))
            fetch("versioning",
                  lambda: s3.get_bucket_versioning(Bucket=name),
                  lambda v: v.get("Status") == "Enabled")
            known, tags = self.attempt(
                f"s3 {name} tags", lambda: s3.get_bucket_tagging(Bucket=name)["TagSet"],
                ("NoSuchTagSet",), [])
            self.add(f"arn:aws:s3:::{name}", "aws.s3.bucket", name, config, tags, "global")

    # -- Network and compute -------------------------------------------------
    def _arn(self, service: str, tail: str) -> str:
        return f"arn:aws:{service}:{self.region}:{self.account}:{tail}"

    def _sg_arn(self, group_id: str) -> str:
        return self._arn("ec2", f"security-group/{group_id}")

    def security_groups(self) -> None:
        ec2 = self.client("ec2")
        for group in self.pages(ec2, "describe_security_groups", "SecurityGroups"):
            ingress = []
            for perm in group.get("IpPermissions", []):
                base = {"protocol": perm["IpProtocol"],
                        "from_port": perm.get("FromPort", 0),
                        "to_port": perm.get("ToPort", 65535)}
                ingress += [{**base, "cidr": r["CidrIp"]} for r in perm.get("IpRanges", [])]
                ingress += [{**base, "cidr": r["CidrIpv6"]} for r in perm.get("Ipv6Ranges", [])]
                ingress += [{**base, "source_group": self._sg_arn(p["GroupId"])}
                            for p in perm.get("UserIdGroupPairs", [])]
            self.add(self._sg_arn(group["GroupId"]), "aws.ec2.security_group",
                     group["GroupName"], {"ingress": ingress}, group.get("Tags"))

    def _profile_roles(self) -> dict | None:
        iam = self.client("iam")
        known, profiles = self.attempt(
            "iam instance profiles",
            lambda: list(self.pages(iam, "list_instance_profiles", "InstanceProfiles")))
        if not known:
            return None
        return {p["Arn"]: p["Roles"][0]["Arn"] for p in profiles if p["Roles"]}

    def instances(self) -> None:
        ec2 = self.client("ec2")
        roles = self._profile_roles()
        for reservation in self.pages(ec2, "describe_instances", "Reservations"):
            for vm in reservation["Instances"]:
                tags = vm.get("Tags", [])
                name = next((t["Value"] for t in tags if t["Key"] == "Name"), vm["InstanceId"])
                profile = vm.get("IamInstanceProfile", {}).get("Arn")
                config = {
                    "public_ip": vm.get("PublicIpAddress"),
                    "security_groups": [self._sg_arn(g["GroupId"])
                                        for g in vm.get("SecurityGroups", [])],
                    "imdsv2_required": vm.get("MetadataOptions", {}).get("HttpTokens") == "required",
                }
                if roles is not None:
                    config["role"] = roles.get(profile)
                self.add(self._arn("ec2", f"instance/{vm['InstanceId']}"),
                         "aws.ec2.instance", name, config, tags)

    def databases(self) -> None:
        rds = self.client("rds")
        for db in self.pages(rds, "describe_db_instances", "DBInstances"):
            config = {
                "publicly_accessible": db["PubliclyAccessible"],
                "storage_encrypted": db["StorageEncrypted"],
                "backup_retention_days": db["BackupRetentionPeriod"],
                "security_groups": [self._sg_arn(g["VpcSecurityGroupId"])
                                    for g in db.get("VpcSecurityGroups", [])],
            }
            if "Endpoint" in db:
                config["port"] = db["Endpoint"]["Port"]
            self.add(db["DBInstanceArn"], "aws.rds.instance", db["DBInstanceIdentifier"],
                     config, db.get("TagList"))

    def functions(self) -> None:
        lam = self.client("lambda")
        for fn in self.pages(lam, "list_functions", "Functions"):
            name, config = fn["FunctionName"], {"role": fn["Role"]}
            known, url = self.attempt(
                f"lambda {name} url",
                lambda: lam.get_function_url_config(FunctionName=name),
                ("ResourceNotFoundException",))
            if known:
                config["url_auth_type"] = url["AuthType"] if url else None
            self.add(fn["FunctionArn"], "aws.lambda.function", name, config)

    def secrets(self) -> None:
        client = self.client("secretsmanager")
        for item in self.pages(client, "list_secrets", "SecretList"):
            # Metadata only. Secret values are never read.
            config = {"rotation_enabled": item.get("RotationEnabled", False)}
            tags = item.get("Tags", [])
            linked = next((t["Value"] for t in tags if t["Key"] == "grants_access_to"), None)
            if linked:
                config["grants_access_to"] = linked
            self.add(item["ARN"], "aws.secretsmanager.secret", item["Name"], config, tags)

    def trails(self) -> None:
        client = self.client("cloudtrail")
        for trail in client.describe_trails().get("trailList", []):
            arn = trail["TrailARN"]
            config = {"multi_region": trail["IsMultiRegionTrail"],
                      "log_validation": trail["LogFileValidationEnabled"]}
            known, status = self.attempt(
                f"cloudtrail {trail['Name']}", lambda: client.get_trail_status(Name=arn))
            if known:
                config["is_logging"] = status["IsLogging"]
            self.add(arn, "aws.cloudtrail.trail", trail["Name"], config, region=trail["HomeRegion"])

    # -- Identity ------------------------------------------------------------
    def identities(self) -> None:
        iam = self.client("iam")
        users, roles, groups, managed = [], [], {}, {}
        for page in iam.get_paginator("get_account_authorization_details").paginate():
            users += page.get("UserDetailList", [])
            roles += page.get("RoleDetailList", [])
            groups.update({g["GroupName"]: g for g in page.get("GroupDetailList", [])})
            for policy in page.get("Policies", []):
                managed[policy["Arn"]] = next(
                    v["Document"] for v in policy["PolicyVersionList"] if v["IsDefaultVersion"])

        def documents(entity, inline_key):
            inline = [p["PolicyDocument"] for p in entity.get(inline_key, [])]
            attached = [managed[p["PolicyArn"]] for p in entity.get("AttachedManagedPolicies", [])
                        if p["PolicyArn"] in managed]
            return inline + attached

        for role in roles:
            if role["Path"].startswith("/aws-service-role/"):
                continue
            config = {"trust_policy": role["AssumeRolePolicyDocument"],
                      "policies": documents(role, "RolePolicyList")}
            self.add(role["Arn"], "aws.iam.role", role["RoleName"], config,
                     role.get("Tags"), "global")

        for user in users:
            name = user["UserName"]
            policies = documents(user, "UserPolicyList")
            for group in user.get("GroupList", []):
                policies += documents(groups.get(group, {}), "GroupPolicyList")
            config = {"policies": policies}
            self._credentials(iam, name, config)
            self.add(user["Arn"], "aws.iam.user", name, config, user.get("Tags"), "global")

    def _credentials(self, iam, name: str, config: dict) -> None:
        known, devices = self.attempt(
            f"iam {name} mfa", lambda: iam.list_mfa_devices(UserName=name)["MFADevices"])
        if known:
            config["mfa_enabled"] = bool(devices)
        known, profile = self.attempt(
            f"iam {name} console", lambda: iam.get_login_profile(UserName=name),
            ("NoSuchEntity",))
        if known:
            config["console_access"] = profile is not None
        known, keys = self.attempt(
            f"iam {name} keys",
            lambda: iam.list_access_keys(UserName=name)["AccessKeyMetadata"])
        if known:
            now = datetime.now(timezone.utc)
            config["access_keys"] = [
                {"age_days": (now - k["CreateDate"]).days, "active": k["Status"] == "Active"}
                for k in keys
            ]


def collect(profile: str | None = None, region: str = "us-east-1", session=None):
    """Return (snapshot, errors)."""
    if session is None:
        try:
            import boto3
        except ImportError as error:
            raise ValueError("boto3 is required: py -m pip install boto3") from error
        session = boto3.Session(profile_name=profile)

    collector = _Collector(session, region)
    for step in (collector.s3, collector.security_groups, collector.instances,
                 collector.databases, collector.functions, collector.secrets,
                 collector.trails, collector.identities):
        collector.attempt(step.__name__, step)
    snapshot = {"account_id": collector.account, "resources": collector.resources,
                "collection_errors": collector.errors}
    return snapshot, collector.errors
