"""S3, RDS, and EFS configuration checks."""

from decimal import Decimal, InvalidOperation

from .core import (
    AWS_ERRORS, EvidenceError, Observation, Status, decision, flag, paginate, read_optional,
)
from .iam import policy_statements, policy_values, resource_policy_observation, wildcard_principal


_BPA_SETTINGS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")


def bucket_region(ctx, name):
    response = ctx.cached(("bucket-location", name), ctx.client("s3").get_bucket_location, Bucket=name)
    location = response.get("LocationConstraint")
    return "us-east-1" if location is None else "eu-west-1" if location == "EU" else location


def assess_buckets(ctx, rule):
    control = rule.cis_control_id
    buckets = ctx.cached("s3-buckets", lambda: list(paginate(
        ctx.client("s3"), "list_buckets", "Buckets", PaginationConfig={"PageSize": 1000},
    )))
    if not buckets:
        ctx.empty(rule, "global", "s3.list_buckets", resource="inventory:s3-general-purpose-buckets")
    for bucket in buckets:
        name = bucket["Name"]
        try:
            region = bucket.get("BucketRegion") or bucket_region(ctx, name)
        except AWS_ERRORS as exc:
            ctx.error(rule, "global", f"arn:{ctx.partition}:s3:::{name}", exc, resource_type="s3-bucket")
            continue
        ctx.run(rule, region, f"arn:{ctx.partition}:s3:::{name}", _BUCKET_CHECKS[control],
                ctx, region, name, resource_type="s3-bucket")


def bucket_policy(ctx, region, name):
    client = ctx.client("s3", region)
    response = ctx.cached(("bucket-policy", name), read_optional, client.get_bucket_policy,
                          "NoSuchBucketPolicy", Bucket=name, ExpectedBucketOwner=ctx.account_id)
    return policy_statements(response["Policy"]) if response else []


def bucket_transport(ctx, region, name):
    arn = f"arn:{ctx.partition}:s3:::{name}"
    statements = bucket_policy(ctx, region, name)
    evidence = {"operation": "s3.get_bucket_policy", "policy_present": bool(statements),
                "recognized_denies": []}
    ambiguous = False
    secure_resources = set()
    tls_resources = set()
    for index, statement in enumerate(statements):
        if statement.get("Effect") != "Deny":
            continue
        condition = statement.get("Condition", {})
        if not isinstance(condition, dict) or not any(
            key.casefold() in ("aws:securetransport", "s3:tlsversion")
            for values in condition.values() if isinstance(values, dict) for key in values
        ):
            continue
        if "NotAction" in statement or "NotPrincipal" in statement or "NotResource" in statement:
            ambiguous = True
            continue
        if not wildcard_principal(statement.get("Principal")):
            continue
        actions = {str(action).casefold() for action in policy_values(statement.get("Action"))}
        if not actions.intersection({"s3:*", "*"}):
            # A known narrow action alone cannot prove bucket-wide enforcement.
            ambiguous = ambiguous or len(actions) > 1
            continue
        resources = set(policy_values(statement.get("Resource")))
        covered = {target for target in (arn, f"{arn}/*") if target in resources or "*" in resources}
        if not covered:
            continue
        if len(condition) != 1:
            ambiguous = True
            continue
        operator, terms = next(iter(condition.items()))
        if not isinstance(terms, dict) or len(terms) != 1:
            ambiguous = True
            continue
        key, value = next(iter(terms.items()))
        if operator == "Bool" and key.casefold() == "aws:securetransport" and str(value).lower() == "false":
            secure_resources.update(covered)
            evidence["recognized_denies"].append({"statement": index, "condition": "aws:SecureTransport"})
        elif operator == "NumericLessThan" and key.casefold() == "s3:tlsversion":
            try:
                sufficient = Decimal(str(value)) >= Decimal("1.2")
            except InvalidOperation:
                ambiguous = True
                continue
            if sufficient:
                tls_resources.update(covered)
                evidence["recognized_denies"].append({"statement": index, "condition": "s3:TlsVersion", "minimum": str(value)})
        else:
            ambiguous = True

    # The benchmark's HTTP-deny example scopes to objects. Its minimum-TLS
    # example applies to both bucket and object operations.
    if f"{arn}/*" in secure_resources or {arn, f"{arn}/*"} <= tls_resources:
        return Observation(Status.PASS, "The bucket policy matches a benchmark transport-deny pattern.", evidence)
    if ambiguous:
        return Observation(Status.MANUAL_REVIEW, "Review whether the policy's complex denies satisfy the benchmark.", evidence)
    return Observation(Status.FAIL, "A benchmark-scoped HTTP or minimum-TLS deny was not found.", evidence)


def bucket_mfa_delete(ctx, region, name):
    response = ctx.client("s3", region).get_bucket_versioning(Bucket=name, ExpectedBucketOwner=ctx.account_id)
    evidence = {"operation": "s3.get_bucket_versioning", "versioning": response.get("Status"),
                "mfa_delete": response.get("MFADelete")}
    if response.get("Status") == "Enabled" and response.get("MFADelete") == "Enabled":
        return Observation(Status.PASS, "The bucket has versioning and MFA Delete enabled.", evidence)
    return Observation(Status.MANUAL_REVIEW, "Confirm bucket applicability. Versioning or MFA Delete is absent.", evidence)


def bucket_public_block(ctx, region, name):
    s3 = ctx.client("s3", region)
    bucket = read_optional(s3.get_public_access_block, "NoSuchPublicAccessBlockConfiguration",
                           Bucket=name, ExpectedBucketOwner=ctx.account_id)
    settings = public_block_values(bucket)
    evidence = {"bucket_operation": "s3.get_public_access_block", "bucket_settings": settings,
                "public_access_verified": False}
    if all(settings.values()):
        return Observation(Status.PASS, "All four bucket-level Block Public Access settings are enabled.", evidence)

    control = ctx.client("s3control", region)
    account = ctx.cached(("s3-account-public-block", region), read_optional,
                         control.get_public_access_block, "NoSuchPublicAccessBlockConfiguration",
                         AccountId=ctx.account_id)
    account_settings = public_block_values(account)
    effective = {key: settings[key] or account_settings[key] for key in _BPA_SETTINGS}
    evidence.update({"account_operation": "s3control.get_public_access_block",
                     "account_settings": account_settings, "combined_settings": effective})
    if all(account_settings.values()):
        return Observation(Status.PASS, "All four account-level Block Public Access settings cover the bucket.", evidence)
    if all(effective.values()):
        return Observation(Status.MANUAL_REVIEW, "The four protections are split between account and bucket scopes.", evidence)
    return Observation(Status.FAIL, "Block Public Access settings are incomplete at both assessed scopes.", evidence)


def public_block_values(response):
    settings = response["PublicAccessBlockConfiguration"] if response is not None else {}
    return {key: flag(settings, key) if key in settings else False for key in _BPA_SETTINGS}


def bucket_wildcard(ctx, region, name):
    return resource_policy_observation(bucket_policy(ctx, region, name), "s3.get_bucket_policy")
    return resource_policy_observation(bucket_policy(ctx, region, name), "s3.get_bucket_policy")


_BUCKET_CHECKS = {"2.21": bucket_wildcard, "3.1.1": bucket_transport,
                  "3.1.2": bucket_mfa_delete, "3.1.4": bucket_public_block}


_RDS_FLAGS = {
    "3.2.1": ("StorageEncrypted", "Storage encryption is enabled.", "Storage encryption is disabled."),
    "3.2.2": ("AutoMinorVersionUpgrade", "Automatic minor upgrades are enabled.", "Automatic minor upgrades are disabled."),
}


def assess_storage(ctx, rule, region):
    rds = rule.service == "rds"
    client = ctx.client(rule.service, region)
    operation, collection, identifier, arn = (
        ("describe_db_instances", "DBInstances", "DBInstanceIdentifier", "DBInstanceArn") if rds
        else ("describe_file_systems", "FileSystems", "FileSystemId", "FileSystemArn")
    )
    items = ctx.cached((operation, region), lambda: list(paginate(client, operation, collection)))
    if not items:
        ctx.empty(rule, region, f"{rule.service}.{operation}")
    for resource in items:
        key = resource.get(arn) or resource[identifier]
        if rule.cis_control_id == "3.2.3":
            ctx.run(rule, region, key, rds_public_access, ctx, region, resource)
        else:
            field, good, bad = _RDS_FLAGS.get(rule.cis_control_id, (
                "Encrypted", "The file system is encrypted.", "The file system is not encrypted."
            ))
            ctx.run(rule, region, key, storage_flag, resource, field, good, bad,
                    f"{rule.service}.{operation}")


def storage_flag(resource, field, good, bad, operation):
    value = flag(resource, field)
    return decision(value, good, bad, {"operation": operation, field: value})


def rds_public_access(ctx, region, instance):
    publicly_accessible = flag(instance, "PubliclyAccessible")
    evidence = {"operations": ["rds.describe_db_instances"], "publicly_accessible": publicly_accessible}
    if publicly_accessible:
        return Observation(Status.FAIL, "The RDS instance has public accessibility enabled.", evidence)

    subnet_group = instance.get("DBSubnetGroup", {})
    vpc, subnets = subnet_group.get("VpcId"), subnet_group.get("Subnets")
    if not vpc or not subnets:
        raise EvidenceError("The RDS instance subnet group is missing or incomplete.")
    client = ctx.client("ec2", region)
    evidence["operations"].append("ec2.describe_route_tables")
    evidence["subnet_routes"] = {}
    for subnet in subnets:
        subnet_id = subnet["SubnetIdentifier"]
        routes = ctx.cached(("subnet-routes", region, subnet_id), subnet_routes, ctx, client, region, vpc, subnet_id)
        evidence["subnet_routes"][subnet_id] = routes
        if routes["ipv4_internet_gateway_default_route"]:
            return Observation(Status.FAIL, "An RDS subnet has an active IPv4 default route to an internet gateway.", evidence)
        if routes["ipv6_internet_gateway_default_route"]:
            return Observation(Status.FAIL, "An RDS subnet has an active IPv6 default route to an internet gateway.", evidence)
    return Observation(Status.PASS, "Public access is disabled and the assessed subnets have no active IPv4 or IPv6 internet-gateway default route.", evidence)


def subnet_routes(ctx, client, region, vpc, subnet_id):
    filters = [{"Name": "association.subnet-id", "Values": [subnet_id]}]
    tables = list(paginate(client, "describe_route_tables", "RouteTables", Filters=filters))
    if not tables:
        tables = ctx.cached(("main-route-table", region, vpc), lambda: list(
            paginate(client, "describe_route_tables", "RouteTables", Filters=[
                {"Name": "vpc-id", "Values": [vpc]}, {"Name": "association.main", "Values": ["true"]}])))
    if len(tables) != 1:
        raise EvidenceError("AWS did not return exactly one effective route table for the RDS subnet.")
    table = tables[0]
    public = [route.get("DestinationCidrBlock") or route.get("DestinationIpv6CidrBlock")
              for route in table.get("Routes", ())
              if route.get("GatewayId", "").startswith("igw-") and route.get("State") == "active"
              and (route.get("DestinationCidrBlock") == "0.0.0.0/0" or route.get("DestinationIpv6CidrBlock") == "::/0")]
    return {"route_table_id": table.get("RouteTableId"),
            "ipv4_internet_gateway_default_route": "0.0.0.0/0" in public,
            "ipv6_internet_gateway_default_route": "::/0" in public}
