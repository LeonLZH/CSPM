"""
CSPM Mini Platform - Read-only AWS scanner
Checks IAM-01, IAM-02, S3-01, S3-02, CT-01, and CT-02.

Requirements:
    py -m pip install boto3

Credentials:
    Configure an AWS profile/CLI or use another supported Boto3 credential source.
    Never hard-code AWS access keys in this file.

Usage:
    py aws_scanner.py
    py aws_scanner.py --region ap-southeast-1
    py aws_scanner.py --output scan_results.json
"""

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

import boto3
from botocore.exceptions import ClientError, BotoCoreError


def finding(rule_id, title, severity, resource, details, recommendation):
    return {
        "rule_id": rule_id,
        "title": title,
        "severity": severity,
        "resource": resource,
        "details": details,
        "recommendation": recommendation,
        "status": "OPEN",
    }


def error_record(service, resource, error):
    """Record an inability to assess something; do not misreport it as a finding."""
    return {
        "type": "SCAN_ERROR",
        "service": service,
        "resource": resource,
        "message": str(error),
    }


def is_access_denied(error):
    code = error.response.get("Error", {}).get("Code", "")
    return code in {
        "AccessDenied",
        "AccessDeniedException",
        "UnauthorizedOperation",
        "UnrecognizedClientException",
        "InvalidClientTokenId",
    }


def paginate(client, operation, result_key, **kwargs):
    """Small paginator helper for the AWS APIs used by this scanner."""
    paginator = client.get_paginator(operation)
    for page in paginator.paginate(**kwargs):
        yield from page.get(result_key, [])


# ---------- IAM-01: console-password users without MFA ----------

def scan_iam_01(iam, findings, errors):
    for user in paginate(iam, "list_users", "Users"):
        username = user["UserName"]
        try:
            iam.get_login_profile(UserName=username)
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if code == "NoSuchEntity":
                # No console password: this rule does not apply to this user.
                continue
            errors.append(error_record("iam", username, exc))
            continue

        try:
            mfa_devices = iam.list_mfa_devices(UserName=username).get("MFADevices", [])
        except ClientError as exc:
            errors.append(error_record("iam", username, exc))
            continue

        if not mfa_devices:
            findings.append(finding(
                "IAM-01",
                "Console user has no MFA device",
                "HIGH",
                f"iam-user/{username}",
                "The IAM user has a console login profile but no MFA device is assigned.",
                "Enable MFA for this console user, or remove console access if it is not required.",
            ))


# ---------- IAM-02: unrestricted administrative policy pattern ----------

def statement_is_unrestricted_admin(statement):
    """
    Detect a straightforward wildcard admin pattern:
    Effect=Allow, Action='*' (or includes '*'), Resource='*' (or includes '*').

    This is a policy-pattern check, not a complete effective-permissions analysis.
    Conditions, permission boundaries, SCPs, and explicit denies may affect access.
    """
    if statement.get("Effect") != "Allow":
        return False

    action = statement.get("Action")
    resource = statement.get("Resource")

    actions = action if isinstance(action, list) else [action]
    resources = resource if isinstance(resource, list) else [resource]

    allows_all_actions = "*" in actions
    allows_all_resources = "*" in resources
    return allows_all_actions and allows_all_resources


def document_has_unrestricted_admin(document):
    statements = document.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
    return any(
        isinstance(statement, dict) and statement_is_unrestricted_admin(statement)
        for statement in statements
    )


def get_managed_policy_document(iam, policy_arn):
    policy = iam.get_policy(PolicyArn=policy_arn)["Policy"]
    version_id = policy["DefaultVersionId"]
    version = iam.get_policy_version(
        PolicyArn=policy_arn,
        VersionId=version_id,
    )["PolicyVersion"]
    return version["Document"]


def scan_iam_02(iam, findings, errors):
    """
    Check managed and inline policies attached to IAM users, groups, and roles.
    A finding means the policy pattern was detected and should be reviewed;
    it does not decide whether the access is business-justified.
    """
    principals = []

    for user in paginate(iam, "list_users", "Users"):
        principals.append(("user", user["UserName"]))

    for group in paginate(iam, "list_groups", "Groups"):
        principals.append(("group", group["GroupName"]))

    for role in paginate(iam, "list_roles", "Roles"):
        principals.append(("role", role["RoleName"]))

    for principal_type, name in principals:
        if principal_type == "user":
            list_attached = iam.list_attached_user_policies
            list_inline = iam.list_user_policies
            get_inline = iam.get_user_policy
            attached_key = "AttachedPolicies"
            inline_key = "PolicyNames"
            kwargs = {"UserName": name}
        elif principal_type == "group":
            list_attached = iam.list_attached_group_policies
            list_inline = iam.list_group_policies
            get_inline = iam.get_group_policy
            attached_key = "AttachedPolicies"
            inline_key = "PolicyNames"
            kwargs = {"GroupName": name}
        else:
            list_attached = iam.list_attached_role_policies
            list_inline = iam.list_role_policies
            get_inline = iam.get_role_policy
            attached_key = "AttachedPolicies"
            inline_key = "PolicyNames"
            kwargs = {"RoleName": name}

        resource = f"iam-{principal_type}/{name}"

        try:
            attached = list_attached(**kwargs).get(attached_key, [])
            inline_names = list_inline(**kwargs).get(inline_key, [])
        except ClientError as exc:
            errors.append(error_record("iam", resource, exc))
            continue

        for policy in attached:
            policy_name = policy.get("PolicyName", "unknown-managed-policy")
            policy_arn = policy["PolicyArn"]
            try:
                document = get_managed_policy_document(iam, policy_arn)
            except ClientError as exc:
                errors.append(error_record("iam", f"{resource}/{policy_name}", exc))
                continue

            if document_has_unrestricted_admin(document):
                findings.append(finding(
                    "IAM-02",
                    "Unrestricted administrative policy detected",
                    "HIGH",
                    resource,
                    f"Attached managed policy '{policy_name}' contains an Allow statement "
                    "with Action '*' and Resource '*'. Review whether this access is necessary. "
                    "This scanner checks the policy pattern, not effective permissions.",
                    "Apply least privilege where appropriate. If the access is justified, document "
                    "the business reason and review it periodically.",
                ))

        for policy_name in inline_names:
            try:
                response = get_inline(**kwargs, PolicyName=policy_name)
                document = response["PolicyDocument"]
            except ClientError as exc:
                errors.append(error_record("iam", f"{resource}/{policy_name}", exc))
                continue

            if document_has_unrestricted_admin(document):
                findings.append(finding(
                    "IAM-02",
                    "Unrestricted administrative policy detected",
                    "HIGH",
                    resource,
                    f"Inline policy '{policy_name}' contains an Allow statement with "
                    "Action '*' and Resource '*'. Review whether this access is necessary. "
                    "This scanner checks the policy pattern, not effective permissions.",
                    "Apply least privilege where appropriate. If the access is justified, document "
                    "the business reason and review it periodically.",
                ))


# ---------- S3-01: bucket policy must deny insecure transport ----------

def policy_enforces_secure_transport(policy_document):
    statements = policy_document.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]

    for statement in statements:
        if not isinstance(statement, dict) or statement.get("Effect") != "Deny":
            continue

        condition = statement.get("Condition", {})
        for operator in ("Bool", "BoolIfExists"):
            values = condition.get(operator, {})
            if not isinstance(values, dict):
                continue
            value = values.get("aws:SecureTransport")
            if isinstance(value, bool):
                if value is False:
                    return True
            elif isinstance(value, str) and value.lower() == "false":
                return True
    return False


def scan_s3_01(s3, findings, errors):
    try:
        buckets = s3.list_buckets().get("Buckets", [])
    except ClientError as exc:
        errors.append(error_record("s3", "all-buckets", exc))
        return

    for bucket in buckets:
        name = bucket["Name"]
        try:
            response = s3.get_bucket_policy(Bucket=name)
            policy_document = response["Policy"]
            if isinstance(policy_document, str):
                policy_document = json.loads(policy_document)
            if not policy_enforces_secure_transport(policy_document):
                findings.append(finding(
                    "S3-01",
                    "Bucket policy does not clearly enforce HTTPS-only access",
                    "MEDIUM",
                    f"s3-bucket/{name}",
                    "No explicit Deny statement requiring aws:SecureTransport=false to be denied "
                    "was found. This rule checks the bucket policy pattern; other controls may exist.",
                    "Review the bucket policy and consider denying insecure transport using "
                    "aws:SecureTransport. Test policy changes carefully to avoid disrupting access.",
                ))
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if code in {"NoSuchBucketPolicy", "NoSuchBucketPolicyException"}:
                findings.append(finding(
                    "S3-01",
                    "Bucket has no bucket policy to enforce HTTPS-only access",
                    "MEDIUM",
                    f"s3-bucket/{name}",
                    "The bucket has no bucket policy. This scanner therefore cannot find a policy "
                    "statement enforcing HTTPS-only access.",
                    "Consider adding and testing a bucket policy that denies insecure transport.",
                ))
            else:
                errors.append(error_record("s3", name, exc))
        except (ValueError, KeyError, TypeError) as exc:
            errors.append(error_record("s3", name, exc))


# ---------- S3-02: S3 Block Public Access ----------

def scan_s3_02(s3, findings, errors):
    try:
        buckets = s3.list_buckets().get("Buckets", [])
    except ClientError as exc:
        errors.append(error_record("s3", "all-buckets", exc))
        return

    setting_names = (
        "BlockPublicAcls",
        "IgnorePublicAcls",
        "BlockPublicPolicy",
        "RestrictPublicBuckets",
    )

    for bucket in buckets:
        name = bucket["Name"]
        try:
            response = s3.get_public_access_block(Bucket=name)
            config = response["PublicAccessBlockConfiguration"]
            disabled = [key for key in setting_names if not config.get(key, False)]
            if disabled:
                findings.append(finding(
                    "S3-02",
                    "S3 Block Public Access protections are incomplete",
                    "HIGH",
                    f"s3-bucket/{name}",
                    "These Block Public Access settings are disabled: " + ", ".join(disabled),
                    "Review whether public access is required. Enable the appropriate Block Public "
                    "Access settings after confirming they will not break intended access.",
                ))
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if code in {
                "NoSuchPublicAccessBlockConfiguration",
                "NoSuchPublicAccessBlockConfigurationException",
            }:
                findings.append(finding(
                    "S3-02",
                    "S3 Block Public Access configuration is missing",
                    "HIGH",
                    f"s3-bucket/{name}",
                    "No bucket-level Block Public Access configuration was found. Account-level "
                    "settings may still apply; this rule reports the bucket-level configuration.",
                    "Review account-level and bucket-level public access settings, and enable the "
                    "appropriate protections.",
                ))
            else:
                errors.append(error_record("s3", name, exc))


# ---------- CloudTrail: selected region ----------

def scan_cloudtrail(region, session, findings, errors):
    cloudtrail = session.client("cloudtrail", region_name=region)
    kms = session.client("kms", region_name=region)

    try:
        trails = cloudtrail.describe_trails(includeShadowTrails=False).get("trailList", [])
    except ClientError as exc:
        errors.append(error_record("cloudtrail", region, exc))
        return

    # A region may have no trail. Report this once for each CloudTrail rule.
    if not trails:
        findings.append(finding(
            "CT-01",
            "No CloudTrail trail found in selected region",
            "MEDIUM",
            f"cloudtrail-region/{region}",
            "No trail was returned for the selected region. Event History can still be available "
            "without a trail.",
            "Confirm the required audit coverage. If persistent log delivery is required, configure "
            "a trail according to your project requirements.",
        ))
        findings.append(finding(
            "CT-02",
            "No CloudTrail trail encryption configuration found",
            "MEDIUM",
            f"cloudtrail-region/{region}",
            "No trail was returned for the selected region, so trail-level KMS encryption could not "
            "be assessed.",
            "If a trail is required, review whether its log files should use a customer-managed KMS key.",
        ))
        return

    seen = set()
    for trail in trails:
        trail_arn = trail.get("TrailARN") or trail.get("Name", "unknown-trail")
        if trail_arn in seen:
            continue
        seen.add(trail_arn)

        name = trail.get("Name", trail_arn)
        if not trail.get("LogFileValidationEnabled", False):
            findings.append(finding(
                "CT-01",
                "CloudTrail log-file validation is disabled",
                "MEDIUM",
                f"cloudtrail/{name}",
                "LogFileValidationEnabled is false or absent in the returned trail configuration.",
                "Enable CloudTrail log-file validation if required by your security policy.",
            ))

        kms_key_id = trail.get("KmsKeyId")
        if not kms_key_id:
            findings.append(finding(
                "CT-02",
                "CloudTrail is not configured with a KMS key",
                "MEDIUM",
                f"cloudtrail/{name}",
                "No KmsKeyId is configured for this trail. The trail is not using a KMS key for "
                "CloudTrail log-file encryption.",
                "If required, configure the trail to use an appropriate customer-managed KMS key "
                "and verify key permissions and cost.",
            ))
            continue

        try:
            key_metadata = kms.describe_key(KeyId=kms_key_id)["KeyMetadata"]
            if key_metadata.get("KeyManager") != "CUSTOMER":
                findings.append(finding(
                    "CT-02",
                    "CloudTrail KMS key is not customer-managed",
                    "MEDIUM",
                    f"cloudtrail/{name}",
                    f"A KMS key is configured, but KeyManager is '{key_metadata.get('KeyManager', 'unknown')}'.",
                    "Review whether your requirement specifically calls for a customer-managed KMS key.",
                ))
        except ClientError as exc:
            errors.append(error_record("kms", f"{name}/{kms_key_id}", exc))


def main():
    parser = argparse.ArgumentParser(description="Read-only CSPM scanner for IAM, S3, and CloudTrail.")
    parser.add_argument(
        "--region",
        default=None,
        help="AWS region to inspect for CloudTrail (default: AWS profile region, or us-east-1).",
    )
    parser.add_argument(
        "--output",
        default="scan_results.json",
        help="JSON output path (default: scan_results.json).",
    )
    args = parser.parse_args()

    session = boto3.Session()
    region = args.region or session.region_name or "us-east-1"
    findings = []
    errors = []

    try:
        sts = session.client("sts", region_name=region)
        identity = sts.get_caller_identity()
        account_id = identity.get("Account", "unknown")
        caller_arn = identity.get("Arn", "unknown")
    except (ClientError, BotoCoreError) as exc:
        print("Could not verify AWS credentials/account:", exc)
        print("Check your AWS CLI/profile credentials and try again.")
        raise SystemExit(1)

    print(f"Scanning AWS account: {account_id}")
    print(f"Credential identity: {caller_arn}")
    print(f"CloudTrail region: {region}")
    print("Running read-only checks...")

    iam = session.client("iam", region_name=region)
    s3 = session.client("s3", region_name=region)

    scan_iam_01(iam, findings, errors)
    scan_iam_02(iam, findings, errors)
    scan_s3_01(s3, findings, errors)
    scan_s3_02(s3, findings, errors)
    scan_cloudtrail(region, session, findings, errors)

    result = {
        "scan_time_utc": datetime.now(timezone.utc).isoformat(),
        "account_id": account_id,
        "caller_arn": caller_arn,
        "cloudtrail_region_checked": region,
        "mode": "read-only",
        "finding_count": len(findings),
        "scan_error_count": len(errors),
        "findings": findings,
        "scan_errors": errors,
        "notes": [
            "This is a starter scanner, not a complete AWS effective-permissions analyzer.",
            "CloudTrail checks inspect only the selected region.",
            "A scan error means a resource could not be assessed; it is not a passing result.",
            "Review findings in context before making security changes.",
        ],
    }

    output_path = Path(args.output)
    output_path.write_text(json.dumps(result, indent=2, default=str), encoding="utf-8")

    print("\nScan complete.")
    print(f"Findings: {len(findings)}")
    print(f"Scan errors: {len(errors)}")
    print(f"JSON report: {output_path.resolve()}")

    if findings:
        print("\nFindings:")
        for item in findings:
            print(f"- [{item['severity']}] {item['rule_id']}: {item['title']} — {item['resource']}")
    if errors:
        print("\nSome resources could not be assessed. Review scan_errors in the JSON report.")


if __name__ == "__main__":
    main()
