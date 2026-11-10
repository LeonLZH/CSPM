"""
CSPM Mini Platform - Read-only AWS scanner with PASS/FAIL/ERROR/NOT_APPLICABLE
Checks IAM-01, IAM-02, S3-01, S3-02, CT-01 and CT-02.
Requires: py -m pip install boto3 mysql-connector-python
"""

import argparse
import json
import os
from datetime import datetime, timezone
from pathlib import Path

import boto3
import mysql.connector
from botocore.exceptions import ClientError, BotoCoreError


def now_utc():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def paginate(client, operation, result_key, **kwargs):
    paginator = client.get_paginator(operation)
    for page in paginator.paginate(**kwargs):
        yield from page.get(result_key, [])


class ScanRecorder:
    """Collects every assessment and keeps findings/errors separately for JSON."""
    def __init__(self):
        self.results = []
        self.findings = []
        self.errors = []

    def add(self, rule_id, service, resource_id, resource_type, status,
            description, evidence="", recommendation="", severity="INFO"):
        item = {
            "rule_id": rule_id,
            "cis_control_id": None,
            "service": service,
            "resource_id": str(resource_id),
            "resource_type": resource_type,
            "result_status": status,
            "description": description,
            "evidence": str(evidence or ""),
            "recommendation": recommendation,
            "severity_level": severity,
        }
        self.results.append(item)

        if status == "FAIL":
            self.findings.append({
                "rule_id": rule_id,
                "title": description,
                "severity": severity,
                "resource": str(resource_id),
                "details": str(evidence or description),
                "recommendation": recommendation,
                "status": "OPEN",
            })
        elif status == "ERROR":
            self.errors.append({
                "rule_id": rule_id,
                "service": service,
                "resource": str(resource_id),
                "message": description,
            })

    def passed(self, rule, service, resource, resource_type, evidence):
        self.add(rule, service, resource, resource_type, "PASS",
                 f"{rule} assessment passed", evidence)

    def failed(self, rule, service, resource, resource_type, title, evidence,
               recommendation, severity):
        self.add(rule, service, resource, resource_type, "FAIL", title,
                 evidence, recommendation, severity)

    def error(self, rule, service, resource, resource_type, exc):
        self.add(rule, service, resource, resource_type, "ERROR",
                 f"Unable to assess {rule}: {exc}", str(exc))

    def not_applicable(self, rule, service, resource, resource_type, reason):
        self.add(rule, service, resource, resource_type, "NOT_APPLICABLE",
                 f"{rule} is not applicable", reason)


def scan_iam_01(iam, rec):
    try:
        users = list(paginate(iam, "list_users", "Users"))
    except (ClientError, BotoCoreError) as exc:
        rec.error("IAM-01", "iam", "all-users", "iam-user", exc)
        return

    for user in users:
        username = user["UserName"]
        resource = f"iam-user/{username}"
        try:
            iam.get_login_profile(UserName=username)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "NoSuchEntity":
                rec.not_applicable("IAM-01", "iam", resource, "iam-user",
                                   "The user does not have a console login profile.")
            else:
                rec.error("IAM-01", "iam", resource, "iam-user", exc)
            continue
        except BotoCoreError as exc:
            rec.error("IAM-01", "iam", resource, "iam-user", exc)
            continue

        try:
            devices = iam.list_mfa_devices(UserName=username).get("MFADevices", [])
        except (ClientError, BotoCoreError) as exc:
            rec.error("IAM-01", "iam", resource, "iam-user", exc)
            continue

        if devices:
            rec.passed("IAM-01", "iam", resource, "iam-user",
                       f"{len(devices)} MFA device(s) assigned.")
        else:
            rec.failed("IAM-01", "iam", resource, "iam-user",
                       "Console user has no MFA device",
                       "The IAM user has a console login profile but no MFA device is assigned.",
                       "Enable MFA for this console user, or remove console access if it is not required.",
                       "HIGH")


def statement_is_unrestricted_admin(statement):
    if statement.get("Effect") != "Allow":
        return False
    actions = statement.get("Action")
    resources = statement.get("Resource")
    actions = actions if isinstance(actions, list) else [actions]
    resources = resources if isinstance(resources, list) else [resources]
    return "*" in actions and "*" in resources


def document_has_unrestricted_admin(document):
    statements = document.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
    return any(isinstance(s, dict) and statement_is_unrestricted_admin(s)
               for s in statements)


def get_managed_policy_document(iam, policy_arn):
    policy = iam.get_policy(PolicyArn=policy_arn)["Policy"]
    version = iam.get_policy_version(
        PolicyArn=policy_arn,
        VersionId=policy["DefaultVersionId"])["PolicyVersion"]
    return version["Document"]


def scan_iam_02(iam, rec):
    principals = []
    try:
        principals.extend(("user", x["UserName"]) for x in paginate(iam, "list_users", "Users"))
        principals.extend(("group", x["GroupName"]) for x in paginate(iam, "list_groups", "Groups"))
        principals.extend(("role", x["RoleName"]) for x in paginate(iam, "list_roles", "Roles"))
    except (ClientError, BotoCoreError) as exc:
        rec.error("IAM-02", "iam", "all-principals", "iam-principal", exc)
        return

    for ptype, name in principals:
        resource = f"iam-{ptype}/{name}"
        if ptype == "user":
            list_attached, list_inline, get_inline = (
                iam.list_attached_user_policies, iam.list_user_policies, iam.get_user_policy)
            kwargs, attached_key = {"UserName": name}, "AttachedPolicies"
        elif ptype == "group":
            list_attached, list_inline, get_inline = (
                iam.list_attached_group_policies, iam.list_group_policies, iam.get_group_policy)
            kwargs, attached_key = {"GroupName": name}, "AttachedPolicies"
        else:
            list_attached, list_inline, get_inline = (
                iam.list_attached_role_policies, iam.list_role_policies, iam.get_role_policy)
            kwargs, attached_key = {"RoleName": name}, "AttachedPolicies"

        errors = []
        matches = []
        try:
            attached = list_attached(**kwargs).get(attached_key, [])
            inline_names = list_inline(**kwargs).get("PolicyNames", [])
        except (ClientError, BotoCoreError) as exc:
            rec.error("IAM-02", "iam", resource, f"iam-{ptype}", exc)
            continue

        for policy in attached:
            pname = policy.get("PolicyName", "unknown-managed-policy")
            try:
                doc = get_managed_policy_document(iam, policy["PolicyArn"])
                if document_has_unrestricted_admin(doc):
                    matches.append(f"Managed policy '{pname}'")
            except (ClientError, BotoCoreError, KeyError, TypeError) as exc:
                errors.append(f"{pname}: {exc}")

        for pname in inline_names:
            try:
                doc = get_inline(**kwargs, PolicyName=pname)["PolicyDocument"]
                if document_has_unrestricted_admin(doc):
                    matches.append(f"Inline policy '{pname}'")
            except (ClientError, BotoCoreError, KeyError, TypeError) as exc:
                errors.append(f"{pname}: {exc}")

        if matches:
            rec.failed("IAM-02", "iam", resource, f"iam-{ptype}",
                       "Unrestricted administrative policy detected",
                       "; ".join(matches) + ". Pattern: Effect=Allow, Action='*', Resource='*'. "
                       "This is not a complete effective-permissions analysis.",
                       "Apply least privilege where appropriate. If access is justified, document "
                       "the business reason and review it periodically.", "HIGH")
        if errors:
            rec.error("IAM-02", "iam", resource, f"iam-{ptype}",
                      "Policy read error(s): " + " | ".join(errors))
        elif not matches:
            rec.passed("IAM-02", "iam", resource, f"iam-{ptype}",
                       "All attached and inline policies were read; no direct wildcard admin pattern was found.")


def policy_enforces_secure_transport(document):
    statements = document.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
    for statement in statements:
        if not isinstance(statement, dict) or statement.get("Effect") != "Deny":
            continue
        condition = statement.get("Condition", {})
        for operator in ("Bool", "BoolIfExists"):
            values = condition.get(operator, {})
            if isinstance(values, dict):
                value = values.get("aws:SecureTransport")
                if value is False or (isinstance(value, str) and value.lower() == "false"):
                    return True
    return False


def list_buckets(s3, rec, rule):
    try:
        return s3.list_buckets().get("Buckets", [])
    except (ClientError, BotoCoreError) as exc:
        rec.error(rule, "s3", "all-buckets", "s3-bucket", exc)
        return None


def scan_s3_01(s3, rec):
    buckets = list_buckets(s3, rec, "S3-01")
    if buckets is None:
        return
    for bucket in buckets:
        name = bucket["Name"]
        resource = f"s3-bucket/{name}"
        try:
            response = s3.get_bucket_policy(Bucket=name)
            document = response["Policy"]
            if isinstance(document, str):
                document = json.loads(document)
            if policy_enforces_secure_transport(document):
                rec.passed("S3-01", "s3", resource, "s3-bucket",
                           "Bucket policy contains a Deny condition for aws:SecureTransport=false.")
            else:
                rec.failed("S3-01", "s3", resource, "s3-bucket",
                           "Bucket policy does not clearly enforce HTTPS-only access",
                           "No explicit Deny statement for aws:SecureTransport=false was found. "
                           "Other controls may exist.",
                           "Review the bucket policy and consider denying insecure transport using "
                           "aws:SecureTransport. Test policy changes carefully.", "MEDIUM")
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if code in {"NoSuchBucketPolicy", "NoSuchBucketPolicyException"}:
                rec.failed("S3-01", "s3", resource, "s3-bucket",
                           "Bucket has no bucket policy to enforce HTTPS-only access",
                           "No bucket policy was found. This check cannot identify a policy statement "
                           "enforcing HTTPS-only access.",
                           "Consider adding and testing a bucket policy that denies insecure transport.",
                           "MEDIUM")
            else:
                rec.error("S3-01", "s3", resource, "s3-bucket", exc)
        except (ValueError, KeyError, TypeError) as exc:
            rec.error("S3-01", "s3", resource, "s3-bucket", exc)


def scan_s3_02(s3, rec):
    buckets = list_buckets(s3, rec, "S3-02")
    if buckets is None:
        return
    keys = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
    for bucket in buckets:
        name = bucket["Name"]
        resource = f"s3-bucket/{name}"
        try:
            config = s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
            disabled = [key for key in keys if not config.get(key, False)]
            if disabled:
                rec.failed("S3-02", "s3", resource, "s3-bucket",
                           "S3 Block Public Access protections are incomplete",
                           "Disabled settings: " + ", ".join(disabled),
                           "Review whether public access is required. Enable appropriate Block Public "
                           "Access settings after confirming they will not break intended access.", "HIGH")
            else:
                rec.passed("S3-02", "s3", resource, "s3-bucket",
                           "All four bucket-level S3 Block Public Access settings are enabled.")
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if code in {"NoSuchPublicAccessBlockConfiguration",
                        "NoSuchPublicAccessBlockConfigurationException"}:
                rec.failed("S3-02", "s3", resource, "s3-bucket",
                           "S3 Block Public Access configuration is missing",
                           "No bucket-level configuration was found. Account-level settings may still apply.",
                           "Review account-level and bucket-level settings, and enable appropriate protections.",
                           "HIGH")
            else:
                rec.error("S3-02", "s3", resource, "s3-bucket", exc)
        except (BotoCoreError, KeyError, TypeError) as exc:
            rec.error("S3-02", "s3", resource, "s3-bucket", exc)


def scan_cloudtrail(region, session, rec):
    cloudtrail = session.client("cloudtrail", region_name=region)
    kms = session.client("kms", region_name=region)
    try:
        trails = cloudtrail.describe_trails(includeShadowTrails=False).get("trailList", [])
    except (ClientError, BotoCoreError) as exc:
        rec.error("CT-01", "cloudtrail", f"cloudtrail-region/{region}", "cloudtrail-region", exc)
        rec.error("CT-02", "cloudtrail", f"cloudtrail-region/{region}", "cloudtrail-region", exc)
        return

    if not trails:
        resource = f"cloudtrail-region/{region}"
        rec.failed("CT-01", "cloudtrail", resource, "cloudtrail-region",
                   "No CloudTrail trail found in selected region",
                   "No trail was returned for this region. Event History can still be available.",
                   "Confirm required audit coverage. Configure a trail if persistent log delivery is required.",
                   "MEDIUM")
        rec.failed("CT-02", "cloudtrail", resource, "cloudtrail-region",
                   "No CloudTrail trail encryption configuration found",
                   "No trail was returned, so trail-level KMS encryption could not be assessed.",
                   "If a trail is required, review whether its log files should use a customer-managed KMS key.",
                   "MEDIUM")
        return

    seen = set()
    for trail in trails:
        trail_arn = trail.get("TrailARN") or trail.get("Name", "unknown-trail")
        if trail_arn in seen:
            continue
        seen.add(trail_arn)
        name = trail.get("Name", trail_arn)
        resource = f"cloudtrail/{name}"

        if trail.get("LogFileValidationEnabled", False):
            rec.passed("CT-01", "cloudtrail", resource, "cloudtrail-trail",
                       "CloudTrail log-file validation is enabled.")
        else:
            rec.failed("CT-01", "cloudtrail", resource, "cloudtrail-trail",
                       "CloudTrail log-file validation is disabled",
                       "LogFileValidationEnabled is false or absent in the returned trail configuration.",
                       "Enable CloudTrail log-file validation if required by your security policy.",
                       "MEDIUM")

        key_id = trail.get("KmsKeyId")
        if not key_id:
            rec.failed("CT-02", "cloudtrail", resource, "cloudtrail-trail",
                       "CloudTrail is not configured with a KMS key",
                       "No KmsKeyId is configured for this trail.",
                       "If required, configure the trail to use an appropriate customer-managed KMS key.",
                       "MEDIUM")
            continue
        try:
            metadata = kms.describe_key(KeyId=key_id)["KeyMetadata"]
            if metadata.get("KeyManager") == "CUSTOMER":
                rec.passed("CT-02", "cloudtrail", resource, "cloudtrail-trail",
                           "CloudTrail uses a customer-managed KMS key.")
            else:
                rec.failed("CT-02", "cloudtrail", resource, "cloudtrail-trail",
                           "CloudTrail KMS key is not customer-managed",
                           f"Configured key KeyManager is '{metadata.get('KeyManager', 'unknown')}'.",
                           "Review whether the requirement calls for a customer-managed KMS key.",
                           "MEDIUM")
        except (ClientError, BotoCoreError) as exc:
            rec.error("CT-02", "kms", resource, "cloudtrail-trail", exc)


def save_to_mysql(args, account_id, started, ended, region, rec, posture):
    conn = mysql.connector.connect(
        host=args.db_host, port=args.db_port, user=args.db_user,
        password=args.db_password, database=args.db_name,
    )
    try:
        cur = conn.cursor()
        counts = {status: sum(1 for x in rec.results if x["result_status"] == status)
                  for status in ("PASS", "FAIL", "ERROR", "NOT_APPLICABLE")}
        cur.execute(
            """INSERT INTO scan_runs
               (aws_account_id, scan_start_time, scan_end_time, scan_status,
                total_resources, total_checks, passed_checks, failed_checks,
                manual_checks, error_checks, posture_score)
               VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
            (account_id, started, ended,
             "COMPLETED_ERRORS" if counts["ERROR"] else "COMPLETED",
             len({x["resource_id"] for x in rec.results}), len(rec.results),
             counts["PASS"], counts["FAIL"], counts["NOT_APPLICABLE"],
             counts["ERROR"], posture),
        )
        scan_id = cur.lastrowid
        rows = []
        for x in rec.results:
            sev = x["severity_level"]
            score = {"CRITICAL": 64, "HIGH": 48, "MEDIUM": 32, "LOW": 16}.get(sev, 0)
            rows.append((
                scan_id, x["rule_id"], x["cis_control_id"], x["service"],
                x["resource_id"], x["resource_type"], x["result_status"],
                x["description"], x["evidence"], score, sev,
                None, None, None,
            ))
        cur.executemany(
            """INSERT INTO scan_results
               (scan_id, rule_id, cis_control_id, service, resource_id, resource_type,
                result_status, description, evidence, severity_score, severity_level,
                severity_factor, exposure_factor, exploitability_factor)
               VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
            rows,
        )
        conn.commit()
        return scan_id, counts
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def main():
    parser = argparse.ArgumentParser(description="Read-only CSPM scanner with MySQL storage.")
    parser.add_argument("--region", default=None,
                        help="CloudTrail region (default: AWS profile region or us-east-1).")
    parser.add_argument("--output", default="scan_results.json")
    parser.add_argument("--db-host", default=os.getenv("CSPM_DB_HOST", "localhost"))
    parser.add_argument("--db-port", type=int, default=int(os.getenv("CSPM_DB_PORT", "3306")))
    parser.add_argument("--db-user", default=os.getenv("CSPM_DB_USER", "root"))
    parser.add_argument("--db-password", default=os.getenv("CSPM_DB_PASSWORD"))
    parser.add_argument("--db-name", default=os.getenv("CSPM_DB_NAME", "cspm_platform"))
    args = parser.parse_args()

    if args.db_password is None:
        parser.error("Set CSPM_DB_PASSWORD or provide --db-password.")

    session = boto3.Session()
    region = args.region or session.region_name or "us-east-1"
    started = now_utc()
    try:
        identity = session.client("sts", region_name=region).get_caller_identity()
        account_id = identity.get("Account", "unknown")
        caller_arn = identity.get("Arn", "unknown")
    except (ClientError, BotoCoreError) as exc:
        raise SystemExit(f"Could not verify AWS credentials/account: {exc}")

    print(f"Scanning AWS account: {account_id}")
    print(f"Credential identity: {caller_arn}")
    print(f"CloudTrail region: {region}")
    rec = ScanRecorder()

    iam = session.client("iam", region_name=region)
    s3 = session.client("s3", region_name=region)
    scan_iam_01(iam, rec)
    scan_iam_02(iam, rec)
    scan_s3_01(s3, rec)
    scan_s3_02(s3, rec)
    scan_cloudtrail(region, session, rec)

    ended = now_utc()
    passed = sum(x["result_status"] == "PASS" for x in rec.results)
    failed = sum(x["result_status"] == "FAIL" for x in rec.results)
    # ERROR and NOT_APPLICABLE are excluded from the compliance percentage.
    risk_scores = sum(
    {"CRITICAL": 64, "HIGH": 48, "MEDIUM": 32, "LOW": 16}.get(
        x["severity_level"], 0
    )
    for x in rec.results
    if x["result_status"] == "FAIL"
    )

    # N = total applicable assessments (PASS + FAIL).
    N = passed + failed

    # Calculate posture score using the risk-based formula.
    posture = round(100 * (1 - (risk_scores / (64 * N))), 2) if N > 0 else None
    
    counts = {status: sum(x["result_status"] == status for x in rec.results)
              for status in ("PASS", "FAIL", "ERROR", "NOT_APPLICABLE")}

    result = {
        "scan_start_time_utc": started.isoformat(),
        "scan_end_time_utc": ended.isoformat(),
        "account_id": account_id,
        "caller_arn": caller_arn,
        "cloudtrail_region_checked": region,
        "mode": "read-only",
        "total_checks": len(rec.results),
        "status_counts": counts,
        "posture_score": posture,
        "findings": rec.findings,
        "scan_errors": rec.errors,
        "assessment_results": rec.results,
        "notes": [
            "PASS means the check was assessed and passed.",
            "FAIL means a configuration issue was detected.",
            "ERROR means the check could not be assessed; it is not a PASS.",
            "NOT_APPLICABLE means the rule does not apply to that resource.",
            "Posture score is PASS / (PASS + FAIL) * 100; ERROR and NOT_APPLICABLE are excluded.",
            "IAM-02 detects a straightforward wildcard policy pattern, not effective permissions.",
            "CloudTrail checks inspect only the selected region.",
            "manual_checks in scan_runs stores NOT_APPLICABLE counts because the supplied schema has no dedicated N/A column.",
        ],
    }

    output = Path(args.output)
    output.write_text(json.dumps(result, indent=2, default=str), encoding="utf-8")

    scan_id, db_counts = save_to_mysql(args, account_id, started, ended, region, rec, posture)
    print("\nScan complete.")
    print(f"Scan ID: {scan_id}")
    print(f"PASS: {db_counts['PASS']} | FAIL: {db_counts['FAIL']} | "
          f"ERROR: {db_counts['ERROR']} | NOT_APPLICABLE: {db_counts['NOT_APPLICABLE']}")
    print(f"Posture score: {posture if posture is not None else 'N/A'}")
    print(f"JSON report: {output.resolve()}")
    if rec.findings:
        print("\nFindings:")
        for item in rec.findings:
            print(f"- [{item['severity']}] {item['rule_id']}: {item['title']} - {item['resource']}")
    if rec.errors:
        print("\nSome checks could not be assessed. Review scan_errors in the JSON report.")


if __name__ == "__main__":
    main()
