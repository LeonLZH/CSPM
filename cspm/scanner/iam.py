"""IAM and Organizations configuration checks."""

import csv
import io
import json
from datetime import datetime, timedelta
from urllib.parse import unquote

from botocore.exceptions import ClientError

from .core import (
    AWS_ERRORS, EvidenceError, Observation, Status, decision, error_code, error_details,
    paginate, read_optional,
)


def assess_iam(ctx, rule):
    control = rule.cis_control_id
    if control in ("2.10", "2.11", "2.12"):
        assess_iam_users(ctx, rule)
    elif control in ("2.14", "2.17"):
        assess_iam_inventory(ctx, rule)
    elif control == "2.18":
        ctx.regional(lambda context, region: context.run(
            rule, region, region, external_analyzer, context, region), ("accessanalyzer",),
            global_services=("organizations",))
    else:
        ctx.run(rule, "global", ctx.account_id, _ACCOUNT_CHECKS[control], ctx, control)


def assess_iam_users(ctx, rule):
    iam = ctx.client("iam")
    try:
        users = ctx.cached("iam-users", lambda: list(paginate(iam, "list_users", "Users")))
    except AWS_ERRORS as exc:
        ctx.error(rule, "global", "inventory:iam-users", exc)
        return
    if not users:
        ctx.empty(rule, "global", "iam.list_users")
    for user in users:
        name = user["UserName"]
        arn = user.get("Arn", f"iam-user/{name}")
        if rule.cis_control_id == "2.12":
            check_rotation(ctx, rule, iam, name, arn)
        else:
            check = user_mfa if rule.cis_control_id == "2.10" else unused_credentials
            ctx.run(rule, "global", arn, check, ctx, iam, user)


def login_profile(ctx, iam, name):
    return ctx.cached(("login", name), read_optional, iam.get_login_profile,
                      "NoSuchEntity", UserName=name)


def user_mfa(ctx, iam, user):
    name = user["UserName"]
    evidence = {"operations": ["iam.get_login_profile", "iam.list_mfa_devices"], "user_name": name}
    evidence["console_password_enabled"] = login_profile(ctx, iam, name) is not None
    if not evidence["console_password_enabled"]:
        evidence["operations"].pop()
        return Observation(Status.NOT_APPLICABLE, "The IAM user has no console login profile.", evidence)
    count = sum(1 for _ in paginate(iam, "list_mfa_devices", "MFADevices", UserName=name))
    evidence["mfa_device_count"] = count
    # Policy evidence supports a later risk assessment without affecting the MFA finding.
    if not count:
        evidence["permissions_inventory"] = user_permissions_inventory(iam, name)
    return decision(count > 0, "The console user has an assigned MFA device.",
                    "The console user has no assigned MFA device.", evidence)


def user_permissions_inventory(iam, name):
    evidence = {"effective_permissions_verified": False, "read_errors": {}}
    for field, operation, collection, item_field in (
        ("groups", "list_groups_for_user", "Groups", "GroupName"),
        ("attached_policy_arns", "list_attached_user_policies", "AttachedPolicies", "PolicyArn"),
        ("inline_user_policies", "list_user_policies", "PolicyNames", None),
    ):
        try:
            evidence[field] = [item[item_field] if item_field else item
                               for item in paginate(iam, operation, collection, UserName=name)]
        except AWS_ERRORS as exc:
            evidence["read_errors"][field] = error_details(exc)
    return evidence


def access_keys(ctx, iam, name):
    return ctx.cached(("iam-keys", name), lambda: list(
        paginate(iam, "list_access_keys", "AccessKeyMetadata", UserName=name)))


def check_rotation(ctx, rule, iam, name, user_arn):
    try:
        active = [key for key in access_keys(ctx, iam, name) if key["Status"] == "Active"]
    except AWS_ERRORS as exc:
        ctx.error(rule, "global", user_arn, exc, resource_type="iam-user")
        return
    if not active:
        ctx.empty(rule, "global", "iam.list_access_keys", resource=user_arn)
    for key in active:
        ctx.run(rule, "global", f"{user_arn}/access-key/{key['AccessKeyId']}",
                rotation_observation, ctx.started_at, key)


def rotation_observation(now, key):
    created = key.get("CreateDate")
    if not isinstance(created, datetime) or created.utcoffset() is None:
        raise EvidenceError("The active key has no valid creation date.")
    since_rotation = now - created
    return decision(since_rotation <= timedelta(days=90), "The active access key is at most 90 days old.",
                    "The active access key is more than 90 days old.",
                    {"operation": "iam.list_access_keys", "status": key["Status"],
                     "created_at": created.isoformat(), "age_days": since_rotation.total_seconds() / 86400})


def unused_credentials(ctx, iam, user):
    name = user["UserName"]
    profile = login_profile(ctx, iam, name)
    credentials = []
    if profile is not None:
        last_used = user.get("PasswordLastUsed")
        if last_used is None:
            # IAM omits this field for some never-used and historically untracked passwords.
            # Login profile creation time does not establish when a password was last changed.
            credentials.append(("console_password", None))
        else:
            credentials.append(("console_password", last_used))
    for key in access_keys(ctx, iam, name):
        if key["Status"] != "Active":
            continue
        details = iam.get_access_key_last_used(AccessKeyId=key["AccessKeyId"])
        last_used = details.get("AccessKeyLastUsed", {}).get("LastUsedDate")
        credentials.append((key["AccessKeyId"], last_used or key.get("CreateDate")))
    if not credentials:
        return Observation(Status.NOT_APPLICABLE, "The user has no active password or access key.",
                           {"user_name": name})
    cutoff = ctx.started_at - timedelta(days=45)
    evidence = {
        "operations": ["iam.list_users", "iam.get_login_profile", "iam.list_access_keys",
                       "iam.get_access_key_last_used"],
        "last_use_or_key_creation": {label: date.isoformat() if date else None for label, date in credentials},
        "cutoff": cutoff.isoformat(),
    }
    stale = [label for label, date in credentials if date is not None and date <= cutoff]
    if stale:
        evidence["stale_credentials"] = stale
        return Observation(Status.FAIL, "An active credential has been unused for at least 45 days.", evidence)
    if any(date is None for _, date in credentials):
        return Observation(Status.MANUAL_REVIEW, "The age or last-use date of an active credential is unknown.", evidence)
    return Observation(Status.PASS, "All active credentials have evidence within the 45-day window.", evidence)


def root_controls(ctx, control):
    iam = ctx.client("iam")
    summary = ctx.cached("iam-account-summary", iam.get_account_summary).get("SummaryMap", {})
    fields = ("AccountAccessKeysPresent", "AccountMFAEnabled", "AccountPasswordPresent")
    evidence = {"operation": "iam.get_account_summary", **{key: summary.get(key) for key in fields}}
    if control == "2.4":
        present = summary.get(fields[0])
        if type(present) is not int or present < 0:
            raise EvidenceError("Root access key presence is unavailable.")
        return decision(present == 0, "No root access key exists.", "A root access key exists.", evidence)

    mfa, password = (summary.get(key) for key in fields[1:])
    if control == "2.5":
        if mfa == 1 or password == 0:
            return Observation(Status.PASS, "Root MFA is enabled or the root password is absent.", evidence)
        if mfa == 0 and password == 1:
            return Observation(Status.FAIL, "A root password exists and root MFA is disabled.", evidence)
        raise EvidenceError("Root MFA or password presence is unavailable.")
    if password == 0:
        return Observation(Status.NOT_APPLICABLE, "The root password is absent.", evidence)
    if password != 1 or mfa not in (0, 1):
        raise EvidenceError("Root MFA or password presence is unavailable.")
    if mfa == 0:
        return Observation(Status.FAIL, "Root console access exists without MFA.", evidence)
    root_virtual = [
        device for device in paginate(iam, "list_virtual_mfa_devices", "VirtualMFADevices",
                                      AssignmentStatus="Assigned")
        if device.get("User", {}).get("Arn") == f"arn:{ctx.partition}:iam::{ctx.account_id}:root"
        or device["SerialNumber"] == f"arn:{ctx.partition}:iam::{ctx.account_id}:mfa/root-account-mfa-device"
    ]
    evidence["assigned_root_virtual_mfa_count"] = len(root_virtual)
    return Observation(Status.MANUAL_REVIEW,
                       "Root MFA is enabled. Confirm whether a hardware device is registered.", evidence)


def root_activity(ctx, _control):
    iam = ctx.client("iam")
    try:
        report = iam.get_credential_report()
    except ClientError as exc:
        if error_code(exc) in (
            "ReportNotPresent", "ReportInProgress", "ReportExpired"
        ):
            return Observation(Status.MANUAL_REVIEW, "No current pre-generated credential report is available.")
        raise
    root = next((row for row in csv.DictReader(io.StringIO(report["Content"].decode("utf-8-sig")))
                 if row.get("user") == "<root_account>"), None)
    if root is None:
        raise EvidenceError("The credential report contains no root row.")
    evidence = {
        "operation": "iam.get_credential_report",
        "generated_at": report["GeneratedTime"].isoformat(),
        "password_enabled": root.get("password_enabled"),
        "mfa_active": root.get("mfa_active"),
        "password_last_used": root.get("password_last_used"),
        "access_key_1_last_used_date": root.get("access_key_1_last_used_date"),
        "access_key_2_last_used_date": root.get("access_key_2_last_used_date"),
    }
    if evidence["password_enabled"] == "true" and evidence["mfa_active"] == "false":
        return Observation(Status.FAIL, "The credential report shows a root password without MFA.", evidence)
    return Observation(Status.MANUAL_REVIEW, "Review the context and purpose of root activity.", evidence)


def password_policy(ctx, control):
    iam = ctx.client("iam")
    result = ctx.cached("iam-password-policy", read_optional, iam.get_account_password_policy, "NoSuchEntity")
    key, threshold = ("MinimumPasswordLength", 14) if control == "2.8" else ("PasswordReusePrevention", 24)
    policy = result["PasswordPolicy"] if result else {}
    value = policy.get(key, 0)
    if type(value) is not int:
        raise EvidenceError(f"Invalid IAM password policy field: {key}.")
    return decision(value >= threshold, "The configured password policy meets the benchmark setting.",
                    "The required password policy setting is absent or too low.",
                    {"operation": "iam.get_account_password_policy", "policy_present": result is not None,
                     "setting": key, "value": policy.get(key), "required_minimum": threshold})


def managed_policy_attachment(ctx, control):
    iam = ctx.client("iam")
    support = control == "2.15"
    name = "AWSSupportAccess" if support else "AWSCloudShellFullAccess"
    arn = f"arn:{ctx.partition}:iam::aws:policy/{name}"
    pages = iam.get_paginator("list_entities_for_policy").paginate(PolicyArn=arn)
    counts = dict.fromkeys(("PolicyRoles", "PolicyGroups", "PolicyUsers"), 0)
    for page in pages:
        for key in counts:
            counts[key] += len(page.get(key, ()))
    compliant = counts["PolicyRoles"] > 0 if support else not any(counts.values())
    return decision(compliant, "The managed policy attachments satisfy the audit.",
                    "The managed policy attachments do not satisfy the audit.",
                    {"operation": "iam.list_entities_for_policy", "policy_arn": arn, **counts})


def assess_iam_inventory(ctx, rule):
    iam = ctx.client("iam")
    if rule.cis_control_id == "2.14":
        operation, collection, source_key = "list_policies", "Policies", "Arn"
        check, kwargs = attached_policy, {"Scope": "All", "OnlyAttached": True}
    else:
        operation, collection, source_key = "list_server_certificates", "ServerCertificateMetadataList", "Arn"
        check, kwargs = certificate, {}
    found = False
    for item in paginate(iam, operation, collection, required=rule.cis_control_id == "2.17", **kwargs):
        found = True
        ctx.run(rule, "global", item[source_key], check, ctx, iam, item)
    if not found and rule.cis_control_id == "2.17":
        ctx.record(rule, "global", "inventory:global", Observation(
            Status.PASS, "IAM stores no server certificates, so none are expired.",
            {"operation": "iam.list_server_certificates", "resource_count": 0},
        ))
    elif not found:
        ctx.empty(rule, "global", f"iam.{operation}")


def policy_statements(document):
    if isinstance(document, str):
        try:
            document = json.loads(document)
        except (json.JSONDecodeError, UnicodeError) as exc:
            decoded = unquote(document)
            if decoded == document:
                raise EvidenceError("AWS returned an unreadable policy document.") from exc
            try:
                document = json.loads(decoded)
            except (json.JSONDecodeError, UnicodeError) as decoded_error:
                raise EvidenceError("AWS returned an unreadable policy document.") from decoded_error
    if not isinstance(document, dict):
        raise EvidenceError("AWS returned an invalid policy document.")
    statements = document.get("Statement")
    if isinstance(statements, dict):
        statements = [statements]
    if not isinstance(statements, list) or not all(isinstance(item, dict) for item in statements):
        raise EvidenceError("AWS returned invalid policy statements.")
    return statements


def policy_values(value):
    return value if isinstance(value, list) else [value]


def wildcard_principal(principal):
    if isinstance(principal, dict):
        return "*" in policy_values(principal.get("AWS"))
    return principal == "*"


def resource_policy_observation(statements, operation):
    wildcard, unrestricted = [], []
    for index, statement in enumerate(statements):
        if statement.get("Effect") == "Allow" and wildcard_principal(statement.get("Principal")):
            wildcard.append(index)
            if not statement.get("Condition"):
                unrestricted.append(index)
    evidence = {"operation": operation, "wildcard_allow_statement_indexes": wildcard,
                "unconditioned_wildcard_statement_indexes": unrestricted}
    if unrestricted:
        return Observation(Status.FAIL, "The policy includes an Allow with a wildcard principal and no conditions.",
                           evidence)
    if wildcard:
        return Observation(Status.MANUAL_REVIEW, "Review whether the wildcard Allow conditions restrict access.",
                           evidence)
    return Observation(Status.PASS, "No wildcard Allow principal was found in the inspected policy.", evidence)


def attached_policy(_ctx, iam, item):
    arn, version = item["Arn"], item["DefaultVersionId"]
    response = iam.get_policy_version(PolicyArn=arn, VersionId=version)
    statements = policy_statements(response["PolicyVersion"]["Document"])
    matched = [index for index, statement in enumerate(statements)
               if statement.get("Effect") == "Allow"
               and "*" in policy_values(statement.get("Action"))
               and "*" in policy_values(statement.get("Resource"))]
    return decision(not matched, "No full administrative allow statement was found.",
                    "An attached managed policy includes a wildcard administrative allow.",
                    {"operation": "iam.get_policy_version", "policy_arn": arn, "version": version,
                     "matching_statement_indexes": matched})


def certificate(ctx, _iam, item):
    expires = item.get("Expiration")
    if not isinstance(expires, datetime) or expires.utcoffset() is None:
        raise EvidenceError("IAM did not return a valid certificate expiration.")
    return decision(expires > ctx.started_at, "The IAM certificate has not expired.",
                    "The IAM certificate is expired.",
                    {"operation": "iam.list_server_certificates", "expiration": expires.isoformat()})


def external_analyzer(ctx, region):
    client = ctx.client("accessanalyzer", region)
    seen = []
    for analyzer_type in ("ACCOUNT", "ORGANIZATION"):
        analyzers = list(paginate(client, "list_analyzers", "analyzers", type=analyzer_type))
        seen.extend({key: a.get(key) for key in ("arn", "type", "status")} for a in analyzers)
        if any(a.get("status") == "ACTIVE" for a in analyzers):
            return Observation(Status.PASS, "An active external access analyzer was found.",
                               {"operation": "accessanalyzer.list_analyzers", "analyzers": seen})
    # Member-account reads may not list an analyzer owned by the management/delegated account.
    if organization_info(ctx) is not None:
        return Observation(Status.MANUAL_REVIEW, "Verify any analyzer managed by another organization account.",
                           {"operation": "accessanalyzer.list_analyzers", "analyzers": seen})
    return Observation(Status.FAIL, "No active external access analyzer was found.",
                       {"operation": "accessanalyzer.list_analyzers", "analyzers": seen})


def organization_info(ctx):
    client = ctx.client("organizations")
    return ctx.cached("organization", read_optional, client.describe_organization,
                      "AWSOrganizationsNotInUseException")


_ACCOUNT_CHECKS = {
    "2.4": root_controls, "2.5": root_controls, "2.6": root_controls, "2.7": root_activity,
    "2.8": password_policy, "2.9": password_policy,
    "2.15": managed_policy_attachment, "2.20": managed_policy_attachment,
}
