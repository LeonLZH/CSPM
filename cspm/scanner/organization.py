"""Read-only organization and account governance assessments."""

from .core import AWS_ERRORS, Observation, Status, paginate, read_optional
from .iam import organization_info, policy_statements
from .logging_checks import collect_trails


def assess_organization(ctx, rule):
    if rule.cis_control_id == "2.3":
        ctx.run(rule, "global", ctx.account_id, security_contact, ctx)
        return

    response = organization_info(ctx)
    if response is None:
        ctx.empty(rule, "global", "organizations.describe_organization", resource=ctx.account_id)
        return
    organization = response["Organization"]
    org_id = organization["Id"]
    management = organization.get("ManagementAccountId") or organization.get("MasterAccountId")
    if management != ctx.account_id:
        ctx.manual(rule, "global", org_id, "Management-account evidence is needed for this organization audit.",
                   {"operation": "organizations.describe_organization", "management_account_id": management})
        return
    check = {"2.1.1": centralized_root, "2.1.5": organization_policy, "2.1.6": integrated_services}
    ctx.run(rule, "global", org_id, check[rule.cis_control_id], ctx, org_id)


def trusted_services(ctx):
    client = ctx.client("organizations")
    return ctx.cached("trusted-organizations-services", lambda: {
        service["ServicePrincipal"] for service in paginate(
            client, "list_aws_service_access_for_organization", "EnabledServicePrincipals")
    })


def centralized_root(ctx, _org_id):
    trusted = "iam.amazonaws.com" in trusted_services(ctx)
    evidence = {"operations": ["organizations.list_aws_service_access_for_organization"], "iam_trusted_access": trusted}
    if not trusted:
        return Observation(Status.FAIL, "AWS Organizations does not report trusted access for IAM.", evidence)
    features = ctx.client("iam").list_organizations_features().get("EnabledFeatures", [])
    evidence["operations"].append("iam.list_organizations_features")
    evidence["enabled_features"] = features
    if "RootCredentialsManagement" not in features:
        return Observation(Status.FAIL, "Centralized root credentials management is not enabled.", evidence)
    return Observation(Status.MANUAL_REVIEW, "The required root configuration is present. Review any optional IAM delegation.",
                       evidence)


def organization_policy(ctx, _org_id):
    client = ctx.client("organizations")
    result = read_optional(client.describe_resource_policy, "ResourcePolicyNotFoundException")
    evidence = {"operation": "organizations.describe_resource_policy", "policy_present": result is not None}
    if result is None:
        return Observation(Status.FAIL, "The organization has no resource-based delegation policy.", evidence)
    policy = result["ResourcePolicy"]
    statements = policy_statements(policy["Content"])
    evidence["policy_id"] = policy.get("ResourcePolicySummary", {}).get("Id")
    evidence["allow_statements"] = sum(statement.get("Effect") == "Allow" for statement in statements)
    if not evidence["allow_statements"]:
        return Observation(Status.FAIL, "The Organizations resource policy grants no permissions.", evidence)
    return Observation(Status.MANUAL_REVIEW, "Validate delegate purpose, policy-management permissions, and least privilege.", evidence)


def integrated_services(ctx, _org_id):
    trails, errors = collect_trails(ctx)
    if errors:
        raise errors[0][1]
    organization_trail = any(trail.get("IsOrganizationTrail") is True for trail in trails.values())
    trusted = trusted_services(ctx)
    evidence = {"operations": ["cloudtrail.describe_trails", "organizations.list_aws_service_access_for_organization"],
                "trusted_services": sorted(trusted), "organization_cloudtrail_found": organization_trail,
                "scope": "CloudTrail delegation only"}
    if not organization_trail:
        return Observation(Status.MANUAL_REVIEW, "No organization trail was found in scope. Review other integrated services.", evidence)
    if "cloudtrail.amazonaws.com" not in trusted:
        return Observation(Status.FAIL, "An organization trail exists without reported CloudTrail trusted access.", evidence)
    org = ctx.client("organizations")
    delegates = list(paginate(org, "list_delegated_administrators", "DelegatedAdministrators",
                              ServicePrincipal="cloudtrail.amazonaws.com"))
    evidence["operations"].append("organizations.list_delegated_administrators")
    evidence["cloudtrail_delegated_account_ids"] = [item["Id"] for item in delegates if item["Id"] != ctx.account_id]
    if not evidence["cloudtrail_delegated_account_ids"]:
        return Observation(Status.FAIL, "An organization trail exists without a delegated member administrator.", evidence)
    return Observation(Status.MANUAL_REVIEW, "CloudTrail delegates are present. Verify their purpose and other integrations.", evidence)


def security_contact(ctx):
    contact = read_optional(ctx.client("account").get_alternate_contact, "ResourceNotFoundException",
                            AlternateContactType="SECURITY")
    fields = ("Name", "Title", "EmailAddress", "PhoneNumber")
    values = contact.get("AlternateContact", {}) if contact else {}
    # Preserve presence evidence without persisting names or contact details.
    evidence = {"operation": "account.get_alternate_contact", "contact_type": "SECURITY",
                "fields_present": {key: bool(values.get(key)) for key in fields},
                "scope": "current account"}
    if not all(evidence["fields_present"].values()):
        return Observation(Status.FAIL, "A complete security alternate contact is missing.", evidence)
    return Observation(Status.MANUAL_REVIEW, "Security contact fields are populated. Confirm contact suitability and reachability.", evidence)
