"""CIS Amazon Web Services Foundations Benchmark v7.0.0 project scope."""

from dataclasses import dataclass
from enum import StrEnum
from types import MappingProxyType


BENCHMARK_VERSION = "7.0.0"
BENCHMARK_NAME = "CIS Amazon Web Services Foundations Benchmark"
BENCHMARK_URL = "https://www.cisecurity.org/benchmark/amazon_web_services"


class Feasibility(StrEnum):
    FULL = "FULLY_AUTOMATED"
    PARTIAL = "PARTIALLY_AUTOMATED"
    MANUAL = "MANUAL"


@dataclass(frozen=True)
class Rule:
    cis_control_id: str
    title: str
    audit_page: int
    service: str
    resource_type: str
    feasibility: Feasibility
    audit_apis: tuple[str, ...]
    pass_criteria: str
    fail_criteria: str
    not_applicable_criteria: str
    manual_review_conditions: str
    threat_source: str
    threat_scenario: str
    initiation_criteria: str
    adverse_impact_criteria: str
    impact_criteria: str
    quick_remediation: str

    @property
    def rule_id(self):
        return f"CIS-{self.cis_control_id}"

    @property
    def benchmark_version(self):
        return BENCHMARK_VERSION

    @property
    def official_reference(self):
        return BENCHMARK_URL

    @property
    def required_evidence(self):
        return self.pass_criteria

    @property
    def error_handling(self):
        return "Record ERROR when an inventory or required AWS read fails."

    @property
    def assessment_assumptions(self):
        return "An assessment is scoped to the listed resources and observed configuration at scan time."

    @property
    def assessment_limitations(self):
        return self.manual_review_conditions

    @property
    def threat_type(self):
        return "NON_ADVERSARIAL" if self.cis_control_id in _NON_ADVERSARIAL_CONTROLS else "ADVERSARIAL"

    @property
    def potential_consequences(self):
        return _POTENTIAL_CONSEQUENCES[self.cis_control_id]

    @property
    def implementation_status(self):
        return {
            Feasibility.FULL: "IMPLEMENTED",
            Feasibility.PARTIAL: "PARTIALLY_IMPLEMENTED",
            Feasibility.MANUAL: "MANUAL_REVIEW",
        }[self.feasibility]


_NON_ADVERSARIAL_CONTROLS = frozenset({
    "2.1.5", "2.1.6", "2.2", "2.3", "2.7", "2.15", "2.17", "3.1.2", "4.3", "5.16",
})


_POTENTIAL_CONSEQUENCES = {
    "2.1.1": "Unauthorized root actions or disruption across affected member accounts.",
    "2.1.5": "Incorrect Organizations policies or inconsistent enforcement across member accounts.",
    "2.1.6": "Disruption or misconfiguration of services administered across the organization.",
    "2.2": "Missed account notices and delayed restoration or response.",
    "2.3": "Delayed response to a security incident or abuse notification.",
    "2.4": "Unauthorized account administration with root privileges.",
    "2.5": "Unauthorized root console access and account-wide changes.",
    "2.6": "Unauthorized root access if existing authentication protections are overcome.",
    "2.7": "Unintended privileged changes during routine administration.",
    "2.8": "Unauthorized use of an affected IAM user's privileges.",
    "2.9": "Account access using a previously exposed password and misuse of the user's permissions.",
    "2.10": "Unauthorized actions within the user's effective permissions. Resource impact depends on verified access and affected assets.",
    "2.11": "Unauthorized activity through a credential that should have been disabled.",
    "2.12": "Continued unauthorized use of an exposed active credential.",
    "2.14": "Broad unauthorized configuration changes, data access, or service disruption.",
    "2.15": "Delayed AWS support escalation during an incident.",
    "2.17": "Failed TLS connections and dependent service interruption.",
    "2.18": "Delayed detection of unintended external access to AWS resources.",
    "2.20": "Unauthorized movement or disclosure of data accessible from CloudShell.",
    "2.21": "Unauthorized actions or disclosure permitted by the affected resource policy.",
    "3.1.1": "Disclosure or alteration of data transmitted through an insufficiently protected path.",
    "3.1.2": "Permanent loss of object versions and disruption to dependent services.",
    "3.1.3": "Unrecognized exposure or inappropriate handling of data.",
    "3.1.4": "Unintended public access if a policy or ACL permits it.",
    "3.2.1": "Exposure of database contents if access to underlying storage is obtained.",
    "3.2.2": "Exposure to issues corrected in an applicable minor release.",
    "3.2.3": "Unauthorized access to affected database data or services if a usable network and authentication path exists.",
    "3.3.1": "Exposure of file system data if underlying storage is accessed.",
    "4.2": "Reduced confidence in CloudTrail log integrity during audit or incident investigation.",
    "4.3": "Delayed identification and correction of security-relevant configuration changes.",
    "4.4": "Loss of access-history evidence for incidents involving CloudTrail log buckets.",
    "4.5": "Reduced control over protection and access to CloudTrail audit data.",
    "4.10": "Reduced visibility into web requests during detection and incident investigation.",
    "5.1": "Delayed detection and investigation of repeated unauthorized API activity.",
    "5.2": "Delayed investigation of a console sign-in performed without MFA.",
    "5.6": "Missed evidence of suspicious sign-in attempts or authentication misuse.",
    "5.7": "Delayed response to key unavailability and disruption to dependent workloads.",
    "5.8": "Delayed response to S3 policy changes affecting access or data protection.",
    "5.10": "Delayed detection of network exposure or disruption after security group changes.",
    "5.16": "Reduced visibility into security findings and delayed remediation.",
}


_THREAT_SOURCES = {
    "2.1.5": "Management account operator",
    "2.1.6": "Management account operator",
    "2.2": "Contact routing failure or outdated account ownership",
    "2.3": "Missing or stale security contact routing",
    "2.7": "Root account operator",
    "2.15": "Incident response staffing or authorization gap",
    "2.17": "Certificate expiry affecting a dependent service",
    "2.20": "Principal with unnecessary CloudShell permissions",
    "3.1.1": "Network observer able to see unencrypted traffic",
    "3.1.2": "Operator with object version deletion permissions",
    "3.2.2": "Delayed maintenance and a threat affecting the deployed version",
    "4.3": "Administrative change or configuration drift",
    "5.16": "Failure to aggregate security findings in the affected scope",
}


def _rule(cis, title, page, service, resource, feasibility, apis, criterion, manual,
          scenario, consequence, remediation, *, na=None):
    return Rule(
        cis, title, page, service, resource, feasibility, tuple(apis.split()),
        criterion + ".", "A required condition in the audit criterion is demonstrably unmet.",
        na or "Successful discovery establishes that no resource of this type is in scope.",
        manual, _THREAT_SOURCES.get(cis, "Unauthorized actor or compromised principal"), scenario,
        "Assess targeting or event frequency using evidence specific to the stated threat event.",
        "Assess whether the documented protection gap and remaining safeguards permit the stated consequence.",
        consequence, remediation,
    )


F, P, M = Feasibility.FULL, Feasibility.PARTIAL, Feasibility.MANUAL
_RULES = (
    _rule("2.1.1", "Centralized root access", 21, "organizations", "organization", P,
          "organizations.describe_organization organizations.list_aws_service_access_for_organization iam.list_organizations_features",
          "IAM trusted access and centralized root credential management are enabled",
          "Management-account visibility or the suitability of an optional delegation may need review.",
          "An external actor misuses residual member-account root credentials.",
          "Review member-account criticality and the scope of retained root access.",
          "Enable IAM trusted access and centralized root credentials management.",
          na="The account has no AWS organization."),
    _rule("2.1.5", "Delegation of Organizations policy administration", 34, "organizations", "organization", P,
          "organizations.describe_organization organizations.describe_resource_policy",
          "A least-privilege Organizations resource policy delegates administration to a suitable member account",
          "A reviewer must validate the delegated principals, their purpose and allowed actions.",
          "A management account operator mistakenly changes organization policies.",
          "Identify policy types and member accounts affected by a policy change.",
          "Delegate policy management to a dedicated member account through an Organizations resource policy.",
          na="The account has no AWS organization."),
    _rule("2.1.6", "Delegation for integrated services", 37, "organizations", "organization", P,
          "organizations.describe_organization organizations.list_aws_service_access_for_organization organizations.list_delegated_administrators cloudtrail.describe_trails",
          "Each in-use service that supports delegation has trusted access and a suitable delegated member account",
          "Confirm the complete set of eligible services and the purpose of each delegate.",
          "A management account operator makes an unintended change to an integrated service.",
          "Identify affected services, accounts and management capabilities.",
          "Register dedicated member accounts as delegated administrators for applicable integrated services.",
          na="The account has no AWS organization, or the individual service is confirmed outside the delegation scope."),
    _rule("2.2", "Current AWS account contacts", 40, "account", "account", M,
          "", "Contact details are current and reach multiple people",
          "Account owners must verify ownership, accuracy and routing.",
          "An account owner misses a time-sensitive AWS notification.",
          "Review the likely effect of a delayed response.",
          "Update the account contacts and verify routing to multiple people."),
    _rule("2.3", "Registered security alternate contact", 43, "account", "account", P,
          "account.get_alternate_contact",
          "A usable SECURITY alternate contact is registered for each in-scope account",
          "Confirm real-world ownership and reachability for the registered contact.",
          "The security team misses an AWS security notification.",
          "Review escalation paths and the expected impact of notification delay.",
          "Register a monitored security team contact for the account."),
    _rule("2.4", "No root access keys", 46, "iam", "account", F, "iam.get_account_summary",
          "AccountAccessKeysPresent is zero", "Review whether a remaining key is in use and its exposure.",
          "An external actor uses a compromised root access key.",
          "Assess the services and data reachable by the account root user.", "Remove root access keys."),
    _rule("2.5", "Root user MFA", 49, "iam", "account", F, "iam.get_account_summary",
          "AccountMFAEnabled is one or AccountPasswordPresent is zero",
          "Review root credential management if account summary evidence is unavailable.",
          "An external actor uses a compromised root console password.",
          "Assess the impact of unrestricted access in the affected account.", "Enable MFA wherever the root password is present."),
    _rule("2.6", "Hardware MFA for root", 52, "iam", "account", P,
          "iam.get_account_summary iam.list_virtual_mfa_devices",
          "An applicable root account has verified hardware MFA",
          "Validate hardware MFA type if only MFA presence and virtual device inventory are available.",
          "An external actor overcomes the root user's existing authentication control.",
          "Assess root privileges and the account's critical workloads.", "Register hardware MFA for the root user.",
          na="The root password is absent."),
    _rule("2.7", "Avoid routine root user activity", 55, "iam", "account", P, "iam.get_credential_report",
          "Available root activity is reviewed and reserved for tasks requiring root",
          "Credential report timestamps cannot identify the purpose of an action. Review activity history and approved exceptions.",
          "Routine root use causes an accidental privileged change.",
          "Assess the affected systems and operational reliance on root access.", "Use delegated roles for daily work and review root activity."),
    _rule("2.8", "IAM minimum password length", 59, "iam", "account", F, "iam.get_account_password_policy",
          "MinimumPasswordLength is at least 14", "Consider actual authentication protections for risk assessment.",
          "An external actor obtains access using a weak password.",
          "Assess accessible workloads and data for affected IAM users.", "Set the IAM minimum password length to at least 14."),
    _rule("2.9", "IAM password reuse prevention", 62, "iam", "account", F, "iam.get_account_password_policy",
          "PasswordReusePrevention is set to 24", "Consider authentication protections and credential exposure.",
          "A previously exposed password is reused and enables unauthorized access.",
          "Assess the resources accessible with an affected password.", "Configure IAM to remember 24 previous passwords."),
    _rule("2.10", "MFA for IAM users with console passwords", 65, "iam", "iam-user", F,
          "iam.list_users iam.get_login_profile iam.list_mfa_devices iam.list_groups_for_user iam.list_attached_user_policies iam.list_user_policies",
          "Each user with a console login profile has an assigned MFA device",
          "Risk assessment needs actual permissions, asset context and authentication evidence.",
          "An external actor uses an IAM user's password to start an unauthorized console session.",
          "Evaluate effective permissions, affected asset criticality and data sensitivity.",
          "Enable MFA for the IAM user or remove unneeded console access.",
          na="Successful discovery shows no IAM users, or the user has no IAM login profile."),
    _rule("2.11", "Disable unused IAM credentials", 69, "iam", "iam-user", P,
          "iam.list_users iam.get_login_profile iam.list_access_keys iam.get_access_key_last_used",
          "No active IAM password or key has been unused for 45 days or more",
          "Missing activity dates or unknown age of a never-used password require review.",
          "An external actor uses an active credential that is no longer needed.",
          "Identify resources reachable with the credential and the effect of misuse.", "Disable or remove credentials unused for 45 days or more."),
    _rule("2.12", "Rotate active IAM access keys", 73, "iam", "iam-access-key", F,
          "iam.list_users iam.list_access_keys", "Each active IAM access key is no more than 90 days old",
          "Review the exposure and privileges of any old key.",
          "An external actor uses an exposed long-lived IAM access key.",
          "Identify effective privileges and associated data or workload impact.", "Rotate active access keys within 90 days.",
          na="The user has no active IAM access keys."),
    _rule("2.14", "Attached policies with full administrative privileges", 81, "iam", "iam-policy", F,
          "iam.list_policies iam.get_policy_version",
          "No attached managed policy default version contains an Allow statement with wildcard action and resource",
          "Effective privileges and compensating policy controls require additional review.",
          "Compromise of an identity with broad permissions leads to unauthorized account changes.",
          "Review affected principals, permission boundaries and workload criticality.",
          "Replace attached full-administration policies with appropriately scoped policies."),
    _rule("2.15", "AWS Support role", 85, "iam", "account", F, "iam.list_entities_for_policy",
          "At least one role has the AWS-managed AWSSupportAccess policy attached",
          "Confirm role usability when assessing operational risk.",
          "Incident response is delayed because responders lack a support role.",
          "Assess outage criticality and incident escalation alternatives.", "Attach AWSSupportAccess to a dedicated support role."),
    _rule("2.17", "Expired IAM server certificates", 93, "iam", "iam-certificate", F, "iam.list_server_certificates",
          "No stored IAM server certificate has expired", "Determine whether expired certificates are still used.",
          "An expired IAM certificate causes a service interruption.",
          "Review dependent services and certificate replacement paths.", "Remove expired IAM certificates after checking dependencies."),
    _rule("2.18", "Regional External Access Analyzer", 96, "accessanalyzer", "region", F,
          "accessanalyzer.list_analyzers organizations.describe_organization",
          "An active applicable external-access analyzer covers the account in each active Region",
          "Organization membership and analyzer coverage may require verification in member accounts.",
          "Unintended external access remains undetected.",
          "Review resource types in scope and the consequences of undetected access.", "Enable an External Access Analyzer in each active Region."),
    _rule("2.20", "Restrict AWSCloudShellFullAccess policy attachment", 102, "iam", "account", F, "iam.list_entities_for_policy",
          "The AWS-managed AWSCloudShellFullAccess policy has no attachments",
          "Review equivalent permissions separately for risk context.",
          "A principal with unnecessary CloudShell access enables inappropriate data movement.",
          "Evaluate available data and enforced transfer restrictions.", "Detach AWSCloudShellFullAccess and grant only necessary access."),
    _rule("2.21", "Restrict wildcard resource-policy principals", 106, "iam", "resource-policy", P,
          "s3.list_buckets s3.get_bucket_location s3.get_bucket_policy sqs.list_queues sqs.get_queue_attributes sns.list_topics sns.get_topic_attributes lambda.list_functions lambda.get_policy",
          "Wildcard Allow principals are constrained to trusted callers or services",
          "Other AWS services and conditional or ambiguous policies require review.",
          "An unintended principal accesses a resource allowed by a wildcard policy.",
          "Assess authorized actions, accessible assets and state-changing permissions.", "Narrow wildcard allows to trusted principals and conditions."),
    _rule("3.1.1", "Deny HTTP requests with an S3 bucket policy", 113, "s3", "s3-bucket", P,
          "s3.list_buckets s3.get_bucket_location s3.get_bucket_policy",
          "The bucket has a broadly scoped insecure-transport deny or the benchmark minimum-TLS deny",
          "Complex conditions and actions may require policy coverage review.",
          "A network observer intercepts data sent without the expected transport protection.",
          "Assess accessible objects and whether affected clients use insecure transport.", "Enforce secure transport or the benchmark minimum TLS policy."),
    _rule("3.1.2", "S3 MFA Delete", 120, "s3", "s3-bucket", P,
          "s3.list_buckets s3.get_bucket_location s3.get_bucket_versioning",
          "Applicable buckets have versioning and MFA Delete enabled",
          "Confirm bucket applicability when required settings are absent and sensitivity is unknown.",
          "An operator unintentionally permanently deletes protected object versions.",
          "Evaluate version recovery, workload dependence and data classification.", "Enable versioning and MFA Delete on applicable buckets."),
    _rule("3.1.3", "S3 discovery and classification", 123, "s3", "s3-bucket", M,
          "", "S3 data is discovered, classified and secured through an appropriate process",
          "Review classification and safeguards with the data owner, including eligible third-party tooling.",
          "Unclassified sensitive data is exposed or handled inappropriately.",
          "Determine the affected data types and consequences of exposure.", "Establish a recurring discovery and classification process."),
    _rule("3.1.4", "S3 Block Public Access", 126, "s3", "s3-bucket", F,
          "s3.list_buckets s3.get_bucket_location s3.get_public_access_block s3control.get_public_access_block",
          "All four Block Public Access settings cover the bucket via the account or bucket configuration",
          "If protection remains unverified, review organization controls and public access separately.",
          "An unintended public grant exposes a bucket that lacks the relevant preventive setting.",
          "Confirm actual access paths and data sensitivity before determining impact.", "Enable all four Block Public Access protections at the appropriate scope."),
    _rule("3.2.1", "RDS storage encryption", 132, "rds", "rds-instance", F, "rds.describe_db_instances",
          "StorageEncrypted is true for each database instance", "Determine sensitivity of stored data separately.",
          "Unauthorized access to underlying storage exposes database data.",
          "Assess data classification and downstream impact of disclosure.", "Migrate the affected instance to encrypted storage."),
    _rule("3.2.2", "RDS automatic minor version upgrades", 137, "rds", "rds-instance", F, "rds.describe_db_instances",
          "AutoMinorVersionUpgrade is true for each database instance", "Review approved maintenance practices and engine-specific context.",
          "A relevant fix remains unapplied during the exposure window.",
          "Assess instance reachability and business criticality.", "Enable automatic minor version upgrades for the instance."),
    _rule("3.2.3", "Private RDS instances and subnets", 141, "rds", "rds-instance", F,
          "rds.describe_db_instances ec2.describe_route_tables",
          "PubliclyAccessible is false and associated database subnets have no active IPv4 or IPv6 internet-gateway default route",
          "Additional network restrictions and actual reachability require separate evidence.",
          "An external actor reaches an inappropriately exposed database endpoint.",
          "Assess usable network paths and privileges or data exposed.", "Disable public access and use private database subnets."),
    _rule("3.3.1", "EFS encryption at rest", 151, "efs", "efs-file-system", F, "efs.describe_file_systems",
          "Encrypted is true for each EFS file system", "Data sensitivity and access scope need separate evidence.",
          "Unauthorized access to underlying storage exposes file system data.",
          "Assess stored data sensitivity and the resulting disclosure impact.", "Migrate data to an encrypted EFS file system."),
    _rule("4.2", "CloudTrail log-file validation", 160, "cloudtrail", "cloudtrail-trail", F, "cloudtrail.describe_trails",
          "LogFileValidationEnabled is true for every applicable trail", "Verify coverage for account and organization trails.",
          "Log modification goes undetected during audit or incident response.",
          "Assess competing integrity protections and reliance on the audit trail.", "Enable log-file validation on the trail."),
    _rule("4.3", "AWS Config coverage in all Regions", 163, "config", "region", P,
          "config.describe_configuration_recorders config.describe_configuration_recorder_status config.describe_delivery_channels",
          "A running successful recorder covers supported resources per Region, with global IAM coverage in an eligible Region and intended destinations",
          "Confirm intended destinations and centralized coverage where relevant.",
          "Configuration drift affecting security goes undocumented.",
          "Assess critical resources and alternative visibility into changes.", "Enable and verify AWS Config recording and delivery across applicable Regions."),
    _rule("4.4", "Server access logging on CloudTrail log buckets", 168, "s3", "s3-bucket", F,
          "cloudtrail.describe_trails s3.get_bucket_location s3.get_bucket_logging",
          "Server access logging is enabled for every identified CloudTrail log bucket and has a target",
          "A cross-account log bucket might require an authorized read from the owning account.",
          "Inappropriate access to audit logs cannot be investigated fully.",
          "Assess evidence retention and alternative audit mechanisms.", "Enable server access logging on the CloudTrail log bucket."),
    _rule("4.5", "Customer-managed KMS encryption for CloudTrail logs", 172, "cloudtrail", "cloudtrail-trail", F,
          "cloudtrail.describe_trails s3.get_bucket_location kms.describe_key", "A configured trail key is customer managed",
          "KMS access and the log bucket location may require cross-account visibility.",
          "Audit log data is disclosed or depends on insufficient key control.",
          "Review information recorded by the trail and log bucket protections.", "Configure CloudTrail SSE-KMS with a customer-managed KMS key."),
    _rule("4.10", "Access logging for AWS web front ends", 195, "monitoring", "web-front-end", P,
          "cloudfront.list_distributions cloudfront.get_distribution_config logs.describe_delivery_sources logs.describe_deliveries elbv2.describe_load_balancers elbv2.describe_load_balancer_attributes apigateway.get_rest_apis apigateway.get_stages apigatewayv2.get_apis apigatewayv2.get_stages",
          "In-scope web front ends log requests to a suitable protected destination",
          "Validate logging delivery, destination controls, and coverage of any alternative logging method.",
          "Suspicious requests go unrecorded or cannot be investigated.",
          "Assess public endpoint criticality and available request evidence.", "Enable supported request access logging and protect the destination."),
    *(
        _rule(cis, title, page, "monitoring", "account", P,
              "cloudtrail.describe_trails cloudtrail.get_trail_status cloudtrail.get_event_selectors logs.describe_metric_filters cloudwatch.describe_alarms sns.list_subscriptions_by_topic",
              f"A suitable active trail and functioning notification chain cover {events}",
              "Confirm external SIEM evidence or alternative monitoring when the CloudWatch audit path cannot establish coverage.",
              f"Missing alerts delay investigation of {events}.",
              f"Assess the assets affected by {events} and the consequence of delayed response.",
              f"Configure and verify monitoring and notification for {events}.")
        for cis, title, page, events in (
            ("5.1", "Unauthorized API call monitoring", 199, "unauthorized API calls"),
            ("5.2", "Console sign-in without MFA monitoring", 204, "console sign-ins without MFA"),
            ("5.6", "Console authentication failure monitoring", 223, "console authentication failures"),
            ("5.7", "KMS key disable or scheduled deletion monitoring", 228, "customer-managed KMS key disable or deletion events"),
            ("5.8", "S3 bucket policy and configuration change monitoring", 233, "S3 bucket policy and configuration changes"),
            ("5.10", "Security group change monitoring", 243, "security group changes"),
        )
    ),
    _rule("5.16", "Security Hub CSPM enabled", 273, "securityhub", "region", F, "securityhub.describe_hub",
          "Security Hub CSPM reports a subscription in each applicable Region",
          "A permission denial requires an authorized read before enablement can be determined.",
          "Relevant security findings are missed due to incomplete aggregation.",
          "Assess monitoring coverage and the criticality of unmanaged findings.", "Enable Security Hub CSPM in each applicable Region."),
)

REGISTRY = MappingProxyType({rule.cis_control_id: rule for rule in _RULES})
