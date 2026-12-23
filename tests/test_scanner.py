import io
import json
import logging
import os
import unittest
from contextlib import ExitStack, redirect_stdout
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import boto3
import botocore.session
from botocore.stub import Stubber
from botocore import xform_name

from cspm.rules.registry import REGISTRY, Feasibility
from cspm.scanner.core import Status
from cspm.scanner.engine import DEFAULT_REGION, ScanError, scan
from cspm.scanner.__main__ import main


ACCOUNT = "111111111111"
REGION = DEFAULT_REGION
OTHER_REGION = "us-east-1"


class StubSession:
    def __init__(self, stack):
        self.stack = stack
        sdk = botocore.session.Session()
        sdk.set_config_variable("config_file", os.devnull)
        sdk.set_config_variable("credentials_file", os.devnull)
        sdk.set_config_variable("profile", "default")
        sdk.full_config["profiles"]["default"] = {}
        self.session = boto3.Session(
            aws_access_key_id="test", aws_secret_access_key="test", region_name=REGION,
            botocore_session=sdk,
        )
        self.clients = {}
        self.stubs = {}

    def client(self, service, *, region_name):
        key = (service, region_name)
        if key not in self.clients:
            client = self.session.client(service, region_name=region_name)
            self.clients[key] = client
            self.stubs[key] = self.stack.enter_context(Stubber(client))
        return self.clients[key]

    def stub(self, service, region=REGION):
        self.client(service, region_name=region)
        return self.stubs[service, region]

    def identity(self, regions=(REGION, OTHER_REGION), *, deny_discovery=False):
        self.stub("sts").add_response("get_caller_identity", {
            "Account": ACCOUNT, "Arn": f"arn:aws:iam::{ACCOUNT}:user/test", "UserId": "test",
        }, {})
        ec2 = self.stub("ec2")
        if deny_discovery:
            ec2.add_client_error("describe_regions", "UnauthorizedOperation", expected_params={"AllRegions": False})
        else:
            ec2.add_response("describe_regions", {"Regions": [
                {"RegionName": region, "OptInStatus": "opt-in-not-required"} for region in regions
            ]}, {"AllRegions": False})

    def assert_empty(self):
        for stub in self.stubs.values():
            stub.assert_no_pending_responses()


class ScannerTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.aws = StubSession(self.stack)
        self.addCleanup(logging.disable, logging.NOTSET)
        logging.disable(logging.CRITICAL)

    def run_scan(self, *controls, **options):
        report = scan(self.aws, controls=controls or None, **options)
        self.aws.assert_empty()
        return report

    def test_registry_uses_verified_string_ids_and_mode_counts(self):
        self.assertEqual(len(REGISTRY), 40)
        self.assertEqual([sum(rule.feasibility is mode for rule in REGISTRY.values())
                          for mode in (Feasibility.FULL, Feasibility.PARTIAL, Feasibility.MANUAL)], [20, 18, 2])
        for control in ("2.2", "2.10", "2.20", "4.10", "5.1", "5.10"):
            with self.subTest(control=control):
                profile = REGISTRY[control]
                self.assertEqual(profile.rule_id, f"CIS-{control}")
                self.assertEqual(profile.benchmark_version, "7.0.0")
                self.assertTrue(profile.quick_remediation)
                self.assertTrue(profile.threat_scenario)

    def test_registry_api_names_exist_and_are_read_only_operations(self):
        operations = {api for rule in REGISTRY.values() for api in rule.audit_apis}
        for api in sorted(operations):
            with self.subTest(api=api):
                service, operation = api.split(".")
                client = self.aws.client(service, region_name=REGION)
                self.assertIn(operation, {xform_name(name) for name in client.meta.service_model.operation_names})
                self.assertTrue(operation.startswith(("get_", "list_", "describe_")))

    def test_mfa_per_user_pagination_and_optional_permission_evidence(self):
        self.aws.identity()
        iam = self.aws.stub("iam")
        first = ("has-mfa", "admin", "limited")
        later = ("unknown", "api-only", "denied")
        iam.add_response("list_users", {"Users": [user(x) for x in first],
                                       "IsTruncated": True, "Marker": "page-2"}, {})
        iam.add_response("list_users", {"Users": [user(x) for x in later],
                                       "IsTruncated": False}, {"Marker": "page-2"})
        for name in first + later[:1]:
            params = {"UserName": name}
            iam.add_response("get_login_profile", {"LoginProfile": {
                "UserName": name, "CreateDate": "2025-08-01T00:00:00Z",
            }}, params)
            iam.add_response("list_mfa_devices", {"MFADevices": [], "IsTruncated": name == "has-mfa",
                                                 **({"Marker": "mfa-2"} if name == "has-mfa" else {})}, params)
            if name == "has-mfa":
                iam.add_response("list_mfa_devices", {"MFADevices": [{
                    "UserName": name, "SerialNumber": "arn:aws:iam::111111111111:mfa/test",
                    "EnableDate": "2025-08-01T00:00:00Z",
                }], "IsTruncated": False}, {**params, "Marker": "mfa-2"})
            else:
                if name == "unknown":
                    iam.add_client_error("list_groups_for_user", "AccessDenied", expected_params=params)
                else:
                    iam.add_response("list_groups_for_user", {"Groups": []}, params)
                policy_name = {"admin": "AdministratorAccess", "limited": "ReadOnlyAccess", "unknown": "UnknownPolicy"}[name]
                iam.add_response("list_attached_user_policies", {"AttachedPolicies": [
                    {"PolicyName": policy_name, "PolicyArn": f"arn:aws:iam::aws:policy/{policy_name}"}
                ]}, params)
                iam.add_response("list_user_policies", {"PolicyNames": []}, params)
        iam.add_client_error("get_login_profile", "NoSuchEntity", expected_params={"UserName": "api-only"})
        iam.add_client_error("get_login_profile", "AccessDenied", expected_params={"UserName": "denied"})

        report = self.run_scan("2.10")
        self.assertEqual([result.status for result in report.results], [
            Status.PASS, Status.FAIL, Status.FAIL, Status.FAIL, Status.NOT_APPLICABLE, Status.ERROR])
        self.assertEqual(report.unscanned_enabled_regions, (OTHER_REGION,))
        self.assertEqual(report.counts[Status.FAIL], 3)
        for result in report.results:
            self.assertEqual((result.scan_id, result.account_id, result.cis_control_id, result.region),
                             (report.scan_id, ACCOUNT, "2.10", "global"))
            self.assertIsNotNone(result.assessed_at.utcoffset())
        for result, policy in zip(report.results[1:3], ("AdministratorAccess", "ReadOnlyAccess"), strict=True):
            permissions = result.evidence["permissions_inventory"]
            self.assertTrue(permissions["attached_policy_arns"][0].endswith("/" + policy))
            self.assertFalse(permissions["effective_permissions_verified"])
        for result in report.results:
            if result.status is Status.FAIL:
                self.assertEqual(result.risk_assessment["status"], "MANUAL_REVIEW")
                self.assertIsNone(result.risk_assessment["final_risk"])
            else:
                self.assertIsNone(result.risk_assessment)
        self.assertEqual(report.results[3].evidence["permissions_inventory"]["read_errors"]["groups"]["error_code"],
                         "AccessDenied")
        self.assertEqual(report.results[-1].evidence["error_code"], "AccessDenied")

    def test_no_applicable_users_and_manual_controls(self):
        self.aws.identity()
        self.aws.stub("iam").add_response("list_users", {"Users": []}, {})
        report = self.run_scan("2.10", "2.2", "3.1.3")
        self.assertEqual([row.status for row in report.results], [
            Status.NOT_APPLICABLE, Status.MANUAL_REVIEW, Status.MANUAL_REVIEW])

    def test_failed_region_discovery_allows_only_explicit_scope(self):
        self.aws.identity(deny_discovery=True)
        report = self.run_scan("2.2")
        self.assertIsNone(report.enabled_regions)
        self.assertIsNone(report.unscanned_enabled_regions)
        self.assertEqual(report.region_discovery_error["error_code"], "UnauthorizedOperation")
        self.assertEqual(report.regional_scope, (REGION,))

    def test_all_regions_requires_region_discovery(self):
        self.aws.identity(deny_discovery=True)
        with self.assertRaisesRegex(ScanError, "requires successful Region discovery"):
            scan(self.aws, controls=("2.2",), all_regions=True)
        self.aws.assert_empty()

    def test_invalid_credentials_stop_before_any_evidence_reads(self):
        self.aws.stub("sts").add_client_error("get_caller_identity", "ExpiredToken", expected_params={})
        with self.assertRaisesRegex(ScanError, "AWS identity validation failed"):
            scan(self.aws, controls=("2.4",))
        self.aws.assert_empty()

    def test_root_and_password_policy_controls_share_account_reads(self):
        self.aws.identity()
        iam = self.aws.stub("iam")
        iam.add_response("get_account_summary", {"SummaryMap": {
            "AccountAccessKeysPresent": 1, "AccountMFAEnabled": 0, "AccountPasswordPresent": 0,
        }}, {})
        iam.add_response("get_account_password_policy", {"PasswordPolicy": {
            "MinimumPasswordLength": 14, "PasswordReusePrevention": 23,
        }}, {})
        report = self.run_scan("2.4", "2.5", "2.6", "2.8", "2.9")
        self.assertEqual([row.status for row in report.results], [
            Status.FAIL, Status.PASS, Status.NOT_APPLICABLE, Status.PASS, Status.FAIL])

    def test_active_access_keys_at_and_over_rotation_cutoff(self):
        self.aws.identity()
        iam = self.aws.stub("iam")
        iam.add_response("list_users", {"Users": [user("rotation-user")]}, {})
        now = datetime(2026, 11, 1, tzinfo=timezone.utc)
        iam.add_response("list_access_keys", {"AccessKeyMetadata": [
            {"AccessKeyId": "ATCUTOFF11111111", "Status": "Active", "CreateDate": now - timedelta(days=90)},
            {"AccessKeyId": "PASTCUTOFF111111", "Status": "Active", "CreateDate": now - timedelta(days=91)},
            {"AccessKeyId": "INACTIVE11111111", "Status": "Inactive", "CreateDate": now - timedelta(days=100)},
        ]}, {"UserName": "rotation-user"})
        with patch("cspm.scanner.engine.utcnow", return_value=now):
            report = self.run_scan("2.12")
        self.assertEqual([row.status for row in report.results], [Status.PASS, Status.FAIL])
        self.assertEqual([row.evidence["age_days"] for row in report.results], [90, 91])

    def test_cli_outputs_structured_json_with_scope_and_finding_details(self):
        self.aws.identity()
        self.aws.stub("iam").add_response("get_account_summary", {"SummaryMap": {
            "AccountAccessKeysPresent": 1,
        }}, {})
        stdout = io.StringIO()
        with (
            patch("cspm.scanner.__main__.boto3.Session", return_value=self.aws) as create_session,
            patch("cspm.scanner.__main__.logging.basicConfig"),
            patch("cspm.scanner.__main__.scan", wraps=scan) as run_scan,
            redirect_stdout(stdout),
        ):
            self.assertEqual(main(["--profile", "read-only", "--rule", "2.4"]), 0)
        create_session.assert_called_once_with(profile_name="read-only")
        self.assertEqual(run_scan.call_args.kwargs["regional_workers"], 17)
        report = json.loads(stdout.getvalue())
        self.assertEqual(report["regional_scope"], [REGION])
        self.assertEqual(report["unscanned_enabled_regions"], [OTHER_REGION])
        self.assertEqual(report["counts"]["FAIL"], 1)
        result = report["results"][0]
        self.assertEqual(result["scan_id"], report["scan_id"])
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["remediation"]["benchmark_version"], "7.0.0")
        self.assertEqual(result["risk_assessment"]["status"], "MANUAL_REVIEW")
        self.assertIsNone(result["risk_assessment"]["final_risk"])
        self.aws.assert_empty()

    def test_cli_regional_worker_help_and_override(self):
        stdout = io.StringIO()
        with redirect_stdout(stdout), self.assertRaises(SystemExit) as help_exit:
            main(["--help"])
        self.assertEqual(help_exit.exception.code, 0)
        help_text = " ".join(stdout.getvalue().split())
        worker_choices = ",".join(map(str, range(1, 18)))
        self.assertIn(f"--regional-workers {{{worker_choices}}}", help_text)
        self.assertIn("(default: 17).", help_text)

        for workers in (1, 5, 17):
            with self.subTest(workers=workers):
                self.aws.identity()
                with (
                    patch("cspm.scanner.__main__.boto3.Session", return_value=self.aws),
                    patch("cspm.scanner.__main__.logging.basicConfig"),
                    patch("cspm.scanner.__main__.scan", wraps=scan) as run_scan,
                    redirect_stdout(io.StringIO()),
                ):
                    self.assertEqual(main(["--rule", "2.2", "--regional-workers", str(workers)]), 0)
                self.assertEqual(run_scan.call_args.kwargs["regional_workers"], workers)
                self.aws.assert_empty()

    def test_unsubscribed_security_hub_is_distinct_from_access_denied(self):
        self.aws.identity()
        self.aws.stub("securityhub").add_client_error(
            "describe_hub", "InvalidAccessException", f"Account {ACCOUNT} is not subscribed to AWS Security Hub",
            expected_params={})
        self.aws.stub("securityhub", OTHER_REGION).add_client_error(
            "describe_hub", "InvalidAccessException", "Access denied", expected_params={})
        report = self.run_scan("5.16", all_regions=True)
        self.assertEqual(report.unscanned_enabled_regions, ())
        self.assertEqual({row.region: row.status for row in report.results},
                         {REGION: Status.FAIL, OTHER_REGION: Status.ERROR})

    def test_organizations_not_in_use_is_not_applicable(self):
        self.aws.identity()
        self.aws.stub("organizations").add_client_error(
            "describe_organization", "AWSOrganizationsNotInUseException", expected_params={})
        report = self.run_scan("2.1.1", "2.1.5", "2.1.6")
        self.assertTrue(all(row.status is Status.NOT_APPLICABLE for row in report.results))

    def test_all_registered_controls_return_results_in_one_mocked_scan(self):
        self.aws.identity(regions=(REGION,))
        self.aws.stub("organizations").add_client_error(
            "describe_organization", "AWSOrganizationsNotInUseException", expected_params={})
        self.aws.stub("account").add_client_error(
            "get_alternate_contact", "ResourceNotFoundException", expected_params={"AlternateContactType": "SECURITY"})
        iam = self.aws.stub("iam")
        iam.add_response("get_account_summary", {"SummaryMap": {
            "AccountAccessKeysPresent": 0, "AccountMFAEnabled": 0, "AccountPasswordPresent": 0,
        }}, {})
        iam.add_client_error("get_credential_report", "ReportNotPresent", expected_params={})
        iam.add_client_error("get_account_password_policy", "NoSuchEntity", expected_params={})
        iam.add_response("list_users", {"Users": []}, {})
        iam.add_response("list_policies", {"Policies": []}, {"OnlyAttached": True, "Scope": "All"})
        iam.add_response("list_entities_for_policy", {"PolicyRoles": []},
                         {"PolicyArn": "arn:aws:iam::aws:policy/AWSSupportAccess"})
        iam.add_response("list_server_certificates", {"ServerCertificateMetadataList": []}, {})
        access = self.aws.stub("accessanalyzer")
        for analyzer_type in ("ACCOUNT", "ORGANIZATION"):
            access.add_response("list_analyzers", {"analyzers": []}, {"type": analyzer_type})
        iam.add_response("list_entities_for_policy", {"PolicyRoles": []},
                         {"PolicyArn": "arn:aws:iam::aws:policy/AWSCloudShellFullAccess"})
        for svc, operation, response, params in (
            ("s3", "list_buckets", {"Buckets": []}, {"MaxBuckets": 1000}),
            ("sqs", "list_queues", {"QueueUrls": []}, {"MaxResults": 1000}),
            ("sns", "list_topics", {"Topics": []}, {}),
            ("lambda", "list_functions", {"Functions": []}, {}),
            ("rds", "describe_db_instances", {"DBInstances": []}, {}),
            ("efs", "describe_file_systems", {"FileSystems": []}, {}),
            ("cloudtrail", "describe_trails", {"trailList": []}, {"includeShadowTrails": True}),
            ("config", "describe_configuration_recorders", {"ConfigurationRecorders": []}, {}),
            ("cloudfront", "list_distributions", {"DistributionList": {
                "Marker": "", "MaxItems": 100, "IsTruncated": False, "Quantity": 0,
            }}, {}),
            ("elbv2", "describe_load_balancers", {"LoadBalancers": []}, {}),
            ("apigateway", "get_rest_apis", {"items": []}, {}),
            ("apigatewayv2", "get_apis", {"Items": []}, {}),
            ("securityhub", "describe_hub", {"SubscribedAt": "2026-05-01T01:00:00Z"}, {}),
        ):
            self.aws.stub(svc).add_response(operation, response, params)

        report = self.run_scan()
        self.assertEqual(tuple(REGISTRY), report.selected_rules)
        self.assertEqual({row.cis_control_id for row in report.results}, set(REGISTRY))
        self.assertEqual(report.counts[Status.ERROR], 0)
        self.assertGreater(report.counts[Status.MANUAL_REVIEW], 0)
        self.assertTrue(all(bool(row.risk_assessment) == (row.status is Status.FAIL)
                            for row in report.results))


def user(name):
    return {"UserName": name, "Arn": f"arn:aws:iam::{ACCOUNT}:user/{name}", "Path": "/",
            "UserId": f"example-id-for-{name}", "CreateDate": "2025-08-01T00:00:00Z"}
