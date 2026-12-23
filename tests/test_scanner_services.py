import json
import unittest
from contextlib import ExitStack
from datetime import datetime, timezone
from unittest.mock import Mock, patch

from cspm.scanner.core import Status
from cspm.scanner.engine import scan

from tests.test_scanner import ACCOUNT, OTHER_REGION, REGION, StubSession


TRAIL_ARN = f"arn:aws:cloudtrail:{REGION}:{ACCOUNT}:trail/main"
LOG_GROUP_ARN = f"arn:aws:logs:{REGION}:{ACCOUNT}:log-group:audit:*"
TOPIC_ARN = f"arn:aws:sns:{REGION}:{ACCOUNT}:audit-notifications"
LOCATION = {"LocationConstraint": REGION}


class ServiceChecksTests(unittest.TestCase):
    def test_empty_certificate_inventory_passes(self):
        self.aws.stub("iam").add_response("list_server_certificates", {"ServerCertificateMetadataList": []}, {})
        row, = self.run_scan("2.17").results
        self.assertEqual(row.status, Status.PASS)
        self.assertEqual(row.evidence["resource_count"], 0)

    def test_denied_certificate_inventory_is_not_a_pass(self):
        self.aws.stub("iam").add_client_error("list_server_certificates", "AccessDenied", expected_params={})
        row, = self.run_scan("2.17").results
        self.assertEqual(row.status, Status.ERROR)

    def test_certificate_inventory_checks_later_pages_for_expiry(self):
        iam = self.aws.stub("iam")
        iam.add_response("list_server_certificates", {
            "ServerCertificateMetadataList": [], "IsTruncated": True, "Marker": "next",
        }, {})
        iam.add_response("list_server_certificates", {"ServerCertificateMetadataList": [{
            "Path": "/", "ServerCertificateName": "old", "ServerCertificateId": "A" * 16,
            "Arn": f"arn:aws:iam::{ACCOUNT}:server-certificate/old", "Expiration": datetime(2001, 1, 1, tzinfo=timezone.utc),
        }]}, {"Marker": "next"})
        row, = self.run_scan("2.17").results
        self.assertEqual(row.status, Status.FAIL)

    def test_nested_cloudfront_deliveries_and_api_stages(self):
        front = Mock()
        arn = f"arn:aws:cloudfront::{ACCOUNT}:distribution/test"
        front.get_paginator.return_value.paginate.return_value = [
            {"DistributionList": {"Quantity": 1, "Items": [{"Id": "test", "ARN": arn}]}},
            {"DistributionList": {"Quantity": 0}},
        ]
        front.get_distribution_config.return_value = {"DistributionConfig": {"Logging": {"Enabled": False}}}
        logs = Mock()
        logs.can_paginate.return_value = False
        logs.describe_delivery_sources.return_value = {"deliverySources": [{"logType": "ACCESS_LOGS", "name": "src"}]}
        logs.describe_deliveries.return_value = {"deliveries": [{"deliveryDestinationType": "CWL"}]}
        self.aws.stub("elbv2").add_response("describe_load_balancers", {"LoadBalancers": []}, {})
        rest = self.aws.stub("apigateway")
        rest.add_response("get_rest_apis", {"items": [{"id": "rest", "endpointConfiguration": {"types": ["REGIONAL"]}}]}, {})
        rest.add_response("get_stages", {"item": []}, {"restApiId": "rest"})
        http = self.aws.stub("apigatewayv2")
        http.add_response("get_apis", {"Items": [{"ApiId": "http", "Name": "test", "ProtocolType": "HTTP",
                                                 "RouteSelectionExpression": "$request.method $request.path",
                                                 "DisableExecuteApiEndpoint": False}]}, {})
        http.add_response("get_stages", {"Items": [{"StageName": "$default"}]}, {"ApiId": "http"})
        with patch.dict(self.aws.clients, {("cloudfront", REGION): front, ("logs", "us-east-1"): logs}):
            rows = self.run_scan("4.10").results
        by_type = {row.resource_type: row for row in rows}
        distribution = by_type["cloudfront-distribution"]
        self.assertEqual(distribution.status, Status.MANUAL_REVIEW)
        self.assertEqual(distribution.evidence["standard_logging_deliveries"][0]["destination_type"], "CWL")
        logs.describe_delivery_sources.assert_called_once_with(resourceArns=[arn])
        logs.describe_deliveries.assert_called_once_with(deliverySourceNames=["src"])
        self.assertEqual(by_type["api-gateway-rest-api"].evidence["stage_count"], 0)
        self.assertEqual(by_type["api-gateway-stage"].status, Status.FAIL)

    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.aws = StubSession(stack)
        self.aws.identity()

    def run_scan(self, *controls, **options):
        report = scan(self.aws, controls=controls, **options)
        self.aws.assert_empty()
        return report

    def buckets(self, *names):
        self.aws.stub("s3").add_response("list_buckets", {
            "Buckets": [{"Name": name, "BucketRegion": REGION} for name in names],
        }, {"MaxBuckets": 1000})

    def test_bucket_transport_distinguishes_benchmark_tls_and_narrow_deny(self):
        self.buckets("with-tls", "limited", "complex")
        s3 = self.aws.stub("s3")
        for name, action, terms in (
            ("with-tls", "s3:*", {"NumericLessThan": {"s3:TlsVersion": 1.2}}),
            ("limited", "s3:GetObject", {"Bool": {"aws:SecureTransport": "false"}}),
            ("complex", "s3:*", {
                "Bool": {"aws:SecureTransport": "false", "aws:PrincipalIsAWSService": "false"}}),
        ):
            arn = f"arn:aws:s3:::{name}"
            s3.add_response("get_bucket_policy", {"Policy": json.dumps({"Statement": {
                "Effect": "Deny", "Principal": "*", "Action": action, "Resource": [arn, arn + "/*"],
                "Condition": terms,
            }})}, {"Bucket": name, "ExpectedBucketOwner": ACCOUNT})
        report = self.run_scan("3.1.1")
        self.assertEqual([row.status for row in report.results], [Status.PASS, Status.FAIL, Status.MANUAL_REVIEW])

    def test_s3_bucket_block_public_access_and_no_confirmed_public_access(self):
        self.buckets("protected", "insufficient")
        s3 = self.aws.stub("s3")
        flags = dict.fromkeys(("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"), True)
        s3.add_response("get_public_access_block", {"PublicAccessBlockConfiguration": flags},
                        {"Bucket": "protected", "ExpectedBucketOwner": ACCOUNT})
        s3.add_response("get_public_access_block", {"PublicAccessBlockConfiguration": dict.fromkeys(flags, False)},
                        {"Bucket": "insufficient", "ExpectedBucketOwner": ACCOUNT})
        self.aws.stub("s3control").add_client_error(
            "get_public_access_block", "NoSuchPublicAccessBlockConfiguration", expected_params={"AccountId": ACCOUNT})
        report = self.run_scan("3.1.4")
        self.assertEqual([row.status for row in report.results], [Status.PASS, Status.FAIL])
        self.assertFalse(report.results[1].evidence["public_access_verified"])

    def test_aws_block_public_access_account_scope_and_pagination(self):
        flags = dict.fromkeys(("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"), True)
        s3 = self.aws.stub("s3")
        s3.add_response("list_buckets", {"Buckets": [{"Name": "first", "BucketRegion": REGION}],
                                        "ContinuationToken": "more"}, {"MaxBuckets": 1000})
        s3.add_response("list_buckets", {"Buckets": [{"Name": "second", "BucketRegion": REGION}]},
                        {"MaxBuckets": 1000, "ContinuationToken": "more"})
        for name in ("first", "second"):
            s3.add_client_error("get_public_access_block", "NoSuchPublicAccessBlockConfiguration",
                                expected_params={"Bucket": name, "ExpectedBucketOwner": ACCOUNT})
        self.aws.stub("s3control").add_response("get_public_access_block",
                                               {"PublicAccessBlockConfiguration": flags}, {"AccountId": ACCOUNT})
        report = self.run_scan("3.1.4")
        self.assertEqual([row.status for row in report.results], [Status.PASS, Status.PASS])

    def test_bucket_api_denial_is_error_and_known_absence_fails_http_rule(self):
        self.buckets("blocked-read", "no-policy")
        s3 = self.aws.stub("s3")
        for name, code in (("blocked-read", "AccessDenied"), ("no-policy", "NoSuchBucketPolicy")):
            s3.add_client_error("get_bucket_policy", code, expected_params={"Bucket": name, "ExpectedBucketOwner": ACCOUNT})
        with self.assertLogs("cspm.scanner.core", level="WARNING") as logs:
            report = self.run_scan("3.1.1")
        self.assertEqual([row.status for row in report.results], [Status.ERROR, Status.FAIL])
        self.assertIn("AccessDenied", logs.output[0])

    def test_mfa_delete_when_applicability_is_unknown(self):
        self.buckets("mfa-delete", "unknown-sensitivity")
        s3 = self.aws.stub("s3")
        s3.add_response("get_bucket_versioning", {"Status": "Enabled", "MFADelete": "Enabled"},
                        {"Bucket": "mfa-delete", "ExpectedBucketOwner": ACCOUNT})
        s3.add_response("get_bucket_versioning", {},
                        {"Bucket": "unknown-sensitivity", "ExpectedBucketOwner": ACCOUNT})
        report = self.run_scan("3.1.2")
        self.assertEqual([row.status for row in report.results], [Status.PASS, Status.MANUAL_REVIEW])

    def test_resource_policy_scope_records_confident_failure_and_manual_review(self):
        self.buckets()
        queue = f"https://sqs.{REGION}.amazonaws.com/{ACCOUNT}/test"
        self.aws.stub("sqs").add_response("list_queues", {"QueueUrls": [queue]}, {"MaxResults": 1000})
        policy = {"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "sqs:SendMessage"}]}
        self.aws.stub("sqs").add_response("get_queue_attributes", {"Attributes": {"Policy": json.dumps(policy)}},
                                          {"QueueUrl": queue, "AttributeNames": ["Policy"]})
        sns = self.aws.stub("sns")
        sns.add_response("list_topics", {"Topics": [{"TopicArn": TOPIC_ARN}]}, {})
        policy["Statement"][0]["Condition"] = {"StringEquals": {"aws:SourceAccount": ACCOUNT}}
        sns.add_response("get_topic_attributes", {"Attributes": {"Policy": json.dumps(policy)}}, {"TopicArn": TOPIC_ARN})
        self.aws.stub("lambda").add_response("list_functions", {"Functions": []}, {})
        report = self.run_scan("2.21")
        self.assertEqual([row.status for row in report.results],
                         [Status.NOT_APPLICABLE, Status.FAIL, Status.MANUAL_REVIEW,
                          Status.NOT_APPLICABLE, Status.MANUAL_REVIEW])
        self.assertEqual(report.results[1].resource_type, "sqs-queue")
        self.assertEqual(report.results[1].remediation["cis_control_id"], "2.21")
        self.assertIn("Lambda aliases", report.results[-1].limitation)

    def test_cloudtrail_validation_and_shadow_deduplication(self):
        enabled = trail(LogFileValidationEnabled=True)
        disabled = {**trail(LogFileValidationEnabled=False), "TrailARN": TRAIL_ARN + "-disabled"}
        for region in (REGION, OTHER_REGION):
            self.aws.stub("cloudtrail", region).add_response("describe_trails", {"trailList": [enabled, disabled]},
                                                            {"includeShadowTrails": True})
        report = self.run_scan("4.2", all_regions=True)
        self.assertEqual([row.status for row in report.results], [Status.PASS, Status.FAIL])
        self.assertTrue(all(row.region == REGION for row in report.results))

    def test_cloudtrail_empty_inventory_and_missing_key_differ(self):
        self.aws.stub("cloudtrail").add_response("describe_trails", {"trailList": [trail()]},
                                                 {"includeShadowTrails": True})
        self.aws.stub("cloudtrail", OTHER_REGION).add_response("describe_trails", {"trailList": []},
                                                             {"includeShadowTrails": True})
        report = self.run_scan("4.5", all_regions=True)
        self.assertEqual([row.status for row in report.results], [Status.FAIL])
        self.assertIsNone(report.results[0].evidence["kms_key_id"])

    def test_no_trails_returns_not_applicable(self):
        self.aws.stub("cloudtrail").add_response("describe_trails", {"trailList": []}, {"includeShadowTrails": True})
        report = self.run_scan("4.2", "4.4", "4.5")
        self.assertEqual([row.status for row in report.results], [Status.NOT_APPLICABLE] * 3)

    def test_kms_resolves_key_arn_region_and_trail_export_reads_bucket_logging(self):
        key = f"arn:aws:kms:{OTHER_REGION}:{ACCOUNT}:key/example"
        self.aws.stub("cloudtrail").add_response("describe_trails", {"trailList": [trail(KmsKeyId=key)]},
                                                 {"includeShadowTrails": True})
        s3 = self.aws.stub("s3")
        s3.add_response("get_bucket_location", LOCATION, {"Bucket": "trail-bucket"})
        s3.add_response("get_bucket_logging", {"LoggingEnabled": {"TargetBucket": "access-logs", "TargetPrefix": "logs/"}},
                        {"Bucket": "trail-bucket"})
        self.aws.stub("kms", OTHER_REGION).add_response("describe_key", {"KeyMetadata": {
            "KeyId": "example", "KeyManager": "CUSTOMER", "KeyState": "Enabled",
        }}, {"KeyId": key})
        report = self.run_scan("4.4", "4.5")
        self.assertEqual([row.status for row in report.results], [Status.PASS, Status.PASS])
        self.assertEqual(report.results[1].evidence["key_region"], OTHER_REGION)

    def test_rds_implicit_main_table_with_internet_gateway_fails(self):
        db = {
            "DBInstanceIdentifier": "db1", "StorageEncrypted": True, "AutoMinorVersionUpgrade": False,
            "PubliclyAccessible": False,
            "DBSubnetGroup": {"VpcId": "vpc-1", "Subnets": [{"SubnetIdentifier": "subnet-1"}]},
        }
        self.aws.stub("rds").add_response("describe_db_instances", {"DBInstances": [db]}, {})
        ec2 = self.aws.stub("ec2")
        ec2.add_response("describe_route_tables", {"RouteTables": []},
                         {"Filters": [{"Name": "association.subnet-id", "Values": ["subnet-1"]}]})
        ec2.add_response("describe_route_tables", {"RouteTables": [{"RouteTableId": "rtb-main", "Routes": [
            {"DestinationCidrBlock": "0.0.0.0/0", "GatewayId": "igw-1", "State": "active"},
        ]}]}, {"Filters": [{"Name": "vpc-id", "Values": ["vpc-1"]},
                          {"Name": "association.main", "Values": ["true"]}]})
        report = self.run_scan("3.2.1", "3.2.2", "3.2.3")
        self.assertEqual([row.status for row in report.results], [Status.PASS, Status.FAIL, Status.FAIL])

    def _rds_routes(self, *subnet_routes, public=False):
        subnets = [{"SubnetIdentifier": f"subnet-{i}"} for i in range(len(subnet_routes))]
        self.aws.stub("rds").add_response("describe_db_instances", {"DBInstances": [{
            "DBInstanceIdentifier": "db1", "PubliclyAccessible": public,
            "DBSubnetGroup": {"VpcId": "vpc-1", "Subnets": subnets},
        }]}, {})
        ec2 = self.aws.stub("ec2")
        for i, routes in enumerate(subnet_routes):
            params = {"Filters": [{"Name": "association.subnet-id", "Values": [f"subnet-{i}"]}]}
            if routes is None:
                ec2.add_response("describe_route_tables", {"RouteTables": []}, params)
                ec2.add_response("describe_route_tables", {"RouteTables": []}, {"Filters": [
                    {"Name": "vpc-id", "Values": ["vpc-1"]}, {"Name": "association.main", "Values": ["true"]},
                ]})
            else:
                ec2.add_response("describe_route_tables", {"RouteTables": [
                    {"RouteTableId": f"rtb-{i}", "Routes": routes},
                ]}, params)
        row, = self.run_scan("3.2.3").results
        return row

    def test_rds_ipv6_default_to_igw_fails(self):
        row = self._rds_routes([{"DestinationIpv6CidrBlock": "::/0", "GatewayId": "igw-1", "State": "active"}])
        routes = row.evidence["subnet_routes"]["subnet-0"]
        self.assertTrue(routes["ipv6_internet_gateway_default_route"])
        self.assertFalse(routes["ipv4_internet_gateway_default_route"])
        self.assertEqual(row.status, Status.FAIL)
        self.assertIn("IPv6", row.reason)

    def test_rds_dual_stack_igw_fails(self):
        row = self._rds_routes([
            {"DestinationCidrBlock": "0.0.0.0/0", "GatewayId": "igw-1", "State": "active"},
            {"DestinationIpv6CidrBlock": "::/0", "GatewayId": "igw-1", "State": "active"},
        ])
        self.assertEqual(row.status, Status.FAIL)
        self.assertTrue(row.evidence["subnet_routes"]["subnet-0"]["ipv6_internet_gateway_default_route"])

    def test_rds_private_subnet_passes(self):
        row = self._rds_routes([{"DestinationCidrBlock": "10.0.0.0/16", "GatewayId": "local", "State": "active"}])
        self.assertEqual(row.status, Status.PASS)

    def test_rds_egress_only_ipv6_passes(self):
        row = self._rds_routes([{"DestinationIpv6CidrBlock": "::/0", "EgressOnlyInternetGatewayId": "eigw-1",
                                 "State": "active"}])
        self.assertEqual(row.status, Status.PASS)

    def test_rds_nat_gateway_passes(self):
        row = self._rds_routes([{"DestinationCidrBlock": "0.0.0.0/0", "NatGatewayId": "nat-1", "State": "active"}])
        self.assertEqual(row.status, Status.PASS)

    def test_rds_blackhole_defaults_do_not_fail(self):
        row = self._rds_routes([
            {"DestinationCidrBlock": "0.0.0.0/0", "GatewayId": "igw-1", "State": "blackhole"},
            {"DestinationIpv6CidrBlock": "::/0", "GatewayId": "igw-1", "State": "blackhole"},
        ])
        self.assertEqual(row.status, Status.PASS)

    def test_rds_missing_effective_table_is_error(self):
        self.assertEqual(self._rds_routes(None).status, Status.ERROR)

    def test_rds_later_subnet_with_ipv6_igw_fails(self):
        row = self._rds_routes(
            [{"DestinationCidrBlock": "10.0.0.0/16", "GatewayId": "local", "State": "active"}],
            [{"DestinationIpv6CidrBlock": "::/0", "GatewayId": "igw-1", "State": "active"}],
        )
        self.assertEqual(row.status, Status.FAIL)
        self.assertEqual(set(row.evidence["subnet_routes"]), {"subnet-0", "subnet-1"})

    def test_rds_public_flag_fails_without_route_lookup(self):
        self.assertEqual(self._rds_routes(public=True).status, Status.FAIL)

    def test_config_missing_recorder_fails_region_and_global_scope_remains_unknown(self):
        self.aws.stub("config").add_response("describe_configuration_recorders", {"ConfigurationRecorders": []}, {})
        report = self.run_scan("4.3")
        self.assertEqual([row.status for row in report.results], [Status.FAIL, Status.MANUAL_REVIEW])

    def test_enabled_config_recorder_preserves_delivery_evidence_for_review(self):
        config = self.aws.stub("config")
        config.add_response("describe_configuration_recorders", {"ConfigurationRecorders": [{
            "name": "default", "recordingGroup": {"allSupported": True, "includeGlobalResourceTypes": True},
        }]}, {})
        config.add_response("describe_configuration_recorder_status", {"ConfigurationRecordersStatus": [{
            "name": "default", "recording": True, "lastStatus": "SUCCESS",
        }]}, {})
        config.add_response("describe_delivery_channels", {"DeliveryChannels": [{
            "name": "default", "s3BucketName": "configuration-logs", "snsTopicARN": TOPIC_ARN,
        }]}, {})
        report = self.run_scan("4.3")
        self.assertEqual([row.status for row in report.results], [Status.MANUAL_REVIEW, Status.PASS])
        self.assertEqual(report.results[0].evidence["delivery_channels"][0]["s3BucketName"], "configuration-logs")

    def test_monitoring_verifies_full_notification_chain(self):
        cloudtrail = self.aws.stub("cloudtrail")
        cloudtrail.add_response("describe_trails", {"trailList": [trail(
            IsMultiRegionTrail=True, CloudWatchLogsLogGroupArn=LOG_GROUP_ARN,
        )]}, {"includeShadowTrails": True})
        cloudtrail.add_response("get_trail_status", {"IsLogging": True}, {"Name": TRAIL_ARN})
        cloudtrail.add_response("get_event_selectors", {"EventSelectors": [
            {"ReadWriteType": "All", "IncludeManagementEvents": True}
        ]}, {"TrailName": TRAIL_ARN})
        self.aws.stub("logs").add_response("describe_metric_filters", {"metricFilters": [{
            "filterName": "ConsoleFailure",
            "filterPattern": '{($.eventName = "ConsoleLogin") && ($.errorMessage = "Failed authentication")}',
            "metricTransformations": [{
                "metricName": "ConsoleFailure", "metricNamespace": "Audit", "metricValue": "1",
            }],
        }]}, {"logGroupName": "audit"})
        self.aws.stub("cloudwatch").add_response("describe_alarms", {"MetricAlarms": [{
            "AlarmName": "wrong-namespace", "MetricName": "ConsoleFailure", "Namespace": "Unrelated",
            "ActionsEnabled": True, "AlarmActions": [TOPIC_ARN],
        }, {
            "AlarmName": "audit-console-failures", "MetricName": "ConsoleFailure", "Namespace": "Audit",
            "ActionsEnabled": True, "AlarmActions": [TOPIC_ARN],
        }]}, {"AlarmTypes": ["MetricAlarm"]})
        self.aws.stub("sns").add_response("list_subscriptions_by_topic", {"Subscriptions": [
            {"SubscriptionArn": "PendingConfirmation"},
            {"SubscriptionArn": TOPIC_ARN + ":test-subscription"},
        ]}, {"TopicArn": TOPIC_ARN})
        report = self.run_scan("5.6")
        self.assertIs(report.results[0].status, Status.PASS)
        match = report.results[0].evidence["trails_checked"][0]["matches"][0]
        self.assertEqual(match["alarm_name"], "audit-console-failures")
        self.assertEqual(match["confirmed_subscriptions"], 1)

    def test_monitoring_admits_alternate_siem_review(self):
        self.aws.stub("cloudtrail").add_response("describe_trails", {"trailList": []}, {"includeShadowTrails": True})
        report = self.run_scan("5.1", "5.2", "5.6", "5.7", "5.8", "5.10")
        self.assertEqual([row.status for row in report.results], [Status.MANUAL_REVIEW] * 6)


def trail(**overrides):
    return {"TrailARN": TRAIL_ARN, "HomeRegion": REGION, "S3BucketName": "trail-bucket", **overrides}
