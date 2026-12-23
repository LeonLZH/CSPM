import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from datetime import datetime, timezone
from threading import Barrier, Lock, get_ident
from types import SimpleNamespace
from unittest.mock import patch

from botocore.exceptions import ClientError
from botocore.hooks import HierarchicalEmitter

from cspm.scanner.core import ScanContext, Status
from cspm.scanner.engine import ScanError, scan
from cspm.scanner.performance import Performance
from tests.test_scanner import ACCOUNT, OTHER_REGION, REGION, StubSession


FROZEN = datetime(2026, 12, 1, tzinfo=timezone.utc)


class PerformanceTests(unittest.TestCase):
    def test_scan_defaults_to_seventeen_workers(self):
        regions = (REGION, *(f"region-{index}" for index in range(18)))
        with ExitStack() as stack:
            aws = StubSession(stack)
            aws.identity(regions=regions)
            with patch("cspm.scanner.engine.ThreadPoolExecutor", wraps=ThreadPoolExecutor) as executor:
                report = scan(aws, controls=("2.2",), all_regions=True)
            aws.assert_empty()

        executor.assert_called_once_with(max_workers=17)
        self.assertEqual(report.regional_scope, tuple(sorted(regions)))

    def test_worker_limit_and_invalid_worker_values(self):
        for count in (0, 18, True, 3.0):
            with self.subTest(count=count), self.assertRaises(ScanError):
                scan(None, regional_workers=count)

        regions = tuple(f"region-{index}" for index in range(20))
        rendezvous = Barrier(17, timeout=10)
        coordinator = get_ident()
        seen = {}
        lock = Lock()

        class Session:
            def client(self, service, *, region_name):
                if get_ident() != coordinator:
                    raise AssertionError("Only the coordinator may construct a client.")
                return region_name

        with ThreadPoolExecutor(max_workers=17) as pool:
            ctx = ScanContext(Session(), ACCOUNT, "aws", "scan", REGION, regions, regions,
                              FROZEN, False, executor=pool)

            def collect(worker, region):
                observed = worker.client("ec2", region)
                if region in regions[:17]:
                    with lock:
                        seen[region] = get_ident()
                    rendezvous.wait()
                worker.results.append(observed)
                return observed

            self.assertEqual(ctx.regional(collect, ("ec2",)), list(regions))
            self.assertEqual(ctx.results, list(regions))
            self.assertEqual(len(set(seen.values())), 17)

    def test_worker_limit_is_capped_by_scan_scope(self):
        with ExitStack() as stack:
            aws = StubSession(stack)
            aws.identity()
            with patch("cspm.scanner.engine.ThreadPoolExecutor", wraps=ThreadPoolExecutor) as executor:
                report = scan(aws, controls=("2.2",), all_regions=True, regional_workers=17)
            aws.assert_empty()

        executor.assert_called_once_with(max_workers=2)
        self.assertEqual(report.regional_scope, tuple(sorted((REGION, OTHER_REGION))))

    def test_shared_paginated_results_and_regional_error_keep_serial_parity(self):
        def run(workers):
            with ExitStack() as stack:
                aws = StubSession(stack)
                aws.identity()
                for region in (REGION, OTHER_REGION):
                    rds = aws.stub("rds", region)
                    db = {"DBInstanceIdentifier": "db", "StorageEncrypted": region != REGION,
                          "AutoMinorVersionUpgrade": True}
                    rds.add_response("describe_db_instances", {"DBInstances": [], "Marker": "second"}, {})
                    rds.add_response("describe_db_instances", {"DBInstances": [db]}, {"Marker": "second"})
                aws.stub("securityhub", REGION).add_client_error(
                    "describe_hub", "ThrottlingException", expected_params={}
                )
                aws.stub("securityhub", OTHER_REGION).add_response(
                    "describe_hub", {"SubscribedAt": "2025-01-01"}, {}
                )
                performance = Performance()
                with (
                    patch("cspm.scanner.engine.utcnow", return_value=FROZEN),
                    patch("cspm.scanner.core.utcnow", return_value=FROZEN),
                    patch("cspm.scanner.engine.uuid4", return_value="fixed"),
                ):
                    report = scan(aws, controls=("3.2.1", "3.2.2", "5.16"), all_regions=True,
                                  regional_workers=workers, performance=performance)
                aws.assert_empty()
                return report, performance.report(report, workers)

        baseline, before = run(1)
        parallel, after = run(5)
        self.assertEqual(baseline, parallel)
        self.assertEqual(after["totals"]["logical_calls"], before["totals"]["logical_calls"])
        self.assertEqual(after["totals"]["logical_calls"], 8)
        self.assertEqual(after["cache_hits"], 2)
        self.assertEqual(len(after["regional_task_seconds"]), 6)
        self.assertEqual(parallel.results[-1].status, Status.PASS)
        error = parallel.results[-2]
        self.assertEqual(error.status, Status.ERROR)
        self.assertEqual(error.evidence["error_code"], "ThrottlingException")
        self.assertIsNotNone(parallel.results[0].risk_assessment)

    def test_shared_cache_single_load_and_failed_load_remains_retryable(self):
        calls = []
        regions = (REGION, OTHER_REGION)
        rendezvous = Barrier(2, timeout=10)

        def load():
            calls.append(get_ident())
            return None  # Successful absence is shared evidence.

        def run(ctx, region):
            rendezvous.wait()
            return ctx.cached("global-evidence", load)

        with ThreadPoolExecutor(max_workers=2) as pool:
            ctx = ScanContext(None, ACCOUNT, "aws", "scan", REGION, regions, regions,
                              FROZEN, False, executor=pool)
            self.assertEqual(ctx.regional(run, ()), [None, None])
            self.assertEqual(len(calls), 1)

        def fail():
            raise ClientError({"Error": {"Code": "AccessDenied"}}, "DescribeOrganization")

        with self.assertRaises(ClientError):
            ctx.cached("other", fail)
        self.assertEqual(ctx.cached("other", lambda: "recovered"), "recovered")
        fresh = ScanContext(None, ACCOUNT, "aws", "new", REGION, regions, regions, FROZEN, False)
        self.assertEqual(fresh.cached("global-evidence", lambda: "new value"), "new value")

    def test_sdk_attempt_and_throttle_metrics(self):
        performance = Performance()
        events = HierarchicalEmitter()
        client = SimpleNamespace(meta=SimpleNamespace(events=events))
        performance.attach(client, "securityhub", REGION)
        model = SimpleNamespace(name="DescribeHub")
        context = {}
        events.emit("provide-client-params.securityhub.DescribeHub", model=model, context=context)
        for tries, code in ((1, 429), (2, 200)):
            events.emit("before-send.securityhub.DescribeHub", request=None)
            events.emit("needs-retry.securityhub.DescribeHub", operation=model, attempts=tries,
                        response=(SimpleNamespace(status_code=code), {}))
        events.emit("after-call.securityhub.DescribeHub", context=context)
        mock_scan = SimpleNamespace(scan_id="scan", finished_at=FROZEN, started_at=FROZEN)
        totals = performance.report(mock_scan, 3)["totals"]
        self.assertEqual([totals[key] for key in ("logical_calls", "http_attempts", "retries", "throttles")],
                         [1, 2, 1, 1])
