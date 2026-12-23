import csv
import io
import os
import re
import unittest
from contextlib import ExitStack, closing
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from time import monotonic, sleep
from unittest.mock import patch
from uuid import uuid4

from botocore.exceptions import ProfileNotFound
from mysql.connector import Error as MySQLError
from werkzeug.datastructures import MultiDict

from cspm.database.connection import connect
from cspm.database.migrate import migrate
from cspm.database.queries import list_findings
from cspm.database.repository import export_scan, store_scan
from cspm.web import create_app

from tests.test_database import sample_scan
from tests.test_scanner import ACCOUNT, OTHER_REGION, REGION, StubSession


def csrf(response):
    return re.search(r'name="csrf_token" value="([^"]+)"', response.get_data(as_text=True))[1]


class WebFailureTests(unittest.TestCase):
    def setUp(self):
        def database_down():
            raise MySQLError("connection failed with sensitive example details")

        def aws_down():
            raise ProfileNotFound(profile="private-profile")

        self.app = create_app({"TESTING": True, "SECRET_KEY": "test-only", "DATABASE_CONNECT": database_down,
                               "AWS_SESSION_FACTORY": aws_down})
        self.addCleanup(self.app.extensions["scan_jobs"].close)
        self.client = self.app.test_client()

    def test_failed_database_returns_safe_503(self):
        for url in ("/", "/findings", "/risks", "/scans", "/reports"):
            with self.subTest(url=url):
                response = self.client.get(url)
                self.assertEqual(response.status_code, 503)
                self.assertIn(b"MySQL unavailable", response.data)
                self.assertNotIn(b"sensitive example details", response.data)

    def test_aws_connection_failure_and_csrf(self):
        response = self.client.get("/scans/new")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.client.post("/scans/verify").status_code, 400)
        result = self.client.post("/scans/verify", data={"csrf_token": csrf(response)})
        self.assertEqual(result.status_code, 400)
        self.assertIn(b"AWS authentication failed", result.data)
        self.assertNotIn(b"private-profile", result.data)

    def test_security_headers_and_local_asset_delivery(self):
        response = self.client.get("/scans/new")
        self.assertIn("script-src 'self'", response.headers["Content-Security-Policy"])
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertEqual(self.client.get("/scans/new", headers={"Host": "remote.example"}).status_code, 400)
        for asset in ("bootstrap.min.css", "bootstrap.bundle.min.js", "chart.umd.js"):
            with self.client.get(f"/static/vendor/{asset}") as static:
                self.assertEqual(static.status_code, 200)
                self.assertGreater(len(static.data), 10000)


@unittest.skipUnless(os.environ.get("CSPM_RUN_MYSQL_TESTS") == "1", "Requires disposable MySQL")
class WebMySQLTests(unittest.TestCase):
    def setUp(self):
        if not re.fullmatch(r"cspm_phase5_[a-z0-9_]+", os.environ.get("CSPM_DB_NAME", "")):
            self.fail("Web integration tests require the disposable CSPM MySQL server.")
        self.schema = "cspm_phase5_web_" + uuid4().hex
        with closing(connect()) as connection, closing(connection.cursor()) as cursor:
            cursor.execute(f"CREATE DATABASE {self.schema} CHARACTER SET utf8mb4")
        with closing(self.web_connect()) as connection:
            migrate(connection)
        stack = self.enterContext(ExitStack())
        self.aws = StubSession(stack)
        self.aws.region_name = REGION
        self.app = create_app({"TESTING": True, "SECRET_KEY": "test-only", "PAGE_SIZE": 2,
                               "DATABASE_CONNECT": self.web_connect, "AWS_SESSION_FACTORY": lambda: self.aws})
        self.addCleanup(self.app.extensions["scan_jobs"].close)
        self.client = self.app.test_client()

    def web_connect(self):
        connection = connect()
        try:
            connection.database = self.schema
        except BaseException:
            connection.close()
            raise
        return connection

    def fixture(self, statuses, *, earlier=False):
        source = sample_scan(*statuses)
        if earlier:
            for key in ("started_at", "finished_at"):
                source[key] = source[key].replace("11-01", "10-01")
            for row in source["results"]:
                row["assessed_at"] = source["finished_at"]
        for index, row in enumerate(source["results"]):
            row["service"] = "iam" if index < 2 else "securityhub"
            if index >= 2:
                row["region"] = OTHER_REGION
        if source["results"]:
            source["results"][0]["resource_id"] = "=2+2"
            source["results"][0]["evidence"]["test_markup"] = "<script>unsafe()</script>"
        with closing(self.web_connect()) as connection:
            store_scan(connection, source)
        return source["scan_id"]

    def finding_id(self, scan_id):
        with closing(self.web_connect()) as connection:
            rows, _, _ = list_findings(connection, scan_id, filters={"cis_status": "FAIL"}, limit=1, offset=0)
        return rows[0]["result_id"]

    def verify_aws(self):
        self.aws.identity()
        response = self.client.post("/scans/verify", data={"csrf_token": csrf(self.client.get("/scans/new"))},
                                    follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn(ACCOUNT.encode(), response.data)
        self.assertIn(b"2 enabled Regions", response.data)
        self.assertRegex(response.get_data(as_text=True), r'value="17"\s+selected')
        self.assertIn(b"All 40 controls", response.data)
        with self.client.session_transaction() as session:
            token = session["aws_verification"]["token"]
        return {"csrf_token": csrf(response), "token": token, "confirmed": "1", "control_mode": "selected",
                "control": "2.2", "region_mode": "all", "workers": "17"}

    def wait_for_job(self, location):
        deadline = monotonic() + 10
        while monotonic() < deadline:
            status = self.client.get(location + "?format=json").get_json()
            if status["status"] in {"committed", "failed"}:
                return status
            sleep(0.02)
        self.fail("The scan did not reach a terminal state.")

    def test_empty_database(self):
        for url in ("/", "/findings", "/risks", "/scans", "/reports"):
            with self.subTest(url=url):
                response = self.client.get(url)
                self.assertEqual(response.status_code, 200)
                self.assertIn(b"No committed scans yet", response.data)

    def test_dashboard_history_filters_pagination_and_finding_evidence(self):
        prior = self.fixture(("PASS",), earlier=True)
        current = self.fixture(("FAIL", "PASS", "PASS", "ERROR", "MANUAL_REVIEW", "NOT_APPLICABLE"))
        result_id = self.finding_id(current)
        dashboard = self.client.get("/")
        for item in (b"66.67%", b"60.00%", b"2.50%", b"1 / 2", b"6 assessment results", b"1 pending"):
            self.assertIn(item, dashboard.data)
        self.assertIn(current.encode(), dashboard.data)
        self.assertNotIn(prior.encode(), dashboard.data)
        for url in ("/scans/new", "/scans", f"/scans/{prior}", "/reports", "/risks",
                    f"/risks/{result_id}", f"/findings/{result_id}"):
            self.assertEqual(self.client.get(url).status_code, 200, url)
        self.assertIn(prior.encode(), self.client.get("/scans").data)
        self.assertIn(b"100.00%", self.client.get(f"/scans/{prior}").data)
        base = f"/findings?scan={current}"
        first = self.client.get(base)
        self.assertIn(b"6 matching", first.data)
        self.assertIn(b"Page 1 of 3", first.data)
        page_two = self.client.get(base + "&page=2")
        self.assertIn(b"Page 2 of 3", page_two.data)
        self.assertIn(b"user-2", page_two.data)
        filtered = self.client.get(base + f"&cis_status=ERROR&service=securityhub&region={OTHER_REGION}"
                                   "&cis_control_id=2.10&q=user-3")
        self.assertIn(b"1 matching", filtered.data)
        self.assertIn(b"user-3", filtered.data)
        self.assertNotIn(b"user-2", filtered.data)
        self.assertIn(b"0 matching", self.client.get(base + "&q=%27%20OR%201%3D1").data)
        self.assertEqual(self.client.get(base + "&page=0").status_code, 400)
        detail = self.client.get(f"/findings/{result_id}")
        self.assertIn(b"&lt;script&gt;unsafe()", detail.data)
        self.assertNotIn(b"<script>unsafe()", detail.data)
        with TemporaryDirectory() as folder:
            self.addCleanup(setattr, self.app, "static_folder", self.app.static_folder)
            self.app.static_folder = folder
            online = self.client.get(f"/findings/{result_id}")
            self.assertIn(b'href="https://www.cisecurity.org/benchmark/amazon_web_services"', online.data)
            self.assertNotIn(b" (PDF)", online.data)
            Path(folder, "cis-aws-foundations-v7.0.0.pdf").write_bytes(b"%PDF-1.4\n%%EOF")
            local = self.client.get(f"/findings/{result_id}")
            self.assertIn(b'href="/static/cis-aws-foundations-v7.0.0.pdf#page=66"', local.data)
            with self.client.get("/static/cis-aws-foundations-v7.0.0.pdf", headers={"Range": "bytes=0-4"}) as pdf:
                self.assertEqual(pdf.status_code, 206)
                self.assertEqual(pdf.mimetype, "application/pdf")
                self.assertEqual(pdf.data, b"%PDF-")
                self.assertNotIn("attachment", pdf.headers.get("Content-Disposition", ""))

    def test_committed_json_and_safe_csv(self):
        scan_id = self.fixture(("FAIL", "PASS"))
        response = self.client.get(f"/reports/{scan_id}/json")
        self.assertIn("attachment", response.headers["Content-Disposition"])
        with closing(self.web_connect()) as connection:
            self.assertEqual(response.json, export_scan(connection, scan_id))
        response = self.client.get(f"/reports/{scan_id}/csv")
        records = list(csv.DictReader(io.StringIO(response.get_data(as_text=True))))
        self.assertEqual(records[0]["resource_id"], "'=2+2")
        self.assertEqual(records[0]["cis_status"], "FAIL")
        self.assertEqual(records[0]["nist_status"], "MANUAL_REVIEW")
        self.assertEqual(records[0]["nist_final_risk"], "")
        self.assertEqual(records[1]["nist_status"], "")

    def test_review_form_appends_pending_then_complete_without_changing_finding(self):
        scan_id = self.fixture(("FAIL",))
        result_id = self.finding_id(scan_id)
        with closing(self.web_connect()) as connection:
            initial = export_scan(connection, scan_id)["results"][0]
        url = f"/risks/{result_id}"
        page = self.client.get(url)
        self.assertIn(b"Pending Assessment", page.data)
        self.assertIn(b"Effective permissions source", page.data)
        token = csrf(page)
        route = url + "/reviews"
        self.assertEqual(self.client.post(route, data={"reviewer": "Analyst"}).status_code, 400)
        invalid = {"csrf_token": token, "revision": "1", "reviewer": "Analyst", "impact_context_source": "Unpaired"}
        self.assertEqual(self.client.post(route, data=invalid).status_code, 400)
        partial = {"csrf_token": token, "revision": "1", "reviewer": "Analyst"}
        self.assertEqual(self.client.post(route, data=partial).status_code, 303)
        self.assertEqual(self.client.post(route, data=partial).status_code, 409)
        complete = {**partial, "revision": "2"}
        for field in ("event_likelihood", "adverse_impact_likelihood", "impact_magnitude"):
            complete[field + "_rating"] = "Moderate"
            complete[field + "_justification"] = "Documented test rationale"
        for kind in ("threat_context", "access_and_protections", "impact_context", "effective_permissions"):
            complete[kind + "_source"] = "Analyst documentation"
            complete[kind + "_observation"] = "Verified test condition"
        self.assertEqual(self.client.post(route, data=complete).status_code, 303)
        self.assertIn(b"Revision 3", self.client.get(url).data)
        self.assertIn(b"Analyst documentation", self.client.get(url).data)
        with closing(self.web_connect()) as connection:
            saved = export_scan(connection, scan_id)["results"][0]
        self.assertEqual(saved["status"], "FAIL")
        self.assertEqual(saved["evidence"], initial["evidence"])
        self.assertEqual(saved["reason"], initial["reason"])
        self.assertEqual([item["assessment"]["status"] for item in saved["risk_history"]],
                         ["MANUAL_REVIEW", "MANUAL_REVIEW", "COMPLETE"])
        self.assertEqual(saved["risk_assessment"]["final_risk"], "Moderate")

    def test_scan_progress_duplicate_and_simultaneous_submission(self):
        form = self.verify_aws()
        self.aws.identity()
        saving, release = Event(), Event()

        def pause_before_commit(connection, report):
            saving.set()
            if not release.wait(5):
                raise RuntimeError("Test did not release commit")
            return store_scan(connection, report)

        with patch("cspm.web.jobs.store_scan", side_effect=pause_before_commit) as store:
            try:
                response = self.client.post("/scans", data=form)
                self.assertEqual(response.status_code, 303)
                location = response.location
                self.assertTrue(saving.wait(5))
                status = self.client.get(location + "?format=json").json
                self.assertEqual((status["status"], status["completed"], status["total"]), ("saving", 1, 1))
                self.assertIsNone(status["scan_id"])
                self.assertIn(b"No committed scans yet", self.client.get("/scans").data)
                self.assertEqual(self.client.post("/scans", data=form).location, location)
                another = self.verify_aws()
                self.assertEqual(self.client.post("/scans", data=another).status_code, 409)
            finally:
                release.set()
            committed = self.wait_for_job(location)
            store.assert_called_once()
        self.assertEqual(committed["status"], "committed")
        self.assertIn(committed["scan_id"].encode(), self.client.get("/scans").data)
        self.assertIn(b"Committed to MySQL", self.client.get(location).data)
        self.aws.assert_empty()

    def test_repeat_scan_reuses_verification_but_not_job(self):
        form = {**self.verify_aws(), "region_mode": "selected", "region": REGION, "workers": "3"}
        self.aws.identity()
        first = self.client.post("/scans", data=form).location
        self.assertEqual(self.wait_for_job(first)["status"], "committed")
        self.assertEqual(self.client.post("/scans", data=form).location, first)
        setup = self.client.get("/scans/new").get_data(as_text=True)
        token = re.search(r'name="token" value="([^"]+)"', setup)[1]
        self.assertNotEqual(token, form["token"])
        self.assertIn('"control": ["2.2"]', setup)
        self.assertIn(f'"region": ["{REGION}"]', setup)
        self.assertIn('"workers": 3', setup)
        self.aws.identity()
        second = self.client.post("/scans", data={**form, "token": token, "region_mode": "all"}).location
        self.assertNotEqual(first, second)
        self.assertEqual(self.wait_for_job(second)["status"], "committed")
        self.assertIn(b'"region": null', self.client.get("/scans/new").data)
        self.assertNotIn(b'data-settings-key=', self.client.get(first).data)
        self.aws.assert_empty()

    def test_scan_validates_controls_regions_workers_and_confirmation(self):
        form = self.verify_aws()
        for update in ({"control": "99.99"}, {"region_mode": "selected", "region": "invalid"},
                       {"workers": "18"}, {"workers": "1.0"}, {"confirmed": "0"}, {"token": "different"}):
            response = self.client.post("/scans", data={**form, **update})
            self.assertEqual(response.status_code, 400, update)
        self.assertEqual(self.client.post("/scans", data={}).status_code, 400)
        self.aws.assert_empty()

    def test_default_scan_uses_all_controls_and_enabled_regions(self):
        form = self.verify_aws()
        with patch.object(self.app.extensions["scan_jobs"], "start", return_value=str(uuid4())) as submit:
            response = self.client.post("/scans", data={**form, "control_mode": "all", "workers": "17"})
        self.assertEqual(response.status_code, 303)
        parameters = submit.call_args.kwargs
        self.assertTrue(parameters["all_regions"])
        self.assertEqual(len(parameters["controls"]), 40)
        self.assertEqual(parameters["workers"], 17)
        self.aws.assert_empty()

    def test_regional_aws_api_error_persists_as_cis_error(self):
        form = self.verify_aws()
        self.aws.identity()
        self.aws.stub("securityhub").add_client_error("describe_hub", "AccessDeniedException", expected_params={})
        self.aws.stub("securityhub", OTHER_REGION).add_response("describe_hub", {"SubscribedAt": "2025-01-01"}, {})
        selected = MultiDict({**form, "control": "5.16", "region_mode": "selected"})
        selected.add("region", REGION)
        selected.add("region", OTHER_REGION)
        response = self.client.post("/scans", data=selected)
        terminal = self.wait_for_job(response.location)
        self.assertEqual(terminal["status"], "committed")
        self.assertEqual(terminal["counts"]["ERROR"], 1)
        with closing(self.web_connect()) as connection:
            report = export_scan(connection, terminal["scan_id"])
        self.assertEqual(report["regional_scope"], [REGION, OTHER_REGION])
        self.assertEqual(report["results"][0]["status"], "ERROR")
        self.assertIsNone(report["results"][0]["risk_assessment"])
        self.aws.assert_empty()

    def test_commit_failure_never_reports_success_or_leaves_a_scan(self):
        form = self.verify_aws()
        self.aws.identity()

        class FailedCommit:
            def __init__(self, connection):
                self.connection = connection

            def __getattr__(self, name):
                return getattr(self.connection, name)

            def commit(self):
                raise MySQLError("commit failed with confidential detail")

        def save_with_failing_commit(connection, report):
            return store_scan(FailedCommit(connection), report)

        with patch("cspm.web.jobs.store_scan", side_effect=save_with_failing_commit):
            response = self.client.post("/scans", data=form)
            terminal = self.wait_for_job(response.location)
        self.assertEqual(terminal["status"], "failed")
        self.assertIn("could not confirm the commit", terminal["error"])
        self.assertNotIn("confidential", terminal["error"])
        self.assertIsNone(terminal["scan_id"])
        self.assertIn(b"No committed scans yet", self.client.get("/scans").data)
        self.aws.assert_empty()
