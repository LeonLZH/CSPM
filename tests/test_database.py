import json
import os
import re
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

from cspm.database.__main__ import inspect_legacy
from cspm.database.connection import connect
from cspm.database.migrate import _SQL, migrate
from cspm.database.repository import _report_summary, _save_result, export_scan, store_scan
from cspm.risk.replay import assess_saved_scan
from cspm.rules.registry import REGISTRY

from tests.test_risk_integration import finding, mfa_review, review_entry


def sample_scan(*statuses):
    scan_id = str(uuid4())
    report = {
        "scan_id": scan_id, "account_id": "111111111111", "benchmark_version": "7.0.0",
        "started_at": "2026-11-01T00:00:00.000001+00:00",
        "finished_at": "2026-11-01T00:00:01.000002+00:00",
        "regional_scope": ["ap-southeast-1"], "enabled_regions": ["ap-southeast-1", "us-east-1"],
        "unscanned_enabled_regions": ["us-east-1"], "region_discovery_error": None,
        "selected_rules": ["2.10"], "results": [],
    }
    for index, status in enumerate(statuses):
        report["results"].append({
            **finding(f"user-{index}", "ReadOnlyAccess"),
            "scan_id": scan_id, "account_id": report["account_id"], "status": status,
            "service": "iam", "resource_type": "iam-user", "description": "Console MFA",
            "assessed_at": report["finished_at"], "limitation": None,
            "remediation": {"quick_remediation": "Enable MFA.", "cis_control_id": "2.10",
                            "benchmark_version": "7.0.0", "official_reference": REGISTRY["2.10"].official_reference}
                           if status == "FAIL" else None,
        })
    return report


def reviewed_scan(report):
    review = review_entry(report["results"][0], 0, mfa_review(administrator=False))
    return assess_saved_scan(report, {"scan_id": report["scan_id"], "reviews": [review]})


class ReportSummaryTests(unittest.TestCase):
    def test_three_percentages_use_distinct_denominators(self):
        rows = [
            {"status": status, "risk_assessment": None}
            for status in ("PASS", "FAIL", "ERROR", "MANUAL_REVIEW", "NOT_APPLICABLE")
        ]
        summary = _report_summary(rows, ["2.10", "2.10", "2.4"], len(REGISTRY))
        self.assertEqual(summary["cis_compliance_percentage"], 50.0)
        self.assertEqual(summary["result_coverage_percentage"], 50.0)
        self.assertEqual(summary["selected_rule_coverage_percentage"], 5.0)
        self.assertEqual(summary["counts"]["NOT_APPLICABLE"], 1)

    def test_zero_denominators_and_cis_manual_review_are_distinct(self):
        summary = _report_summary([{"status": "NOT_APPLICABLE", "risk_assessment": None}], ["2.10"], len(REGISTRY))
        self.assertIsNone(summary["cis_compliance_percentage"])
        self.assertIsNone(summary["result_coverage_percentage"])
        self.assertEqual(summary["selected_rule_coverage_percentage"], 2.5)
        error_only = _report_summary([{"status": "ERROR", "risk_assessment": None}], ["2.10"], len(REGISTRY))
        self.assertIsNone(error_only["cis_compliance_percentage"])
        self.assertEqual(error_only["result_coverage_percentage"], 0.0)
        self.assertEqual(error_only["nist_manual_review_count"], 0)

    def test_migration_contains_only_the_five_additive_table_statements(self):
        sql = _SQL.read_text(encoding="utf-8")
        statements = [statement.strip() for statement in sql.split(";") if statement.strip()]
        names = {re.match(r"CREATE TABLE IF NOT EXISTS (cspm_\w+)\s*\(", statement)[1] for statement in statements}
        self.assertEqual(len(statements), 5)
        self.assertEqual(names, {"cspm_schema_migrations", "cspm_scan_runs", "cspm_control_results",
                                 "cspm_rule_definitions", "cspm_risk_assessments"})
        for field in ("posture_score", "severity_score", "severity_level",
                      "severity_factor", "exposure_factor", "exploitability_factor"):
            self.assertNotIn(field, sql)


@unittest.skipUnless(os.environ.get("CSPM_RUN_MYSQL_TESTS") == "1", "Requires an explicitly selected disposable MySQL database")
class MySQLPersistenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        name = os.environ.get("CSPM_DB_NAME", "")
        if not re.fullmatch(r"cspm_phase5_[a-z0-9_]+", name):
            raise RuntimeError("Integration tests require a cspm_phase5_* disposable schema.")
        with closing(connect()) as connection:
            try:
                cls.before = inspect_legacy(connection)
            except Exception as exc:
                raise RuntimeError("Restore tests/fixtures/phase5_legacy.sql into the disposable schema first.") from exc
            connection.rollback()
            cls.first_application = migrate(connection)
            cls.second_application = migrate(connection)
            cls.after = inspect_legacy(connection)

    def setUp(self):
        self.connection = connect()
        self.addCleanup(self.connection.close)

    def test_additive_migration_is_idempotent_and_preserves_legacy(self):
        self.assertFalse(self.second_application)
        self.assertEqual(self.before, self.after)
        self.assertEqual([table["row_count"] for table in self.after["legacy_tables"].values()], [1, 1])
        with closing(self.connection.cursor(dictionary=True, buffered=True)) as cursor:
            cursor.execute("SELECT posture_score FROM scan_runs WHERE scan_id=1")
            self.assertEqual(str(cursor.fetchone()["posture_score"]), "75.00")
            cursor.execute("SELECT severity_score, severity_level, severity_factor, exposure_factor, exploitability_factor "
                           "FROM scan_results WHERE result_id=1")
            self.assertEqual(cursor.fetchone(), {"severity_score": 48, "severity_level": "HIGH",
                                                 "severity_factor": 3, "exposure_factor": 2, "exploitability_factor": 2})
            cursor.execute("SELECT COUNT(*) AS count FROM cspm_schema_migrations")
            self.assertEqual(cursor.fetchone()["count"], 1)

    def test_roundtrip_duplicate_import_and_status_consistency(self):
        source = sample_scan("FAIL", "PASS", "MANUAL_REVIEW", "ERROR", "NOT_APPLICABLE")
        source["selected_rules"].append("2.10")
        scan_id = store_scan(self.connection, source)
        store_scan(self.connection, source)
        exported = json.loads(json.dumps(export_scan(self.connection, scan_id)))
        self.assertEqual(exported["selected_rules"], ["2.10"])
        self.assertEqual(exported["selected_rule_coverage_percentage"], 2.5)
        self.assertEqual(len(exported["results"]), len(source["results"]))
        self.assertEqual(exported["cis_compliance_percentage"], 50)
        self.assertEqual(exported["result_coverage_percentage"], 50)
        self.assertEqual(exported["nist_manual_review_count"], 1)
        self.assertEqual(exported["counts"]["MANUAL_REVIEW"], 1)
        first = exported["results"][0]
        self.assertEqual(first["status"], "FAIL")
        self.assertEqual(first["risk_assessment"]["status"], "MANUAL_REVIEW")
        self.assertIsNone(first["risk_assessment"]["final_risk"])
        self.assertEqual(first["evidence"], source["results"][0]["evidence"])
        self.assertEqual(first["remediation"], source["results"][0]["remediation"])
        self.assertEqual(first["assessed_at"], source["results"][0]["assessed_at"])
        self.assertEqual(len(first["risk_history"]), 1)
        self.assertIsNone(exported["results"][2]["risk_assessment"])

    def test_reviews_append_history_and_observations_stay_immutable(self):
        source = sample_scan("FAIL")
        scan_id = store_scan(self.connection, source)
        reviewed = reviewed_scan(source)
        store_scan(self.connection, reviewed)
        store_scan(self.connection, reviewed)
        store_scan(self.connection, source)
        changed = deepcopy(source)
        changed["results"][0]["reason"] = "Changed after collection."
        with self.assertRaisesRegex(ValueError, "different CIS evidence"):
            store_scan(self.connection, changed)
        saved = export_scan(self.connection, scan_id)["results"][0]
        self.assertEqual(saved["status"], "FAIL")
        self.assertEqual(saved["reason"], source["results"][0]["reason"])
        self.assertEqual(saved["risk_assessment"]["final_risk"], "Low")
        self.assertEqual([item["assessment"]["status"] for item in saved["risk_history"]],
                         ["MANUAL_REVIEW", "COMPLETE"])
        self.assertIn("Analyst review", saved["risk_assessment"]["inputs"]["observed_evidence"][-1]["source"])

    def test_unreviewed_scan_cannot_downgrade_reviewed_first_import(self):
        source = sample_scan("FAIL")
        scan_id = store_scan(self.connection, reviewed_scan(source))
        store_scan(self.connection, source)
        saved = export_scan(self.connection, scan_id)["results"][0]
        self.assertEqual(len(saved["risk_history"]), 1)
        self.assertEqual(saved["risk_assessment"]["status"], "COMPLETE")

    def test_failed_write_rolls_back_the_scan_and_its_results(self):
        source = sample_scan("FAIL", "FAIL")

        def fail_second(cursor, scan_id, index, row, revision):
            if index == 1:
                raise RuntimeError("injected persistence failure")
            return _save_result(cursor, scan_id, index, row, revision)
        with patch("cspm.database.repository._save_result", side_effect=fail_second):
            with self.assertRaisesRegex(RuntimeError, "injected persistence failure"):
                store_scan(self.connection, source)
        with self.assertRaises(KeyError):
            export_scan(self.connection, source["scan_id"])
        with closing(self.connection.cursor(buffered=True)) as cursor:
            cursor.execute("SELECT COUNT(*) FROM cspm_control_results WHERE scan_id=%s", (source["scan_id"],))
            self.assertEqual(cursor.fetchone()[0], 0)

    def test_report_is_exportable_after_reconnecting(self):
        source = sample_scan("FAIL")
        scan_id = store_scan(self.connection, source)
        with closing(connect()) as new_connection:
            readback = export_scan(new_connection, scan_id)
        self.assertEqual(readback["counts"]["FAIL"], 1)
        self.assertEqual(readback["cis_compliance_percentage"], 0)
        self.assertEqual(readback["result_coverage_percentage"], 100)
        self.assertEqual(readback["selected_rule_coverage_percentage"], 2.5)

    def test_parallel_imports_do_not_duplicate_results_or_risk_revisions(self):
        source = sample_scan("FAIL")

        def import_copy():
            with closing(connect()) as other:
                return store_scan(other, source)

        with ThreadPoolExecutor(max_workers=2) as workers:
            results = list(workers.map(lambda _: import_copy(), range(2)))
        self.assertEqual(results, [source["scan_id"]] * 2)
        persisted = export_scan(self.connection, source["scan_id"])["results"]
        self.assertEqual(len(persisted), 1)
        self.assertEqual(len(persisted[0]["risk_history"]), 1)

    def test_mysql_rejects_risk_for_non_failed_results_and_risk_without_rating(self):
        from mysql.connector import Error

        source = sample_scan("PASS", "FAIL")
        scan_id = store_scan(self.connection, source)
        with closing(self.connection.cursor(buffered=True)) as cursor:
            cursor.execute("SELECT result_id FROM cspm_control_results WHERE scan_id=%s ORDER BY result_index",
                           (scan_id,))
            passed, failed = (row[0] for row in cursor.fetchall())
            statement = (
                "INSERT INTO cspm_risk_assessments "
                "(result_id,revision,stored_at,risk_status,content_hash,assessment) "
                "VALUES (%s,2,UTC_TIMESTAMP(6),%s,%s,'{}')"
            )
            with self.assertRaises(Error) as non_fail:
                cursor.execute(statement, (passed, "MANUAL_REVIEW", "a" * 64))
            self.assertEqual(non_fail.exception.errno, 1452)  # Foreign key violation
            with self.assertRaises(Error) as ungraded:
                cursor.execute(statement, (failed, "COMPLETE", "b" * 64))
            self.assertEqual(ungraded.exception.errno, 3819)  # CHECK constraint violation
        self.connection.rollback()
