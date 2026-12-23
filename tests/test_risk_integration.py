import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from copy import deepcopy
from pathlib import Path

from cspm.risk.__main__ import main as replay_main
from cspm.risk.integration import assess_failed_control
from cspm.risk.replay import assess_saved_scan
from cspm.rules.registry import REGISTRY


def finding(user, policy):
    return {
        "scan_id": "example-scan",
        "benchmark_version": "7.0.0",
        "cis_control_id": "2.10",
        "rule_id": "CIS-2.10",
        "status": "FAIL",
        "region": "global",
        "resource_id": f"iam-user/{user}",
        "reason": "The console user has no assigned MFA device.",
        "evidence": {
            "console_password_enabled": True,
            "mfa_device_count": 0,
            "permissions_inventory": {
                "attached_policy_arns": [f"arn:aws:iam::aws:policy/{policy}"],
                "effective_permissions_verified": False,
            },
        },
    }


def observation(kind, source, fact):
    return {"kind": kind, "source": source, "observation": fact}


def factor(rating, justification, *evidence):
    return {"rating": rating, "justification": justification, "evidence": list(evidence)}


def mfa_review(*, administrator):
    return {
        "reviewer": "Example analyst",
        "scenario": {"potential_consequences": "Disruption to several critical services." if administrator
                     else "Disclosure of object names in the non-sensitive test bucket."},
        "existing_protections": ["Console sign-in monitoring is enabled."],
        "event_likelihood": factor(
            "Moderate", "Repeated targeted attempts were observed in the reviewed time window.",
            observation("threat_context", "Sign-in log review", "Repeated unauthorized sign-in attempts targeted the user."),
        ),
        "adverse_impact_likelihood": factor(
            "High", "A sign-in would expose the user's documented access without an additional approval step.",
            observation("access_and_protections", "Authentication and access review",
                        "Existing monitoring can detect activity. There is no additional approval gate."),
        ),
        "impact_magnitude": factor(
            "Very High" if administrator else "Low",
            "Misuse could disrupt several critical functions." if administrator
            else "Misuse could disclose object names in one non-sensitive test bucket.",
            observation("effective_permissions", "Effective access review",
                        "Administrative actions against multiple critical services were verified." if administrator
                        else "Access was verified to allow only listing one isolated test bucket."),
            observation("impact_context", "Asset owner review",
                        "The services support multiple critical business functions." if administrator
                        else "The test bucket and its object names are non-sensitive."),
        ),
    }


def review_entry(row, index, review):
    return {
        "result_index": index,
        "cis_control_id": row["cis_control_id"],
        "resource_id": row["resource_id"],
        "region": row["region"],
        "review": review,
    }


def scan_report(*rows):
    return {"scan_id": "example-scan", "benchmark_version": "7.0.0", "results": list(rows),
            "counts": {"FAIL": sum(row["status"] == "FAIL" for row in rows)}}


class RiskIntegrationTests(unittest.TestCase):
    def test_documented_admin_and_limited_access_reviews_follow_same_nist_matrices(self):
        admin = finding("admin", "AdministratorAccess")
        limited = finding("limited", "ReadOnlyAccess")
        original = scan_report(admin, limited)
        reviews = {"scan_id": original["scan_id"], "reviews": [
            review_entry(admin, 0, mfa_review(administrator=True)),
            review_entry(limited, 1, mfa_review(administrator=False)),
        ]}
        result = assess_saved_scan(original, reviews)
        for row, impact, final in zip(result["results"], ("Very High", "Low"), ("High", "Low"), strict=True):
            self.assertEqual(row["status"], "FAIL")
            risk = row["risk_assessment"]
            self.assertEqual(risk["status"], "COMPLETE")
            self.assertEqual(risk["overall_likelihood"], "Moderate")
            self.assertEqual(risk["inputs"]["impact_magnitude"]["rating"], impact)
            self.assertEqual(risk["final_risk"], final)
            self.assertEqual(risk["tables"]["event_likelihood"], "G-2")
            self.assertEqual(risk["tables"]["impact_magnitude"], "H-3")
            self.assertTrue(risk["inputs"]["assumptions"])
            self.assertTrue(risk["inputs"]["limitations"])
            self.assertEqual(risk["analyst_review"]["reviewer"], "Example analyst")
            self.assertFalse(row["evidence"]["permissions_inventory"]["effective_permissions_verified"])
        self.assertEqual(result["counts"], original["counts"])
        self.assertNotIn("risk_assessment", original["results"][0])
        self.assertEqual(assess_saved_scan(result), result)
        self.assertEqual(json.loads(json.dumps(result))["results"][0]["risk_assessment"]["final_risk"], "High")

    def test_mfa_impact_requires_effective_permissions_and_asset_context(self):
        row = finding("admin", "AdministratorAccess")
        for index, missing_evidence in enumerate(("effective permissions", "impact context")):
            with self.subTest(missing=missing_evidence):
                review = mfa_review(administrator=True)
                review["impact_magnitude"]["evidence"].pop(index)
                risk = assess_failed_control("2.10", row["reason"], row["evidence"], review=review)
                self.assertEqual(risk["status"], "MANUAL_REVIEW")
                self.assertIsNone(risk["final_risk"])
                self.assertIsNone(risk["inputs"]["impact_magnitude"])
                self.assertIsNotNone(risk["inputs"]["event_likelihood"])
                self.assertTrue(any(missing_evidence in reason for reason in risk["review_reasons"]))

    def test_rating_without_justification_requires_review(self):
        row = finding("limited", "ReadOnlyAccess")
        review = mfa_review(administrator=False)
        review["event_likelihood"]["justification"] = ""
        risk = assess_failed_control("2.10", row["reason"], row["evidence"], review=review)
        self.assertEqual(risk["status"], "MANUAL_REVIEW")
        self.assertIsNone(risk["final_risk"])
        self.assertIsNone(risk["inputs"]["event_likelihood"])

    def test_essential_assumption_blocks_complete_review(self):
        row = finding("limited", "ReadOnlyAccess")
        review = mfa_review(administrator=False)
        review["assumptions"] = [{"statement": "A new restrictive policy is assumed to be in effect."}]
        risk = assess_failed_control("2.10", row["reason"], row["evidence"], review=review)
        self.assertEqual(risk["status"], "MANUAL_REVIEW")
        self.assertIsNone(risk["final_risk"])
        self.assertTrue(any("Unverified assumption" in reason for reason in risk["review_reasons"]))

    def test_empty_scanner_evidence_blocks_otherwise_complete_review(self):
        row = finding("limited", "ReadOnlyAccess")
        risk = assess_failed_control("2.10", row["reason"], {}, review=mfa_review(administrator=False))
        self.assertEqual(risk["status"], "MANUAL_REVIEW")
        self.assertIsNone(risk["final_risk"])
        self.assertTrue(any("supporting scanner evidence" in reason for reason in risk["review_reasons"]))

    def test_each_profile_prepares_an_unrated_scenario(self):
        for control in REGISTRY:
            with self.subTest(control=control):
                risk = assess_failed_control(control, "Required configuration is absent.", {"observed": False})
                inputs = risk["inputs"]
                self.assertEqual(risk["status"], "MANUAL_REVIEW")
                self.assertIsNone(risk["final_risk"])
                self.assertTrue(inputs["scenario"]["threat_event"])
                self.assertTrue(inputs["scenario"]["potential_consequences"])
        config = assess_failed_control("4.3", "No recorder.", {"recorders": []})
        self.assertEqual(config["inputs"]["scenario"]["threat_type"], "NON_ADVERSARIAL")
        self.assertEqual(config["tables"]["event_likelihood"], "G-3")

    def test_saved_analyst_review_must_match_scan_and_failed_finding(self):
        row = finding("limited", "ReadOnlyAccess")
        unassessed = {**finding("other", "ReadOnlyAccess"), "status": "MANUAL_REVIEW"}
        report = scan_report(row, unassessed)
        input_data = {"scan_id": report["scan_id"], "reviews": [
            review_entry(row, 0, mfa_review(administrator=False)),
        ]}
        stale_review = {**input_data, "scan_id": "other-scan"}
        wrong_resource = deepcopy(input_data)
        wrong_resource["reviews"][0]["resource_id"] = "other-user"
        non_failure = {**input_data, "reviews": [review_entry(unassessed, 1, mfa_review(administrator=False))]}
        for data in (stale_review, wrong_resource, non_failure):
            with self.subTest(data=data):
                with self.assertRaises(ValueError):
                    assess_saved_scan(report, data)
        self.assertNotIn("risk_assessment", assess_saved_scan(report)["results"][1])

    def test_replay_recalculates_risk_and_ignores_a_review_from_another_finding(self):
        first = finding("first", "ReadOnlyAccess")
        second = finding("second", "ReadOnlyAccess")
        report = scan_report(first, second)
        inputs = {"scan_id": report["scan_id"], "reviews": [review_entry(first, 0, mfa_review(administrator=False))]}
        enriched = assess_saved_scan(report, inputs)
        saved_first, saved_second = enriched["results"]
        saved_first["risk_assessment"]["final_risk"] = "Very High"
        saved_second["risk_assessment"] = deepcopy(saved_first["risk_assessment"])
        replayed_first, replayed_second = assess_saved_scan(enriched)["results"]
        self.assertEqual(replayed_first["risk_assessment"]["final_risk"], "Low")
        self.assertEqual(replayed_second["risk_assessment"]["status"], "MANUAL_REVIEW")
        self.assertIsNone(replayed_second["risk_assessment"]["final_risk"])

    def test_recorded_tester_legacy_mfa_failure_replays_without_risk_rating(self):
        # Snapshot of the two actual tester rows in the repository's saved
        # scan_results.json, restricted to fields used by this integration.
        mfa = {
            "rule_id": "IAM-01", "cis_control_id": None, "resource_id": "iam-user/tester",
            "result_status": "FAIL", "evidence": "The IAM user has a console login profile but no MFA device is assigned.",
        }
        policy = {
            "rule_id": "IAM-02", "resource_id": "iam-user/tester", "result_status": "PASS",
            "evidence": "All attached and inline policies were read; no direct wildcard admin pattern was found.",
        }
        source = {"assessment_results": [mfa, policy]}
        replayed, policy_row = assess_saved_scan(source)["assessment_results"]
        self.assertEqual(replayed["result_status"], "FAIL")
        self.assertIsNone(replayed["cis_control_id"])
        self.assertEqual(policy_row, policy)
        risk = replayed["risk_assessment"]
        self.assertEqual(risk["mapped_cis_control_id"], "2.10")
        self.assertEqual(risk["status"], "MANUAL_REVIEW")
        self.assertIsNone(risk["overall_likelihood"])
        self.assertIsNone(risk["final_risk"])
        self.assertTrue(any("zero MFA" in item["observation"] for item in risk["inputs"]["observed_evidence"]))
        self.assertFalse(any("wildcard admin" in item["observation"] for item in risk["inputs"]["observed_evidence"]))

    def test_offline_cli_reads_review_and_serializes_result(self):
        row = finding("limited", "ReadOnlyAccess")
        report = scan_report(row)
        reviews = {"scan_id": report["scan_id"], "reviews": [review_entry(row, 0, mfa_review(administrator=False))]}
        with tempfile.TemporaryDirectory() as directory:
            scan_path = Path(directory, "scan.json")
            review_path = Path(directory, "review.json")
            scan_path.write_text(json.dumps(report), encoding="utf-8")
            review_path.write_text(json.dumps(reviews), encoding="utf-8")
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                self.assertEqual(replay_main([str(scan_path), "--analyst-inputs", str(review_path)]), 0)
            self.assertEqual(json.loads(scan_path.read_text(encoding="utf-8")), report)
        self.assertEqual(json.loads(stdout.getvalue())["results"][0]["risk_assessment"]["final_risk"], "Low")
