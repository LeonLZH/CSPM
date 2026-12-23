import json
import unittest
from dataclasses import replace

from cspm.risk.assessment import (
    AssessmentInput,
    AssessmentStatus,
    Assumption,
    Evidence,
    JustifiedRating,
    ThreatScenario,
    ThreatType,
    assess,
)
from cspm.risk.nist_scales import Rating, Scale


class RiskAssessmentTests(unittest.TestCase):
    def setUp(self):
        self.inputs = AssessmentInput(
            scenario=ThreatScenario(
                threat_type=ThreatType.ADVERSARIAL,
                threat_source="External actor targeting the test account",
                threat_event="Unauthorized use of the IAM user console session",
                predisposing_condition="Console access is enabled without MFA",
                potential_consequences="Access to resources permitted by the IAM user policies",
                existing_protections=("Console sign-in monitoring",),
            ),
            event_likelihood=JustifiedRating(
                Rating.MODERATE, "Repeated sign-in attempts indicate some targeting."
            ),
            adverse_impact_likelihood=JustifiedRating(
                Rating.HIGH, "An unauthorized session can use the documented resource access."
            ),
            impact_magnitude=JustifiedRating(
                Rating.VERY_HIGH, "Account policies allow disruption of multiple critical services."
            ),
            observed_evidence=(
                Evidence("IAM", "Console login profile present, with zero MFA devices."),
                Evidence("IAM and access review", "Effective administration of critical services verified."),
                Evidence("Sign-in logs", "Repeated unauthorized attempts observed during the review period."),
            ),
        )

    def test_same_cis_condition_with_different_privilege_and_impact(self):
        restricted = replace(
            self.inputs,
            impact_magnitude=JustifiedRating(
                Rating.LOW, "Verified access is limited to listing a single non-sensitive test bucket."
            ),
            observed_evidence=(
                self.inputs.observed_evidence[0],
                Evidence("Access review", "Only list access to an isolated test bucket was verified."),
                self.inputs.observed_evidence[2],
            ),
        )
        broad_result = assess(self.inputs)
        restricted_result = assess(restricted)
        self.assertEqual(self.inputs.scenario, restricted.scenario)
        self.assertIs(broad_result.status, AssessmentStatus.COMPLETE)
        self.assertIs(restricted_result.status, AssessmentStatus.COMPLETE)
        self.assertIs(broad_result.overall_likelihood, Rating.MODERATE)
        self.assertIs(restricted_result.overall_likelihood, Rating.MODERATE)
        self.assertIs(broad_result.final_risk, Rating.HIGH)
        self.assertIs(restricted_result.final_risk, Rating.LOW)

    def test_unknown_privileges_require_manual_review(self):
        incomplete = replace(
            self.inputs,
            impact_magnitude=None,
            observed_evidence=self.inputs.observed_evidence[:1],
            evidence_gaps=("Effective IAM permissions are unknown.",),
        )
        result = assess(incomplete)
        self.assertIs(result.status, AssessmentStatus.MANUAL_REVIEW)
        self.assertIsNone(result.overall_likelihood)
        self.assertIsNone(result.final_risk)
        self.assertEqual(len(result.review_reasons), 2)
        self.assertIn("Effective IAM permissions", result.review_reasons[0])
        self.assertIs(result.inputs.event_likelihood, incomplete.event_likelihood)

    def test_essential_evidence_gaps_prevent_rating_even_with_all_inputs(self):
        result = assess(replace(self.inputs, evidence_gaps=("Data classification unavailable.",)))
        self.assertIs(result.status, AssessmentStatus.MANUAL_REVIEW)
        self.assertIsNone(result.final_risk)
        self.assertEqual(result.review_reasons, ("Missing essential evidence: Data classification unavailable.",))

    def test_unverified_assumption_blocks_rating_by_default(self):
        inputs = replace(self.inputs, assumptions=(Assumption("Effective restrictions are unchanged."),))
        result = assess(inputs)
        self.assertIs(result.status, AssessmentStatus.MANUAL_REVIEW)
        self.assertIsNone(result.final_risk)
        self.assertIn("Unverified assumption required for rating", result.review_reasons[0])

    def test_missing_ratings_or_evidence_prevent_rating(self):
        for field, value in (
            ("event_likelihood", None),
            ("adverse_impact_likelihood", None),
            ("impact_magnitude", None),
            ("observed_evidence", ()),
        ):
            with self.subTest(field=field):
                result = assess(replace(self.inputs, **{field: value}))
                self.assertIs(result.status, AssessmentStatus.MANUAL_REVIEW)
                self.assertIsNone(result.final_risk)
                self.assertEqual(len(result.review_reasons), 1)

    def test_non_adversarial_scenario_uses_occurrence_scale(self):
        inputs = AssessmentInput(
            scenario=ThreatScenario(
                threat_type=ThreatType.NON_ADVERSARIAL,
                threat_source="Maintenance operator",
                threat_event="Accidental removal of a test configuration",
                predisposing_condition="Configuration changes have a manual step",
                potential_consequences="Short interruption to test execution",
                existing_protections=("Configuration backups",),
            ),
            event_likelihood=JustifiedRating(Rating.LOW, "The test team recorded one such event in five years."),
            adverse_impact_likelihood=JustifiedRating(Rating.HIGH, "A removal stops the running test."),
            impact_magnitude=JustifiedRating(Rating.LOW, "Recovery tests show a short and limited interruption."),
            observed_evidence=(Evidence("Test operations records", "Incident and recovery history reviewed."),),
        )
        result = assess(inputs)
        self.assertIs(result.event_likelihood_scale, Scale.OCCURRENCE)
        self.assertIs(result.overall_likelihood, Rating.MODERATE)
        self.assertIs(result.final_risk, Rating.LOW)

    def test_repeatable_json_record_keeps_evidence_and_assumptions_distinct(self):
        inputs = replace(
            self.inputs,
            assumptions=(Assumption("Test data is refreshed monthly.", required_for_rating=False),),
            limitations=("Assessment applies to one synthetic account.",),
        )
        first = assess(inputs)
        self.assertEqual(first, assess(inputs))
        record = json.loads(json.dumps(first.to_dict()))
        self.assertEqual(record["status"], "COMPLETE")
        self.assertEqual(record["final_risk"], "High")
        self.assertEqual(record["tables"]["event_likelihood"], "G-2")
        self.assertEqual(record["tables"]["overall_likelihood"], "G-5")
        self.assertEqual(record["tables"]["final_risk"], "I-2")
        self.assertEqual(record["inputs"]["observed_evidence"][0]["source"], "IAM")
        self.assertFalse(record["inputs"]["assumptions"][0]["required_for_rating"])
        self.assertEqual(record["inputs"]["limitations"], ["Assessment applies to one synthetic account."])

    def test_manual_review_serializes_unavailable_risk_as_null(self):
        result = assess(AssessmentInput(scenario=self.inputs.scenario))
        record = json.loads(json.dumps(result.to_dict()))
        self.assertEqual(record["status"], "MANUAL_REVIEW")
        self.assertIsNone(record["final_risk"])
        self.assertEqual(len(record["review_reasons"]), 4)

    def test_invalid_input_is_rejected(self):
        with self.assertRaises(TypeError):
            assess(None)
        with self.assertRaises(TypeError):
            replace(self.inputs, impact_magnitude=Rating.LOW)
        with self.assertRaises(TypeError):
            JustifiedRating("Low", "A justification was supplied.")
        with self.assertRaises(ValueError):
            JustifiedRating(Rating.LOW, "  ")
        with self.assertRaises(ValueError):
            Evidence("", "An observation with no source.")
        with self.assertRaises(ValueError):
            replace(self.inputs.scenario, threat_event="")
        with self.assertRaises(TypeError):
            replace(self.inputs.scenario, threat_type="ADVERSARIAL")
