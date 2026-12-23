"""Assess saved scan evidence and apply reviews without making AWS calls.

An analyst input has a scan_id and a reviews array. Each entry identifies a
zero-based result_index, region, resource_id, and cis_control_id, plus a review.
The review provides a reviewer and any available event_likelihood,
adverse_impact_likelihood, and impact_magnitude objects. Each factor accepts
a NIST rating label, justification, and evidence entries with kind, source,
and observation. See assess_failed_control for optional context fields.
"""

from copy import deepcopy

from cspm.rules.registry import BENCHMARK_VERSION, REGISTRY

from .integration import assess_failed_control


_LEGACY_MFA_EVIDENCE = "The IAM user has a console login profile but no MFA device is assigned."


def assess_saved_scan(report, analyst_inputs=None):
    """Return a new report with saved evidence and auditable risk assessments."""
    if not isinstance(report, dict):
        raise ValueError("The scan report must be a JSON object.")
    result = deepcopy(report)
    if "results" not in result and isinstance(result.get("assessment_results"), list):
        if analyst_inputs is not None:
            raise ValueError("Analyst inputs require a versioned scan with a scan ID.")
        _assess_legacy_mfa(result["assessment_results"])
        return result

    rows = result.get("results")
    if result.get("benchmark_version") != BENCHMARK_VERSION or not isinstance(rows, list):
        raise ValueError(f"Expected a CIS {BENCHMARK_VERSION} scan report.")
    scan_id = result.get("scan_id")
    reviews = _index_reviews(scan_id, rows, analyst_inputs)
    for index, finding in enumerate(rows):
        if not isinstance(finding, dict):
            raise ValueError(f"Result {index} must be an object.")
        if finding.get("status") != "FAIL":
            if finding.get("risk_assessment") is not None:
                finding["risk_assessment"] = None
            continue
        finding["risk_assessment"] = assess_saved_finding(scan_id, index, finding, reviews.get(index))
    return result


def assess_saved_finding(scan_id, index, finding, review=None):
    """Evaluate a versioned failed finding and bind its review to the stored identity."""
    control = finding.get("cis_control_id")
    if control not in REGISTRY or finding.get("benchmark_version") != BENCHMARK_VERSION:
        raise ValueError(f"Result {index} lacks a verified CIS v{BENCHMARK_VERSION} control ID.")
    if not isinstance(scan_id, str) or not scan_id or finding.get("scan_id") != scan_id:
        raise ValueError(f"Result {index} does not belong to the saved scan ID.")
    if finding.get("status") != "FAIL":
        raise ValueError("Only failed CIS findings can be reviewed for NIST risk.")
    binding = _review_binding(scan_id, index, finding)
    previous = finding.get("risk_assessment")
    if review is None and isinstance(previous, dict) and previous.get("review_binding") == binding:
        review = previous.get("analyst_review")
    risk = assess_failed_control(control, finding["reason"], finding["evidence"], review=review)
    if review is not None:
        risk["review_binding"] = binding
    return risk


def _review_binding(scan_id, index, finding):
    return {"scan_id": scan_id, "result_index": index,
            **{field: finding[field] for field in ("region", "resource_id", "cis_control_id")}}


def _index_reviews(scan_id, rows, analyst_inputs):
    if analyst_inputs is None:
        return {}
    if not isinstance(analyst_inputs, dict) or set(analyst_inputs) != {"scan_id", "reviews"}:
        raise ValueError("Analyst inputs must contain scan_id and reviews.")
    if not isinstance(scan_id, str) or not scan_id or analyst_inputs["scan_id"] != scan_id:
        raise ValueError("Analyst inputs must reference the saved scan ID.")
    if not isinstance(analyst_inputs["reviews"], list):
        raise ValueError("Analyst reviews must be an array.")
    reviews = {}
    for entry in analyst_inputs["reviews"]:
        if not isinstance(entry, dict) or set(entry) != {"result_index", "region", "resource_id", "cis_control_id", "review"}:
            raise ValueError("Each review must identify a result index, Region, resource and CIS control.")
        index = entry["result_index"]
        if type(index) is not int or not 0 <= index < len(rows) or index in reviews:
            raise ValueError("Review result indexes must be unique and in the scan's result array.")
        finding = rows[index]
        if not isinstance(finding, dict) or finding.get("status") != "FAIL" or any(
            entry[field] != finding.get(field) for field in ("region", "resource_id", "cis_control_id")
        ):
            raise ValueError(f"Review {index} does not match a failed finding in the saved scan.")
        if not isinstance(entry["review"], dict):
            raise ValueError(f"Review {index} must contain a review object.")
        reviews[index] = entry["review"]
    return reviews


def _assess_legacy_mfa(rows):
    # Phase 1 verified IAM-01's mapping. Other legacy controls have different
    # audit scopes and need a v7.0.0 scan before obtaining a v7.0.0 assessment.
    for finding in rows:
        if not isinstance(finding, dict) or finding.get("rule_id") != "IAM-01" or finding.get("result_status") != "FAIL":
            continue
        raw = finding.get("evidence")
        evidence = {"console_password_enabled": True, "mfa_device_count": 0} if raw == _LEGACY_MFA_EVIDENCE else {}
        reason = raw if isinstance(raw, str) and raw.strip() else "The legacy IAM MFA check reported a failure."
        assessment = assess_failed_control("2.10", reason, evidence, historical=True)
        assessment["mapped_cis_control_id"] = "2.10"
        finding["risk_assessment"] = assessment
