"""Transactional storage and export of versioned CIS and NIST records."""

import hashlib
import json
import re
from dataclasses import asdict
from datetime import datetime, timezone
from uuid import UUID

from cspm.risk.assessment import AssessmentStatus
from cspm.risk.nist_scales import Rating
from cspm.risk.replay import assess_saved_finding, assess_saved_scan
from cspm.rules.registry import BENCHMARK_VERSION, REGISTRY
from cspm.scanner.core import Status

from .connection import transaction


_RUN_COLUMNS = ("scan_id", "account_id", "benchmark_version", "started_at", "finished_at",
                "regional_scope", "enabled_regions", "unscanned_enabled_regions",
                "region_discovery_error", "selected_rules", "rule_catalog_size", "content_hash")
_SCOPE_FIELDS = ("regional_scope", "enabled_regions", "unscanned_enabled_regions",
                 "region_discovery_error", "selected_rules")
_RESULT_FIELDS = ("rule_id", "region", "service", "resource_id", "resource_type", "description",
                  "assessed_at", "evidence", "reason", "limitation", "remediation")
_RESULT_COLUMNS = ("scan_id", "result_index", "benchmark_version", "cis_control_id",
                   "profile_revision", "cis_status", *_RESULT_FIELDS)


def _json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def _digest(value):
    return hashlib.sha256(_json(value).encode("utf-8")).hexdigest()


def _decoded(value):
    return json.loads(value) if value is not None else None


def _json_or_none(value):
    return _json(value) if value is not None else None


def _utc(value):
    dt = datetime.fromisoformat(value)
    if dt.utcoffset() is None:
        raise ValueError("Scan timestamps must include a time zone.")
    return dt.astimezone(timezone.utc).replace(tzinfo=None)


def _iso(value):
    return value.replace(tzinfo=timezone.utc).isoformat()


def _status_counts(rows):
    counts = dict.fromkeys(Status, 0)
    for row in rows:
        counts[Status(row["status"])] += 1
    return counts


def coverage_summary(counts, selected_rules, rule_catalog_size):
    completed = counts[Status.PASS] + counts[Status.FAIL]
    coverage_total = completed + counts[Status.ERROR] + counts[Status.MANUAL_REVIEW]
    return {
        "counts": counts,
        "cis_compliance_percentage": round(100 * counts[Status.PASS] / completed, 2) if completed else None,
        "result_coverage_percentage": round(100 * completed / coverage_total, 2) if coverage_total else None,
        "selected_rule_coverage_percentage": round(100 * len(set(selected_rules)) / rule_catalog_size, 2),
        "rule_catalog_size": rule_catalog_size,
    }


def _report_summary(rows, selected_rules, rule_catalog_size):
    risks = dict.fromkeys(Rating, 0)
    review_count = 0
    for row in rows:
        if row["risk_assessment"] is None:
            continue
        risk = row["risk_assessment"]
        if risk["status"] == AssessmentStatus.MANUAL_REVIEW:
            review_count += 1
        else:
            risks[Rating(risk["final_risk"])] += 1
    return {
        **coverage_summary(_status_counts(rows), selected_rules, rule_catalog_size),
        "nist_risk_counts": risks,
        "nist_manual_review_count": review_count,
    }


def _normalize_scan(report):
    if not isinstance(report, dict) or report.get("benchmark_version") != BENCHMARK_VERSION:
        raise ValueError(f"Expected a versioned CIS {BENCHMARK_VERSION} scan.")
    scan_id = report["scan_id"]
    if not isinstance(scan_id, str) or str(UUID(scan_id)) != scan_id:
        raise ValueError("Expected a canonical scanner UUID.")
    account = report["account_id"]
    if not isinstance(account, str) or not re.fullmatch(r"[0-9]{12}", account):
        raise ValueError("Expected a 12-digit AWS account ID.")
    selected = report["selected_rules"]
    if not isinstance(selected, list) or not selected or any(
        not isinstance(control, str) or control not in REGISTRY for control in selected
    ):
        raise ValueError("Selected rules must be control IDs in the versioned rule registry.")
    if not isinstance(report.get("results"), list):
        raise ValueError("The scan must contain a results array.")
    source = dict(report)
    source["selected_rules"] = list(dict.fromkeys(selected))
    if _utc(report["finished_at"]) < _utc(report["started_at"]):
        raise ValueError("The scan finish time precedes its start time.")
    for index, row in enumerate(report["results"]):
        if not isinstance(row, dict) or any(row.get(key) != report[key]
                                           for key in ("scan_id", "account_id", "benchmark_version")):
            raise ValueError(f"Finding {index} does not belong to this scan.")
        control = row["cis_control_id"]
        if control not in selected or row["rule_id"] != REGISTRY[control].rule_id:
            raise ValueError(f"Finding {index} does not match a selected rule.")
        if not isinstance(row["evidence"], dict):
            raise ValueError(f"Finding {index} evidence must be an object.")
        Status(row["status"])
    # Recompute risk from Phase 4's documented inputs instead of trusting
    # standalone risk labels in an imported JSON file.
    return assess_saved_scan(source)


def _immutable_payload(scan):
    return {
        "run": {
            **{key: scan[key] for key in ("scan_id", "account_id", "benchmark_version", *_SCOPE_FIELDS)},
            **{key: _iso(_utc(scan[key])) for key in ("started_at", "finished_at")},
        },
        "results": [
            {
                **{key: row[key] for key in ("cis_control_id", "status", *_RESULT_FIELDS)},
                "assessed_at": _iso(_utc(row["assessed_at"])),
            }
            for row in scan["results"]
        ],
    }


def _save_profiles(cursor, scan):
    revisions = {}
    for control in sorted(scan["selected_rules"]):
        rule = REGISTRY[control]
        definition = {
            **asdict(rule), "rule_id": rule.rule_id, "official_reference": rule.official_reference,
            "threat_type": rule.threat_type, "potential_consequences": rule.potential_consequences,
            "implementation_status": rule.implementation_status,
        }
        revision = _digest(definition)
        cursor.execute(
            "INSERT INTO cspm_rule_definitions (benchmark_version,cis_control_id,profile_revision,definition) "
            "VALUES (%s,%s,%s,%s) ON DUPLICATE KEY UPDATE profile_revision=profile_revision",
            (BENCHMARK_VERSION, control, revision, _json(definition)),
        )
        revisions[control] = revision
    return revisions


def store_scan(connection, report):
    """Store an immutable CIS scan and append distinct NIST assessment revisions."""
    scan = _normalize_scan(report)
    scan_id = scan["scan_id"]
    digest = _digest(_immutable_payload(scan))
    with transaction(connection) as cursor:
        placeholders = ",".join(["%s"] * len(_RUN_COLUMNS))
        cursor.execute(
            f"INSERT INTO cspm_scan_runs ({','.join(_RUN_COLUMNS)}) VALUES ({placeholders}) "
            "ON DUPLICATE KEY UPDATE scan_id=scan_id",
            (scan_id, scan["account_id"], scan["benchmark_version"], _utc(scan["started_at"]),
             _utc(scan["finished_at"]), *(_json_or_none(scan[key]) for key in _SCOPE_FIELDS),
             len(REGISTRY), digest),
        )
        # The unique UUID row serializes imports and revisions for this scan.
        cursor.execute("SELECT content_hash FROM cspm_scan_runs WHERE scan_id=%s FOR UPDATE", (scan_id,))
        if cursor.fetchone()["content_hash"] != digest:
            raise ValueError("This scan UUID is already stored with different CIS evidence or metadata.")
        cursor.execute("SELECT result_id,result_index FROM cspm_control_results WHERE scan_id=%s", (scan_id,))
        ids = {row["result_index"]: row["result_id"] for row in cursor.fetchall()}
        if not ids:
            revisions = _save_profiles(cursor, scan)
            for index, row in enumerate(scan["results"]):
                ids[index] = _save_result(cursor, scan_id, index, row, revisions[row["cis_control_id"]])
        if ids.keys() != set(range(len(scan["results"]))):
            raise RuntimeError("Persisted result indexes do not match this scan.")
        for index, row in enumerate(scan["results"]):
            if row["status"] == Status.FAIL:
                _save_risk(cursor, ids[index], row["risk_assessment"])
    return scan_id


def _save_result(cursor, scan_id, index, row, revision):
    placeholders = ",".join(["%s"] * len(_RESULT_COLUMNS))
    values = dict(row, assessed_at=_utc(row["assessed_at"]), evidence=_json(row["evidence"]),
                  remediation=_json_or_none(row["remediation"]))
    cursor.execute(
        f"INSERT INTO cspm_control_results ({','.join(_RESULT_COLUMNS)}) VALUES ({placeholders})",
        (scan_id, index, BENCHMARK_VERSION, row["cis_control_id"], revision, row["status"],
         *(values[key] for key in _RESULT_FIELDS)),
    )
    return cursor.lastrowid


def _save_risk(cursor, result_id, risk):
    digest = _digest(risk)
    cursor.execute(
        "SELECT revision,content_hash FROM cspm_risk_assessments WHERE result_id=%s ORDER BY revision",
        (result_id,),
    )
    previous = cursor.fetchall()
    if any(item["content_hash"] == digest for item in previous):
        return False
    if previous and "analyst_review" not in risk:
        return False
    revision = previous[-1]["revision"] + 1 if previous else 1
    payload = {key: value for key, value in risk.items() if key not in ("status", "final_risk")}
    cursor.execute(
        "INSERT INTO cspm_risk_assessments "
        "(result_id,revision,stored_at,risk_status,final_risk,content_hash,assessment) "
        "VALUES (%s,%s,UTC_TIMESTAMP(6),%s,%s,%s,%s)",
        (result_id, revision, risk["status"], risk["final_risk"], digest, _json(payload)),
    )
    return True


class ReviewConflict(ValueError):
    """The review form was based on an older committed revision."""


def append_risk_review(connection, result_id, expected_revision, review):
    """Append the review under the same scan lock used by imports."""
    with transaction(connection, read_only=True) as cursor:
        cursor.execute("SELECT scan_id FROM cspm_control_results WHERE result_id=%s", (result_id,))
        run = cursor.fetchone()
    if run is None:
        raise KeyError(result_id)
    scan_id = run["scan_id"]
    with transaction(connection) as cursor:
        cursor.execute("SELECT scan_id FROM cspm_scan_runs WHERE scan_id=%s FOR UPDATE", (scan_id,))
        cursor.fetchone()
        cursor.execute(
            "SELECT scan_id,result_index,benchmark_version,cis_control_id,region,resource_id,"
            "cis_status AS status,reason,evidence FROM cspm_control_results WHERE result_id=%s",
            (result_id,),
        )
        finding = cursor.fetchone()
        if finding is None or finding["status"] != Status.FAIL:
            raise KeyError(result_id)
        cursor.execute(
            "SELECT revision FROM cspm_risk_assessments WHERE result_id=%s ORDER BY revision DESC LIMIT 1",
            (result_id,),
        )
        latest = cursor.fetchone()
        if expected_revision != (latest["revision"] if latest else 0):
            raise ReviewConflict("Another review was saved. Reload this finding before submitting your review.")
        finding["evidence"] = _decoded(finding["evidence"])
        risk = assess_saved_finding(scan_id, finding["result_index"], finding, review)
        return _save_risk(cursor, result_id, risk)


def _scan_risks(cursor, scan_id, *, result_id=None):
    clause = " AND risk.result_id=%s" if result_id is not None else ""
    params = (scan_id, result_id) if result_id is not None else (scan_id,)
    cursor.execute(
        "SELECT risk.result_id,risk.revision,risk.stored_at,risk.risk_status,risk.final_risk,risk.assessment "
        "FROM cspm_risk_assessments risk JOIN cspm_control_results finding "
        "ON finding.result_id=risk.result_id WHERE finding.scan_id=%s" + clause +
        " ORDER BY risk.result_id,risk.revision",
        params,
    )
    history = {}
    for row in cursor.fetchall():
        assessment = _decoded(row["assessment"])
        assessment.update(status=row["risk_status"], final_risk=row["final_risk"])
        history.setdefault(row["result_id"], []).append(dict(
            revision=row["revision"], stored_at=_iso(row["stored_at"]), assessment=assessment,
        ))
    return history


def export_scan(connection, scan_id):
    """Build a report from a consistent snapshot of the committed MySQL rows."""
    with transaction(connection, read_only=True) as cursor:
        cursor.execute(f"SELECT {','.join(_RUN_COLUMNS)} FROM cspm_scan_runs WHERE scan_id=%s", (scan_id,))
        run = cursor.fetchone()
        if run is None:
            raise KeyError(f"No persisted scan with UUID {scan_id}.")
        cursor.execute(
            f"SELECT result_id,result_index,benchmark_version,cis_control_id,cis_status,{','.join(_RESULT_FIELDS)} "
            "FROM cspm_control_results WHERE scan_id=%s ORDER BY result_index", (scan_id,),
        )
        persisted = cursor.fetchall()
        history = _scan_risks(cursor, scan_id)
    report = {key: run[key] for key in ("scan_id", "account_id", "benchmark_version")}
    report.update({key: _iso(run[key]) for key in ("started_at", "finished_at")})
    report.update({key: _decoded(run[key]) for key in _SCOPE_FIELDS})
    results = []
    for row in persisted:
        result = {key: row[key] for key in ("benchmark_version", "cis_control_id", *_RESULT_FIELDS)}
        revisions = history.get(row["result_id"], [])
        result.update(
            scan_id=scan_id, account_id=run["account_id"], status=row["cis_status"],
            assessed_at=_iso(row["assessed_at"]), evidence=_decoded(row["evidence"]),
            remediation=_decoded(row["remediation"]),
            risk_assessment=revisions[-1]["assessment"] if revisions else None,
            risk_history=revisions,
        )
        results.append(result)
    report["results"] = results
    report.update(_report_summary(results, report["selected_rules"], run["rule_catalog_size"]))
    return report
