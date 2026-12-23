"""Read models for the local web application."""

from cspm.scanner.core import Status

from .connection import transaction
from .repository import _decoded, _iso, _scan_risks, coverage_summary


def scan_choices(connection):
    with transaction(connection, read_only=True) as cursor:
        cursor.execute("SELECT scan_id,account_id,finished_at FROM cspm_scan_runs "
                       "ORDER BY finished_at DESC,scan_id DESC")
        return [{**row, "finished_at": _iso(row["finished_at"])} for row in cursor.fetchall()]


def check_scan_storage(connection):
    """Check that scan persistence is configured before spending time on AWS."""
    with transaction(connection, read_only=True) as cursor:
        cursor.execute("SELECT version FROM cspm_schema_migrations WHERE version=%s", (1,))
        if cursor.fetchone() is None:
            raise RuntimeError("The Phase 5 schema is unavailable.")
        for table in ("cspm_scan_runs", "cspm_control_results", "cspm_rule_definitions", "cspm_risk_assessments"):
            cursor.execute(f"SELECT 1 FROM {table} LIMIT 0")
            cursor.fetchall()


def list_scans(connection, *, limit, offset):
    with transaction(connection, read_only=True) as cursor:
        cursor.execute("SELECT COUNT(*) AS total FROM cspm_scan_runs")
        total = cursor.fetchone()["total"]
        cursor.execute(
            "SELECT scan_id,account_id,benchmark_version,started_at,finished_at,regional_scope,"
            "enabled_regions,selected_rules,rule_catalog_size FROM cspm_scan_runs "
            "ORDER BY finished_at DESC,scan_id DESC LIMIT %s OFFSET %s", (limit, offset),
        )
        runs = cursor.fetchall()
        if not runs:
            return [], total
        counts = {run["scan_id"]: dict.fromkeys(Status, 0) for run in runs}
        placeholders = ",".join(["%s"] * len(counts))
        cursor.execute(
            f"SELECT scan_id,cis_status,COUNT(*) AS amount FROM cspm_control_results "
            f"WHERE scan_id IN ({placeholders}) GROUP BY scan_id,cis_status", tuple(counts),
        )
        for row in cursor.fetchall():
            counts[row["scan_id"]][row["cis_status"]] = row["amount"]
    for run in runs:
        for key in ("started_at", "finished_at"):
            run[key] = _iso(run[key])
        for key in ("regional_scope", "enabled_regions", "selected_rules"):
            run[key] = _decoded(run[key])
        run.update(coverage_summary(counts[run["scan_id"]], run["selected_rules"], run["rule_catalog_size"]))
    return runs, total


def list_findings(connection, scan_id, *, filters, limit, offset):
    where = ["f.scan_id=%s"]
    params = [scan_id]
    for field in ("cis_control_id", "service", "region", "cis_status"):
        if filters.get(field):
            where.append(f"f.{field}=%s")
            params.append(filters[field])
    if filters.get("q"):
        where.append("LOCATE(%s, CONCAT_WS(' ',f.cis_control_id,f.description,f.resource_id)) > 0")
        params.append(filters["q"])
    clause = " AND ".join(where)
    with transaction(connection, read_only=True) as cursor:
        cursor.execute(f"SELECT COUNT(*) AS total FROM cspm_control_results f WHERE {clause}", tuple(params))
        total = cursor.fetchone()["total"]
        cursor.execute(
            "SELECT f.result_id,f.cis_control_id,f.service,f.region,f.resource_id,f.description,"
            "f.cis_status AS status,f.assessed_at,r.risk_status,r.final_risk "
            "FROM cspm_control_results f LEFT JOIN cspm_risk_assessments r "
            "ON r.result_id=f.result_id AND r.revision=(SELECT MAX(n.revision) "
            "FROM cspm_risk_assessments n WHERE n.result_id=f.result_id) "
            f"WHERE {clause} ORDER BY f.result_index LIMIT %s OFFSET %s",
            (*params, limit, offset),
        )
        rows = cursor.fetchall()
        cursor.execute("SELECT DISTINCT service,region,cis_control_id FROM cspm_control_results WHERE scan_id=%s",
                       (scan_id,))
        options = cursor.fetchall()
    for row in rows:
        row["assessed_at"] = _iso(row["assessed_at"])
    return rows, total, {field: sorted({row[field] for row in options}) for field in (
        "service", "region", "cis_control_id")}


def find_result(connection, result_id):
    with transaction(connection, read_only=True) as cursor:
        cursor.execute(
            "SELECT f.*,d.definition,s.account_id FROM cspm_control_results f "
            "JOIN cspm_scan_runs s ON s.scan_id=f.scan_id "
            "JOIN cspm_rule_definitions d ON d.benchmark_version=f.benchmark_version "
            "AND d.cis_control_id=f.cis_control_id AND d.profile_revision=f.profile_revision "
            "WHERE f.result_id=%s", (result_id,),
        )
        row = cursor.fetchone()
        if row is None:
            raise KeyError(result_id)
        row["risk_history"] = _scan_risks(cursor, row["scan_id"], result_id=result_id).get(result_id, [])
    for field in ("definition", "evidence", "remediation"):
        row[field] = _decoded(row[field])
    row["assessed_at"] = _iso(row["assessed_at"])
    row["status"] = row.pop("cis_status")
    row["risk_assessment"] = row["risk_history"][-1]["assessment"] if row["risk_history"] else None
    return row
