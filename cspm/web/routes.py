"""Server-rendered CSPM pages and local scan endpoints."""

import csv
import io
import json
from collections import Counter
from contextlib import closing
from hashlib import sha256
from pathlib import Path
from secrets import token_urlsafe
from uuid import UUID

from botocore.exceptions import BotoCoreError
from flask import (
    Blueprint, Response, abort, current_app, flash, jsonify, redirect, render_template, request, session, url_for,
)
from flask_wtf.csrf import CSRFError
from mysql.connector import Error as MySQLError
from werkzeug.exceptions import SecurityError

from cspm.database.queries import check_scan_storage, find_result, list_findings, list_scans, scan_choices
from cspm.database.repository import ReviewConflict, append_risk_review, export_scan
from cspm.risk.assessment import ThreatType
from cspm.risk.nist_scales import Rating
from cspm.rules.registry import BENCHMARK_URL, REGISTRY
from cspm.scanner.core import Status
from cspm.scanner.engine import (
    DEFAULT_REGION, DEFAULT_REGIONAL_WORKERS, MAX_REGIONAL_WORKERS, ScanError, discover_regions, verify_identity,
)

from .jobs import ScanBusy


web = Blueprint("web", __name__)
REVIEW_FACTORS = (
    ("event_likelihood", "Threat event likelihood", "threat_context", "Threat context"),
    ("adverse_impact_likelihood", "Adverse-impact likelihood", "access_and_protections", "Access and protections"),
    ("impact_magnitude", "Impact magnitude", "impact_context", "Impact context"),
)


class StorageUnavailable(RuntimeError):
    pass


def db():
    try:
        return closing(current_app.config["DATABASE_CONNECT"]())
    except (MySQLError, RuntimeError, ValueError, OSError) as exc:
        raise StorageUnavailable from exc


def jobs():
    return current_app.extensions["scan_jobs"]


@web.app_errorhandler(StorageUnavailable)
@web.app_errorhandler(MySQLError)
def storage_error(_error):
    return render_template("error.html", heading="MySQL unavailable",
                           message="Check the CSPM database settings and confirm MySQL is running."), 503


@web.app_errorhandler(CSRFError)
def csrf_error(_error):
    return render_template("error.html", heading="Form expired",
                           message="Reload the page before submitting the form again."), 400


@web.app_errorhandler(SecurityError)
def host_error(_error):
    return "Invalid request host.", 400


@web.app_errorhandler(400)
@web.app_errorhandler(404)
@web.app_errorhandler(413)
def request_error(error):
    return render_template("error.html", heading=error.name, message=error.description), error.code


def scan_uuid(value):
    try:
        normalized = str(UUID(value))
    except (TypeError, ValueError):
        abort(400, "Select a valid scan ID.")
    if normalized != value:
        abort(400, "Select a valid scan ID.")
    return normalized


def result_key(value):
    if not 1 <= value <= 2**64 - 1:
        abort(404)
    return value


def page_number():
    value = request.args.get("page", "1")
    if len(value) > 7 or not value.isascii() or not value.isdecimal() or not 1 <= int(value) <= 1000000:
        abort(400, "Enter a valid page number.")
    return int(value)


def read_scan(connection, scan_id):
    try:
        return export_scan(connection, scan_uuid(scan_id))
    except KeyError:
        abort(404, "The committed scan was not found.")


def read_finding(connection, result_id, *, risk_only=False):
    try:
        row = find_result(connection, result_key(result_id))
    except KeyError:
        abort(404, "The committed finding was not found.")
    if risk_only and row["status"] != Status.FAIL:
        abort(404, "NIST assessments are available for failed CIS findings.")
    return row


@web.get("/")
def dashboard():
    with db() as connection:
        rows, _ = list_scans(connection, limit=1, offset=0)
        report = read_scan(connection, rows[0]["scan_id"]) if rows else None
    charts = None
    if report is not None:
        services = dict(sorted(Counter(row["service"] for row in report["results"]).items()))
        charts = dict(cis=report["counts"], services=services,
                      nist={**report["nist_risk_counts"], "Pending Assessment": report["nist_manual_review_count"]})
    return render_template("dashboard.html", report=report, charts=charts)


def scan_form(**context):
    verified = session.get("aws_verification")
    settings_key = None
    settings = None
    if verified:
        account = verified["account"]
        settings_key = "cspm.scan.v1." + sha256(account.encode()).hexdigest()
        last = session.get("last_scan", {})
        if last.get("account") == account and (
                not context.get("job") or context["job"]["job_id"] == last["job_id"]):
            settings = last["settings"]
    return render_template("scan.html", verification=verified, settings_key=settings_key, settings=settings,
                           controls=REGISTRY.values(), max_workers=MAX_REGIONAL_WORKERS,
                           default_workers=DEFAULT_REGIONAL_WORKERS, **context)


@web.get("/scans/new")
def new_scan():
    return scan_form()


@web.post("/scans/verify")
def verify_aws():
    session.pop("aws_verification", None)
    try:
        aws = current_app.config["AWS_SESSION_FACTORY"]()
        anchor = aws.region_name or DEFAULT_REGION
        account, arn = verify_identity(aws, anchor)
        if arn.endswith(":root"):
            return scan_form(error="Use a non-root AWS identity with the scanner's read permissions."), 400
        regions, _ = discover_regions(aws, anchor)
    except (ScanError, BotoCoreError, OSError):
        return scan_form(error="AWS authentication failed. Check the configured credential profile and connectivity."), 400
    if not regions:
        problem = "AWS identity was verified, but enabled Regions could not be listed. Check ec2:DescribeRegions access."
        return scan_form(error=problem), 400
    session["aws_verification"] = {"account": account, "regions": list(regions), "anchor": anchor,
                                   "token": token_urlsafe(24)}
    return redirect(url_for(".new_scan"), code=303)


def selected_scope(form, key, allowed):
    mode = form.get(key + "_mode")
    if mode == "all":
        return tuple(allowed), True
    if mode == "selected":
        choices = form.getlist(key)
        if choices and len(choices) <= len(allowed) and all(choice in allowed for choice in choices):
            return tuple(dict.fromkeys(choices)), False
    raise ValueError(f"Choose all or select at least one valid {key}.")


@web.post("/scans")
def start_scan():
    form = request.form
    verified = session.get("aws_verification")
    if not verified:
        return scan_form(error="Verify the configured AWS connection before starting a scan."), 400
    token = form.get("token")
    if token and token == verified.get("previous_token"):
        return redirect(url_for(".scan_job", job_id=verified["previous_job"]), code=303)
    if token != verified["token"]:
        return scan_form(error="This scan form has expired. Review the current settings and try again."), 400
    if form.get("confirmed") != "1":
        return scan_form(error="Confirm the scan scope before starting."), 400
    try:
        controls, all_controls = selected_scope(form, "control", REGISTRY)
        regions, all_regions = selected_scope(form, "region", verified["regions"])
        requested_workers = form.get("workers", str(DEFAULT_REGIONAL_WORKERS))
        if requested_workers not in {str(value) for value in range(1, MAX_REGIONAL_WORKERS + 1)}:
            raise ValueError(f"Choose a worker count from 1 to {MAX_REGIONAL_WORKERS}.")
    except ValueError as exc:
        return scan_form(error=str(exc)), 400
    with db() as connection:
        try:
            check_scan_storage(connection)
        except RuntimeError as exc:
            raise StorageUnavailable from exc
    try:
        job_id = jobs().start(verified["token"], account=verified["account"],
                              regions=(verified["anchor"],) if all_regions and verified["anchor"] in regions else regions,
                              all_regions=all_regions, controls=controls, workers=int(requested_workers))
    except ScanBusy as exc:
        return scan_form(error="A scan is already running.", active_job=exc.job_id), 409
    # A retry of this POST identifies the same job. The next form starts a new one.
    session["aws_verification"] = {**verified, "previous_token": token, "previous_job": job_id,
                                   "token": token_urlsafe(24)}
    session["last_scan"] = {
        "account": verified["account"], "job_id": job_id,
        "settings": {"control": None if all_controls else controls,
                     "region": None if all_regions else regions, "workers": int(requested_workers)},
    }
    return redirect(url_for(".scan_job", job_id=job_id), code=303)


@web.get("/scans/jobs/<job_id>")
def scan_job(job_id):
    job = jobs().get(scan_uuid(job_id))
    if job is None:
        abort(404, "That job is unavailable. Completed scans are listed in Scan History.")
    if request.args.get("format") == "json":
        if job["scan_id"]:
            job["scan_url"] = url_for(".scan_detail", scan_id=job["scan_id"])
        return jsonify(job)
    return scan_form(job=job)


def findings_view(*, risk_only):
    requested_scan = request.args.get("scan")
    page = page_number()
    limit = current_app.config["PAGE_SIZE"]
    filters = {key: request.args.get(key, "").strip() for key in (
        "cis_control_id", "service", "region", "cis_status", "q")}
    if filters["cis_control_id"] and filters["cis_control_id"] not in REGISTRY:
        abort(400, "Select a control from the CIS v7.0.0 catalog.")
    if filters["cis_status"] and filters["cis_status"] not in set(Status):
        abort(400, "Select a valid CIS status.")
    if len(filters["service"]) > 64 or len(filters["region"]) > 64 or len(filters["q"]) > 200:
        abort(400, "The filter text is too long.")
    if risk_only:
        filters["cis_status"] = Status.FAIL
    with db() as connection:
        scans = scan_choices(connection)
        if requested_scan:
            selected = scan_uuid(requested_scan)
            if selected not in {row["scan_id"] for row in scans}:
                abort(404, "The committed scan was not found.")
        else:
            selected = scans[0]["scan_id"] if scans else None
        if selected:
            rows, total, options = list_findings(connection, selected, filters=filters, limit=limit,
                                                 offset=(page - 1) * limit)
        else:
            rows, total, options = [], 0, {}
    return render_template("findings.html", risk_only=risk_only, scans=scans, selected=selected,
                           rows=rows, total=total, page=page, limit=limit, options=options,
                           filters=filters, statuses=tuple(Status), pagination={"scan": selected, **filters})


@web.get("/findings")
def findings():
    return findings_view(risk_only=False)


@web.get("/risks")
def risks():
    return findings_view(risk_only=True)


@web.get("/findings/<int:result_id>")
def finding_detail(result_id):
    with db() as connection:
        row = read_finding(connection, result_id)
    pdf = "cis-aws-foundations-v7.0.0.pdf"
    local_pdf = row["benchmark_version"] == "7.0.0" and (Path(current_app.static_folder) / pdf).is_file()
    return render_template("finding.html", row=row, benchmark_url=BENCHMARK_URL,
                           pdf=url_for("static", filename=pdf) if local_pdf else None)


def risk_page(row, **context):
    return render_template("risk.html", row=row, factors=REVIEW_FACTORS, ratings=tuple(Rating),
                           threat_types=tuple(ThreatType), **context)


@web.get("/risks/<int:result_id>")
def risk_detail(result_id):
    with db() as connection:
        return risk_page(read_finding(connection, result_id, risk_only=True))


def review_payload(form, control):
    def value(key, limit=3000):
        text = form.get(key, "").strip()
        if len(text) > limit:
            raise ValueError("Review text exceeds the allowed length.")
        return text

    reviewer = value("reviewer", 120)
    if not reviewer:
        raise ValueError("Enter the reviewer name.")
    review = {"reviewer": reviewer}
    scenario = {field: value(field) for field in ("threat_type", "threat_source", "threat_event",
                                                   "potential_consequences") if form.get(field, "").strip()}
    if scenario:
        review["scenario"] = scenario
    for field in ("evidence_gaps", "limitations", "existing_protections"):
        review[field] = [line.strip() for line in value(field).splitlines() if line.strip()]
    review["assumptions"] = [{"statement": line.strip(), "required_for_rating": required}
                             for field, required in (("assumptions", False), ("required_assumptions", True))
                             for line in value(field).splitlines() if line.strip()]
    for key, _, kind, _ in REVIEW_FACTORS:
        rating = value(key + "_rating", 20)
        justification = value(key + "_justification")
        evidence = []
        kinds = (kind, "effective_permissions") if key == "impact_magnitude" and control == "2.10" else (kind,)
        for item in kinds:
            source, observed = value(item + "_source", 300), value(item + "_observation")
            if bool(source) != bool(observed):
                raise ValueError("Provide both a source and an observation for each evidence entry.")
            if source:
                evidence.append({"kind": item, "source": source, "observation": observed})
        if rating or justification or evidence:
            review[key] = {"rating": rating or None, "justification": justification, "evidence": evidence}
    return review


@web.post("/risks/<int:result_id>/reviews")
def submit_review(result_id):
    with db() as connection:
        row = read_finding(connection, result_id, risk_only=True)
        try:
            revision = request.form.get("revision", "")
            if len(revision) > 10 or not revision.isascii() or not revision.isdecimal():
                raise ValueError("Reload the assessment before submitting.")
            review = review_payload(request.form, row["cis_control_id"])
            saved = append_risk_review(connection, result_id, int(revision), review)
        except ReviewConflict as exc:
            return risk_page(read_finding(connection, result_id, risk_only=True), error=str(exc)), 409
        except (ValueError, TypeError) as exc:
            return risk_page(row, error=str(exc), form=request.form), 400
    flash("Review saved." if saved else "That review already exists in the assessment history.", "success")
    return redirect(url_for(".risk_detail", result_id=result_id), code=303)


def history_view(*, reports):
    page = page_number()
    limit = current_app.config["PAGE_SIZE"]
    with db() as connection:
        scans, total = list_scans(connection, limit=limit, offset=(page - 1) * limit)
    return render_template("history.html", reports=reports,
                           scans=scans, total=total, page=page, limit=limit, pagination={})


@web.get("/scans")
def history():
    return history_view(reports=False)


@web.get("/reports")
def reports():
    return history_view(reports=True)


@web.get("/scans/<scan_id>")
def scan_detail(scan_id):
    with db() as connection:
        return render_template("scan_detail.html", report=read_scan(connection, scan_id))


def download(data, scan_id, extension, mime):
    response = Response(data, mimetype=mime)
    response.headers.set("Content-Disposition", "attachment", filename=f"cspm-{scan_id}.{extension}")
    return response


@web.get("/reports/<scan_id>/json")
def report_json(scan_id):
    with db() as connection:
        report = read_scan(connection, scan_id)
    return download(json.dumps(report, ensure_ascii=False, indent=2) + "\n", scan_id, "json", "application/json")


def spreadsheet_text(value):
    text = "" if value is None else str(value)
    if text.lstrip().startswith(tuple("=+-@＝＋－＠")) or text.startswith(("\t", "\r", "\n")):
        return "'" + text
    return text


@web.get("/reports/<scan_id>/csv")
def report_csv(scan_id):
    with db() as connection:
        report = read_scan(connection, scan_id)
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer, quoting=csv.QUOTE_ALL)
    columns = ("cis_control_id", "description", "service", "resource_id", "region", "status", "assessed_at")
    writer.writerow((*columns[:5], "cis_status", "assessed_at", "nist_status", "nist_final_risk"))
    for row in report["results"]:
        risk = row["risk_assessment"] or {}
        writer.writerow(spreadsheet_text(item) for item in
                        (*(row[key] for key in columns), risk.get("status"), risk.get("final_risk")))
    return download(buffer.getvalue(), scan_id, "csv", "text/csv")
