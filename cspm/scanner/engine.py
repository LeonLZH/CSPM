"""Orchestrate a versioned CIS AWS scan and record its observed scope."""

import logging
import re
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from dataclasses import dataclass
from datetime import datetime
from uuid import uuid4

from cspm.rules.registry import BENCHMARK_VERSION, REGISTRY, Feasibility

from .core import AWS_ERRORS, Assessment, EvidenceError, ScanContext, Status, create_client, error_details, utcnow
from .iam import assess_iam
from .logging_checks import assess_config, assess_securityhub, assess_trails
from .monitoring import assess_alert, assess_frontends
from .organization import assess_organization
from .resource_policies import assess_resource_policies
from .storage import assess_buckets, assess_storage


DEFAULT_REGION = "ap-southeast-1"
DEFAULT_REGIONAL_WORKERS = 17
MAX_REGIONAL_WORKERS = 17
_LOG = logging.getLogger(__name__)


class ScanError(RuntimeError):
    """The scanner cannot safely establish the requested scan scope."""


@dataclass(frozen=True)
class ScanReport:
    scan_id: str
    account_id: str
    benchmark_version: str
    started_at: datetime
    finished_at: datetime
    regional_scope: tuple[str, ...]
    enabled_regions: tuple[str, ...] | None
    unscanned_enabled_regions: tuple[str, ...] | None
    region_discovery_error: dict | None
    selected_rules: tuple[str, ...]
    counts: dict[str, int]
    results: tuple[Assessment, ...]


def scan(session, *, regions=None, all_regions=False, controls=None, cloudwatch_only=False,
         regional_workers=DEFAULT_REGIONAL_WORKERS, performance=None, expected_account=None,
         on_control_complete=None):
    """Run the selected v7.0.0 controls using an injected Boto3 session."""
    if type(regional_workers) is not int or not 1 <= regional_workers <= MAX_REGIONAL_WORKERS:
        raise ScanError(f"Regional workers must be between 1 and {MAX_REGIONAL_WORKERS}.")
    requested = (DEFAULT_REGION,) if regions is None else tuple(dict.fromkeys(regions))
    if not requested or any(not isinstance(name, str) or not name.strip() for name in requested):
        raise ScanError("At least one non-blank Region is required.")
    requested_controls = tuple(REGISTRY if controls is None else dict.fromkeys(controls))
    invalid = set(requested_controls) - REGISTRY.keys()
    if invalid or not requested_controls:
        raise ScanError(f"Select at least one valid v7.0.0 control ID. Unknown IDs: {', '.join(sorted(invalid))}.")
    started = utcnow()
    anchor = requested[0]
    account, arn = verify_identity(session, anchor, performance)
    if expected_account is not None and account != expected_account:
        raise ScanError("The configured AWS account changed after verification.")
    partition = arn.split(":")[1]

    enabled, discovery_error = discover_regions(session, anchor, performance)
    if enabled is not None:
        unavailable = set(requested) - set(enabled)
        if unavailable:
            raise ScanError(f"Requested Regions are absent from the enabled inventory: {', '.join(sorted(unavailable))}.")
    if all_regions and enabled is None:
        raise ScanError(f"All-Regions scan requires successful Region discovery: {discovery_error}.")
    if discovery_error is not None:
        _LOG.warning("Enabled Region coverage could not be determined: %s", discovery_error)
    scope = enabled if all_regions else requested
    omitted = tuple(region for region in enabled if region not in scope) if enabled is not None else None
    workers = min(regional_workers, len(scope))
    executor_context = ThreadPoolExecutor(max_workers=workers) if workers > 1 else nullcontext()
    with executor_context as executor:
        ctx = ScanContext(session, account, partition, str(uuid4()), anchor, scope, enabled, started,
                          cloudwatch_only, executor=executor, performance=performance)
        _LOG.info("Starting CIS v%s scan %s in %s.", BENCHMARK_VERSION, ctx.scan_id, ", ".join(scope))
        for completed, control in enumerate(requested_controls, start=1):
            ctx.assess(REGISTRY[control], assess_rule)
            if on_control_complete is not None:
                on_control_complete(control, completed, len(requested_controls))
    counts = dict.fromkeys(Status, 0)
    for result in ctx.results:
        counts[result.status] += 1
    return ScanReport(ctx.scan_id, account, BENCHMARK_VERSION, started, utcnow(), scope, enabled, omitted,
                      discovery_error, requested_controls, counts, tuple(ctx.results))


def verify_identity(session, anchor, performance=None):
    try:
        identity = create_client(session, "sts", anchor, performance).get_caller_identity()
    except AWS_ERRORS as exc:
        raise ScanError(f"AWS identity validation failed: {error_details(exc)}") from exc
    account, arn = identity.get("Account"), identity.get("Arn", "")
    if (not isinstance(account, str) or not re.fullmatch(r"[0-9]{12}", account)
            or not isinstance(arn, str) or not arn.startswith("arn:")):
        raise ScanError("AWS STS returned invalid identity data.")
    return account, arn


def discover_regions(session, anchor, performance=None):
    try:
        response = create_client(session, "ec2", anchor, performance).describe_regions(AllRegions=False)
        enabled = tuple(sorted({region["RegionName"] for region in response.get("Regions", ())}))
        if not enabled:
            raise EvidenceError("EC2 returned no enabled Regions.")
    except AWS_ERRORS as exc:
        return None, error_details(exc)
    return enabled, None


def assess_rule(ctx, rule):
    control = rule.cis_control_id
    if rule.feasibility is Feasibility.MANUAL:
        ctx.manual(rule, "global", ctx.account_id, resource_type="account")
        return
    if control in ("3.2.1", "3.2.2", "3.2.3", "3.3.1"):
        def assess_region(context, region):
            try:
                assess_storage(context, rule, region)
            except AWS_ERRORS as exc:
                context.error(rule, region, f"inventory:{rule.service}:{region}", exc)
        services = ("rds", "ec2") if control == "3.2.3" else (rule.service,)
        ctx.regional(assess_region, services)
        return
    if control == "5.16":
        ctx.regional(lambda context, region: context.run(
            rule, region, region, assess_securityhub, context, region), ("securityhub",))
        return
    try:
        if control in ("2.1.1", "2.1.5", "2.1.6", "2.3"):
            assess_organization(ctx, rule)
        elif control == "2.21":
            assess_resource_policies(ctx, rule)
        elif control in ("3.1.1", "3.1.2", "3.1.4"):
            assess_buckets(ctx, rule)
        elif control.startswith("2."):
            assess_iam(ctx, rule)
        elif control in ("4.2", "4.4", "4.5"):
            assess_trails(ctx, rule)
        elif control == "4.3":
            assess_config(ctx, rule)
        elif control == "4.10":
            assess_frontends(ctx, rule)
        else:
            assess_alert(ctx, rule)
    except AWS_ERRORS as exc:
        ctx.error(rule, "global", f"inventory:{rule.service}", exc)
