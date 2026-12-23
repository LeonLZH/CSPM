"""CloudTrail and AWS Config configuration evidence."""

from .core import AWS_ERRORS, EvidenceError, Observation, Status, decision, error_code, flag
from .storage import bucket_region

from botocore.exceptions import ClientError


def regional_trails(ctx, region):
    client = ctx.client("cloudtrail", region)
    return ctx.cached(("trails", region), lambda: client.describe_trails(
        includeShadowTrails=True).get("trailList", []))


def collect_trails(ctx):
    trails, errors = {}, []

    def fetch(context, region):
        try:
            return regional_trails(context, region), None
        except AWS_ERRORS as exc:
            return (), exc

    for region, (regional, fetch_error) in zip(ctx.regions, ctx.regional(fetch, ("cloudtrail",)), strict=True):
        if fetch_error is not None:
            errors.append((region, fetch_error))
            continue
        try:
            for trail in regional:
                arn = trail.get("TrailARN")
                if not arn or not trail.get("HomeRegion"):
                    raise EvidenceError("A discovered trail has no ARN or home Region.")
                if arn not in trails or region == trail["HomeRegion"]:
                    trails[arn] = trail
        except AWS_ERRORS as exc:
            errors.append((region, exc))
    return trails, errors


def assess_trails(ctx, rule):
    trails, errors = collect_trails(ctx)
    for region, exc in errors:
        ctx.error(rule, region, f"inventory:trails:{region}", exc)
    if not trails and not errors:
        for region in ctx.regions:
            ctx.empty(rule, region, "cloudtrail.describe_trails")
    if rule.cis_control_id == "4.4":
        buckets = {}
        for arn, trail in trails.items():
            if not trail.get("S3BucketName"):
                ctx.error(rule, trail["HomeRegion"], arn, EvidenceError("Trail S3 log bucket is missing."),
                          resource_type="cloudtrail-trail")
                continue
            buckets.setdefault(trail["S3BucketName"], []).append(arn)
        for bucket, arns in buckets.items():
            resource = f"arn:{ctx.partition}:s3:::{bucket}"
            try:
                region = bucket_region(ctx, bucket)
            except AWS_ERRORS as exc:
                ctx.error(rule, "global", resource, exc)
                continue
            ctx.run(rule, region, resource, log_bucket, ctx, region, bucket, arns)
        return
    check = validation if rule.cis_control_id == "4.2" else log_encryption
    for arn, trail in trails.items():
        ctx.run(rule, trail["HomeRegion"], arn, check, ctx, trail)


def validation(_ctx, trail):
    enabled = flag(trail, "LogFileValidationEnabled")
    return decision(enabled, "CloudTrail log-file validation is enabled.",
                    "CloudTrail log-file validation is disabled.",
                    {"operation": "cloudtrail.describe_trails", "trail_arn": trail["TrailARN"],
                     "LogFileValidationEnabled": enabled})


def log_encryption(ctx, trail):
    key = trail.get("KmsKeyId")
    evidence = {"operations": ["cloudtrail.describe_trails"], "kms_key_id": key}
    if not key:
        return Observation(Status.FAIL, "The trail has no configured SSE-KMS key.", evidence)
    arn_parts = key.split(":")
    if key.startswith("arn:"):
        if len(arn_parts) < 6 or arn_parts[2] != "kms" or not arn_parts[3]:
            raise EvidenceError("The trail returned an invalid KMS ARN.")
        region = arn_parts[3]
    else:
        if not trail.get("S3BucketName"):
            raise EvidenceError("The trail log bucket is required to resolve the KMS key Region.")
        region = bucket_region(ctx, trail["S3BucketName"])
        evidence["operations"].append("s3.get_bucket_location")
    client = ctx.client("kms", region)
    metadata = ctx.cached(("kms-key", region, key), client.describe_key, KeyId=key)["KeyMetadata"]
    manager = metadata.get("KeyManager")
    if manager not in ("CUSTOMER", "AWS"):
        raise EvidenceError("KeyManager is missing or invalid in the KMS response.")
    evidence["operations"].append("kms.describe_key")
    evidence.update({"key_manager": manager, "key_region": region, "key_state": metadata.get("KeyState")})
    return decision(manager == "CUSTOMER", "The trail is configured with customer-managed KMS encryption.",
                    "The trail's KMS key is AWS managed.", evidence)


def log_bucket(ctx, region, bucket, trails):
    response = ctx.client("s3", region).get_bucket_logging(Bucket=bucket)
    logging = response.get("LoggingEnabled", {})
    target = logging.get("TargetBucket")
    return decision(bool(target), "Server access logging is enabled and has a target bucket.",
                    "Server access logging is absent or has no target bucket.",
                    {"operations": ["cloudtrail.describe_trails", "s3.get_bucket_location", "s3.get_bucket_logging"],
                     "trail_arns": trails, "target_bucket": target, "target_prefix": logging.get("TargetPrefix")})


# AWS Config documents these Regions as ineligible for global IAM recording.
_NO_GLOBAL_IAM = frozenset({
    "ap-south-2", "ap-southeast-4", "ap-southeast-5", "ap-southeast-7", "ca-west-1",
    "eu-central-2", "eu-south-2", "il-central-1", "me-central-1", "mx-central-1",
})


def assess_config(ctx, rule):
    def assess_region(context, region):
        try:
            evidence = config_state(context.client("config", region), region)
        except AWS_ERRORS as exc:
            context.error(rule, region, region, exc)
            return None
        if not evidence["healthy_all_supported"]:
            context.record(rule, region, region, Observation(Status.FAIL,
                       "A running, successful Config recorder covering all supported resources was not found.", evidence))
        elif not any(channel.get("s3BucketName") for channel in evidence["delivery_channels"]):
            context.record(rule, region, region, Observation(Status.FAIL,
                       "No AWS Config delivery channel with an S3 destination was found.", evidence))
        else:
            context.manual(rule, region, region, "Recorder coverage is present. Confirm the intended delivery destinations.",
                       evidence)
        return evidence

    # IAM global resources are an account-wide obligation, distinct from recorder health.
    states = ctx.regional(assess_region, ("config",))
    errors = any(state is None for state in states)
    candidates = [region for region, state in zip(ctx.regions, states, strict=True)
                  if state is not None and state["healthy_global_iam"]]
    evidence = {"regional_scope_scanned": list(ctx.regions), "global_iam_recorder_regions": candidates}
    if candidates:
        result = Observation(Status.PASS, "A healthy recorder is configured to include global IAM resources.", evidence)
    elif not errors and ctx.enabled_regions is not None and set(ctx.enabled_regions) <= set(ctx.regions):
        result = Observation(Status.FAIL, "No healthy recorder is configured to include global IAM resources.", evidence)
    else:
        result = Observation(Status.MANUAL_REVIEW, "Account-wide global IAM recording could not be verified.", evidence)
    ctx.record(rule, "global", f"{ctx.account_id}:global-iam-recording", result, resource_type="account")


def config_state(client, region):
    recorders = client.describe_configuration_recorders().get("ConfigurationRecorders", [])
    # Service-linked recorders have a narrower service principal scope.
    recorders = [item for item in recorders if not item.get("servicePrincipal")]
    evidence = {"operations": ["config.describe_configuration_recorders"], "recorders": [],
                "healthy_all_supported": False, "healthy_global_iam": False}
    if not recorders:
        return evidence
    statuses = client.describe_configuration_recorder_status().get("ConfigurationRecordersStatus", [])
    channels = client.describe_delivery_channels().get("DeliveryChannels", [])
    evidence["operations"] += ["config.describe_configuration_recorder_status", "config.describe_delivery_channels"]
    evidence["delivery_channels"] = [{k: c.get(k) for k in ("name", "s3BucketName", "snsTopicARN")}
                                     for c in channels]
    by_name = {status["name"]: status for status in statuses}
    for recorder in recorders:
        group = recorder.get("recordingGroup") or {}
        status = by_name.get(recorder["name"], {})
        all_supported = group.get("allSupported") is True
        strategy = (group.get("recordingStrategy") or {}).get("useOnly")
        all_supported = all_supported and strategy in (None, "ALL_SUPPORTED_RESOURCE_TYPES")
        healthy = all_supported and status.get("recording") is True and status.get("lastStatus") == "SUCCESS"
        global_iam = healthy and region not in _NO_GLOBAL_IAM and group.get("includeGlobalResourceTypes") is True
        evidence["healthy_all_supported"] |= healthy
        evidence["healthy_global_iam"] |= global_iam
        evidence["recorders"].append({
            "name": recorder["name"], "all_supported": all_supported, "recording_strategy": strategy,
            "include_global_iam": group.get("includeGlobalResourceTypes"),
            "recording": status.get("recording"), "last_status": status.get("lastStatus"),
        })
    return evidence


def assess_securityhub(ctx, region):
    client = ctx.client("securityhub", region)
    try:
        response = client.describe_hub()
    except ClientError as exc:
        # InvalidAccessException can also signal lack of permission.
        message = exc.response.get("Error", {}).get("Message", "")
        if error_code(exc) == "InvalidAccessException" and "not subscribed to aws security hub" in message.casefold():
            return Observation(Status.FAIL, "The account is not subscribed to Security Hub CSPM in this Region.",
                               {"operation": "securityhub.describe_hub", "subscribed": False})
        raise
    if not response.get("SubscribedAt"):
        raise EvidenceError("Security Hub returned no subscription timestamp.")
    return Observation(Status.PASS, "Security Hub CSPM is enabled in this Region.",
                       {"operation": "securityhub.describe_hub", "subscribed_at": response["SubscribedAt"],
                        "hub_arn": response.get("HubArn")})
