"""Read-only monitoring and request access logging evidence."""

import re

from .core import AWS_ERRORS, EvidenceError, Observation, Status, paginate
from .logging_checks import collect_trails


_FILTERS = {
    "5.1": (
        '{ ($.errorCode ="*UnauthorizedOperation") || ($.errorCode ="AccessDenied*") '
        '&& ($.sourceIPAddress!="delivery.logs.amazonaws.com") && ($.eventName!="HeadBucket") }',
    ),
    "5.2": (
        '{ ($.eventName = "ConsoleLogin") && ($.additionalEventData.MFAUsed != "Yes") }',
        '{ ($.eventName = "ConsoleLogin") && ($.additionalEventData.MFAUsed != "Yes") '
        '&& ($.userIdentity.type = "IAMUser") && ($.responseElements.ConsoleLogin = "Success") }',
    ),
    "5.6": (
        '{ ($.eventName = ConsoleLogin) && ($.errorMessage = "Failed authentication") }',
    ),
    "5.7": (
        '{ ($.eventSource = kms.amazonaws.com) && (($.eventName = DisableKey) || '
        '($.eventName = ScheduleKeyDeletion)) }',
    ),
    "5.8": (
        '{ ($.eventSource = s3.amazonaws.com) && (($.eventName = PutBucketAcl) || '
        '($.eventName = PutBucketPolicy) || ($.eventName = PutBucketCors) || '
        '($.eventName = PutBucketLifecycle) || ($.eventName = PutBucketReplication) || '
        '($.eventName = DeleteBucketPolicy) || ($.eventName = DeleteBucketCors) || '
        '($.eventName = DeleteBucketLifecycle) || ($.eventName = DeleteBucketReplication)) }',
    ),
    "5.10": (
        '{ ($.eventName = AuthorizeSecurityGroupIngress) || ($.eventName = AuthorizeSecurityGroupEgress) || '
        '($.eventName = RevokeSecurityGroupIngress) || ($.eventName = RevokeSecurityGroupEgress) || '
        '($.eventName = CreateSecurityGroup) || ($.eventName = DeleteSecurityGroup) || '
        '($.eventName = ModifySecurityGroupRules) }',
    ),
}


# Ignore presentation differences while preserving operands, grouping and case.
_TOKENS = re.compile(r'"(?:[^"\\]|\\.)*"|&&|\|\||!=|[{}()=]|[^\s&|!={}()"]+')


def filter_tokens(pattern):
    tokens = []
    end = 0
    for match in _TOKENS.finditer(pattern):
        if pattern[end:match.start()].strip():
            return ()
        token = match.group()
        tokens.append(token[1:-1] if token.startswith('"') else token)
        end = match.end()
    return tuple(tokens) if not pattern[end:].strip() else ()


def assess_alert(ctx, rule):
    code = rule.cis_control_id
    trails, errors = collect_trails(ctx)
    evidence = {"regional_scope_scanned": list(ctx.regions), "trails_checked": [],
                "operations": ["cloudtrail.describe_trails", "cloudtrail.get_trail_status",
                               "cloudtrail.get_event_selectors", "logs.describe_metric_filters",
                               "cloudwatch.describe_alarms", "sns.list_subscriptions_by_topic"]}
    candidates = {filter_tokens(pattern) for pattern in _FILTERS[code]}
    alternate_selectors = False
    for arn, trail in trails.items():
        if trail.get("IsMultiRegionTrail") is not True or not trail.get("CloudWatchLogsLogGroupArn"):
            continue
        try:
            result, uncertain, trail_evidence = alert_for_trail(ctx, arn, trail, candidates)
        except AWS_ERRORS as exc:
            errors.append((trail["HomeRegion"], exc))
            continue
        evidence["trails_checked"].append(trail_evidence)
        alternate_selectors |= uncertain
        if result:
            ctx.record(rule, "global", ctx.account_id, Observation(
                Status.PASS, "An active multi-Region trail, benchmark filter, alarm and SNS subscription were verified.", evidence))
            return

    if errors:
        for region, exc in errors:
            ctx.error(rule, region, f"monitoring-evidence:{ctx.account_id}:{region}", exc)
        return
    all_regions = ctx.enabled_regions is not None and set(ctx.enabled_regions) <= set(ctx.regions)
    if ctx.cloudwatch_only and all_regions and not alternate_selectors:
        ctx.record(rule, "global", ctx.account_id, Observation(
            Status.FAIL, "The required CloudWatch monitoring chain was not found in the enabled Regions.", evidence))
        return
    ctx.manual(rule, "global", ctx.account_id,
               "The CloudWatch chain was not verified. Review regional coverage, custom selectors or SIEM evidence.", evidence)


def alert_for_trail(ctx, arn, trail, patterns):
    home = trail["HomeRegion"]
    client = ctx.client("cloudtrail", home)
    status = ctx.cached(("trail-status", arn), client.get_trail_status, Name=arn)
    evidence = {"trail_arn": arn, "logging": status.get("IsLogging"), "matches": []}
    if status.get("IsLogging") is not True:
        return False, False, evidence
    selectors = ctx.cached(("trail-selectors", arn), client.get_event_selectors, TrailName=arn)
    basic = any(s.get("IncludeManagementEvents") is True and s.get("ReadWriteType") == "All"
                and not s.get("ExcludeManagementEventSources") for s in selectors.get("EventSelectors", ()))
    advanced = selectors.get("AdvancedEventSelectors", ())
    unrestricted = any(s.get("FieldSelectors") == [{"Field": "eventCategory", "Equals": ["Management"]}]
                       for s in advanced)
    evidence["all_management_events"] = basic or unrestricted
    if not evidence["all_management_events"]:
        return False, bool(advanced), evidence
    log_arn = trail["CloudWatchLogsLogGroupArn"]
    parts = log_arn.split(":", 5)
    if len(parts) != 6 or parts[2] != "logs" or not parts[5].startswith("log-group:"):
        raise EvidenceError("CloudTrail returned an invalid CloudWatch log group ARN.")
    region, log_group = parts[3], parts[5].removeprefix("log-group:").removesuffix(":*")
    evidence["log_group_arn"] = log_arn
    logs = ctx.client("logs", region)
    filters = ctx.cached(("metric-filters", log_arn), lambda: list(
        paginate(logs, "describe_metric_filters", "metricFilters", logGroupName=log_group)))
    matched_filter = [row for row in filters if filter_tokens(row.get("filterPattern", "")) in patterns]
    if not matched_filter:
        return False, False, evidence
    cloudwatch = ctx.client("cloudwatch", region)
    alarms = ctx.cached(("metric-alarms", region), lambda: list(
        paginate(cloudwatch, "describe_alarms", "MetricAlarms", AlarmTypes=["MetricAlarm"])))
    uncertain = False
    for metric_filter in matched_filter:
        for metric in metric_filter.get("metricTransformations", ()):
            for alarm in alarms:
                if alarm.get("Metrics"):
                    uncertain = True
                    continue
                value = alarm.get("MetricName"), alarm.get("Namespace")
                required = metric.get("metricName"), metric.get("metricNamespace")
                if not all(required) or value != required or alarm.get("ActionsEnabled") is not True:
                    continue
                if metric.get("dimensions") or alarm.get("Dimensions"):
                    uncertain = True
                    continue
                for arn in alarm.get("AlarmActions", ()):
                    pieces = arn.split(":", 5)
                    if len(pieces) != 6 or pieces[2] != "sns":
                        continue
                    sns = ctx.client("sns", pieces[3])
                    subscriptions = ctx.cached(("sns-topic-subscriptions", arn), lambda: list(
                        paginate(sns, "list_subscriptions_by_topic", "Subscriptions", TopicArn=arn)))
                    active = sum(str(item.get("SubscriptionArn", "")).startswith(f"{arn}:")
                                 for item in subscriptions)
                    evidence["matches"].append({
                        "filter_name": metric_filter.get("filterName"), "metric_name": required[0],
                        "metric_namespace": required[1], "alarm_name": alarm.get("AlarmName"),
                        "sns_topic": arn, "confirmed_subscriptions": active,
                    })
                    if active:
                        return True, False, evidence
    return False, uncertain, evidence


def assess_frontends(ctx, rule):
    def assess_inventory(ctx, region, inventory):
        try:
            inventory(ctx, rule, region)
        except AWS_ERRORS as exc:
            ctx.error(rule, region, f"inventory:web-front-ends:{region}", exc)

    assess_inventory(ctx, "global", cloudfront_inventory)
    ctx.regional(lambda context, region: assess_inventory(context, region, regional_frontends),
                 ("elbv2", "apigateway", "apigatewayv2"))


def cloudfront_inventory(ctx, rule, region):
    front = ctx.client("cloudfront")
    found = False
    for page in front.get_paginator("list_distributions").paginate():
        listing = page["DistributionList"]
        items = listing.get("Items", [])
        if not items and listing.get("Quantity") != 0:
            raise EvidenceError("CloudFront returned an incomplete distribution inventory.")
        for distribution in items:
            found = True
            ctx.run(rule, region, distribution["ARN"], cloudfront_logging, ctx, front, distribution,
                    resource_type="cloudfront-distribution")
    if not found:
        ctx.empty(rule, region, "cloudfront.list_distributions")


def cloudfront_logging(ctx, client, distribution):
    config = client.get_distribution_config(Id=distribution["Id"])["DistributionConfig"]
    legacy = config.get("Logging", {})
    evidence = {"operations": ["cloudfront.get_distribution_config"],
                "legacy_logging_enabled": legacy.get("Enabled"), "legacy_bucket": legacy.get("Bucket")}
    if ctx.partition == "aws" and not (legacy.get("Enabled") is True and legacy.get("Bucket")):
        sources = list(paginate(ctx.client("logs", "us-east-1"), "describe_delivery_sources",
                                "deliverySources", resourceArns=[distribution["ARN"]]))
        evidence["operations"].append("logs.describe_delivery_sources")
        names = [source["name"] for source in sources if source.get("logType") == "ACCESS_LOGS"]
        evidence["standard_logging_deliveries"] = []
        if names:
            evidence["operations"].append("logs.describe_deliveries")
            delivery_client = ctx.client("logs", "us-east-1")
            for delivery in paginate(delivery_client, "describe_deliveries", "deliveries", deliverySourceNames=names):
                evidence["standard_logging_deliveries"].append({
                    "destination_type": delivery.get("deliveryDestinationType"),
                    "destination_arn": delivery.get("deliveryDestinationArn"),
                })
    if evidence.get("standard_logging_deliveries"):
        reason = "CloudFront standard logging delivery is configured. Verify delivery, destination protection and request-field coverage."
    elif legacy.get("Enabled") is True and legacy.get("Bucket"):
        reason = "CloudFront legacy logging is configured. Verify delivery, destination protection and request-field coverage."
    else:
        reason = "No standard logging delivery was confirmed. Verify alternative logging and request-field coverage."
    return Observation(Status.MANUAL_REVIEW, reason, evidence)


def regional_frontends(ctx, rule, region):
    for operation in (elb_inventory, rest_api_inventory, http_api_inventory):
        try:
            operation(ctx, rule, region)
        except AWS_ERRORS as exc:
            ctx.error(rule, region, f"inventory:{operation.__name__}:{region}", exc)


def elb_inventory(ctx, rule, region):
    client = ctx.client("elbv2", region)
    found = False
    for item in paginate(client, "describe_load_balancers", "LoadBalancers"):
        if item.get("Type") not in ("application", "network"):
            continue
        found = True
        ctx.run(rule, region, item["LoadBalancerArn"], elb_logging, client, item,
                resource_type=f"{item['Type']}-load-balancer")
    if not found:
        ctx.empty(rule, region, "elbv2.describe_load_balancers", resource=f"inventory:load-balancers:{region}")


def elb_logging(client, resource):
    arn = resource["LoadBalancerArn"]
    attributes = client.describe_load_balancer_attributes(LoadBalancerArn=arn).get("Attributes", ())
    settings = {item["Key"]: item["Value"] for item in attributes if item["Key"].startswith("access_logs.s3.")}
    evidence = {"operation": "elbv2.describe_load_balancer_attributes", "access_log_settings": settings,
                "load_balancer_type": resource["Type"], "scheme": resource.get("Scheme")}
    if resource["Type"] == "application" and settings.get("access_logs.s3.enabled") == "false":
        return Observation(Status.FAIL, "The Application Load Balancer has access logging disabled.", evidence)
    return Observation(Status.MANUAL_REVIEW, "Verify applicable listener coverage, logging delivery and destination protection.", evidence)


def rest_api_inventory(ctx, rule, region):
    client = ctx.client("apigateway", region)
    found = False
    for api in paginate(client, "get_rest_apis", "items"):
        endpoint_types = set(api.get("endpointConfiguration", {}).get("types", ()))
        if endpoint_types == {"PRIVATE"}:
            continue
        found = True
        api_id = api["id"]
        try:
            stages = client.get_stages(restApiId=api_id).get("item", ())
        except AWS_ERRORS as exc:
            ctx.error(rule, region, api_id, exc, resource_type="api-gateway-rest-api")
            continue
        if not stages:
            record_unstaged_api(ctx, rule, region, api_id, "REST", "apigateway.get_stages")
        for stage in stages:
            record_stage(ctx, rule, region, api_id, stage.get("stageName"), stage.get("accessLogSettings"),
                         "apigateway.get_stages",
                         bool(endpoint_types & {"EDGE", "REGIONAL"}) and api.get("disableExecuteApiEndpoint") is False)
    if not found:
        ctx.empty(rule, region, "apigateway.get_rest_apis", resource=f"inventory:rest-apis:{region}")


def http_api_inventory(ctx, rule, region):
    client = ctx.client("apigatewayv2", region)
    found = False
    for api in paginate(client, "get_apis", "Items"):
        if api.get("ProtocolType") != "HTTP":
            continue
        found = True
        api_id = api["ApiId"]
        try:
            stages = list(paginate(client, "get_stages", "Items", ApiId=api_id))
        except AWS_ERRORS as exc:
            ctx.error(rule, region, api_id, exc, resource_type="api-gateway-http-api")
            continue
        if not stages:
            record_unstaged_api(ctx, rule, region, api_id, "HTTP", "apigatewayv2.get_stages")
        for stage in stages:
            record_stage(ctx, rule, region, api_id, stage.get("StageName"), stage.get("AccessLogSettings"),
                         "apigatewayv2.get_stages", api.get("DisableExecuteApiEndpoint") is False)
    if not found:
        ctx.empty(rule, region, "apigatewayv2.get_apis", resource=f"inventory:http-apis:{region}")


def record_unstaged_api(ctx, rule, region, api_id, protocol, operation):
    ctx.record(rule, region, f"{protocol.lower()}-api:{api_id}", Observation(
        Status.NOT_APPLICABLE, f"The {protocol} API exists but has no stages to assess for access logging.",
        {"operation": operation, "stage_count": 0},
    ), resource_type=f"api-gateway-{protocol.lower()}-api")


def record_stage(ctx, rule, region, api_id, stage, settings, operation, public_default_endpoint):
    resource = f"{operation.split('.')[0]}:{api_id}/{stage}"
    evidence = {"operation": operation, "access_log_settings": settings,
                "public_default_endpoint_verified": public_default_endpoint}
    if settings:
        result = Observation(Status.MANUAL_REVIEW, "Confirm the API logging destination and required request fields.", evidence)
    elif public_default_endpoint:
        result = Observation(Status.FAIL, "A public API stage has no access-log configuration.", evidence)
    else:
        result = Observation(Status.MANUAL_REVIEW, "Access logging is absent. Confirm that the API stage has a public endpoint.", evidence)
    ctx.record(rule, region, resource, result, resource_type="api-gateway-stage")
