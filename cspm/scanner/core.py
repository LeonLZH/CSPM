"""Common result types, evidence collection, and AWS error handling."""

import logging
from collections import defaultdict
from contextlib import nullcontext
from copy import copy
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from threading import Lock
from time import perf_counter

from botocore.exceptions import BotoCoreError, ClientError

from cspm.risk.integration import assess_failed_control
from cspm.rules.registry import BENCHMARK_NAME, BENCHMARK_VERSION, Rule


class Status(StrEnum):
    PASS = "PASS"
    FAIL = "FAIL"
    ERROR = "ERROR"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    MANUAL_REVIEW = "MANUAL_REVIEW"


@dataclass(frozen=True)
class Observation:
    status: Status
    reason: str
    evidence: dict = field(default_factory=dict)


@dataclass(frozen=True)
class Assessment:
    scan_id: str
    account_id: str
    region: str
    rule_id: str
    cis_control_id: str
    benchmark_version: str
    service: str
    resource_id: str
    resource_type: str
    status: Status
    description: str
    evidence: dict
    reason: str
    assessed_at: datetime
    limitation: str | None
    remediation: dict | None
    risk_assessment: dict | None = None


class EvidenceError(ValueError):
    """A required field is absent or unexpected in a successful response."""


AWS_ERRORS = (ClientError, BotoCoreError, EvidenceError, KeyError)


def paginate(client, operation, key, *, required=False, **kwargs):
    """Stream a named result collection, using the SDK paginator when available."""
    if client.can_paginate(operation):
        pages = client.get_paginator(operation).paginate(**kwargs)
    else:
        pages = (getattr(client, operation)(**kwargs),)
    for page in pages:
        if required and not isinstance(page.get(key), list):
            raise EvidenceError(f"{operation} did not return a valid {key} collection.")
        yield from page.get(key, ())


def read_optional(operation, absent_code, **kwargs):
    try:
        return operation(**kwargs)
    except ClientError as exc:
        if error_code(exc) == absent_code:
            return None
        raise


def error_code(exc):
    return exc.response.get("Error", {}).get("Code")


def error_details(exc):
    if isinstance(exc, ClientError):
        return {"operation": exc.operation_name, "error_code": error_code(exc)}
    if isinstance(exc, EvidenceError):
        return {"error": str(exc)}
    if isinstance(exc, KeyError):
        return {"error_type": "MissingRequiredField", "field": str(exc.args[0]) if exc.args else None}
    return {"error_type": type(exc).__name__}


def decision(passed, success, failure, evidence):
    if type(passed) is not bool:
        raise EvidenceError("The required decision input was not a boolean.")
    return Observation(Status.PASS if passed else Status.FAIL,
                       success if passed else failure, evidence)


def flag(document, key):
    value = document.get(key)
    if type(value) is not bool:
        raise EvidenceError(f"Required boolean {key} is missing or invalid.")
    return value


def utcnow():
    return datetime.now(timezone.utc)


def create_client(session, service, region, performance):
    if performance is None:
        return session.client(service, region_name=region)
    start = perf_counter()
    client = session.client(service, region_name=region)
    performance.add("client_setup_seconds", perf_counter() - start)
    performance.attach(client, service, region)
    return client


class ScanContext:
    def __init__(self, session, account_id, partition, scan_id, anchor_region,
                 regions, enabled_regions, started_at, cloudwatch_only, *, executor=None,
                 performance=None):
        self.session = session
        self.account_id = account_id
        self.partition = partition
        self.scan_id = scan_id
        self.anchor_region = anchor_region
        self.regions = regions
        self.enabled_regions = enabled_regions
        self.started_at = started_at
        self.cloudwatch_only = cloudwatch_only
        self.results = []
        self.clients = {}
        self.cache = {}
        self.executor = executor
        self.performance = performance
        self._cache_lock = Lock()
        self._key_locks = defaultdict(Lock)
        self._prepared_clients = None
        self._control = None

    def client(self, service, region=None):
        key = (service, region or self.anchor_region)
        if self._prepared_clients is not None:
            client = self._prepared_clients[key]
            if isinstance(client, Exception):
                raise client
            return client
        if key not in self.clients:
            self.clients[key] = create_client(self.session, *key, self.performance)
        return self.clients[key]

    def cached(self, key, load, *args, **kwargs):
        with self._cache_lock:
            lock = self._key_locks[key]
        with lock:
            hit = key in self.cache
            if self.performance is not None:
                self.performance.add("cache_hits" if hit else "cache_loads")
            if hit:
                return self.cache[key]
            self.cache[key] = load(*args, **kwargs)
            return self.cache[key]

    def assess(self, rule, operation):
        self._control = rule.cis_control_id
        timer = self.performance.measure(self._control) if self.performance else nullcontext()
        with timer:
            operation(self, rule)

    def regional(self, operation, services, *, global_services=()):
        """Run a Regional step and merge buffered results in scan order."""
        def run(context, region):
            timer = self.performance.measure(self._control, region) if self.performance else nullcontext()
            with timer:
                return operation(context, region)

        if self.executor is None or len(self.regions) < 2:
            return [run(self, region) for region in self.regions]

        prepared = {}
        for service, region in (
            *((service, self.anchor_region) for service in global_services),
            *((service, region) for region in self.regions for service in services),
        ):
            if (service, region) in prepared:
                continue
            try:
                prepared[service, region] = self.client(service, region)
            except AWS_ERRORS as exc:
                # Keep the failure deferred until the check actually needs this client.
                prepared[service, region] = exc

        def worker(region):
            context = copy(self)
            context._prepared_clients = prepared
            context.results = []
            return run(context, region), context.results

        values = []
        for value, results in self.executor.map(worker, self.regions):
            values.append(value)
            self.results.extend(results)
        return values

    def record(self, rule: Rule, region, resource, observation, *, resource_type=None):
        remediation = None
        risk_assessment = None
        if observation.status is Status.FAIL:
            risk_assessment = assess_failed_control(rule.cis_control_id, observation.reason, observation.evidence)
            remediation = {
                "quick_remediation": rule.quick_remediation,
                "benchmark_name": BENCHMARK_NAME,
                "benchmark_version": BENCHMARK_VERSION,
                "cis_control_id": rule.cis_control_id,
                "official_reference": rule.official_reference,
                "directions": "See the matching Remediation section in version 7.0.0.",
            }
        self.results.append(Assessment(
            scan_id=self.scan_id,
            account_id=self.account_id,
            region=region,
            rule_id=rule.rule_id,
            cis_control_id=rule.cis_control_id,
            benchmark_version=BENCHMARK_VERSION,
            service=rule.service,
            resource_id=resource,
            resource_type=resource_type or rule.resource_type,
            status=observation.status,
            description=rule.title,
            evidence=observation.evidence,
            reason=observation.reason,
            assessed_at=utcnow(),
            limitation=observation.reason if observation.status in
            (Status.MANUAL_REVIEW, Status.ERROR) else None,
            remediation=remediation,
            risk_assessment=risk_assessment,
        ))

    def run(self, rule, region, resource, operation, *args, resource_type=None):
        try:
            observation = operation(*args)
        except AWS_ERRORS as exc:
            self.error(rule, region, resource, exc, resource_type=resource_type)
        else:
            self.record(rule, region, resource, observation, resource_type=resource_type)

    def error(self, rule, region, resource, exc, *, resource_type=None):
        details = error_details(exc)
        logging.getLogger(__name__).warning("%s %s assessment error: %s", rule.rule_id, region, details)
        self.record(rule, region, resource, Observation(
            Status.ERROR, "Required AWS evidence could not be collected.", details
        ), resource_type=resource_type)

    def empty(self, rule, region, operation, *, resource=None, resource_type=None):
        self.record(rule, region, resource or f"inventory:{region}", Observation(
            Status.NOT_APPLICABLE, "Successful discovery found no applicable resources.",
            {"operation": operation, "resource_count": 0},
        ), resource_type=resource_type)

    def manual(self, rule, region, resource, reason=None, evidence=None, *, resource_type=None):
        self.record(rule, region, resource, Observation(
            Status.MANUAL_REVIEW, reason or rule.manual_review_conditions, evidence or {},
        ), resource_type=resource_type)
