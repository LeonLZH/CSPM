"""Opt-in scan timing and Botocore request counters without request payloads."""

from collections import defaultdict
from contextlib import contextmanager
from threading import Lock
from time import perf_counter

from botocore import xform_name


def _api_counts():
    return dict(logical_calls=0, http_attempts=0, retries=0, throttles=0, sdk_latency_seconds=0.0)


class Performance:
    def __init__(self):
        self._lock = Lock()
        self._apis = defaultdict(_api_counts)
        self._controls = defaultdict(float)
        self._regional = defaultdict(float)
        self.cache_hits = 0
        self.cache_loads = 0
        self.client_setup_seconds = 0.0

    def add(self, name, value=1):
        with self._lock:
            setattr(self, name, getattr(self, name) + value)

    @contextmanager
    def measure(self, control, region=None):
        start = perf_counter()
        try:
            yield
        finally:
            with self._lock:
                if region is None:
                    self._controls[control] += perf_counter() - start
                else:
                    self._regional[control, region] += perf_counter() - start

    def attach(self, client, service, region):
        def increment(operation, field, value=1):
            with self._lock:
                self._apis[service, region, xform_name(operation)][field] += value

        def begin(model, context, **_):
            context["cspm_perf"] = (model.name, perf_counter())
            increment(model.name, "logical_calls")

        def send(event_name, **_):
            increment(event_name.rsplit(".", 1)[-1], "http_attempts")

        def attempt(operation, attempts, response, **_):
            if attempts > 1:
                increment(operation.name, "retries")
            if response is not None:
                http, parsed = response
                code = str((parsed or {}).get("Error", {}).get("Code", "")).casefold()
                if http.status_code == 429 or "throttl" in code or code in {
                    "slowdown", "requestlimitexceeded", "toomanyrequestsexception",
                    "limitexceededexception", "provisionedthroughputexceededexception",
                    "bandwidthlimitexceeded", "priorrequestnotcomplete", "transactioninprogressexception",
                }:
                    increment(operation.name, "throttles")

        def finish(context, **_):
            if "cspm_perf" in context:
                operation, start = context.pop("cspm_perf")
                increment(operation, "sdk_latency_seconds", perf_counter() - start)

        for event, handler in (
            ("provide-client-params", begin), ("before-send", send), ("needs-retry", attempt),
            ("after-call", finish), ("after-call-error", finish),
        ):
            client.meta.events.register(f"{event}.*.*", handler)

    def report(self, scan, workers):
        apis = [dict(service=service, region=region, operation=operation, **counts)
                for (service, region, operation), counts in sorted(self._apis.items())]
        return {
            "scan_id": scan.scan_id,
            "regional_workers": workers,
            "scan_seconds": (scan.finished_at - scan.started_at).total_seconds(),
            "cache_hits": self.cache_hits,
            "cache_loads": self.cache_loads,
            "client_setup_seconds": self.client_setup_seconds,
            "totals": {field: sum(api[field] for api in apis) for field in _api_counts()},
            "aws_operations": apis,
            "control_seconds": dict(self._controls),
            "regional_task_seconds": [
                {"control": control, "region": region, "seconds": elapsed}
                for (control, region), elapsed in sorted(self._regional.items())
            ],
        }
