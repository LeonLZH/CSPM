"""Single-process background execution for the local demo."""

import json
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from threading import Lock
from time import monotonic
from uuid import uuid4

from botocore.exceptions import BotoCoreError

from cspm.database.repository import store_scan
from cspm.scanner.engine import ScanError, scan
from cspm.scanner.reporting import encode_scan


class ScanBusy(RuntimeError):
    def __init__(self, job_id):
        self.job_id = job_id


class ScanJobs:
    def __init__(self, session_factory, connect):
        self._session_factory = session_factory
        self._connect = connect
        self._executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="cspm-scan")
        self._lock = Lock()
        self._jobs = {}
        self._tokens = {}
        self._active = None

    def start(self, token, *, account, regions, all_regions, controls, workers):
        with self._lock:
            if token in self._tokens:
                return self._tokens[token]
            if self._active is not None:
                raise ScanBusy(self._active)
            job_id = str(uuid4())
            job = dict(job_id=job_id, status="queued", total=len(controls), completed=0, current_control=None,
                       workers=workers, started=monotonic(), finished=None, scan_id=None, error=None)
            self._jobs[job_id] = job
            self._tokens[token] = job_id
            self._active = job_id
            self._executor.submit(self._run, job_id, account, regions, all_regions, controls, workers)
            return job_id

    def get(self, job_id):
        with self._lock:
            if job_id not in self._jobs:
                return None
            job = self._jobs[job_id].copy()
        started, finished = job.pop("started"), job.pop("finished")
        job["elapsed_seconds"] = round((finished if finished is not None else monotonic()) - started, 1)
        return job

    def _update(self, job_id, **values):
        with self._lock:
            self._jobs[job_id].update(values)

    def _finish(self, job_id, **values):
        with self._lock:
            self._jobs[job_id].update(finished=monotonic(), **values)
            self._active = None

    def _run(self, job_id, account, regions, all_regions, controls, workers):
        def progress(control, completed, _total):
            self._update(job_id, current_control=control, completed=completed)

        self._update(job_id, status="scanning")
        try:
            report = scan(self._session_factory(), regions=regions, all_regions=all_regions,
                          controls=controls, regional_workers=workers, expected_account=account,
                          on_control_complete=progress)
        except ScanError as exc:
            self._finish(job_id, status="failed", error=str(exc))
            return
        except BotoCoreError:
            self._finish(job_id, status="failed", error="AWS credentials or connectivity could not be verified.")
            return
        except Exception:
            self._finish(job_id, status="failed", error="The scanner stopped unexpectedly before it could save a result.")
            return

        self._update(job_id, status="saving", current_control=None)
        try:
            with closing(self._connect()) as connection:
                scan_id = store_scan(connection, json.loads(encode_scan(report)))
        except Exception:
            self._finish(job_id, status="failed", error="MySQL could not confirm the commit. Check Scan History before retrying.")
            return
        self._finish(job_id, status="committed", scan_id=scan_id, counts=report.counts)

    def close(self):
        self._executor.shutdown()
