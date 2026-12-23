"""Serialize scanner reports for the CLI and persistence clients."""

import json
from dataclasses import asdict
from datetime import datetime


def _encode(value):
    if isinstance(value, datetime):
        return value.isoformat()
    raise TypeError(f"Unexpected value in scan output: {type(value).__name__}")


def encode_scan(report, *, indent=None):
    return json.dumps(asdict(report), indent=indent, default=_encode)
