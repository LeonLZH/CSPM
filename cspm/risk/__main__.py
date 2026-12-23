"""Replay a saved scan with optional documented analyst inputs."""

import argparse
import json
from pathlib import Path

from .replay import assess_saved_scan


def main(argv=None):
    parser = argparse.ArgumentParser(description="Assess saved CIS findings with the NIST risk engine.")
    parser.add_argument("scan", type=Path, help="Saved scanner JSON. Legacy replay supports IAM-01.")
    parser.add_argument("--analyst-inputs", type=Path, help="JSON reviews bound to the saved scan ID.")
    parser.add_argument("--output", type=Path, help="Write enriched JSON to a separate file.")
    args = parser.parse_args(argv)
    try:
        if args.output and args.output.resolve() in {path.resolve() for path in (args.scan, args.analyst_inputs) if path}:
            raise ValueError("Use a separate path for the enriched report.")
        report = json.loads(args.scan.read_text(encoding="utf-8-sig"))
        reviews = json.loads(args.analyst_inputs.read_text(encoding="utf-8-sig")) if args.analyst_inputs else None
        output = json.dumps(assess_saved_scan(report, reviews), indent=2)
        if args.output:
            args.output.write_text(output + "\n", encoding="utf-8")
        else:
            print(output)
    except (OSError, ValueError, TypeError, KeyError) as exc:
        parser.exit(2, f"Risk assessment could not be completed: {exc}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
