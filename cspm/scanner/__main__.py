"""Run a read-only CIS AWS scan and emit its compliance and risk records."""

import argparse
import json
import logging
from pathlib import Path

import boto3
from botocore.exceptions import BotoCoreError

from cspm.rules.registry import REGISTRY

from .engine import DEFAULT_REGION, DEFAULT_REGIONAL_WORKERS, MAX_REGIONAL_WORKERS, ScanError, scan
from .performance import Performance
from .reporting import encode_scan


def main(argv=None):
    parser = argparse.ArgumentParser(description="Read-only CIS v7.0.0 AWS configuration and NIST risk assessment.")
    parser.add_argument("--profile", help="AWS named profile.")
    parser.add_argument("--region", action="append", help=f"Region to scan, repeatable (default {DEFAULT_REGION}).")
    parser.add_argument("--all-regions", action="store_true", help="Scan every enabled Region discovered through EC2.")
    parser.add_argument("--rule", action="append", choices=tuple(REGISTRY), help="Run only these CIS control IDs.")
    parser.add_argument("--cloudwatch-only", action="store_true",
                        help="Assert CloudWatch is the only intended monitoring path for the six alert controls.")
    parser.add_argument("--output", type=Path, help="Write scan JSON to this file instead of standard output.")
    parser.add_argument("--regional-workers", type=int, choices=range(1, MAX_REGIONAL_WORKERS + 1),
                        default=DEFAULT_REGIONAL_WORKERS,
                        help="Maximum concurrent Regional tasks (default: %(default)s).")
    parser.add_argument("--performance-output", type=Path, help="Write scan performance statistics separately as JSON.")
    args = parser.parse_args(argv)
    if args.output and args.performance_output and args.output.resolve() == args.performance_output.resolve():
        parser.error("--performance-output must differ from --output.")
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    performance = Performance() if args.performance_output else None
    try:
        session = boto3.Session(profile_name=args.profile)
        report = scan(session, regions=args.region, all_regions=args.all_regions,
                      controls=args.rule, cloudwatch_only=args.cloudwatch_only,
                      regional_workers=args.regional_workers, performance=performance)
    except (ScanError, BotoCoreError) as exc:
        parser.exit(2, f"Scan could not start: {exc}\n")
    output = encode_scan(report, indent=2)
    if args.output:
        args.output.write_text(output + "\n", encoding="utf-8")
    else:
        print(output)
    if performance is not None:
        args.performance_output.write_text(
            json.dumps(performance.report(report, args.regional_workers), indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
