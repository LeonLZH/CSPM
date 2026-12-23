"""Inspect the target database, migrate, import saved scans, and export reports."""

import argparse
import json
from contextlib import closing
from pathlib import Path

from .connection import connect
from .migrate import migrate
from .repository import export_scan, store_scan


def inspect_legacy(connection):
    """Return the server version, legacy DDL and counts without a write."""
    with closing(connection.cursor(dictionary=True, buffered=True)) as cursor:
        cursor.execute("SELECT VERSION() AS server_version, DATABASE() AS database_name")
        result = cursor.fetchone()
        result["legacy_tables"] = {}
        for table in ("scan_runs", "scan_results"):
            cursor.execute(f"SHOW CREATE TABLE `{table}`")
            definition = cursor.fetchone()["Create Table"]
            cursor.execute(f"SELECT COUNT(*) AS row_count FROM `{table}`")
            result["legacy_tables"][table] = {"definition": definition,
                                              "row_count": cursor.fetchone()["row_count"]}
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("inspect", help="Verify the connection and read the two legacy tables' DDL and counts.")
    commands.add_parser("migrate", help="Apply or verify the additive Phase 5 schema after backup and rehearsal.")
    import_command = commands.add_parser("import", help="Persist a saved scanner or reviewed Phase 4 report.")
    import_command.add_argument("scan", type=Path)
    report_command = commands.add_parser("report", help="Generate JSON from a committed scan and its risk history.")
    report_command.add_argument("scan_id")
    report_command.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    try:
        with closing(connect()) as connection:
            if args.command == "inspect":
                result = inspect_legacy(connection)
            elif args.command == "migrate":
                result = {"migration_version": 1, "applied": migrate(connection)}
            elif args.command == "import":
                report = json.loads(args.scan.read_text(encoding="utf-8-sig"))
                result = {"scan_id": store_scan(connection, report)}
            else:
                result = export_scan(connection, args.scan_id)
        output = json.dumps(result, indent=2, ensure_ascii=False)
        if args.command == "report" and args.output is not None:
            args.output.write_text(output + "\n", encoding="utf-8")
        else:
            print(output)
    except Exception as exc:
        parser.exit(2, f"MySQL operation failed: {exc}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
