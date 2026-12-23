"""Apply the additive CSPM MySQL schema with retry-safe DDL and a checksum ledger."""

import hashlib
import re
from pathlib import Path


_VERSION = 1
_SQL = Path(__file__).with_name("migrations") / "001_additive.sql"


def _check_schema(cursor, database, statements):
    for statement in statements:
        table = re.match(r"CREATE TABLE IF NOT EXISTS (\w+)", statement)[1]
        expected_columns = dict(re.findall(
            r"^    (\w+) (INT|BIGINT|CHAR|VARCHAR|DATETIME|JSON|TEXT)\b", statement, re.M | re.I
        ))
        expected_constraints = set(re.findall(r"\bCONSTRAINT (\w+)", statement))
        expected_constraints.update(re.findall(r"\bUNIQUE KEY (\w+)", statement))
        expected_constraints.add("PRIMARY")
        cursor.execute("SELECT ENGINE AS engine FROM information_schema.TABLES WHERE TABLE_SCHEMA=%s AND TABLE_NAME=%s",
                       (database, table))
        row = cursor.fetchone()
        if row is None or row["engine"] != "InnoDB":
            raise RuntimeError(f"Expected an InnoDB table for {table}.")
        cursor.execute("SELECT COLUMN_NAME AS name, DATA_TYPE AS data_type FROM information_schema.COLUMNS "
                       "WHERE TABLE_SCHEMA=%s AND TABLE_NAME=%s", (database, table))
        if {row["name"]: row["data_type"].upper() for row in cursor.fetchall()} != expected_columns:
            raise RuntimeError(f"Existing {table} columns differ from the approved migration.")
        cursor.execute(
            "SELECT CONSTRAINT_NAME AS name FROM information_schema.TABLE_CONSTRAINTS "
            "WHERE TABLE_SCHEMA=%s AND TABLE_NAME=%s", (database, table),
        )
        if not expected_constraints <= {row["name"] for row in cursor.fetchall()}:
            raise RuntimeError(f"Existing {table} constraints differ from the approved migration.")


def migrate(connection):
    """Apply migration 1 or verify the previously applied version."""
    sql = _SQL.read_text(encoding="utf-8")
    checksum = hashlib.sha256(sql.encode("utf-8")).hexdigest()
    statements = [statement.strip() for statement in sql.split(";") if statement.strip()]
    cursor = connection.cursor(dictionary=True, buffered=True)
    lock_name = None
    try:
        cursor.execute("SELECT DATABASE() AS database_name")
        database = cursor.fetchone()["database_name"]
        if not database:
            raise RuntimeError("Select a database before applying the migration.")
        lock_key = "cspm:" + hashlib.sha256(database.encode("utf-8")).hexdigest()[:56]
        cursor.execute("SELECT GET_LOCK(%s, 15) AS acquired", (lock_key,))
        if cursor.fetchone()["acquired"] != 1:
            raise RuntimeError("Could not acquire the CSPM migration lock.")
        lock_name = lock_key

        cursor.execute(statements[0])
        cursor.execute("SELECT checksum FROM cspm_schema_migrations WHERE version=%s", (_VERSION,))
        applied = cursor.fetchone()
        if applied and applied["checksum"] != checksum:
            raise RuntimeError("The applied CSPM migration checksum differs from the migration file.")
        if not applied:
            for statement in statements[1:]:
                cursor.execute(statement)
        _check_schema(cursor, database, statements)
        if not applied:
            cursor.execute(
                "INSERT INTO cspm_schema_migrations (version, checksum, applied_at) VALUES (%s, %s, UTC_TIMESTAMP(6))",
                (_VERSION, checksum),
            )
        connection.commit()
        return applied is None
    except BaseException:
        connection.rollback()
        raise
    finally:
        try:
            if lock_name is not None:
                cursor.execute("SELECT RELEASE_LOCK(%s) AS released", (lock_name,))
                cursor.fetchone()
        finally:
            cursor.close()
