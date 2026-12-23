"""MySQL Connector/Python configuration for CSPM."""

import os
from contextlib import contextmanager


def connect():
    """Open a UTF-8 MySQL connection using the CSPM_DB_* environment variables."""
    try:
        import mysql.connector
    except ImportError as exc:
        raise RuntimeError("Install mysql-connector-python to use MySQL persistence.") from exc

    user = os.environ.get("CSPM_DB_USER")
    # An explicitly empty password can be used for an isolated test server.
    password = os.environ.get("CSPM_DB_PASSWORD")
    if not user or password is None:
        raise RuntimeError("Set CSPM_DB_USER and CSPM_DB_PASSWORD in this process.")
    return mysql.connector.connect(
        host=os.environ.get("CSPM_DB_HOST", "localhost"),
        port=int(os.environ.get("CSPM_DB_PORT", "3306")),
        database=os.environ.get("CSPM_DB_NAME", "cspm_platform"),
        user=user,
        password=password,
        charset="utf8mb4",
        connection_timeout=5,
        autocommit=False,
        use_pure=True,
    )


@contextmanager
def transaction(connection, *, read_only=False):
    if read_only:
        connection.start_transaction(isolation_level="REPEATABLE READ", readonly=True, consistent_snapshot=True)
    else:
        connection.start_transaction()
    cursor = None
    try:
        cursor = connection.cursor(dictionary=True, buffered=True)
        yield cursor
        connection.commit()
    except BaseException:
        connection.rollback()
        raise
    finally:
        if cursor is not None:
            cursor.close()
