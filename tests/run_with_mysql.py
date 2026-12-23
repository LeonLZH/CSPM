"""Run the complete test suite with a new Windows loopback-only MySQL instance."""

import argparse
import os
import socket
import subprocess
import sys
from pathlib import Path
from tempfile import mkdtemp
from time import monotonic, sleep


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mysql-bin", type=Path,
                        default=Path(r"C:\Program Files\MySQL\MySQL Server 8.0\bin"))
    parser.add_argument("--pytest", action="store_true", help="Run the full suite with pytest.")
    args = parser.parse_args()
    binaries = args.mysql_bin
    server, client, admin = (binaries / f"{name}.exe" for name in ("mysqld", "mysql", "mysqladmin"))
    if not all(path.is_file() for path in (server, client, admin)):
        parser.error("--mysql-bin must contain mysqld.exe, mysql.exe and mysqladmin.exe.")

    project = Path(__file__).resolve().parents[1]
    data = Path(mkdtemp(prefix="cspm-disposable-mysql-")).resolve()
    schema = "cspm_phase5_local_tests"
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    env = os.environ.copy()
    env.pop("MYSQL_PWD", None)
    options = {"env": env, "creationflags": subprocess.CREATE_NO_WINDOW, "cwd": project}
    server_command = [str(server), "--no-defaults", f"--datadir={data}"]
    init_log = data / "initialize.err"
    print(f"Starting disposable MySQL. Test files will be retained in {data}.", flush=True)
    subprocess.run([*server_command, "--initialize-insecure", f"--log-error={init_log}"],
                   check=True, timeout=60, **options)
    process = subprocess.Popen(
        [*server_command, "--bind-address=127.0.0.1", f"--port={port}", "--mysqlx=OFF",
         "--skip-log-bin", f"--log-error={data / 'test-server.err'}"], **options,
    )
    arguments = ["--no-defaults", "--protocol=TCP", "--host=127.0.0.1", f"--port={port}",
                 "--user=root", "--skip-password"]
    mysql = [str(client), *arguments]
    verified = False
    try:
        deadline = monotonic() + 30
        while monotonic() < deadline:
            if process.poll() is not None:
                raise RuntimeError(f"The disposable MySQL server stopped. See {data / 'test-server.err'}.")
            probe = subprocess.run([*mysql, "--batch", "--skip-column-names", "--execute=SELECT @@datadir, @@port"],
                                   capture_output=True, text=True, timeout=5, **options)
            if probe.returncode == 0:
                observed, observed_port = probe.stdout.strip().split("\t")
                if Path(observed).resolve() != data or int(observed_port) != port:
                    raise RuntimeError("The listener is not the disposable instance.")
                verified = True
                break
            sleep(0.25)
        if not verified:
            raise RuntimeError(f"The test instance did not start. See {data / 'test-server.err'}.")
        subprocess.run([*mysql, f"--execute=CREATE DATABASE {schema} CHARACTER SET utf8mb4"],
                       check=True, timeout=15, **options)
        subprocess.run([*mysql, schema], input=(project / "tests/fixtures/phase5_legacy.sql").read_bytes(),
                       check=True, timeout=15, **options)
        test_env = {**env, "CSPM_RUN_MYSQL_TESTS": "1", "CSPM_DB_HOST": "127.0.0.1",
                    "CSPM_DB_PORT": str(port), "CSPM_DB_USER": "root", "CSPM_DB_PASSWORD": "",
                    "CSPM_DB_NAME": schema}
        test_args = ["pytest", "-q"] if args.pytest else ["unittest", "discover", "-s", "tests", "-t", ".", "-v"]
        return subprocess.run([sys.executable, "-B", "-m", *test_args],
                              env=test_env, cwd=project, timeout=180).returncode
    finally:
        if process.poll() is None:
            if verified:
                shutdown = subprocess.run([str(admin), *arguments, "shutdown"], timeout=20, **options)
                if shutdown.returncode:
                    process.terminate()
            else:
                process.terminate()
            process.wait(timeout=20)


if __name__ == "__main__":
    sys.exit(main())
