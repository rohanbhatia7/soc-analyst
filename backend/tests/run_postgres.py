"""Run the test suite against a temporary database on the Compose server."""

import os
import subprocess
import sys
import uuid

from sqlalchemy import create_engine
from sqlalchemy.engine import make_url


def main():
    app_url = make_url(os.environ["DATABASE_URL"])
    if app_url.get_backend_name() != "postgresql":
        raise SystemExit("DATABASE_URL must point to PostgreSQL.")

    # The name is generated locally and contains only identifier-safe characters.
    database = f"soc_test_{uuid.uuid4().hex}"
    admin = create_engine(app_url, isolation_level="AUTOCOMMIT")
    try:
        with admin.connect() as connection:
            connection.exec_driver_sql(f"CREATE DATABASE {database}")
            try:
                test_url = app_url.set(database=database).render_as_string(
                    hide_password=False
                )
                return subprocess.run(
                    [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"],
                    env={**os.environ, "TEST_DATABASE_URL": test_url},
                    check=False,
                ).returncode
            finally:
                connection.exec_driver_sql(f"DROP DATABASE {database}")
    finally:
        admin.dispose()


if __name__ == "__main__":
    raise SystemExit(main())
