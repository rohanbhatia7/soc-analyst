import os
import tempfile
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config

TEST_ROOT = Path(tempfile.mkdtemp(prefix="soc-tests-"))
os.environ["DATABASE_URL"] = os.getenv(
    "TEST_DATABASE_URL", f"sqlite:///{TEST_ROOT}/test.db"
)
os.environ["UPLOAD_DIR"] = str(TEST_ROOT / "uploads")
os.environ["APP_ORIGIN"] = "http://testserver"
os.environ["DEMO_EMAIL"] = "analyst@example.com"
os.environ["DEMO_PASSWORD"] = "local-demo-password"
from app.db import Base, SessionLocal, engine  # noqa: E402
from app.main import app  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402


@pytest.fixture(scope="session")
def migrate():
    command.upgrade(Config("alembic.ini"), "head")
    yield
    engine.dispose()
    import shutil

    shutil.rmtree(TEST_ROOT)


@pytest.fixture
def client(migrate, monkeypatch):
    monkeypatch.delenv("LOCAL_AI_MODEL", raising=False)
    with SessionLocal() as db:
        for table in reversed(Base.metadata.sorted_tables):
            db.execute(table.delete())
        db.commit()
    with TestClient(app, headers={"origin": "http://testserver"}) as test:
        yield test


@pytest.fixture
def authenticated(client):
    assert (
        client.post(
            "/api/auth/login",
            json={"email": "analyst@example.com", "password": "local-demo-password"},
        ).status_code
        == 200
    )
    return client
