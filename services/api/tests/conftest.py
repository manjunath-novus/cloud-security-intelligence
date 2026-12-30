import os
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.engine import make_url
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from sqlalchemy.schema import CreateSchema, DropSchema

from app.core.database import Base, get_db
from app.main import app
from app.core.rate_limit import RateLimiter, get_rate_limiter


@pytest.fixture(autouse=True)
def isolate_rate_limits(monkeypatch):
    # API contract tests remain deterministic. Redis-specific tests replace this
    # client with a real isolated Redis instance or an outage simulator.
    class Allow:
        def eval(self, *args):
            return 0

    monkeypatch.setitem(app.dependency_overrides, get_rate_limiter,
                        lambda: RateLimiter(Allow(), "contract-tests", 60))


@pytest.fixture(scope="session")
def test_engine():
    """Use SQLite by default; isolate optional PostgreSQL tests in a new schema."""
    postgres_url = os.environ.get("TEST_POSTGRES_URL")
    if not postgres_url:
        engine = create_engine(
            "sqlite:///:memory:",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        try:
            yield engine
        finally:
            engine.dispose()
        return

    url = make_url(postgres_url)
    if url.drivername != "postgresql+psycopg":
        raise ValueError("TEST_POSTGRES_URL must use postgresql+psycopg://")

    schema = f"test_{uuid4().hex}"
    admin_engine = create_engine(url)
    created = False
    try:
        with admin_engine.begin() as connection:
            connection.execute(CreateSchema(schema))
        created = True
        engine = create_engine(
            url,
            connect_args={"options": f"-csearch_path={schema}"},
        )
        try:
            yield engine
        finally:
            engine.dispose()
    finally:
        try:
            if created:
                with admin_engine.begin() as connection:
                    connection.execute(DropSchema(schema, cascade=True))
        finally:
            admin_engine.dispose()


@pytest.fixture(autouse=True)
def reset_database(test_engine):
    Base.metadata.drop_all(bind=test_engine)
    Base.metadata.create_all(bind=test_engine)


@pytest.fixture()
def session_factory(test_engine):
    return sessionmaker(autocommit=False, autoflush=False, bind=test_engine)


@pytest.fixture()
def db_session(session_factory):
    with session_factory() as session:
        yield session


@pytest.fixture()
def client(session_factory):
    def override_get_db():
        with session_factory() as session:
            yield session

    app.dependency_overrides[get_db] = override_get_db
    try:
        with TestClient(app) as test_client:
            yield test_client
    finally:
        app.dependency_overrides.pop(get_db, None)


@pytest.fixture
def workspace(client, monkeypatch):
    """An authenticated owner and the ID of an active Azure account."""
    from app.core.config import settings

    monkeypatch.setattr(settings, "initial_owner_setup_key", "z" * 32)
    boot = client.post("/api/bootstrap/initial-owner", json={
        "setupKey": "z" * 32, "organizationName": "Demo workspace",
        "email": "test@example.org", "password": "ExamplePassword123!",
    })
    assert boot.status_code == 201
    org = client.get("/api/auth/me").json()["organizations"][0]
    client.headers["X-Organization-Id"] = org["id"]
    response = client.post("/api/cloud-accounts", json={
        "name": "Azure Demo", "accountId": "demo", "provider": "AZURE", "region": None,
    })
    assert response.status_code == 201
    account = response.json()["account"]
    assert account["createdAt"]
    return account["id"]


@pytest.fixture
def race_requests(test_engine):
    """Start two HTTP operations on independent sessions against PostgreSQL."""
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    if test_engine.dialect.name != "postgresql":
        pytest.skip("Concurrent requests require PostgreSQL row locks")

    def race(first, second):
        gate = Barrier(2, timeout=10)

        def run(operation):
            gate.wait()
            return operation()

        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(run, operation) for operation in (first, second)]
            return [future.result(timeout=30) for future in futures]

    return race
