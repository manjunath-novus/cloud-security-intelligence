import json
import logging
import re

from fastapi.testclient import TestClient
from sqlalchemy.exc import OperationalError

from app.core.database import get_db
from app.main import app


def test_readiness_and_liveness_have_different_dependencies(client, monkeypatch):
    ready = client.get("/ready")
    assert ready.status_code == 200 and ready.json() == {"status": "ready"}
    assert ready.headers["cache-control"] == "no-store"

    class Offline:
        def scalar(self, stmt):
            raise OperationalError("sensitive statement", {}, Exception("private host"))

    monkeypatch.setitem(app.dependency_overrides, get_db, Offline)
    response = client.get("/ready")
    assert response.status_code == 503
    assert response.json() == {"status": "unavailable"}
    assert client.get("/health").status_code == 200


def test_diagnostics_use_route_templates_and_fresh_request_ids(client, caplog):
    name = "uvicorn.error.csi"
    caplog.set_level(logging.INFO, logger=name)
    result = client.get("/api/resources/private-id?query=hidden", headers={
        "X-Request-ID": "untrusted", "Authorization": "secret",
    })
    unknown = client.get("/unmatched-private")
    assert result.status_code == 401 and unknown.status_code == 404
    request_id = result.headers["x-request-id"]
    assert re.fullmatch("[0-9a-f]{32}", request_id)
    assert request_id != unknown.headers["x-request-id"]
    logs = [record.getMessage() for record in caplog.records if record.name == name]
    assert len(logs) == 2
    assert all(word not in str(logs) for word in ("private", "hidden", "secret", "untrusted"))
    record = json.loads(logs[0])
    assert record["request_id"] == request_id and record["status"] == 401
    assert record["route"] == "/api/resources/{resource_id}" and record["duration_ms"] >= 0
    assert json.loads(logs[1])["route"] == "unmatched"


def test_unexpected_failure_retains_reference(monkeypatch, caplog):
    def broken():
        raise RuntimeError("private connection detail")

    caplog.set_level(logging.INFO, logger="uvicorn.error.csi")
    monkeypatch.setitem(app.dependency_overrides, get_db, broken)
    with TestClient(app, raise_server_exceptions=False) as client:
        response = client.get("/ready")
    assert response.status_code == 500
    assert response.json() == {"detail": "Internal server error."}
    assert response.headers["x-request-id"] in caplog.text
