import pytest
from fastapi.testclient import TestClient

from agentshield.api.app import create_app
from agentshield.core.config import Settings
from agentshield.core.schemas import ActionProposal


@pytest.fixture
def app(tmp_path):
    return create_app(Settings(data_dir=tmp_path))


def test_health_and_startup_event(app):
    with TestClient(app) as client:
        body = client.get("/api/v1/health").json()
        assert body["status"] == "ok" and body["events"]["head_seq"] >= 1
        assert app.state.events.verify().ok


def test_operator_auth(app, tmp_path):
    with TestClient(app) as client:
        token = (tmp_path / "operator.token").read_text(encoding="utf-8")
        missing = client.get("/api/v1/auth/verify")
        wrong = client.get("/api/v1/auth/verify", headers={"Authorization": "Bearer nope"})
        ok = client.get("/api/v1/auth/verify", headers={"Authorization": f"Bearer {token}"})
    assert missing.status_code == wrong.status_code == 401
    assert missing.json()["error"]["code"] == "UNAUTHORIZED"
    assert ok.status_code == 200 and ok.json() == {"role": "operator"}


def test_token_persists_across_restarts(tmp_path):
    for _ in range(2):
        with TestClient(create_app(Settings(data_dir=tmp_path))):
            pass
    assert len((tmp_path / "operator.token").read_text(encoding="utf-8")) >= 32


def test_validation_errors_use_envelope_without_input_echo(app):
    @app.post("/echo")
    def echo(proposal: ActionProposal) -> dict:
        return {}

    with TestClient(app) as client:
        resp = client.post("/echo", json={"agent_id": "a", "password": "hunter2-secret"})
    assert resp.status_code == 422
    error = resp.json()["error"]
    assert error["code"] == "SCHEMA_INVALID" and error["details"]
    assert "hunter2-secret" not in resp.text


def test_unhandled_errors_do_not_leak_details(app):
    @app.get("/boom")
    def boom() -> dict:
        raise RuntimeError("internal-secret-detail")

    with TestClient(app, raise_server_exceptions=False) as client:
        resp = client.get("/boom")
    assert resp.status_code == 500
    assert resp.json()["error"]["code"] == "INTERNAL_ERROR"
    assert "internal-secret-detail" not in resp.text


def test_unknown_route_uses_envelope(app):
    with TestClient(app) as client:
        resp = client.get("/api/v1/nope")
    assert resp.status_code == 404 and resp.json()["error"]["code"] == "HTTP_404"
