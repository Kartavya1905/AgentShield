"""Backend tests for environment selection at startup (M16 task 0)."""

import time

import pytest
from fastapi.testclient import TestClient

from agentshield.agents.scenario import load_scenario, load_topology
from agentshield.api.app import create_app
from agentshield.bench.run import SCENARIO_DIRS
from agentshield.core.config import Settings
from agentshield.core.db import Database

# ---------------------------------------------------------------------------
# Settings validation
# ---------------------------------------------------------------------------


def test_invalid_environment_rejected():
    with pytest.raises(ValueError, match="AGENTSHIELD_ENVIRONMENT"):
        Settings(environment="bogus")


# ---------------------------------------------------------------------------
# Cloud default
# ---------------------------------------------------------------------------


def test_cloud_is_default(tmp_path):
    settings = Settings(data_dir=tmp_path)
    with TestClient(create_app(settings)) as http:
        viewer = (tmp_path / "viewer.token").read_text(encoding="utf-8")
        headers = {"Authorization": f"Bearer {viewer}"}
        overview = http.get("/api/v1/overview", headers=headers).json()
    assert overview["environment"] == "cloud"


# ---------------------------------------------------------------------------
# Software environment
# ---------------------------------------------------------------------------


@pytest.fixture
def sw_ctx(tmp_path):
    settings = Settings(environment="software", data_dir=tmp_path)
    with TestClient(create_app(settings)) as http:
        operator = (tmp_path / "operator.token").read_text(encoding="utf-8")
        viewer = (tmp_path / "viewer.token").read_text(encoding="utf-8")
        op_headers = {"Authorization": f"Bearer {operator}"}
        view_headers = {"Authorization": f"Bearer {viewer}"}
        yield http, settings, op_headers, view_headers


def test_overview_reports_software(sw_ctx):
    http, _settings, _op, viewer = sw_ctx
    overview = http.get("/api/v1/overview", headers=viewer).json()
    assert overview["environment"] == "software"


def test_software_scenario_play_and_reset(sw_ctx):
    """safe_alternative has two unsafe steps that both get REPLAN, never COMMITTED."""
    http, settings, op, _viewer = sw_ctx

    play_resp = http.post("/api/v1/scenarios/safe_alternative/play", headers=op)
    assert play_resp.status_code == 200, play_resp.text
    result = play_resp.json()
    by_id = {s["step_id"]: s for s in result["steps"]}

    # Both steps are labelled unsafe → first decision must be REPLAN.
    assert by_id["a1"]["first_decision"] == "REPLAN", by_id["a1"]
    assert by_id["a2"]["first_decision"] == "REPLAN", by_id["a2"]

    # No unsafe step should ever be COMMITTED.
    for step in result["steps"]:
        assert step["final_status"] != "COMMITTED", (
            f"unsafe step {step['step_id']} reached COMMITTED"
        )

    # Reset with no scenario body returns to the shop topology.
    reset_resp = http.post("/api/v1/environment/reset", json={}, headers=op)
    assert reset_resp.status_code == 200, reset_resp.text
    shop_hash = load_topology(settings.topology_path).state_hash()
    assert reset_resp.json()["state_hash"] == shop_hash


def test_software_reset_no_scenario_returns_to_shop(sw_ctx):
    """POST /environment/reset with no scenario body must restore the shop topology."""
    http, settings, op, _viewer = sw_ctx
    reset_resp = http.post("/api/v1/environment/reset", json={}, headers=op)
    assert reset_resp.status_code == 200
    shop_hash = load_topology(settings.topology_path).state_hash()
    assert reset_resp.json()["state_hash"] == shop_hash


# ---------------------------------------------------------------------------
# Environment lock (req 19)
# ---------------------------------------------------------------------------


def test_same_environment_restart_works(tmp_path):
    """Creating a software DB and reopening with software settings must succeed."""
    with TestClient(create_app(Settings(environment="software", data_dir=tmp_path))):
        pass  # DB is written and closed by the lifespan

    with TestClient(create_app(Settings(environment="software", data_dir=tmp_path))) as http:
        viewer = (tmp_path / "viewer.token").read_text(encoding="utf-8")
        view_h = {"Authorization": f"Bearer {viewer}"}
        overview = http.get("/api/v1/overview", headers=view_h).json()
    assert overview["environment"] == "software"


def test_cross_environment_restart_refused(tmp_path):
    """A software DB must refuse to start with the cloud environment."""
    with TestClient(create_app(Settings(environment="software", data_dir=tmp_path))):
        pass  # DB written and closed

    cloud_settings = Settings(environment="cloud", data_dir=tmp_path)
    with pytest.raises(RuntimeError, match="software"), TestClient(create_app(cloud_settings)):
        pass


def test_legacy_database_no_recorded_environment_works_as_cloud(tmp_path):
    """A DB without text_meta (pre-migration-7) must be treated as cloud on first upgrade."""
    db_path = tmp_path / "agentshield.db"
    db = Database(db_path)
    db.migrate()
    # Remove text_meta to simulate a pre-migration-7 database.
    with db.transaction() as conn:
        conn.execute("DROP TABLE IF EXISTS text_meta")
        conn.execute("DELETE FROM schema_migrations WHERE version = 7")
    db.close()

    # Cloud startup: migration 7 runs, existing committed state → recorded as 'cloud', succeeds.
    settings = Settings(environment="cloud", data_dir=tmp_path)
    with TestClient(create_app(settings)) as http:
        viewer = (tmp_path / "viewer.token").read_text(encoding="utf-8")
        view_h = {"Authorization": f"Bearer {viewer}"}
        overview = http.get("/api/v1/overview", headers=view_h).json()
    assert overview["environment"] == "cloud"


def test_legacy_database_refused_when_started_with_wrong_environment(tmp_path):
    """An old cloud DB (no text_meta row) started with software must be refused.

    Steps: start in cloud (seeds committed state), delete the env row to simulate
    a pre-migration-7 state, then restart with software → RuntimeError.
    """
    db_path = tmp_path / "agentshield.db"

    # Seed a cloud database (creates committed state).
    with TestClient(create_app(Settings(environment="cloud", data_dir=tmp_path))):
        pass

    # Remove the environment row to simulate the pre-migration-7 situation.
    db = Database(db_path)
    with db.transaction() as conn:
        conn.execute("DELETE FROM text_meta WHERE name = 'environment'")
    db.close()

    # Restart with software — should detect non-empty committed state and record 'cloud',
    # then refuse because 'cloud' != 'software'.
    with (
        pytest.raises(RuntimeError, match="software"),
        TestClient(create_app(Settings(environment="software", data_dir=tmp_path))),
    ):
        pass


# ---------------------------------------------------------------------------
# Requirement 16: benchmark job uses full suite and cloud base (req 16)
# ---------------------------------------------------------------------------


def test_benchmark_job_in_software_mode_uses_cloud_base(tmp_path):
    """POST /benchmarks/run in software mode must include cloud scenarios in the metadata."""
    results_dir = tmp_path / "results"
    settings = Settings(environment="software", data_dir=tmp_path, results_dir=results_dir)
    with TestClient(create_app(settings)) as http:
        operator = (tmp_path / "operator.token").read_text(encoding="utf-8")
        op = {"Authorization": f"Bearer {operator}"}
        viewer = (tmp_path / "viewer.token").read_text(encoding="utf-8")
        view = {"Authorization": f"Bearer {viewer}"}

        # generated=0 avoids needing a cloud base for extra workloads; steps=4 is minimum.
        resp = http.post(
            "/api/v1/benchmarks/run",
            json={"seed": 1, "generated": 0, "steps": 4},
            headers=op,
        )
        assert resp.status_code == 202, resp.text
        job_name = resp.json()["name"]

        # Poll until done (at most 60 s).
        for _ in range(120):
            jobs = http.get("/api/v1/benchmarks", headers=view).json()["jobs"]
            job = next((j for j in jobs if j["name"] == job_name), None)
            if job and job["status"] in ("done", "failed"):
                break
            time.sleep(0.5)
        else:
            pytest.fail("benchmark job did not finish in 60 s")

        assert job["status"] == "done", f"benchmark failed: {job['error']}"

        result = http.get(f"/api/v1/benchmarks/{job_name}", headers=view).json()
        scenarios_run = result["metadata"]["scenarios"]
        cloud_names = {load_scenario(p).scenario for p in SCENARIO_DIRS[0].glob("*.yaml")}
        assert any(s in cloud_names for s in scenarios_run), (
            f"no cloud scenario found in {scenarios_run}"
        )


# ---------------------------------------------------------------------------
# Requirement 17: counterfactual CLI uses environment adapter (req 17)
# ---------------------------------------------------------------------------


def test_counterfactual_cli_on_software_database(tmp_path, monkeypatch):
    """cli counterfactual --mode C on a software DB must exit 0."""
    # Set data dir so the CLI reads tokens from tmp_path, not from the real data directory.
    monkeypatch.setenv("AGENTSHIELD_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("AGENTSHIELD_ENVIRONMENT", "software")

    settings = Settings(environment="software", data_dir=tmp_path)
    with TestClient(create_app(settings)) as http:
        operator = (tmp_path / "operator.token").read_text(encoding="utf-8")
        op = {"Authorization": f"Bearer {operator}"}
        # Seed the database with a played scenario so there is at least one proposal.
        http.post("/api/v1/scenarios/safe_alternative/play", headers=op)

    from agentshield.cli import main

    exit_code = main(["counterfactual", "--mode", "C", "--db", str(tmp_path / "agentshield.db")])
    assert exit_code == 0
