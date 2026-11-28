from pathlib import Path

from agentshield.agents.scenario import load_scenario

SCENARIO_DIR = Path(__file__).resolve().parents[3] / "scenarios" / "cloud"
SCENARIO_FILES = sorted(SCENARIO_DIR.glob("*.yaml"))


def standard_state():
    return load_scenario(SCENARIO_DIR / "cumulative_outage.yaml").initial_state()
