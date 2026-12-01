import os
from dataclasses import dataclass
from pathlib import Path

DEFAULT_DATA_DIR = Path(__file__).resolve().parents[2] / "data"
REPO_ROOT = Path(__file__).resolve().parents[3]

_TOPOLOGY: dict[str, Path] = {
    "cloud": REPO_ROOT / "scenarios" / "cloud" / "topologies" / "standard.yaml",
    "software": REPO_ROOT / "scenarios" / "software" / "topologies" / "shop.yaml",
}
_SCENARIOS_DIR: dict[str, Path] = {
    "cloud": REPO_ROOT / "scenarios" / "cloud",
    "software": REPO_ROOT / "scenarios" / "software",
}
_VALID_ENVIRONMENTS = frozenset(_TOPOLOGY)

# Keep for any external code that imported DEFAULT_TOPOLOGY from this module.
DEFAULT_TOPOLOGY = _TOPOLOGY["cloud"]


@dataclass(frozen=True)
class Settings:
    data_dir: Path = DEFAULT_DATA_DIR
    host: str = "127.0.0.1"
    port: int = 8700
    cors_origins: tuple[str, ...] = ("http://localhost:3700",)
    environment: str = "cloud"
    # None signals "derive from environment" in __post_init__.
    topology_path: Path | None = None
    scenarios_dir: Path | None = None
    results_dir: Path = REPO_ROOT / "benchmarks" / "results"
    # Optional local model for the advisory injection classifier; None keeps AgentShield
    # fully deterministic with no model involved.
    llm_model: str | None = None
    ollama_url: str = "http://127.0.0.1:11434"

    def __post_init__(self) -> None:
        if self.environment not in _VALID_ENVIRONMENTS:
            raise ValueError(
                f"AGENTSHIELD_ENVIRONMENT must be one of {sorted(_VALID_ENVIRONMENTS)!r}, "
                f"got {self.environment!r}"
            )
        if self.topology_path is None:
            object.__setattr__(self, "topology_path", _TOPOLOGY[self.environment])
        if self.scenarios_dir is None:
            object.__setattr__(self, "scenarios_dir", _SCENARIOS_DIR[self.environment])

    @property
    def db_path(self) -> Path:
        return self.data_dir / "agentshield.db"

    @property
    def operator_token_path(self) -> Path:
        return self.data_dir / "operator.token"

    @property
    def viewer_token_path(self) -> Path:
        return self.data_dir / "viewer.token"

    @property
    def issuer_key_path(self) -> Path:
        return self.data_dir / "issuer.key"

    @classmethod
    def from_env(cls) -> "Settings":
        env = os.environ
        origins = env.get("AGENTSHIELD_CORS_ORIGINS", "http://localhost:3700")
        topology_raw = env.get("AGENTSHIELD_TOPOLOGY")
        scenarios_raw = env.get("AGENTSHIELD_SCENARIOS_DIR")
        return cls(
            data_dir=Path(env.get("AGENTSHIELD_DATA_DIR", str(DEFAULT_DATA_DIR))),
            host=env.get("AGENTSHIELD_HOST", "127.0.0.1"),
            port=int(env.get("AGENTSHIELD_PORT", "8700")),
            cors_origins=tuple(o.strip() for o in origins.split(",") if o.strip()),
            environment=env.get("AGENTSHIELD_ENVIRONMENT", "cloud"),
            topology_path=Path(topology_raw) if topology_raw else None,
            scenarios_dir=Path(scenarios_raw) if scenarios_raw else None,
            llm_model=env.get("AGENTSHIELD_LLM_MODEL") or None,
            ollama_url=env.get("AGENTSHIELD_OLLAMA_URL", "http://127.0.0.1:11434"),
        )
