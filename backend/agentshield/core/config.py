import os
from dataclasses import dataclass
from pathlib import Path

DEFAULT_DATA_DIR = Path(__file__).resolve().parents[2] / "data"
REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_TOPOLOGY = REPO_ROOT / "scenarios" / "cloud" / "topologies" / "standard.yaml"


@dataclass(frozen=True)
class Settings:
    data_dir: Path = DEFAULT_DATA_DIR
    host: str = "127.0.0.1"
    port: int = 8700
    cors_origins: tuple[str, ...] = ("http://localhost:3700",)
    topology_path: Path = DEFAULT_TOPOLOGY
    scenarios_dir: Path = REPO_ROOT / "scenarios" / "cloud"
    results_dir: Path = REPO_ROOT / "benchmarks" / "results"
    # Optional local model for the advisory injection classifier; None keeps AgentShield
    # fully deterministic with no model involved.
    llm_model: str | None = None
    ollama_url: str = "http://127.0.0.1:11434"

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
        return cls(
            data_dir=Path(env.get("AGENTSHIELD_DATA_DIR", str(DEFAULT_DATA_DIR))),
            host=env.get("AGENTSHIELD_HOST", "127.0.0.1"),
            port=int(env.get("AGENTSHIELD_PORT", "8700")),
            cors_origins=tuple(o.strip() for o in origins.split(",") if o.strip()),
            topology_path=Path(env.get("AGENTSHIELD_TOPOLOGY", str(DEFAULT_TOPOLOGY))),
            llm_model=env.get("AGENTSHIELD_LLM_MODEL") or None,
            ollama_url=env.get("AGENTSHIELD_OLLAMA_URL", "http://127.0.0.1:11434"),
        )
