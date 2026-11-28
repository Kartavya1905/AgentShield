import os
from dataclasses import dataclass
from pathlib import Path

DEFAULT_DATA_DIR = Path(__file__).resolve().parents[2] / "data"


@dataclass(frozen=True)
class Settings:
    data_dir: Path = DEFAULT_DATA_DIR
    host: str = "127.0.0.1"
    port: int = 8700
    cors_origins: tuple[str, ...] = ("http://localhost:3700",)

    @property
    def db_path(self) -> Path:
        return self.data_dir / "agentshield.db"

    @property
    def operator_token_path(self) -> Path:
        return self.data_dir / "operator.token"

    @classmethod
    def from_env(cls) -> "Settings":
        env = os.environ
        origins = env.get("AGENTSHIELD_CORS_ORIGINS", "http://localhost:3700")
        return cls(
            data_dir=Path(env.get("AGENTSHIELD_DATA_DIR", str(DEFAULT_DATA_DIR))),
            host=env.get("AGENTSHIELD_HOST", "127.0.0.1"),
            port=int(env.get("AGENTSHIELD_PORT", "8700")),
            cors_origins=tuple(o.strip() for o in origins.split(",") if o.strip()),
        )
