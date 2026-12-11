"""Configuration loader for MekoShield."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


def _load_dotenv(env_path: Path) -> None:
    if not env_path.exists():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        os.environ.setdefault(key, value)


@dataclass(frozen=True)
class Settings:
    meko_mode: str
    meko_base_url: str
    meko_api_token: str
    meko_datapack_id: str
    meko_db_path: str
    event_count: int
    seed: int
    dashboard_port: int

    @classmethod
    def load(cls, env_file: str | Path | None = None) -> "Settings":
        if env_file is not None:
            _load_dotenv(Path(env_file))
        else:
            _load_dotenv(Path(".env"))

        return cls(
            meko_mode=os.getenv("MEKO_MODE", "auto").lower(),
            meko_base_url=os.getenv("MEKO_BASE_URL", "http://127.0.0.1:7777").rstrip("/"),
            meko_api_token=os.getenv("MEKO_API_TOKEN", ""),
            meko_datapack_id=os.getenv("MEKO_DATAPACK_ID", "mekoshield-ato-defense"),
            meko_db_path=os.getenv("MEKO_DB_PATH", ".mekoshield_context.db"),
            event_count=int(os.getenv("MEKOSHIELD_EVENT_COUNT", "2000")),
            seed=int(os.getenv("MEKOSHIELD_SEED", "42")),
            dashboard_port=int(os.getenv("MEKOSHIELD_DASHBOARD_PORT", "8088")),
        )
