"""Scanner settings, read from NETMON_* environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Config:
    db_path: Path = Path("netmon.db")
    host: str = "0.0.0.0"
    port: int = 8080
    only_client: str | None = None  # None: anyone on the LAN may open the page; else only this IP
    subnet: str | None = None  # None: use the subnet of the default-route interface
    nmap: str = "nmap"
    sweep_interval: float = 10
    offline_after: float = 180
    new_for: float = 24 * 3600
    deep_probe_every: float = 30 * 60
    deep_probe_timeout: float = 300
    ssdp_every: float = 5 * 60
    presence_days: int = 90

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> Config:
        env = os.environ if env is None else env
        return cls(
            db_path=Path(env.get("NETMON_DB", "netmon.db")),
            host=env.get("NETMON_HOST", "0.0.0.0"),
            port=int(env.get("NETMON_PORT", "8080")),
            only_client=env.get("NETMON_ONLY_CLIENT") or None,
            subnet=env.get("NETMON_SUBNET") or None,
            nmap=env.get("NETMON_NMAP", "nmap"),
        )
