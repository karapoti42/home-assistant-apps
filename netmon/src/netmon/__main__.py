"""Run the Scanner: `python -m netmon` or the `netmon` command."""

from __future__ import annotations

import logging

import uvicorn

from .app import create_app
from .config import Config
from .scanner import Scanner
from .store import Store


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    cfg = Config.from_env()
    store = Store(cfg.db_path)
    app = create_app(cfg, store, Scanner(cfg, store))
    # proxy_headers off: the client IP must be the real connection, as only_client relies on it.
    uvicorn.run(app, host=cfg.host, port=cfg.port, log_level="warning", proxy_headers=False)


if __name__ == "__main__":
    main()
