"""Remembers Devices, their Device Details and Services in SQLite."""

from __future__ import annotations

import sqlite3
import threading
from dataclasses import dataclass, field
from pathlib import Path

from .model import SLOT_SECONDS, Detail, Service

_SCHEMA = """
CREATE TABLE IF NOT EXISTS devices (
    mac TEXT PRIMARY KEY,
    ip TEXT NOT NULL,
    first_seen REAL NOT NULL,
    last_seen REAL NOT NULL,
    nickname TEXT,
    type_override TEXT,
    last_deep_probe REAL
);
CREATE TABLE IF NOT EXISTS details (
    mac TEXT NOT NULL REFERENCES devices(mac) ON DELETE CASCADE,
    key TEXT NOT NULL,
    source TEXT NOT NULL,
    value TEXT NOT NULL,
    kind TEXT NOT NULL,
    PRIMARY KEY (mac, key, source)
);
CREATE TABLE IF NOT EXISTS services (
    mac TEXT NOT NULL REFERENCES devices(mac) ON DELETE CASCADE,
    port INTEGER NOT NULL,
    proto TEXT NOT NULL,
    name TEXT NOT NULL,
    PRIMARY KEY (mac, port, proto)
);
CREATE TABLE IF NOT EXISTS presence (
    mac TEXT NOT NULL REFERENCES devices(mac) ON DELETE CASCADE,
    slot INTEGER NOT NULL,  -- start of the Presence Slot, Unix time, a multiple of SLOT_SECONDS
    PRIMARY KEY (mac, slot)
) WITHOUT ROWID;
"""


@dataclass
class DeviceRecord:
    mac: str
    ip: str
    first_seen: float
    last_seen: float
    nickname: str | None = None
    type_override: str | None = None
    last_deep_probe: float | None = None
    details: list[Detail] = field(default_factory=list)
    services: list[Service] = field(default_factory=list)
    macs: list[str] = field(default_factory=list)  # every MAC of this Device, most recently seen first

    def __post_init__(self) -> None:
        self.macs = self.macs or [self.mac]


class Store:
    def __init__(self, path: Path | str) -> None:
        self._db = sqlite3.connect(str(path), check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        with self._lock:
            self._db.execute("PRAGMA foreign_keys = ON")
            self._db.executescript(_SCHEMA)
            with self._db:
                # The "Router" Device Type was renamed "Network"; carry stored values over.
                self._db.execute("UPDATE devices SET type_override = 'Network' WHERE type_override = 'Router'")
                self._db.execute("UPDATE details SET value = 'Network' WHERE key = 'type' AND value = 'Router'")

    def close(self) -> None:
        self._db.close()

    def record_sighting(self, mac: str, ip: str, now: float) -> bool:
        """Note that a Device answered a Liveness Sweep. Returns True if it was not known before."""
        with self._lock, self._db:
            cur = self._db.execute("UPDATE devices SET ip = ?, last_seen = ? WHERE mac = ?", (ip, now, mac))
            is_new = cur.rowcount == 0
            if is_new:
                self._db.execute(
                    "INSERT INTO devices (mac, ip, first_seen, last_seen) VALUES (?, ?, ?, ?)", (mac, ip, now, now)
                )
            self._db.execute(
                "INSERT OR IGNORE INTO presence (mac, slot) VALUES (?, ?)", (mac, int(now) // SLOT_SECONDS * SLOT_SECONDS)
            )
            return is_new

    def presence(self, mac: str, start: float, end: float) -> list[int]:
        """Starts of the Presence Slots in [start, end) in which the Device was seen."""
        with self._lock:
            rows = self._db.execute(
                "SELECT slot FROM presence WHERE mac = ? AND slot >= ? AND slot < ? ORDER BY slot", (mac, start, end)
            ).fetchall()
        return [r["slot"] for r in rows]

    def prune_presence(self, before: float) -> int:
        with self._lock, self._db:
            return self._db.execute("DELETE FROM presence WHERE slot < ?", (before,)).rowcount

    def replace_details(self, mac: str, source: str, details: list[Detail]) -> None:
        """Replace everything one source has said about a Device."""
        with self._lock, self._db:
            self._db.execute("DELETE FROM details WHERE mac = ? AND source = ?", (mac, source))
            self._db.executemany(
                "INSERT OR REPLACE INTO details (mac, key, source, value, kind) VALUES (?, ?, ?, ?, ?)",
                [(mac, d.key, source, d.value, d.kind) for d in details if d.source == source],
            )

    def record_probe(self, mac: str, now: float, details: list[Detail], services: list[Service]) -> None:
        """Store a Deep Probe's findings, replacing what its sources reported last time."""
        sources = {d.source for d in details} | {"nmap", "snmp"}
        for source in sources:
            self.replace_details(mac, source, details)
        with self._lock, self._db:
            self._db.execute("DELETE FROM services WHERE mac = ?", (mac,))
            self._db.executemany(
                "INSERT OR REPLACE INTO services (mac, port, proto, name) VALUES (?, ?, ?, ?)",
                [(mac, s.port, s.proto, s.name) for s in services],
            )
            self._db.execute("UPDATE devices SET last_deep_probe = ? WHERE mac = ?", (now, mac))

    def mark_probed(self, mac: str, now: float) -> None:
        self._update(mac, "last_deep_probe", now)

    def set_nickname(self, mac: str, nickname: str | None) -> bool:
        return self._update(mac, "nickname", nickname)

    def set_type_override(self, mac: str, device_type: str | None) -> bool:
        return self._update(mac, "type_override", device_type)

    def forget(self, mac: str) -> bool:
        with self._lock, self._db:
            return self._db.execute("DELETE FROM devices WHERE mac = ?", (mac,)).rowcount > 0

    def due_for_probe(self, now: float, every: float, seen_since: float) -> list[str]:
        """Online Devices never probed or not probed for `every` seconds, never-probed first."""
        with self._lock:
            rows = self._db.execute(
                """SELECT mac FROM devices
                   WHERE last_seen >= ? AND (last_deep_probe IS NULL OR last_deep_probe <= ?)
                   ORDER BY last_deep_probe IS NOT NULL, last_deep_probe, first_seen""",
                (seen_since, now - every),
            ).fetchall()
        return [r["mac"] for r in rows]

    def get(self, mac: str) -> DeviceRecord | None:
        return next(iter(self._load("WHERE mac = ?", (mac,))), None)

    def all(self) -> list[DeviceRecord]:
        return self._load("", ())

    def _load(self, where: str, args: tuple) -> list[DeviceRecord]:
        with self._lock:
            devices = {
                r["mac"]: DeviceRecord(**dict(r))
                for r in self._db.execute(f"SELECT * FROM devices {where}", args)
            }
            for r in self._db.execute(f"SELECT * FROM details {where}", args):
                if r["mac"] in devices:
                    devices[r["mac"]].details.append(Detail(r["key"], r["value"], r["source"], r["kind"]))
            for r in self._db.execute(f"SELECT * FROM services {where} ORDER BY port", args):
                if r["mac"] in devices:
                    devices[r["mac"]].services.append(Service(r["port"], r["proto"], r["name"]))
        return list(devices.values())

    def _update(self, mac: str, column: str, value: str | float | None) -> bool:
        with self._lock, self._db:
            return self._db.execute(f"UPDATE devices SET {column} = ? WHERE mac = ?", (value, mac)).rowcount > 0
