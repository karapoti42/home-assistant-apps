"""Core vocabulary: Device Types, Device Details and how competing Details are ranked."""

from __future__ import annotations

from dataclasses import dataclass

DEVICE_TYPES = (
    "Network",  # routers, access points, switches, mesh nodes, extenders
    "Computer",
    "Phone",
    "Tablet",
    "TV/Media",
    "Printer",
    "Camera",
    "Smart-home",
    "Game console",
    "NAS/Server",
    "Unknown",
)

# Length of one Presence Slot. Time-zone offsets are whole multiples of it, so slots line up with local hours too.
SLOT_SECONDS = 300

# How a Detail's value was obtained, most trustworthy first.
KINDS = ("user", "observed", "guessed")

# Where a Detail came from, most trustworthy first. Breaks ties within a kind.
SOURCES = ("user", "route", "snmp", "ssdp", "mdns", "nmap", "arp", "inferred")


@dataclass(frozen=True)
class Detail:
    """A Device Detail: one fact about a Device and where it came from."""

    key: str  # "type", "os", "firmware", "model", "manufacturer", "hostname", "vendor", "name", "system"
    value: str
    source: str
    kind: str

    def rank(self) -> tuple[int, int]:
        return (_index(KINDS, self.kind), _index(SOURCES, self.source))


@dataclass(frozen=True)
class Service:
    port: int
    proto: str
    name: str


def best(details: list[Detail], key: str) -> Detail | None:
    """The most trustworthy Detail for a key, or None if nothing reported it."""
    candidates = [d for d in details if d.key == key and d.value]
    return min(candidates, key=Detail.rank, default=None)


def _index(seq: tuple[str, ...], item: str) -> int:
    return seq.index(item) if item in seq else len(seq)
