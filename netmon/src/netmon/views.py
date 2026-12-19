"""Turn stored Devices into what the page shows: Status, Device Type, name and ranked Device Details."""

from __future__ import annotations

import csv
import io
import ipaddress
import time
from dataclasses import dataclass

from .classify import infer_type, type_from_name
from .model import Detail, best
from .store import DeviceRecord

# Order of Device Details in the detail panel.
DETAIL_KEYS = ("type", "model", "manufacturer", "os", "firmware", "system", "hostname", "name", "vendor")


@dataclass(frozen=True)
class Context:
    now: float
    offline_after: float
    new_for: float
    gateway: str | None = None
    scanner_mac: str | None = None


def merge_same_device(records: list[DeviceRecord]) -> list[DeviceRecord]:
    """One record per Device: MACs announcing the same mDNS hostname are one Device (see ADR 0002)."""
    groups: dict[str, list[DeviceRecord]] = {}
    for rec in records:
        name = next((d.value.casefold() for d in rec.details if d.key == "hostname" and d.source == "mdns"), None)
        groups.setdefault(name or rec.mac, []).append(rec)
    return [_merged(group) for group in groups.values()]


def _merged(group: list[DeviceRecord]) -> DeviceRecord:
    # Interfaces seen in the same sweep tie on last_seen; the older one wins so the IP doesn't flicker.
    recent = sorted(group, key=lambda r: (-r.last_seen, r.first_seen, r.mac))
    return DeviceRecord(
        mac=min(group, key=lambda r: (r.first_seen, r.mac)).mac,  # steady, so an open panel keeps its Device
        ip=recent[0].ip,
        first_seen=min(r.first_seen for r in group),
        last_seen=recent[0].last_seen,
        nickname=next((r.nickname for r in recent if r.nickname), None),
        type_override=next((r.type_override for r in recent if r.type_override), None),
        last_deep_probe=max((r.last_deep_probe for r in group if r.last_deep_probe is not None), default=None),
        details=list(dict.fromkeys(d for r in recent for d in r.details)),
        services=sorted({s for r in group for s in r.services}, key=lambda s: (s.port, s.proto)),
        macs=[r.mac for r in recent],
    )


def device_view(rec: DeviceRecord, ctx: Context) -> dict:
    details = all_details(rec, ctx)
    device_type = best(details, "type")
    return {
        "mac": rec.mac,
        "macs": rec.macs,
        "ip": rec.ip,
        "name": display_name(rec, details),
        "nickname": rec.nickname,
        "type": device_type.value if device_type else "Unknown",
        "description": description(details),
        "status": "Online" if ctx.now - rec.last_seen <= ctx.offline_after else "Offline",
        "new": ctx.now - rec.first_seen <= ctx.new_for,
        "is_scanner": ctx.scanner_mac in rec.macs,
        "first_seen": rec.first_seen,
        "last_seen": rec.last_seen,
        "last_deep_probe": rec.last_deep_probe,
        "details": ranked_details(details),
        "services": [{"port": s.port, "proto": s.proto, "name": s.name} for s in rec.services],
    }


def devices_csv(views: list[dict]) -> str:
    """Every Device as a spreadsheet row, in IP address order."""
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(["Name", "IP address", "Device Type", "Status", "Last seen (UTC)"])
    for d in sorted(views, key=lambda d: ipaddress.ip_address(d["ip"])):
        last_seen = time.strftime("%Y-%m-%d %H:%M", time.gmtime(d["last_seen"]))
        writer.writerow([_plain_text(d["name"]), d["ip"], d["type"], d["status"], last_seen])
    return out.getvalue()


def _plain_text(value: str) -> str:
    """Devices announce their own names, so stop a spreadsheet from running one as a formula."""
    return f"'{value}" if value.startswith(("=", "+", "-", "@", "\t", "\r")) else value


def all_details(rec: DeviceRecord, ctx: Context) -> list[Detail]:
    """Stored Details plus the ones derived on the fly: user overrides, the gateway, inferred type."""
    details = list(rec.details)
    if rec.type_override:
        details.append(Detail("type", rec.type_override, "user", "user"))
    if ctx.gateway and rec.ip == ctx.gateway:
        details.append(Detail("type", "Network", "route", "observed"))
    if ctx.scanner_mac in rec.macs:
        details.append(Detail("type", "Computer", "route", "observed"))
    for derived in (type_from_name(details), infer_type(details, rec.services)):
        if derived:
            details.append(derived)
    return details


def display_name(rec: DeviceRecord, details: list[Detail]) -> str:
    if rec.nickname:
        return rec.nickname
    for key in ("name", "hostname"):
        found = best(details, key)
        if found:
            return found.value
    vendor = best(details, "vendor")
    return f"{vendor.value} device" if vendor else rec.ip


def description(details: list[Detail]) -> str:
    for key in ("model", "os", "system", "vendor"):
        found = best(details, key)
        if found:
            return found.value
    return ""


def ranked_details(details: list[Detail]) -> list[dict]:
    """Every Detail, grouped by key in panel order, most trustworthy first within each key."""
    out = []
    keys = list(DETAIL_KEYS) + sorted({d.key for d in details} - set(DETAIL_KEYS))
    for key in keys:
        group = sorted((d for d in details if d.key == key and d.value), key=Detail.rank)
        for i, d in enumerate(group):
            out.append({"key": d.key, "value": d.value, "source": d.source, "kind": d.kind, "best": i == 0})
    return out
