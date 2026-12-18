"""Run nmap for Liveness Sweeps and Deep Probes, and parse its XML output."""

from __future__ import annotations

import asyncio
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field

from .model import Detail, Service


class ScanError(Exception):
    pass


@dataclass(frozen=True)
class SweepHost:
    ip: str
    mac: str | None
    vendor: str | None


@dataclass
class ProbeResult:
    details: list[Detail] = field(default_factory=list)
    services: list[Service] = field(default_factory=list)


# nmap osclass "type" values that say what a Device is.
_OS_CLASS_TYPES = {
    "router": "Network",
    "broadband router": "Network",
    "wap": "Network",
    "firewall": "Network",
    "switch": "Network",
    "printer": "Printer",
    "print server": "Printer",
    "phone": "Phone",
    "media device": "TV/Media",
    "webcam": "Camera",
    "security-misc": "Camera",
    "storage-misc": "NAS/Server",
    "game console": "Game console",
}


def sweep_args(subnet: str) -> list[str]:
    # ARP ping only, no DNS: fast, and every answer carries the MAC.
    return ["-sn", "-n", "-PR", "--privileged", "-oX", "-", subnet]


def probe_args(ip: str) -> list[str]:
    # Gentle on purpose: common ports, polite timing, OS guessing, no scripts or version probes.
    return ["-sS", "-O", "--osscan-limit", "--top-ports", "100", "-T3", "--privileged", "-oX", "-", ip]


async def sweep(nmap: str, subnet: str, timeout: float = 60) -> list[SweepHost]:
    return parse_sweep(await _run(nmap, sweep_args(subnet), timeout))


async def probe(nmap: str, ip: str, timeout: float = 300) -> ProbeResult:
    return parse_probe(await _run(nmap, probe_args(ip), timeout))


def parse_sweep(xml: str) -> list[SweepHost]:
    hosts = []
    for host in ET.fromstring(xml).iter("host"):
        if _state(host) != "up":
            continue
        ip, mac, vendor = _addresses(host)
        if ip:
            hosts.append(SweepHost(ip=ip, mac=mac, vendor=vendor))
    return hosts


def parse_probe(xml: str) -> ProbeResult:
    result = ProbeResult()
    host = ET.fromstring(xml).find("host")
    if host is None or _state(host) != "up":
        return result

    _, _, vendor = _addresses(host)
    if vendor:
        result.details.append(Detail("vendor", vendor, "arp", "observed"))

    for hostname in host.iter("hostname"):
        if hostname.get("type") == "PTR" and hostname.get("name"):
            result.details.append(Detail("hostname", hostname.get("name"), "nmap", "observed"))
            break

    for port in host.iter("port"):
        state = port.find("state")
        if state is None or state.get("state") != "open":
            continue
        service = port.find("service")
        name = service.get("name", "") if service is not None else ""
        result.services.append(Service(int(port.get("portid")), port.get("protocol", "tcp"), name))

    match = host.find("os/osmatch")  # nmap lists matches best first
    if match is not None:
        result.details.append(
            Detail("os", f"{match.get('name')} ({match.get('accuracy')}% match)", "nmap", "guessed")
        )
        osclass = match.find("osclass")
        device_type = _OS_CLASS_TYPES.get((osclass.get("type") or "").lower()) if osclass is not None else None
        if device_type:
            result.details.append(Detail("type", device_type, "nmap", "guessed"))
    return result


async def _run(nmap: str, args: list[str], timeout: float) -> str:
    try:
        proc = await asyncio.create_subprocess_exec(
            nmap, *args, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
        )
    except FileNotFoundError:
        raise ScanError("nmap is not installed: run `sudo apt install nmap`") from None
    try:
        out, err = await asyncio.wait_for(proc.communicate(), timeout)
    except TimeoutError:
        proc.kill()
        await proc.wait()
        raise ScanError(f"nmap timed out after {timeout:.0f}s") from None
    if proc.returncode != 0:
        message = err.decode(errors="replace").strip().splitlines()
        hint = ""
        if any("root" in line or "Operation not permitted" in line for line in message):
            hint = " (nmap needs CAP_NET_RAW and CAP_NET_ADMIN: run the Scanner as its Home Assistant app or systemd service)"
        raise ScanError(f"nmap failed: {message[-1] if message else proc.returncode}{hint}")
    return out.decode(errors="replace")


def _state(host: ET.Element) -> str | None:
    status = host.find("status")
    return status.get("state") if status is not None else None


def _addresses(host: ET.Element) -> tuple[str | None, str | None, str | None]:
    ip = mac = vendor = None
    for addr in host.findall("address"):
        if addr.get("addrtype") == "ipv4":
            ip = addr.get("addr")
        elif addr.get("addrtype") == "mac":
            mac = addr.get("addr", "").lower() or None
            vendor = addr.get("vendor")
    return ip, mac, vendor
