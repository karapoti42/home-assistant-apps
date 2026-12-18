"""Find the LAN the Scanner sits on, using `ip -json`."""

from __future__ import annotations

import ipaddress
import json
import subprocess
from dataclasses import dataclass


@dataclass(frozen=True)
class LocalNet:
    interface: str
    ip: str
    mac: str | None
    subnet: str
    gateway: str | None


def detect() -> LocalNet:
    route = _ip_json("route", "show", "default")
    if not route:
        raise RuntimeError("no default route: the Scanner is not connected to a network")
    dev = route[0]["dev"]
    return parse(route, _ip_json("-4", "addr", "show", "dev", dev), _ip_json("link", "show", "dev", dev))


def parse(route: list[dict], addr: list[dict], link: list[dict]) -> LocalNet:
    dev = route[0]["dev"]
    info = next(a for a in addr[0]["addr_info"] if a.get("family") == "inet")
    iface = ipaddress.IPv4Interface(f"{info['local']}/{info['prefixlen']}")
    mac = link[0].get("address") if link else None
    return LocalNet(
        interface=dev,
        ip=str(iface.ip),
        mac=mac.lower() if mac else None,
        subnet=str(iface.network),
        gateway=route[0].get("gateway"),
    )


def warnings(net: LocalNet) -> list[str]:
    """Problems with where the Scanner sits that would make it miss the home network."""
    found = []
    if ipaddress.IPv4Address(net.ip) in ipaddress.IPv4Network("10.0.2.0/24") and net.gateway == "10.0.2.2":
        found.append(
            f"The Scanner is on {net.subnet}, which is VirtualBox NAT. "
            "Switch the VM's network adapter to Bridged to see the home network."
        )
    if ipaddress.IPv4Network(net.subnet).num_addresses > 1024:
        found.append(
            f"Subnet {net.subnet} is large. To keep sweeps fast, set the home range as the subnet option "
            "in the Home Assistant app's Configuration tab, or as NETMON_SUBNET elsewhere."
        )
    return found


def _ip_json(*args: str) -> list[dict]:
    out = subprocess.run(["ip", "-json", *args], capture_output=True, text=True, check=True).stdout
    return json.loads(out or "[]")
