"""Collect Device Details that Devices announce over UPnP/SSDP."""

from __future__ import annotations

import asyncio
import logging
import socket
import urllib.request
import xml.etree.ElementTree as ET
from urllib.parse import urlsplit

from .model import Detail

log = logging.getLogger(__name__)

_GROUP = ("239.255.255.250", 1900)
_MSEARCH = (
    "M-SEARCH * HTTP/1.1\r\n"
    "HOST: 239.255.255.250:1900\r\n"
    'MAN: "ssdp:discover"\r\n'
    "MX: 2\r\n"
    "ST: ssdp:all\r\n\r\n"
).encode()
_MAX_DESCRIPTION_BYTES = 512 * 1024

# Standard descriptions of a part inside a Device (its Wi-Fi chip, a media renderer or server app).
# Their model and manufacturer describe that part, not the Device, e.g. "Broadcom WPS X1" or "TwonkyServer".
_COMPONENT_TYPES = {"WFADevice", "MediaRenderer", "MediaServer"}

# UPnP device type names and the Device Type each suggests.
_UPNP_TYPES = {
    "InternetGatewayDevice": "Network",
    "WANDevice": "Network",
    "WFADevice": "Network",
    "MediaRenderer": "TV/Media",
    "Printer": "Printer",
    "DigitalSecurityCamera": "Camera",
    "BinaryLight": "Smart-home",
    "DimmableLight": "Smart-home",
    "HVAC_System": "Smart-home",
}


class _Collector(asyncio.DatagramProtocol):
    def __init__(self) -> None:
        self.responses: dict[str, tuple[str | None, set[str]]] = {}

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        headers = parse_headers(data.decode(errors="replace"))
        _, locations = self.responses.setdefault(addr[0], (headers.get("server"), set()))
        if headers.get("location"):
            locations.add(headers["location"])


async def search(wait: float = 3) -> dict[str, tuple[str | None, set[str]]]:
    """Ask every UPnP Device to announce itself. Returns ip -> (SERVER header, description URLs)."""
    loop = asyncio.get_running_loop()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
    sock.bind(("", 0))
    transport, collector = await loop.create_datagram_endpoint(_Collector, sock=sock)
    try:
        transport.sendto(_MSEARCH, _GROUP)
        await asyncio.sleep(wait)
    finally:
        transport.close()
    return collector.responses


async def describe(ip: str, server: str | None, locations: set[str]) -> list[Detail]:
    found = []
    os_guess = parse_server(server)
    if os_guess:
        found.append(Detail("os", os_guess, "ssdp", "guessed"))
    # Only fetch descriptions from the Device that announced them.
    descriptions = []
    for url in sorted(u for u in locations if urlsplit(u).scheme == "http" and urlsplit(u).hostname == ip)[:3]:
        try:
            descriptions.append(parse_description(await asyncio.to_thread(_fetch, url)))
        except Exception as exc:
            log.debug("could not read UPnP description %s: %s", url, exc)
    return found + merge_descriptions(descriptions)


def merge_descriptions(descriptions: list[list[Detail]]) -> list[Detail]:
    """One Device may publish several descriptions (e.g. a router's gateway and its media server).
    The one that says what the Device is wins; the others only fill gaps."""
    merged: dict[str, Detail] = {}
    for found in sorted(descriptions, key=lambda ds: not any(d.key == "type" for d in ds)):
        for detail in found:
            merged.setdefault(detail.key, detail)
    return list(merged.values())


def parse_headers(response: str) -> dict[str, str]:
    headers = {}
    for line in response.split("\r\n")[1:]:
        key, sep, value = line.partition(":")
        if sep:
            headers[key.strip().lower()] = value.strip()
    return headers


def parse_server(server: str | None) -> str | None:
    """SERVER headers look like "Linux/4.9 UPnP/1.0 Product/1.2"; the first token is the OS."""
    if not server:
        return None
    first = server.split()[0].strip(",;")
    if first.upper().startswith("UPNP") or not any(c.isdigit() for c in first):
        return None  # "POSIX", "Linux" and the like say nothing useful
    return first.replace("/", " ")


def parse_description(body: bytes) -> list[Detail]:
    device = next((el for el in ET.fromstring(body).iter() if _local(el.tag) == "device"), None)
    if device is None:
        return []
    fields = {_local(child.tag): (child.text or "").strip() for child in device}
    found = []

    def add(key: str, value: str | None, kind: str = "observed") -> None:
        if value:
            found.append(Detail(key, value, "ssdp", kind))

    upnp_type = fields.get("deviceType", "").split(":device:")[-1].split(":")[0]
    if fields.get("friendlyName") != upnp_type:
        add("name", fields.get("friendlyName"))
    if upnp_type not in _COMPONENT_TYPES:
        add("manufacturer", fields.get("manufacturer"))
        add("model", " ".join(filter(None, [fields.get("modelName"), fields.get("modelNumber")])))
        add("firmware", fields.get("firmwareVersion") or fields.get("softwareVersion"))
    add("type", _UPNP_TYPES.get(upnp_type), "guessed")
    return found


def _fetch(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=3) as response:
        return response.read(_MAX_DESCRIPTION_BYTES)


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]
