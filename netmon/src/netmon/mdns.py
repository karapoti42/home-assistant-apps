"""Collect Device Details that Devices announce about themselves over mDNS (Bonjour/Avahi)."""

from __future__ import annotations

import asyncio
import logging

from zeroconf import IPVersion, ServiceStateChange
from zeroconf.asyncio import AsyncServiceBrowser, AsyncServiceInfo, AsyncZeroconf

from .model import Detail

log = logging.getLogger(__name__)

# Service types worth browsing, and the Device Type each one suggests (None: browse for details only).
SERVICE_TYPES: dict[str, str | None] = {
    "_ipp._tcp.local.": "Printer",
    "_ipps._tcp.local.": "Printer",
    "_printer._tcp.local.": "Printer",
    "_pdl-datastream._tcp.local.": "Printer",
    "_googlecast._tcp.local.": "TV/Media",
    "_airplay._tcp.local.": "TV/Media",
    "_raop._tcp.local.": "TV/Media",
    "_spotify-connect._tcp.local.": "TV/Media",
    "_sonos._tcp.local.": "TV/Media",
    "_amzn-wplay._tcp.local.": "TV/Media",
    "_androidtvremote2._tcp.local.": "TV/Media",
    "_hap._tcp.local.": "Smart-home",
    "_matter._tcp.local.": "Smart-home",
    "_hue._tcp.local.": "Smart-home",
    "_shelly._tcp.local.": "Smart-home",
    "_rtsp._tcp.local.": "Camera",
    "_smb._tcp.local.": "NAS/Server",
    "_afpovertcp._tcp.local.": "NAS/Server",
    "_workstation._tcp.local.": "Computer",
    "_device-info._tcp.local.": None,
    "_companion-link._tcp.local.": None,
    "_ssh._tcp.local.": None,
    "_http._tcp.local.": None,
}

# Instance names of these services are human-chosen names ("Office Printer").
_NAMED_SERVICES = {"_ipp._tcp.local.", "_ipps._tcp.local.", "_printer._tcp.local.", "_hap._tcp.local.", "_smb._tcp.local."}

# TXT keys holding the model, per service type. Elsewhere "md" means something else
# (in _raop it lists metadata types, e.g. "0,1,2").
_MODEL_KEYS = {
    "_googlecast._tcp.local.": ("md",),
    "_hap._tcp.local.": ("md",),
    "_raop._tcp.local.": ("am",),
}
_DEFAULT_MODEL_KEYS = ("model", "ty", "product")

# Apple model identifiers (e.g. "iPhone14,2") say exactly what the Device is.
_APPLE_MODEL_PREFIXES = {
    "iPhone": "Phone",
    "iPad": "Tablet",
    "Mac": "Computer",
    "iMac": "Computer",
    "AppleTV": "TV/Media",
    "AudioAccessory": "TV/Media",
}


def details_for(service_type: str, instance: str, server: str | None, props: dict[str, str]) -> list[Detail]:
    """Turn one resolved mDNS service into Device Details."""
    found = []

    def add(key: str, value: str | None, kind: str = "observed") -> None:
        if value and value.strip():
            found.append(Detail(key, value.strip(), "mdns", kind))

    if server:
        add("hostname", server.removesuffix(".").removesuffix(".local"))

    hinted = SERVICE_TYPES.get(service_type)
    if hinted:
        add("type", hinted, "guessed")

    model = next((props[k] for k in _MODEL_KEYS.get(service_type, _DEFAULT_MODEL_KEYS) if props.get(k)), None)
    model = model.strip("()") if model else None
    add("model", model)
    for prefix, device_type in _APPLE_MODEL_PREFIXES.items():
        if model and model.startswith(prefix):
            add("type", device_type)
            break

    add("manufacturer", props.get("manufacturer"))
    add("firmware", props.get("fv"))
    if props.get("osvers"):
        add("os", f"OS version {props['osvers']}")

    name = props.get("fn")
    if not name and service_type in _NAMED_SERVICES:
        name = instance.removesuffix("." + service_type)
    add("name", name)
    return found


class MdnsWatcher:
    """Browses mDNS in the background and remembers what each IP announced."""

    def __init__(self) -> None:
        self._by_ip: dict[str, dict[str, Detail]] = {}
        self._azc: AsyncZeroconf | None = None
        self._browser: AsyncServiceBrowser | None = None
        self._tasks: set[asyncio.Task] = set()

    async def start(self) -> None:
        self._azc = AsyncZeroconf(ip_version=IPVersion.V4Only)
        self._browser = AsyncServiceBrowser(self._azc.zeroconf, list(SERVICE_TYPES), handlers=[self._on_change])

    async def close(self) -> None:
        if self._browser:
            await self._browser.async_cancel()
        if self._azc:
            await self._azc.async_close()

    def details(self, ip: str) -> list[Detail]:
        return list(self._by_ip.get(ip, {}).values())

    def forget(self, ip: str) -> None:
        """Drop what an IP announced, because a different Device now has that IP."""
        self._by_ip.pop(ip, None)

    def _on_change(self, zeroconf, service_type: str, name: str, state_change: ServiceStateChange) -> None:
        if state_change in (ServiceStateChange.Added, ServiceStateChange.Updated):
            task = asyncio.ensure_future(self._resolve(service_type, name))
            self._tasks.add(task)
            task.add_done_callback(self._tasks.discard)

    async def _resolve(self, service_type: str, name: str) -> None:
        info = AsyncServiceInfo(service_type, name)
        try:
            if not await info.async_request(self._azc.zeroconf, 3000):
                return
        except Exception:
            log.debug("could not resolve %s", name, exc_info=True)
            return
        props = {
            k.decode(errors="replace"): (v or b"").decode(errors="replace")
            for k, v in info.properties.items()
            if isinstance(k, bytes)
        }
        found = details_for(service_type, name, info.server, props)
        for ip in info.parsed_addresses(IPVersion.V4Only):
            self._remember(ip, found)

    def _remember(self, ip: str, found: list[Detail]) -> None:
        known = self._by_ip.setdefault(ip, {})
        for detail in found:
            current = known.get(detail.key)
            if current is None or detail.rank() <= current.rank():
                known[detail.key] = detail
