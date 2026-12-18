"""The Scanner's background work: Liveness Sweeps every few seconds, Deep Probes one Device at a time."""

from __future__ import annotations

import asyncio
import logging
import socket
import time

from . import network, nmap, snmp, ssdp
from .config import Config
from .mdns import MdnsWatcher
from .model import Detail
from .network import LocalNet
from .store import Store

log = logging.getLogger(__name__)


class Scanner:
    def __init__(self, cfg: Config, store: Store, mdns: MdnsWatcher | None = None) -> None:
        self.cfg = cfg
        self.store = store
        self.mdns = mdns or MdnsWatcher()
        self.net: LocalNet | None = None
        self.last_sweep: float | None = None
        self.problems: dict[str, str] = {}
        self._ssdp: dict[str, list[Detail]] = {}
        self._ssdp_at = 0.0
        self._ip_holders: dict[str, str] = {}
        self._pruned_at = 0.0
        self._tasks: list[asyncio.Task] = []

    @property
    def subnet(self) -> str | None:
        return self.cfg.subnet or (self.net.subnet if self.net else None)

    async def start(self) -> None:
        self._detect_network()
        try:
            await self.mdns.start()
        except Exception as exc:
            self.problems["mdns"] = f"mDNS discovery is unavailable: {exc}"
        self._tasks = [
            asyncio.create_task(self._loop(self.sweep_once, self.cfg.sweep_interval, "sweep")),
            asyncio.create_task(self._loop(self.probe_next, 2, "probe")),
        ]

    async def stop(self) -> None:
        for task in self._tasks:
            task.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
        await self.mdns.close()

    def status(self) -> dict:
        return {
            "subnet": self.subnet,
            "scanner_ip": self.net.ip if self.net else None,
            "gateway": self.net.gateway if self.net else None,
            "last_sweep": self.last_sweep,
            "problems": list(self.problems.values()),
        }

    async def sweep_once(self) -> None:
        if not self.net:
            self._detect_network()
        if not self.subnet:
            return
        hosts = await nmap.sweep(self.cfg.nmap, self.subnet)
        now = time.time()

        # nmap never reports the MAC of the machine it runs on.
        if self.net and self.net.mac:
            hosts = [h for h in hosts if h.ip != self.net.ip]
            hosts.append(nmap.SweepHost(self.net.ip, self.net.mac, None))

        others_without_mac = [h for h in hosts if not h.mac]
        if others_without_mac and len(others_without_mac) == len(hosts) - 1:
            self.problems["privileges"] = (
                "nmap is not getting MAC addresses, so Devices cannot be identified. "
                "It needs CAP_NET_RAW and CAP_NET_ADMIN: run the Scanner as its Home Assistant app or systemd service."
            )
        else:
            self.problems.pop("privileges", None)

        for host in hosts:
            if not host.mac:
                continue
            if self._ip_holders.get(host.ip, host.mac) != host.mac:
                # Announcements are remembered by IP; they belong to the previous holder.
                self.mdns.forget(host.ip)
                self._ssdp.pop(host.ip, None)
            self._ip_holders[host.ip] = host.mac
            self.store.record_sighting(host.mac, host.ip, now)
            if self.net and host.mac == self.net.mac:
                self.store.replace_details(host.mac, "route", [Detail("hostname", socket.gethostname(), "route", "observed")])
            if host.vendor:
                self.store.replace_details(host.mac, "arp", [Detail("vendor", host.vendor, "arp", "observed")])
            for source, found in (("mdns", self.mdns.details(host.ip)), ("ssdp", self._ssdp.get(host.ip))):
                if found:
                    self.store.replace_details(host.mac, source, found)
        self.last_sweep = now
        if now - self._pruned_at >= 3600:
            self.store.prune_presence(now - self.cfg.presence_days * 86400)
            self._pruned_at = now

    async def probe_next(self) -> None:
        """Deep Probe the Device that most needs it, if any is due."""
        now = time.time()
        if now - self._ssdp_at >= self.cfg.ssdp_every:
            await self._refresh_ssdp()
        due = self.store.due_for_probe(now, self.cfg.deep_probe_every, now - self.cfg.offline_after)
        if due:
            await self.probe(due[0])

    async def probe(self, mac: str) -> None:
        rec = self.store.get(mac)
        if rec is None:
            return
        try:
            result = await nmap.probe(self.cfg.nmap, rec.ip, self.cfg.deep_probe_timeout)
        except nmap.ScanError:
            # A failed probe still waits its turn, so one bad Device can't starve the others.
            self.store.mark_probed(mac, time.time())
            raise
        details = result.details + await snmp.query(rec.ip)
        self.store.record_probe(mac, time.time(), details, result.services)

    async def _refresh_ssdp(self) -> None:
        self._ssdp_at = time.time()
        try:
            responses = await ssdp.search()
        except OSError as exc:
            log.warning("SSDP search failed: %s", exc)
            return
        for ip, (server, locations) in responses.items():
            found = await ssdp.describe(ip, server, locations)
            if found:
                self._ssdp[ip] = found

    def _detect_network(self) -> None:
        try:
            self.net = network.detect()
        except Exception as exc:
            self.problems["network"] = f"Could not work out the local network: {exc}"
            return
        self.problems.pop("network", None)
        for i, warning in enumerate(network.warnings(self.net)):
            self.problems[f"network-{i}"] = warning

    async def _loop(self, step, interval: float, name: str) -> None:
        while True:
            started = time.monotonic()
            try:
                await step()
                self.problems.pop(name, None)
            except asyncio.CancelledError:
                raise
            except nmap.ScanError as exc:
                self.problems[name] = str(exc)
            except Exception as exc:
                log.exception("%s failed", name)
                self.problems[name] = f"{name} failed: {exc}"
            await asyncio.sleep(max(0.0, interval - (time.monotonic() - started)))
