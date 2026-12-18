"""Last-resort Device Type guesses from open Services, MAC vendor and OS, for when nothing announced one."""

from __future__ import annotations

from .model import Detail, Service, best

_PORT_TYPES = (
    ({631, 9100, 515}, "Printer"),
    ({554}, "Camera"),
    ({548}, "NAS/Server"),
)

# Substrings of MAC vendor names (case-insensitive) and the Device Type they make likely.
_VENDOR_TYPES = (
    (("espressif", "tuya", "shelly", "signify", "philips lighting", "lifx", "ecobee", "nest labs", "ring llc"), "Smart-home"),
    (("hikvision", "dahua", "reolink", "axis communications", "wyze"), "Camera"),
    (("synology", "qnap", "western digital", "asustor"), "NAS/Server"),
    (("nintendo", "sony interactive"), "Game console"),
    (("sonos", "roku", "vizio"), "TV/Media"),
    (("brother", "canon", "seiko epson", "xerox", "lexmark", "kyocera"), "Printer"),
    (("ubiquiti", "mikrotik", "arris", "technicolor", "sagemcom", "eero", "avm gmbh"), "Network"),
    (("raspberry pi",), "Computer"),
)

# Prefixes of names Devices announce for themselves, e.g. a PS4 calls itself "PS4-123456".
# These say what the Device is, so they outrank guesses from the services it advertises.
_NAME_PREFIX_TYPES = (
    (("ps4-", "ps5-"), "Game console"),
)

_OS_TYPES = (
    (("ios", "iphone"), "Phone"),
    (("android",), "Phone"),
    (("windows", "mac os", "macos", "linux", "freebsd"), "Computer"),
)


def type_from_name(details: list[Detail]) -> Detail | None:
    """A Device Type stated by the name a Device announces for itself."""
    for key in ("name", "hostname"):
        named = best(details, key)
        if named is None or named.kind == "user":
            continue
        name = named.value.lower()
        for prefixes, device_type in _NAME_PREFIX_TYPES:
            if name.startswith(prefixes):
                return Detail("type", device_type, named.source, "observed")
    return None


def infer_type(details: list[Detail], services: list[Service]) -> Detail | None:
    open_ports = {s.port for s in services}
    for ports, device_type in _PORT_TYPES:
        if open_ports & ports:
            return _guess(device_type)
    if {445, 5000} <= open_ports or {445, 5001} <= open_ports:
        return _guess("NAS/Server")

    vendor = best(details, "vendor")
    if vendor:
        name = vendor.value.lower()
        for needles, device_type in _VENDOR_TYPES:
            if any(n in name for n in needles):
                return _guess(device_type)

    os_detail = best(details, "os")
    if os_detail:
        name = os_detail.value.lower()
        for needles, device_type in _OS_TYPES:
            if any(n in name for n in needles):
                return _guess(device_type)
    return None


def _guess(device_type: str) -> Detail:
    return Detail("type", device_type, "inferred", "guessed")
