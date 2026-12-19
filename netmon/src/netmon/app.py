"""HTTP: the page, the Device list as JSON, and the user's edits (Nickname, Device Type, Forget)."""

from __future__ import annotations

import hashlib
import re
import time
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .config import Config
from .model import DEVICE_TYPES, SLOT_SECONDS
from .scanner import Scanner
from .store import Store
from .views import Context, device_view, devices_csv, merge_same_device

STATIC = Path(__file__).parent / "static"
# Changes whenever the page's files change, so open pages can tell they are out of date and reload.
PAGE_VERSION = hashlib.sha256(b"".join(p.read_bytes() for p in sorted(STATIC.iterdir()))).hexdigest()[:12]
_MAC = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")


class DeviceEdit(BaseModel):
    # Fields left out are unchanged; null or "" clears the user's value.
    nickname: str | None = Field(default=None, max_length=64)
    type: str | None = None


def create_app(cfg: Config, store: Store, scanner: Scanner | None = None) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        if scanner:
            await scanner.start()
        yield
        if scanner:
            await scanner.stop()

    app = FastAPI(title="Home Network Monitor", lifespan=lifespan)

    def macs_of_device(mac: str) -> list[str]:
        """Every MAC of the Device that has this one, so edits survive the Device changing MAC."""
        mac = _check_mac(mac)
        for rec in merge_same_device(store.all()):
            if mac in rec.macs:
                return rec.macs
        raise HTTPException(404, "no such Device")

    def scanner_status() -> dict:
        return scanner.status() if scanner else {"problems": []}

    def device_views(status: dict) -> list[dict]:
        ctx = Context(
            now=time.time(),
            offline_after=cfg.offline_after,
            new_for=cfg.new_for,
            gateway=status.get("gateway"),
            scanner_mac=scanner.net.mac if scanner and scanner.net else None,
        )
        return [device_view(rec, ctx) for rec in merge_same_device(store.all())]

    @app.middleware("http")
    async def revalidate_page(request, call_next):
        # The page stays open for days; make browsers check for new versions instead of reusing stale copies.
        response = await call_next(request)
        if not request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-cache"
        return response

    if cfg.only_client:
        @app.middleware("http")
        async def refuse_other_clients(request, call_next):
            # Under Home Assistant the port is open on the LAN, but only its login-checking proxy may use it.
            if request.client is None or request.client.host != cfg.only_client:
                return PlainTextResponse("Open this page from the Home Assistant sidebar.", 403)
            return await call_next(request)

    @app.get("/", include_in_schema=False)
    def index() -> FileResponse:
        return FileResponse(STATIC / "index.html")

    @app.get("/favicon.ico", include_in_schema=False)
    def favicon() -> FileResponse:
        # Some browsers ask for /favicon.ico regardless of the <link>; answer with the SVG instead of a 404.
        return FileResponse(STATIC / "favicon.svg", media_type="image/svg+xml")

    @app.get("/api/devices")
    def list_devices() -> dict:
        status = scanner_status()
        return {
            "page_version": PAGE_VERSION,
            "scanner": status,
            "device_types": DEVICE_TYPES,
            "devices": device_views(status),
        }

    @app.get("/api/devices.csv")
    def export_devices() -> Response:
        filename = f"home-network-devices-{time.strftime('%Y-%m-%d')}.csv"
        return Response(
            # The byte order mark makes Excel read accented names correctly.
            devices_csv(device_views(scanner_status())).encode("utf-8-sig"),
            media_type="text/csv",
            headers={"Content-Disposition": f'attachment; filename="{filename}"', "Cache-Control": "no-store"},
        )

    @app.patch("/api/devices/{mac}")
    def edit_device(mac: str, edit: DeviceEdit) -> dict:
        macs = macs_of_device(mac)
        fields = edit.model_fields_set
        if "type" in fields:
            if edit.type and edit.type not in DEVICE_TYPES:
                raise HTTPException(422, f"type must be one of {', '.join(DEVICE_TYPES)}")
            for m in macs:
                store.set_type_override(m, edit.type or None)
        if "nickname" in fields:
            for m in macs:
                store.set_nickname(m, (edit.nickname or "").strip() or None)
        return {"ok": True}

    @app.get("/api/devices/{mac}/presence")
    def device_presence(mac: str, start: int, end: int) -> dict:
        """Presence Slots in [start, end), Unix times. The page asks for one local day at a time."""
        macs = macs_of_device(mac)
        if not 0 < end - start <= 8 * 86400:
            raise HTTPException(422, "end must be after start, at most 8 days later")
        slots = sorted({slot for m in macs for slot in store.presence(m, start, end)})
        return {"slot_seconds": SLOT_SECONDS, "slots": slots}

    @app.delete("/api/devices/{mac}")
    def forget_device(mac: str) -> dict:
        for m in macs_of_device(mac):
            store.forget(m)
        return {"ok": True}

    app.mount("/static", StaticFiles(directory=STATIC), name="static")
    return app


def _check_mac(mac: str) -> str:
    mac = mac.lower()
    if not _MAC.match(mac):
        raise HTTPException(422, "not a MAC address")
    return mac
