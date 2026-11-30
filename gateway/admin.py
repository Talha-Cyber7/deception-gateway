"""The admin listener: SOC dashboard and API, on its own port (127.0.0.1 by default).

Nothing here is reachable through the proxy port. Every API call needs the
admin token, and the dashboard is served with a strict Content-Security-Policy.
"""
from __future__ import annotations

import hmac
import json
import time
from pathlib import Path

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import FileResponse, JSONResponse, Response
from starlette.routing import Route

from . import __version__
from .alerts import Alerter
from .config import Settings
from .store import Store, iso

STATIC = Path(__file__).parent / "static"
STATIC_FILES = {"dashboard.js": "text/javascript; charset=utf-8", "dashboard.css": "text/css; charset=utf-8",
                "logo.png": "image/png"}
SECURITY_HEADERS = [
    (b"content-security-policy", b"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
                                 b"img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"),
    (b"x-content-type-options", b"nosniff"),
    (b"referrer-policy", b"no-referrer"),
    (b"x-frame-options", b"DENY"),
    (b"cache-control", b"no-store"),
]
MAX_ADMIN_BODY = 262_144


class SecurityHeaders:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        async def with_headers(message):
            if message["type"] == "http.response.start":
                message["headers"] = [*message.get("headers", []), *SECURITY_HEADERS]
            await send(message)

        await self.app(scope, receive, with_headers if scope["type"] == "http" else send)


def build_admin_app(settings: Settings, store: Store, alerter: Alerter, token: str):
    expected = f"Bearer {token}".encode()

    def guarded(handler):
        async def wrapper(request: Request):
            if not hmac.compare_digest(request.headers.get("authorization", "").encode(), expected):
                return JSONResponse({"error": "unauthorized"}, status_code=401)
            return await handler(request)
        return wrapper

    async def read_json(request: Request) -> dict:
        body = (await request.body())[:MAX_ADMIN_BODY]
        try:
            data = json.loads(body or b"{}")
        except ValueError:
            return {}
        return data if isinstance(data, dict) else {}

    async def index(request: Request):
        return FileResponse(STATIC / "dashboard.html", media_type="text/html; charset=utf-8")

    async def static(request: Request):
        name = request.path_params["name"]
        if name not in STATIC_FILES:
            return Response(status_code=404)
        return FileResponse(STATIC / name, media_type=STATIC_FILES[name])

    async def healthz(request: Request):
        return JSONResponse({"status": "ok"})

    async def summary(request: Request):
        return JSONResponse({"version": __version__, "mode": settings.mode, "upstream": settings.upstream.url,
                             **store.summary()})

    async def session(request: Request):
        detail = store.detail(request.query_params.get("key", ""))
        return JSONResponse(detail) if detail else JSONResponse({"error": "not found"}, status_code=404)

    async def release(request: Request):
        data = await read_json(request)
        released = store.release(str(data.get("key", "")), bool(data.get("false_positive")))
        return JSONResponse({"released": released}, status_code=200 if released else 404)

    async def reset(request: Request):
        store.reset()
        return JSONResponse({"status": "cleared"})

    async def lookup(request: Request):
        return JSONResponse({"matches": store.find_issued(request.query_params.get("value", ""))})

    async def credential_alert(request: Request):
        """Ingest any external alert JSON (Thinkst Canarytokens, CloudTrail, GuardDuty...).

        Any decoy credential found in it is traced back to the caller it was issued to.
        """
        raw = (await request.body())[:MAX_ADMIN_BODY].decode("utf-8", "replace")
        matches = store.find_issued(raw)
        for match in matches:
            record = store.traps.get(match["key"])
            if record is not None and len(record.external_alerts) < 50:
                record.external_alerts.append({"time": iso(time.time()), "preview": raw[:2000]})
            event = {"time": iso(time.time()), "rule": "credential_used", "action": "alert", "mode": settings.mode,
                     "reason": "A decoy credential issued to this caller was used outside the gateway",
                     "key": match["key"], "label": match["label"], "kind": "external", "ip": match["ip"],
                     "payload": raw[:2000]}
            store.add_event(event)
            alerter.send(event)
        return JSONResponse({"matched": len(matches), "callers": [match["label"] for match in matches]})

    routes = [
        Route("/", index),
        Route("/healthz", healthz),
        Route("/static/{name}", static),
        Route("/api/summary", guarded(summary)),
        Route("/api/session", guarded(session)),
        Route("/api/session/release", guarded(release), methods=["POST"]),
        Route("/api/reset", guarded(reset), methods=["POST"]),
        Route("/api/credentials/lookup", guarded(lookup)),
        Route("/api/credentials/alert", guarded(credential_alert), methods=["POST"]),
    ]
    return SecurityHeaders(Starlette(routes=routes))
