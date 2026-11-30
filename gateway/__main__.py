"""Run the gateway: python -m gateway"""
from __future__ import annotations

import logging
import os
import secrets

import uvicorn

from . import __version__
from .app import build
from .config import load_settings

MODE_HINTS = {
    "monitor": "detect + alert only; real traffic is never altered (canary calls still get decoys)",
    "enforce": "rule actions applied: canary callers are trapped in the tarpit",
}


def main() -> None:
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO").upper(),
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    settings = load_settings()
    from_env = bool(os.environ.get("ADMIN_TOKEN") or settings.admin.token)
    token = os.environ.get("ADMIN_TOKEN") or settings.admin.token or secrets.token_urlsafe(24)
    app = build(settings, token)

    sockets = [uvicorn.Config(app, host=settings.listen.host, port=settings.listen.port).bind_socket()]
    if settings.admin.port:
        sockets.append(uvicorn.Config(app, host=settings.admin.host, port=settings.admin.port).bind_socket())

    shown_host = "localhost" if settings.listen.host in ("0.0.0.0", "::") else settings.listen.host
    lines = [f"\nCryoTrap Deception Gateway v{__version__}  mode={settings.mode.upper()}  ({MODE_HINTS[settings.mode]})",
             f"  MCP endpoint : http://{shown_host}:{settings.listen.port}{settings.upstream.mcp_path}"
             f"  ->  {settings.upstream.url}"]
    if settings.admin.port:
        admin_host = "localhost" if settings.admin.host in ("0.0.0.0", "::") else settings.admin.host
        link = f"http://{admin_host}:{settings.admin.port}/"
        lines.append(f"  Dashboard    : {link}" + ("  (token from ADMIN_TOKEN)" if from_env else f"#token={token}"))
    print("\n".join(lines) + "\n", flush=True)

    config = uvicorn.Config(app, server_header=False, date_header=False, proxy_headers=False, lifespan="on",
                            log_level=os.environ.get("LOG_LEVEL", "info").lower())
    uvicorn.Server(config).run(sockets=sockets)


if __name__ == "__main__":
    main()
