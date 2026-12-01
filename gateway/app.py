"""Wires the components together. One process serves two listeners:
the public proxy port and the private admin port."""
from __future__ import annotations

import os
import secrets

from .admin import build_admin_app
from .alerts import Alerter
from .config import Settings
from .credentials import CredentialMint
from .detection import Detector
from .identity import IdentityResolver
from .injection import InstructionScanner
from .proxy import Gateway
from .store import Store
from .tarpit import DecoyLLM, Mirror, Tarpit


class PortRouter:
    """Routes each request by the local port it arrived on, so the admin app is
    never reachable through the proxy port (not even by a guessed path)."""

    def __init__(self, gateway: Gateway, admin_app, admin_port: int):
        self.gateway = gateway
        self.admin_app = admin_app
        self.admin_port = admin_port

    async def __call__(self, scope, receive, send):
        if scope["type"] == "lifespan":
            await self._lifespan(receive, send)
            return
        local_port = (scope.get("server") or ("", 0))[1]
        if self.admin_app is not None and local_port == self.admin_port:
            await self.admin_app(scope, receive, send)
        else:
            await self.gateway(scope, receive, send)

    async def _lifespan(self, receive, send):
        while True:
            message = await receive()
            if message["type"] == "lifespan.startup":
                try:
                    await self.gateway.startup()
                    await self.gateway.alerter.start()
                except Exception as exc:
                    await send({"type": "lifespan.startup.failed", "message": str(exc)})
                    return
                await send({"type": "lifespan.startup.complete"})
            elif message["type"] == "lifespan.shutdown":
                await self.gateway.alerter.stop()
                await self.gateway.shutdown()
                await send({"type": "lifespan.shutdown.complete"})
                return


def load_secret(data_dir: str) -> bytes:
    """Per-installation secret that keeps each caller's decoy credentials stable across restarts."""
    if env := os.environ.get("GATEWAY_SECRET"):
        return env.encode()
    path = os.path.join(data_dir, "secret.key")
    if os.path.exists(path):
        with open(path, "rb") as fh:
            return fh.read()
    os.makedirs(data_dir, exist_ok=True)
    secret = secrets.token_bytes(32)
    with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as fh:
        fh.write(secret)
    return secret


def build(settings: Settings, admin_token: str) -> PortRouter:
    store = Store(settings.limits, settings.trap, settings.storage)
    mirror = Mirror()
    mint = CredentialMint(settings, store, load_secret(settings.storage.data_dir))
    tarpit = Tarpit(settings, mirror, mint, DecoyLLM(settings))
    alerter = Alerter(settings.alerts.webhook_url, store)
    canary_names = {tool.name for tool in settings.canary_tools}
    scanner = InstructionScanner(settings.detection.agent_instructions.min_score,
                                 known_tools=lambda: set(mirror.tools) | canary_names)
    gateway = Gateway(settings, store, Detector(settings, store, scanner), IdentityResolver(settings.identity), mirror,
                      tarpit, mint, alerter)
    admin_app = build_admin_app(settings, store, alerter, admin_token) if settings.admin.port else None
    return PortRouter(gateway, admin_app, settings.admin.port)
