"""Alert delivery: console log, plus an optional Slack or Discord webhook.

Attacker-controlled text is escaped so a payload can't ping @channel /
@everyone, and webhook posts go through a bounded queue so an attack can't
pile up unbounded background tasks.
"""
from __future__ import annotations

import asyncio
import json
import logging
from urllib.parse import urlsplit

import httpx

from .store import Store

log = logging.getLogger("gateway")


def slack_escape(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


class Alerter:
    def __init__(self, webhook_url: str, store: Store):
        self.webhook_url = webhook_url.strip()
        host = urlsplit(self.webhook_url).hostname or ""
        self.discord = host.endswith(("discord.com", "discordapp.com"))
        self.store = store
        self.queue: asyncio.Queue | None = None
        self.worker: asyncio.Task | None = None

    async def start(self) -> None:
        if self.webhook_url:
            self.queue = asyncio.Queue(maxsize=200)
            self.worker = asyncio.create_task(self._drain())

    async def stop(self) -> None:
        if self.worker:
            self.worker.cancel()

    def send(self, event: dict) -> None:
        log.warning("[%s] %s | %s | %s", event["action"].upper(), event["rule"], event["label"], event["reason"])
        if self.queue is None:
            return
        try:
            self.queue.put_nowait(event)
        except asyncio.QueueFull:
            self.store.stats["alerts_dropped"] += 1

    def _format(self, event: dict) -> dict:
        preview = json.dumps(event.get("payload"), default=str)[:500] if event.get("payload") is not None else ""
        lines = [f"Deception gateway: {event['action']} ({event['rule']})",
                 f"Caller: {event['label']} from {event['ip']}",
                 f"Reason: {event['reason']}"]
        if preview:
            lines.append(f"Payload: {preview}")
        text = "\n".join(lines)
        if self.discord:
            return {"content": text[:1900], "allowed_mentions": {"parse": []}}
        return {"text": slack_escape(text)}

    async def _drain(self) -> None:
        async with httpx.AsyncClient(timeout=5.0) as client:
            while True:
                event = await self.queue.get()
                try:
                    await client.post(self.webhook_url, json=self._format(event))
                except Exception as exc:
                    log.warning("alert webhook failed: %s", exc)
