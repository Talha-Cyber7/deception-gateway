"""Bounded in-memory state plus an append-only evidence log on disk.

Every collection here has a cap, so an attacker can't grow the gateway's
memory without limit (and take the protected MCP server down with it).
"""
from __future__ import annotations

import datetime
import json
import logging
import os
import time
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from typing import Any

from .config import Limits, Storage, Trap
from .identity import Caller

log = logging.getLogger("gateway")

MAX_EVENTS_IN_MEMORY = 500
MAX_ISSUED_VALUES = 100_000
MAX_DECOY_CACHE = 200


def iso(ts: float) -> str:
    return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).isoformat(timespec="seconds")


def clip(value: Any, limit: int) -> Any:
    """A JSON-safe copy of value whose serialized size stays under limit bytes."""
    text = json.dumps(value, default=str, ensure_ascii=False)
    if len(text) <= limit:
        return json.loads(text)
    return {"_truncated": True, "original_bytes": len(text), "preview": text[:limit]}


class JsonlLog:
    """Append-only JSON-lines file with one rotated backup, for SIEM forwarders."""

    def __init__(self, path: str, max_bytes: int):
        self.path = path
        self.max_bytes = max_bytes
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)

    def write(self, record: dict) -> None:
        try:
            if os.path.exists(self.path) and os.path.getsize(self.path) > self.max_bytes:
                os.replace(self.path, self.path + ".1")
            with open(self.path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, default=str, ensure_ascii=False) + "\n")
        except OSError as exc:
            log.warning("could not write %s: %s", self.path, exc)

    def read(self) -> list[dict]:
        records = []
        for path in (self.path + ".1", self.path):
            if not os.path.exists(path):
                continue
            with open(path, encoding="utf-8") as fh:
                for line in fh:
                    try:
                        records.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue
        return records


@dataclass
class Tracked:
    key: str
    kind: str
    label: str
    ip: str
    first_seen: float
    last_seen: float
    requests: deque = field(default_factory=deque)
    pattern_hits: deque = field(default_factory=deque)  # (time, score)
    last_alert: dict = field(default_factory=dict)      # rule -> time


@dataclass
class TrapRecord:
    key: str
    kind: str
    label: str
    ip: str
    rule: str
    reason: str
    trapped_at: float
    expires_at: float
    history: deque
    turns: int = 0
    released: bool = False
    false_positive: bool = False
    external_alerts: list = field(default_factory=list)
    decoy_cache: OrderedDict = field(default_factory=OrderedDict)

    def summary(self, now: float) -> dict:
        return {
            "key": self.key, "kind": self.kind, "label": self.label, "ip": self.ip,
            "rule": self.rule, "reason": self.reason,
            "trapped_at": iso(self.trapped_at), "expires_at": iso(self.expires_at),
            "active": not self.released and self.expires_at > now,
            "released": self.released, "false_positive": self.false_positive,
            "turns": self.turns, "external_alerts": len(self.external_alerts),
        }


class Store:
    def __init__(self, limits: Limits, trap: Trap, storage: Storage):
        self.limits = limits
        self.trap_ttl = trap.ttl_seconds
        self.tracked: OrderedDict[str, Tracked] = OrderedDict()
        self.traps: OrderedDict[str, TrapRecord] = OrderedDict()
        self.aliases: dict[str, str] = {}
        self.ip_requests: OrderedDict[str, deque] = OrderedDict()
        self.events: deque = deque(maxlen=MAX_EVENTS_IN_MEMORY)
        self.credentials: OrderedDict[str, dict] = OrderedDict()  # caller key -> issued credentials
        self.issued: OrderedDict[str, dict] = OrderedDict()       # credential value -> who got it
        self.stats = {"requests": 0, "alerts": 0, "blocked": 0, "decoys_served": 0,
                      "traps_total": 0, "false_positives": 0, "released": 0, "alerts_dropped": 0}
        self.events_log = JsonlLog(os.path.join(storage.data_dir, "events.jsonl"), storage.max_log_bytes)
        self.credentials_log = JsonlLog(os.path.join(storage.data_dir, "issued_credentials.jsonl"), storage.max_log_bytes)
        self._load_issued()

    # --- callers ---------------------------------------------------------
    def track(self, caller: Caller) -> Tracked:
        now = time.time()
        entry = self.tracked.get(caller.key)
        if entry is None:
            entry = Tracked(caller.key, caller.kind, caller.label, caller.ip, now, now)
            self.tracked[caller.key] = entry
            while len(self.tracked) > self.limits.max_tracked_identities:
                self.tracked.popitem(last=False)
        else:
            entry.last_seen = now
            entry.ip = caller.ip
            self.tracked.move_to_end(caller.key)
        return entry

    def count_ip_request(self, ip: str, window: float) -> int:
        now = time.time()
        times = self.ip_requests.get(ip)
        if times is None:
            times = self.ip_requests[ip] = deque()
            while len(self.ip_requests) > self.limits.max_tracked_identities:
                self.ip_requests.popitem(last=False)
        else:
            self.ip_requests.move_to_end(ip)
        times.append(now)
        while times and now - times[0] > window:
            times.popleft()
        return len(times)

    # --- traps -----------------------------------------------------------
    def trap_for(self, caller: Caller) -> TrapRecord | None:
        key = self.aliases.get(caller.key, caller.key)
        record = self.traps.get(key)
        if record is None or record.released:
            return None
        if record.expires_at <= time.time():
            record.released = True
            log.info("trap on %s expired after %ss", record.label, self.trap_ttl)
            return None
        return record

    def trap(self, caller: Caller, rule: str, reason: str) -> TrapRecord:
        existing = self.trap_for(caller)
        if existing:
            return existing
        now = time.time()
        record = TrapRecord(caller.key, caller.kind, caller.label, caller.ip, rule, reason, now, now + self.trap_ttl,
                            deque(maxlen=self.limits.max_history_per_session))
        self.traps.pop(caller.key, None)
        self.traps[caller.key] = record
        while len(self.traps) > self.limits.max_trapped_sessions:
            old_key, _ = self.traps.popitem(last=False)
            for alias in [a for a, target in self.aliases.items() if target == old_key]:
                del self.aliases[alias]
        self.stats["traps_total"] += 1
        return record

    def alias(self, alias_key: str, trap_key: str) -> None:
        if len(self.aliases) >= self.limits.max_trapped_sessions * 10:
            self.aliases.pop(next(iter(self.aliases)))
        self.aliases[alias_key] = trap_key

    def trapped_key_for_ip(self, ip: str, exclude: str) -> str | None:
        now = time.time()
        for record in reversed(self.traps.values()):
            if record.ip == ip and record.key != exclude and not record.released and record.expires_at > now:
                return record.key
        return None

    def release(self, key: str, false_positive: bool) -> bool:
        record = self.traps.get(key)
        if record is None:
            return False
        if not record.released:
            record.released = True
            self.stats["released"] += 1
        if false_positive and not record.false_positive:
            record.false_positive = True
            self.stats["false_positives"] += 1
        return True

    def record_turn(self, record: TrapRecord, request: Any, response: Any) -> None:
        limit = self.limits.max_logged_payload_bytes
        record.history.append({"time": iso(time.time()), "request": clip(request, limit), "response": clip(response, limit)})
        record.turns += 1

    # --- events ----------------------------------------------------------
    def add_event(self, event: dict) -> None:
        self.events.append(event)
        self.events_log.write(event)

    # --- issued decoy credentials ------------------------------------------
    def _load_issued(self) -> None:
        for record in self.credentials_log.read()[-MAX_ISSUED_VALUES:]:
            for value in record.get("values", []):
                self.issued[value] = record

    def register_credentials(self, caller: Caller, creds: dict, real_canary: bool) -> None:
        self.credentials[caller.key] = creds
        while len(self.credentials) > MAX_ISSUED_VALUES // 4:
            self.credentials.popitem(last=False)
        record = {"time": iso(time.time()), "key": caller.key, "label": caller.label, "ip": caller.ip,
                  "real_canary": real_canary, "values": sorted(set(creds.values()))}
        for value in record["values"]:
            self.issued[value] = record
            self.issued.move_to_end(value)
        while len(self.issued) > MAX_ISSUED_VALUES:
            self.issued.popitem(last=False)
        self.credentials_log.write(record)

    def find_issued(self, text: str) -> list[dict]:
        """Every issuance whose credential value appears anywhere in text."""
        found, seen = [], set()
        for value, record in self.issued.items():
            if len(value) >= 12 and value in text and id(record) not in seen:
                seen.add(id(record))
                found.append(record)
        return found

    # --- views -------------------------------------------------------------
    def summary(self) -> dict:
        now = time.time()
        sessions = [record.summary(now) for record in reversed(self.traps.values())]
        return {
            "stats": {**self.stats, "trapped_now": sum(1 for s in sessions if s["active"]),
                      "turns_wasted": sum(s["turns"] for s in sessions)},
            "sessions": sessions,
            "events": list(reversed(self.events))[:100],
        }

    def detail(self, key: str) -> dict | None:
        record = self.traps.get(key)
        if record is None:
            return None
        return {**record.summary(time.time()), "history": list(record.history),
                "credentials": self.credentials.get(key), "external_alerts": record.external_alerts}

    def reset(self) -> None:
        self.tracked.clear()
        self.traps.clear()
        self.aliases.clear()
        self.ip_requests.clear()
        self.events.clear()
        for key in self.stats:
            self.stats[key] = 0
