"""Detection rules. They only produce Findings; the proxy decides what to do.

Canary calls are the high-signal rule. Pattern, velocity and agent-instruction
rules are heuristics, so by default they raise alerts instead of trapping anyone.
"""
from __future__ import annotations

import base64
import binascii
import re
import time
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field

from .config import Settings
from .identity import Caller
from .injection import InstructionScanner, ScanResult
from .store import Store, Tracked

PROTOCOL_VERSION_META = "io.modelcontextprotocol/protocolVersion"
MODERN_PROTOCOL = "2026-07-28"
# Method -> params key mirrored in the Mcp-Name header (MCP 2026-07-28, SEP-2243).
NAME_BEARING = {"tools/call": "name", "prompts/get": "name", "resources/read": "uri"}
_B64_HEADER = re.compile(r"^=\?base64\?(?P<payload>.*)\?=$")
MAX_SCANNED_CHARS = 65_536


@dataclass
class Finding:
    rule: str
    action: str
    reason: str
    detail: dict = field(default_factory=dict)


def protocol_version(headers: Mapping[str, str], message: dict | None) -> str | None:
    if message:
        params = message.get("params")
        meta = params.get("_meta") if isinstance(params, dict) else None
        if isinstance(meta, dict) and isinstance(meta.get(PROTOCOL_VERSION_META), str):
            return meta[PROTOCOL_VERSION_META]
    return headers.get("mcp-protocol-version")


def is_modern(version: str | None) -> bool:
    return bool(version) and version >= MODERN_PROTOCOL


def decode_header_value(value: str | None) -> str | None:
    if value is None:
        return None
    match = _B64_HEADER.match(value)
    if not match:
        return value
    try:
        return base64.b64decode(match["payload"], validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError):
        return value


def header_mismatch(message: dict, headers: Mapping[str, str]) -> str | None:
    """MCP 2026-07-28 requires routing headers that agree with the body.

    Official SDK clients always send matching headers, so a mismatch means
    someone is hand-crafting requests, e.g. to slip a call past header-based
    routing or authorization.
    """
    method = message.get("method")
    if not isinstance(method, str):
        return None
    params = message.get("params") if isinstance(message.get("params"), dict) else {}
    meta = params.get("_meta") if isinstance(params.get("_meta"), dict) else {}
    body_version = meta.get(PROTOCOL_VERSION_META)
    method_header = headers.get("mcp-method")
    if body_version is None and method_header is None:
        return None  # pre-2026 client: no routing headers to compare
    if body_version is not None and headers.get("mcp-protocol-version") != body_version:
        return "MCP-Protocol-Version header does not match the request's protocol version"
    if method_header != method:
        return "Mcp-Method header does not match the request body's method"
    name_key = NAME_BEARING.get(method)
    if name_key and params.get(name_key) is not None:
        if decode_header_value(headers.get("mcp-name")) != params[name_key]:
            return f"Mcp-Name header does not match the request body's {name_key!r}"
    return None


def scanned_values(message: dict) -> Iterator[str]:
    """The attacker-controlled strings worth scanning: tool/prompt arguments and resource URIs."""
    method = message.get("method")
    params = message.get("params") if isinstance(message.get("params"), dict) else {}
    budget = MAX_SCANNED_CHARS

    def walk(value, depth=0):
        nonlocal budget
        if budget <= 0 or depth > 8:
            return
        if isinstance(value, str):
            budget -= len(value)
            yield value
        elif isinstance(value, dict):
            for item in value.values():
                yield from walk(item, depth + 1)
        elif isinstance(value, list):
            for item in value:
                yield from walk(item, depth + 1)

    if method in ("tools/call", "prompts/get"):
        yield from walk(params.get("arguments"))
    elif method == "resources/read" and isinstance(params.get("uri"), str):
        yield params["uri"]


def _quote(text: str, limit: int = 160) -> str:
    return text if len(text) <= limit else text[:limit - 3].rstrip() + "..."


def agent_instructions_finding(rule: str, action: str, where: str, result: ScanResult) -> Finding:
    detail = {"score": result.score, "signals": result.labels, "snippet": result.snippet,
              "fingerprint": result.fingerprint}
    reason = f"Instructions aimed at AI agents {where} ({'; '.join(result.labels)}): \"{_quote(result.snippet)}\""
    if result.hidden_text:
        detail["hidden_text"] = result.hidden_text
        reason += f" Hidden text decoded: \"{_quote(result.hidden_text)}\""
    return Finding(rule, action, reason, detail)


class Detector:
    def __init__(self, settings: Settings, store: Store, scanner: InstructionScanner | None = None):
        self.settings = settings
        self.store = store
        self.canary_names = {tool.name for tool in settings.canary_tools}
        self.rules = [(rule, re.compile(rule.regex)) for rule in settings.detection.patterns.rules]
        self.scanner = scanner or InstructionScanner(settings.detection.agent_instructions.min_score,
                                                     known_tools=lambda: self.canary_names)

    def is_canary_call(self, message: dict) -> bool:
        params = message.get("params")
        return (message.get("method") == "tools/call" and isinstance(params, dict)
                and params.get("name") in self.canary_names)

    def malformed(self, problem: str) -> Finding:
        return Finding("malformed", self.settings.detection.malformed.action, f"Malformed request: {problem}")

    def honeypot(self, path: str) -> Finding:
        return Finding("honeypot", self.settings.detection.honeypot.action, f"Requested honeypot path {path}")

    def inspect(self, caller: Caller, tracked: Tracked, messages: list[dict], headers: Mapping[str, str],
                trapped: bool) -> list[Finding]:
        cfg = self.settings.detection
        now = time.time()
        findings: list[Finding] = []

        velocity = cfg.velocity
        tracked.requests.append(now)
        while tracked.requests and now - tracked.requests[0] > velocity.window_seconds:
            tracked.requests.popleft()
        if len(tracked.requests) > velocity.max_requests:
            findings.append(Finding("velocity", velocity.action,
                                    f"{len(tracked.requests)} requests in {velocity.window_seconds}s"))
        ip_count = self.store.count_ip_request(caller.ip, velocity.window_seconds)
        if ip_count > velocity.max_requests_per_ip:
            findings.append(Finding("ip_velocity", velocity.action,
                                    f"{ip_count} requests in {velocity.window_seconds}s from {caller.ip} across identities"))

        for message in messages:
            if self.is_canary_call(message):
                name = message["params"]["name"]
                findings.append(Finding("canary", cfg.canary.action, f"Called canary tool {name}", {"tool": name}))
            if problem := header_mismatch(message, headers):
                findings.append(Finding("header_mismatch", cfg.header_mismatch.action, problem))
            for value in scanned_values(message):
                for rule, regex in self.rules:
                    if regex.search(value):
                        tracked.pattern_hits.append((now, rule.score))
                        findings.append(Finding("pattern", cfg.patterns.action, f"Pattern: {rule.name}",
                                                {"pattern": rule.name, "score": rule.score}))
            if finding := self.instructions_in_arguments(message):
                findings.append(finding)

        patterns = cfg.patterns
        while tracked.pattern_hits and now - tracked.pattern_hits[0][0] > patterns.window_seconds:
            tracked.pattern_hits.popleft()
        score = sum(hit_score for _, hit_score in tracked.pattern_hits)
        if any(f.rule == "pattern" for f in findings) and score >= patterns.escalate_score:
            findings.append(Finding("risk", patterns.escalate_action,
                                    f"Risk score {score} reached {patterns.escalate_score} within {patterns.window_seconds}s"))

        if not trapped and caller.kind in ("session", "ip"):
            if other := self.store.trapped_key_for_ip(caller.ip, exclude=caller.key):
                findings.append(Finding("trap_evasion", cfg.trap_evasion.action,
                                        f"New identity from the IP of trapped caller {self.store.traps[other].label}",
                                        {"trapped_key": other}))
        return findings

    def instructions_in_arguments(self, message: dict) -> Finding | None:
        """The write path: an agent sending text written for agents, e.g. into a memory, ticket or note."""
        method = message.get("method")
        params = message.get("params") if isinstance(message.get("params"), dict) else {}
        if method not in ("tools/call", "prompts/get") or params.get("name") in self.canary_names:
            return None
        result = self.scanner.scan_value(params.get("arguments"))
        if result is None:
            return None
        finding = agent_instructions_finding("agent_instructions", self.settings.detection.agent_instructions.in_arguments.action,
                                             f"in arguments to {params.get('name')}", result)
        finding.detail["tool"] = params.get("name")
        return finding

    def instructions_in_result(self, method: str, target, result_value) -> Finding | None:
        """The read path: a tool result or resource handing an agent text written for agents."""
        parts = []
        if method == "tools/call" and isinstance(result_value, dict):
            parts = [result_value.get("content"), result_value.get("structuredContent")]
        elif method == "resources/read" and isinstance(result_value, dict):
            parts = [[item.get("text") for item in result_value.get("contents") or [] if isinstance(item, dict)]]
        result = self.scanner.scan_value(parts)
        if result is None:
            return None
        what = f"in the result of {target}" if method == "tools/call" else f"in resource {target}"
        finding = agent_instructions_finding("agent_instructions_result",
                                             self.settings.detection.agent_instructions.in_results.action, what, result)
        finding.detail["source"] = target
        return finding


def decide(findings: list[Finding], mode: str) -> tuple[str | None, Finding | None]:
    """Strongest action wins; monitor mode never alters real traffic."""
    if mode != "enforce":
        return None, None
    for action in ("block", "deceive"):
        for finding in findings:
            if finding.action == action:
                return action, finding
    return None, None
