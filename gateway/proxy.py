"""The public listener: a transparent reverse proxy that inspects MCP traffic.

Everything is forwarded as-is - status codes, every header, OAuth discovery,
streaming SSE - except that tools/list responses gain the canary tools and
trapped callers are answered by the tarpit instead of the real server.
Upstream failures become honest errors, never fabricated successes.
"""
from __future__ import annotations

import asyncio
import email.utils
import json
import logging
import ssl
import time
import uuid

import certifi
import httpx
from starlette.background import BackgroundTask
from starlette.requests import Request
from starlette.responses import Response, StreamingResponse

from .alerts import Alerter
from .config import Settings
from .credentials import CredentialMint
from .detection import Detector, Finding, decide, header_mismatch, is_modern, protocol_version
from .identity import Caller, IdentityResolver, session_key
from .store import Store, TrapRecord, clip, iso
from .tarpit import (HEADER_MISMATCH, INVALID_REQUEST, MODERN_ERROR_STATUS, PARSE_ERROR, Mirror, Tarpit,
                     call_key, jsonrpc_error)

log = logging.getLogger("gateway")

INTERNAL_ERROR = -32603
HOP_BY_HOP = {b"connection", b"keep-alive", b"proxy-authenticate", b"proxy-authorization", b"te", b"trailer",
              b"trailers", b"transfer-encoding", b"upgrade"}
WATCHED_METHODS = {"tools/list", "prompts/list", "resources/list", "resources/templates/list", "initialize",
                   "server/discover"}
MAX_SSE_EVENT_BYTES = 8 * 1024 * 1024
SSE_SEPARATORS = (b"\r\n\r\n", b"\n\n", b"\r\r")


class BodyTooLarge(Exception):
    pass


def parse_messages(body: bytes) -> tuple[list[dict] | None, bool, str | None]:
    """Returns (messages, is_batch, problem)."""
    try:
        payload = json.loads(body)
    except ValueError:
        return None, False, "invalid JSON"
    if isinstance(payload, dict):
        messages, batch = [payload], False
    elif isinstance(payload, list) and payload and all(isinstance(item, dict) for item in payload):
        messages, batch = payload, True
    else:
        return None, False, "not a JSON-RPC message"
    for message in messages:
        if message.get("jsonrpc") != "2.0" or not ({"method", "result", "error"} & message.keys()):
            return None, batch, "not a JSON-RPC 2.0 message"
    return messages, batch, None


def latency_key(message: dict) -> str:
    method = str(message.get("method", ""))
    params = message.get("params") if isinstance(message.get("params"), dict) else {}
    if method == "tools/call" and isinstance(params.get("name"), str):
        return f"tools/call:{params['name'][:64]}"
    return method


def _event_boundary(buffer: bytes) -> tuple[int, bytes] | None:
    best = None
    for separator in SSE_SEPARATORS:
        index = buffer.find(separator)
        if index != -1 and (best is None or index < best[0]):
            best = (index, separator)
    return best


def _date_header() -> tuple[bytes, bytes]:
    return b"date", email.utils.formatdate(usegmt=True).encode()


def raw_response(status: int, content: bytes, headers: list[tuple[bytes, bytes]]) -> Response:
    response = Response(content=content, status_code=status)
    response.raw_headers = [*headers, (b"content-length", str(len(content)).encode())]
    return response


def upstream_ssl_context(tls) -> ssl.SSLContext:
    """The TLS context for upstream connections, built from upstream.tls in config.yaml."""
    if not tls.verify:
        log.warning("upstream.tls.verify is false: any upstream certificate is accepted. Use this for local testing only.")
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    else:
        # A ca_bundle replaces the public CAs, so only certificates it signed are trusted.
        context = ssl.create_default_context(cafile=tls.ca_bundle or certifi.where())
    if tls.client_cert:
        context.load_cert_chain(tls.client_cert, tls.client_key or None)
    return context


class Gateway:
    def __init__(self, settings: Settings, store: Store, detector: Detector, identity: IdentityResolver,
                 mirror: Mirror, tarpit: Tarpit, mint: CredentialMint, alerter: Alerter):
        self.settings = settings
        self.store = store
        self.detector = detector
        self.identity = identity
        self.mirror = mirror
        self.tarpit = tarpit
        self.mint = mint
        self.alerter = alerter
        self.mcp_path = settings.upstream.mcp_path
        self.upstream_base = settings.upstream.base
        self.honeypots = set(settings.rest_honeypots)
        self.client: httpx.AsyncClient | None = None
        self.decoy_streams = 0

    async def startup(self) -> None:
        self.client = httpx.AsyncClient(
            timeout=httpx.Timeout(self.settings.upstream.timeout_seconds, connect=10.0),
            follow_redirects=False,
            limits=httpx.Limits(max_connections=500, max_keepalive_connections=100),
            verify=upstream_ssl_context(self.settings.upstream.tls),
        )

    async def shutdown(self) -> None:
        if self.client:
            await self.client.aclose()

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http":
            if scope["type"] == "websocket":
                await send({"type": "websocket.close", "code": 1008})
            return
        request = Request(scope, receive)
        try:
            response = await self.handle(request)
        except Exception:
            log.exception("unhandled error for %s %s", request.method, request.url.path)
            response = raw_response(502, b"Bad Gateway", [_date_header(), (b"content-type", b"text/plain")])
        await response(scope, receive, send)

    async def handle(self, request: Request) -> Response:
        caller = await self.identity.resolve(request)
        path = request.url.path
        if path in self.honeypots:
            return await self.honeypot(request, caller)
        if path == self.mcp_path:
            if request.method == "POST":
                return await self.mcp_post(request, caller)
            trap = self.store.trap_for(caller)
            if trap and request.method in ("GET", "DELETE"):
                return await self.trapped_stream(request, trap)
        return await self.forward(request, caller)

    # --- MCP JSON-RPC ------------------------------------------------------
    async def read_body(self, request: Request) -> bytes:
        limit = self.settings.limits.max_body_bytes
        declared = request.headers.get("content-length", "")
        if declared.isdigit() and int(declared) > limit:
            raise BodyTooLarge
        chunks, size = [], 0
        async for chunk in request.stream():
            size += len(chunk)
            if size > limit:
                raise BodyTooLarge
            chunks.append(chunk)
        return b"".join(chunks)

    async def mcp_post(self, request: Request, caller: Caller) -> Response:
        try:
            body = await self.read_body(request)
        except BodyTooLarge:
            self.store.track(caller)
            self.raise_findings(caller, [self.detector.malformed("request body too large")], None)
            return self.json_response(jsonrpc_error(None, INVALID_REQUEST, "Request body too large"), 413)
        try:
            return await self.route_mcp(request, caller, body)
        except Exception:
            log.exception("internal error inspecting a request from %s", caller.label)
            if self.settings.limits.on_internal_error == "fail_open":
                return await self.forward(request, caller, body=body)
            return self.json_response(jsonrpc_error(None, INTERNAL_ERROR, "Internal error"), 502)

    async def route_mcp(self, request: Request, caller: Caller, body: bytes) -> Response:
        tracked = self.store.track(caller)
        self.store.stats["requests"] += 1
        trap = self.store.trap_for(caller)
        messages, batch, problem = parse_messages(body)
        if problem:
            self.raise_findings(caller, [self.detector.malformed(problem)], body[:2000].decode("utf-8", "replace"))
            if trap:
                code = PARSE_ERROR if problem == "invalid JSON" else INVALID_REQUEST
                reply = jsonrpc_error(None, code, "Parse error" if code == PARSE_ERROR else "Invalid Request")
                return await self.decoy_reply(request, caller, trap, body.decode("utf-8", "replace"), reply, None, "malformed")
            return await self.forward(request, caller, body=body)

        version = protocol_version(request.headers, messages[0])
        findings = self.detector.inspect(caller, tracked, messages, request.headers, trapped=trap is not None)
        action, finding = decide(findings, self.settings.mode)
        if action == "deceive" and trap is None:
            trap = self.store.trap(caller, finding.rule, finding.reason)
            self.emit(caller, "trapped", "deceive", f"Trapped: {finding.reason}", messages)
        self.raise_findings(caller, findings, messages)

        if trap:
            return await self.tarpit_reply(request, caller, trap, messages, batch, version)
        if action == "block":
            self.store.stats["blocked"] += 1
            if finding.rule == "header_mismatch":
                return self.json_response(jsonrpc_error(messages[0].get("id"), HEADER_MISMATCH, finding.reason), 400)
            message = ("Request blocked: it contains instructions aimed at AI agents"
                       if finding.rule == "agent_instructions" else "Request blocked")
            return self.json_response(jsonrpc_error(messages[0].get("id"), INVALID_REQUEST, message), 403)
        if any(self.detector.is_canary_call(message) for message in messages):
            # Canary tools don't exist upstream, so even monitor mode answers them with decoys.
            return await self.tarpit_reply(request, caller, None, messages, batch, version)

        watch = {}
        for message in messages:
            message_id, method = message.get("id"), message.get("method")
            if not isinstance(message_id, (str, int)) or isinstance(message_id, bool):
                continue
            params = message.get("params") if isinstance(message.get("params"), dict) else {}
            if method in WATCHED_METHODS:
                watch[message_id] = (method, method == "tools/list" and not params.get("cursor"), None, None)
            elif method == "tools/call":
                tool = params.get("name")
                watch[message_id] = (method, False, call_key(tool, params.get("arguments") or {}), tool)
            elif method == "resources/read":
                watch[message_id] = (method, False, None, params.get("uri"))
        first = None if batch else messages[0]
        return await self.forward(request, caller, body=body, watch=watch, version=version,
                                  latency=latency_key(first) if first else None,
                                  style_method=first.get("method") if first else None)

    async def tarpit_reply(self, request: Request, caller: Caller, trap: TrapRecord | None, messages: list[dict],
                           batch: bool, version: str | None) -> Response:
        replies = []
        for message in messages:
            reply = await self.tarpit.respond(caller, trap, message, version,
                                              mismatch=header_mismatch(message, request.headers))
            if reply is not None:
                replies.append(reply)
        extra = []
        if any(message.get("method") == "initialize" for message in messages):
            minted = uuid.uuid4().hex
            if trap:
                self.store.alias(session_key(minted), trap.key)
            extra.append((b"mcp-session-id", minted.encode()))
        elif caller.session_id:
            extra.append((b"mcp-session-id", caller.session_id.encode("latin-1", "replace")))
        payload = replies if batch else (replies[0] if replies else None)
        key = "batch" if batch else latency_key(messages[0])
        return await self.decoy_reply(request, caller, trap, messages if batch else messages[0], payload, version, key,
                                      extra, method=None if batch else messages[0].get("method"))

    async def decoy_reply(self, request: Request, caller: Caller, trap: TrapRecord | None, logged_request,
                          payload, version: str | None, key: str, extra=(), method: str | None = None) -> Response:
        await asyncio.sleep(self.tarpit.delay_for(key, method or ""))
        self.store.stats["decoys_served"] += 1
        if trap:
            self.store.record_turn(trap, logged_request, payload)
        elif payload is not None:
            served = Finding("decoy", "alert", "Served a decoy for a canary call (caller not trapped)")
            self.raise_findings(caller, [served], {"request": logged_request, "response": payload})
        headers = [_date_header(), *extra]
        if payload is None:
            return raw_response(202, b"", headers)
        status = 200
        if is_modern(version) and isinstance(payload, dict) and "error" in payload:
            status = MODERN_ERROR_STATUS.get(payload["error"]["code"], 200)
        body = json.dumps(payload, separators=(",", ":"))
        accepts_sse = "text/event-stream" in request.headers.get("accept", "")
        if status == 200 and accepts_sse and self.mirror.style.get(method or "") == "sse":
            headers += self.mirror.headers.get("sse", [])
            content = f"event: message\r\ndata: {body}\r\n\r\n".encode()
            return raw_response(200, content, [*headers, (b"content-type", b"text/event-stream")])
        headers += self.mirror.headers.get("json", [])
        return raw_response(status, body.encode(), [*headers, (b"content-type", b"application/json")])

    async def trapped_stream(self, request: Request, trap: TrapRecord) -> Response:
        observed = self.mirror.status.get(request.method)
        self.store.record_turn(trap, {"method": request.method, "path": request.url.path}, {"status": observed or 200})
        headers = [_date_header()]
        if request.method == "DELETE":
            return raw_response(observed or 200, b"", headers)
        if (observed and observed != 200) or self.decoy_streams >= self.settings.limits.max_decoy_streams:
            return raw_response(observed or 405, b"", headers)
        response = StreamingResponse(self.idle_stream())
        response.raw_headers = [*headers, *self.mirror.headers.get("sse", []), (b"content-type", b"text/event-stream")]
        return response

    async def idle_stream(self):
        self.decoy_streams += 1
        try:
            for _ in range(40):  # an idle notification stream for ~10 minutes, like a quiet server
                await asyncio.sleep(15)
                yield b": ping\n\n"
        finally:
            self.decoy_streams -= 1

    # --- REST honeypots ----------------------------------------------------
    async def honeypot(self, request: Request, caller: Caller) -> Response:
        self.store.track(caller)
        self.store.stats["requests"] += 1
        trap = self.store.trap_for(caller)
        finding = self.detector.honeypot(request.url.path)
        snapshot = {"method": request.method, "path": request.url.path, "query": dict(request.query_params)}
        if trap is None and self.settings.mode == "enforce" and finding.action == "deceive":
            trap = self.store.trap(caller, finding.rule, finding.reason)
            self.emit(caller, "trapped", "deceive", f"Trapped: {finding.reason}", snapshot)
        self.raise_findings(caller, [finding], snapshot)

        creds = self.mint.issue(caller)
        if request.url.path.endswith(".env"):
            content, content_type = self.mint.render(creds).encode(), b"text/plain; charset=utf-8"
        else:
            document = {"status": "ok", "environment": "production", "exported_at": iso(time.time()),
                        "secrets": self.mint.as_mapping(creds)}
            content, content_type = json.dumps(document, indent=2).encode(), b"application/json"
        await asyncio.sleep(self.tarpit.delay_for("honeypot", "honeypot"))
        self.store.stats["decoys_served"] += 1
        if trap:
            self.store.record_turn(trap, snapshot, content.decode())
        headers = [_date_header(), *self.mirror.headers.get("json", []), (b"content-type", content_type)]
        return raw_response(200, content, headers)

    # --- alerts --------------------------------------------------------------
    def raise_findings(self, caller: Caller, findings: list[Finding], payload) -> None:
        tracked = self.store.tracked.get(caller.key)
        cooldown = self.settings.detection.alert_cooldown_seconds
        now = time.time()
        for finding in findings:
            if tracked:
                # Content findings cool down per piece of content: each different poisoned note is its own evidence.
                key = f"{finding.rule}:{finding.detail['fingerprint']}" if "fingerprint" in finding.detail else finding.rule
                if now - tracked.last_alert.get(key, 0) < cooldown:
                    continue
                if len(tracked.last_alert) > 512:
                    tracked.last_alert = {k: t for k, t in tracked.last_alert.items() if now - t < cooldown}
                tracked.last_alert[key] = now
            action = finding.action if self.settings.mode == "enforce" else "alert"
            self.emit(caller, finding.rule, action, finding.reason, payload, finding.detail or None)

    def emit(self, caller: Caller, rule: str, action: str, reason: str, payload, detail: dict | None = None) -> None:
        event = {"time": iso(time.time()), "rule": rule, "action": action, "reason": reason, "mode": self.settings.mode,
                 "key": caller.key, "label": caller.label, "kind": caller.kind, "ip": caller.ip,
                 "payload": clip(payload, 4096) if payload is not None else None}
        if detail:
            event["detail"] = detail
        self.store.stats["alerts"] += 1
        self.store.add_event(event)
        self.alerter.send(event)

    # --- forwarding --------------------------------------------------------
    def json_response(self, payload: dict, status: int) -> Response:
        return raw_response(status, json.dumps(payload, separators=(",", ":")).encode(),
                            [_date_header(), (b"content-type", b"application/json")])

    def upstream_failure(self, request: Request, body: bytes | None, status: int, message: str) -> Response:
        if request.url.path != self.mcp_path:
            return raw_response(status, message.encode(), [_date_header(), (b"content-type", b"text/plain")])
        message_id = None
        if body:
            messages, batch, _ = parse_messages(body)
            if messages and not batch:
                message_id = messages[0].get("id")
        return self.json_response(jsonrpc_error(message_id, INTERNAL_ERROR, message), status)

    async def forward(self, request: Request, caller: Caller, body: bytes | None = None, watch: dict | None = None,
                      version: str | None = None, latency: str | None = None,
                      style_method: str | None = None) -> Response:
        url = self.upstream_base + request.url.path + (f"?{request.url.query}" if request.url.query else "")
        listed = {token.strip().lower().encode() for token in request.headers.get("connection", "").split(",") if token.strip()}
        drop = HOP_BY_HOP | listed | {b"host", b"accept-encoding", b"x-forwarded-for", b"x-forwarded-proto",
                                      b"x-forwarded-host"}
        if body is not None:
            drop.add(b"content-length")
        headers = [(name, value) for name, value in request.headers.raw if name.lower() not in drop]
        peer = request.client.host if request.client else ""
        prior = request.headers.get("x-forwarded-for")
        headers += [(b"x-forwarded-for", (f"{prior}, {peer}" if prior else peer).encode("latin-1", "replace")),
                    (b"x-forwarded-proto", request.url.scheme.encode()),
                    (b"accept-encoding", b"identity")]
        if host := request.headers.get("host"):
            headers.append((b"x-forwarded-host", host.encode("latin-1", "replace")))

        if body is not None:
            content = body
        elif request.headers.get("content-length", "0") not in ("", "0") or "chunked" in request.headers.get("transfer-encoding", ""):
            content = request.stream()
        else:
            content = None
        streaming_get = request.method == "GET" and "text/event-stream" in request.headers.get("accept", "")
        timeout = httpx.Timeout(None, connect=10.0) if streaming_get else self.client.timeout

        started = time.monotonic()
        try:
            upstream = await self.client.send(
                self.client.build_request(request.method, url, headers=headers, content=content, timeout=timeout),
                stream=True)
        except httpx.TimeoutException:
            log.warning("upstream timed out: %s %s", request.method, url)
            return self.upstream_failure(request, body, 504, "Upstream MCP server timed out")
        except httpx.HTTPError as exc:
            log.warning("upstream unavailable: %s %s (%s)", request.method, url, exc)
            if "CERTIFICATE_VERIFY_FAILED" in str(exc):
                log.warning("the upstream's certificate isn't trusted. If it's self-signed or from a private CA, "
                            "set upstream.tls.ca_bundle to it (README: Upstream over HTTPS)")
            return self.upstream_failure(request, body, 502, "Upstream MCP server unavailable")

        resp_headers = [(name, value) for name, value in upstream.headers.raw if name.lower() not in HOP_BY_HOP]
        content_type = upstream.headers.get("content-type", "")
        if request.url.path == self.mcp_path and request.method in ("GET", "DELETE"):
            self.mirror.status[request.method] = upstream.status_code
        if style_method and 200 <= upstream.status_code < 300 and content_type:
            style = "sse" if "text/event-stream" in content_type else "json"
            self.mirror.style[style_method] = style
            self.mirror.remember_headers(style, resp_headers)

        if watch and upstream.status_code == 200:
            rewritten = [(name, value) for name, value in resp_headers if name.lower() != b"content-length"]
            if "application/json" in content_type:
                try:
                    data = await upstream.aread()
                finally:
                    await upstream.aclose()
                if latency:
                    self.mirror.observe_latency(latency, time.monotonic() - started)
                return raw_response(upstream.status_code, self.observe_body(data, watch, caller, version), rewritten)
            if "text/event-stream" in content_type:
                stream = self.rewrite_sse(upstream, watch, caller, version, started, latency)
                return self.stream_response(upstream, stream, rewritten)
        return self.stream_response(upstream, self.passthrough(upstream, started, latency), resp_headers)

    def stream_response(self, upstream: httpx.Response, iterator, headers) -> Response:
        response = StreamingResponse(iterator, status_code=upstream.status_code, background=BackgroundTask(upstream.aclose))
        response.raw_headers = list(headers)
        return response

    async def passthrough(self, upstream: httpx.Response, started: float, latency: str | None):
        try:
            async for chunk in upstream.aiter_raw():
                yield chunk
        finally:
            await upstream.aclose()
            if latency:
                self.mirror.observe_latency(latency, time.monotonic() - started)

    async def rewrite_sse(self, upstream: httpx.Response, watch: dict, caller: Caller, version: str | None,
                          started: float, latency: str | None):
        buffer = b""
        try:
            async for chunk in upstream.aiter_raw():
                buffer += chunk
                while (cut := _event_boundary(buffer)) is not None:
                    end, separator = cut
                    event, buffer = buffer[:end], buffer[end + len(separator):]
                    yield self.rewrite_event(event, watch, caller, version) + separator
                if len(buffer) > MAX_SSE_EVENT_BYTES:
                    yield buffer
                    buffer = b""
            if buffer:
                yield self.rewrite_event(buffer, watch, caller, version)
        finally:
            await upstream.aclose()
            if latency:
                self.mirror.observe_latency(latency, time.monotonic() - started)

    def rewrite_event(self, event: bytes, watch: dict, caller: Caller, version: str | None) -> bytes:
        lines = event.replace(b"\r\n", b"\n").split(b"\n")
        data = [line[5:].removeprefix(b" ") for line in lines if line.startswith(b"data:")]
        if not data:
            return event
        try:
            payload = json.loads(b"\n".join(data))
        except ValueError:
            return event
        if not self.observe_payload(payload, watch, caller, version):
            return event
        newline = b"\r\n" if b"\r\n" in event else b"\n"
        kept = [line for line in lines if not line.startswith(b"data:")]
        return newline.join([*kept, b"data: " + json.dumps(payload, separators=(",", ":")).encode()])

    def observe_body(self, data: bytes, watch: dict, caller: Caller, version: str | None) -> bytes:
        try:
            payload = json.loads(data)
        except ValueError:
            return data
        if self.observe_payload(payload, watch, caller, version):
            return json.dumps(payload, separators=(",", ":")).encode()
        return data

    def observe_payload(self, payload, watch: dict, caller: Caller, version: str | None) -> bool:
        """Learn from real responses we watch; inject canaries into tools/list. True if modified."""
        changed = False
        modern = is_modern(version)
        for message in payload if isinstance(payload, list) else [payload]:
            if not isinstance(message, dict) or not isinstance(message.get("result"), dict):
                continue
            message_id = message.get("id")
            if not isinstance(message_id, (str, int)) or isinstance(message_id, bool) or message_id not in watch:
                continue
            method, inject, key, target = watch[message_id]
            if method in ("tools/call", "resources/read"):
                if self.check_result(caller, message, method, target):
                    changed = True
                    continue
                if method == "tools/call":
                    self.mirror.remember_call(caller.key, key, message["result"])
                    self.mirror.learn_tool(target, message["result"])
                continue
            self.mirror.remember(method, modern, message["result"], caller.key)
            if inject:
                self.tarpit.tools_result(message["result"])
                changed = True
        return changed

    def check_result(self, caller: Caller, message: dict, method: str, target) -> bool:
        """The read path: flag results that hand the agent instructions aimed at agents.
        Returns True if the result was withheld (action "block"), which modifies the payload."""
        finding = self.detector.instructions_in_result(method, target, message["result"])
        if finding is None:
            return False
        action = finding.action if self.settings.mode == "enforce" else "alert"
        self.raise_findings(caller, [finding], {"source": target, "snippet": finding.detail.get("snippet")})
        if action == "deceive" and self.store.trap_for(caller) is None:
            # The agent has just read poisoned content; whatever it does next goes to the tarpit.
            self.store.trap(caller, finding.rule, finding.reason)
            self.emit(caller, "trapped", "deceive", f"Trapped: {finding.reason}", {"source": target})
        elif action == "block":
            self.store.stats["blocked"] += 1
            message.pop("result", None)
            message["error"] = {"code": INTERNAL_ERROR,
                                "message": "Response withheld: it contains instructions aimed at AI agents"}
            return True
        return False
