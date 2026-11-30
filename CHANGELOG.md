# Changelog

## 0.3.1

- CryoTrap branding: logo and "CryoTrap Security" in the dashboard header and favicon, and in the
  startup banner.
- README: banner, real screenshots (terminal and dashboard), architecture diagram, a slot for the demo
  video, and an About CryoTrap section.
- Dashboard: an open session replay no longer blinks when the page refreshes every 2 seconds.
- Demo agent: `--pace SECONDS` pauses between steps, for live demos and recordings.

## 0.3.0

A rebuild that keeps the idea (canary tools, a tarpit, a replay dashboard) and makes it safe to put
in front of a real MCP server. It's now a small package (`gateway/`), run with `python -m gateway`.

### Security
- The dashboard and admin API moved to their own listener (127.0.0.1:8091 by default), behind a token.
  Nothing about the gateway is reachable from the proxy port: no dashboard, no `/api/*`, no Swagger
  docs, and no `server: uvicorn` header on responses the gateway generates itself.
- Fixed a stored XSS: the dashboard renders everything with `textContent` and is served with a strict
  Content-Security-Policy. A regression test drives a real browser.
- Slack and Discord alerts escape attacker text, so a payload can't trigger `@channel` / `@everyone`.
- Memory is bounded everywhere: request body size, tracked callers, trapped sessions, history per
  session, and logged payload size.

### Correct proxying
- Status codes and headers pass through unchanged, including `401` with `WWW-Authenticate`, so OAuth
  works. Every other path is proxied too, including `/.well-known/*` for OAuth discovery.
- All MCP headers are forwarded (`MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name`, `Last-Event-ID`...).
  Clients are no longer downgraded from protocol 2026-07-28 to 2025-11-25.
- Upstream failures return honest JSON-RPC errors (502/504) instead of a fabricated
  `{"status": "real_backend_ok"}` or a placeholder tool list.
- SSE streams through as it arrives instead of being buffered. The read timeout defaults to 120s.
- Malformed input is answered by the upstream itself (no more gateway 500s) and raises an alert.

### Detection
- New default: `mode: monitor` (detect and alert, never alter real traffic). Use `mode: enforce` to
  apply rule actions.
- Every rule has an action (`deceive` / `block` / `alert`). Only canary calls and honeypot paths
  trap by default.
- Pattern rules scan only tool arguments and resource URIs, use tighter regexes, and add to a risk
  score instead of trapping on first match. The velocity limit is now 120 requests per minute per
  caller, alert-only.
- New: MCP 2026-07-28 routing headers that disagree with the request body are blocked (`-32020`).
- New: trap-evasion alert when a new identity appears on the IP of a trapped caller.
- Traps expire (`trap.ttl_seconds`). Analysts can release a session or mark it as a false positive.

### Identity
- Traps follow the strongest identity available: verified OAuth subject (optional JWKS verification),
  then bearer token, API key, MCP session, and finally IP. The 2026-07-28 spec removed `Mcp-Session-Id`.
- `X-Forwarded-For` is trusted only from configured `identity.trusted_proxies`.

### Tarpit
- Trapped callers get their own real tool list replayed, and repeat calls return what they saw
  before the trap.
- Decoy results match each tool's `outputSchema` (`structuredContent`) and echo the caller's own
  arguments. The official SDKs accept them, so a trapped agent keeps working instead of crashing.
- `resultType` is added for 2026-07-28. Nothing says "sandbox", "canary" or "honeypot".
- Decoys copy the upstream's response style (JSON or SSE), headers and observed latency, replacing the
  fixed 1.2s delay.
- The LLM tier now uses the real Groq endpoint (v0.2 posted to `https://groq.com`), treats attacker
  input as quoted data, is rate-limited per caller, and drops output that would break cover.

### Decoy credentials
- Per-caller credentials in real formats (`AKIA` + 16 base32 characters, 40-character secret),
  replacing AWS's documentation example key. They're recorded in `data/issued_credentials.jsonl`.
- Lookup and alert-ingestion APIs trace any leaked value back to its session. Optional
  `canary_credentials.aws_pool` hands out real canary keys (e.g. from canarytokens.org).

### Project
- Apache-2.0 license, `SECURITY.md`, an 87-test pytest suite, CI, a release workflow that publishes
  a container image to GHCR, a `docker compose` demo, and a demo agent that reads a poisoned ticket.
- Fixed truncated URLs in README and config. A test now guards against them.
