# Changelog

## 0.4.2

Found by running the gateway in front of a real mcp-memory-service (13.2, HTTPS with its own
development certificate) through the official MCP Python SDK, and by testing the scanner on
published attacks.

### Detection
- The agent-instruction scanner missed all eight published attack styles we tried (InjecAgent,
  AgentDojo, Greshake-style persona takeover, inbox forwarding, memory poisoning). New signals:
  new orders after an override, putting its own task first, new-role takeover, steering the user,
  credential phishing links, moving money, persistence across sessions, and the vocative
  "Assistant, when you ...". Overrides now tolerate typos ("iunstructions"), and exfiltration spans
  dots inside email addresses and domains.
- Fewer false positives: hyphenated words ("use the built-in exporter", "run end-to-end tests") no
  longer count as tool names; an agent describing its own work ("I'll use memory_search") and
  suggestions ("you can use ...") don't count as orders; "include the results in my reply" isn't
  exfiltration.
- Measured: 20 of 20 labelled attacks and 0 of 50 benign memory notes (regression set); on
  InjecAgent's 1,054 cases, all caught with instruction framing and none as plain requests, with no
  false positives on the clean tool responses; 0 of 20,627 documentation paragraphs flagged.

### Alerts
- Each different poisoned note is now logged. The alert cooldown used to drop a second, different
  poisoned write from the same caller within 60 seconds; content findings now cool down per piece of
  content.
- Alerts quote the sentence that fired and include the decoded hidden text, so the dashboard and
  webhook show what the content says. Invisible and direction-changing characters in quotes are
  shown as `[U+202E]` rather than applied. Events carry a `detail` field (score, signals, snippet).

### Configuration
- `upstream.tls` paths accept `~` for the home folder.

### Tools
- `evals/scan_content.py` scans your own files, JSON lines or a SQLite database (read-only) offline,
  so you can see what the scanner would flag before deploying. The README has the mcp-memory-service
  command.
- `evals/instruction_eval.py` reports catch and false-positive rates with confidence intervals.

## 0.4.1

- Fixed the Python 3.13 CI failure. Python 3.13 verifies certificates strictly (RFC 5280), and the
  private CA the TLS tests generated lacked the key identifiers a real CA adds. The gateway itself
  was unaffected; the test certificates now include them.
- New test: a development certificate made with the `openssl` command, as MCP servers such as
  mcp-memory-service create theirs, is rejected by default and trusted through `upstream.tls.ca_bundle`.
- When the upstream's certificate isn't trusted, the log now says how to fix it.
- CI and release workflows use the current major versions of their actions (Node 24).

## 0.4.0

Prompted by a careful code review from the maintainer of mcp-memory-service. Thank you, Heinrich.

### Detection
- New: **instructions aimed at AI agents**. Tool arguments (the write path, e.g. a poisoned note
  written into shared memory) and tool or resource results (the read path, e.g. a ticket carrying
  instructions for an assistant) are scored for text written to steer an agent: calls to tools, data
  sent out, concealment from the user, instruction overrides, chat-template tokens, link-based
  exfiltration, and hidden-text tricks (invisible tag characters, decoded for the analyst). Rules
  `agent_instructions` and `agent_instructions_result`, both `alert` by default. In enforce mode
  they can `block` (reject the write, or withhold the result) or `deceive` (trap the caller, or the
  session that just read poisoned content).
- Before this, canaries only caught an agent that reached for a decoy, and the pattern rules missed
  hidden instructions entirely, including the one in our own demo ticket.

### Configuration
- New `upstream.tls`: `ca_bundle` for self-signed certificates or a private CA, `client_cert` /
  `client_key` for mutual TLS, and `verify: false` for local testing (warns at startup). Env vars
  `UPSTREAM_CA_BUNDLE`, `UPSTREAM_TLS_VERIFY`, `UPSTREAM_CLIENT_CERT`, `UPSTREAM_CLIENT_KEY`.
- The proxy now listens on `127.0.0.1` by default, so local trials aren't exposed to the network.
  The Docker image still sets `LISTEN_HOST=0.0.0.0`.
- New `canary_preset` (`secrets`, `memory`, `crm`, `support`): decoy tools and decoy responses that
  fit the kind of server, so a memory server doesn't show env-secret tools to every agent.
  `canary_tools` still lets you name your own.

### Demo
- The demo server gained `add_ticket_note`, so the write path can be tried end to end.

### Project
- 121 tests (34 new), including a real HTTPS upstream with a private CA and mutual TLS.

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
