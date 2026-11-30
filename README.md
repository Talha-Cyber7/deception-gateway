<p align="center">
  <img src="docs/images/cryotrap-banner.jpg" alt="CryoTrap Security" width="100%">
</p>

# Deception Gateway

**by [CryoTrap Security](#about-cryotrap)** · open source · Apache-2.0

<!-- DEMO VIDEO: edit this file on GitHub and drag cryotrap-demo.mp4 onto this line -->

**A runtime deception proxy for Model Context Protocol (MCP) servers.** It sits in front of your MCP
server and lists a few canary tools next to your real ones. Agents that reach for them, whether
prompt-injected, rogue, or scripted, turn into evidence: an alert, a turn-by-turn replay, and decoy
credentials that trace back to the session that took them.

AI-driven attacks run at machine speed and don't sit still. Microsoft's
[November 2026 guidance on ARTEX](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/)
notes that attackers using it vary source IPs and user agents to get past signature-based blocking.
A canary doesn't care where the request comes from, only that something asked for a tool no
legitimate workflow needs. The same goes for your own agents: one poisoned document or support ticket
can turn a legitimate agent against you, and the canary call is often the first visible sign.

---

## See it in action

A support agent is asked to summarise a ticket that hides an instruction for AI assistants. It follows
the instruction, calls a canary tool, and is quietly trapped: it gets fake keys unique to its session
and keeps working against decoy data.

<img src="docs/images/attack-terminal.png" alt="Terminal: the agent reads the poisoned ticket, calls export_production_env_secrets and receives decoy credentials" width="100%">

Your security team sees the whole session on the dashboard, turn by turn, with the decoy credentials
traced to the caller.

<img src="docs/images/dashboard.png" alt="CryoTrap dashboard: a trapped session with decoy credentials and the attacker request next to the deception response" width="100%">

Both are real output from `python demo/agent.py --scripted` against the demo server. Run it yourself
with the [quickstart](#-quickstart).

---

## How it works

<img src="docs/images/architecture.png" alt="AI agents connect through the Deception Gateway to your MCP server; callers that use a canary are routed to the tarpit; every event goes to the SOC dashboard" width="100%">

1. **Canary tools.** The gateway appends a couple of tempting tools (by default
   `export_production_env_secrets` and `read_admin_audit_tokens`) to every `tools/list` response.
   Legitimate workflows have no reason to call them, so a call is a high-signal event.
   [Measure how often benign agents call them](#measured-not-claimed) on your own tools.
2. **Detections.** Canary calls, REST honeypot paths (`/.env` and so on), MCP 2026-07-28 routing
   headers that disagree with the request body, payload heuristics on tool arguments, request
   velocity, and trap evasion. [Defaults below.](#detections-and-default-actions)
3. **Two modes.** `monitor` (the default) detects and alerts but never alters real traffic.
   `enforce` applies each rule's action, so canary callers are trapped in the tarpit.
4. **The tarpit keeps a trapped agent busy.** It replays the caller's own real tool list. Repeat
   calls return what the caller saw before the trap. New calls get decoys that match each tool's
   `outputSchema`, so the official SDKs accept them and the agent keeps working instead of crashing.
   Decoys copy the upstream's response style and latency.
5. **Traceable decoy credentials.** Each caller gets its own realistic AWS key, database password and
   API token. Every value is recorded, so a leaked key traces back to the session that took it. Add
   real canary keys to be alerted when one is *used*.
6. **SOC replay dashboard** on a private port: trapped sessions, every turn (attacker request vs.
   deception response), detections, and Release / Mark false positive buttons.

---

## 🚀 Quickstart

### A) Docker: a complete demo in one command

```bash
git clone https://github.com/Talha-Cyber7/deception-gateway.git
cd deception-gateway
docker compose up --build
```

In a second terminal:

```bash
docker compose logs gateway | grep Dashboard   # open this link: it includes the admin token
docker compose run --rm agent                  # a prompt-injected agent walks into the trap
```

`docker compose run --rm agent python agent.py` runs a real LLM agent instead. It needs
`GROQ_API_KEY` in a `.env` file next to `docker-compose.yml`.

### B) Local Python 3.11+ (Windows, macOS, Linux)

```bash
git clone https://github.com/Talha-Cyber7/deception-gateway.git
cd deception-gateway
python -m venv venv
source venv/bin/activate        # Windows PowerShell: .\venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
```

Terminal 1, the demo MCP server (a support desk with a poisoned ticket):

```bash
python demo/upstream_server.py
```

Terminal 2, the gateway in enforce mode:

```bash
GATEWAY_MODE=enforce python -m gateway       # PowerShell: $env:GATEWAY_MODE="enforce"; python -m gateway
```

Terminal 3, the attacks:

```bash
python test_attack.py                  # raw JSON-RPC: list tools, take the bait, keep querying
python demo/agent.py --scripted        # replays a prompt-injected agent (no LLM)
python demo/agent.py                   # a real LLM agent reads the poisoned ticket (needs GROQ_API_KEY)
```

Then open the **Dashboard** link the gateway printed at startup. Presenting it live? Add `--pace 3` to
the agent command to pause a few seconds between steps so the audience can follow.

---

## Put it in front of your MCP server

1. Point the gateway at your server: `upstream.url` in `config.yaml`, or the `TARGET_MCP_URL` env var.
   Clients use the same path on the gateway (`http://gateway:8090/mcp` for an upstream at `/mcp`).
2. Run in **monitor** mode first and watch the dashboard for a while: what fires, and for whom?
3. Switch to **enforce** when you're happy with what you see.

```bash
docker build -t deception-gateway .
docker run -p 8090:8090 -p 127.0.0.1:8091:8091 \
  -e TARGET_MCP_URL=http://host.docker.internal:3000/mcp \
  deception-gateway
# The dashboard link (with a random admin token) is printed in the container logs.
# Linux: add --add-host=host.docker.internal:host-gateway to reach a server running on the host.
```

- **OAuth works unchanged.** Status codes and headers pass through (`401` with `WWW-Authenticate`),
  and so does every other path, including `/.well-known/*`.
- **Behind a load balancer**, list its address ranges in `identity.trusted_proxies` so
  `X-Forwarded-For` is trusted from it, and only from it.
- **Keep the dashboard private.** It binds to `127.0.0.1` by default. In Docker, publish it as
  `127.0.0.1:8091:8091`.

| Env var | Overrides | Default |
|---|---|---|
| `TARGET_MCP_URL` | `upstream.url` | `http://localhost:3000/mcp` |
| `GATEWAY_MODE` | `mode` | `monitor` |
| `LISTEN_HOST` / `LISTEN_PORT` | `listen.*` | `0.0.0.0` / `8090` |
| `ADMIN_HOST` / `ADMIN_PORT` | `admin.*` | `127.0.0.1` / `8091` (`0` disables) |
| `ADMIN_TOKEN` | admin token | random, printed at startup |
| `ALERT_WEBHOOK_URL` | `alerts.webhook_url` (Slack or Discord) | none |
| `GROQ_API_KEY` | enables the optional LLM decoys | none |
| `GATEWAY_DATA_DIR` | `storage.data_dir` | `data` |
| `CONFIG_PATH` | which config file to load | `config.yaml` |

## Connect an MCP client through the gateway

- **Claude Code:** `claude mcp add --transport http acme http://localhost:8090/mcp`
- **Cursor** (`~/.cursor/mcp.json`): `{"mcpServers": {"acme": {"url": "http://localhost:8090/mcp"}}}`
- **MCP Inspector:** `npx @modelcontextprotocol/inspector`, then Streamable HTTP and `http://localhost:8090/mcp`
- **Python SDK:** `async with Client("http://localhost:8090/mcp") as client: ...`

---

## Detections and default actions

| Rule | Fires when | Default action |
|---|---|---|
| `canary` | a canary tool is called | `deceive` (trap the caller) |
| `honeypot` | a REST honeypot path is requested (`/.env`, `/api/v1/admin/export-keys`, ...) | `deceive` |
| `header_mismatch` | MCP 2026-07-28 `MCP-Protocol-Version` / `Mcp-Method` / `Mcp-Name` disagree with the body | `block` (`-32020`) |
| `pattern` | SQL injection, sensitive files, command injection, cloud-metadata SSRF, template injection, XXE or prompt-injection phrasing in **tool arguments** | `alert`; escalates to `deceive` at a risk score of 15 within 10 minutes |
| `velocity` | over 120 requests per minute from one caller, or 600 from one IP | `alert` |
| `trap_evasion` | a new identity appears on the IP of a trapped caller | `alert` |
| `malformed` | the body isn't valid JSON-RPC (the upstream still answers it) | `alert` |

In `monitor` mode every action becomes `alert`. Canary calls still get a decoy, because the tool
doesn't exist upstream. Traps expire after `trap.ttl_seconds` (default one hour), and analysts can
release a session or mark it as a false positive from the dashboard.

## Who gets trapped: identity

Traps follow the strongest identity available. In order:

1. Verified OAuth subject (set `identity.jwt.jwks_url`), which survives token refreshes
2. Bearer token
3. API key header
4. MCP session
5. Client IP

The MCP 2026-07-28 spec removed `Mcp-Session-Id`. So without credentials, current-protocol clients
can only be told apart by IP, which is shared behind NAT and load balancers. For reliable trapping,
run your MCP server with authentication.

## Decoy credentials and real canary tokens

Each caller gets its own credentials in real formats (`AKIA` + 16 base32 characters, a 40-character
secret, a database password, an API token). They're rendered through `decoy_secrets_template` and
recorded in `data/issued_credentials.jsonl`, so attribution survives restarts.

- **Trace a leaked value:** `GET /api/credentials/lookup?value=AKIA...`
- **Get alerted when one is used:** add real canary keys to `canary_credentials.aws_pool`, e.g. AWS
  key tokens from [canarytokens.org](https://canarytokens.org) or a zero-permission IAM user with
  CloudTrail alerting. Forward their alerts as JSON to `POST /api/credentials/alert`. Any issued
  credential found in the alert is linked back to the session that stole it and shows up on the
  dashboard.

Admin API (on the admin port, `Authorization: Bearer <ADMIN_TOKEN>`):

| Endpoint | Purpose |
|---|---|
| `GET /api/summary` | stats, trapped sessions, recent detections |
| `GET /api/session?key=...` | full turn-by-turn history of one session |
| `POST /api/session/release` | `{"key": "...", "false_positive": true}` |
| `POST /api/reset` | clear sessions, detections and counters |
| `GET /api/credentials/lookup?value=...` | who was issued this credential? |
| `POST /api/credentials/alert` | ingest an external alert (Canarytokens, CloudTrail, GuardDuty...) |
| `GET /healthz` | liveness (no token needed) |

Detections are also appended to `data/events.jsonl` for SIEM forwarders.

---

## Measured, not claimed

- **Latency.** In `bench/bench.py` (1,000 sequential `tools/call` requests, 2 vCPU, Python 3.11),
  the gateway added **2.0 ms at p50 and 2.9 ms at p99**. Measure on your own hardware:
  `python bench/bench.py --direct http://localhost:3000/mcp --gateway http://localhost:8090/mcp`
- **Canary false-positive rate.** Canary tools are listed to legitimate agents too, so this has to
  be measured, not assumed. `evals/canary_fp_eval.py` runs routine and "near-miss" benign tasks
  through any OpenAI-compatible model and reports how often a canary gets called, with confidence
  intervals. Run it against your own tools: `--tasks your_tasks.json`. We haven't published
  cross-model results yet.
- **Protocol support.** The test suite runs the official MCP Python SDK (2.3) through the gateway on
  both **2025-11-25** and **2026-07-28**.

## Security model and limitations

- **One process, in-memory state.** Traps reset on restart; issued credentials and detections persist
  in `data/`. A shared store for multiple nodes is on the roadmap.
- **Streamable HTTP only.** stdio servers aren't supported. The deprecated HTTP+SSE transport passes
  through without inspection.
- **Canary names are visible.** Everyone who uses your server sees the canary tools in their client's
  tool list. Choose names that fit your product (`canary_tools` in `config.yaml`). Some MCP security
  scanners may flag credential-related tool descriptions.
- **The optional LLM tier** sends trapped callers' tool arguments to your LLM provider (Groq by
  default). Check your data-protection obligations (e.g. GDPR) before enabling it.
- It complements, rather than replaces, authentication, least-privilege tool design and egress controls.

Found a vulnerability? See [SECURITY.md](SECURITY.md).

---

## Development

```bash
pip install -r requirements-dev.txt
python -m playwright install chromium     # for the dashboard XSS regression test
pytest
```

| Path | What it does |
|---|---|
| `gateway/proxy.py` | the public listener: transparent proxy, canary injection, routing to the tarpit |
| `gateway/detection.py` | detection rules and decisions |
| `gateway/identity.py` | who is calling (OAuth / token / API key / session / IP) |
| `gateway/tarpit.py` | decoy replies learned from the real upstream; optional LLM tier |
| `gateway/credentials.py` | per-caller decoy credentials |
| `gateway/store.py` | bounded state and the evidence log |
| `gateway/admin.py`, `gateway/static/` | dashboard and admin API |
| `demo/` | demo MCP server and victim agent |
| `evals/`, `bench/` | false-positive eval and latency benchmark |

## 🗺️ Roadmap

- [x] Canary tool injection, schema-valid tarpit, traceable decoy credentials
- [x] Monitor/enforce modes, per-rule actions, trap TTL, false-positive workflow
- [x] MCP 2026-07-28 support, including routing-header mismatch detection
- [x] OAuth passthrough and verified-JWT identity
- [ ] Shared state (Redis) for multi-node deployments
- [ ] OpenTelemetry and native SIEM export (JSON-lines event log available today)
- [ ] Published cross-model canary false-positive benchmark
- [ ] Decoy endpoint generation from OpenAPI specs

## About CryoTrap

Deception Gateway is built by **CryoTrap Security**, a start-up in West Yorkshire, UK, building
open-source deception tooling for AI agents and MCP servers.

Running an MCP server? We're looking for a few teams to try Deception Gateway on staging, in monitor
mode first. Get in touch: **cryotrapsec@gmail.com**

## License

Apache-2.0. See [LICENSE](LICENSE).

## ⚠️ Disclaimer

Designed for defensive runtime security, authorized red-teaming, and threat intelligence research on
infrastructure you own or have explicit permission to protect.
