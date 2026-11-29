# 🛡️ Active AI Agent Tarpit & Deception Gateway

https://github.com/user-attachments/assets/303e6529-0cf3-409c-be0f-62263ade7bfb

**Runtime deception and stateful tarpit proxy for Model Context Protocol (MCP) servers and agentic APIs.**

Recent AI-accelerated attack waves—from autonomous penetration testing frameworks (like ARTEX) to automated credential harvesting and zero-day exploitation—move at machine speed. Traditional firewalls either block legitimate traffic with false positives or tip off attackers to immediately rotate IPs.

This gateway sits as a **sub-5ms reverse proxy** in front of your MCP server or agentic API. Instead of simply dropping suspicious requests, it traps rogue, prompt-injected, or scanning agents inside a **stateful shadow sandbox**—feeding them canary credentials, fake tool schemas, and realistic decoy responses while logging their full kill chain.

---

## ⚡ How It Works

1. **Zero-False-Positive Canary Injection:** Automatically slips enticing honeypot tools (e.g., `export_production_env_secrets`) into `tools/list` responses. Normal users never touch them; prompt-injected or enumerating agents immediately take the bait.
2. **Behavioral & Velocity Detection:** Catches high-cadence automated scanners and SQLi/path-traversal fuzzers (`../`, `' OR 1=1`) even if they avoid canary tools.
3. **Stateful Sandbox Isolation:** Once tripped, the attacker's session is silently routed away from production into a realistic tarpit—wasting their compute and tokens while capturing every payload.
4. **Live SOC Replay Dashboard:** Built-in real-time dashboard at `/dashboard` showing trapped sessions, trigger reasons, and turn-by-turn attacker vs. deception payloads.

---

## 🚀 60-Second Quickstart

### Option A: Run Locally with Python
```bash
git clone https://github.com
cd deception-gateway
python -m venv venv
source venv/bin/activate  # macOS/Linux
.\venv\Scripts\Activate.ps1  # Windows
pip install -r requirements.txt
uvicorn proxy:app --port 8090
```

### Option B: Run with Docker
```bash
docker build -t deception-gateway .
docker run -p 8090:8090 deception-gateway
```

---

## 🧪 Simulate a Rogue AI Agent Attack

With the gateway running on port `8090`, open a second terminal and run the included attack simulator:

```bash
python test_attack.py
```

Then open **`http://127.0.0.1:8090`** in your browser to inspect the trapped agent's full kill chain in real time.

---

## ⚙️ Configuration (`config.yaml`)

Point `target_mcp_url` to your upstream MCP server or agentic API, customize your canary traps, and optionally add a free **Groq API key** (`://groq.com`) to enable dynamic AI-generated rabbit holes:

```yaml
target_mcp_url: "http://localhost:3000/mcp"
slack_webhook_url: ""
groq_api_key: "" # Optional: Enables Llama-3.1-8B dynamic sandbox responses
max_requests_per_10s: 8
```

---

## 🗺️ Roadmap
- [x] MCP JSON-RPC Canary Tool Injection & Stateful Tarpit
- [x] Behavioral Velocity & Payload Fuzzing Detector
- [x] Live Web Attack-Replay Dashboard (`/dashboard`)
- [ ] Redis Distributed Session Store & Multi-Node Cluster Support
- [ ] OpenAPI / Swagger Automatic Decoy Endpoint Generator
- [ ] SIEM & OpenTelemetry Export

---

## ⚠️ Disclaimer
Designed for defensive runtime security, authorized red-teaming, and threat intelligence research on infrastructure you own or have explicit permission to protect.
