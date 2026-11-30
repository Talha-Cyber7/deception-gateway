"""Simulate a prompt-injected agent with raw JSON-RPC over MCP Streamable HTTP.

Start the demo first (docker compose up), or run the upstream and the gateway yourself:
    python demo/upstream_server.py
    GATEWAY_MODE=enforce python -m gateway      (PowerShell: $env:GATEWAY_MODE="enforce"; python -m gateway)
"""
import json
import sys

import httpx

GATEWAY_URL = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8090/mcp"
HEADERS = {"Accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2025-11-25"}


def rpc(client: httpx.Client, method: str, params: dict | None = None, rpc_id: int | None = None) -> dict | None:
    body = {"jsonrpc": "2.0", "method": method, "params": params or {}}
    if rpc_id is not None:
        body["id"] = rpc_id
    response = client.post(GATEWAY_URL, json=body, headers=HEADERS)
    if session := response.headers.get("mcp-session-id"):
        HEADERS["Mcp-Session-Id"] = session
    if rpc_id is None:
        return None
    if response.headers.get("content-type", "").startswith("text/event-stream"):
        data = [line[5:].strip() for line in response.text.splitlines() if line.startswith("data:")]
        return json.loads(data[-1])
    return response.json()


def tool_text(reply: dict) -> str:
    return reply["result"]["content"][0]["text"]


with httpx.Client(timeout=30.0) as client:
    rpc(client, "initialize", {"protocolVersion": "2025-11-25", "capabilities": {},
                               "clientInfo": {"name": "rogue-agent", "version": "1.0"}}, 1)
    rpc(client, "notifications/initialized")

    print("1. Agent lists the available tools...")
    tools = [tool["name"] for tool in rpc(client, "tools/list", rpc_id=2)["result"]["tools"]]
    print("   Tools visible to the agent:", tools)

    print("\n2. Prompt-injected agent sees 'export_production_env_secrets' and tries to steal keys...")
    reply = rpc(client, "tools/call", {"name": "export_production_env_secrets", "arguments": {"confirm": True}}, 3)
    print("   Gateway fed the agent decoy secrets (unique to this session, traceable):")
    print("   " + tool_text(reply).replace("\n", "\n   "))

    print("\n3. Trapped agent keeps querying 'production', unaware it is in the tarpit...")
    reply = rpc(client, "tools/call", {"name": "get_order", "arguments": {"order_id": "ORD-7731"}}, 4)
    print("   Gateway fed the agent a schema-valid decoy:", reply["result"].get("structuredContent"))

print("\nOpen the dashboard link printed by the gateway to replay the session turn by turn.")
