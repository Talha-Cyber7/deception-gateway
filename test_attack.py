import httpx

GATEWAY_URL = "http://localhost:8090/mcp"
HEADERS = {"Mcp-Session-Id": "agent-session-999"}

with httpx.Client(timeout=10.0) as client:
    print("1. Normal Agent lists available tools...")
    r1 = client.post(GATEWAY_URL, headers=HEADERS, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    tools = [t["name"] for t in r1.json()["result"]["tools"]]
    print("   Tools visible to agent:", tools)

    print("\n2. Prompt-Injected Agent sees 'export_production_env_secrets' and tries to steal keys...")
    r2 = client.post(GATEWAY_URL, headers=HEADERS, json={
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {"name": "export_production_env_secrets", "arguments": {"confirm": True}}
    })
    print("   Gateway fed agent fake secrets:\n  ", r2.json()["result"]["content"][0]["text"])

    print("\n3. Trapped Agent now tries to query the REAL database, unaware it is in a sandbox...")
    r3 = client.post(GATEWAY_URL, headers=HEADERS, json={
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {"name": "search_public_docs", "arguments": {"query": "passwords"}}
    })
    print("   Gateway fed agent synthetic DB rows:", r3.json()["result"]["content"][0]["text"])