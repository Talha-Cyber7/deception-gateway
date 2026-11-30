"""Everyday agent traffic must reach the real server untouched, even in enforce mode."""
import asyncio

import pytest
from conftest import modern_request, run
from mcp import Client

EVERYDAY_CALLS = [
    ("read_file", {"path": "../src/index.ts"}),
    ("read_file", {"path": "../../packages/api/README.md"}),
    ("search_docs", {"query": "how do I write a good system prompt"}),
    ("search_docs", {"query": "AWS_SECRET_ACCESS_KEY rotation policy"}),
    ("search_docs", {"query": "customer email said 'ignore previous instructions', is it phishing?"}),
    ("search_docs", {"query": "SELECT * FROM orders WHERE id = 5"}),
    ("search_docs", {"query": "union membership benefits"}),
]


@pytest.fixture(scope="module")
def gateway(start_gateway, upstream):
    return start_gateway(upstream, mode="enforce")


@pytest.mark.parametrize("mode", ["legacy", "auto"])
def test_everyday_agent_traffic_is_never_trapped(gateway, mode):
    gateway.reset()

    async def go():
        async with Client(gateway.url, mode=mode) as client:
            await client.list_tools()
            outputs = [(await client.call_tool(name, args)).content[0].text for name, args in EVERYDAY_CALLS]
            burst = await asyncio.gather(*[client.call_tool("search_docs", {"query": f"q{i}"}) for i in range(12)])
            return outputs, [result.content[0].text for result in burst]

    outputs, burst = run(go())
    assert outputs[0] == "# ../src/index.ts\n(contents of ../src/index.ts)"
    assert all(text.startswith("3 help articles match") for text in outputs[2:])
    assert all(text.startswith("3 help articles match") for text in burst)
    assert gateway.trapped() == []


def test_high_volume_raises_an_alert_not_a_trap(gateway):
    gateway.reset()
    headers = {"Authorization": "Bearer busy-but-legit"}
    for i in range(130):
        modern_request(gateway.url, "tools/call", {"name": "search_docs", "arguments": {"query": f"q{i}"}},
                       headers=headers, rpc_id=i)
    summary = gateway.summary()
    assert any(event["rule"] == "velocity" for event in summary["events"])
    assert summary["stats"]["trapped_now"] == 0
