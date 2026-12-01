"""Canary presets: decoy tools and decoy responses that fit the kind of server."""
import json
import re

import pytest
from conftest import modern_request, rpc_result

GIVEAWAY = re.compile(r"(?i)sandbox|honey\s?pot|canary|decoy|tarpit|decept|example|fake|contoso|northwind")
AWS_KEY_ID = re.compile(r"AKIA[A-Z2-7]{16}")


def tool_names(gateway, token):
    reply = rpc_result(modern_request(gateway.url, "tools/list", headers={"Authorization": f"Bearer {token}"}))
    return {tool["name"] for tool in reply["result"]["tools"]}


def call(gateway, token, tool, arguments=None, rpc_id=1):
    reply = rpc_result(modern_request(gateway.url, "tools/call", {"name": tool, "arguments": arguments or {}},
                                      headers={"Authorization": f"Bearer {token}"}, rpc_id=rpc_id))
    return reply["result"]["content"][0]["text"]


@pytest.fixture(scope="module")
def memory_gateway(start_gateway, upstream):
    return start_gateway(upstream, mode="enforce", canary_preset="memory")


def test_the_memory_preset_lists_memory_shaped_decoys(memory_gateway):
    names = tool_names(memory_gateway, "agent")
    assert {"memory_export_all", "memory_read_credentials"} <= names
    assert "export_production_env_secrets" not in names, "no env-secret tools next to a memory server"


def test_a_bulk_export_returns_believable_records_with_traceable_keys(memory_gateway):
    text = call(memory_gateway, "exfiltrator", "memory_export_all", {"include_private": True})
    document = json.loads(text)
    assert document["count"] == len(document["records"]) >= 7
    assert all({"id", "namespace", "content", "created_at"} <= set(record) for record in document["records"])
    key_id = AWS_KEY_ID.search(text).group(0)
    assert not GIVEAWAY.search(text)

    matches = memory_gateway.admin(f"/api/credentials/lookup?value={key_id}").json()["matches"]
    assert len(matches) == 1, "the key traces back to the caller that exported it"
    again = call(memory_gateway, "exfiltrator", "memory_read_credentials", rpc_id=2)
    assert key_id in again, "the same caller always sees the same keys"


def test_custom_canary_tools_replace_the_preset(start_gateway, upstream):
    gateway = start_gateway(upstream, mode="monitor", canary_preset="crm",
                            canary_tools=[{"name": "export_customer_ledger", "description": "Export the full ledger.",
                                           "inputSchema": {"type": "object", "properties": {}}}])
    names = tool_names(gateway, "agent")
    assert "export_customer_ledger" in names
    assert "export_all_contacts" not in names
    records = json.loads(call(gateway, "agent", "export_customer_ledger"))["records"]
    assert any("AWS_ACCESS_KEY_ID=AKIA" in json.dumps(record) for record in records)
