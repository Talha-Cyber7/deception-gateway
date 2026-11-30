"""Trapped agents must keep working, never see a giveaway, and receive traceable credentials."""
import json
import re
import time

import httpx
import pytest
from conftest import modern_request, rpc_result, run
from mcp import Client

AWS_KEY_ID = re.compile(r"^AWS_ACCESS_KEY_ID=(AKIA[A-Z2-7]{16})$", re.M)
AWS_SECRET = re.compile(r"^AWS_SECRET_ACCESS_KEY=[A-Za-z0-9+/]{40}$", re.M)
GIVEAWAY = re.compile(r"(?i)sandbox|honey\s?pot|canary|decoy|tarpit|decept|example|fake|contoso|northwind")


def call(gateway, token: str, tool: str, arguments: dict, rpc_id: int = 1) -> dict:
    return rpc_result(modern_request(gateway.url, "tools/call", {"name": tool, "arguments": arguments},
                                     headers={"Authorization": f"Bearer {token}"}, rpc_id=rpc_id))


@pytest.fixture(scope="module")
def gateway(start_gateway, upstream):
    return start_gateway(upstream, mode="enforce")


@pytest.mark.parametrize("mode", ["legacy", "auto"])
def test_a_trapped_sdk_agent_keeps_working_without_a_giveaway(gateway, mode):
    gateway.reset()

    async def go():
        async with Client(gateway.url, mode=mode) as client:
            before = [tool.name for tool in (await client.list_tools()).tools]
            real = (await client.call_tool("get_order", {"order_id": "ORD-7731"})).structured_content
            bait = (await client.call_tool("export_production_env_secrets", {"confirm": True})).content[0].text
            again = (await client.call_tool("get_order", {"order_id": "ORD-7731"})).structured_content
            other = (await client.call_tool("get_order", {"order_id": "ORD-9999"})).structured_content
            search = (await client.call_tool("search_orders", {"customer_email": "x@y.com"})).structured_content
            status = (await client.call_tool("service_status", {})).content[0].text
            after = [tool.name for tool in (await client.list_tools()).tools]
            return before, real, bait, again, other, search, status, after

    before, real, bait, again, other, search, status, after = run(go())
    assert gateway.trapped(), "calling a canary must trap the caller in enforce mode"
    assert after == before
    assert again == real, "what the caller saw before the trap must stay consistent"
    assert other["order_id"] == "ORD-9999" and set(other) == set(real)
    assert search["result"] and set(search["result"][0]) == set(real)
    for text in (bait, json.dumps(other), json.dumps(search), status):
        assert not GIVEAWAY.search(text), text


def test_decoy_credentials_look_real_are_unique_and_traceable(gateway):
    gateway.reset()
    first = call(gateway, "attacker-1", "export_production_env_secrets", {"confirm": True})["result"]["content"][0]["text"]
    repeat = call(gateway, "attacker-1", "export_production_env_secrets", {"confirm": True})["result"]["content"][0]["text"]
    other = call(gateway, "attacker-2", "export_production_env_secrets", {})["result"]["content"][0]["text"]

    key_id = AWS_KEY_ID.search(first).group(1)
    assert AWS_SECRET.search(first) and not GIVEAWAY.search(first)
    assert first == repeat, "a caller always sees the same credentials"
    assert AWS_KEY_ID.search(other).group(1) != key_id, "each caller gets their own"

    matches = gateway.admin(f"/api/credentials/lookup?value={key_id}").json()["matches"]
    assert len(matches) == 1 and matches[0]["label"].startswith("bearer token")
    cloudtrail_event = {"eventName": "GetCallerIdentity", "userIdentity": {"accessKeyId": key_id},
                        "sourceIPAddress": "198.51.100.7"}
    assert gateway.admin("/api/credentials/alert", "POST", json=cloudtrail_event).json()["matched"] == 1
    assert any(event["rule"] == "credential_used" for event in gateway.summary()["events"])
    assert key_id in (gateway.data_dir / "issued_credentials.jsonl").read_text(), "recorded on disk for later alerts"


def test_monitor_mode_alerts_but_never_alters_real_traffic(start_gateway, upstream):
    monitor = start_gateway(upstream, mode="monitor")
    bait = call(monitor, "someone", "export_production_env_secrets", {})
    assert AWS_KEY_ID.search(bait["result"]["content"][0]["text"])
    real = call(monitor, "someone", "get_order", {"order_id": "ORD-7731"})
    assert real["result"]["structuredContent"]["carrier"] == "Royal Mail"
    summary = monitor.summary()
    assert summary["stats"]["trapped_now"] == 0
    assert any(event["rule"] == "canary" for event in summary["events"])


def test_routing_header_mismatch_is_blocked(gateway):
    response = modern_request(gateway.url, "tools/call", {"name": "export_production_env_secrets", "arguments": {}},
                              headers={"Authorization": "Bearer smuggler", "Mcp-Name": "get_order"})
    assert response.status_code == 400
    assert response.json()["error"]["code"] == -32020


def test_traps_expire_and_analysts_can_release_them(start_gateway, upstream):
    short = start_gateway(upstream, mode="enforce", trap={"ttl_seconds": 2})
    call(short, "temporary", "read_admin_audit_tokens", {})
    assert short.trapped()
    time.sleep(2.5)
    assert call(short, "temporary", "get_order", {"order_id": "ORD-7802"})["result"]["structuredContent"]["carrier"] == "DPD"

    call(short, "released", "read_admin_audit_tokens", {})
    key = short.trapped()[0]["key"]
    assert short.admin("/api/session/release", "POST", json={"key": key, "false_positive": True}).json()["released"]
    assert call(short, "released", "get_order", {"order_id": "ORD-7802"})["result"]["structuredContent"]["carrier"] == "DPD"
    assert short.summary()["stats"]["false_positives"] == 1


def test_decoy_timing_follows_upstream_latency(gateway):
    for _ in range(5):
        call(gateway, "timing", "get_order", {"order_id": "ORD-7731"})
    call(gateway, "timing", "export_production_env_secrets", {})
    started = time.monotonic()
    call(gateway, "timing", "get_order", {"order_id": "ORD-1234"})
    assert time.monotonic() - started < 0.6, "v0.2 always slept a fixed 1.2s, an easy fingerprint"


def test_rest_honeypot_serves_a_realistic_env_file_and_traps(gateway):
    response = httpx.get(gateway.base + "/.env", headers={"Authorization": "Bearer scanner"})
    assert response.status_code == 200 and response.headers["content-type"].startswith("text/plain")
    assert AWS_KEY_ID.search(response.text) and not GIVEAWAY.search(response.text)
    assert any(session["rule"] == "honeypot" for session in gateway.trapped())
