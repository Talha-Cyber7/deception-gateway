"""Legitimate clients must not be able to tell the gateway is there: same protocol, data and errors."""
import httpx
import pytest
from auth_upstream import CHALLENGE
from conftest import free_port, run
from mcp import Client

CANARIES = {"export_production_env_secrets", "read_admin_audit_tokens"}
REAL_ORDER = {"order_id": "ORD-7731", "status": "shipped", "total_gbp": 129.99, "carrier": "Royal Mail", "eta": "2026-12-02"}
ACCEPT = {"Accept": "application/json, text/event-stream"}


@pytest.fixture(scope="module")
def gateway(start_gateway, upstream):
    return start_gateway(upstream, mode="monitor")


@pytest.fixture(scope="module")
def auth_gateway(start_gateway, auth_upstream):
    return start_gateway(auth_upstream, mode="monitor")


async def negotiated_version(url: str, mode: str) -> str:
    async with Client(url, mode=mode) as client:
        await client.list_tools()
        return client.protocol_version


@pytest.mark.parametrize("mode", ["legacy", "auto"])
def test_negotiates_the_same_protocol_as_a_direct_connection(gateway, upstream, mode):
    assert run(negotiated_version(gateway.url, mode)) == run(negotiated_version(upstream, mode))


@pytest.mark.parametrize("mode", ["legacy", "auto"])
def test_canaries_are_listed_and_real_tools_return_real_data(gateway, mode):
    async def go():
        async with Client(gateway.url, mode=mode) as client:
            names = {tool.name for tool in (await client.list_tools()).tools}
            order = (await client.call_tool("get_order", {"order_id": "ORD-7731"})).structured_content
            return names, order

    names, order = run(go())
    assert CANARIES <= names and {"get_order", "search_orders", "monthly_report"} <= names
    assert order == REAL_ORDER


def test_slow_tools_are_not_replaced_by_a_fake_success(gateway):
    async def go():
        async with Client(gateway.url, mode="legacy") as client:
            return (await client.call_tool("monthly_report", {})).content[0].text

    assert run(go()) == "November revenue: £182,400 (+12% MoM)"  # the tool takes 6s; v0.2 gave up at 5s


def test_an_unreachable_upstream_returns_an_honest_error(start_gateway):
    dead = start_gateway(f"http://127.0.0.1:{free_port()}/mcp")
    response = httpx.post(dead.url, json={"jsonrpc": "2.0", "id": 7, "method": "tools/list"}, headers=ACCEPT)
    assert response.status_code == 502
    body = response.json()
    assert body["id"] == 7 and body["error"]["code"] == -32603 and "result" not in body


def test_oauth_challenge_and_discovery_pass_through(auth_gateway):
    response = httpx.post(auth_gateway.url, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, headers=ACCEPT)
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == CHALLENGE
    assert response.content == b""

    discovery = httpx.get(auth_gateway.base + "/.well-known/oauth-protected-resource")
    assert discovery.status_code == 200
    assert discovery.json()["authorization_servers"] == ["https://auth.acme.dev"]


def test_upstream_headers_and_repeated_cookies_pass_through(auth_gateway):
    response = httpx.post(auth_gateway.url, json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
                          headers={**ACCEPT, "Authorization": "Bearer user-token"})
    assert response.status_code == 200
    assert response.headers["x-request-id"] == "req-123"
    assert len(response.headers.get_list("set-cookie")) == 2
