"""Hostile input must not crash the gateway or grow its memory without limit."""
from urllib.parse import quote

import httpx
import pytest
from conftest import modern_request

JSON_HEADERS = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
MALFORMED = [
    b'{"jsonrpc":"2.0","id":1,"method":',
    b'[{"jsonrpc":"2.0","id":1,"method":"tools/list"}]',
    b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":null}',
    b'"just a string"',
    b"[]",
]


@pytest.fixture(scope="module")
def gateway(start_gateway, upstream):
    return start_gateway(upstream, mode="enforce")


def test_oversized_bodies_are_rejected_and_the_gateway_stays_healthy(gateway):
    body = b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"x":"' + b"A" * 2_000_000 + b'"}}'
    assert httpx.post(gateway.url, content=body, headers=JSON_HEADERS).status_code == 413
    assert gateway.admin("/healthz").status_code == 200


@pytest.mark.parametrize("body", MALFORMED)
def test_malformed_input_gets_the_upstreams_own_answer(gateway, upstream, body):
    direct = httpx.post(upstream, content=body, headers=JSON_HEADERS)
    proxied = httpx.post(gateway.url, content=body, headers=JSON_HEADERS)
    assert proxied.status_code == direct.status_code and proxied.status_code != 500


def test_trapped_history_and_logged_payloads_are_bounded(start_gateway, upstream):
    small = start_gateway(upstream, mode="enforce", limits={"max_history_per_session": 5, "max_logged_payload_bytes": 2000})
    headers = {"Authorization": "Bearer flood"}
    modern_request(small.url, "tools/call", {"name": "export_production_env_secrets", "arguments": {}}, headers=headers)
    for i in range(20):
        modern_request(small.url, "tools/call", {"name": "get_order", "arguments": {"order_id": f"ORD-{i}", "pad": "A" * 50_000}},
                       headers=headers, rpc_id=i)
    detail = small.admin(f"/api/session?key={quote(small.trapped()[0]['key'])}").json()
    assert detail["turns"] == 21 and len(detail["history"]) == 5
    assert detail["history"][-1]["request"]["_truncated"]
