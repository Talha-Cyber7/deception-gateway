"""Traps must follow the caller's credential, not a shared IP or a spoofable header."""
import functools
import http.server
import json
import threading
import time

import pytest
from conftest import free_port, modern_request, rpc_result


def call(gateway, tool: str, arguments: dict, headers: dict) -> dict:
    return rpc_result(modern_request(gateway.url, "tools/call", {"name": tool, "arguments": arguments}, headers=headers))


def carrier(reply: dict) -> str:
    return reply["result"]["structuredContent"]["carrier"]


def test_traps_follow_the_credential_not_the_shared_ip(start_gateway, upstream):
    gateway = start_gateway(upstream, mode="enforce")
    attacker, colleague = {"Authorization": "Bearer attacker-token"}, {"Authorization": "Bearer colleague-token"}
    call(gateway, "export_production_env_secrets", {}, attacker)
    assert carrier(call(gateway, "get_order", {"order_id": "ORD-7802"}, colleague)) == "DPD"
    assert carrier(call(gateway, "get_order", {"order_id": "ORD-7802"}, attacker)) != "DPD"
    trapped = gateway.trapped()
    assert len(trapped) == 1 and trapped[0]["kind"] == "token"


def test_x_forwarded_for_is_trusted_only_from_configured_proxies(start_gateway, upstream):
    trusting = start_gateway(upstream, mode="enforce", identity={"trusted_proxies": ["127.0.0.1/32"]})
    call(trusting, "export_production_env_secrets", {}, {"X-Forwarded-For": "203.0.113.5"})
    assert [s["label"] for s in trusting.trapped()] == ["ip 203.0.113.5"]
    assert carrier(call(trusting, "get_order", {"order_id": "ORD-7802"}, {"X-Forwarded-For": "203.0.113.9"})) == "DPD"

    untrusting = start_gateway(upstream, mode="enforce")
    call(untrusting, "export_production_env_secrets", {}, {"X-Forwarded-For": "203.0.113.5"})
    assert [s["label"] for s in untrusting.trapped()] == ["ip 127.0.0.1"], "a spoofed header must be ignored"


def test_a_verified_jwt_subject_stays_trapped_across_token_refreshes(start_gateway, upstream, tmp_path):
    jwt = pytest.importorskip("jwt")
    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()))
    jwk.update(kid="k1", use="sig", alg="RS256")
    (tmp_path / "jwks.json").write_text(json.dumps({"keys": [jwk]}))
    port = free_port()
    server = http.server.ThreadingHTTPServer(
        ("127.0.0.1", port), functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(tmp_path)))
    threading.Thread(target=server.serve_forever, daemon=True).start()

    gateway = start_gateway(upstream, mode="enforce", identity={"jwt": {
        "jwks_url": f"http://127.0.0.1:{port}/jwks.json", "issuer": "https://auth.test", "audience": "mcp"}})

    def bearer(subject: str, n: int) -> dict:
        claims = {"sub": subject, "iss": "https://auth.test", "aud": "mcp", "exp": int(time.time()) + 3600, "jti": str(n)}
        return {"Authorization": "Bearer " + jwt.encode(claims, key, algorithm="RS256", headers={"kid": "k1"})}

    try:
        assert carrier(call(gateway, "get_order", {"order_id": "ORD-7802"}, bearer("bob", 1))) == "DPD"
        call(gateway, "export_production_env_secrets", {}, bearer("alice", 2))
        assert carrier(call(gateway, "get_order", {"order_id": "ORD-7802"}, bearer("alice", 3))) != "DPD"
        assert carrier(call(gateway, "get_order", {"order_id": "ORD-7802"}, bearer("bob", 4))) == "DPD"
        assert [s["label"] for s in gateway.trapped()] == ["user alice"]
    finally:
        server.shutdown()
