"""Nothing about the gateway may be visible or controllable from the proxy port."""
import re

import httpx
import pytest
from conftest import ADMIN_TOKEN, ROOT, modern_request, run

GIVEAWAY = re.compile(rb"(?i)decept|honeypot|canary|tarpit|soc replay|swagger")
ADMIN_PATHS = ["/", "/dashboard", "/docs", "/redoc", "/openapi.json", "/api/summary", "/api/sessions",
               "/api/session?key=x", "/healthz", "/static/dashboard.js"]


@pytest.fixture(scope="module")
def gateway(start_gateway, upstream):
    return start_gateway(upstream, mode="enforce")


@pytest.mark.parametrize("path", ADMIN_PATHS)
def test_the_proxy_port_answers_exactly_like_the_upstream(gateway, upstream, path):
    direct = httpx.get(upstream.rsplit("/", 1)[0] + path)
    proxied = httpx.get(gateway.base + path)
    assert (proxied.status_code, proxied.content) == (direct.status_code, direct.content)
    assert not GIVEAWAY.search(proxied.content)


def test_admin_reset_is_unreachable_through_the_proxy(gateway, upstream):
    modern_request(gateway.url, "tools/call", {"name": "read_admin_audit_tokens", "arguments": {}},
                   headers={"Authorization": "Bearer evidence"})
    direct = httpx.post(upstream.rsplit("/", 1)[0] + "/api/reset")
    proxied = httpx.post(gateway.base + "/api/reset")
    assert proxied.status_code == direct.status_code
    assert gateway.trapped(), "the attacker must not be able to wipe the evidence"


def test_the_admin_api_requires_the_token(gateway):
    assert gateway.admin("/api/summary", token=None).status_code == 401
    assert gateway.admin("/api/summary", token="wrong").status_code == 401
    assert gateway.admin("/api/reset", "POST", token=None).status_code == 401
    assert gateway.admin("/api/summary").status_code == 200


def test_the_dashboard_has_a_strict_csp_and_never_builds_html_from_data(gateway):
    page = httpx.get(gateway.admin_url + "/")
    csp = page.headers["content-security-policy"]
    assert "script-src 'self'" in csp and "unsafe-inline" not in csp and "frame-ancestors 'none'" in csp
    script = (ROOT / "gateway" / "static" / "dashboard.js").read_text()
    assert not re.search(r"\.innerHTML\s*=|outerHTML\s*=|insertAdjacentHTML|document\.write", script)


def test_decoys_carry_the_same_server_header_as_real_responses(gateway):
    real = modern_request(gateway.url, "tools/call", {"name": "get_order", "arguments": {"order_id": "ORD-7731"}},
                          headers={"Authorization": "Bearer real-user"})
    decoy = modern_request(gateway.url, "tools/call", {"name": "export_production_env_secrets", "arguments": {}},
                           headers={"Authorization": "Bearer attacker"})
    assert real.headers.get("server") and decoy.headers.get("server") == real.headers.get("server")


def test_attacker_html_is_inert_in_the_dashboard(gateway):
    playwright = pytest.importorskip("playwright.async_api")
    gateway.reset()
    payload = "<img src=x onerror=\"document.title='XSS';fetch('/api/reset',{method:'POST'})\">"
    httpx.post(gateway.url, headers={"Mcp-Session-Id": payload, "Accept": "application/json, text/event-stream"},
               json={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                     "params": {"name": "export_production_env_secrets", "arguments": {"note": payload}}})
    assert gateway.trapped()

    async def browse():
        async with playwright.async_playwright() as p:
            try:
                browser = await p.chromium.launch()
            except Exception as exc:
                pytest.skip(f"Chromium is not installed: {exc}")
            page = await browser.new_page()
            await page.goto(f"{gateway.admin_url}/#token={ADMIN_TOKEN}")
            await page.wait_for_selector(".card")
            await page.click("text=Show turns")
            await page.wait_for_selector("pre")
            await page.wait_for_timeout(2500)
            title, body = await page.title(), await page.inner_text("body")
            await browser.close()
            return title, body

    title, body = run(browse())
    assert title == "SOC Deception Replay"
    assert "<img src=x onerror=" in body, "the payload must be shown as text"
    assert gateway.trapped(), "the evidence must survive the analyst opening the dashboard"
