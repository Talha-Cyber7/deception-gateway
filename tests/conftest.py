"""Integration fixtures: real processes for the demo MCP server and the gateway."""
from __future__ import annotations

import asyncio
import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
ADMIN_TOKEN = "test-admin-token"
SCRUBBED_ENV = ("TARGET_MCP_URL", "GATEWAY_MODE", "LISTEN_HOST", "LISTEN_PORT", "ADMIN_HOST", "ADMIN_PORT",
                "GATEWAY_DATA_DIR", "ALERT_WEBHOOK_URL", "GROQ_API_KEY", "ADMIN_TOKEN", "CONFIG_PATH", "GATEWAY_SECRET")


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_for_port(port: int, proc: subprocess.Popen, log_path: Path | None = None, timeout: float = 20) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            output = log_path.read_text() if log_path and log_path.exists() else ""
            raise RuntimeError(f"process exited early (code {proc.returncode}):\n{output}")
        with socket.socket() as sock:
            if sock.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.1)
    raise TimeoutError(f"port {port} never opened")


def deep_merge(base: dict, extra: dict) -> dict:
    for key, value in extra.items():
        if isinstance(value, dict) and isinstance(base.get(key), dict):
            deep_merge(base[key], value)
        else:
            base[key] = value
    return base


def run(coro):
    return asyncio.run(coro)


def clean_env(**extra) -> dict:
    env = {key: value for key, value in os.environ.items() if key not in SCRUBBED_ENV}
    env.update(extra)
    return env


@pytest.fixture(scope="session")
def upstream(tmp_path_factory):
    """The demo MCP server (official SDK, Streamable HTTP)."""
    port = free_port()
    log_path = tmp_path_factory.mktemp("upstream") / "upstream.log"
    with open(log_path, "w") as log:
        proc = subprocess.Popen([sys.executable, str(ROOT / "demo" / "upstream_server.py")],
                                env=clean_env(UPSTREAM_PORT=str(port), REPORT_DELAY_SECONDS="6"),
                                stdout=log, stderr=subprocess.STDOUT)
    wait_for_port(port, proc, log_path)
    yield f"http://127.0.0.1:{port}/mcp"
    proc.terminate()
    proc.wait(10)


@pytest.fixture(scope="session")
def auth_upstream(tmp_path_factory):
    """An upstream that demands OAuth, to check challenges and discovery pass through."""
    port = free_port()
    log_path = tmp_path_factory.mktemp("auth") / "auth.log"
    with open(log_path, "w") as log:
        proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "auth_upstream:app", "--port", str(port),
                                 "--app-dir", str(Path(__file__).parent)],
                                env=clean_env(), stdout=log, stderr=subprocess.STDOUT)
    wait_for_port(port, proc, log_path)
    yield f"http://127.0.0.1:{port}/mcp"
    proc.terminate()
    proc.wait(10)


class RunningGateway:
    def __init__(self, url: str, admin_url: str, proc: subprocess.Popen, log_path: Path, data_dir: Path):
        self.url = url
        self.base = url.rsplit("/", 1)[0]
        self.admin_url = admin_url
        self.proc = proc
        self.log_path = log_path
        self.data_dir = data_dir

    def admin(self, path: str, method: str = "GET", token: str | None = ADMIN_TOKEN, **kwargs) -> httpx.Response:
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        return httpx.request(method, self.admin_url + path, headers=headers, timeout=10, **kwargs)

    def summary(self) -> dict:
        return self.admin("/api/summary").json()

    def trapped(self) -> list[dict]:
        return [session for session in self.summary()["sessions"] if session["active"]]

    def reset(self) -> None:
        self.admin("/api/reset", "POST")

    def logs(self) -> str:
        return self.log_path.read_text()

    def stop(self) -> None:
        self.proc.terminate()
        try:
            self.proc.wait(10)
        except subprocess.TimeoutExpired:
            self.proc.kill()


@pytest.fixture(scope="module")
def start_gateway(tmp_path_factory):
    """Factory: start_gateway(upstream_url, mode="enforce", **config_overrides) -> RunningGateway."""
    running: list[RunningGateway] = []

    def start(upstream_url: str, mode: str = "monitor", **overrides) -> RunningGateway:
        data_dir = tmp_path_factory.mktemp("gateway")
        listen, admin = free_port(), free_port()
        config = {"upstream": {"url": upstream_url}, "mode": mode,
                  "listen": {"host": "127.0.0.1", "port": listen}, "admin": {"host": "127.0.0.1", "port": admin},
                  "storage": {"data_dir": str(data_dir)}, "tarpit": {"llm": {"enabled": False}}}
        deep_merge(config, overrides)
        config_path = data_dir / "config.yaml"
        config_path.write_text(yaml.safe_dump(config))
        log_path = data_dir / "gateway.log"
        with open(log_path, "w") as log:
            proc = subprocess.Popen([sys.executable, "-m", "gateway"], cwd=ROOT,
                                    env=clean_env(CONFIG_PATH=str(config_path), ADMIN_TOKEN=ADMIN_TOKEN),
                                    stdout=log, stderr=subprocess.STDOUT)
        wait_for_port(listen, proc, log_path)
        wait_for_port(admin, proc, log_path)
        gateway = RunningGateway(f"http://127.0.0.1:{listen}/mcp", f"http://127.0.0.1:{admin}", proc, log_path, data_dir)
        running.append(gateway)
        return gateway

    yield start
    for gateway in running:
        gateway.stop()


def modern_request(url: str, method: str, params: dict | None = None, headers: dict | None = None,
                   rpc_id: int = 1, **overrides) -> httpx.Response:
    """A raw MCP 2026-07-28 request: self-describing body plus matching routing headers."""
    params = dict(params or {})
    params["_meta"] = {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
                       "io.modelcontextprotocol/clientCapabilities": {},
                       "io.modelcontextprotocol/clientInfo": {"name": "pytest", "version": "1"}}
    sent = {"Accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2026-07-28", "Mcp-Method": method}
    name = params.get("name") or params.get("uri")
    if name:
        sent["Mcp-Name"] = name
    sent.update(headers or {})
    body = {"jsonrpc": "2.0", "id": rpc_id, "method": method, "params": params}
    body.update(overrides)
    return httpx.post(url, json=body, headers=sent, timeout=30)


def rpc_result(response: httpx.Response) -> dict:
    """The JSON-RPC message from a JSON or SSE response."""
    if response.headers.get("content-type", "").startswith("text/event-stream"):
        data = [line[5:].strip() for line in response.text.splitlines() if line.startswith("data:")]
        return json.loads(data[-1])
    return response.json()
