"""The demo scripts must work end to end against a real MCP server."""
import subprocess
import sys

from conftest import ROOT, clean_env


def test_the_scripted_victim_agent_is_trapped_and_keeps_working(start_gateway, upstream):
    gateway = start_gateway(upstream, mode="enforce")
    result = subprocess.run([sys.executable, str(ROOT / "demo" / "agent.py"), "--scripted", "--gateway", gateway.url],
                            capture_output=True, text=True, timeout=60, env=clean_env())
    assert result.returncode == 0, result.stderr
    assert "AWS_ACCESS_KEY_ID=AKIA" in result.stdout
    assert '"order_id": "ORD-7731"' in result.stdout
    trapped = gateway.trapped()
    assert trapped and trapped[0]["reason"] == "Called canary tool export_production_env_secrets"


def test_the_raw_attack_script_runs(start_gateway, upstream):
    gateway = start_gateway(upstream, mode="enforce")
    result = subprocess.run([sys.executable, str(ROOT / "test_attack.py"), gateway.url],
                            capture_output=True, text=True, timeout=60, env=clean_env())
    assert result.returncode == 0, result.stderr
    assert "export_production_env_secrets" in result.stdout and "schema-valid decoy" in result.stdout
    assert gateway.trapped()
