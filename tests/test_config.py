"""Configuration: env overrides (used by Docker), legacy keys, and clear errors."""
import pytest
from gateway.config import load_settings

ENV_VARS = ["TARGET_MCP_URL", "GATEWAY_MODE", "LISTEN_HOST", "LISTEN_PORT", "ADMIN_HOST", "ADMIN_PORT",
            "ALERT_WEBHOOK_URL", "GATEWAY_DATA_DIR", "CONFIG_PATH"]


@pytest.fixture(autouse=True)
def isolated(monkeypatch, tmp_path):
    for name in ENV_VARS:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.chdir(tmp_path)


def test_environment_variables_override_the_file(monkeypatch, tmp_path):
    (tmp_path / "config.yaml").write_text("upstream:\n  url: http://localhost:3000/mcp\nmode: monitor\n")
    monkeypatch.setenv("TARGET_MCP_URL", "http://host.docker.internal:9000/v1/mcp")
    monkeypatch.setenv("GATEWAY_MODE", "enforce")
    monkeypatch.setenv("ADMIN_PORT", "9091")
    settings = load_settings()
    assert settings.upstream.url == "http://host.docker.internal:9000/v1/mcp"
    assert settings.upstream.mcp_path == "/v1/mcp" and settings.upstream.base == "http://host.docker.internal:9000"
    assert settings.mode == "enforce" and settings.admin.port == 9091


def test_v02_config_keys_still_work(tmp_path):
    (tmp_path / "config.yaml").write_text(
        'target_mcp_url: "http://localhost:4000/mcp"\nslack_webhook_url: "https://hooks.slack.com/services/T/B/X"\n'
        "max_requests_per_10s: 8\n")
    settings = load_settings()
    assert settings.upstream.url == "http://localhost:4000/mcp"
    assert settings.alerts.webhook_url == "https://hooks.slack.com/services/T/B/X"


@pytest.mark.parametrize("content, message", [
    ("upstream:\n  url: localhost:3000\n", "absolute http(s) URL"),
    ("mode: paranoid\n", "mode"),
    ("listen:\n  port: 8091\n", "admin.port must differ"),
    ("decoy_secrets_template: 'KEY={stripe_key}'\n", "unknown placeholder"),
])
def test_bad_configuration_fails_with_a_clear_message(tmp_path, content, message):
    (tmp_path / "config.yaml").write_text(content)
    with pytest.raises(SystemExit) as error:
        load_settings()
    assert message in str(error.value)
