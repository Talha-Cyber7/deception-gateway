"""Configuration: env overrides (used by Docker), legacy keys, and clear errors."""
import pytest
from gateway.config import load_settings

ENV_VARS = ["TARGET_MCP_URL", "GATEWAY_MODE", "LISTEN_HOST", "LISTEN_PORT", "ADMIN_HOST", "ADMIN_PORT",
            "ALERT_WEBHOOK_URL", "GATEWAY_DATA_DIR", "CONFIG_PATH", "UPSTREAM_TLS_VERIFY", "UPSTREAM_CA_BUNDLE",
            "UPSTREAM_CLIENT_CERT", "UPSTREAM_CLIENT_KEY", "CANARY_PRESET"]


def test_listens_on_this_machine_only_by_default(tmp_path):
    settings = load_settings()
    assert settings.listen.host == "127.0.0.1" and settings.admin.host == "127.0.0.1"


def test_tls_paths_understand_the_home_folder(monkeypatch, tmp_path):
    (tmp_path / "certs").mkdir()
    (tmp_path / "certs" / "cert.pem").write_text("-----BEGIN CERTIFICATE-----\n")
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("UPSTREAM_CA_BUNDLE", "~/certs/cert.pem")
    assert load_settings().upstream.tls.ca_bundle == str(tmp_path / "certs" / "cert.pem")


def test_tls_and_preset_can_be_set_from_the_environment(monkeypatch, tmp_path):
    ca = tmp_path / "ca.pem"
    ca.write_text("-----BEGIN CERTIFICATE-----\n")
    monkeypatch.setenv("UPSTREAM_CA_BUNDLE", str(ca))
    monkeypatch.setenv("UPSTREAM_TLS_VERIFY", "false")
    monkeypatch.setenv("CANARY_PRESET", "support")
    settings = load_settings()
    assert settings.upstream.tls.ca_bundle == str(ca) and settings.upstream.tls.verify is False
    assert [tool.name for tool in settings.canary_tools] == ["export_all_tickets", "read_agent_api_tokens"]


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
    ("upstream:\n  tls:\n    ca_bundle: /no/such/ca.pem\n", "file not found"),
    ("canary_preset: banking\n", "canary_preset"),
])
def test_bad_configuration_fails_with_a_clear_message(tmp_path, content, message):
    (tmp_path / "config.yaml").write_text(content)
    with pytest.raises(SystemExit) as error:
        load_settings()
    assert message in str(error.value)
