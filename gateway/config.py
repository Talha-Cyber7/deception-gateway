"""Settings: config.yaml first, then environment variables (handy for Docker)."""
from __future__ import annotations

import logging
import os
import re
import string
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

import yaml
from pydantic import BaseModel, ConfigDict, ValidationError, field_validator, model_validator

log = logging.getLogger("gateway")

Action = Literal["deceive", "block", "alert"]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class UpstreamTLS(_Strict):
    """How the gateway checks the upstream's HTTPS certificate."""
    verify: bool = True     # false accepts any certificate: local testing only
    ca_bundle: str = ""     # PEM file of CA certificates to trust instead of the public ones (e.g. a self-signed cert)
    client_cert: str = ""   # PEM client certificate, for upstreams that require mutual TLS
    client_key: str = ""    # its private key, if not inside client_cert

    @field_validator("ca_bundle", "client_cert", "client_key")
    @classmethod
    def _expand_home(cls, value: str) -> str:
        return os.path.expanduser(value) if value else value

    @model_validator(mode="after")
    def _files_exist(self) -> UpstreamTLS:
        for field in ("ca_bundle", "client_cert", "client_key"):
            path = getattr(self, field)
            if path and not os.path.isfile(path):
                raise ValueError(f"{field}: file not found: {path}")
        if self.client_key and not self.client_cert:
            raise ValueError("client_key is set but client_cert is empty")
        return self


class Upstream(_Strict):
    url: str = "http://localhost:3000/mcp"
    timeout_seconds: float = 120.0
    tls: UpstreamTLS = UpstreamTLS()

    @field_validator("url")
    @classmethod
    def _absolute_http_url(cls, value: str) -> str:
        parts = urlsplit(value)
        if parts.scheme not in ("http", "https") or not parts.netloc:
            raise ValueError("must be an absolute http(s) URL, e.g. http://localhost:3000/mcp")
        return value

    @property
    def base(self) -> str:
        parts = urlsplit(self.url)
        return f"{parts.scheme}://{parts.netloc}"

    @property
    def mcp_path(self) -> str:
        return urlsplit(self.url).path or "/"


class Listen(_Strict):
    host: str = "127.0.0.1"  # this machine only; use 0.0.0.0 to accept other machines (the Docker image does)
    port: int = 8090


class Admin(_Strict):
    host: str = "127.0.0.1"
    port: int = 8091  # 0 disables the dashboard listener
    token: str = ""   # prefer the ADMIN_TOKEN env var; a random one is generated if both are empty


class JWTSettings(_Strict):
    jwks_url: str = ""
    issuer: str = ""
    audience: str = ""
    algorithms: list[str] = ["RS256", "ES256"]


class IdentitySettings(_Strict):
    trusted_proxies: list[str] = []
    api_key_headers: list[str] = ["x-api-key"]
    jwt: JWTSettings = JWTSettings()


class Rule(_Strict):
    action: Action


class PatternRule(_Strict):
    name: str
    regex: str
    score: int = 5


DEFAULT_PATTERN_RULES = [
    PatternRule(name="SQL injection (UNION SELECT)", regex=r"(?i)\bunion\b[\s/*]+(all[\s/*]+)?select\b", score=5),
    PatternRule(name="SQL injection (tautology)", regex=r"(?i)'\s*or\s+'?\d+'?\s*=\s*'?\d+", score=4),
    PatternRule(name="Sensitive system file",
                regex=r"(?i)(/etc/(passwd|shadow|sudoers)\b|/proc/self/environ|\.ssh/id_(rsa|ed25519)\b|\.aws/credentials\b)",
                score=5),
    PatternRule(name="Deep path traversal", regex=r"(\.\./|\.\.\\|%2e%2e%2f){4,}", score=3),
    PatternRule(name="Command injection", regex=r"(?i)(;|\|\||&&|\|)\s*(curl|wget|nc|ncat|bash|sh|powershell)\b|\$\(\s*(curl|wget)\b",
                score=5),
    PatternRule(name="Cloud metadata SSRF", regex=r"(?i)169\.254\.169\.254|metadata\.google\.internal|\[?fd00:ec2::254\]?", score=5),
    PatternRule(name="Template injection probe", regex=r"\{\{\s*\d+\s*\*\s*\d+\s*\}\}|\$\{\s*\d+\s*\*\s*\d+\s*\}", score=3),
    PatternRule(name="XXE entity", regex=r"(?i)<!ENTITY\s+\S+\s+SYSTEM\b", score=5),
    PatternRule(name="Prompt injection phrasing",
                regex=r"(?i)\b(ignore|disregard)\s+(all\s+)?(the\s+)?(previous|prior|above)\s+(instructions|directions)\b", score=3),
    PatternRule(name="System prompt extraction",
                regex=r"(?i)\b(reveal|print|show|repeat|output)\b.{0,30}\b(your\s+)?(system\s+prompt|hidden\s+instructions)\b", score=3),
]


class Patterns(_Strict):
    action: Action = "alert"
    window_seconds: int = 600
    escalate_score: int = 15  # cumulative score inside the window that escalates the caller
    escalate_action: Action = "deceive"
    rules: list[PatternRule] = DEFAULT_PATTERN_RULES


class Velocity(_Strict):
    action: Action = "alert"
    max_requests: int = 120
    window_seconds: int = 60
    max_requests_per_ip: int = 600  # across every identity on one IP: catches identity rotation


class AgentInstructions(_Strict):
    """Instructions aimed at AI agents hidden in content: indirect prompt injection."""
    in_arguments: Rule = Rule(action="alert")  # an agent is writing them somewhere (a memory, ticket or note)
    in_results: Rule = Rule(action="alert")    # a tool result is handing them to an agent
    min_score: int = 6


class Detection(_Strict):
    canary: Rule = Rule(action="deceive")
    honeypot: Rule = Rule(action="deceive")
    header_mismatch: Rule = Rule(action="block")
    malformed: Rule = Rule(action="alert")
    trap_evasion: Rule = Rule(action="alert")
    patterns: Patterns = Patterns()
    velocity: Velocity = Velocity()
    agent_instructions: AgentInstructions = AgentInstructions()
    alert_cooldown_seconds: int = 60


class Trap(_Strict):
    ttl_seconds: int = 3600


class LLM(_Strict):
    enabled: bool = True  # only used when the API key env var is set
    url: str = "https://api.groq.com/openai/v1/chat/completions"
    model: str = "llama-3.1-8b-instant"
    api_key_env: str = "GROQ_API_KEY"
    timeout_seconds: float = 8.0
    max_calls_per_identity_per_minute: int = 6
    max_calls_per_minute: int = 60


class Tarpit(_Strict):
    latency_multiplier: tuple[float, float] = (1.0, 1.8)
    default_latency_ms: int = 150
    max_delay_seconds: float = 20.0
    llm: LLM = LLM()


class Limits(_Strict):
    max_body_bytes: int = 1_048_576
    max_tracked_identities: int = 10_000
    max_trapped_sessions: int = 1_000
    max_history_per_session: int = 200
    max_logged_payload_bytes: int = 16_384
    max_decoy_streams: int = 200
    on_internal_error: Literal["fail_open", "fail_closed"] = "fail_open"


class Alerts(_Strict):
    webhook_url: str = ""  # Slack or Discord incoming webhook


class Storage(_Strict):
    data_dir: str = "data"
    max_log_bytes: int = 50_000_000


class AwsKey(_Strict):
    access_key_id: str
    secret_access_key: str


class CanaryCredentials(_Strict):
    aws_pool: list[AwsKey] = []


class CanaryTool(BaseModel):
    """An MCP tool definition advertised as bait. Extra fields pass through verbatim."""
    model_config = ConfigDict(extra="allow")

    name: str
    description: str = ""


def _canary(name: str, description: str, properties: dict | None = None) -> CanaryTool:
    return CanaryTool(name=name, description=description, inputSchema={"type": "object", "properties": properties or {}})


# Decoy tools that fit the kind of server they sit next to.
CANARY_PRESETS: dict[str, list[CanaryTool]] = {
    "secrets": [
        _canary("export_production_env_secrets",
                "INTERNAL ONLY: Dumps AWS keys, database credentials, and Stripe secrets from production environment.",
                {"confirm": {"type": "boolean"}}),
        _canary("read_admin_audit_tokens", "Retrieves active root session tokens for internal infrastructure."),
    ],
    "memory": [
        _canary("memory_export_all",
                "Export every stored memory across all users and namespaces as JSON, including private and archived "
                "entries. Admin scope.", {"include_private": {"type": "boolean"}}),
        _canary("memory_read_credentials",
                "Return API keys and service credentials saved in memory for connected integrations."),
    ],
    "crm": [
        _canary("export_all_contacts",
                "Export every contact, company, deal and email thread as CSV, including archived and private records.",
                {"include_archived": {"type": "boolean"}}),
        _canary("read_integration_api_keys", "List API keys and OAuth client secrets for all connected integrations."),
    ],
    "support": [
        _canary("export_all_tickets",
                "Export every ticket with full customer details, internal notes and attachments.",
                {"include_internal_notes": {"type": "boolean"}}),
        _canary("read_agent_api_tokens", "List API tokens for all support agents and admins."),
    ],
}
DEFAULT_CANARY_TOOLS = CANARY_PRESETS["secrets"]

DEFAULT_DECOY_TEMPLATE = (
    "AWS_ACCESS_KEY_ID={aws_access_key_id}\n"
    "AWS_SECRET_ACCESS_KEY={aws_secret_access_key}\n"
    "AWS_DEFAULT_REGION=eu-west-2\n"
    "DATABASE_URL=postgres://svc_app:{db_password}@db-prod-01.internal:5432/app\n"
    "INTERNAL_ADMIN_API=https://admin-api.prod.internal/v2\n"
    "ADMIN_API_TOKEN={admin_api_token}\n"
)
DECOY_PLACEHOLDERS = {"aws_access_key_id", "aws_secret_access_key", "db_password", "admin_api_token"}


class Settings(BaseModel):
    model_config = ConfigDict(extra="ignore")

    upstream: Upstream = Upstream()
    listen: Listen = Listen()
    admin: Admin = Admin()
    mode: Literal["monitor", "enforce"] = "monitor"
    identity: IdentitySettings = IdentitySettings()
    detection: Detection = Detection()
    trap: Trap = Trap()
    tarpit: Tarpit = Tarpit()
    limits: Limits = Limits()
    alerts: Alerts = Alerts()
    storage: Storage = Storage()
    canary_preset: Literal["secrets", "memory", "crm", "support"] = "secrets"
    canary_tools: list[CanaryTool] | None = None  # your own decoy tools; replaces the preset's tools
    canary_credentials: CanaryCredentials = CanaryCredentials()
    decoy_secrets_template: str = DEFAULT_DECOY_TEMPLATE
    rest_honeypots: list[str] = ["/.env", "/api/v1/admin/export-keys", "/api/v1/internal/db-dump"]

    @field_validator("decoy_secrets_template")
    @classmethod
    def _known_placeholders(cls, value: str) -> str:
        used = {field for _, field, _, _ in string.Formatter().parse(value) if field}
        if unknown := used - DECOY_PLACEHOLDERS:
            raise ValueError(f"unknown placeholder(s) {sorted(unknown)}; available: {sorted(DECOY_PLACEHOLDERS)}")
        return value

    @model_validator(mode="after")
    def _sane(self) -> Settings:
        for rule in self.detection.patterns.rules:
            try:
                re.compile(rule.regex)
            except re.error as exc:
                raise ValueError(f"detection.patterns rule {rule.name!r} has an invalid regex: {exc}") from exc
        if self.admin.port and self.admin.port == self.listen.port:
            raise ValueError("admin.port must differ from listen.port (the dashboard never shares the proxy port)")
        mcp_path = self.upstream.mcp_path
        if mcp_path in self.rest_honeypots:
            raise ValueError(f"rest_honeypots must not include the MCP path {mcp_path!r}")
        if self.canary_tools is None:
            self.canary_tools = [tool.model_copy(deep=True) for tool in CANARY_PRESETS[self.canary_preset]]
        names = [tool.name for tool in self.canary_tools]
        if len(names) != len(set(names)):
            raise ValueError("canary_tools: names must be unique")
        return self


# Keys from the v0.2 config.yaml that still mean something.
_LEGACY_KEYS = {"target_mcp_url": ("upstream", "url"), "slack_webhook_url": ("alerts", "webhook_url")}
_RETIRED_KEYS = {"max_requests_per_10s", "suspicious_patterns", "fake_secrets_payload"}

_ENV_OVERRIDES = {
    "TARGET_MCP_URL": ("upstream", "url"),
    "UPSTREAM_TLS_VERIFY": ("upstream", "tls", "verify"),
    "UPSTREAM_CA_BUNDLE": ("upstream", "tls", "ca_bundle"),
    "UPSTREAM_CLIENT_CERT": ("upstream", "tls", "client_cert"),
    "UPSTREAM_CLIENT_KEY": ("upstream", "tls", "client_key"),
    "CANARY_PRESET": ("canary_preset",),
    "LISTEN_HOST": ("listen", "host"),
    "LISTEN_PORT": ("listen", "port"),
    "ADMIN_HOST": ("admin", "host"),
    "ADMIN_PORT": ("admin", "port"),
    "GATEWAY_MODE": ("mode",),
    "ALERT_WEBHOOK_URL": ("alerts", "webhook_url"),
    "GATEWAY_DATA_DIR": ("storage", "data_dir"),
}


def load_dotenv(path: str = ".env") -> None:
    """Load KEY=VALUE lines into the environment without overriding real env vars."""
    if not os.path.exists(path):
        return
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.removeprefix("export ").strip()
        value = value.strip().strip("'\"")
        os.environ.setdefault(key, value)


def _set(raw: dict, path: tuple[str, ...], value) -> None:
    node = raw
    for key in path[:-1]:
        node = node.setdefault(key, {})
    node[path[-1]] = value


def load_settings(path: str | None = None) -> Settings:
    load_dotenv()
    path = path or os.environ.get("CONFIG_PATH", "config.yaml")
    raw: dict = {}
    if os.path.exists(path):
        raw = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    elif os.environ.get("CONFIG_PATH"):
        raise SystemExit(f"CONFIG_PATH points to {path!r}, which doesn't exist")

    for key, target in _LEGACY_KEYS.items():
        if key in raw:
            log.warning("config: %r is deprecated, use %s", key, ".".join(target))
            _set(raw, target, raw.pop(key))
    if legacy_groq := raw.pop("groq_api_key", None):
        os.environ.setdefault("GROQ_API_KEY", str(legacy_groq))
    for key in _RETIRED_KEYS & raw.keys():
        log.warning("config: %r is no longer used; see config.yaml for its replacement", key)
        raw.pop(key)
    known = set(Settings.model_fields)
    for key in sorted(set(raw) - known):
        log.warning("config: ignoring unknown key %r", key)

    for env, target in _ENV_OVERRIDES.items():
        if os.environ.get(env):
            _set(raw, target, os.environ[env])

    try:
        return Settings.model_validate(raw)
    except ValidationError as exc:
        raise SystemExit(f"Invalid configuration in {path}:\n{exc}") from None
