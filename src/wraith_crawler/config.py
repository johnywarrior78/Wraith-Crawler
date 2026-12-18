from __future__ import annotations

import os
import re
from ipaddress import ip_address
from pathlib import Path
from typing import Any, Literal, Self
from urllib.parse import parse_qsl, urlsplit
from xml.etree import ElementTree

import yaml
from pydantic import BaseModel, Field, SecretStr, field_validator, model_validator
from sqlalchemy.engine import URL

from .enums import ScanProfile


class DatabaseConfig(BaseModel):
    url: SecretStr | None = None
    host: str = "127.0.0.1"
    port: int = 5432
    name: str = "wraith_crawler"
    username: str = "wraith_crawler"
    password: SecretStr | None = None
    pool_size: int = 10
    pool_timeout: int = 30

    def sqlalchemy_url(self) -> str:
        if self.url:
            return self.url.get_secret_value()
        if not self.password:
            raise ValueError("database password or WRAITH_DATABASE_URL is required")
        return URL.create(
            "postgresql+psycopg",
            username=self.username,
            password=self.password.get_secret_value(),
            host=self.host,
            port=self.port,
            database=self.name,
        ).render_as_string(hide_password=False)


class RateConfig(BaseModel):
    global_requests_per_second: float = 5.0
    target_concurrency: int = 2
    plugin_concurrency: int = 4
    request_timeout_seconds: float = 15.0
    tool_timeout_seconds: float = 300.0
    retries: int = 2
    crawl_depth: int = 3
    max_endpoints: int = 1000
    max_candidates: int = 250


class QueueConfig(BaseModel):
    worker_count: int = Field(default=4, ge=1, le=64)
    worker_plugin_concurrency: int = Field(default=2, ge=1, le=8)
    worker_memory_mb: int = Field(default=1536, ge=512, le=65_536)
    host_reserved_memory_mb: int = Field(default=4096, ge=512, le=262_144)
    worker_cpu_cores: float = Field(default=1.5, ge=0.25, le=16.0)
    worker_database_pool_size: int = Field(default=3, ge=1, le=10)
    worker_database_max_overflow: int = Field(default=1, ge=0, le=10)
    database_connection_budget: int = Field(default=48, ge=4, le=1_000)
    database_worker_limit: int = Field(default=32, ge=1, le=64)
    inline_target_limit: int = Field(default=100, ge=1, le=10_000)
    poll_seconds: float = Field(default=2.0, ge=0.1, le=60.0)
    lease_seconds: int = Field(default=900, ge=60, le=86_400)
    heartbeat_seconds: int = Field(default=30, ge=5, le=3_600)
    max_attempts: int = Field(default=3, ge=1, le=10)
    ingestion_chunk_size: int = Field(default=500, ge=10, le=5_000)

    @model_validator(mode="after")
    def validate_lease_window(self) -> Self:
        if self.heartbeat_seconds * 2 >= self.lease_seconds:
            raise ValueError("queue lease_seconds must exceed twice heartbeat_seconds")
        return self


class ToolConfig(BaseModel):
    httpx: str = "httpx"
    katana: str = "katana"
    nuclei: str = "nuclei"
    nuclei_target_mode: Literal["auto", "origins", "endpoints"] = "auto"
    dalfox: str = "dalfox"
    sqlmap: str = "sqlmap"
    nikto: str = "nikto"
    retire: str = "retire"


class LLMConfig(BaseModel):
    enabled: bool = False
    provider: str = "ollama"
    endpoint: str = "http://127.0.0.1:11434"
    model: str = "qwen2.5:7b"
    timeout_seconds: float = 30.0
    retries: int = 1


class MetabaseConfig(BaseModel):
    enabled: bool = True
    url: str = "http://127.0.0.1:3000"
    health_timeout_seconds: float = 10.0


class ArtexConfig(BaseModel):
    """Optional handoff to a separately deployed ARTEX instance."""

    enabled: bool = False
    url: str = "http://127.0.0.1:8787"
    username: str = "ARTEX"
    password: SecretStr | None = None
    timeout_seconds: float = Field(default=20.0, ge=1.0, le=120.0)
    task_timeout_seconds: int = Field(default=3600, ge=300, le=86_400)

    @field_validator("url")
    @classmethod
    def validate_url(cls, value: str) -> str:
        value = value.rstrip("/")
        parts = urlsplit(value)
        if (
            parts.scheme not in {"http", "https"}
            or not parts.hostname
            or parts.username
            or parts.password
            or parts.query
            or parts.fragment
            or parts.path not in {"", "/"}
        ):
            raise ValueError("ARTEX URL must be an absolute origin without credentials or a path")
        if parts.scheme == "http":
            host = parts.hostname.lower()
            try:
                loopback = ip_address(host).is_loopback
            except ValueError:
                loopback = host == "localhost"
            if not loopback:
                raise ValueError("ARTEX must use HTTPS unless it is bound to a loopback address")
        return value

    @field_validator("username")
    @classmethod
    def validate_username(cls, value: str) -> str:
        if value != "ARTEX":
            raise ValueError("the current ARTEX API username is ARTEX")
        return value


class MCPToolConfig(BaseModel):
    """One exact, operator-allowlisted MCP tool invocation shape."""

    target_argument: str = "target"
    target_format: Literal["url", "origin", "hostname"] = "url"
    fixed_arguments: dict[str, Any] = Field(default_factory=dict)

    @field_validator("target_argument")
    @classmethod
    def validate_target_argument(cls, value: str) -> str:
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", value):
            raise ValueError("MCP target_argument must be a simple identifier")
        return value

    @model_validator(mode="after")
    def validate_fixed_arguments(self) -> Self:
        if self.target_argument in self.fixed_arguments:
            raise ValueError("MCP fixed_arguments cannot override target_argument")
        try:
            import json

            encoded = json.dumps(self.fixed_arguments)
        except (TypeError, ValueError) as exc:
            raise ValueError("MCP fixed_arguments must be JSON serializable") from exc
        if len(encoded.encode("utf-8")) > 16_384:
            raise ValueError("MCP fixed_arguments must be at most 16384 bytes")
        return self


class MCPServerConfig(BaseModel):
    """A local stdio MCP adapter. Remote services stay behind that adapter."""

    enabled: bool = False
    command: str
    args: list[str] = Field(default_factory=list)
    timeout_seconds: float = Field(default=900.0, ge=1.0, le=7_200.0)
    max_response_bytes: int = Field(default=1_048_576, ge=4_096, le=4_194_304)
    tools: dict[str, MCPToolConfig] = Field(default_factory=dict)

    @field_validator("command")
    @classmethod
    def validate_command(cls, value: str) -> str:
        if not value.startswith("/") or "\x00" in value or "\n" in value or "\r" in value:
            raise ValueError("MCP command must be a single-line absolute path")
        return value

    @field_validator("args")
    @classmethod
    def validate_args(cls, values: list[str]) -> list[str]:
        if len(values) > 32:
            raise ValueError("MCP adapters accept at most 32 configured arguments")
        for value in values:
            if len(value) > 2048 or "\x00" in value or "\n" in value or "\r" in value:
                raise ValueError("MCP adapter arguments must be bounded single-line values")
        return values

    @field_validator("tools")
    @classmethod
    def validate_tools(cls, values: dict[str, MCPToolConfig]) -> dict[str, MCPToolConfig]:
        for name in values:
            if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,127}", name):
                raise ValueError(f"invalid MCP tool name: {name}")
        return values


class MCPConfig(BaseModel):
    enabled: bool = False
    servers: dict[str, MCPServerConfig] = Field(default_factory=dict)

    @field_validator("servers")
    @classmethod
    def validate_servers(cls, values: dict[str, MCPServerConfig]) -> dict[str, MCPServerConfig]:
        for name in values:
            if not re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", name):
                raise ValueError(f"invalid MCP server name: {name}")
        return values


class ActiveValidationConfig(BaseModel):
    """Operator-supplied proof infrastructure and test identities."""

    ssrf_callback_url: SecretStr | None = None
    ssrf_poll_url: SecretStr | None = None
    ssrf_poll_authorization: SecretStr | None = None
    ssrf_poll_attempts: int = Field(default=3, ge=1, le=10)
    ssrf_poll_interval_seconds: float = Field(default=1.0, ge=0.0, le=10.0)
    idor_identity_a_authorization: SecretStr | None = None
    idor_identity_a_cookie: SecretStr | None = None
    idor_identity_b_authorization: SecretStr | None = None
    idor_identity_b_cookie: SecretStr | None = None
    idor_identity_a_object_id: SecretStr | None = None
    idor_identity_b_object_id: SecretStr | None = None
    traversal_canary_path: SecretStr | None = None
    traversal_canary_token: SecretStr | None = None
    xxe_endpoint_url: SecretStr | None = None
    xxe_body_template: SecretStr | None = None
    xxe_authorization: SecretStr | None = None
    xxe_cookie: SecretStr | None = None
    jwt_read_only_url: SecretStr | None = None
    jwt_authorization: SecretStr | None = None

    @field_validator("ssrf_callback_url", "ssrf_poll_url")
    @classmethod
    def validate_ssrf_template(cls, value: SecretStr | None) -> SecretStr | None:
        if value is None:
            return None
        raw = value.get_secret_value()
        if len(raw) > 2048 or "\r" in raw or "\n" in raw:
            raise ValueError("SSRF URL templates must be at most 2048 characters")
        if raw.count("{token}") != 1:
            raise ValueError("SSRF URL templates must contain exactly one {token} placeholder")
        rendered = raw.replace("{token}", "wraith-validation-token")
        parts = urlsplit(rendered)
        if (
            parts.scheme != "https"
            or not parts.hostname
            or parts.username
            or parts.password
            or parts.fragment
        ):
            raise ValueError("SSRF URL templates must be credential-free absolute HTTPS URLs")
        for name, item in parse_qsl(urlsplit(raw).query, keep_blank_values=True):
            if re.search(
                r"(?i)(?:pass|secret|token|api[_-]?key|authorization|auth|cookie|session|jwt)",
                name,
            ) and item != "{token}":
                raise ValueError(
                    "SSRF URL templates must put API credentials in the authorization setting"
                )
        return value

    @field_validator(
        "ssrf_poll_authorization",
        "idor_identity_a_authorization",
        "idor_identity_a_cookie",
        "idor_identity_b_authorization",
        "idor_identity_b_cookie",
        "xxe_authorization",
        "xxe_cookie",
        "jwt_authorization",
    )
    @classmethod
    def validate_header_secret(cls, value: SecretStr | None) -> SecretStr | None:
        if value is None:
            return None
        raw = value.get_secret_value()
        if not raw or len(raw) > 8192 or "\r" in raw or "\n" in raw:
            raise ValueError("validation header values must be nonempty single-line values")
        return value

    @field_validator("xxe_endpoint_url", "jwt_read_only_url")
    @classmethod
    def validate_active_https_url(cls, value: SecretStr | None) -> SecretStr | None:
        if value is None:
            return None
        raw = value.get_secret_value()
        parts = urlsplit(raw)
        if (
            len(raw) > 2048
            or "\r" in raw
            or "\n" in raw
            or parts.scheme != "https"
            or not parts.hostname
            or parts.username
            or parts.password
            or parts.fragment
        ):
            raise ValueError("active validation endpoints must be credential-free HTTPS URLs")
        return value

    @field_validator("xxe_body_template")
    @classmethod
    def validate_xxe_body_template(cls, value: SecretStr | None) -> SecretStr | None:
        if value is None:
            return None
        raw = value.get_secret_value()
        if len(raw) > 65_536 or raw.count("{wraith_entity}") != 1:
            raise ValueError(
                "XXE body template must be at most 65536 characters and contain one "
                "{wraith_entity} placeholder"
            )
        if re.search(r"(?i)<!\s*(?:DOCTYPE|ENTITY)|\b(?:SYSTEM|PUBLIC)\b", raw):
            raise ValueError("XXE body template must not contain DTD or entity declarations")
        document = re.sub(r"^\s*<\?xml[^?]*\?>", "", raw, count=1, flags=re.I)
        if not re.match(r"^\s*<[A-Za-z_][A-Za-z0-9_.-]*(?:\s|>)", document):
            raise ValueError("XXE body template must use a simple, non-namespaced root element")
        try:
            ElementTree.fromstring(  # noqa: S314 - bounded operator template, DTD forbidden
                raw.replace("{wraith_entity}", "wraith-canary")
            )
        except ElementTree.ParseError as exc:
            raise ValueError("XXE body template must be a complete XML document") from exc
        return value

    @field_validator("traversal_canary_path")
    @classmethod
    def validate_traversal_canary_path(cls, value: SecretStr | None) -> SecretStr | None:
        if value is None:
            return None
        raw = value.get_secret_value()
        lowered = raw.lower()
        forbidden = ("/etc/", "/proc/", "/sys/", "/dev/", ".ssh", "passwd", "shadow")
        if (
            not raw
            or len(raw) > 512
            or "wraith" not in lowered
            or any(item in lowered for item in forbidden)
            or any(ord(character) < 32 for character in raw)
        ):
            raise ValueError("traversal canary path must name a Wraith-specific safe fixture")
        return value

    @field_validator("traversal_canary_token")
    @classmethod
    def validate_traversal_canary_token(cls, value: SecretStr | None) -> SecretStr | None:
        if value is None:
            return None
        raw = value.get_secret_value()
        if (
            len(raw) < 16
            or len(raw) > 256
            or not raw.lower().startswith("wraith-canary-")
            or any(ord(character) < 32 for character in raw)
        ):
            raise ValueError("traversal canary token must start with wraith-canary-")
        return value

    @field_validator("idor_identity_a_object_id", "idor_identity_b_object_id")
    @classmethod
    def validate_object_id(cls, value: SecretStr | None) -> SecretStr | None:
        if value is None:
            return None
        raw = value.get_secret_value()
        if not raw or len(raw) > 256 or any(ord(character) < 32 for character in raw):
            raise ValueError("IDOR object IDs must be 1-256 characters without controls")
        return value

    @model_validator(mode="after")
    def validate_separate_ssrf_endpoints(self) -> Self:
        if self.traversal_canary_path and self.traversal_canary_token:
            canary_path = self.traversal_canary_path.get_secret_value()
            canary_token = self.traversal_canary_token.get_secret_value()
            if canary_token in canary_path:
                raise ValueError("traversal canary token must not appear in the canary path")
        if not self.ssrf_callback_url or not self.ssrf_poll_url:
            return self

        def endpoint_identity(value: SecretStr) -> tuple[object, ...]:
            parts = urlsplit(
                value.get_secret_value().replace(
                    "{token}", "wraith-validation-token"
                )
            )
            return (
                (parts.hostname or "").lower(),
                parts.port or 443,
                parts.path or "/",
                tuple(sorted(parse_qsl(parts.query, keep_blank_values=True))),
            )

        if endpoint_identity(self.ssrf_callback_url) == endpoint_identity(
            self.ssrf_poll_url
        ):
            raise ValueError("SSRF callback and poll templates must be separate endpoints")
        return self


class AppConfig(BaseModel):
    environment: str = "production"
    database: DatabaseConfig = Field(default_factory=DatabaseConfig)
    rate: RateConfig = Field(default_factory=RateConfig)
    queue: QueueConfig = Field(default_factory=QueueConfig)
    tools: ToolConfig = Field(default_factory=ToolConfig)
    llm: LLMConfig = Field(default_factory=LLMConfig)
    metabase: MetabaseConfig = Field(default_factory=MetabaseConfig)
    artex: ArtexConfig = Field(default_factory=ArtexConfig)
    mcp: MCPConfig = Field(default_factory=MCPConfig)
    validation: ActiveValidationConfig = Field(default_factory=ActiveValidationConfig)
    profile: ScanProfile = ScanProfile.STANDARD
    log_level: str = "INFO"
    session_ttl_minutes: int = 480
    session_cookie_secure: bool = True
    allowed_origins: list[str] = Field(default_factory=list)
    report_output_directory: Path = Path("output")

    @field_validator("environment")
    @classmethod
    def validate_environment(cls, value: str) -> str:
        value = value.lower()
        if value not in {"production", "staging", "development", "test"}:
            raise ValueError("unsupported environment")
        return value


def _deep_merge(base: dict[str, Any], overlay: dict[str, Any]) -> dict[str, Any]:
    result = dict(base)
    for key, value in overlay.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = _deep_merge(result[key], value)
        else:
            result[key] = value
    return result


def load_config(path: str | Path | None = None) -> AppConfig:
    data: dict[str, Any] = {}
    if path:
        config_path = Path(path)
        if not config_path.is_file():
            raise FileNotFoundError(config_path)
        loaded = yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}
        if not isinstance(loaded, dict):
            raise ValueError("configuration root must be a mapping")
        data = loaded

    env_overlay: dict[str, Any] = {}
    if url := os.getenv("WRAITH_DATABASE_URL"):
        env_overlay.setdefault("database", {})["url"] = url
    if environment := os.getenv("WRAITH_ENVIRONMENT"):
        env_overlay["environment"] = environment
    if log_level := os.getenv("WRAITH_LOG_LEVEL"):
        env_overlay["log_level"] = log_level
    if metabase_url := os.getenv("WRAITH_METABASE_URL"):
        env_overlay.setdefault("metabase", {})["url"] = metabase_url
    if worker_count := os.getenv("WRAITH_WORKER_COUNT"):
        env_overlay.setdefault("queue", {})["worker_count"] = worker_count
    if worker_plugin_concurrency := os.getenv("WRAITH_WORKER_PLUGIN_CONCURRENCY"):
        env_overlay.setdefault("queue", {})[
            "worker_plugin_concurrency"
        ] = worker_plugin_concurrency
    if mcp_enabled := os.getenv("WRAITH_MCP_ENABLED"):
        env_overlay.setdefault("mcp", {})["enabled"] = mcp_enabled
    artex_environment = {
        "WRAITH_ARTEX_ENABLED": "enabled",
        "WRAITH_ARTEX_URL": "url",
        "WRAITH_ARTEX_USERNAME": "username",
        "WRAITH_ARTEX_PASSWORD": "password",
    }
    for environment_name, field_name in artex_environment.items():
        if value := os.getenv(environment_name):
            env_overlay.setdefault("artex", {})[field_name] = value
    validation_environment = {
        "WRAITH_SSRF_CALLBACK_URL": "ssrf_callback_url",
        "WRAITH_SSRF_POLL_URL": "ssrf_poll_url",
        "WRAITH_SSRF_POLL_AUTHORIZATION": "ssrf_poll_authorization",
        "WRAITH_IDOR_IDENTITY_A_AUTHORIZATION": "idor_identity_a_authorization",
        "WRAITH_IDOR_IDENTITY_A_COOKIE": "idor_identity_a_cookie",
        "WRAITH_IDOR_IDENTITY_B_AUTHORIZATION": "idor_identity_b_authorization",
        "WRAITH_IDOR_IDENTITY_B_COOKIE": "idor_identity_b_cookie",
        "WRAITH_IDOR_IDENTITY_A_OBJECT_ID": "idor_identity_a_object_id",
        "WRAITH_IDOR_IDENTITY_B_OBJECT_ID": "idor_identity_b_object_id",
        "WRAITH_TRAVERSAL_CANARY_PATH": "traversal_canary_path",
        "WRAITH_TRAVERSAL_CANARY_TOKEN": "traversal_canary_token",
        "WRAITH_XXE_ENDPOINT_URL": "xxe_endpoint_url",
        "WRAITH_XXE_BODY_TEMPLATE": "xxe_body_template",
        "WRAITH_XXE_AUTHORIZATION": "xxe_authorization",
        "WRAITH_XXE_COOKIE": "xxe_cookie",
        "WRAITH_JWT_READ_ONLY_URL": "jwt_read_only_url",
        "WRAITH_JWT_AUTHORIZATION": "jwt_authorization",
    }
    for environment_name, field_name in validation_environment.items():
        if value := os.getenv(environment_name):
            env_overlay.setdefault("validation", {})[field_name] = value
    return AppConfig.model_validate(_deep_merge(data, env_overlay))
