from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Literal, Self
from urllib.parse import parse_qsl, urlsplit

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
    )
    @classmethod
    def validate_header_secret(cls, value: SecretStr | None) -> SecretStr | None:
        if value is None:
            return None
        raw = value.get_secret_value()
        if not raw or len(raw) > 8192 or "\r" in raw or "\n" in raw:
            raise ValueError("validation header values must be nonempty single-line values")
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
    tools: ToolConfig = Field(default_factory=ToolConfig)
    llm: LLMConfig = Field(default_factory=LLMConfig)
    metabase: MetabaseConfig = Field(default_factory=MetabaseConfig)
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
    }
    for environment_name, field_name in validation_environment.items():
        if value := os.getenv(environment_name):
            env_overlay.setdefault("validation", {})[field_name] = value
    return AppConfig.model_validate(_deep_merge(data, env_overlay))
