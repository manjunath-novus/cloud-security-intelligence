import re
from typing import Literal
from uuid import UUID
from urllib.parse import urlsplit

from pydantic import BaseModel, SecretStr, Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class AzureScope(BaseModel, extra="forbid"):
    organization_id: str = Field(min_length=1, max_length=150)
    account_id: str = Field(min_length=1, max_length=150)
    subscription_id: UUID
    resource_group: str = Field(pattern=r"^[a-zA-Z0-9_().-]{1,90}$")

    @field_validator("resource_group")
    @classmethod
    def group_name(cls, value: str) -> str:
        if value.endswith("."):
            raise ValueError("Resource group cannot end with a period")
        return value


class Settings(BaseSettings):
    azure_inventory_enabled: bool = False
    azure_inventory_scopes: list[AzureScope] = Field(default_factory=list, max_length=100)
    azure_inventory_token: SecretStr = SecretStr("")

    @field_validator("azure_inventory_scopes")
    @classmethod
    def unique_scopes(cls, values):
        if len({(v.organization_id, v.account_id) for v in values}) != len(values):
            raise ValueError("Configure only one resource group per workspace account")
        return values

    app_name: str = "Cloud Security Intelligence API"
    app_version: str = "2.0.0"
    environment: Literal["development", "test", "production"] = "development"
    database_url: str = "postgresql+psycopg://postgres:postgres@localhost:5432/cloudsec"
    session_cookie_name: str = "session"
    session_ttl_hours: int = Field(default=24, ge=1, le=720)
    initial_owner_setup_key: str = Field(default="", max_length=512)
    cors_origins: list[str] = ["http://localhost:3000"]
    redis_url: str = "redis://127.0.0.1:6379/0"
    rate_limit_namespace: str = Field(default="cloudsec:limits:v1", pattern=r"^[a-zA-Z0-9:_-]{1,64}$")
    rate_limit_window_seconds: int = Field(default=60, ge=1, le=3600)
    rate_limit_login_ip: int = Field(default=30, ge=1, le=10000)
    rate_limit_login_account: int = Field(default=8, ge=1, le=10000)
    rate_limit_bootstrap_ip: int = Field(default=5, ge=1, le=10000)
    rate_limit_scan_user: int = Field(default=12, ge=1, le=10000)

    @field_validator("redis_url")
    @classmethod
    def valid_redis_url(cls, value: str) -> str:
        parsed = urlsplit(value)
        if parsed.scheme not in {"redis", "rediss"} or not parsed.hostname:
            raise ValueError("Redis URL must use redis:// or rediss:// and include a host")
        _ = parsed.port
        if (parsed.path not in {"", "/"} and not re.fullmatch(r"/[0-9]{1,5}", parsed.path)) or parsed.query or parsed.fragment:
            raise ValueError("Redis URL may include a numeric database path but no query or fragment")
        return value

    @field_validator("session_cookie_name")
    @classmethod
    def valid_cookie_name(cls, value: str) -> str:
        if not re.fullmatch(r"[A-Za-z0-9_!#$%&'*+.^`|~-]+", value) or value.startswith(("__Host-", "__Secure-")):
            raise ValueError("Use a valid, unprefixed HTTP cookie name")
        return value

    @field_validator("cors_origins")
    @classmethod
    def valid_origins(cls, values: list[str]) -> list[str]:
        for value in values:
            parsed = urlsplit(value)
            if (parsed.scheme not in {"http", "https"} or not parsed.hostname
                    or parsed.username is not None or parsed.password is not None
                    or parsed.path or parsed.query or parsed.fragment
                    or value != f"{parsed.scheme}://{parsed.netloc}"
                    or any(c.isspace() for c in value)):
                raise ValueError("CORS origins must be exact HTTP(S) origins without paths or wildcards")
            # Accessing port validates its syntax and range.
            _ = parsed.port
            if "*" in parsed.netloc or "\\" in parsed.netloc:
                raise ValueError("CORS origins cannot include wildcards or backslashes")
        return values

    @model_validator(mode="after")
    def production_origins(self):
        if self.environment == "production" and any(
            not origin.startswith("https://") for origin in self.cors_origins
        ):
            raise ValueError("Production CORS origins must use HTTPS")
        return self

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )


settings = Settings()
