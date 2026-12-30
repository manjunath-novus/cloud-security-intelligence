import re
from typing import Literal
from urllib.parse import urlsplit

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "Cloud Security Intelligence API"
    app_version: str = "2.0.0"
    environment: Literal["development", "test", "production"] = "development"
    database_url: str = "postgresql+psycopg://postgres:postgres@localhost:5432/cloudsec"
    session_cookie_name: str = "session"
    session_ttl_hours: int = Field(default=24, ge=1, le=720)
    initial_owner_setup_key: str = Field(default="", max_length=512)
    cors_origins: list[str] = ["http://localhost:3000"]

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
