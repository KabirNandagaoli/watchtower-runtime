"""Environment-backed application settings. Secrets are never logged."""
from __future__ import annotations

import os
from dataclasses import dataclass
from functools import lru_cache
from typing import Optional


@dataclass(frozen=True)
class Settings:
    database_url: Optional[str]
    app_environment: str
    session_ttl_seconds: int
    session_cookie_name: str
    session_cookie_secure: bool
    allowed_origins: tuple[str, ...]
    app_base_url: str
    login_attempt_limit: int
    login_window_seconds: int
    rate_limit_hmac_key: Optional[str]
    bootstrap_token_hash: Optional[str]
    mail_from: Optional[str]
    smtp_host: Optional[str]
    smtp_port: int
    smtp_username: Optional[str]
    smtp_password: Optional[str]
    smtp_use_starttls: bool

    @classmethod
    def from_environment(cls) -> "Settings":
        database_url = os.getenv("DATABASE_URL")
        if database_url and database_url.startswith("postgres://"):
            database_url = "postgresql+psycopg://" + database_url[len("postgres://"):]
        elif database_url and database_url.startswith("postgresql://"):
            database_url = "postgresql+psycopg://" + database_url[len("postgresql://"):]

        environment = os.getenv("WATCHTOWER_ENV", "development").lower()
        allowed_origins = tuple(filter(None, (x.strip() for x in os.getenv("ALLOWED_ORIGINS", "").split(","))))
        if environment == "production" and not database_url:
            raise RuntimeError("DATABASE_URL is required in production")
        if environment == "production" and not os.getenv("RATE_LIMIT_HMAC_KEY"):
            raise RuntimeError("RATE_LIMIT_HMAC_KEY is required in production")
        if environment == "production" and len(os.getenv("RATE_LIMIT_HMAC_KEY", "")) < 32:
            raise RuntimeError("RATE_LIMIT_HMAC_KEY must contain at least 32 characters in production")
        if environment == "production" and not os.getenv("OWNER_BOOTSTRAP_TOKEN_HASH"):
            raise RuntimeError("OWNER_BOOTSTRAP_TOKEN_HASH is required for initial owner setup")
        bootstrap_hash = os.getenv("OWNER_BOOTSTRAP_TOKEN_HASH", "")
        if environment == "production" and (len(bootstrap_hash) != 64 or any(c not in "0123456789abcdefABCDEF" for c in bootstrap_hash)):
            raise RuntimeError("OWNER_BOOTSTRAP_TOKEN_HASH must be a SHA-256 hex digest in production")
        if environment == "production" and not allowed_origins:
            raise RuntimeError("ALLOWED_ORIGINS must contain the deployed Watchtower origin in production")
        if environment == "production" and not os.getenv("APP_BASE_URL", "").startswith("https://"):
            raise RuntimeError("APP_BASE_URL must use HTTPS in production")
        if environment == "production" and (not os.getenv("SMTP_HOST") or not os.getenv("MAIL_FROM")):
            raise RuntimeError("SMTP_HOST and MAIL_FROM are required in production")
        if (os.getenv("SMTP_USE_STARTTLS", "true").lower() != "true" and environment != "test"
                and os.getenv("SMTP_HOST", "").lower() not in {"localhost", "127.0.0.1", "::1"}):
            raise RuntimeError("SMTP STARTTLS may be disabled only for a local test mail sink")
        if environment == "production" and os.getenv("SMTP_USE_STARTTLS", "true").lower() != "true":
            raise RuntimeError("SMTP_USE_STARTTLS must remain enabled in production")
        if database_url and not database_url.startswith("postgresql+psycopg://"):
            raise RuntimeError("DATABASE_URL must use PostgreSQL with the psycopg driver")

        return cls(
            database_url=database_url,
            app_environment=environment,
            session_ttl_seconds=int(os.getenv("SESSION_TTL_SECONDS", "43200")),
            session_cookie_name=os.getenv("SESSION_COOKIE_NAME", "watchtower_session"),
            session_cookie_secure=environment == "production" or os.getenv("SESSION_COOKIE_SECURE", "false").lower() == "true",
            allowed_origins=allowed_origins,
            app_base_url=os.getenv("APP_BASE_URL", "http://127.0.0.1:8000").rstrip("/"),
            login_attempt_limit=int(os.getenv("LOGIN_ATTEMPT_LIMIT", "10")),
            login_window_seconds=int(os.getenv("LOGIN_WINDOW_SECONDS", "900")),
            rate_limit_hmac_key=os.getenv("RATE_LIMIT_HMAC_KEY"),
            bootstrap_token_hash=os.getenv("OWNER_BOOTSTRAP_TOKEN_HASH"),
            mail_from=os.getenv("MAIL_FROM"),
            smtp_host=os.getenv("SMTP_HOST"),
            smtp_port=int(os.getenv("SMTP_PORT", "587")),
            smtp_username=os.getenv("SMTP_USERNAME"),
            smtp_password=os.getenv("SMTP_PASSWORD"),
            smtp_use_starttls=os.getenv("SMTP_USE_STARTTLS", "true").lower() == "true",
        )


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings.from_environment()
