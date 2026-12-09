import pytest

from backend.config import Settings


def test_production_configuration_requires_security_controls(monkeypatch):
    monkeypatch.setenv("WATCHTOWER_ENV", "production")
    monkeypatch.setenv("DATABASE_URL", "postgresql+psycopg://watchtower_app:secret@db.example/watchtower")
    monkeypatch.setenv("RATE_LIMIT_HMAC_KEY", "test-only-high-entropy-placeholder-key")
    monkeypatch.setenv("OWNER_BOOTSTRAP_TOKEN_HASH", "a" * 64)
    monkeypatch.setenv("ALLOWED_ORIGINS", "https://watchtower.example")
    monkeypatch.setenv("APP_BASE_URL", "https://watchtower.example")
    monkeypatch.setenv("SMTP_HOST", "smtp.example")
    monkeypatch.setenv("MAIL_FROM", "watchtower@example.com")
    monkeypatch.setenv("SMTP_USE_STARTTLS", "true")

    settings = Settings.from_environment()
    assert settings.session_cookie_secure is True
    assert settings.allowed_origins == ("https://watchtower.example",)

    monkeypatch.delenv("ALLOWED_ORIGINS")
    with pytest.raises(RuntimeError, match="ALLOWED_ORIGINS"):
        Settings.from_environment()
