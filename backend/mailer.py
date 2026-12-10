"""SMTP delivery. It fails closed if real mail delivery is not configured."""
from __future__ import annotations

import smtplib
import ssl
from email.message import EmailMessage

from fastapi import HTTPException

from .config import get_settings


def require_mail_configuration() -> None:
    settings = get_settings()
    if not settings.smtp_host or not settings.mail_from:
        raise HTTPException(status_code=503, detail="Email delivery is not configured")


def send_email(recipient: str, subject: str, body: str) -> None:
    settings = get_settings()
    if not settings.smtp_host or not settings.mail_from:
        raise HTTPException(status_code=503, detail="Email delivery is not configured")
    message = EmailMessage()
    message["From"] = settings.mail_from
    message["To"] = recipient
    message["Subject"] = subject
    message.set_content(body)
    try:
        with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=10) as client:
            client.ehlo()
            if settings.smtp_use_starttls:
                client.starttls(context=ssl.create_default_context())
                client.ehlo()
            if settings.smtp_username:
                client.login(settings.smtp_username, settings.smtp_password or "")
            client.send_message(message)
    except (OSError, smtplib.SMTPException):
        # Do not log addresses, message bodies, provider diagnostics or credentials.
        raise HTTPException(status_code=503, detail="Email delivery is temporarily unavailable") from None
