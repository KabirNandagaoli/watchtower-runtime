"""Server-side human sessions and email-bound account verification."""
from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Optional
from uuid import UUID, uuid4

from fastapi import Depends, HTTPException, Request, Response
from sqlalchemy import case, delete, func, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from .config import get_settings
from .db import get_db, set_security_context
from .db_models import AgentCredential, AuthRateLimit, AuthSession, User
from .security import hash_password, hash_token, new_opaque_token, token_matches, verify_password

COOKIE_MAX_AGE_CAP = 60 * 60 * 24 * 30
_DUMMY_HASH = hash_password("watchtower-nonexistent-account-timing-check")


@dataclass(frozen=True)
class Principal:
    user: User
    auth_session: AuthSession


@dataclass(frozen=True)
class AgentPrincipal:
    credential_id: UUID
    workspace_id: UUID
    agent_id: UUID
    task_id: UUID
    scopes: tuple[str, ...]


def normalize_email(email: str) -> str:
    return email.strip().casefold()


def _set_session_cookies(response: Response, raw_session: str, raw_csrf: str) -> None:
    settings = get_settings()
    age = min(settings.session_ttl_seconds, COOKIE_MAX_AGE_CAP)
    response.set_cookie(settings.session_cookie_name, raw_session, max_age=age, httponly=True,
                        secure=settings.session_cookie_secure, samesite="lax", path="/")
    response.set_cookie("watchtower_csrf", raw_csrf, max_age=age, httponly=False,
                        secure=settings.session_cookie_secure, samesite="lax", path="/")


def clear_session_cookies(response: Response) -> None:
    settings = get_settings()
    response.delete_cookie(settings.session_cookie_name, path="/", secure=settings.session_cookie_secure,
                           httponly=True, samesite="lax")
    response.delete_cookie("watchtower_csrf", path="/", secure=settings.session_cookie_secure,
                           httponly=False, samesite="lax")


def issue_session(db: Session, user: User, response: Response) -> None:
    now = datetime.now(timezone.utc)
    raw_session, raw_csrf = new_opaque_token(), new_opaque_token()
    db.add(AuthSession(id=uuid4(), user_id=user.id, token_hash=hash_token(raw_session),
                       csrf_token_hash=hash_token(raw_csrf), created_at=now,
                       expires_at=now + timedelta(seconds=get_settings().session_ttl_seconds)))
    _set_session_cookies(response, raw_session, raw_csrf)


def _login_rate_key(email: str, request: Request) -> str:
    # Store no raw email address or IP in the throttling table.
    settings = get_settings()
    if not settings.rate_limit_hmac_key:
        raise HTTPException(status_code=503, detail="Authentication throttling is not configured")
    host = request.client.host if request.client else "unknown"
    message = (normalize_email(email) + "\0" + host).encode("utf-8")
    return hmac.new(settings.rate_limit_hmac_key.encode("utf-8"), message, hashlib.sha256).hexdigest()


def consume_login_attempt(db: Session, request: Request, email: str) -> None:
    settings = get_settings()
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(seconds=settings.login_window_seconds)
    key_hash = _login_rate_key(email, request)
    expired = AuthRateLimit.window_started_at < cutoff
    statement = pg_insert(AuthRateLimit).values(key_hash=key_hash, window_started_at=now, attempts=1)
    statement = statement.on_conflict_do_update(
        index_elements=[AuthRateLimit.key_hash],
        set_={
            "window_started_at": case((expired, now), else_=AuthRateLimit.window_started_at),
            "attempts": case((expired, 1), else_=AuthRateLimit.attempts + 1),
            "updated_at": now,
        },
    )
    db.execute(statement)
    attempts = db.scalar(select(AuthRateLimit.attempts).where(AuthRateLimit.key_hash == key_hash)) or 0
    db.commit()  # Failed-login counters must survive the rejected request.
    if attempts > settings.login_attempt_limit:
        raise HTTPException(status_code=429, detail="Too many authentication attempts. Try again later.")


def get_current_principal(request: Request, db: Session = Depends(get_db)) -> Principal:
    raw = request.cookies.get(get_settings().session_cookie_name)
    if not raw:
        raise HTTPException(status_code=401, detail="Authentication required")
    now = datetime.now(timezone.utc)
    auth_session = db.scalar(select(AuthSession).where(
        AuthSession.token_hash == hash_token(raw), AuthSession.revoked_at.is_(None), AuthSession.expires_at > now
    ))
    if auth_session is None:
        raise HTTPException(status_code=401, detail="Authentication required")
    user = db.get(User, auth_session.user_id)
    if user is None or user.status != "active" or user.email_verified_at is None:
        raise HTTPException(status_code=401, detail="Authentication required")
    set_security_context(db, user_id=user.id, workspace_id=None)
    return Principal(user=user, auth_session=auth_session)


def get_agent_principal(workspace_id: UUID, agent_id: UUID, task_id: UUID,
                        request: Request, db: Session = Depends(get_db)) -> AgentPrincipal:
    """Authenticate a task-scoped bearer credential, never a human cookie."""
    from .db import set_security_context
    from .security import hash_token
    header = request.headers.get("authorization", "")
    scheme, _, token = header.partition(" ")
    if scheme.lower() != "bearer" or not token.startswith("wt_agent_") or len(token) > 256:
        raise HTTPException(status_code=401, detail="Agent authentication required",
                            headers={"WWW-Authenticate": "Bearer"})
    set_security_context(db, user_id=None, workspace_id=workspace_id)
    credential = db.scalar(select(AgentCredential).where(
        AgentCredential.secret_hash == hash_token(token),
        AgentCredential.workspace_id == workspace_id,
        AgentCredential.agent_id == agent_id,
        AgentCredential.task_id == task_id,
    ))
    now = datetime.now(timezone.utc)
    if (credential is None or credential.revoked_at is not None
            or (credential.expires_at is not None and credential.expires_at <= now)):
        raise HTTPException(status_code=401, detail="Agent authentication required",
                            headers={"WWW-Authenticate": "Bearer"})
    credential.last_used_at = now
    # Keep the route's early scope rejection fail-closed for malformed JSON.
    # The authorization gateway independently validates the persisted value.
    scopes = credential.scopes
    early_scopes = tuple(scopes) if isinstance(scopes, list) else ()
    return AgentPrincipal(credential.id, workspace_id, agent_id, task_id, early_scopes)


def verify_csrf(request: Request, principal: Principal) -> None:
    if request.method.upper() in {"GET", "HEAD", "OPTIONS"}:
        return
    settings = get_settings()
    origin = request.headers.get("origin")
    if origin and settings.allowed_origins and origin not in settings.allowed_origins:
        raise HTTPException(status_code=403, detail="Request origin is not allowed")
    cookie_token = request.cookies.get("watchtower_csrf", "")
    header_token = request.headers.get("x-csrf-token", "")
    if not cookie_token or not header_token or not token_matches(cookie_token, principal.auth_session.csrf_token_hash):
        raise HTTPException(status_code=403, detail="CSRF validation failed")
    if not hmac.compare_digest(cookie_token, header_token):
        raise HTTPException(status_code=403, detail="CSRF validation failed")


def authenticate_login(db: Session, request: Request, email: str, password: str, response: Response) -> User:
    normalized = normalize_email(email)
    user = db.scalar(select(User).where(User.email_normalized == normalized))
    password_ok = verify_password(password, user.password_hash if user else _DUMMY_HASH)
    consume_login_attempt(db, request, normalized)
    if user is None or not password_ok or user.status != "active" or user.email_verified_at is None:
        raise HTTPException(status_code=401, detail="Email or password is incorrect")
    db.execute(delete(AuthRateLimit).where(AuthRateLimit.key_hash == _login_rate_key(normalized, request)))
    issue_session(db, user, response)
    db.commit()
    return user


def revoke_session(db: Session, principal: Principal) -> None:
    principal.auth_session.revoked_at = datetime.now(timezone.utc)
    db.commit()


def create_email_action(db: Session, user: User, purpose: str, *, invitation_id: Optional[UUID] = None, workspace_id: Optional[UUID] = None) -> str:
    from .db_models import EmailActionToken
    now = datetime.now(timezone.utc)
    if purpose == "password_reset":
        # Serialize reset-link issuance per user and invalidate every older
        # outstanding reset token before creating the replacement.
        db.execute(select(User.id).where(User.id == user.id).with_for_update())
        db.execute(update(EmailActionToken).where(
            EmailActionToken.user_id == user.id,
            EmailActionToken.purpose == "password_reset",
            EmailActionToken.consumed_at.is_(None),
        ).values(consumed_at=now))
    raw = new_opaque_token()
    db.add(EmailActionToken(id=uuid4(), user_id=user.id, token_hash=hash_token(raw), purpose=purpose,
                            workspace_id=workspace_id, workspace_invitation_id=invitation_id,
                            expires_at=now + timedelta(hours=24)))
    return raw
