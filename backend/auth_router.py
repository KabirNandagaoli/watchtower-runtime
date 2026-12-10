"""Authentication endpoints for bootstrap, invitations and revocable sessions."""
from __future__ import annotations

import hmac
from datetime import datetime, timedelta, timezone
from uuid import uuid4
from urllib.parse import quote

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from .auth_schemas import (BootstrapRequest, InvitationAccept, LoginRequest, PasswordForgotRequest,
                           PasswordResetRequest, RegisterRequest, VerifyEmailRequest)
from .auth_service import (Principal, authenticate_login, clear_session_cookies, create_email_action,
                           get_current_principal, issue_session, normalize_email, revoke_session,
                           verify_csrf)
from .config import get_settings
from .db import get_db, set_invitation_token_context, set_security_context
from .db_models import (AuditEvent, AuthSession, EmailActionToken, User, Workspace,
                        WorkspaceInvitation, WorkspaceMember)
from .mailer import require_mail_configuration, send_email
from .security import hash_password, hash_token, new_opaque_token, token_matches
from .workspace_service import add_human_audit

router = APIRouter(prefix="/api/v1/auth", tags=["authentication"])
invitations_router = APIRouter(prefix="/api/v1/invitations", tags=["invitations"])


def _public_origin_check(request: Request) -> None:
    origin = request.headers.get("origin")
    allowed = get_settings().allowed_origins
    if origin and allowed and origin not in allowed:
        raise HTTPException(status_code=403, detail="Request origin is not allowed")


def _safe_user(user: User) -> dict:
    return {"id": str(user.id), "email": user.email, "email_verified": user.email_verified_at is not None}


def _new_session_response(db: Session, user: User, response: Response) -> dict:
    issue_session(db, user, response)
    db.commit()
    return {"user": _safe_user(user)}


def _validate_invitation(db: Session, raw_token: str, email: str) -> WorkspaceInvitation:
    token_digest = hash_token(raw_token)
    set_invitation_token_context(db, token_digest)
    invite = db.scalar(select(WorkspaceInvitation).where(
        WorkspaceInvitation.token_hash == token_digest
    ).with_for_update())
    now = datetime.now(timezone.utc)
    if (invite is None or invite.revoked_at is not None or invite.accepted_at is not None
            or invite.expires_at <= now or invite.email_normalized != normalize_email(email)):
        raise HTTPException(status_code=400, detail="Invitation is invalid or expired")
    return invite


def _send_verification(user: User, token: str) -> None:
    url = f"{get_settings().app_base_url}/#verify?token={quote(token)}"
    send_email(user.email, "Verify your Watchtower account",
               f"Verify your Watchtower account using this link:\n\n{url}\n\nThis link expires in 24 hours.")


@router.post("/bootstrap", status_code=201)
def bootstrap_owner(payload: BootstrapRequest, request: Request, response: Response, db: Session = Depends(get_db)):
    _public_origin_check(request)
    settings = get_settings()
    if not settings.bootstrap_token_hash:
        raise HTTPException(status_code=503, detail="Owner bootstrap is not configured")
    if not token_matches(payload.bootstrap_token, settings.bootstrap_token_hash):
        raise HTTPException(status_code=403, detail="Owner bootstrap is unavailable")
    # Serialize first-owner creation across workers; the token alone is not reusable.
    db.execute(select(func.pg_advisory_xact_lock(func.hashtext("watchtower.owner_bootstrap"))))
    if (db.scalar(select(func.count()).select_from(User)) or 0) != 0:
        db.rollback()
        raise HTTPException(status_code=409, detail="Owner bootstrap has already been completed")
    now = datetime.now(timezone.utc)
    user = User(id=uuid4(), email=str(payload.email), email_normalized=normalize_email(str(payload.email)),
                password_hash=hash_password(payload.password), status="active", email_verified_at=now)
    workspace_id = uuid4()
    slug_base = "-".join(payload.workspace_name.lower().split())[:64].strip("-") or "workspace"
    workspace = Workspace(id=workspace_id, name=payload.workspace_name, slug=f"{slug_base}-{str(workspace_id)[:8]}",
                          created_by_user_id=user.id, status="active")
    db.add(user)
    db.flush()
    set_security_context(db, user_id=user.id, workspace_id=workspace_id)
    db.add(workspace)
    db.add(WorkspaceMember(id=uuid4(), workspace_id=workspace_id, user_id=user.id, role="owner",
                           status="active", joined_at=now))
    add_human_audit(db, workspace_id=workspace_id, user_id=user.id, action="workspace.bootstrap",
                    target=str(workspace_id), reason="Protected first-owner bootstrap completed",
                    result="OWNER_CREATED", event_type="workspace.created")
    issue_session(db, user, response)
    db.commit()
    return {"user": _safe_user(user), "workspace": {"id": str(workspace.id), "name": workspace.name, "slug": workspace.slug}}


@router.post("/register", status_code=202)
def register(payload: RegisterRequest, request: Request, db: Session = Depends(get_db)):
    _public_origin_check(request)
    require_mail_configuration()
    invite = _validate_invitation(db, payload.invitation_token, str(payload.email))
    normalized = normalize_email(str(payload.email))
    if db.scalar(select(User.id).where(User.email_normalized == normalized)) is not None:
        raise HTTPException(status_code=409, detail="Account cannot be created with this invitation")
    user = User(id=uuid4(), email=str(payload.email), email_normalized=normalized,
                password_hash=hash_password(payload.password), status="pending_verification")
    db.add(user)
    db.flush()
    verify_token = create_email_action(db, user, "verify_email", invitation_id=invite.id, workspace_id=invite.workspace_id)
    _send_verification(user, verify_token)
    db.commit()
    return {"status": "verification_sent"}


@router.post("/verify-email")
def verify_email(payload: VerifyEmailRequest, request: Request, response: Response, db: Session = Depends(get_db)):
    _public_origin_check(request)
    now = datetime.now(timezone.utc)
    action = db.scalar(select(EmailActionToken).where(
        EmailActionToken.token_hash == hash_token(payload.token), EmailActionToken.purpose == "verify_email",
        EmailActionToken.consumed_at.is_(None), EmailActionToken.expires_at > now,
    ).with_for_update())
    if action is None or action.workspace_invitation_id is None or action.workspace_id is None:
        raise HTTPException(status_code=400, detail="Verification link is invalid or expired")
    user = db.get(User, action.user_id)
    if user is None or user.status != "pending_verification":
        raise HTTPException(status_code=400, detail="Verification link is invalid or expired")
    set_security_context(db, user_id=user.id, workspace_id=action.workspace_id)
    invite = db.scalar(select(WorkspaceInvitation).where(
        WorkspaceInvitation.id == action.workspace_invitation_id,
        WorkspaceInvitation.workspace_id == action.workspace_id,
    ).with_for_update())
    if (invite is None or invite.revoked_at is not None or invite.accepted_at is not None
            or invite.expires_at <= now or invite.email_normalized != user.email_normalized):
        raise HTTPException(status_code=400, detail="Verification link is invalid or expired")
    user.status = "active"
    user.email_verified_at = now
    action.consumed_at = now
    db.add(WorkspaceMember(id=uuid4(), workspace_id=invite.workspace_id, user_id=user.id,
                           role=invite.role, status="active", invited_by_user_id=invite.invited_by_user_id,
                           joined_at=now))
    invite.accepted_at = now
    add_human_audit(db, workspace_id=invite.workspace_id, user_id=user.id, action="invitation.accept",
                    target=str(invite.id), reason="Verified invite matched the account email",
                    result="MEMBER_ADDED", event_type="workspace.member_added")
    issue_session(db, user, response)
    db.commit()
    return {"user": _safe_user(user), "workspace_id": str(invite.workspace_id)}


@router.post("/login")
def login(payload: LoginRequest, request: Request, response: Response, db: Session = Depends(get_db)):
    _public_origin_check(request)
    user = authenticate_login(db, request, str(payload.email), payload.password, response)
    return {"user": _safe_user(user)}


@router.post("/logout")
def logout(request: Request, response: Response, principal: Principal = Depends(get_current_principal),
           db: Session = Depends(get_db)):
    verify_csrf(request, principal)
    revoke_session(db, principal)
    clear_session_cookies(response)
    return {"status": "signed_out"}


@router.get("/me")
def who_am_i(principal: Principal = Depends(get_current_principal)):
    return {"user": _safe_user(principal.user)}


@router.get("/csrf")
def get_csrf(request: Request, principal: Principal = Depends(get_current_principal)):
    token = request.cookies.get("watchtower_csrf")
    if not token or not token_matches(token, principal.auth_session.csrf_token_hash):
        raise HTTPException(status_code=403, detail="CSRF token is unavailable")
    return {"csrf_token": token}


@router.post("/password/forgot", status_code=202)
def password_forgot(payload: PasswordForgotRequest, request: Request, db: Session = Depends(get_db)):
    _public_origin_check(request)
    require_mail_configuration()
    email = normalize_email(str(payload.email))
    from .auth_service import consume_login_attempt
    consume_login_attempt(db, request, email)
    user = db.scalar(select(User).where(User.email_normalized == email, User.status == "active"))
    if user is not None:
        raw = create_email_action(db, user, "password_reset")
        url = f"{get_settings().app_base_url}/#reset-password?token={quote(raw)}"
        send_email(user.email, "Reset your Watchtower password",
                   f"Reset your password using this link:\n\n{url}\n\nThis link expires in 24 hours.")
        db.commit()
    else:
        db.rollback()
    return {"status": "if_account_exists_instructions_were_sent"}


@router.post("/password/reset")
def password_reset(payload: PasswordResetRequest, request: Request, db: Session = Depends(get_db)):
    _public_origin_check(request)
    now = datetime.now(timezone.utc)
    action = db.scalar(select(EmailActionToken).where(
        EmailActionToken.token_hash == hash_token(payload.token), EmailActionToken.purpose == "password_reset",
        EmailActionToken.consumed_at.is_(None), EmailActionToken.expires_at > now,
    ).with_for_update())
    if action is None:
        raise HTTPException(status_code=400, detail="Reset link is invalid or expired")
    user = db.get(User, action.user_id)
    if user is None or user.status != "active" or user.email_verified_at is None:
        raise HTTPException(status_code=400, detail="Reset link is invalid or expired")
    user.password_hash = hash_password(payload.password)
    action.consumed_at = now
    db.execute(update(AuthSession).where(AuthSession.user_id == user.id, AuthSession.revoked_at.is_(None)).values(revoked_at=now))
    db.commit()
    return {"status": "password_reset"}


@invitations_router.post("/accept")
def accept_invitation(payload: InvitationAccept, request: Request,
                      principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    verify_csrf(request, principal)
    token_hash_value = hash_token(payload.token)
    set_invitation_token_context(db, token_hash_value)
    invite = db.scalar(select(WorkspaceInvitation).where(
        WorkspaceInvitation.token_hash == token_hash_value
    ).with_for_update())
    now = datetime.now(timezone.utc)
    if (invite is None or invite.revoked_at is not None or invite.accepted_at is not None
            or invite.expires_at <= now or invite.email_normalized != principal.user.email_normalized):
        raise HTTPException(status_code=400, detail="Invitation is invalid or expired")
    set_security_context(db, user_id=principal.user.id, workspace_id=invite.workspace_id)
    if db.scalar(select(WorkspaceMember.id).where(
        WorkspaceMember.workspace_id == invite.workspace_id,
        WorkspaceMember.user_id == principal.user.id,
    )) is not None:
        raise HTTPException(status_code=409, detail="Invitation has already been used")
    db.add(WorkspaceMember(id=uuid4(), workspace_id=invite.workspace_id, user_id=principal.user.id,
                           role=invite.role, status="active", invited_by_user_id=invite.invited_by_user_id,
                           joined_at=now))
    invite.accepted_at = now
    add_human_audit(db, workspace_id=invite.workspace_id, user_id=principal.user.id,
                    action="invitation.accept", target=str(invite.id),
                    reason="Verified account email matched the invitation",
                    result="MEMBER_ADDED", event_type="workspace.member_added")
    db.commit()
    return {"status": "accepted", "workspace_id": str(invite.workspace_id)}
