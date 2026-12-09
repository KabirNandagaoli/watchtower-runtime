"""Workspace CRUD, membership roles and verified invitations."""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4
from urllib.parse import quote

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import delete, select, update
from sqlalchemy.orm import Session

from .auth_schemas import InvitationCreate, MemberRoleUpdate, WorkspaceCreate
from .auth_service import Principal, get_current_principal, normalize_email, verify_csrf
from .config import get_settings
from .db import get_db, set_security_context
from .db_models import User, Workspace, WorkspaceInvitation, WorkspaceMember
from .mailer import send_email, require_mail_configuration
from .security import hash_token, new_opaque_token
from .workspace_service import add_human_audit, require_workspace

router = APIRouter(prefix="/api/v1/workspaces", tags=["workspaces"])


def _slug(name: str, workspace_id: UUID) -> str:
    value = re.sub(r"[^a-z0-9]+", "-", name.casefold()).strip("-")[:64]
    return f"{value or 'workspace'}-{str(workspace_id)[:8]}"


def _workspace_json(workspace: Workspace, role: str) -> dict:
    return {"id": str(workspace.id), "name": workspace.name, "slug": workspace.slug,
            "status": workspace.status, "role": role, "created_at": workspace.created_at.isoformat()}


@router.get("")
def list_workspaces(principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    set_security_context(db, user_id=principal.user.id, workspace_id=None)
    memberships = db.scalars(select(WorkspaceMember).where(
        WorkspaceMember.user_id == principal.user.id, WorkspaceMember.status == "active"
    )).all()
    results = []
    for membership in memberships:
        workspace = db.scalar(select(Workspace).where(Workspace.id == membership.workspace_id, Workspace.status == "active"))
        if workspace:
            results.append(_workspace_json(workspace, membership.role))
    return results


@router.post("", status_code=201)
def create_workspace(payload: WorkspaceCreate, request: Request, principal: Principal = Depends(get_current_principal),
                    db: Session = Depends(get_db)):
    verify_csrf(request, principal)
    now = datetime.now(timezone.utc)
    workspace_id = uuid4()
    set_security_context(db, user_id=principal.user.id, workspace_id=workspace_id)
    workspace = Workspace(id=workspace_id, name=payload.name, slug=_slug(payload.name, workspace_id),
                          created_by_user_id=principal.user.id, status="active")
    db.add(workspace)
    db.add(WorkspaceMember(id=uuid4(), workspace_id=workspace_id, user_id=principal.user.id,
                           role="owner", status="active", joined_at=now))
    add_human_audit(db, workspace_id=workspace_id, user_id=principal.user.id,
                    action="workspace.create", target=str(workspace_id),
                    reason="Authenticated user created a workspace", result="WORKSPACE_CREATED",
                    event_type="workspace.created")
    try:
        db.commit()
    except Exception:
        db.rollback()
        raise HTTPException(status_code=409, detail="Workspace could not be created") from None
    return _workspace_json(workspace, "owner")


@router.get("/{workspace_id}")
def get_workspace(workspace_id: UUID, principal: Principal = Depends(get_current_principal),
                  db: Session = Depends(get_db)):
    access = require_workspace(db, principal, workspace_id)
    return _workspace_json(access.workspace, access.membership.role)


@router.get("/{workspace_id}/members")
def list_members(workspace_id: UUID, principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    require_workspace(db, principal, workspace_id, "member:read")
    rows = db.execute(select(WorkspaceMember, User).join(User, User.id == WorkspaceMember.user_id).where(
        WorkspaceMember.workspace_id == workspace_id
    )).all()
    return [{"user_id": str(member.user_id), "email": user.email, "role": member.role,
             "status": member.status, "joined_at": member.joined_at.isoformat() if member.joined_at else None}
            for member, user in rows]


@router.post("/{workspace_id}/invitations", status_code=201)
def create_invitation(workspace_id: UUID, payload: InvitationCreate, request: Request,
                      principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    verify_csrf(request, principal)
    access = require_workspace(db, principal, workspace_id, "member:invite")
    require_mail_configuration()
    if payload.role == "admin" and access.membership.role != "owner":
        raise HTTPException(status_code=403, detail="Only the workspace owner can invite administrators")
    email = normalize_email(str(payload.email))
    existing_user = db.scalar(select(User).where(User.email_normalized == email))
    if existing_user and db.scalar(select(WorkspaceMember.id).where(
        WorkspaceMember.workspace_id == workspace_id, WorkspaceMember.user_id == existing_user.id
    )):
        raise HTTPException(status_code=409, detail="User is already a workspace member")
    raw_token = new_opaque_token()
    now = datetime.now(timezone.utc)
    invite = WorkspaceInvitation(id=uuid4(), workspace_id=workspace_id, email_normalized=email,
                                 role=payload.role, token_hash=hash_token(raw_token),
                                 invited_by_user_id=principal.user.id,
                                 expires_at=now + timedelta(days=7), created_at=now)
    db.add(invite)
    add_human_audit(db, workspace_id=workspace_id, user_id=principal.user.id,
                    action="workspace.invite", target=str(invite.id),
                    reason=f"Workspace invitation created with role {payload.role}",
                    result="INVITATION_SENT", event_type="workspace.invitation_created")
    invite_url = f"{get_settings().app_base_url}/#invite?token={quote(raw_token)}"
    send_email(str(payload.email), "You are invited to Watchtower",
               f"You have been invited to join {access.workspace.name} as {payload.role}.\n\n"
               f"Accept the invitation using this link:\n\n{invite_url}\n\nThis link expires in 7 days.")
    db.commit()
    return {"id": str(invite.id), "email": email, "role": invite.role,
            "expires_at": invite.expires_at.isoformat()}


@router.patch("/{workspace_id}/members/{user_id}")
def update_member(workspace_id: UUID, user_id: UUID, payload: MemberRoleUpdate, request: Request,
                  principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    verify_csrf(request, principal)
    access = require_workspace(db, principal, workspace_id, "member:manage")
    target = db.scalar(select(WorkspaceMember).where(
        WorkspaceMember.workspace_id == workspace_id, WorkspaceMember.user_id == user_id,
        WorkspaceMember.status == "active",
    ).with_for_update())
    if target is None:
        raise HTTPException(status_code=404, detail="Workspace member not found")
    if target.role == "owner":
        raise HTTPException(status_code=409, detail="Transfer ownership before changing the owner role")
    if access.membership.role != "owner" and payload.role == "admin":
        raise HTTPException(status_code=403, detail="Only the workspace owner can grant administrator access")
    old_role = target.role
    target.role = payload.role
    add_human_audit(db, workspace_id=workspace_id, user_id=principal.user.id,
                    action="workspace.member.role_change", target=str(user_id),
                    reason=f"Member role changed from {old_role} to {payload.role}",
                    result="ROLE_UPDATED", event_type="workspace.member_role_changed")
    db.commit()
    return {"user_id": str(user_id), "role": target.role}


@router.post("/{workspace_id}/members/{user_id}/transfer-ownership")
def transfer_ownership(workspace_id: UUID, user_id: UUID, request: Request,
                       principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    verify_csrf(request, principal)
    access = require_workspace(db, principal, workspace_id, "member:transfer_owner")
    if user_id == principal.user.id:
        raise HTTPException(status_code=400, detail="Choose another active member")
    rows = db.scalars(select(WorkspaceMember).where(
        WorkspaceMember.workspace_id == workspace_id, WorkspaceMember.status == "active"
    ).with_for_update()).all()
    current = next((row for row in rows if row.user_id == principal.user.id and row.role == "owner"), None)
    target = next((row for row in rows if row.user_id == user_id), None)
    if current is None or target is None:
        raise HTTPException(status_code=404, detail="Workspace member not found")
    current.role = "admin"
    target.role = "owner"
    add_human_audit(db, workspace_id=workspace_id, user_id=principal.user.id,
                    action="workspace.owner.transfer", target=str(user_id),
                    reason="Current owner transferred workspace ownership",
                    result="OWNER_TRANSFERRED", event_type="workspace.owner_transferred")
    db.commit()
    return {"owner_user_id": str(user_id)}


@router.delete("/{workspace_id}/members/{user_id}", status_code=204)
def remove_member(workspace_id: UUID, user_id: UUID, request: Request,
                  principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    verify_csrf(request, principal)
    access = require_workspace(db, principal, workspace_id, "member:manage")
    target = db.scalar(select(WorkspaceMember).where(
        WorkspaceMember.workspace_id == workspace_id, WorkspaceMember.user_id == user_id,
        WorkspaceMember.status == "active",
    ).with_for_update())
    if target is None:
        raise HTTPException(status_code=404, detail="Workspace member not found")
    if target.role == "owner":
        raise HTTPException(status_code=409, detail="Transfer ownership before removing the owner")
    if access.membership.role != "owner" and target.role == "admin":
        raise HTTPException(status_code=403, detail="Only the workspace owner can remove an administrator")
    db.delete(target)
    add_human_audit(db, workspace_id=workspace_id, user_id=principal.user.id,
                    action="workspace.member.remove", target=str(user_id),
                    reason="Workspace membership was removed", result="MEMBER_REMOVED",
                    event_type="workspace.member_removed")
    db.commit()
