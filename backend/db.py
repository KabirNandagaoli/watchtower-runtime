"""Lazy PostgreSQL engine/session setup and transaction-local RLS context."""
from __future__ import annotations

from collections.abc import Generator
from functools import lru_cache
from typing import Optional
from uuid import UUID

from fastapi import HTTPException
from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from .config import get_settings


class Base(DeclarativeBase):
    pass


@lru_cache(maxsize=1)
def get_engine() -> Engine:
    url = get_settings().database_url
    if not url:
        raise RuntimeError("DATABASE_URL is not configured")
    return create_engine(url, pool_pre_ping=True, pool_recycle=1800)


@lru_cache(maxsize=1)
def get_session_factory() -> sessionmaker[Session]:
    return sessionmaker(bind=get_engine(), autoflush=False, expire_on_commit=False)


def get_db() -> Generator[Session, None, None]:
    try:
        factory = get_session_factory()
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail="Persistent storage is not configured") from exc
    with factory() as session:
        yield session


def set_security_context(session: Session, *, user_id: Optional[UUID], workspace_id: Optional[UUID]) -> None:
    """Set RLS inputs for this transaction only; call before tenant queries."""
    session.execute(
        text("SELECT set_config('watchtower.user_id', :user_id, true), "
             "set_config('watchtower.workspace_id', :workspace_id, true)"),
        {"user_id": str(user_id) if user_id else "", "workspace_id": str(workspace_id) if workspace_id else ""},
    )


def clear_cached_database_resources() -> None:
    factory = get_session_factory.cache_info()
    if factory.currsize:
        get_session_factory.cache_clear()
    engine = get_engine.cache_info()
    if engine.currsize:
        get_engine().dispose()
        get_engine.cache_clear()


def set_invitation_token_context(session: Session, token_hash: str) -> None:
    """Allow RLS to expose exactly the invitation proved by its opaque token."""
    session.execute(
        text("SELECT set_config('watchtower.invitation_token_hash', :token_hash, true)"),
        {"token_hash": token_hash},
    )
