"""Workspace domain API schemas, separate from legacy presentation models."""
from __future__ import annotations

from typing import Any, Optional

from pydantic import BaseModel, Field


class AgentCreate(BaseModel):
    name: str = Field(min_length=2, max_length=80)
    purpose: str = Field(min_length=1, max_length=4000)
    model: str = Field(default="GPT-4.1", max_length=120)
    framework: str = Field(default="Custom", max_length=120)
    task: str = Field(min_length=1, max_length=4000)
    tools: list[str] = Field(default_factory=list, max_length=100)
    data: list[str] = Field(default_factory=list, max_length=100)
    permissions: list[str] = Field(default_factory=list, max_length=100)
    allowed_paths: list[str] = Field(default_factory=list, max_length=500)
    limits: dict[str, Any] = Field(default_factory=dict)
    approval_requirements: str = Field(default="High-risk actions require human review", max_length=2000)


class PolicyCreate(BaseModel):
    name: str = Field(min_length=1, max_length=160)
    description: str = Field(default="", max_length=4000)
    document: dict[str, Any]
    agent_id: Optional[str] = None
    task_id: Optional[str] = None


class PolicyVersionCreate(BaseModel):
    document: dict[str, Any]


class TaskCreate(BaseModel):
    name: str = Field(min_length=1, max_length=160)
    description: str = Field(min_length=1, max_length=4000)
    authority_context: dict[str, Any] = Field(default_factory=dict)


class RuntimeAction(BaseModel):
    agent_id: str
    task_id: str
    operation: str
    target: str = Field(default="", max_length=2000)
    content: str = Field(default="", max_length=100000)
    command: list[str] = Field(default_factory=list, max_length=64)
    policy_version_id: Optional[str] = None
    approval_request_id: Optional[str] = None


class ReviewDecision(BaseModel):
    reason: str = Field(default="", max_length=1000)


class AgentCredentialCreate(BaseModel):
    name: str = Field(min_length=2, max_length=100)
    expires_in_days: int = Field(default=30, ge=1, le=90)
