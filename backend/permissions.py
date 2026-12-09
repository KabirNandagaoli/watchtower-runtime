"""Central workspace role permissions; every API service checks named actions."""
PERMISSIONS = {
    "owner": frozenset({"workspace:read", "workspace:update", "workspace:delete", "member:read", "member:invite", "member:manage", "member:transfer_owner", "agent:read", "agent:create", "agent:manage", "agent:use", "task:read", "task:create", "task:manage", "task:use", "policy:read", "policy:manage", "approval:manage", "runtime:reconcile", "audit:read"}),
    "admin": frozenset({"workspace:read", "workspace:update", "member:read", "member:invite", "member:manage", "agent:read", "agent:create", "agent:manage", "agent:use", "task:read", "task:create", "task:manage", "task:use", "policy:read", "policy:manage", "approval:manage", "runtime:reconcile", "audit:read"}),
    "member": frozenset({"workspace:read", "member:read", "agent:read", "agent:create", "agent:use", "task:read", "task:create", "task:use", "policy:read", "audit:read"}),
    "viewer": frozenset({"workspace:read", "member:read", "agent:read", "task:read", "policy:read", "audit:read"}),
}


def has_permission(role: str, permission: str) -> bool:
    return permission in PERMISSIONS.get(role, frozenset())
