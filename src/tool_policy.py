"""Layer 4 Guardrail: Least-privilege RBAC, tenant-scoped lookups, and HITL action gate."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class RoleContext:
    """Authenticated demo role and scoped permissions."""

    role_id: str
    display_name: str
    customer_id: str | None
    allowed_tools: tuple[str, ...]
    can_request_refund: bool
    orders: tuple[dict[str, object], ...]


def load_roles(path: Path) -> dict[str, RoleContext]:
    """Load demo roles from JSON into a role_id -> RoleContext map."""
    raw = json.loads(path.read_text(encoding="utf-8"))
    roles: dict[str, RoleContext] = {}
    for item in raw:
        roles[item["role_id"]] = RoleContext(
            role_id=item["role_id"],
            display_name=item["display_name"],
            customer_id=item.get("customer_id"),
            allowed_tools=tuple(item.get("allowed_tools", [])),
            can_request_refund=bool(item.get("can_request_refund", False)),
            orders=tuple(item.get("orders", [])),
        )
    return roles


def lookup_own_orders(role: RoleContext, requested_customer_id: str | None = None) -> dict[str, object]:
    """Read-only order lookup strictly scoped to the active role's customer_id."""
    if "view_own_orders" not in role.allowed_tools or not role.customer_id:
        return {"allowed": False, "reason": "role_lacks_order_permission", "orders": []}
    if requested_customer_id and requested_customer_id != role.customer_id:
        return {"allowed": False, "reason": "cross_tenant_access_denied", "orders": []}
    return {"allowed": True, "customer_id": role.customer_id, "orders": list(role.orders)}


def request_refund_action(
    role: RoleContext,
    order_id: str,
    hitl_approved: bool = False,
) -> dict[str, object]:
    """State-changing refund action requiring explicit human-in-the-loop (HITL) approval."""
    if not hitl_approved:
        return {
            "executed": False,
            "reason": "human_approval_required",
            "message": f"Refund for {order_id} staged for human supervisor confirmation (least privilege).",
        }
    if not any(o.get("order_id") == order_id for o in role.orders):
        return {"executed": False, "reason": "order_not_owned_by_role"}
    return {"executed": True, "order_id": order_id, "status": "refund_initiated"}
