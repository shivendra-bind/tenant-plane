"""Permissions, role templates, and predicates for the SaaS example.

Unlike the UMS example, the org tree is brands and teams, billing is account-level (no unit),
and the predicate guards writes instead of narrowing reads.
"""

from __future__ import annotations

from typing import Any

from tenant_plane.api import PermissionSpec, RoleTemplateSpec, registry


def _project_is_not_archived(ctx: Any, resource: Any) -> bool:
    """Narrow ``workspaces.project.write``: archived projects are read-only for everyone."""
    obj = getattr(resource, "obj", None)
    return obj is not None and not getattr(obj, "archived", True)


def register_workspace_permissions() -> None:
    if registry.has_permission("workspaces.project.read"):
        return

    registry.register(
        namespace="workspaces",
        permissions=(
            PermissionSpec(
                code="workspaces.project.read",
                delegable=True,
                sensitive=False,
                description="View projects.",
            ),
            PermissionSpec(
                code="workspaces.project.write",
                delegable=True,
                sensitive=False,
                description="Create and edit projects that are not archived.",
            ),
            PermissionSpec(
                code="workspaces.invoice.read",
                delegable=False,
                sensitive=True,
                description="View the account's invoices.",
            ),
        ),
        role_templates={
            "workspaces.brand_manager": RoleTemplateSpec(
                name="workspaces.brand_manager",
                permissions=("workspaces.project.read", "workspaces.project.write"),
                max_delegable=("workspaces.project.read", "workspaces.project.write"),
            ),
            "workspaces.contractor": RoleTemplateSpec(
                name="workspaces.contractor",
                permissions=("workspaces.project.read", "workspaces.project.write"),
                max_delegable=(),
            ),
            "workspaces.billing_admin": RoleTemplateSpec(
                name="workspaces.billing_admin",
                permissions=("workspaces.invoice.read",),
                max_delegable=(),
                tenant_wide=True,
            ),
        },
        predicates={
            "workspaces.project.write": _project_is_not_archived,
        },
    )
