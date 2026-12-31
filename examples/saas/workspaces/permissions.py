"""Permissions, role templates, and declarative ABAC policies for the SaaS example.

Demonstrates:
- Unit-scoped projects with a declarative write condition (archived projects are read-only)
- Account-level invoices requiring tenant-wide grants
- Unit-scoped documents with PolicyBuilder ABAC rules (ownership, status, lock state,
  weekday environment rule, and field-level read/write permissions)
"""

from __future__ import annotations

from tenant_plane.api import (
    PermissionSpec,
    PolicyBuilder,
    ResourceSpec,
    RoleTemplateSpec,
    registry,
)


def register_workspace_permissions() -> None:
    if registry.has_permission("workspaces.project.read"):
        return

    doc_admin = (
        PolicyBuilder()
        .allow("workspaces.document.create")
        .allow("workspaces.document.read")
        .allow("workspaces.document.update")
        .allow("workspaces.document.delete")
        .build_role_template(
            name="workspaces.doc_admin",
            max_delegable=(
                "workspaces.document.create",
                "workspaces.document.read",
                "workspaces.document.update",
                "workspaces.document.delete",
            ),
        )
    )

    doc_editor = (
        PolicyBuilder()
        .allow("workspaces.document.read")
        .allow(
            "workspaces.document.update",
            condition={"is_locked": False, "env.is_weekend": False},
            fields=("title", "content", "status"),
        )
        .build_role_template(name="workspaces.doc_editor")
    )

    doc_author = (
        PolicyBuilder()
        .allow(
            "workspaces.document.read",
            condition={"status": {"$in": ["published", "archived"]}},
        )
        .allow(
            "workspaces.document.read",
            condition={"status": "draft", "creator_id": {"$ref": "subject.membership_id"}},
        )
        .allow(
            "workspaces.document.create",
            condition={"env.is_weekend": False},
            fields=("title", "content"),
        )
        .allow(
            "workspaces.document.update",
            condition={
                "is_locked": False,
                "status": "draft",
                "creator_id": {"$ref": "subject.membership_id"},
                "env.is_weekend": False,
            },
            fields=("title", "content"),
        )
        .build_role_template(name="workspaces.doc_author")
    )

    doc_viewer = (
        PolicyBuilder()
        .allow(
            "workspaces.document.read",
            condition={"status": {"$in": ["published", "archived"]}},
            fields=("id", "title", "content", "status", "is_locked", "creator_id", "unit_id"),
        )
        .build_role_template(name="workspaces.doc_viewer")
    )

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
            PermissionSpec(
                code="workspaces.document.create",
                delegable=True,
                sensitive=False,
                description="Create documents in a brand.",
            ),
            PermissionSpec(
                code="workspaces.document.read",
                delegable=True,
                sensitive=False,
                description="Read documents in a brand.",
            ),
            PermissionSpec(
                code="workspaces.document.update",
                delegable=True,
                sensitive=False,
                description="Update documents in a brand.",
            ),
            PermissionSpec(
                code="workspaces.document.delete",
                delegable=True,
                sensitive=True,
                description="Delete documents in a brand.",
            ),
        ),
        resources=(
            ResourceSpec(
                resource_type="project",
                condition_fields=("archived",),
                data_fields=("id", "name", "unit_id", "archived"),
            ),
            ResourceSpec(
                resource_type="document",
                condition_fields=("status", "is_locked", "creator_id"),
                data_fields=(
                    "id",
                    "title",
                    "content",
                    "status",
                    "is_locked",
                    "creator_id",
                    "unit_id",
                    "created_at",
                ),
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
            "workspaces.doc_admin": doc_admin,
            "workspaces.doc_editor": doc_editor,
            "workspaces.doc_author": doc_author,
            "workspaces.doc_viewer": doc_viewer,
        },
        conditions={
            "workspaces.project.write": {"archived": False},
        },
    )
