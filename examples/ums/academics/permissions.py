"""Permission, role template, and predicate registration for the UMS academics app."""

from __future__ import annotations

from typing import Any

from tenant_plane.api import PermissionSpec, RoleTemplateSpec, registry


def _is_own_enrollment(ctx: Any, resource: Any) -> bool:
    """Narrow ``academics.enrollment.read`` so a student may only read their own record."""
    if ctx is None or ctx.membership is None or resource is None or resource.obj is None:
        return False
    return bool(getattr(resource.obj, "student_id", None) == ctx.membership.pk)


def register_academics_permissions() -> None:
    if registry.has_permission("academics.offering.read"):
        return

    registry.register(
        namespace="academics",
        permissions=(
            PermissionSpec(
                code="academics.offering.read",
                delegable=True,
                sensitive=False,
                description="View course offerings.",
            ),
            PermissionSpec(
                code="academics.roster.read",
                delegable=True,
                sensitive=False,
                description="View the student roster for a course offering.",
            ),
            PermissionSpec(
                code="academics.grade.write",
                delegable=True,
                sensitive=True,
                description="Record or update student grades for a course offering.",
            ),
            PermissionSpec(
                code="academics.enrollment.read",
                delegable=False,
                sensitive=False,
                description="View a student's own enrollment and grade record.",
            ),
        ),
        role_templates={
            "academics.instructor": RoleTemplateSpec(
                name="academics.instructor",
                permissions=(
                    "academics.offering.read",
                    "academics.roster.read",
                    "academics.grade.write",
                ),
                max_delegable=(
                    "academics.offering.read",
                    "academics.roster.read",
                    "academics.grade.write",
                ),
            ),
            "academics.guest_instructor": RoleTemplateSpec(
                name="academics.guest_instructor",
                permissions=(
                    "academics.offering.read",
                    "academics.roster.read",
                    "academics.grade.write",
                ),
                max_delegable=(),
            ),
            "academics.student": RoleTemplateSpec(
                name="academics.student",
                permissions=("academics.enrollment.read",),
                max_delegable=(),
            ),
        },
        predicates={
            "academics.enrollment.read": _is_own_enrollment,
        },
    )
