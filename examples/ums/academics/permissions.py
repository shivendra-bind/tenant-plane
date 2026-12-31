"""Permission, role template, and declarative ABAC condition registration for UMS academics."""

from __future__ import annotations

from tenant_plane.api import PermissionSpec, ResourceSpec, RoleTemplateSpec, registry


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
        resources=(
            ResourceSpec(
                resource_type="enrollment",
                condition_fields=("student_id", "offering_id"),
                data_fields=("id", "offering_id", "student_id", "grade"),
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
        conditions={
            # Single source of truth: enforced in both check() and SQL scope_queryset().
            "academics.enrollment.read": {"student_id": {"$ref": "subject.membership_id"}},
        },
    )
