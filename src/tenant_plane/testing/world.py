"""A small two-tenant world for isolation tests, built through the public models."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any

from django.contrib.auth import get_user_model
from django.db.backends.postgresql.psycopg_any import DateTimeTZRange
from django.utils import timezone

from tenant_plane.api import ResourceRef, check, context, get_membership_model, get_tenant_model
from tenant_plane.authz.models import Permission, Role, RoleAssignment, ScopeType
from tenant_plane.org.services.units import create_unit
from tenant_plane.org.services.versions import bump_grants_version


def _make_user(name: str) -> Any:
    model = get_user_model()
    return model.objects.create(**{model.USERNAME_FIELD: name})


@dataclass
class World:
    """Tenant A has ``dept`` > ``lab`` and a sibling ``other``; tenant B has ``b_dept``.

    ``alice`` holds ``alice_dept`` (at ``dept``) and ``alice_other`` (at ``other``) in tenant A,
    so membership isolation can be tested for one user. ``bob`` belongs to tenant B only.
    """

    tenant_a: Any
    tenant_b: Any
    dept: Any
    lab: Any
    other: Any
    b_dept: Any
    alice: Any
    bob: Any
    alice_dept: Any
    alice_other: Any
    bob_b: Any
    roles: list[Any] = field(default_factory=list)

    def resource(self, unit: Any, ident: str = "1", type: str = "conformance") -> ResourceRef:
        return ResourceRef(
            type=type,
            id=ident,
            tenant_id=unit.tenant_id,
            unit_id=unit.pk,
            unit_path=unit.path,
        )

    def assign(
        self,
        membership: Any,
        unit: Any,
        *codes: str,
        include_descendants: bool = False,
        valid: Any = None,
    ) -> Any:
        """Give ``membership`` the permissions ``codes`` at ``unit`` through a fresh role."""
        tenant = membership.tenant
        with context(tenant):
            role = Role.objects.create(tenant=tenant, name=f"conformance-{len(self.roles)}")
            for code in codes:
                perm, _ = Permission.objects.get_or_create(code=code)
                role.permissions.add(perm)
            kwargs: dict[str, Any] = {} if valid is None else {"valid": valid}
            assignment = RoleAssignment.objects.create(
                membership=membership,
                role=role,
                scope_type=ScopeType.UNIT,
                unit=unit,
                include_descendants=include_descendants,
                **kwargs,
            )
        self.roles.append(role)
        bump_grants_version(tenant)
        return assignment

    def revoke(self, assignment: Any) -> None:
        with context(assignment.tenant):
            assignment.revoked_at = timezone.now()
            assignment.save(update_fields=["revoked_at"])
        bump_grants_version(assignment.tenant)

    def expire_membership(self, membership: Any) -> None:
        now = timezone.now()
        with context(membership.tenant):
            membership.valid = DateTimeTZRange(now - timedelta(days=2), now - timedelta(days=1))
            membership.save(update_fields=["valid"])
        bump_grants_version(membership.tenant)

    def allowed(self, membership: Any, code: str, resource: ResourceRef | None) -> bool:
        with context(membership.tenant, membership):
            return bool(check(current(), code, resource).allowed)


def current() -> Any:
    return context()


def build_world() -> World:
    tenant_model: Any = get_tenant_model()
    membership_model: Any = get_membership_model()
    tenant_a = tenant_model.objects.create(slug="conf-a", name="Conformance A", status="active")
    tenant_b = tenant_model.objects.create(slug="conf-b", name="Conformance B", status="active")
    dept = create_unit(tenant=tenant_a, kind="department", name="Dept")
    lab = create_unit(tenant=tenant_a, kind="lab", name="Lab", parent=dept)
    other = create_unit(tenant=tenant_a, kind="department", name="Other")
    b_dept = create_unit(tenant=tenant_b, kind="department", name="B Dept")
    alice = _make_user("conf-alice")
    bob = _make_user("conf-bob")
    with context(tenant_a):
        alice_dept = membership_model.objects.create(
            user=alice, tenant=tenant_a, unit=dept, kind="member", status="active"
        )
        alice_other = membership_model.objects.create(
            user=alice, tenant=tenant_a, unit=other, kind="member", status="active"
        )
    with context(tenant_b):
        bob_b = membership_model.objects.create(
            user=bob, tenant=tenant_b, unit=b_dept, kind="member", status="active"
        )
    return World(
        tenant_a, tenant_b, dept, lab, other, b_dept, alice, bob, alice_dept, alice_other, bob_b
    )
