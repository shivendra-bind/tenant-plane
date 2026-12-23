"""Isolation conformance suite (architecture section 11).

Subclass it in a test module of the host project and the checks run against that project's
settings, models and migrations::

    from tenant_plane.testing.suite import IsolationConformance

    class TestIsolation(IsolationConformance):
        pass

Uses only the public API plus the ``tp_world`` and ``conformance_permission`` fixtures.
"""

from __future__ import annotations

from typing import Any, ClassVar

import pytest

from tenant_plane.api import GrantGovernanceError, check, context, grant_role, scope_queryset
from tenant_plane.authz.models import Permission, Role, ScopeType
from tenant_plane.org.services.versions import bump_grants_version
from tenant_plane.testing.roles import AppRole
from tenant_plane.testing.world import World

ASSIGN = "tenant_plane.assignment.create"


class IsolationConformance:
    """Isolation checks. The scoped-row checks are opt in: set ``scope_model`` to run them.

    ``scope_model`` is a tenant- and unit-scoped model of the host project, ``scope_permission``
    a permission with **no registered row predicate** (``scope_queryset`` does not evaluate
    predicates), and ``make_scoped_row`` creates one row in a unit (inside the tenant's context).
    """

    scope_model: ClassVar[Any] = None
    scope_permission: ClassVar[str] = "tenant_plane.conformance.read"

    def make_scoped_row(self, tenant: Any, unit: Any) -> Any:
        raise NotImplementedError("set make_scoped_row to create a scope_model row in `unit`")

    def _rows(self, w: World) -> list[tuple[Any, Any]]:
        """One row per unit (four units over two tenants), as ``(unit, row)`` pairs."""
        if self.scope_model is None:
            pytest.skip("scope_model is not set")
        out = []
        for unit in (w.dept, w.lab, w.other, w.b_dept):
            with context(unit.tenant):
                out.append((unit, self.make_scoped_row(unit.tenant, unit)))
        return out

    def _scoped_pks(self, w: World, membership: Any) -> set[Any]:
        with context(membership.tenant, membership) as ctx:
            return set(
                scope_queryset(
                    ctx, self.scope_permission, self.scope_model.objects.all()
                ).values_list("pk", flat=True)
            )

    def _checked_pks(self, w: World, membership: Any, rows: list[tuple[Any, Any]]) -> set[Any]:
        model = self.scope_model
        rtype = getattr(model, "resource_type", None) or model._meta.model_name
        with context(membership.tenant, membership) as ctx:
            return {
                row.pk
                for unit, row in rows
                if unit.tenant_id == membership.tenant_id
                and check(
                    ctx, self.scope_permission, w.resource(unit, str(row.pk), type=rtype)
                ).allowed
            }

    def test_scope_queryset_is_empty_without_a_grant(self, tp_world: World) -> None:
        w = tp_world
        self._rows(w)
        assert self._scoped_pks(w, w.alice_dept) == set()

    def test_scope_queryset_agrees_with_check(self, tp_world: World) -> None:
        w = tp_world
        rows = self._rows(w)
        by_unit = {unit.pk: row.pk for unit, row in rows}

        def agree(membership: Any, *units: Any) -> None:
            scoped = self._scoped_pks(w, membership)
            assert scoped == self._checked_pks(w, membership, rows), "queryset and check disagree"
            assert scoped == {by_unit[u.pk] for u in units}
            assert by_unit[w.b_dept.pk] not in scoped, "another tenant's row leaked"

        perm = self.scope_permission
        w.assign(w.alice_dept, w.dept, perm)
        agree(w.alice_dept, w.dept)
        w.assign(w.alice_dept, w.dept, perm, include_descendants=True)
        agree(w.alice_dept, w.dept, w.lab)
        w.assign(w.alice_other, w.lab, perm)
        agree(w.alice_other, w.lab)
        w.assign(w.alice_other, w.other, perm)
        agree(w.alice_other, w.lab, w.other)

    def test_rls_hides_other_tenants_rows(self, tp_world: World, tp_app_role: AppRole) -> None:
        """Over a non-owner connection, the tenant setting decides which rows exist."""
        w = tp_world
        rows = self._rows(w)
        table = self.scope_model._meta.db_table
        a_pks = {r.pk for u, r in rows if u.tenant_id == w.tenant_a.pk}
        b_pks = {r.pk for u, r in rows if u.tenant_id == w.tenant_b.pk}
        assert a_pks and b_pks

        def visible(tenant_id: Any) -> set[Any]:
            with tp_app_role.connect() as conn, conn.cursor() as cur:
                if tenant_id is not None:
                    cur.execute(
                        "SELECT set_config('tenant_plane.tenant_id', %s, true)", [str(tenant_id)]
                    )
                cur.execute(f"SELECT id FROM {table}")
                return {r[0] for r in cur.fetchall()}

        assert visible(w.tenant_a.pk) == a_pks
        assert visible(w.tenant_b.pk) == b_pks
        assert visible(None) == set(), "no tenant set must mean no rows"

    def test_default_deny(self, tp_world: World, conformance_permission: str) -> None:
        w = tp_world
        assert not w.allowed(w.alice_dept, conformance_permission, w.resource(w.dept))

    def test_other_tenant_resource_denied(
        self, tp_world: World, conformance_permission: str
    ) -> None:
        w = tp_world
        w.assign(w.alice_dept, w.dept, conformance_permission, include_descendants=True)
        assert w.allowed(w.alice_dept, conformance_permission, w.resource(w.dept))
        assert not w.allowed(w.alice_dept, conformance_permission, w.resource(w.b_dept))

    def test_same_tenant_other_unit_denied(
        self, tp_world: World, conformance_permission: str
    ) -> None:
        w = tp_world
        w.assign(w.alice_dept, w.dept, conformance_permission)
        assert w.allowed(w.alice_dept, conformance_permission, w.resource(w.dept))
        assert not w.allowed(w.alice_dept, conformance_permission, w.resource(w.other))

    def test_grant_applies_to_descendants_only_when_asked(
        self, tp_world: World, conformance_permission: str
    ) -> None:
        w = tp_world
        w.assign(w.alice_dept, w.dept, conformance_permission)
        assert not w.allowed(w.alice_dept, conformance_permission, w.resource(w.lab))
        w.assign(w.alice_dept, w.dept, conformance_permission, include_descendants=True)
        assert w.allowed(w.alice_dept, conformance_permission, w.resource(w.lab))

    def test_grant_never_applies_to_parent_or_sibling(
        self, tp_world: World, conformance_permission: str
    ) -> None:
        w = tp_world
        w.assign(w.alice_dept, w.lab, conformance_permission, include_descendants=True)
        assert w.allowed(w.alice_dept, conformance_permission, w.resource(w.lab))
        assert not w.allowed(w.alice_dept, conformance_permission, w.resource(w.dept))
        assert not w.allowed(w.alice_dept, conformance_permission, w.resource(w.other))

    def test_other_membership_of_same_user_gets_nothing(
        self, tp_world: World, conformance_permission: str
    ) -> None:
        w = tp_world
        w.assign(w.alice_dept, w.dept, conformance_permission, include_descendants=True)
        assert w.allowed(w.alice_dept, conformance_permission, w.resource(w.dept))
        assert not w.allowed(w.alice_other, conformance_permission, w.resource(w.dept))

    def test_revoked_assignment_denies_immediately(
        self, tp_world: World, conformance_permission: str
    ) -> None:
        w = tp_world
        assignment = w.assign(w.alice_dept, w.dept, conformance_permission)
        assert w.allowed(w.alice_dept, conformance_permission, w.resource(w.dept))  # warms cache
        w.revoke(assignment)
        assert not w.allowed(w.alice_dept, conformance_permission, w.resource(w.dept))

    def test_expired_membership_denies_immediately(
        self, tp_world: World, conformance_permission: str
    ) -> None:
        w = tp_world
        w.assign(w.alice_dept, w.dept, conformance_permission)
        assert w.allowed(w.alice_dept, conformance_permission, w.resource(w.dept))
        w.expire_membership(w.alice_dept)
        assert not w.allowed(w.alice_dept, conformance_permission, w.resource(w.dept))

    def test_granter_cannot_exceed_own_permissions(
        self, tp_world: World, conformance_permission: str
    ) -> None:
        w = tp_world
        granted = w.assign(w.alice_dept, w.dept, ASSIGN, conformance_permission)
        extra, _ = Permission.objects.get_or_create(
            code="tenant_plane.conformance.extra", defaults={"delegable": True}
        )
        base, _ = Permission.objects.get_or_create(code=conformance_permission)
        Permission.objects.filter(pk__in=[extra.pk, base.pk]).update(delegable=True)
        with context(w.tenant_a):
            target_role = Role.objects.create(tenant=w.tenant_a, name="conformance-target")
            target_role.permissions.add(base, extra)
            target_role.max_delegable.add(base, extra)
            granted.role.max_delegable.add(base)
        bump_grants_version(w.tenant_a)
        with (
            context(w.tenant_a, w.alice_dept) as ctx,
            pytest.raises(GrantGovernanceError, match="hold"),
        ):
            grant_role(
                ctx,
                role=target_role,
                scope_type=ScopeType.UNIT,
                subject_membership=w.alice_other,
                unit=w.dept,
            )
