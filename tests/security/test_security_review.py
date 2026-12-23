"""Concrete security regression tests.

Section 1 verifies baseline security controls (PostgreSQL RLS connection-pool non-bleed and
``WITH CHECK``, ``bulk_update`` scoping via ``update()``, ORM pk-overwrite guard, delegation
replay/terminal-state/actor checks, DRF fail-closed checks, and append-only audit log
immutability).

Section 2 verifies the fixes for all 11 findings identified during the security review.
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any, cast

import psycopg
import pytest
from django.apps import apps
from django.contrib.auth import get_user_model
from django.contrib.auth.hashers import make_password
from django.db import DatabaseError, IntegrityError, connection
from django.db.backends.postgresql.psycopg_any import DateTimeTZRange
from django.test import RequestFactory
from django.utils import timezone
from rest_framework.response import Response
from rest_framework.test import APIRequestFactory, force_authenticate
from rest_framework.views import APIView

from tenant_plane.api import (
    Context,
    DelegationGovernanceError,
    DelegationStateError,
    GrantGovernanceError,
    PermissionSpec,
    ResourceRef,
    TenantMismatchError,
    accept,
    check,
    context,
    grant_role,
    invite,
    move_unit,
    registry,
    revoke,
    revoke_assignment,
)
from tenant_plane.audit.models import AuditImmutabilityError, ChangeLog
from tenant_plane.authz.models import Permission, Role, RoleAssignment, ScopeType
from tenant_plane.contrib.allauth.invitations import accept_invitation
from tenant_plane.contrib.drf import TenantPlanePermission
from tenant_plane.org.services.units import create_unit
from tenant_plane.org.services.versions import bump_grants_version
from tests.project.models import TenantRecord, UnitRecord
from tests.security.conftest import AppRole

SEC_NS = "secrev"
SEC_READ = f"{SEC_NS}.item.read"
SEC_SECRET = f"{SEC_NS}.item.secret"
ASSIGN_PERM = "tenant_plane.assignment.create"
REVOKE_PERM = "tenant_plane.assignment.revoke"
INVITE_PERM = "tenant_plane.delegation.invite"
ALWAYS = DateTimeTZRange(None, None)


@pytest.fixture
def sec_permissions() -> Iterator[tuple[Permission, Permission, Permission, Permission]]:
    registry.register(
        namespace=SEC_NS,
        permissions=(
            PermissionSpec(code=SEC_READ, delegable=True),
            PermissionSpec(code=SEC_SECRET, delegable=True),
        ),
    )
    try:
        read_perm, _ = Permission.objects.get_or_create(code=SEC_READ, defaults={"delegable": True})
        secret_perm, _ = Permission.objects.get_or_create(
            code=SEC_SECRET, defaults={"delegable": True}
        )
        assign_perm, _ = Permission.objects.get_or_create(
            code=ASSIGN_PERM, defaults={"delegable": True, "sensitive": True}
        )
        revoke_perm, _ = Permission.objects.get_or_create(
            code=REVOKE_PERM, defaults={"delegable": True, "sensitive": True}
        )
        yield read_perm, secret_perm, assign_perm, revoke_perm
    finally:
        registry.unregister(SEC_NS)


def _make_role(
    tenant: Any,
    name: str,
    *,
    perms: list[Permission],
    max_delegable: list[Permission] | None = None,
    tenant_wide: bool = False,
) -> Role:
    with context(tenant):
        role = Role.objects.create(tenant=tenant, name=name, tenant_wide=tenant_wide)
        role.permissions.add(*perms)
        if max_delegable is not None:
            role.max_delegable.add(*max_delegable)
    return role


def _make_assignment(
    tenant: Any,
    membership: Any,
    role: Role,
    *,
    scope_type: str = ScopeType.UNIT,
    unit: Any = None,
    include_descendants: bool = False,
    valid: DateTimeTZRange = ALWAYS,
) -> RoleAssignment:
    with context(tenant):
        assignment = RoleAssignment.objects.create(
            tenant=tenant,
            membership=membership,
            role=role,
            scope_type=scope_type,
            unit=unit,
            include_descendants=include_descendants,
            valid=valid,
        )
    bump_grants_version(tenant)
    return cast(RoleAssignment, assignment)


def _make_membership(
    *,
    user: Any,
    tenant: Any,
    unit: Any,
    kind: str = "member",
    status: str = "active",
    sponsor: Any = None,
    valid: DateTimeTZRange = ALWAYS,
) -> Any:
    membership_model = apps.get_model("tenant_plane_org", "Membership")
    with context(tenant):
        return membership_model.objects.create(
            user=user,
            tenant=tenant,
            unit=unit,
            kind=kind,
            status=status,
            sponsor=sponsor,
            valid=valid,
        )


def _make_user(username: str) -> Any:
    return get_user_model().objects.create(username=username, password=make_password("test"))


def _make_invitation(
    *,
    tenant: Any,
    inviter: Any,
    home_membership: Any,
    host_unit: Any,
    role: Role,
    valid: DateTimeTZRange,
) -> Any:
    with context(tenant, inviter) as ctx:
        return invite(
            ctx,
            home_membership=home_membership,
            host_unit=host_unit,
            role=role,
            scope_type=ScopeType.UNIT,
            valid=valid,
        )


class PlainReadAPIView(APIView):  # type: ignore[misc]
    permission_classes = (TenantPlanePermission,)
    required_permission = SEC_READ

    def get(self, request: Any, *args: Any, **kwargs: Any) -> Response:
        return Response({"ok": True})


class PlainDeleteDetailAPIView(APIView):  # type: ignore[misc]
    permission_classes = (TenantPlanePermission,)
    required_permission = SEC_READ

    def delete(self, request: Any, *args: Any, **kwargs: Any) -> Response:
        return Response({"deleted": kwargs.get("pk")})


class PlainUndeclaredAPIView(APIView):  # type: ignore[misc]
    permission_classes = (TenantPlanePermission,)

    def get(self, request: Any, *args: Any, **kwargs: Any) -> Response:
        return Response({"ok": True})


def _call_api_view(
    view_cls: type[APIView],
    ctx_args: tuple[Any, ...],
    user: Any,
    method: str = "get",
    **view_kwargs: Any,
) -> Response:
    request = getattr(APIRequestFactory(), method)("/sec/")
    if user is not None:
        force_authenticate(request, user=user)
    with context(*ctx_args):
        response = view_cls.as_view()(request, **view_kwargs)
        if hasattr(response, "render"):
            response.render()
        return response


# ---------------------------------------------------------------------------
# Section 1: Verified security controls (must PASS on master)
# ---------------------------------------------------------------------------


@pytest.mark.django_db(transaction=True)
def test_rls_set_local_does_not_bleed_across_transactions(app_role: AppRole, tenants: list[Any]):
    """SET LOCAL (is_local=true) clears tenant_plane.tenant_id on commit (no pool leak)."""
    tenant_a, tenant_b = tenants
    with context(tenant_a):
        TenantRecord.objects.create(name="a-secret")
    with context(tenant_b):
        TenantRecord.objects.create(name="b-secret")

    with app_role.connect() as conn:
        with conn.transaction():
            conn.execute(
                "SELECT set_config('tenant_plane.tenant_id', %s, true)",
                [str(tenant_a.pk)],
            )
            rows_in_tx = conn.execute("SELECT name FROM tests_project_tenantrecord").fetchall()
            assert rows_in_tx == [("a-secret",)]

        # Same connection, new transaction without setting tenant_plane.tenant_id: fail closed.
        with conn.transaction():
            rows_after_tx = conn.execute("SELECT name FROM tests_project_tenantrecord").fetchall()
            assert rows_after_tx == []


@pytest.mark.django_db(transaction=True)
def test_rls_with_check_blocks_cross_tenant_insert_and_update(
    app_role: AppRole,
    tenants: list[Any],
):
    """Non-owner app_role cannot INSERT or UPDATE rows belonging to another tenant."""
    tenant_a, tenant_b = tenants
    with context(tenant_a):
        rec_a = TenantRecord.objects.create(name="a-owned")

    with app_role.connect() as conn:
        with conn.transaction():
            conn.execute(
                "SELECT set_config('tenant_plane.tenant_id', %s, true)",
                [str(tenant_a.pk)],
            )
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                conn.execute(
                    "INSERT INTO tests_project_tenantrecord (name, tenant_id) VALUES (%s, %s)",
                    ["forged", tenant_b.pk],
                )

        with conn.transaction():
            conn.execute(
                "SELECT set_config('tenant_plane.tenant_id', %s, true)",
                [str(tenant_a.pk)],
            )
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                conn.execute(
                    "UPDATE tests_project_tenantrecord SET tenant_id = %s WHERE id = %s",
                    [tenant_b.pk, rec_a.pk],
                )


@pytest.mark.django_db
def test_bulk_update_unscoped_cannot_overwrite_other_tenant(tenants: list[Any]):
    """TenantQuerySet.bulk_update() delegates to update(), which filters by active tenant."""
    tenant_a, tenant_b = tenants
    with context(tenant_b):
        rec_b: Any = TenantRecord.objects.create(name="b-intact")

    # Even if an attacker spoofs in-memory tenant_id to bypass the Python loop guard,
    # Django's bulk_update() calls TenantQuerySet.update(), which scopes to tenant_a.
    rec_b.tenant_id = tenant_a.pk
    rec_b.name = "pwned"
    with context(tenant_a):
        updated = TenantRecord.objects.unscoped().bulk_update([rec_b], fields=["name"])

    assert updated == 0
    assert TenantRecord._base_manager.get(pk=rec_b.pk).name == "b-intact"


@pytest.mark.django_db
def test_orm_pk_overwrite_guard_blocks_cross_tenant_save(tenants: list[Any]):
    """TenantScopedModel.save() refuses to overwrite another tenant's row by pk."""
    tenant_a, tenant_b = tenants
    with context(tenant_b):
        rec_b = TenantRecord.objects.create(name="b-original")

    with context(tenant_a), pytest.raises(TenantMismatchError):
        TenantRecord(id=rec_b.pk, tenant=tenant_a, name="overwrite").save()

    assert TenantRecord._base_manager.get(pk=rec_b.pk).name == "b-original"


@pytest.mark.django_db
def test_delegation_blocks_replay_revoked_expired_and_wrong_user(
    tenants: list[Any],
    units: list[Any],
    memberships: list[Any],
    sec_permissions: tuple[Permission, Permission, Permission, Permission],
):
    """accept() rejects wrong user, already-accepted replay, revoked, and expired invitations."""
    tenant_a = tenants[0]
    dept_a = units[0]
    inviter = memberships[0]
    read_perm, _, _, _ = sec_permissions
    invite_perm, _ = Permission.objects.get_or_create(
        code=INVITE_PERM, defaults={"delegable": True, "sensitive": True}
    )
    guest_role = _make_role(tenant_a, "guest-read", perms=[read_perm], max_delegable=[read_perm])
    inviter_role = _make_role(
        tenant_a,
        "inviter",
        perms=[invite_perm, read_perm],
        max_delegable=[read_perm],
    )
    _make_assignment(tenant_a, inviter, inviter_role, unit=dept_a, include_descendants=True)

    revoke_perm, _ = Permission.objects.get_or_create(
        code="tenant_plane.delegation.revoke", defaults={"delegable": True, "sensitive": True}
    )
    revoker_role = _make_role(tenant_a, "revoker", perms=[revoke_perm], max_delegable=[])
    _make_assignment(tenant_a, inviter, revoker_role, unit=dept_a, include_descendants=True)

    invitee_user = _make_user("invitee")
    other_user = _make_user("other")
    invitee_home = _make_membership(user=invitee_user, tenant=tenant_a, unit=dept_a)
    other_mem = _make_membership(user=other_user, tenant=tenant_a, unit=dept_a)
    host_unit_1 = create_unit(tenant=tenant_a, kind="lab", name="Lab 1", parent=dept_a)
    host_unit_2 = create_unit(tenant=tenant_a, kind="lab", name="Lab 2", parent=dept_a)
    host_unit_3 = create_unit(tenant=tenant_a, kind="lab", name="Lab 3", parent=dept_a)

    now = timezone.now()
    valid = DateTimeTZRange(now - timedelta(hours=1), now + timedelta(days=7))

    inv_accepted = _make_invitation(
        tenant=tenant_a,
        inviter=inviter,
        home_membership=invitee_home,
        host_unit=host_unit_1,
        role=guest_role,
        valid=valid,
    )
    with context(tenant_a, other_mem) as ctx, pytest.raises(DelegationGovernanceError):
        accept(ctx, inv_accepted)

    with context(tenant_a, invitee_home) as ctx:
        accept(ctx, inv_accepted)
        with pytest.raises(DelegationStateError):
            accept(ctx, inv_accepted)

    inv_revoked = _make_invitation(
        tenant=tenant_a,
        inviter=inviter,
        home_membership=invitee_home,
        host_unit=host_unit_2,
        role=guest_role,
        valid=valid,
    )
    with context(tenant_a, inviter) as ctx:
        revoke(ctx, inv_revoked)
    with context(tenant_a, invitee_home) as ctx, pytest.raises(DelegationStateError):
        accept(ctx, inv_revoked)

    short_valid = DateTimeTZRange(now - timedelta(hours=2), now + timedelta(minutes=5))
    inv_expired = _make_invitation(
        tenant=tenant_a,
        inviter=inviter,
        home_membership=invitee_home,
        host_unit=host_unit_3,
        role=guest_role,
        valid=short_valid,
    )
    with context(tenant_a, invitee_home) as ctx, pytest.raises(DelegationStateError):
        accept(ctx, inv_expired, clock=lambda: now + timedelta(hours=1))


@pytest.mark.django_db
def test_drf_fails_closed_for_mismatched_user_and_undeclared_permission(
    tenants: list[Any],
    memberships: list[Any],
    users: list[Any],
):
    """DRF denies mismatched request.user vs ctx.membership.user and undeclared permissions."""
    tenant_a = tenants[0]
    mem_a = memberships[0]
    user_b = users[1]

    mismatched = _call_api_view(PlainReadAPIView, (tenant_a, mem_a), user_b)
    assert mismatched.status_code == 403

    undeclared = _call_api_view(PlainUndeclaredAPIView, (tenant_a, mem_a), users[0])
    assert undeclared.status_code == 403


@pytest.mark.django_db
def test_audit_log_is_immutable_via_orm_and_sql(tenants: list[Any]):
    """ChangeLog rejects ORM update/delete and raw SQL UPDATE/DELETE via trigger."""
    tenant_a = tenants[0]
    entry = ChangeLog.objects.create(
        event_type="security.test",
        tenant_id=str(tenant_a.pk),
        target_type="test",
        target_id="1",
    )

    with pytest.raises(AuditImmutabilityError):
        ChangeLog.objects.filter(pk=entry.pk).update(event_type="tampered")
    with pytest.raises(AuditImmutabilityError):
        entry.delete()

    with pytest.raises(DatabaseError), connection.cursor() as cursor:
        cursor.execute(
            "UPDATE tenant_plane_audit_changelog SET event_type = %s WHERE id = %s",
            ["tampered", entry.pk],
        )
    with pytest.raises(DatabaseError), connection.cursor() as cursor:
        cursor.execute(
            "DELETE FROM tenant_plane_audit_changelog WHERE id = %s",
            [entry.pk],
        )


# ---------------------------------------------------------------------------
# Section 2: Security finding regression tests (all must PASS)
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_finding_1_unit_scoped_save_cross_tenant_fk_bypass(tenants: list[Any], units: list[Any]):
    tenant_a = tenants[0]
    unit_b = units[1]
    with context(tenant_a), pytest.raises(TenantMismatchError):
        UnitRecord.objects.create(unit=unit_b, name="x-tenant")


@pytest.mark.django_db
def test_finding_2_role_assignment_allows_cross_tenant_fks(
    tenants: list[Any],
    units: list[Any],
    memberships: list[Any],
    sec_permissions: tuple[Permission, Permission, Permission, Permission],
):
    tenant_a, tenant_b = tenants
    unit_b = units[1]
    mem_b = memberships[1]
    read_perm, _, _, _ = sec_permissions
    role_b = _make_role(tenant_b, "b-role", perms=[read_perm])

    with context(tenant_a), pytest.raises((TenantMismatchError, IntegrityError)):
        RoleAssignment.objects.create(
            tenant=tenant_a,
            membership=mem_b,
            role=role_b,
            scope_type=ScopeType.UNIT,
            unit=unit_b,
        )


@pytest.mark.django_db
def test_finding_12_revoke_assignment_missing_post_lock_tenant_check(
    tenants: list[Any],
    memberships: list[Any],
    sec_permissions: tuple[Permission, Permission, Permission, Permission],
):
    tenant_a, tenant_b = tenants
    mem_a, mem_b = memberships
    read_perm, _, _, revoke_perm = sec_permissions

    # Actor in Tenant A has tenant-wide revoke permission in Tenant A only.
    revoker_role_a = _make_role(
        tenant_a,
        "a-revoker",
        perms=[revoke_perm],
        tenant_wide=True,
    )
    _make_assignment(tenant_a, mem_a, revoker_role_a, scope_type=ScopeType.TENANT)

    role_b = _make_role(tenant_b, "b-victim-role", perms=[read_perm], tenant_wide=True)
    ra_b = _make_assignment(tenant_b, mem_b, role_b, scope_type=ScopeType.TENANT)

    # Spoof in-memory tenant_id to bypass the pre-lock check. For TENANT scope, target_res is
    # None so check_tenant() does not catch the mismatch either.
    ra_b.tenant_id = tenant_a.pk
    with context(tenant_a, mem_a) as ctx, pytest.raises(GrantGovernanceError):
        revoke_assignment(ctx, ra_b)


@pytest.mark.django_db
def test_finding_5_accept_invitation_allows_cross_tenant_active_and_rejects_suspended(
    tenants: list[Any],
    units: list[Any],
    memberships: list[Any],
    sec_permissions: tuple[Permission, Permission, Permission, Permission],
):
    tenant_a, tenant_b = tenants
    unit_a, unit_b = units
    mem_b_inviter = memberships[1]
    read_perm, _, _, _ = sec_permissions
    invite_perm, _ = Permission.objects.get_or_create(
        code=INVITE_PERM, defaults={"delegable": True, "sensitive": True}
    )
    guest_role_b = _make_role(tenant_b, "b-guest", perms=[read_perm], max_delegable=[read_perm])
    inviter_role_b = _make_role(
        tenant_b,
        "b-inviter",
        perms=[invite_perm, read_perm],
        max_delegable=[read_perm],
    )
    _make_assignment(tenant_b, mem_b_inviter, inviter_role_b, unit=unit_b, include_descendants=True)

    dual_user = _make_user("dual")
    mem_dual_a = _make_membership(user=dual_user, tenant=tenant_a, unit=unit_a)
    mem_dual_b = _make_membership(user=dual_user, tenant=tenant_b, unit=unit_b)
    host_b_1 = create_unit(tenant=tenant_b, kind="lab", name="B Lab 1", parent=unit_b)
    host_b_2 = create_unit(tenant=tenant_b, kind="lab", name="B Lab 2", parent=unit_b)
    now = timezone.now()
    valid = DateTimeTZRange(now - timedelta(hours=1), now + timedelta(days=7))
    invitation_active = _make_invitation(
        tenant=tenant_b,
        inviter=mem_b_inviter,
        home_membership=mem_dual_b,
        host_unit=host_b_1,
        role=guest_role_b,
        valid=valid,
    )
    invitation_suspended = _make_invitation(
        tenant=tenant_b,
        inviter=mem_b_inviter,
        home_membership=mem_dual_b,
        host_unit=host_b_2,
        role=guest_role_b,
        valid=valid,
    )

    request: Any = RequestFactory().post("/accept/")
    request.user = dual_user

    # Session active on tenant A may still accept an invitation addressed to the user's own
    # home membership in active tenant B.
    with context(tenant_a, mem_dual_a):
        accepted = accept_invitation(request, invitation_active)
    assert accepted.state == "accepted"

    # Suspending tenant B must block acceptance.
    tenant_b.status = "suspended"
    tenant_b.save(update_fields=["status"])
    invitation_suspended.refresh_from_db()
    with (
        context(tenant_a, mem_dual_a),
        pytest.raises(DelegationGovernanceError, match="not active"),
    ):
        accept_invitation(request, invitation_suspended)


@pytest.mark.django_db(transaction=True)
def test_role_assignment_sql_trigger_blocks_cross_tenant_insert(
    app_role: AppRole,
    tenants: list[Any],
    units: list[Any],
    memberships: list[Any],
    sec_permissions: tuple[Permission, Permission, Permission, Permission],
):
    """Non-owner raw SQL INSERT bypassing ORM save() is rejected by the DB trigger."""
    tenant_a, tenant_b = tenants
    unit_b = units[1]
    mem_b = memberships[1]
    read_perm, _, _, _ = sec_permissions
    role_a = _make_role(tenant_a, "a-role-trigger", perms=[read_perm])

    with app_role.connect() as conn, conn.transaction():
        conn.execute(
            "SELECT set_config('tenant_plane.tenant_id', %s, true)",
            [str(tenant_a.pk)],
        )
        # tenant_id matches tenant_a so RLS WITH CHECK passes; the trigger catches the FKs.
        with pytest.raises(psycopg.errors.CheckViolation):
            conn.execute(
                """
                INSERT INTO tenant_plane_authz_roleassignment (
                    tenant_id, membership_id, group_id, role_id, scope_type, unit_id,
                    include_descendants, resource_type, resource_id, valid, source,
                    granted_by_id, revoked_at, conditions
                ) VALUES (
                    %s, %s, NULL, %s, 'unit', %s,
                    false, '', '', tstzrange(NULL, NULL), 'direct',
                    NULL, NULL, '{}'::jsonb
                )
                """,
                [tenant_a.pk, mem_b.pk, role_a.pk, unit_b.pk],
            )
    assert tenant_b.pk != tenant_a.pk


@pytest.mark.django_db
def test_sponsor_chain_depth_cap_denies_in_evaluator(
    tenants: list[Any],
    units: list[Any],
    memberships: list[Any],
    sec_permissions: tuple[Permission, Permission, Permission, Permission],
):
    from tenant_plane.authz.evaluator import MAX_SPONSOR_DEPTH

    tenant_a = tenants[0]
    unit_a = units[0]
    current = memberships[0]
    read_perm, _, _, _ = sec_permissions
    for i in range(MAX_SPONSOR_DEPTH + 1):
        u = _make_user(f"chain-eval-{i}")
        current = _make_membership(user=u, tenant=tenant_a, unit=unit_a, sponsor=current)

    role = _make_role(tenant_a, "deep-chain-read", perms=[read_perm])
    _make_assignment(tenant_a, current, role, unit=unit_a)
    res = ResourceRef(
        type="orgunit",
        id=unit_a.pk,
        tenant_id=tenant_a.pk,
        unit_id=unit_a.pk,
        unit_path=unit_a.path,
    )
    decision = check(Context(tenant=tenant_a, membership=current), SEC_READ, res)
    assert not decision.allowed
    assert decision.reason == "sponsor_inactive"


@pytest.mark.django_db
def test_invite_rejects_sponsor_chain_exceeding_max_depth(
    tenants: list[Any],
    units: list[Any],
    memberships: list[Any],
    sec_permissions: tuple[Permission, Permission, Permission, Permission],
):
    from tenant_plane.authz.evaluator import MAX_SPONSOR_DEPTH

    tenant_a = tenants[0]
    unit_a = units[0]
    inviter = memberships[0]
    read_perm, _, _, _ = sec_permissions
    invite_perm, _ = Permission.objects.get_or_create(
        code=INVITE_PERM, defaults={"delegable": True, "sensitive": True}
    )
    guest_role = _make_role(
        tenant_a, "depth-guest-read", perms=[read_perm], max_delegable=[read_perm]
    )
    inviter_role = _make_role(
        tenant_a,
        "depth-inviter",
        perms=[invite_perm, read_perm],
        max_delegable=[read_perm],
    )
    _make_assignment(tenant_a, inviter, inviter_role, unit=unit_a, include_descendants=True)

    current = inviter
    for i in range(MAX_SPONSOR_DEPTH):
        u = _make_user(f"chain-inv-{i}")
        current = _make_membership(user=u, tenant=tenant_a, unit=unit_a, sponsor=current)

    host_unit = create_unit(tenant=tenant_a, kind="lab", name="Depth Lab", parent=unit_a)
    now = timezone.now()
    valid = DateTimeTZRange(now - timedelta(hours=1), now + timedelta(days=7))
    with (
        context(tenant_a, inviter) as ctx,
        pytest.raises(DelegationGovernanceError, match="maximum depth"),
    ):
        invite(
            ctx,
            home_membership=current,
            host_unit=host_unit,
            role=guest_role,
            scope_type=ScopeType.UNIT,
            valid=valid,
        )


@pytest.mark.django_db
def test_finding_6_transitive_sponsorship_revocation_bypass(
    tenants: list[Any],
    units: list[Any],
    memberships: list[Any],
    sec_permissions: tuple[Permission, Permission, Permission, Permission],
):
    tenant_a = tenants[0]
    unit_a = units[0]
    mem_a = memberships[0]
    read_perm, _, _, _ = sec_permissions
    user_b = _make_user("sponsor-mid")
    user_c = _make_user("sponsor-leaf")
    mem_b = _make_membership(user=user_b, tenant=tenant_a, unit=unit_a, sponsor=mem_a)
    mem_c = _make_membership(user=user_c, tenant=tenant_a, unit=unit_a, sponsor=mem_b)
    role = _make_role(tenant_a, "leaf-read", perms=[read_perm])
    _make_assignment(tenant_a, mem_c, role, unit=unit_a)

    # Revoke root sponsor A while B remains active.
    with context(tenant_a):
        mem_a.status = "revoked"
        mem_a.save(update_fields=["status"])
    mem_c.refresh_from_db()

    res = ResourceRef(
        type="orgunit",
        id=unit_a.pk,
        tenant_id=tenant_a.pk,
        unit_id=unit_a.pk,
        unit_path=unit_a.path,
    )
    decision = check(Context(tenant=tenant_a, membership=mem_c), SEC_READ, res)
    assert not decision.allowed


@pytest.mark.django_db
def test_finding_7_suspended_tenant_still_allowed(
    tenants: list[Any],
    units: list[Any],
    memberships: list[Any],
    sec_permissions: tuple[Permission, Permission, Permission, Permission],
):
    tenant_a = tenants[0]
    unit_a = units[0]
    mem_a = memberships[0]
    read_perm, _, _, _ = sec_permissions
    role = _make_role(tenant_a, "read", perms=[read_perm])
    _make_assignment(tenant_a, mem_a, role, unit=unit_a)

    tenant_a.status = "suspended"
    tenant_a.save(update_fields=["status"])

    res = ResourceRef(
        type="orgunit",
        id=unit_a.pk,
        tenant_id=tenant_a.pk,
        unit_id=unit_a.pk,
        unit_path=unit_a.path,
    )
    decision = check(Context(tenant=tenant_a, membership=mem_a), SEC_READ, res)
    assert not decision.allowed


@pytest.mark.django_db
def test_finding_8_range_exclusivity_ignored_at_lower_bound(
    tenants: list[Any],
    units: list[Any],
    memberships: list[Any],
    sec_permissions: tuple[Permission, Permission, Permission, Permission],
):
    from tenant_plane.authz.backend import DefaultPolicyBackend

    tenant_a = tenants[0]
    unit_a = units[0]
    mem_a = memberships[0]
    read_perm, _, _, _ = sec_permissions
    t0 = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
    t1 = t0 + timedelta(days=1)
    role = _make_role(tenant_a, "window-read", perms=[read_perm])
    _make_assignment(
        tenant_a,
        mem_a,
        role,
        unit=unit_a,
        valid=DateTimeTZRange(t0, t1, "()"),
    )

    res = ResourceRef(
        type="orgunit",
        id=unit_a.pk,
        tenant_id=tenant_a.pk,
        unit_id=unit_a.pk,
        unit_path=unit_a.path,
    )
    backend = DefaultPolicyBackend(clock=lambda: t0)
    decision = backend.check(Context(tenant=tenant_a, membership=mem_a), SEC_READ, res)
    assert not decision.allowed


@pytest.mark.django_db
def test_finding_9_grant_role_ignores_granter_max_delegable(
    tenants: list[Any],
    units: list[Any],
    memberships: list[Any],
    sec_permissions: tuple[Permission, Permission, Permission, Permission],
):
    tenant_a = tenants[0]
    unit_a = units[0]
    granter = memberships[0]
    _, secret_perm, assign_perm, _ = sec_permissions
    target_user = _make_user("target")
    target_mem = _make_membership(user=target_user, tenant=tenant_a, unit=unit_a)

    # Granter holds assign + secret, but may only delegate assign (not secret).
    granter_role = _make_role(
        tenant_a,
        "granter-limited",
        perms=[assign_perm, secret_perm],
        max_delegable=[assign_perm],
    )
    _make_assignment(tenant_a, granter, granter_role, unit=unit_a)

    # Target role advertises secret in its own max_delegable.
    target_role = _make_role(
        tenant_a,
        "target-secret",
        perms=[secret_perm],
        max_delegable=[secret_perm],
    )

    with context(tenant_a, granter) as ctx, pytest.raises(GrantGovernanceError):
        grant_role(
            ctx,
            role=target_role,
            scope_type=ScopeType.UNIT,
            subject_membership=target_mem,
            unit=unit_a,
        )


@pytest.mark.django_db
def test_finding_10_drf_permission_bypass_on_plain_apiview(
    tenants: list[Any],
    memberships: list[Any],
    users: list[Any],
):
    tenant_a = tenants[0]
    mem_a = memberships[0]
    user_a = users[0]

    # No role assignments at all; plain APIView has no filter backend and never calls has_object_permission.
    get_resp = _call_api_view(PlainReadAPIView, (tenant_a, mem_a), user_a, method="get")
    del_resp = _call_api_view(
        PlainDeleteDetailAPIView, (tenant_a, mem_a), user_a, method="delete", pk=1
    )
    assert get_resp.status_code == 403
    assert del_resp.status_code == 403


@pytest.mark.django_db
def test_finding_11_move_unit_ignores_ctx_tenant_mismatch(
    tenants: list[Any],
    units: list[Any],
    memberships: list[Any],
):
    tenant_a, tenant_b = tenants
    unit_b_root = units[1]
    mem_a = memberships[0]
    unit_b_child = create_unit(tenant=tenant_b, kind="lab", name="B Child", parent=unit_b_root)

    with pytest.raises((TenantMismatchError, PermissionError, ValueError)):
        move_unit(unit_b_child, new_parent=None, ctx=Context(tenant=tenant_a, membership=mem_a))


@pytest.mark.django_db
def test_finding_4_queryset_update_dual_kwarg_bypass(tenants: list[Any]):
    tenant_a, tenant_b = tenants
    with context(tenant_a):
        rec_a = TenantRecord.objects.create(name="a-row")

    with context(tenant_a), pytest.raises(TenantMismatchError):
        TenantRecord.objects.filter(pk=rec_a.pk).update(
            tenant_id=tenant_a.pk,
            tenant=tenant_b,
        )
