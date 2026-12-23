from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from django.core.management import call_command
from django.db.backends.postgresql.psycopg_any import DateTimeTZRange
from tests.nonowner import as_owner

from tenant_plane.api import (
    GrantGovernanceError,
    ResourceRef,
    check,
    context,
    current_context,
    grant_role,
    revoke_assignment,
)
from tenant_plane.authz.models import Group, Permission, Role, RoleAssignment, ScopeType
from tenant_plane.authz.signals import assignment_granted, assignment_revoked, decision_made
from tenant_plane.org.models import Membership, OrgUnit
from tenant_plane.org.services.versions import bump_grants_version, get_grants_version


@pytest.mark.django_db
def test_grant_governance_prevents_escalation_and_unauthorized_grants(tenants, units, users):
    tenant_a, _ = tenants
    unit_a, _ = units
    user_a, user_b = users

    assign_perm, _ = Permission.objects.get_or_create(code="tenant_plane.assignment.create")
    revoke_perm, _ = Permission.objects.get_or_create(code="tenant_plane.assignment.revoke")
    read_perm, _ = Permission.objects.get_or_create(
        code="gov.doc.read", defaults={"delegable": True}
    )
    admin_perm, _ = Permission.objects.get_or_create(
        code="gov.doc.admin", defaults={"delegable": True}
    )

    with context(tenant_a):
        granter: Any = Membership.objects.create(user=user_a, unit=unit_a, kind="manager")
        target = Membership.objects.create(user=user_b, unit=unit_a, kind="staff")

        # Role to grant
        reader_role = Role.objects.create(tenant=tenant_a, name="Reader")
        reader_role.permissions.add(read_perm)
        reader_role.max_delegable.add(read_perm)

        admin_role = Role.objects.create(tenant=tenant_a, name="Admin")
        admin_role.permissions.add(read_perm, admin_perm)
        admin_role.max_delegable.add(read_perm, admin_perm)

        non_delegable_role = Role.objects.create(tenant=tenant_a, name="Restricted")
        non_delegable_role.permissions.add(read_perm)
        # max_delegable intentionally empty!

    # 1. Granter has no assign permission -> rejected
    with context(tenant_a, granter):
        with pytest.raises(GrantGovernanceError, match="assign permission"):
            grant_role(
                current_context(),
                subject_membership=target,
                role=reader_role,
                scope_type=ScopeType.UNIT,
                unit=unit_a,
            )

        # Give granter assign + read_perm (NOT admin_perm, NOT revoke_perm)
        granter_role = Role.objects.create(tenant=tenant_a, name="Manager")
        granter_role.permissions.add(assign_perm, read_perm)
        granter_role.max_delegable.add(read_perm)
        RoleAssignment.objects.create(
            membership=granter,
            role=granter_role,
            scope_type=ScopeType.UNIT,
            unit=unit_a,
        )
        bump_grants_version(tenant_a)

        # 2. Granter lacks admin_perm -> escalation rejected
        with pytest.raises(GrantGovernanceError, match="hold"):
            grant_role(
                current_context(),
                subject_membership=target,
                role=admin_role,
                scope_type=ScopeType.UNIT,
                unit=unit_a,
            )

        # 3. Role permissions exceed max_delegable -> rejected
        with pytest.raises(GrantGovernanceError, match="max_delegable"):
            grant_role(
                current_context(),
                subject_membership=target,
                role=non_delegable_role,
                scope_type=ScopeType.UNIT,
                unit=unit_a,
            )

        # 4. Valid grant succeeds and emits signal
        granted_events: list[RoleAssignment] = []
        receiver = lambda sender, assignment, **kw: granted_events.append(assignment)
        assignment_granted.connect(receiver)
        try:
            assignment = grant_role(
                current_context(),
                subject_membership=target,
                role=reader_role,
                scope_type=ScopeType.UNIT,
                unit=unit_a,
            )
            assert len(granted_events) == 1
            assert granted_events[0].pk == assignment.pk
        finally:
            assignment_granted.disconnect(receiver)

    # 5. Target now has access; revoking without revoke permission is rejected
    res = ResourceRef(
        type="doc", id="1", tenant_id=tenant_a.pk, unit_id=unit_a.pk, unit_path=unit_a.path
    )
    with context(tenant_a, target):
        assert check(current_context(), "gov.doc.read", resource=res).allowed is True

    with context(tenant_a, granter):
        with pytest.raises(GrantGovernanceError, match="revoke permission"):
            revoke_assignment(current_context(), assignment)

        # Adding revoke_perm to granter_role automatically invalidates grant cache
        granter_role.permissions.add(revoke_perm)

    revoked_events: list[RoleAssignment] = []
    rev_receiver = lambda sender, assignment, **kw: revoked_events.append(assignment)
    assignment_revoked.connect(rev_receiver)
    try:
        with context(tenant_a, granter):
            revoke_assignment(current_context(), assignment)
            assert len(revoked_events) == 1
    finally:
        assignment_revoked.disconnect(rev_receiver)

    with context(tenant_a, target):
        assert check(current_context(), "gov.doc.read", resource=res).allowed is False


@pytest.mark.django_db
def test_grant_and_revoke_reject_include_descendants_escalation(tenants, users):
    tenant_a, _ = tenants
    user_a, user_b = users

    assign_perm, _ = Permission.objects.get_or_create(code="tenant_plane.assignment.create")
    revoke_perm, _ = Permission.objects.get_or_create(code="tenant_plane.assignment.revoke")
    read_perm, _ = Permission.objects.get_or_create(
        code="gov.subtree.read", defaults={"delegable": True}
    )

    with context(tenant_a):
        parent: Any = OrgUnit.objects.create(kind="college", name="College")
        OrgUnit.objects.create(parent=parent, kind="dept", name="Dept")

        granter = Membership.objects.create(user=user_a, unit=parent, kind="manager")
        target = Membership.objects.create(user=user_b, unit=parent, kind="staff")

        reader_role = Role.objects.create(tenant=tenant_a, name="Subtree Reader")
        reader_role.permissions.add(read_perm)
        reader_role.max_delegable.add(read_perm)

        granter_role = Role.objects.create(tenant=tenant_a, name="Single Unit Manager")
        granter_role.permissions.add(assign_perm, revoke_perm, read_perm)
        granter_role.max_delegable.add(read_perm)

        # Granter only has include_descendants=False on parent
        granter_assignment: Any = RoleAssignment.objects.create(
            membership=granter,
            role=granter_role,
            scope_type=ScopeType.UNIT,
            unit=parent,
            include_descendants=False,
        )
        bump_grants_version(tenant_a)

    # Escalating to include_descendants=True must be rejected
    with context(tenant_a, granter):
        with pytest.raises(GrantGovernanceError, match="assign permission"):
            grant_role(
                current_context(),
                subject_membership=target,
                role=reader_role,
                scope_type=ScopeType.UNIT,
                unit=parent,
                include_descendants=True,
            )

        # Upgrading granter to include_descendants=True allows subtree grant
        granter_assignment.include_descendants = True
        granter_assignment.save(update_fields=["include_descendants"])
        bump_grants_version(tenant_a)

        subtree_grant = grant_role(
            current_context(),
            subject_membership=target,
            role=reader_role,
            scope_type=ScopeType.UNIT,
            unit=parent,
            include_descendants=True,
        )

        # Downgrading granter back to include_descendants=False blocks revoking the subtree grant
        granter_assignment.include_descendants = False
        granter_assignment.save(update_fields=["include_descendants"])
        bump_grants_version(tenant_a)

        with pytest.raises(GrantGovernanceError, match="revoke permission"):
            revoke_assignment(current_context(), subtree_grant)


@pytest.mark.django_db
def test_grant_role_rejects_cross_tenant_inputs(tenants, units, memberships):
    tenant_a, tenant_b = tenants
    unit_a, unit_b = units
    membership_a, membership_b = memberships

    assign_perm, _ = Permission.objects.get_or_create(code="tenant_plane.assignment.create")
    read_perm, _ = Permission.objects.get_or_create(
        code="gov.xtenant.read", defaults={"delegable": True}
    )

    with context(tenant_a):
        role_a = Role.objects.create(tenant=tenant_a, name="Role A", tenant_wide=True)
        role_a.permissions.add(assign_perm, read_perm)
        role_a.max_delegable.add(read_perm)
        RoleAssignment.objects.create(
            membership=membership_a,
            role=role_a,
            scope_type=ScopeType.TENANT,
        )
        bump_grants_version(tenant_a)

    with context(tenant_b):
        role_b = Role.objects.create(tenant=tenant_b, name="Role B")
        role_b.permissions.add(read_perm)
        role_b.max_delegable.add(read_perm)
        group_b: Any = Group.objects.create(name="Group B")

    with context(tenant_a, membership_a):
        # Cross-tenant role
        with pytest.raises(GrantGovernanceError, match="Role does not belong"):
            grant_role(
                current_context(),
                subject_membership=membership_a,
                role=role_b,
                scope_type=ScopeType.UNIT,
                unit=unit_a,
            )

        # Cross-tenant unit
        with pytest.raises(GrantGovernanceError, match="Unit does not belong"):
            grant_role(
                current_context(),
                subject_membership=membership_a,
                role=role_a,
                scope_type=ScopeType.UNIT,
                unit=unit_b,
            )

        # Cross-tenant subject_membership
        with pytest.raises(GrantGovernanceError, match="Subject membership does not belong"):
            grant_role(
                current_context(),
                subject_membership=membership_b,
                role=role_a,
                scope_type=ScopeType.UNIT,
                unit=unit_a,
            )

        # Cross-tenant subject_group
        with pytest.raises(GrantGovernanceError, match="Subject group does not belong"):
            grant_role(
                current_context(),
                subject_group=group_b,
                role=role_a,
                scope_type=ScopeType.UNIT,
                unit=unit_a,
            )


@pytest.mark.django_db
def test_cache_invalidation_on_group_and_role_mutations(tenants, units, memberships):
    tenant_a, _ = tenants
    unit_a, _ = units
    membership_a, _ = memberships

    read_perm, _ = Permission.objects.get_or_create(code="cache.doc.read")
    write_perm, _ = Permission.objects.get_or_create(code="cache.doc.write")
    res = ResourceRef(
        type="doc", id="1", tenant_id=tenant_a.pk, unit_id=unit_a.pk, unit_path=unit_a.path
    )

    with context(tenant_a, membership_a):
        role = Role.objects.create(tenant=tenant_a, name="Dynamic Role")
        role.permissions.add(read_perm)
        group: Any = Group.objects.create(name="Dynamic Group")
        RoleAssignment.objects.create(
            group=group,
            role=role,
            scope_type=ScopeType.UNIT,
            unit=unit_a,
        )

        # Warm cache: membership_a is not in group yet
        assert check(current_context(), "cache.doc.read", resource=res).allowed is False

        # Adding membership to group invalidates cache automatically
        group.memberships.add(membership_a)
        assert check(current_context(), "cache.doc.read", resource=res).allowed is True
        assert check(current_context(), "cache.doc.write", resource=res).allowed is False

        # Adding permission to role invalidates cache automatically
        role.permissions.add(write_perm)
        assert check(current_context(), "cache.doc.write", resource=res).allowed is True

        # Removing membership from group invalidates cache automatically
        group.memberships.remove(membership_a)
        assert check(current_context(), "cache.doc.read", resource=res).allowed is False


@pytest.mark.django_db
def test_expire_grants_command_marks_expired_assignments(tenants, units, memberships):
    tenant_a, _ = tenants
    unit_a, _ = units
    membership_a, _ = memberships

    past_start = datetime(2020, 1, 1, tzinfo=UTC)
    past_end = datetime(2020, 1, 2, tzinfo=UTC)
    future_end = datetime.now(tz=UTC) + timedelta(days=30)

    with context(tenant_a, membership_a):
        role = Role.objects.create(tenant=tenant_a, name="Temp")
        expired: Any = RoleAssignment.objects.create(
            membership=membership_a,
            role=role,
            scope_type=ScopeType.UNIT,
            unit=unit_a,
            valid=DateTimeTZRange(past_start, past_end),
        )
        active: Any = RoleAssignment.objects.create(
            membership=membership_a,
            role=role,
            scope_type=ScopeType.UNIT,
            unit=unit_a,
            valid=DateTimeTZRange(past_start, future_end),
        )

    call_command("expire_grants")

    with context(tenant_a):
        expired.refresh_from_db()
        active.refresh_from_db()
        assert expired.revoked_at is not None
        assert active.revoked_at is None


@pytest.fixture
def non_bypass_role(db):
    """Name of a database role that is subject to (forced) row level security."""
    from django.db import connection

    with connection.cursor() as cursor:
        cursor.execute(
            """
            DO $$ BEGIN
              IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'tp_rls_test') THEN
                CREATE ROLE tp_rls_test NOLOGIN NOSUPERUSER NOBYPASSRLS;
              END IF;
            END $$;
            """
        )
        cursor.execute("GRANT ALL ON ALL TABLES IN SCHEMA public TO tp_rls_test")
        cursor.execute("GRANT ALL ON ALL SEQUENCES IN SCHEMA public TO tp_rls_test")
    return "tp_rls_test"


def _as_role(role: str):
    from django.db import connection

    with connection.cursor() as cursor:
        cursor.execute(f"SET LOCAL ROLE {role}")


def _reset_role() -> None:
    from django.db import connection

    with connection.cursor() as cursor:
        cursor.execute("RESET ROLE")


@pytest.mark.django_db
def test_expire_grants_works_under_forced_rls(tenants, units, memberships, non_bypass_role):
    tenant_a, _ = tenants
    unit_a, _ = units
    membership_a, _ = memberships
    past = DateTimeTZRange(datetime(2020, 1, 1, tzinfo=UTC), datetime(2020, 1, 2, tzinfo=UTC))

    with context(tenant_a, membership_a):
        role = Role.objects.create(tenant=tenant_a, name="TempRLS")
        expired: Any = RoleAssignment.objects.create(
            membership=membership_a,
            role=role,
            scope_type=ScopeType.UNIT,
            unit=unit_a,
            valid=past,
        )
    version_before = get_grants_version(tenant_a)

    _as_role(non_bypass_role)
    try:
        call_command("expire_grants")
    finally:
        _reset_role()

    with context(tenant_a):
        expired.refresh_from_db()
        assert expired.revoked_at == past.upper
    assert get_grants_version(tenant_a) > version_before


@pytest.mark.django_db
def test_system_role_change_bumps_tenants_under_forced_rls(
    tenants, units, memberships, non_bypass_role
):
    tenant_a, _ = tenants
    unit_a, _ = units
    membership_a, _ = memberships
    perm, _ = Permission.objects.get_or_create(code="sysrole.doc.read")

    system_role = Role.objects.create(tenant=None, name="sysrole.reader")
    with context(tenant_a, membership_a):
        RoleAssignment.objects.create(
            membership=membership_a,
            role=system_role,
            scope_type=ScopeType.UNIT,
            unit=unit_a,
        )
    before = get_grants_version(tenant_a)

    _as_role(non_bypass_role)
    try:
        system_role.permissions.add(perm)  # no tenant context, as in sync_permissions
    finally:
        _reset_role()

    assert get_grants_version(tenant_a) > before


@pytest.mark.django_db
def test_revoke_assignment_is_idempotent(tenants, units, memberships):
    tenant_a, _ = tenants
    unit_a, _ = units
    membership_a, _ = memberships
    assign_perm, _ = Permission.objects.get_or_create(code="tenant_plane.assignment.revoke")

    with context(tenant_a, membership_a):
        admin = Role.objects.create(tenant=tenant_a, name="RevokeAdmin", tenant_wide=True)
        admin.permissions.add(assign_perm)
        RoleAssignment.objects.create(
            membership=membership_a, role=admin, scope_type=ScopeType.TENANT
        )
        target_role = Role.objects.create(tenant=tenant_a, name="Target")
        target: Any = RoleAssignment.objects.create(
            membership=membership_a,
            role=target_role,
            scope_type=ScopeType.UNIT,
            unit=unit_a,
        )
        revoke_assignment(current_context(), target)
        target.refresh_from_db()
        first = target.revoked_at
        version = get_grants_version(tenant_a)
        revoke_assignment(current_context(), target)
        target.refresh_from_db()
        assert target.revoked_at == first
        assert get_grants_version(tenant_a) == version


@pytest.mark.django_db
def test_grant_role_rejects_malformed_subject_and_scope(tenants, units, memberships):
    tenant_a, _ = tenants
    unit_a, _ = units
    membership_a, _ = memberships
    with context(tenant_a, membership_a):
        role = Role.objects.create(tenant=tenant_a, name="Malformed")
        with pytest.raises(GrantGovernanceError, match="Exactly one"):
            grant_role(current_context(), role=role, scope_type=ScopeType.UNIT, unit=unit_a)
        with pytest.raises(GrantGovernanceError, match="Unit scope"):
            grant_role(
                current_context(),
                role=role,
                scope_type=ScopeType.UNIT,
                subject_membership=membership_a,
            )
        with pytest.raises(GrantGovernanceError, match="Resource scope"):
            grant_role(
                current_context(),
                role=role,
                scope_type=ScopeType.RESOURCE,
                subject_membership=membership_a,
                unit=unit_a,
            )


@pytest.mark.django_db
def test_unauthorized_revoke_on_already_revoked_assignment_still_raises(tenants, units, users):
    tenant_a, _ = tenants
    unit_a, _ = units
    user_a, user_b = users
    revoke_perm, _ = Permission.objects.get_or_create(code="tenant_plane.assignment.revoke")

    with context(tenant_a):
        admin_m = Membership.objects.create(user=user_a, unit=unit_a, kind="admin")
        unprivileged_m = Membership.objects.create(user=user_b, unit=unit_a, kind="staff")
        admin_role = Role.objects.create(tenant=tenant_a, name="RevokeAdmin2", tenant_wide=True)
        admin_role.permissions.add(revoke_perm)
        RoleAssignment.objects.create(
            membership=admin_m, role=admin_role, scope_type=ScopeType.TENANT
        )
        target_role = Role.objects.create(tenant=tenant_a, name="Target2")
        target: Any = RoleAssignment.objects.create(
            membership=unprivileged_m,
            role=target_role,
            scope_type=ScopeType.UNIT,
            unit=unit_a,
        )

    with context(tenant_a, admin_m):
        revoke_assignment(current_context(), target)

    with (
        context(tenant_a, unprivileged_m),
        pytest.raises(GrantGovernanceError, match="revoke permission"),
    ):
        revoke_assignment(current_context(), target)


@pytest.mark.django_db
def test_governance_probes_do_not_emit_decision_made(tenants, units, users):
    tenant_a, _ = tenants
    unit_a, _ = units
    user_a, user_b = users

    assign_perm, _ = Permission.objects.get_or_create(code="tenant_plane.assignment.create")
    revoke_perm, _ = Permission.objects.get_or_create(code="tenant_plane.assignment.revoke")
    read_perm, _ = Permission.objects.get_or_create(
        code="gov.quiet.read", defaults={"delegable": True}
    )

    with context(tenant_a):
        granter: Any = Membership.objects.create(user=user_a, unit=unit_a, kind="manager")
        target = Membership.objects.create(user=user_b, unit=unit_a, kind="staff")

        granter_role = Role.objects.create(tenant=tenant_a, name="QuietManager")
        granter_role.permissions.add(assign_perm, revoke_perm, read_perm)
        granter_role.max_delegable.add(read_perm)
        RoleAssignment.objects.create(
            membership=granter,
            role=granter_role,
            scope_type=ScopeType.UNIT,
            unit=unit_a,
        )

        reader_role = Role.objects.create(tenant=tenant_a, name="QuietReader")
        reader_role.permissions.add(read_perm)
        reader_role.max_delegable.add(read_perm)

    decisions: list[Any] = []
    receiver = lambda sender, decision, **kw: decisions.append(decision)
    decision_made.connect(receiver)
    try:
        with context(tenant_a, granter):
            assignment = grant_role(
                current_context(),
                subject_membership=target,
                role=reader_role,
                scope_type=ScopeType.UNIT,
                unit=unit_a,
            )
            revoke_assignment(current_context(), assignment)
    finally:
        decision_made.disconnect(receiver)

    assert decisions == []


@pytest.mark.django_db(transaction=True)
def test_grant_role_and_revoke_serialize_concurrently(tenants, units, users):
    import threading

    from django.db import connections

    tenant_a, _ = tenants
    unit_a, _ = units
    user_a, user_b = users

    assign_perm, _ = Permission.objects.get_or_create(code="tenant_plane.assignment.create")
    revoke_perm, _ = Permission.objects.get_or_create(code="tenant_plane.assignment.revoke")
    read_perm, _ = Permission.objects.get_or_create(
        code="gov.race.read", defaults={"delegable": True}
    )

    with context(tenant_a):
        granter: Any = Membership.objects.create(user=user_a, unit=unit_a, kind="manager")
        target = Membership.objects.create(user=user_b, unit=unit_a, kind="staff")

        granter_role = Role.objects.create(tenant=tenant_a, name="RaceManager")
        granter_role.permissions.add(assign_perm, revoke_perm, read_perm)
        granter_role.max_delegable.add(read_perm)
        granter_assignment: Any = RoleAssignment.objects.create(
            membership=granter,
            role=granter_role,
            scope_type=ScopeType.UNIT,
            unit=unit_a,
        )

        reader_role = Role.objects.create(tenant=tenant_a, name="RaceReader")
        reader_role.permissions.add(read_perm)
        reader_role.max_delegable.add(read_perm)

    # Admin membership revokes the granter's assignment concurrently with grant_role().
    admin_user = type(user_a).objects.create(username="race-admin")
    with context(tenant_a):
        admin_mem = Membership.objects.create(user=admin_user, unit=unit_a, kind="admin")
        admin_role = Role.objects.create(tenant=tenant_a, name="RaceAdmin", tenant_wide=True)
        admin_role.permissions.add(revoke_perm)
        RoleAssignment.objects.create(
            membership=admin_mem,
            role=admin_role,
            scope_type=ScopeType.TENANT,
        )

    barrier = threading.Barrier(2)
    grant_outcome: list[str] = []
    revoke_errors: list[BaseException] = []

    def do_grant() -> None:
        try:
            barrier.wait(timeout=5)
            with context(tenant_a, granter):
                grant_role(
                    current_context(),
                    subject_membership=target,
                    role=reader_role,
                    scope_type=ScopeType.UNIT,
                    unit=unit_a,
                )
            grant_outcome.append("granted")
        except GrantGovernanceError:
            grant_outcome.append("denied")
        finally:
            connections.close_all()

    def do_revoke() -> None:
        try:
            barrier.wait(timeout=5)
            with context(tenant_a, admin_mem):
                revoke_assignment(current_context(), granter_assignment)
        except BaseException as exc:  # noqa: BLE001
            revoke_errors.append(exc)
        finally:
            connections.close_all()

    t1 = threading.Thread(target=do_grant)
    t2 = threading.Thread(target=do_revoke)
    t1.start()
    t2.start()
    t1.join(timeout=10)
    t2.join(timeout=10)

    assert not revoke_errors
    assert grant_outcome in (["granted"], ["denied"])
    with as_owner():
        granter_assignment.refresh_from_db()
    assert granter_assignment.revoked_at is not None


@pytest.mark.django_db
def test_stale_granter_membership_refreshed_under_lock_is_rejected(tenants, units, users):
    from tenant_plane.api import DelegationGovernanceError, invite

    tenant_a, _ = tenants
    unit_a, _ = units
    user_a, user_b = users

    assign_perm, _ = Permission.objects.get_or_create(code="tenant_plane.assignment.create")
    invite_perm, _ = Permission.objects.get_or_create(code="tenant_plane.delegation.invite")
    read_perm, _ = Permission.objects.get_or_create(
        code="gov.stale.read", defaults={"delegable": True}
    )

    with context(tenant_a):
        granter: Any = Membership.objects.create(user=user_a, unit=unit_a, kind="manager")
        target = Membership.objects.create(user=user_b, unit=unit_a, kind="staff")

        granter_role = Role.objects.create(tenant=tenant_a, name="StaleManager")
        granter_role.permissions.add(assign_perm, invite_perm, read_perm)
        granter_role.max_delegable.add(read_perm)
        RoleAssignment.objects.create(
            membership=granter,
            role=granter_role,
            scope_type=ScopeType.UNIT,
            unit=unit_a,
        )

        reader_role = Role.objects.create(tenant=tenant_a, name="StaleReader")
        reader_role.permissions.add(read_perm)
        reader_role.max_delegable.add(read_perm)

    # Revoke membership in DB without updating the caller's in-memory `granter` instance.
    with as_owner():
        Membership._base_manager.filter(pk=granter.pk).update(status="revoked")
    assert granter.status == "active"

    now = datetime.now(tz=UTC)
    with context(tenant_a, granter):
        with pytest.raises(GrantGovernanceError):
            grant_role(
                current_context(),
                subject_membership=target,
                role=reader_role,
                scope_type=ScopeType.UNIT,
                unit=unit_a,
            )
        with pytest.raises(DelegationGovernanceError):
            invite(
                current_context(),
                home_membership=target,
                host_unit=unit_a,
                role=reader_role,
                scope_type=ScopeType.UNIT,
                valid=DateTimeTZRange(now, now + timedelta(days=7)),
            )
