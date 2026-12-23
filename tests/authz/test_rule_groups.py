from __future__ import annotations

from io import StringIO
from typing import Any, cast

import pytest
from django.core.exceptions import ValidationError
from django.core.management import call_command
from django.core.management.base import CommandError
from django.db import IntegrityError, connection, transaction
from tests.nonowner import as_owner
from tests.project.models import UnitRecord

from tenant_plane.api import (
    GrantGovernanceError,
    Group,
    GroupMode,
    GroupRuleError,
    ResourceRef,
    SeparationOfDutiesError,
    SoDScopeMode,
    add_group_member,
    check,
    context,
    create_group,
    create_sod_rule,
    current_context,
    grant_role,
    move_unit,
    remove_group_member,
    scope_queryset,
    sync_group,
    update_group_rule,
)
from tenant_plane.audit.models import ChangeLog
from tenant_plane.authz.models import Permission, Role, RoleAssignment, ScopeType
from tenant_plane.authz.rules import MAX_RULE_CLAUSES, MAX_RULE_DEPTH, compile_group_rule
from tenant_plane.org.models import Membership
from tenant_plane.org.services.units import create_unit
from tenant_plane.org.services.versions import bump_grants_version


def _make_role(tenant: Any, name: str, perms: Any, *, tenant_wide: bool = False) -> Role:
    role = Role.objects.create(tenant=tenant, name=name, tenant_wide=tenant_wide)
    role.permissions.add(*perms)
    role.max_delegable.add(*perms)
    return role


def _setup_group_world(tenants: Any, units: Any, users: Any) -> dict[str, Any]:
    tenant_a, tenant_b = tenants
    unit_a, unit_b = units
    user_a, user_b = users

    assign_perm, _ = Permission.objects.get_or_create(
        code="tenant_plane.assignment.create", defaults={"delegable": True, "sensitive": True}
    )
    group_manage_perm, _ = Permission.objects.get_or_create(
        code="tenant_plane.group.manage", defaults={"delegable": True, "sensitive": True}
    )
    sod_manage_perm, _ = Permission.objects.get_or_create(
        code="tenant_plane.sod.manage", defaults={"delegable": False, "sensitive": True}
    )
    read_perm, _ = Permission.objects.get_or_create(
        code="rg.doc.read", defaults={"delegable": True}
    )
    approve_perm, _ = Permission.objects.get_or_create(
        code="rg.doc.approve", defaults={"delegable": True}
    )

    with context(tenant_a):
        admin_m = Membership.objects.create(user=user_a, unit=unit_a, kind="admin")
        admin_role = _make_role(
            tenant_a,
            "GroupAdminA",
            (assign_perm, group_manage_perm, sod_manage_perm, read_perm, approve_perm),
            tenant_wide=True,
        )
        RoleAssignment.objects.create(
            membership=admin_m,
            role=admin_role,
            scope_type=ScopeType.TENANT,
        )
        reader_role = _make_role(tenant_a, "RgReader", (read_perm,), tenant_wide=True)
        approver_role = _make_role(tenant_a, "RgApprover", (approve_perm,), tenant_wide=True)
        bump_grants_version(tenant_a)

    return {
        "tenant_a": tenant_a,
        "tenant_b": tenant_b,
        "unit_a": unit_a,
        "unit_b": unit_b,
        "user_a": user_a,
        "user_b": user_b,
        "admin_m": admin_m,
        "read_perm": read_perm,
        "approve_perm": approve_perm,
        "reader_role": reader_role,
        "approver_role": approver_role,
    }


@pytest.mark.django_db
def test_rule_dsl_rejects_invalid_and_cross_tenant_rules(tenants, units):
    tenant_a, _ = tenants
    unit_a, unit_b = units

    # Unknown field & __ traversal injection
    with pytest.raises(GroupRuleError, match="Invalid rule field"):
        compile_group_rule(tenant_a.pk, {"field": "user__password", "op": "eq", "value": "x"})
    with pytest.raises(GroupRuleError, match="Unknown or disallowed"):
        compile_group_rule(tenant_a.pk, {"field": "nonexistent", "op": "eq", "value": "x"})

    # Cross-tenant unit_id and unit_subtree rejected. Under row-level security the other
    # tenant's unit is invisible, so it reports as unknown.
    rejected = "does not belong|Unknown unit id"
    with context(tenant_a), pytest.raises(GroupRuleError, match=rejected):
        compile_group_rule(tenant_a.pk, {"field": "unit_id", "op": "eq", "value": unit_b.pk})
    with context(tenant_a), pytest.raises(GroupRuleError, match=rejected):
        compile_group_rule(
            tenant_a.pk, {"field": "unit_subtree", "op": "in", "value": [unit_a.pk, unit_b.pk]}
        )

    # Unknown unit id rejected
    with pytest.raises(GroupRuleError, match="Unknown unit id"):
        compile_group_rule(tenant_a.pk, {"field": "unit_id", "op": "eq", "value": 99999999})

    # Invalid unit_attr key rejected
    with pytest.raises(GroupRuleError, match="Invalid unit_attr key"):
        compile_group_rule(
            tenant_a.pk, {"field": "unit_attr", "key": "a__b", "op": "eq", "value": "x"}
        )

    # Invalid is_sponsored operand
    with pytest.raises(GroupRuleError, match="is_sponsored"):
        compile_group_rule(tenant_a.pk, {"field": "is_sponsored", "op": "eq", "value": "yes"})

    # Excessive nesting depth rejected
    deep: dict[str, Any] = {"field": "kind", "op": "eq", "value": "staff"}
    for _ in range(MAX_RULE_DEPTH):
        deep = {"not": deep}
    with pytest.raises(GroupRuleError, match="maximum depth"):
        compile_group_rule(tenant_a.pk, deep)

    # Excessive clause count rejected
    wide = {
        "any": [{"field": "kind", "op": "eq", "value": f"k{i}"} for i in range(MAX_RULE_CLAUSES)]
    }
    with pytest.raises(GroupRuleError, match="maximum clause count"):
        compile_group_rule(tenant_a.pk, wide)

    # Extra keys on combinator rejected
    with pytest.raises(GroupRuleError, match="extra keys"):
        compile_group_rule(
            tenant_a.pk,
            {"all": [{"field": "kind", "op": "eq", "value": "a"}], "extra": True},
        )


@pytest.mark.django_db
def test_group_mode_rule_model_constraints(tenants, units, users):
    w = _setup_group_world(tenants, units, users)

    with context(w["tenant_a"]):
        with pytest.raises(ValidationError):
            Group.objects.create(
                name="ManualWithRule",
                mode=GroupMode.MANUAL,
                rule={"field": "kind", "op": "eq", "value": "staff"},
            )
        with pytest.raises(ValidationError):
            Group.objects.create(name="RuleWithoutRule", mode=GroupMode.RULE, rule=None)

        # DB constraint also enforces consistency when save() is bypassed
        with pytest.raises(IntegrityError), transaction.atomic():
            Group.objects.bulk_create(
                [Group(tenant=w["tenant_a"], name="BulkBad", mode=GroupMode.RULE, rule=None)]
            )


@pytest.mark.django_db
def test_rule_group_predicates_and_extra_fields(tenants, units, users, settings):
    w = _setup_group_world(tenants, units, users)
    dept_eng = create_unit(
        tenant=w["tenant_a"],
        kind="dept",
        name="Engineering",
        parent=w["unit_a"],
        attrs={"region": "emea"},
    )
    dept_team = create_unit(
        tenant=w["tenant_a"],
        kind="team",
        name="Platform",
        parent=dept_eng,
        attrs={"region": "apac"},
    )

    with context(w["tenant_a"]):
        m_staff = Membership.objects.create(
            user=w["user_b"], unit=dept_team, kind="staff", external_ref="EXT-1"
        )
        m_guest = Membership.objects.create(
            user=w["user_b"],
            unit=dept_eng,
            kind="guest",
            sponsor=m_staff,
            external_ref="EXT-2",
        )

    settings.TENANT_PLANE = {
        **getattr(settings, "TENANT_PLANE", {}),
        "RULE_GROUP_EXTRA_FIELDS": {"ext_ref": "external_ref"},
    }

    with context(w["tenant_a"], w["admin_m"]):
        g_subtree = create_group(
            current_context(),
            name="EngSubtreeStaff",
            mode=GroupMode.RULE,
            rule={
                "all": [
                    {"field": "unit_subtree", "op": "eq", "value": dept_eng.pk},
                    {"field": "kind", "op": "in", "value": ["staff"]},
                    {"not": {"field": "is_sponsored", "op": "eq", "value": True}},
                ]
            },
        )
        assert list(g_subtree.memberships.values_list("pk", flat=True)) == [m_staff.pk]

        g_attr = create_group(
            current_context(),
            name="ApacOrGuest",
            mode=GroupMode.RULE,
            rule={
                "any": [
                    {"field": "unit_attr", "key": "region", "op": "eq", "value": "apac"},
                    {"field": "unit_kind", "op": "eq", "value": "dept"},
                ]
            },
        )
        assert list(g_attr.memberships.values_list("pk", flat=True)) == [m_staff.pk]

        g_extra = create_group(
            current_context(),
            name="ExtRefMatch",
            mode=GroupMode.RULE,
            rule={
                "all": [
                    {"field": "ext_ref", "op": "eq", "value": "EXT-2"},
                    {"field": "is_sponsored", "op": "eq", "value": True},
                ]
            },
        )
        assert list(g_extra.memberships.values_list("pk", flat=True)) == [m_guest.pk]

        g_unit = create_group(
            current_context(),
            name="ExactUnit",
            mode=GroupMode.RULE,
            rule={"field": "unit_id", "op": "eq", "value": dept_eng.pk},
        )
        assert list(g_unit.memberships.values_list("pk", flat=True)) == []


@pytest.mark.django_db
def test_group_governance_and_manual_edit_restrictions(tenants, units, users):
    w = _setup_group_world(tenants, units, users)

    with context(w["tenant_a"]):
        staff_m = Membership.objects.create(user=w["user_b"], unit=w["unit_a"], kind="staff")

    # Actor without group.manage cannot create groups
    with (
        context(w["tenant_a"], staff_m),
        pytest.raises(GrantGovernanceError, match="group.manage"),
    ):
        create_group(current_context(), name="Denied")

    with context(w["tenant_a"], w["admin_m"]):
        manual = create_group(current_context(), name="Manual", mode=GroupMode.MANUAL)
        rule_g = create_group(
            current_context(),
            name="RuleG",
            mode=GroupMode.RULE,
            rule={"field": "kind", "op": "eq", "value": "staff"},
        )

        # Cannot set rule on manual group
        with pytest.raises(GroupRuleError, match="manual group"):
            update_group_rule(
                current_context(), manual, rule={"field": "kind", "op": "eq", "value": "staff"}
            )

        # Cannot manually add/remove members on rule-based group
        with pytest.raises(GrantGovernanceError, match="rule-based group"):
            add_group_member(current_context(), rule_g, staff_m)
        with pytest.raises(GrantGovernanceError, match="rule-based group"):
            remove_group_member(current_context(), rule_g, staff_m)

        # Manual add/remove works on manual group
        add_group_member(current_context(), manual, staff_m)
        assert manual.memberships.filter(pk=staff_m.pk).exists()
        remove_group_member(current_context(), manual, staff_m)
        assert not manual.memberships.filter(pk=staff_m.pk).exists()


@pytest.mark.django_db
def test_auto_sync_on_membership_save_and_move_unit(tenants, units, users):
    w = _setup_group_world(tenants, units, users)
    branch_in = create_unit(tenant=w["tenant_a"], kind="dept", name="In", parent=w["unit_a"])
    branch_out = create_unit(tenant=w["tenant_a"], kind="dept", name="Out", parent=w["unit_a"])
    moving_unit = create_unit(tenant=w["tenant_a"], kind="team", name="Team", parent=branch_out)

    with context(w["tenant_a"], w["admin_m"]):
        group = create_group(
            current_context(),
            name="InSubtree",
            mode=GroupMode.RULE,
            rule={"field": "unit_subtree", "op": "eq", "value": branch_in.pk},
        )
        grant_role(
            current_context(),
            role=w["reader_role"],
            scope_type=ScopeType.UNIT,
            unit=w["unit_a"],
            include_descendants=True,
            subject_group=group,
        )

    # Create membership outside branch_in -> not in group, denied
    with context(w["tenant_a"]):
        record = UnitRecord.objects.create(tenant=w["tenant_a"], unit=moving_unit, name="Doc1")
        m = cast(
            Membership, Membership.objects.create(user=w["user_b"], unit=moving_unit, kind="staff")
        )
        assert not group.memberships.filter(pk=m.pk).exists()
    res = ResourceRef(
        type="orgunit",
        id=str(moving_unit.pk),
        tenant_id=w["tenant_a"].pk,
        unit_id=moving_unit.pk,
        unit_path=str(moving_unit.path),
    )
    with context(w["tenant_a"], m):
        assert not check(current_context(), "rg.doc.read", resource=res).allowed

    # Move unit under branch_in -> auto-sync adds membership and grants access immediately
    move_unit(moving_unit, new_parent=branch_in)
    with as_owner():
        moving_unit.refresh_from_db()
    with context(w["tenant_a"]):
        assert group.memberships.filter(pk=m.pk).exists()
    res_moved = ResourceRef(
        type="orgunit",
        id=str(moving_unit.pk),
        tenant_id=w["tenant_a"].pk,
        unit_id=moving_unit.pk,
        unit_path=str(moving_unit.path),
    )
    with context(w["tenant_a"], m):
        assert check(current_context(), "rg.doc.read", resource=res_moved).allowed
        assert list(
            scope_queryset(
                current_context(), "rg.doc.read", UnitRecord.objects.filter(pk=record.pk)
            )
        ) == [record]

    # Move unit back out -> auto-sync removes membership and revokes access immediately
    move_unit(moving_unit, new_parent=branch_out)
    with context(w["tenant_a"]):
        assert not group.memberships.filter(pk=m.pk).exists()
    with context(w["tenant_a"], m):
        assert not check(current_context(), "rg.doc.read", resource=res_moved).allowed

    # Updating membership.unit into branch_in also auto-syncs
    with context(w["tenant_a"]):
        m.unit = branch_in
        m.save()
        assert group.memberships.filter(pk=m.pk).exists()


@pytest.mark.django_db
def test_rule_group_sod_skip_and_audit(tenants, units, users):
    w = _setup_group_world(tenants, units, users)

    with context(w["tenant_a"]):
        clean_m = Membership.objects.create(user=w["user_b"], unit=w["unit_a"], kind="analyst")
        conflict_m = Membership.objects.create(user=w["user_a"], unit=w["unit_a"], kind="analyst")

    with context(w["tenant_a"], w["admin_m"]):
        create_sod_rule(
            current_context(),
            permission_a="rg.doc.read",
            permission_b="rg.doc.approve",
            scope_mode=SoDScopeMode.MEMBERSHIP,
        )
        # conflict_m already holds approve directly
        grant_role(
            current_context(),
            role=w["approver_role"],
            scope_type=ScopeType.UNIT,
            unit=w["unit_a"],
            subject_membership=conflict_m,
        )

        # Manual group add blocked by SoD
        manual = create_group(current_context(), name="ManualReaders", mode=GroupMode.MANUAL)
        grant_role(
            current_context(),
            role=w["reader_role"],
            scope_type=ScopeType.UNIT,
            unit=w["unit_a"],
            subject_group=manual,
        )
        with pytest.raises(SeparationOfDutiesError):
            add_group_member(current_context(), manual, conflict_m)

        # Rule-based group skips conflicting member, adds clean member, and audits
        rule_g = create_group(
            current_context(),
            name="RuleReaders",
            mode=GroupMode.RULE,
            rule={"field": "kind", "op": "eq", "value": "never_matches"},
        )
        grant_role(
            current_context(),
            role=w["reader_role"],
            scope_type=ScopeType.UNIT,
            unit=w["unit_a"],
            subject_group=rule_g,
        )
        _, result = update_group_rule(
            current_context(),
            rule_g,
            rule={"field": "kind", "op": "eq", "value": "analyst"},
        )

    assert result.added == (clean_m.pk,)
    assert result.sod_skipped == (conflict_m.pk,)
    with context(w["tenant_a"]):
        assert list(rule_g.memberships.values_list("pk", flat=True)) == [clean_m.pk]

    assert ChangeLog.objects.filter(
        event_type="group.rule_updated",
        target_id=str(rule_g.pk),
    ).exists()
    sync_log = ChangeLog.objects.filter(
        event_type="group.synced",
        target_id=str(rule_g.pk),
    ).last()
    assert sync_log is not None
    assert sync_log.payload["sod_skipped_ids"] == [str(conflict_m.pk)]


@pytest.mark.django_db
def test_auto_sync_disabled_defers_until_explicit_sync(tenants, units, users, settings):
    w = _setup_group_world(tenants, units, users)
    settings.TENANT_PLANE = {
        **getattr(settings, "TENANT_PLANE", {}),
        "AUTO_SYNC_RULE_GROUPS": False,
    }

    with context(w["tenant_a"], w["admin_m"]):
        group = create_group(
            current_context(),
            name="DeferredStaff",
            mode=GroupMode.RULE,
            rule={"field": "kind", "op": "eq", "value": "staff"},
        )
        m = Membership.objects.create(user=w["user_b"], unit=w["unit_a"], kind="staff")

    # Auto-sync disabled -> not yet added
    with context(w["tenant_a"]):
        assert not group.memberships.filter(pk=m.pk).exists()

    # Dry-run reports without mutating
    dry = sync_group(group, dry_run=True)
    assert dry.added == (m.pk,)
    with context(w["tenant_a"]):
        assert not group.memberships.filter(pk=m.pk).exists()

    # Real sync applies change
    real = sync_group(group)
    assert real.added == (m.pk,)
    with context(w["tenant_a"]):
        assert group.memberships.filter(pk=m.pk).exists()


@pytest.mark.django_db
def test_sync_groups_command_tenant_filter_and_dry_run(tenants, units, users, settings):
    w = _setup_group_world(tenants, units, users)
    settings.TENANT_PLANE = {
        **getattr(settings, "TENANT_PLANE", {}),
        "AUTO_SYNC_RULE_GROUPS": False,
    }

    with context(w["tenant_a"], w["admin_m"]):
        group = create_group(
            current_context(),
            name="CmdStaff",
            mode=GroupMode.RULE,
            rule={"field": "kind", "op": "eq", "value": "staff"},
        )
        m = Membership.objects.create(user=w["user_b"], unit=w["unit_a"], kind="staff")

    with pytest.raises(CommandError, match="not found"):
        call_command("sync_groups", "--tenant", "missing-slug")

    out_dry = StringIO()
    call_command("sync_groups", "--tenant", w["tenant_a"].slug, "--dry-run", stdout=out_dry)
    assert "[dry-run]" in out_dry.getvalue()
    assert "+1 added" in out_dry.getvalue()
    with context(w["tenant_a"]):
        assert not group.memberships.filter(pk=m.pk).exists()

    out_real = StringIO()
    call_command("sync_groups", "--tenant", w["tenant_a"].slug, stdout=out_real)
    assert "+1 added" in out_real.getvalue()
    with context(w["tenant_a"]):
        assert group.memberships.filter(pk=m.pk).exists()


def test_sync_groups_command_respects_force_rls(app_role, tenants, units, users, settings):
    settings.TENANT_PLANE = {
        **getattr(settings, "TENANT_PLANE", {}),
        "AUTO_SYNC_RULE_GROUPS": False,
    }
    tenant_a, _ = tenants
    unit_a, _ = units
    _, user_b = users

    with context(tenant_a):
        group = cast(
            Group,
            Group.objects.create(
                tenant=tenant_a,
                name="RlsStaff",
                mode=GroupMode.RULE,
                rule={"field": "kind", "op": "eq", "value": "staff"},
            ),
        )
        m = Membership.objects.create(user=user_b, unit=unit_a, kind="staff")

    out = StringIO()
    with transaction.atomic():
        with connection.cursor() as cursor:
            cursor.execute(f"SET LOCAL ROLE {connection.ops.quote_name(app_role.name)}")
        call_command("sync_groups", "--tenant", tenant_a.slug, stdout=out)

    assert "+1 added" in out.getvalue()
    with context(tenant_a):
        assert group.memberships.filter(pk=m.pk).exists()
