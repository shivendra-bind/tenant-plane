from __future__ import annotations

from typing import Any

import pytest
from django.core.exceptions import PermissionDenied
from tests.project.models import UnitRecord

from tenant_plane.api import (
    AuthorizationError,
    ChangeLog,
    GrantGovernanceError,
    Permission,
    PermissionSpec,
    PolicyBuilder,
    ResourceSpec,
    Role,
    RoleAssignment,
    ScopeType,
    authorize,
    context,
    current_context,
    decision_made,
    grant_role,
    permissions_for,
    prepare_create,
    prepare_update,
    registry,
    sync_permissions,
)
from tenant_plane.org.models import Membership, OrgUnit
from tenant_plane.org.services.versions import bump_grants_version


@pytest.mark.django_db
def test_permissions_for_silent_probes_vs_audited_authorize(tenants, units, memberships):
    tenant_a, _ = tenants
    unit_a, _ = units
    membership_a, _ = memberships
    code = "ability.unitrecord.read"
    perm, _ = Permission.objects.get_or_create(code=code)

    with context(tenant_a, membership_a):
        rec = UnitRecord.objects.create(unit=unit_a, name="ok")
        role = Role.objects.create(tenant=tenant_a, name="AbilityReader")
        role.permissions.add(perm)
        RoleAssignment.objects.create(
            membership=membership_a, role=role, scope_type=ScopeType.UNIT, unit=unit_a
        )
        bump_grants_version(tenant_a)

        emitted: list[Any] = []
        receiver = lambda sender, decision, **kw: emitted.append(decision)
        decision_made.connect(receiver)
        try:
            perms = permissions_for()
            # Silent UI probes do NOT emit decision_made
            assert perms.can(code, rec) is True
            assert perms.can_any(code) is True
            assert perms.permitted_fields(code, rec) is None
            assert emitted == []

            # authorize() emits decision_made and returns Decision on allow
            dec = perms.authorize(code, rec)
            assert dec.allowed is True
            assert len(emitted) == 1

            # authorize() raises AuthorizationError (a PermissionDenied subclass) on deny
            with pytest.raises(AuthorizationError) as exc_info:
                authorize(current_context(), "ability.unitrecord.delete", rec)
            assert isinstance(exc_info.value, PermissionDenied)
            assert exc_info.value.decision is not None
            assert exc_info.value.decision.allowed is False
            assert len(emitted) == 2
        finally:
            decision_made.disconnect(receiver)


@pytest.mark.django_db
def test_prepare_create_and_prepare_update_strip_fields_and_block_unit_move(tenants, users):
    tenant_a, _ = tenants
    user_a, _ = users
    create_code = "svc.unitrecord.create"
    update_code = "svc.unitrecord.update"
    p_create, _ = Permission.objects.get_or_create(code=create_code)
    p_update, _ = Permission.objects.get_or_create(code=update_code)

    with context(tenant_a):
        unit_a = OrgUnit.objects.create(kind="team", name="Team A")
        unit_b = OrgUnit.objects.create(kind="team", name="Team B")
        mem = Membership.objects.create(user=user_a, unit=unit_a, kind="employee")

        builder = (
            PolicyBuilder()
            .allow(create_code, fields=("name",))
            .allow(update_code, fields=("name", "unit"))
        )
        role = Role.objects.create(
            tenant=tenant_a,
            name="TeamAWriter",
            policy_rules=[r.to_dict() for r in builder.rules],
        )
        role.permissions.add(p_create, p_update)
        RoleAssignment.objects.create(
            membership=mem, role=role, scope_type=ScopeType.UNIT, unit=unit_a
        )
        bump_grants_version(tenant_a)

    with context(tenant_a, mem):
        ctx = current_context()
        # prepare_create builds candidate in authorized unit_a
        candidate = prepare_create(
            ctx,
            create_code,
            UnitRecord,
            {"name": "Created", "unit": unit_b},  # 'unit' stripped since only 'name' permitted
            defaults={"unit": unit_a},
        )
        assert candidate.unit_id == unit_a.pk
        assert candidate.name == "Created"
        candidate.save()

        # prepare_create in unauthorized unit_b fails closed
        with pytest.raises(AuthorizationError):
            prepare_create(ctx, create_code, UnitRecord, {"name": "Bad"}, defaults={"unit": unit_b})

        # prepare_update on unit_a succeeds when staying in unit_a
        updates = prepare_update(ctx, update_code, candidate, {"name": "Renamed"})
        assert updates == {"name": "Renamed"}

        # prepare_update attempting to move record from unit_a -> unit_b is DENIED!
        with pytest.raises(AuthorizationError):
            prepare_update(ctx, update_code, candidate, {"name": "Moved", "unit": unit_b})


@pytest.mark.django_db
def test_governance_blocks_condition_and_field_escalation_and_audits_grants(tenants, units, users):
    tenant_a, _ = tenants
    unit_a, _ = units
    user_a, user_b = users

    assign_perm, _ = Permission.objects.get_or_create(code="tenant_plane.assignment.create")
    read_perm, _ = Permission.objects.get_or_create(
        code="govabac.unitrecord.read", defaults={"delegable": True}
    )

    with context(tenant_a):
        granter = Membership.objects.create(user=user_a, unit=unit_a, kind="manager")
        target = Membership.objects.create(user=user_b, unit=unit_a, kind="staff")

        target_role = Role.objects.create(tenant=tenant_a, name="TargetReader")
        target_role.permissions.add(read_perm)
        target_role.max_delegable.add(read_perm)

        assign_role = Role.objects.create(tenant=tenant_a, name="UnitAssigner")
        assign_role.permissions.add(assign_perm)
        RoleAssignment.objects.create(
            membership=granter,
            role=assign_role,
            scope_type=ScopeType.UNIT,
            unit=unit_a,
        )

        granter_role = Role.objects.create(tenant=tenant_a, name="CondManager")
        granter_role.permissions.add(read_perm)
        granter_role.max_delegable.add(read_perm)

        # Granter holds a CONDITIONAL and FIELD-RESTRICTED grant for read_perm
        RoleAssignment.objects.create(
            membership=granter,
            role=granter_role,
            scope_type=ScopeType.UNIT,
            unit=unit_a,
            conditions={"name": "public"},
            allowed_fields=["id", "name"],
        )
        bump_grants_version(tenant_a)

    with context(tenant_a, granter):
        ctx = current_context()
        # 1. Escalating by dropping conditions is rejected
        with pytest.raises(GrantGovernanceError, match="restrictions"):
            grant_role(
                ctx,
                subject_membership=target,
                role=target_role,
                scope_type=ScopeType.UNIT,
                unit=unit_a,
                allowed_fields=["id", "name"],
            )

        # 2. Escalating by widening allowed_fields (None or superset) is rejected
        with pytest.raises(GrantGovernanceError, match="restrictions"):
            grant_role(
                ctx,
                subject_membership=target,
                role=target_role,
                scope_type=ScopeType.UNIT,
                unit=unit_a,
                conditions={"name": "public"},
                allowed_fields=None,
            )
        with pytest.raises(GrantGovernanceError, match="restrictions"):
            grant_role(
                ctx,
                subject_membership=target,
                role=target_role,
                scope_type=ScopeType.UNIT,
                unit=unit_a,
                conditions={"name": "public"},
                allowed_fields=["id", "name", "unit_id"],
            )

        # 3. Same condition + subset of allowed_fields succeeds and is recorded in ChangeLog
        granted = grant_role(
            ctx,
            subject_membership=target,
            role=target_role,
            scope_type=ScopeType.UNIT,
            unit=unit_a,
            conditions={"name": "public"},
            allowed_fields=["name"],
        )
        assert granted.allowed_fields == ["name"]
        log = ChangeLog.objects.filter(
            event_type="assignment.granted", target_id=str(granted.pk)
        ).latest("created_at")
        assert log.payload["conditions"] == {"field": "name", "op": "eq", "value": "public"}
        assert log.payload["allowed_fields"] == ["name"]


@pytest.mark.django_db
def test_sync_permissions_persists_policy_builder_rules_and_delegation_perms():
    ns = "sync_abac_ns"
    code = f"{ns}.item.read"
    tmpl = (
        PolicyBuilder()
        .allow(code, condition={"status": "published"}, fields=("id", "title"))
        .build_role_template(name=f"{ns}.viewer")
    )
    registry.register(
        namespace=ns,
        permissions=[PermissionSpec(code=code)],
        resources=[
            ResourceSpec(
                resource_type="item",
                condition_fields=("status",),
                data_fields=("id", "title", "secret"),
            )
        ],
        role_templates={f"{ns}.viewer": tmpl},
    )
    try:
        sync_permissions()
        role = Role.objects.get(tenant=None, name=f"{ns}.viewer")
        assert len(role.policy_rules) == 1
        assert role.policy_rules[0]["fields"] == ["id", "title"]
        # Built-in delegation permissions are synced automatically
        for dep_code in (
            "tenant_plane.delegation.invite",
            "tenant_plane.delegation.release",
            "tenant_plane.delegation.revoke",
        ):
            assert Permission.objects.filter(code=dep_code).exists()
    finally:
        registry.unregister(ns)


@pytest.mark.django_db
def test_policy_builder_and_enforcement_edge_cases(tenants, units, memberships):
    from tenant_plane.api import ConditionError, PolicyRuleSpec

    tenant_a, _ = tenants
    unit_a, unit_b = units
    membership_a, _ = memberships

    # ResourceSpec and PolicyRuleSpec validation
    with pytest.raises(ValueError, match="Invalid resource_type"):
        ResourceSpec(resource_type="bad.type")
    with pytest.raises(ValueError, match="Invalid condition field"):
        ResourceSpec(resource_type="ok", condition_fields=("bad__join",))
    with pytest.raises(ConditionError, match="non-empty"):
        PolicyRuleSpec(permission="a.b.c", fields=())
    with pytest.raises(ConditionError, match="Unknown key"):
        PolicyRuleSpec.from_dict({"permission": "a.b.c", "bogus": 1})

    # prepare_create / prepare_update without context -> AuthorizationError
    with pytest.raises(AuthorizationError):
        prepare_create(None, "x.y.z", UnitRecord, {"name": "noctx"})
    with pytest.raises(AuthorizationError):
        prepare_update(None, "x.y.z", UnitRecord(name="noctx"), {"name": "x"})

    # prepare_create with cross-tenant unit -> AuthorizationError
    code = "edge.unitrecord.create"
    upd = "edge.unitrecord.update"
    p_c, _ = Permission.objects.get_or_create(code=code)
    p_u, _ = Permission.objects.get_or_create(code=upd)
    with context(tenant_a, membership_a):
        role = Role.objects.create(tenant=tenant_a, name="EdgeWriter")
        role.permissions.add(p_c, p_u)
        RoleAssignment.objects.create(
            membership=membership_a, role=role, scope_type=ScopeType.UNIT, unit=unit_a
        )
        bump_grants_version(tenant_a)
        ctx = current_context()

        with pytest.raises(AuthorizationError, match="active tenant"):
            prepare_create(ctx, code, UnitRecord, {"name": "x", "unit_id": unit_b.pk})
        with pytest.raises(AuthorizationError, match="Invalid target unit"):
            prepare_create(ctx, code, UnitRecord, {"name": "x", "unit": True})

        rec = prepare_create(ctx, code, UnitRecord, {"name": "ok", "unit_id": unit_a.pk})
        rec.save()
        # verify_final_state=True passes when state still valid
        updates = prepare_update(
            ctx, upd, rec, {"name": "ok2", "unit_id": unit_a.pk}, verify_final_state=True
        )
        assert updates["name"] == "ok2"
        # Empty update payload returns {}
        assert prepare_update(ctx, upd, rec, {}) == {}
        # PermissionSet helpers
        perms = permissions_for(ctx)
        assert perms.can(code, rec, audit=True) is True
        assert perms.pick_permitted_fields(upd, {"name": "a"}, resource=rec) == {"name": "a"}
        assert perms.scope_queryset(upd, UnitRecord.objects.all()).count() == 1


@pytest.mark.django_db
def test_dual_unit_key_conflict_no_in_place_mutation_and_subject_ref_escalation(tenants, users):
    from datetime import UTC, datetime, timedelta

    from django.db.backends.postgresql.psycopg_any import DateTimeTZRange

    from tenant_plane.api import invite

    tenant_a, _ = tenants
    user_a, user_b = users

    assign_perm, _ = Permission.objects.get_or_create(code="tenant_plane.assignment.create")
    invite_perm, _ = Permission.objects.get_or_create(code="tenant_plane.delegation.invite")
    upd_code = "sec2.unitrecord.update"
    p_upd, _ = Permission.objects.get_or_create(code=upd_code, defaults={"delegable": True})

    with context(tenant_a):
        unit_a: Any = OrgUnit.objects.create(kind="team", name="SecTeam A")
        unit_b: Any = OrgUnit.objects.create(kind="team", name="SecTeam B")
        mem_a = Membership.objects.create(user=user_a, unit=unit_a, kind="manager")
        mem_b = Membership.objects.create(user=user_b, unit=unit_a, kind="staff")
        rec: Any = UnitRecord.objects.create(unit=unit_a, name="orig")

        builder = PolicyBuilder().allow(upd_code, condition={"name": {"$ne": "frozen"}})
        role_with_rules = Role.objects.create(
            tenant=tenant_a,
            name="RuledWriter",
            policy_rules=[r.to_dict() for r in builder.rules],
        )
        role_with_rules.permissions.add(p_upd)
        role_with_rules.max_delegable.add(p_upd)

        now = datetime.now(tz=UTC)
        one_hour = DateTimeTZRange(now - timedelta(minutes=5), now + timedelta(hours=1))
        RoleAssignment.objects.create(
            membership=mem_a,
            role=role_with_rules,
            scope_type=ScopeType.UNIT,
            unit=unit_a,
            valid=one_hour,
        )
        inviter_meta = Role.objects.create(tenant=tenant_a, name="InviterMeta")
        inviter_meta.permissions.add(assign_perm, invite_perm)
        RoleAssignment.objects.create(
            membership=mem_a, role=inviter_meta, scope_type=ScopeType.UNIT, unit=unit_a
        )
        bump_grants_version(tenant_a)

    with context(tenant_a, mem_a):
        ctx = current_context()
        # Conflicting unit & unit_id is rejected and does NOT mutate rec.unit in place
        with pytest.raises(AuthorizationError, match="Conflicting"):
            prepare_update(ctx, upd_code, rec, {"unit": unit_a, "unit_id": unit_b.pk})
        assert rec.unit_id == unit_a.pk
        assert rec.unit.pk == unit_a.pk

        # Failed move to unit_b does NOT mutate rec.unit in memory
        with pytest.raises(AuthorizationError):
            prepare_update(ctx, upd_code, rec, {"unit": unit_b})
        assert rec.unit_id == unit_a.pk
        assert rec.unit.pk == unit_a.pk

        # Invitation validity for a role with policy_rules MUST be clamped to inviter's 1-hour grant!
        inv = invite(
            ctx,
            home_membership=mem_b,
            host_unit=unit_a,
            role=role_with_rules,
            scope_type=ScopeType.UNIT,
            valid=DateTimeTZRange(now, now + timedelta(days=30)),
        )
        assert inv.valid.upper == one_hour.upper

        # Subject-relative conditional grant cannot be delegated to another membership
        RoleAssignment.objects.filter(membership=mem_a, role=role_with_rules).delete()
        plain_role = Role.objects.create(tenant=tenant_a, name="PlainSubj")
        plain_role.permissions.add(p_upd)
        plain_role.max_delegable.add(p_upd)
        RoleAssignment.objects.create(
            membership=mem_a,
            role=plain_role,
            scope_type=ScopeType.UNIT,
            unit=unit_a,
            conditions={"name": {"$ref": "subject.kind"}},
        )
        bump_grants_version(tenant_a)
        with pytest.raises(GrantGovernanceError, match="restrictions"):
            grant_role(
                ctx,
                subject_membership=mem_b,
                role=plain_role,
                scope_type=ScopeType.UNIT,
                unit=unit_a,
                conditions={"name": {"$ref": "subject.kind"}},
            )
