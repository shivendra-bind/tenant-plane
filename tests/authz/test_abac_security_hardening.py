"""Regression tests for the 20 ABAC / field-permission security & correctness fixes."""

from __future__ import annotations

from datetime import UTC, date, datetime, timedelta
from types import SimpleNamespace
from typing import Any

import pytest
from django.db.backends.postgresql.psycopg_any import DateTimeTZRange
from django.utils import timezone
from tests.project.models import UnitRecord

from tenant_plane.api import (
    GrantGovernanceError,
    OrgUnit,
    Permission,
    PermissionSpec,
    PolicyBuilder,
    ResourceRef,
    Role,
    RoleAssignment,
    ScopeType,
    canonicalize_condition,
    check,
    context,
    current_context,
    grant_role,
    permitted_fields,
    pick_permitted_fields,
    prepare_create,
    prepare_update,
    registry,
    revoke_assignment,
    scope_queryset,
    validate_condition,
)
from tenant_plane.authz.cache import _cache_key, get_membership_grants
from tenant_plane.authz.conditions import (
    MAX_CONDITION_CLAUSES,
    MAX_CONDITION_DEPTH,
    ConditionError,
    evaluate_condition,
    resolve_env_attr,
)
from tenant_plane.authz.services.grants import ASSIGN_PERMISSION
from tenant_plane.org.models import Membership
from tenant_plane.org.services.versions import bump_grants_version


def _ensure_perm(code: str, *, delegable: bool = True) -> Permission:
    perm, _ = Permission.objects.get_or_create(code=code, defaults={"delegable": delegable})
    return perm


# ---------------------------------------------------------------------------
# Item 1: prepare_create strips id/pk to prevent overwriting another unit's row
# ---------------------------------------------------------------------------
@pytest.mark.django_db
def test_prepare_create_blocks_pk_overwrite(tenants, units, memberships):
    tenant_a, _ = tenants
    unit_a, _ = units
    membership_a, _ = memberships
    code = "hard1.unitrecord.create"
    registry.register(namespace="hard1", permissions=[PermissionSpec(code)])
    perm = _ensure_perm(code)
    role = Role.objects.create(tenant=tenant_a, name="hard1_creator")
    role.permissions.add(perm)

    with context(tenant_a):
        unit_a2 = OrgUnit.objects.create(tenant=tenant_a, name="Unit A2")
        RoleAssignment.objects.create(
            tenant=tenant_a,
            role=role,
            membership=membership_a,
            scope_type=ScopeType.UNIT,
            unit=unit_a,
        )
        bump_grants_version(tenant_a)
        victim: Any = UnitRecord.objects.create(tenant=tenant_a, unit=unit_a2, name="victim-in-a2")

    with context(tenant_a, membership_a):
        candidate: Any = prepare_create(
            current_context(),
            code,
            UnitRecord,
            {"id": victim.pk, "pk": victim.pk, "name": "attacker", "unit": unit_a},
        )
        assert candidate.pk is None
        candidate.save()

    with context(tenant_a):
        victim.refresh_from_db()
        assert victim.name == "victim-in-a2"
        assert victim.unit_id == unit_a2.pk


# ---------------------------------------------------------------------------
# Item 3: Date/datetime deny rules fire in check() when comparing ISO strings
# ---------------------------------------------------------------------------
@pytest.mark.django_db
def test_date_and_datetime_conditions_coerce_iso_strings_in_check(tenants, memberships):
    tenant_a, _ = tenants
    membership_a, _ = memberships
    now = datetime(2026, 6, 15, 12, 0, tzinfo=UTC)

    with context(tenant_a, membership_a):
        ctx = current_context()
        assert ctx is not None
        # DateField comparison with ISO string
        ref_date = ResourceRef(
            type="doc",
            id="d1",
            tenant_id=tenant_a.pk,
            obj={"locked_on": date(2026, 1, 10)},
        )
        assert (
            evaluate_condition(
                {"locked_on": {"$lt": "2026-02-01"}}, ctx=ctx, resource=ref_date, now=now
            )
            is True
        )
        assert (
            evaluate_condition({"locked_on": "2026-01-10"}, ctx=ctx, resource=ref_date, now=now)
            is True
        )
        assert (
            evaluate_condition(
                {"locked_on": {"$gt": "2026-02-01"}}, ctx=ctx, resource=ref_date, now=now
            )
            is False
        )
        # DateTimeField comparison with ISO string
        ref_dt = ResourceRef(
            type="doc",
            id="d2",
            tenant_id=tenant_a.pk,
            obj={"created_at": datetime(2026, 1, 10, 9, 0, tzinfo=UTC)},
        )
        assert (
            evaluate_condition(
                {"created_at": {"$lt": "2026-02-01T00:00:00Z"}},
                ctx=ctx,
                resource=ref_dt,
                now=now,
            )
            is True
        )
        assert (
            evaluate_condition(
                {"created_at": "2026-01-10T09:00:00+00:00"},
                ctx=ctx,
                resource=ref_dt,
                now=now,
            )
            is True
        )


# ---------------------------------------------------------------------------
# Item 4: Missing $ref never matches NULL columns (literal None still does)
# ---------------------------------------------------------------------------
@pytest.mark.django_db
def test_missing_ref_does_not_match_null_columns(tenants, units, memberships):
    tenant_a, _ = tenants
    unit_a, _ = units
    membership_a, _ = memberships
    code = "hard4.orgunit.read"
    registry.register(namespace="hard4", permissions=[PermissionSpec(code)])
    perm = _ensure_perm(code)
    role_ref = Role.objects.create(tenant=tenant_a, name="hard4_ref", tenant_wide=True)
    role_ref.permissions.add(perm)

    with context(tenant_a):
        unit_a.attrs = {}
        unit_a.save(update_fields=["attrs"])
        child_unit = OrgUnit.objects.create(tenant=tenant_a, name="Child", parent=unit_a)
        RoleAssignment.objects.create(
            tenant=tenant_a,
            role=role_ref,
            membership=membership_a,
            scope_type=ScopeType.TENANT,
            conditions={"parent_id": {"$ref": "subject.unit_attr.region"}},
        )
        bump_grants_version(tenant_a)

    with context(tenant_a, membership_a):
        assert check(current_context(), code, unit_a).allowed is False
        assert check(current_context(), code, child_unit).allowed is False
        assert list(scope_queryset(current_context(), code, OrgUnit.objects.all())) == []

    # Literal None MUST still match NULL rows in both check() and scope_queryset()
    with context(tenant_a):
        RoleAssignment.objects.filter(tenant=tenant_a, role=role_ref).update(
            conditions={"parent_id": None}
        )
        bump_grants_version(tenant_a)

    with context(tenant_a, membership_a):
        assert check(current_context(), code, unit_a).allowed is True
        assert check(current_context(), code, child_unit).allowed is False
        assert list(scope_queryset(current_context(), code, OrgUnit.objects.all())) == [unit_a]


# ---------------------------------------------------------------------------
# Item 5 & 17: FK name/attname aliases (unit <-> unit_id) in deny and allow
# ---------------------------------------------------------------------------
@pytest.mark.django_db
def test_fk_field_alias_deny_and_allow(tenants, units, memberships):
    tenant_a, _ = tenants
    unit_a, _ = units
    membership_a, _ = memberships
    code = "hard5.unitrecord.update"
    registry.register(namespace="hard5", permissions=[PermissionSpec(code)])
    perm = _ensure_perm(code)

    # Deny "unit" must also deny "unit_id"
    deny_rules = PolicyBuilder().allow(code).deny(code, fields=("unit",)).rules
    role_deny = Role.objects.create(
        tenant=tenant_a,
        name="hard5_deny_unit",
        tenant_wide=True,
        policy_rules=[r.to_dict() for r in deny_rules],
    )
    role_deny.permissions.add(perm)

    with context(tenant_a):
        unit_a2 = OrgUnit.objects.create(tenant=tenant_a, name="Unit A2")
        ra_deny = RoleAssignment.objects.create(
            tenant=tenant_a,
            role=role_deny,
            membership=membership_a,
            scope_type=ScopeType.TENANT,
        )
        bump_grants_version(tenant_a)
        rec = UnitRecord.objects.create(tenant=tenant_a, unit=unit_a, name="r1")

    with context(tenant_a, membership_a):
        assert check(current_context(), code, rec, field="unit").allowed is False
        assert check(current_context(), code, rec, field="unit_id").allowed is False
        allowed = permitted_fields(current_context(), code, rec)
        assert allowed is not None
        assert "unit" not in allowed
        assert "unit_id" not in allowed
        picked = pick_permitted_fields(
            current_context(), code, {"name": "ok", "unit_id": unit_a2.pk}, resource=rec
        )
        assert picked == {"name": "ok"}

    # Item 17: Allowlist naming "unit_id" must preserve unit moves in prepare_update()
    allow_rules = PolicyBuilder().allow(code, fields=("name", "unit_id")).rules
    role_allow = Role.objects.create(
        tenant=tenant_a,
        name="hard5_allow_unit_id",
        tenant_wide=True,
        policy_rules=[r.to_dict() for r in allow_rules],
    )
    role_allow.permissions.add(perm)

    with context(tenant_a):
        ra_deny.delete()
        RoleAssignment.objects.create(
            tenant=tenant_a,
            role=role_allow,
            membership=membership_a,
            scope_type=ScopeType.TENANT,
        )
        bump_grants_version(tenant_a)

    with context(tenant_a, membership_a):
        updates = prepare_update(current_context(), code, rec, {"unit_id": unit_a2.pk, "name": "m"})
        assert updates["unit"] == unit_a2
        assert updates["name"] == "m"


# ---------------------------------------------------------------------------
# Item 7: grant_role enforces predicates (global conditions, revoke and invite are in
# test_abac_invariants.py)
# ---------------------------------------------------------------------------
@pytest.mark.django_db
def test_grant_role_enforces_registered_predicate(tenants, units, memberships, users):
    tenant_a, _ = tenants
    unit_a, _ = units
    membership_a, _ = memberships
    perm_code = "hard7.doc.read"
    assign_perm = _ensure_perm(ASSIGN_PERMISSION)
    target_perm = _ensure_perm(perm_code, delegable=True)

    allow_flag = {"ok": False}
    registry.register(
        namespace="hard7",
        permissions=[PermissionSpec(perm_code)],
        predicates={perm_code: lambda ctx, res: allow_flag["ok"]},
    )

    granter_role = Role.objects.create(tenant=tenant_a, name="hard7_granter", tenant_wide=True)
    granter_role.permissions.add(assign_perm, target_perm)
    granter_role.max_delegable.add(target_perm)

    target_role = Role.objects.create(tenant=tenant_a, name="hard7_target", tenant_wide=True)
    target_role.permissions.add(target_perm)
    target_role.max_delegable.add(target_perm)

    with context(tenant_a):
        recipient = Membership.objects.create(tenant=tenant_a, user=users[1], unit=unit_a)
        RoleAssignment.objects.create(
            tenant=tenant_a,
            role=granter_role,
            membership=membership_a,
            scope_type=ScopeType.TENANT,
        )
        bump_grants_version(tenant_a)

    with context(tenant_a, membership_a):
        with pytest.raises(GrantGovernanceError):
            grant_role(
                current_context(),
                role=target_role,
                scope_type=ScopeType.UNIT,
                subject_membership=recipient,
                unit=unit_a,
            )

        allow_flag["ok"] = True
        assignment = grant_role(
            current_context(),
            role=target_role,
            scope_type=ScopeType.UNIT,
            subject_membership=recipient,
            unit=unit_a,
        )
        assert assignment.pk is not None

        revoke_perm = _ensure_perm("tenant_plane.assignment.revoke")
        granter_role.permissions.add(revoke_perm)
        bump_grants_version(tenant_a)
        revoked = revoke_assignment(current_context(), assignment=assignment)
        assert revoked.revoked_at is not None


# ---------------------------------------------------------------------------
# Item 8 & 14: PolicyBuilder subject.* delegation blocked; unrestricted allowed
# ---------------------------------------------------------------------------
@pytest.mark.django_db
def test_delegation_blocks_subject_ref_rules_and_allows_unrestricted_builder(
    tenants, units, memberships, users
):
    tenant_a, _ = tenants
    unit_a, _ = units
    membership_a, _ = memberships
    perm_code = "hard8.doc.edit"
    registry.register(namespace="hard8", permissions=[PermissionSpec(perm_code)])
    assign_perm = _ensure_perm(ASSIGN_PERMISSION)
    target_perm = _ensure_perm(perm_code, delegable=True)

    # Item 8: role with subject.* ref in policy_rules cannot be delegated
    subj_rules = (
        PolicyBuilder()
        .allow(perm_code, condition={"creator_id": {"$ref": "subject.membership_id"}})
        .rules
    )
    subj_role = Role.objects.create(
        tenant=tenant_a,
        name="hard8_subj_role",
        tenant_wide=True,
        policy_rules=[r.to_dict() for r in subj_rules],
    )
    subj_role.permissions.add(assign_perm, target_perm)
    subj_role.max_delegable.add(target_perm)

    with context(tenant_a):
        recipient = Membership.objects.create(tenant=tenant_a, user=users[1], unit=unit_a)
        RoleAssignment.objects.create(
            tenant=tenant_a,
            role=subj_role,
            membership=membership_a,
            scope_type=ScopeType.TENANT,
        )
        bump_grants_version(tenant_a)

    with context(tenant_a, membership_a), pytest.raises(GrantGovernanceError):
        grant_role(
            current_context(),
            role=subj_role,
            scope_type=ScopeType.UNIT,
            subject_membership=recipient,
            unit=unit_a,
        )

    # Item 14: unrestricted PolicyBuilder role can delegate plain & narrower roles
    unres_rules = PolicyBuilder().allow(perm_code).rules
    unres_role = Role.objects.create(
        tenant=tenant_a,
        name="hard14_unrestricted",
        tenant_wide=True,
        policy_rules=[r.to_dict() for r in unres_rules],
    )
    unres_role.permissions.add(assign_perm, target_perm)
    unres_role.max_delegable.add(target_perm)

    plain_role = Role.objects.create(tenant=tenant_a, name="hard14_plain", tenant_wide=True)
    plain_role.permissions.add(target_perm)
    plain_role.max_delegable.add(target_perm)

    with context(tenant_a):
        RoleAssignment.objects.filter(tenant=tenant_a, membership=membership_a).delete()
        RoleAssignment.objects.create(
            tenant=tenant_a,
            role=unres_role,
            membership=membership_a,
            scope_type=ScopeType.TENANT,
        )
        bump_grants_version(tenant_a)

    with context(tenant_a, membership_a):
        a1 = grant_role(
            current_context(),
            role=plain_role,
            scope_type=ScopeType.UNIT,
            subject_membership=recipient,
            unit=unit_a,
        )
        assert a1.pk is not None


# ---------------------------------------------------------------------------
# Related to item 9: authority_upper_bound ignores grants whose role cannot delegate the permission
# (item 9 itself, restricted assign/invite grants, is in test_abac_invariants.py)
# ---------------------------------------------------------------------------
@pytest.mark.django_db
def test_authority_upper_bound_ignores_non_delegable_open_ended_grant(
    tenants, units, memberships, users
):
    tenant_a, _ = tenants
    unit_a, _ = units
    membership_a, _ = memberships
    perm_code = "hard9.doc.read"
    registry.register(namespace="hard9", permissions=[PermissionSpec(perm_code)])
    assign_perm = _ensure_perm(ASSIGN_PERMISSION)
    target_perm = _ensure_perm(perm_code, delegable=True)

    now = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
    delegable_end = now + timedelta(days=5)

    non_delegable_role = Role.objects.create(
        tenant=tenant_a, name="hard9_non_del", tenant_wide=True
    )
    non_delegable_role.permissions.add(assign_perm, target_perm)
    # max_delegable intentionally omits target_perm!

    delegable_role = Role.objects.create(tenant=tenant_a, name="hard9_del", tenant_wide=True)
    delegable_role.permissions.add(target_perm)
    delegable_role.max_delegable.add(target_perm)

    with context(tenant_a):
        recipient = Membership.objects.create(tenant=tenant_a, user=users[1], unit=unit_a)
        RoleAssignment.objects.create(
            tenant=tenant_a,
            role=non_delegable_role,
            membership=membership_a,
            scope_type=ScopeType.TENANT,
            valid=DateTimeTZRange(now - timedelta(days=1), None),
        )
        RoleAssignment.objects.create(
            tenant=tenant_a,
            role=delegable_role,
            membership=membership_a,
            scope_type=ScopeType.TENANT,
            valid=DateTimeTZRange(now - timedelta(days=1), delegable_end),
        )
        bump_grants_version(tenant_a)

    with context(tenant_a, membership_a):
        assignment = grant_role(
            current_context(),
            role=delegable_role,
            scope_type=ScopeType.UNIT,
            subject_membership=recipient,
            unit=unit_a,
            valid=DateTimeTZRange(now, now + timedelta(days=30)),
            clock=lambda: now,
        )
        assert assignment.valid.upper == delegable_end


# ---------------------------------------------------------------------------
# Item 10 & 11: Cache schema version & fail-closed on corrupt DB conditions
# ---------------------------------------------------------------------------
@pytest.mark.django_db
def test_cache_key_is_versioned_and_corrupt_conditions_skip_grant(
    tenants, units, memberships, caplog
):
    tenant_a, _ = tenants
    unit_a, _ = units
    membership_a, _ = memberships

    assert _cache_key(tenant_a.pk, 3, membership_a.pk).startswith("tenant_plane:grants:v2:")

    perm = _ensure_perm("hard10.doc.read")
    role = Role.objects.create(tenant=tenant_a, name="hard10_role", tenant_wide=True)
    role.permissions.add(perm)

    with context(tenant_a):
        # Use .update() or bypass clean to persist an invalid condition like legacy/corrupt data
        bad = RoleAssignment.objects.create(
            tenant=tenant_a,
            role=role,
            membership=membership_a,
            scope_type=ScopeType.TENANT,
        )
        RoleAssignment.objects.filter(pk=bad.pk).update(conditions={"bad__join": "x"})
        good = RoleAssignment.objects.create(
            tenant=tenant_a,
            role=role,
            membership=membership_a,
            scope_type=ScopeType.UNIT,
            unit=unit_a,
        )
        bump_grants_version(tenant_a)

        with caplog.at_level("WARNING"):
            grants = get_membership_grants(tenant_a, membership_a)
    grant_ids = {g.assignment_id for g in grants}
    assert bad.pk not in grant_ids
    assert good.pk in grant_ids
    assert "Skipping RoleAssignment" in caplog.text


# ---------------------------------------------------------------------------
# Item 12: Shorthand condition near depth/clause limits round-trips cleanly
# ---------------------------------------------------------------------------
def test_shorthand_condition_limits_round_trip():
    # At exact MAX_CONDITION_CLAUSES with multi-leaf shorthand: wrapper(1) + leaves(47) = 48
    at_limit = {f"f{i}": i for i in range(MAX_CONDITION_CLAUSES - 1)}
    canon = canonicalize_condition(at_limit)
    validate_condition(canon)  # MUST NOT raise on read-back!

    # One more leaf exceeds MAX_CONDITION_CLAUSES immediately on parse
    over_limit = {f"f{i}": i for i in range(MAX_CONDITION_CLAUSES)}
    with pytest.raises(ConditionError, match="maximum clause count"):
        validate_condition(over_limit)

    # Shorthand wrapped at depth MAX_CONDITION_DEPTH - 1 must reject multi-leaf at save time
    deep_multi: dict[str, Any] = {"a": 1, "b": 2}
    for _ in range(MAX_CONDITION_DEPTH - 1):
        deep_multi = {"not": deep_multi}
    with pytest.raises(ConditionError, match="maximum depth"):
        validate_condition(deep_multi)


# ---------------------------------------------------------------------------
# Item 13: prepare_create ignores unknown input keys when unrestricted
# ---------------------------------------------------------------------------
@pytest.mark.django_db
def test_prepare_create_ignores_unknown_keys(tenants, units, memberships):
    tenant_a, _ = tenants
    unit_a, _ = units
    membership_a, _ = memberships
    code = "hard13.unitrecord.create"
    registry.register(namespace="hard13", permissions=[PermissionSpec(code)])
    perm = _ensure_perm(code)
    role = Role.objects.create(tenant=tenant_a, name="hard13_role", tenant_wide=True)
    role.permissions.add(perm)

    with context(tenant_a):
        RoleAssignment.objects.create(
            tenant=tenant_a,
            role=role,
            membership=membership_a,
            scope_type=ScopeType.TENANT,
        )
        bump_grants_version(tenant_a)

    with context(tenant_a, membership_a):
        candidate: Any = prepare_create(
            current_context(),
            code,
            UnitRecord,
            {"name": "ok", "unit": unit_a, "totally_unknown_key": 123},
        )
        assert candidate.name == "ok"


# ---------------------------------------------------------------------------
# Item 18: Non-OrgUnit field named `unit` is NOT treated as an OrgUnit FK
# ---------------------------------------------------------------------------
@pytest.mark.django_db
def test_non_orgunit_unit_field_not_rejected(tenants, memberships):
    from django.db import models

    from tenant_plane.authz.services.enforcement import _has_org_unit_fk

    class MeasureItem(models.Model):
        unit = models.CharField(max_length=16)

        class Meta:
            app_label = "authz"

    assert _has_org_unit_fk(UnitRecord) is True
    assert _has_org_unit_fk(MeasureItem) is False

    tenant_a, _ = tenants
    membership_a, _ = memberships
    code = "hard18.measure.update"
    registry.register(namespace="hard18", permissions=[PermissionSpec(code)])
    perm = _ensure_perm(code)
    role = Role.objects.create(tenant=tenant_a, name="hard18_role", tenant_wide=True)
    role.permissions.add(perm)

    with context(tenant_a):
        RoleAssignment.objects.create(
            tenant=tenant_a,
            role=role,
            membership=membership_a,
            scope_type=ScopeType.TENANT,
        )
        bump_grants_version(tenant_a)

    obj = MeasureItem(id=1, unit="kg")
    with context(tenant_a, membership_a):
        updates = prepare_update(current_context(), code, obj, {"unit": "lb"})
        assert updates == {"unit": "lb"}


# ---------------------------------------------------------------------------
# Item 19: env.* time-based attributes respect Django's current timezone
# ---------------------------------------------------------------------------
def test_resolve_env_attr_uses_active_timezone():
    # 2026-12-31 23:30 UTC == 2027-01-01 05:00 Asia/Kolkata (Friday, hour=5)
    utc_dt = datetime(2026, 12, 31, 23, 30, tzinfo=UTC)
    fake_ctx: Any = SimpleNamespace(tenant=None, membership=None)
    with timezone.override("Asia/Kolkata"):
        assert resolve_env_attr(fake_ctx, utc_dt, "hour", env_extra={}) == 5
        assert resolve_env_attr(fake_ctx, utc_dt, "date_iso", env_extra={}) == "2027-01-01"
        assert resolve_env_attr(fake_ctx, utc_dt, "weekday", env_extra={}) == 4  # Friday


# ---------------------------------------------------------------------------
# Item 20: scope_queryset() agrees with check() on conditional field denies
# ---------------------------------------------------------------------------
@pytest.mark.django_db
def test_scope_queryset_excludes_rows_where_conditional_field_deny_empties_allowlist(
    tenants, units, memberships
):
    tenant_a, _ = tenants
    unit_a, _ = units
    membership_a, _ = memberships
    code = "hard20.unitrecord.read"
    registry.register(namespace="hard20", permissions=[PermissionSpec(code)])
    perm = _ensure_perm(code)
    rules = (
        PolicyBuilder()
        .allow(code, fields=("name",))
        .deny(code, condition={"name": "locked"}, fields=("name",))
        .rules
    )
    role = Role.objects.create(
        tenant=tenant_a,
        name="hard20_role",
        tenant_wide=True,
        policy_rules=[r.to_dict() for r in rules],
    )
    role.permissions.add(perm)

    with context(tenant_a):
        RoleAssignment.objects.create(
            tenant=tenant_a,
            role=role,
            membership=membership_a,
            scope_type=ScopeType.TENANT,
        )
        bump_grants_version(tenant_a)
        rec_open = UnitRecord.objects.create(tenant=tenant_a, unit=unit_a, name="open")
        rec_locked = UnitRecord.objects.create(tenant=tenant_a, unit=unit_a, name="locked")

    with context(tenant_a, membership_a):
        assert check(current_context(), code, rec_open).allowed is True
        assert check(current_context(), code, rec_locked).allowed is False
        rows = list(scope_queryset(current_context(), code, UnitRecord.objects.all()))
        assert rows == [rec_open]
