from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import pytest
from django.core.exceptions import ValidationError
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from tests.project.models import UnitRecord

from tenant_plane.api import (
    ConditionError,
    Permission,
    PermissionSpec,
    PolicyBuilder,
    ResourceRef,
    ResourceSpec,
    Role,
    RoleAssignment,
    ScopeType,
    canonicalize_condition,
    check,
    context,
    current_context,
    has_any_grant,
    registry,
    scope_queryset,
    validate_condition,
)
from tenant_plane.authz.backend import DefaultPolicyBackend
from tenant_plane.authz.conditions import (
    MAX_CONDITION_CLAUSES,
    MAX_CONDITION_DEPTH,
    evaluate_condition,
)
from tenant_plane.org.services.versions import bump_grants_version


def test_condition_validation_rejects_malformed_and_unsafe_inputs():
    # Relational traversal (__) is forbidden
    with pytest.raises(ConditionError, match="Invalid resource field"):
        validate_condition({"unit__tenant__slug": "acme"})
    with pytest.raises(ConditionError, match="Invalid resource field"):
        validate_condition({"field": "creator__password", "op": "eq", "value": "x"})

    # Unknown shorthand operator or empty operator map
    with pytest.raises(ConditionError, match="Unknown shorthand operator"):
        validate_condition({"status": {"$regex": ".*"}})
    with pytest.raises(ConditionError, match="Empty operator mapping"):
        validate_condition({"status": {}})
    with pytest.raises(ConditionError, match="Unexpected operator key"):
        validate_condition({"$eq": "draft"})

    # Bool rejected on ordering operators
    with pytest.raises(ConditionError, match="non-bool"):
        validate_condition({"amount": {"$gte": True}})

    # Bad $ref namespace or unknown subject key
    with pytest.raises(ConditionError, match=r"\$ref must start"):
        validate_condition({"owner_id": {"$ref": "resource.id"}})
    with pytest.raises(ConditionError, match="Unknown or disallowed subject"):
        validate_condition({"owner_id": {"$ref": "subject.password"}})

    # Extra keys on combinator
    with pytest.raises(ConditionError, match="cannot have extra keys"):
        validate_condition({"all": [{"status": "draft"}], "status": "published"})

    # Exceeding max depth
    nested: dict[str, Any] = {"status": "draft"}
    for _ in range(MAX_CONDITION_DEPTH):
        nested = {"not": nested}
    with pytest.raises(ConditionError, match="maximum depth"):
        validate_condition(nested)

    # Exceeding max clauses
    too_many = {"all": [{"status": f"s{i}"} for i in range(MAX_CONDITION_CLAUSES + 1)]}
    with pytest.raises(ConditionError, match="maximum clause count"):
        validate_condition(too_many)

    # Allowed resource fields allowlist
    with pytest.raises(ConditionError, match="not in allowed condition fields"):
        validate_condition({"secret": "x"}, allowed_resource_fields={"status"})


def test_canonicalize_condition_normalizes_shorthand_and_explicit():
    shorthand = {"is_locked": False, "status": "draft"}
    explicit = {
        "all": [
            {"field": "is_locked", "op": "eq", "value": False},
            {"field": "status", "op": "eq", "value": "draft"},
        ]
    }
    assert canonicalize_condition(shorthand) == canonicalize_condition(explicit)
    assert canonicalize_condition({}) == {}
    assert canonicalize_condition(None) == {}


@pytest.mark.django_db
def test_negation_fails_closed_when_resource_or_obj_missing(tenants, units, memberships):
    tenant_a, _ = tenants
    membership_a, _ = memberships
    now = datetime(2026, 12, 30, 12, 0, tzinfo=UTC)

    with context(tenant_a, membership_a):
        ctx = current_context()
        assert ctx is not None
        # Even under NOT, missing resource or resource without obj must fail closed!
        cond = {"not": {"status": "archived"}}
        assert evaluate_condition(cond, ctx=ctx, resource=None, now=now) is False
        bare_ref = ResourceRef(type="doc", id="1", tenant_id=tenant_a.pk, obj=None)
        assert evaluate_condition(cond, ctx=ctx, resource=bare_ref, now=now) is False
        # Concrete object with status="draft" passes
        ok_ref = ResourceRef(type="doc", id="1", tenant_id=tenant_a.pk, obj={"status": "draft"})
        assert evaluate_condition(cond, ctx=ctx, resource=ok_ref, now=now) is True
        # Concrete object with status="archived" fails
        bad_ref = ResourceRef(type="doc", id="1", tenant_id=tenant_a.pk, obj={"status": "archived"})
        assert evaluate_condition(cond, ctx=ctx, resource=bad_ref, now=now) is False


@pytest.mark.django_db
def test_subject_env_refs_and_custom_providers(tenants, units, memberships, settings):
    tenant_a, _ = tenants
    unit_a, _ = units
    membership_a, _ = memberships

    with context(tenant_a):
        unit_a.attrs = {"region": "eu"}
        unit_a.save(update_fields=["attrs"])

    settings.TENANT_PLANE = {
        "ABAC_ENV_PROVIDER": lambda ctx: {"is_ai_agent": True, "clearance": 3},
        "ABAC_SUBJECT_ATTRS": {"custom_tag": lambda ctx: "vip"},
    }

    weekday = datetime(2026, 12, 30, 10, 0, tzinfo=UTC)  # Wednesday
    weekend = datetime(2027, 1, 2, 10, 0, tzinfo=UTC)  # Saturday

    with context(tenant_a, membership_a):
        ctx = current_context()
        assert ctx is not None
        ref = ResourceRef(
            type="doc",
            id="1",
            tenant_id=tenant_a.pk,
            obj={
                "owner_id": membership_a.pk,
                "region": "eu",
                "tags": ["vip", "internal"],
                "min_clearance": 2,
                "nullable_col": None,
            },
        )
        cond = {
            "owner_id": {"$ref": "subject.membership_id"},
            "region": {"$ref": "subject.unit_attr.region"},
            "tags": {"$contains": {"$ref": "subject.custom_tag"}},
            "min_clearance": {"$lte": {"$ref": "env.clearance"}},
            "nullable_col": {"$isnull": True},
            "env.is_weekend": False,
            "env.is_ai_agent": True,
        }
        assert evaluate_condition(cond, ctx=ctx, resource=ref, now=weekday) is True
        assert evaluate_condition(cond, ctx=ctx, resource=ref, now=weekend) is False


@pytest.mark.django_db
def test_role_assignment_conditions_and_backtracking(tenants, units, memberships):
    tenant_a, _ = tenants
    unit_a, _ = units
    membership_a, _ = memberships

    perm, _ = Permission.objects.get_or_create(code="abac.unitrecord.read")
    with context(tenant_a, membership_a):
        r_alpha = UnitRecord.objects.create(unit=unit_a, name="alpha")
        r_beta = UnitRecord.objects.create(unit=unit_a, name="beta")
        r_gamma = UnitRecord.objects.create(unit=unit_a, name="gamma")

        role = Role.objects.create(tenant=tenant_a, name="Conditional Reader")
        role.permissions.add(perm)

        # Two separate conditional grants on the same unit: must backtrack across grants!
        RoleAssignment.objects.create(
            membership=membership_a,
            role=role,
            scope_type=ScopeType.UNIT,
            unit=unit_a,
            conditions={"name": "alpha"},
        )
        RoleAssignment.objects.create(
            membership=membership_a,
            role=role,
            scope_type=ScopeType.UNIT,
            unit=unit_a,
            conditions={"name": "beta"},
        )
        bump_grants_version(tenant_a)

        ctx = current_context()
        assert check(ctx, "abac.unitrecord.read", r_alpha).allowed is True
        assert check(ctx, "abac.unitrecord.read", r_beta).allowed is True
        denied = check(ctx, "abac.unitrecord.read", r_gamma)
        assert denied.allowed is False
        assert denied.reason == "condition_denied"

        qs_ids = set(
            scope_queryset(ctx, "abac.unitrecord.read", UnitRecord.objects.all()).values_list(
                "pk", flat=True
            )
        )
        assert qs_ids == {r_alpha.pk, r_beta.pk}
        assert has_any_grant(ctx, "abac.unitrecord.read") is True


@pytest.mark.django_db
def test_role_assignment_clean_validates_conditions_and_allowed_fields(tenants, units, memberships):
    tenant_a, _ = tenants
    unit_a, _ = units
    membership_a, _ = memberships
    with context(tenant_a):
        role = Role.objects.create(tenant=tenant_a, name="BadCondRole")
        ra = RoleAssignment(
            tenant=tenant_a,
            membership=membership_a,
            role=role,
            scope_type=ScopeType.UNIT,
            unit=unit_a,
            conditions={"unit__name": "bad"},
        )
        with pytest.raises(ValidationError) as exc_info:
            ra.clean()
        assert "conditions" in exc_info.value.message_dict

        ra2 = RoleAssignment(
            tenant=tenant_a,
            membership=membership_a,
            role=role,
            scope_type=ScopeType.UNIT,
            unit=unit_a,
            allowed_fields=[],
        )
        with pytest.raises(ValidationError) as exc_info2:
            ra2.clean()
        assert "allowed_fields" in exc_info2.value.message_dict


@pytest.mark.django_db
def test_env_condition_folds_out_of_sql_and_denies_has_any_grant(tenants, units, memberships):
    tenant_a, _ = tenants
    unit_a, _ = units
    membership_a, _ = memberships

    ns = "abac_env_fold"
    code = f"{ns}.unitrecord.write"
    tmpl = (
        PolicyBuilder()
        .allow(code, condition={"env.is_weekend": False, "name": {"$ne": "locked"}})
        .build_role_template(name=f"{ns}.editor")
    )
    registry.register(
        namespace=ns,
        permissions=[PermissionSpec(code=code)],
        resources=[ResourceSpec(resource_type="unitrecord", condition_fields=("name",))],
        role_templates={f"{ns}.editor": tmpl},
    )
    try:
        perm, _ = Permission.objects.get_or_create(code=code)
        with context(tenant_a, membership_a):
            rec_ok = UnitRecord.objects.create(unit=unit_a, name="open")
            rec_locked = UnitRecord.objects.create(unit=unit_a, name="locked")
            role = Role.objects.create(
                tenant=None,
                name=f"{ns}.editor",
                policy_rules=[r.to_dict() for r in tmpl.rules],
            )
            role.permissions.add(perm)
            RoleAssignment.objects.create(
                membership=membership_a, role=role, scope_type=ScopeType.UNIT, unit=unit_a
            )
            bump_grants_version(tenant_a)
            ctx = current_context()

            weekday_backend = DefaultPolicyBackend(
                clock=lambda: datetime(2026, 12, 30, 12, 0, tzinfo=UTC)
            )
            weekend_backend = DefaultPolicyBackend(
                clock=lambda: datetime(2027, 1, 2, 12, 0, tzinfo=UTC)
            )

            assert weekday_backend.has_any_grant(ctx, code) is True
            assert weekend_backend.has_any_grant(ctx, code) is False

            assert list(
                weekday_backend.scope_queryset(ctx, code, UnitRecord.objects.all()).values_list(
                    "pk", flat=True
                )
            ) == [rec_ok.pk]
            assert weekend_backend.scope_queryset(ctx, code, UnitRecord.objects.all()).count() == 0
            assert weekday_backend.check(ctx, code, rec_locked).allowed is False
    finally:
        registry.unregister(ns)


@settings(
    max_examples=25,
    deadline=None,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
)
@given(
    # Random set of ABAC conditions (including nullable `parent_id` on OrgUnit via UnitRecord or name ops)
    use_deny=st.booleans(),
    allow_names=st.lists(st.sampled_from(["a", "b", "c", "d"]), min_size=1, max_size=3),
    deny_name=st.sampled_from(["a", "b", "c", "d"]),
    negate_assign=st.booleans(),
    assign_target=st.sampled_from(["a", "b", "c", "d"]),
)
@pytest.mark.django_db
def test_abac_scope_queryset_matches_per_row_check_property(
    tenants,
    units,
    memberships,
    use_deny: bool,
    allow_names: list[str],
    deny_name: str,
    negate_assign: bool,
    assign_target: str,
):
    tenant_a, _ = tenants
    unit_a, _ = units
    membership_a, _ = memberships
    perm, _ = Permission.objects.get_or_create(code="propabac.unitrecord.read")

    with context(tenant_a, membership_a):
        RoleAssignment.objects.all().delete()
        UnitRecord.objects.all().delete()

        records = [UnitRecord.objects.create(unit=unit_a, name=n) for n in ("a", "b", "c", "d")]

        builder = PolicyBuilder().allow(
            "propabac.unitrecord.read",
            condition={"name": {"$in": allow_names}},
        )
        if use_deny:
            builder.deny("propabac.unitrecord.read", condition={"name": deny_name})

        role, _ = Role.objects.update_or_create(
            tenant=tenant_a,
            name="PropABACRole",
            defaults={"policy_rules": [r.to_dict() for r in builder.rules]},
        )
        role.permissions.set([perm])

        assign_cond: dict[str, Any] = (
            {"not": {"name": assign_target}} if negate_assign else {"name": {"$ne": assign_target}}
        )
        RoleAssignment.objects.create(
            membership=membership_a,
            role=role,
            scope_type=ScopeType.UNIT,
            unit=unit_a,
            conditions=assign_cond,
        )
        bump_grants_version(tenant_a)

        ctx = current_context()
        qs_ids = set(
            scope_queryset(ctx, "propabac.unitrecord.read", UnitRecord.objects.all()).values_list(
                "pk", flat=True
            )
        )
        checked_ids = {r.pk for r in records if check(ctx, "propabac.unitrecord.read", r).allowed}
        assert qs_ids == checked_ids


@pytest.mark.django_db
def test_condition_operators_sql_and_python_parity_on_nullable_and_ordering(
    tenants, units, memberships
):
    from tenant_plane.authz.conditions import ConstBool, compile_condition_to_q
    from tenant_plane.org.models import OrgUnit

    tenant_a, _ = tenants
    unit_a, _ = units
    membership_a, _ = memberships
    now = datetime(2026, 12, 30, 14, 0, tzinfo=UTC)

    with context(tenant_a, membership_a):
        child = OrgUnit.objects.create(parent=unit_a, kind="dept", name="Dept B")
        ctx = current_context()
        assert ctx is not None

        cases: list[dict[str, Any]] = [
            {"parent_id": None},
            {"parent_id": {"$ne": None}},
            {"parent_id": {"$ne": unit_a.pk}},
            {"parent_id": {"$in": [None, unit_a.pk]}},
            {"parent_id": {"$nin": [None]}},
            {"parent_id": {"$nin": [unit_a.pk]}},
            {"parent_id": {"$isnull": True}},
            {"not": {"parent_id": {"$isnull": True}}},
            {"name": {"$gt": "A", "$lte": "Z"}},
            {"not": {"name": {"$lt": "D"}}},
            {"name": {"$in": []}},
            {"name": {"$nin": []}},
            {"any": [{"name": "Dept B"}, {"parent_id": None}]},
            {"subject.kind": membership_a.kind, "env.hour": 14, "env.weekday": 2},
            {"nonexistent_col": "x"},
        ]
        all_units = list(OrgUnit.objects.all())
        for cond in cases:
            compiled = compile_condition_to_q(cond, ctx=ctx, now=now, model=OrgUnit)
            if isinstance(compiled, ConstBool):
                sql_ids = {u.pk for u in all_units} if compiled.value else set()
            else:
                sql_ids = set(OrgUnit.objects.filter(compiled).values_list("pk", flat=True))
            py_ids = {
                u.pk
                for u in all_units
                if evaluate_condition(cond, ctx=ctx, resource=ResourceRef.from_object(u), now=now)
            }
            assert sql_ids == py_ids, f"Mismatch for condition {cond!r}: {sql_ids} != {py_ids}"
        assert child.pk in {u.pk for u in all_units}


@pytest.mark.django_db
def test_security_regressions_underscore_contains_and_deny_without_obj(tenants, units, memberships):
    from tenant_plane.authz.conditions import ConstBool, compile_condition_to_q

    tenant_a, _ = tenants
    unit_a, _ = units
    membership_a, _ = memberships
    now = datetime(2026, 12, 30, 14, 0, tzinfo=UTC)

    # Leading-underscore resource field is rejected
    with pytest.raises(ConditionError, match="Invalid resource field"):
        validate_condition({"_state": "x"})

    # ConstBool(False) cannot serialize to {}
    with pytest.raises(ConditionError, match="constant-False"):
        canonicalize_condition(ConstBool(False))

    code = "sec.unitrecord.update"
    perm, _ = Permission.objects.get_or_create(code=code)
    builder = PolicyBuilder().allow(code).deny(code, condition={"name": "locked"})

    with context(tenant_a, membership_a):
        ctx = current_context()
        assert ctx is not None
        UnitRecord.objects.create(unit=unit_a, name="abc")
        # `contains` on CharField must fold to ConstBool(False), matching Python _eval_op
        compiled = compile_condition_to_q(
            {"name": {"$contains": "a"}}, ctx=ctx, now=now, model=UnitRecord
        )
        assert compiled == ConstBool(False)

        role = Role.objects.create(
            tenant=tenant_a,
            name="DenyNoObjRole",
            policy_rules=[r.to_dict() for r in builder.rules],
        )
        role.permissions.add(perm)
        RoleAssignment.objects.create(
            membership=membership_a, role=role, scope_type=ScopeType.UNIT, unit=unit_a
        )
        bump_grants_version(tenant_a)

        # ResourceRef without obj must trigger conditional deny rule (fail closed!)
        bare_ref = ResourceRef(
            type="unitrecord", id="1", tenant_id=tenant_a.pk, unit_id=unit_a.pk, obj=None
        )
        assert check(ctx, code, bare_ref).allowed is False

        # Unconditional row-level deny blocks has_any_grant()
        uncond_deny = PolicyBuilder().allow(code).deny(code)
        role.policy_rules = [r.to_dict() for r in uncond_deny.rules]
        role.save()
        assert has_any_grant(ctx, code) is False


@pytest.mark.django_db
def test_bool_vs_int_sql_and_python_parity(tenants, units, memberships):
    from tenant_plane.authz.conditions import ConstBool, compile_condition_to_q

    tenant_a, _ = tenants
    unit_a, _ = units
    membership_a, _ = memberships
    now = datetime(2026, 12, 30, 14, 0, tzinfo=UTC)

    with context(tenant_a, membership_a):
        ctx = current_context()
        assert ctx is not None
        rec = UnitRecord.objects.create(unit=unit_a, name="bool-int")
        rec_pk = rec.pk
        role = Role.objects.create(tenant=tenant_a, name="BoolIntRole")
        ra_true = RoleAssignment.objects.create(
            membership=membership_a,
            role=role,
            scope_type=ScopeType.UNIT,
            unit=unit_a,
            include_descendants=True,
        )
        ra_false = RoleAssignment.objects.create(
            membership=membership_a,
            role=role,
            scope_type=ScopeType.UNIT,
            unit=unit_a,
            include_descendants=False,
        )

        # 1. Bool operands against integer/PK column must match Python (no True -> 1 coercion)
        int_cases: list[dict[str, Any]] = [
            {"id": True},
            {"id": False},
            {"id": {"$ne": True}},
            {"id": {"$in": [True, False]}},
            {"id": {"$in": [True, rec_pk]}},
            {"id": {"$nin": [True]}},
            {"id": {"$nin": [True, rec_pk]}},
        ]
        all_recs = list(UnitRecord.objects.all())
        for cond in int_cases:
            compiled = compile_condition_to_q(cond, ctx=ctx, now=now, model=UnitRecord)
            if isinstance(compiled, ConstBool):
                sql_ids = {r.pk for r in all_recs} if compiled.value else set()
            else:
                sql_ids = set(UnitRecord.objects.filter(compiled).values_list("pk", flat=True))
            py_ids = {
                r.pk
                for r in all_recs
                if evaluate_condition(cond, ctx=ctx, resource=ResourceRef.from_object(r), now=now)
            }
            assert sql_ids == py_ids, f"UnitRecord mismatch for {cond!r}: {sql_ids} != {py_ids}"

        # 2. Integer operands against BooleanField must match Python (no 1 -> True coercion)
        bool_cases: list[dict[str, Any]] = [
            {"include_descendants": 1},
            {"include_descendants": 0},
            {"include_descendants": {"$ne": 1}},
            {"include_descendants": {"$in": [1, 0]}},
            {"include_descendants": {"$in": [1, True]}},
            {"include_descendants": {"$nin": [1]}},
            {"include_descendants": {"$nin": [1, True]}},
            {"include_descendants": {"$gte": 0}},
        ]
        all_ras = [ra_true, ra_false]
        for cond in bool_cases:
            compiled = compile_condition_to_q(cond, ctx=ctx, now=now, model=RoleAssignment)
            if isinstance(compiled, ConstBool):
                sql_ids = {r.pk for r in all_ras} if compiled.value else set()
            else:
                sql_ids = set(RoleAssignment.objects.filter(compiled).values_list("pk", flat=True))
            py_ids = {
                r.pk
                for r in all_ras
                if evaluate_condition(cond, ctx=ctx, resource=ResourceRef.from_object(r), now=now)
            }
            assert sql_ids == py_ids, f"RoleAssignment mismatch for {cond!r}: {sql_ids} != {py_ids}"
