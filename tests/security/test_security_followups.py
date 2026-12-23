"""Regression tests for the security review that followed issue #26."""

from __future__ import annotations

from datetime import timedelta
from typing import Any, cast

import pytest
from django.apps import apps
from django.contrib.auth import get_user_model
from django.contrib.auth.models import AnonymousUser
from django.core.management import call_command
from django.db import DatabaseError, IntegrityError, connection, transaction
from django.db.backends.postgresql.psycopg_any import DateTimeTZRange
from django.utils import timezone
from rest_framework.generics import ListCreateAPIView
from rest_framework.response import Response
from rest_framework.test import APIRequestFactory, force_authenticate
from rest_framework.views import APIView

from tenant_plane.api import (
    GrantGovernanceError,
    TenantMismatchError,
    add_group_member,
    check,
    context,
    create_group,
    create_unit,
    flush_audit_buffers,
    remove_group_member,
    update_group_rule,
)
from tenant_plane.audit.models import ChangeLog, DecisionLog
from tenant_plane.authz.models import Group, Permission, Role, RoleAssignment, ScopeType
from tenant_plane.authz.rules import _requires_sponsored
from tenant_plane.contrib.drf import TenantPlanePermission
from tenant_plane.contrib.drf.bearer import BearerAuthenticationMiddleware

SECRET = "secfollow.doc.secret"
MANAGE = "tenant_plane.group.manage"
ASSIGN = "tenant_plane.assignment.create"
REVOKE = "tenant_plane.assignment.revoke"


def _world() -> dict[str, Any]:
    tenant_model = apps.get_model("tenant_plane_tenancy", "Tenant")
    membership_model: Any = apps.get_model("tenant_plane_org", "Membership")
    users = get_user_model().objects
    a = tenant_model.objects.create(slug="follow-a", name="A")
    b = tenant_model.objects.create(slug="follow-b", name="B")
    root = create_unit(tenant=a, kind="root", name="root")
    child = create_unit(tenant=a, kind="dept", name="child", parent=root)
    other_root = create_unit(tenant=b, kind="root", name="other")
    with context(a):
        low = membership_model.objects.create(
            tenant=a, user=users.create(username="low"), unit=child
        )
    with context(b):
        other = membership_model.objects.create(
            tenant=b, user=users.create(username="other"), unit=other_root
        )
    return {"a": a, "b": b, "root": root, "child": child, "low": low, "other": other}


def _role(tenant: Any, name: str, *codes: str, tenant_wide: bool = False) -> Role:
    with context(tenant):
        role = Role.objects.create(tenant=tenant, name=name, tenant_wide=tenant_wide)
        perms = [Permission.objects.get_or_create(code=code)[0] for code in codes]
        role.permissions.add(*perms)
        role.max_delegable.add(*perms)
    return role


def _assign(tenant: Any, role: Role, **kwargs: Any) -> RoleAssignment:
    kwargs.setdefault("scope_type", ScopeType.TENANT)
    with context(tenant):
        return cast(RoleAssignment, RoleAssignment.objects.create(role=role, **kwargs))


def _admin_group(world: dict[str, Any]) -> Any:
    admin = _role(world["a"], "admin", SECRET, tenant_wide=True)
    with context(world["a"]):
        group = Group.objects.create(name="admins")
    _assign(world["a"], admin, group=group)
    return group


@pytest.mark.django_db
def test_group_manager_cannot_hand_out_more_than_they_hold() -> None:
    w = _world()
    group = _admin_group(w)
    manager = _role(w["a"], "manager", MANAGE)
    _assign(w["a"], manager, membership=w["low"], scope_type=ScopeType.UNIT, unit=w["child"])
    with context(w["a"], w["low"]) as ctx:
        with pytest.raises(GrantGovernanceError):
            add_group_member(ctx, group, w["low"])
        assert not check(ctx, SECRET).allowed


@pytest.mark.django_db
def test_group_manager_with_the_authority_can_add_members() -> None:
    w = _world()
    group = _admin_group(w)
    full = _role(w["a"], "full", MANAGE, ASSIGN, SECRET, tenant_wide=True)
    _assign(w["a"], full, membership=w["low"])
    with context(w["a"], w["low"]) as ctx:
        add_group_member(ctx, group, w["low"])
        assert group.memberships.filter(pk=w["low"].pk).exists()


@pytest.mark.django_db
def test_time_boxed_authority_cannot_confer_an_open_ended_group_role() -> None:
    w = _world()
    group = _admin_group(w)
    full = _role(w["a"], "full", MANAGE, ASSIGN, SECRET, tenant_wide=True)
    ends = timezone.now() + timedelta(days=1)
    _assign(w["a"], full, membership=w["low"], valid=DateTimeTZRange(None, ends))
    with context(w["a"], w["low"]) as ctx, pytest.raises(GrantGovernanceError):
        add_group_member(ctx, group, w["low"])


@pytest.mark.django_db
@pytest.mark.parametrize(("codes", "allowed"), [((MANAGE,), False), ((MANAGE, REVOKE), True)])
def test_removing_a_member_needs_revoke_authority_over_the_group_roles(
    codes: tuple[str, ...], allowed: bool
) -> None:
    w = _world()
    group = _admin_group(w)
    actor = _role(w["a"], "actor", *codes, tenant_wide=True)
    _assign(w["a"], actor, membership=w["low"])
    with context(w["a"]):
        group.memberships.add(w["low"])
    with context(w["a"], w["low"]) as ctx:
        if allowed:
            remove_group_member(ctx, group, w["low"])
        else:
            with pytest.raises(GrantGovernanceError):
                remove_group_member(ctx, group, w["low"])
        assert group.memberships.filter(pk=w["low"].pk).exists() is not allowed


@pytest.mark.django_db
def test_unit_level_manager_cannot_strip_a_tenant_wide_role() -> None:
    w = _world()
    group = _admin_group(w)
    manager = _role(w["a"], "manager", MANAGE, REVOKE)
    _assign(w["a"], manager, membership=w["low"], scope_type=ScopeType.UNIT, unit=w["child"])
    with context(w["a"]):
        group.memberships.add(w["low"])
    with context(w["a"], w["low"]) as ctx, pytest.raises(GrantGovernanceError):
        remove_group_member(ctx, group, w["low"])


@pytest.mark.django_db
def test_rule_edit_needs_authority_over_the_group_roles() -> None:
    w = _world()
    admin = _role(w["a"], "admin", SECRET, tenant_wide=True)
    manager = _role(w["a"], "manager", MANAGE, tenant_wide=True)
    _assign(w["a"], manager, membership=w["low"])
    rule = {"field": "kind", "op": "eq", "value": "nobody"}
    with context(w["a"], w["low"]) as ctx:
        group = create_group(ctx, name="g", mode="rule", rule=rule)
    _assign(w["a"], admin, group=group)
    with context(w["a"], w["low"]) as ctx, pytest.raises(GrantGovernanceError):
        update_group_rule(ctx, group, rule={"field": "kind", "op": "eq", "value": "member"})


@pytest.mark.django_db
def test_guest_does_not_join_a_broad_rule_group() -> None:
    w = _world()
    admin = _role(w["a"], "admin", SECRET, tenant_wide=True)
    membership_model: Any = apps.get_model("tenant_plane_org", "Membership")
    with context(w["a"]):
        group = Group.objects.create(
            name="g", mode="rule", rule={"field": "unit_id", "op": "eq", "value": w["root"].pk}
        )
    _assign(w["a"], admin, group=group)
    with context(w["a"]):
        guest = membership_model.objects.create(
            tenant=w["a"],
            user=get_user_model().objects.create(username="guest"),
            unit=w["root"],
            kind="guest",
            sponsor=w["low"],
        )
    with context(w["a"], guest) as ctx:
        assert not check(ctx, SECRET).allowed


SPONSORED = {"field": "is_sponsored", "op": "eq", "value": True}
UNSPONSORED = {"field": "is_sponsored", "op": "eq", "value": False}
KIND = {"field": "kind", "op": "eq", "value": "guest"}


@pytest.mark.parametrize(
    ("rule", "expected"),
    [
        (KIND, False),
        (SPONSORED, True),
        (UNSPONSORED, False),
        ({"not": UNSPONSORED}, True),
        ({"not": SPONSORED}, False),
        ({"all": [KIND, SPONSORED]}, True),
        ({"any": [KIND, SPONSORED]}, False),
        ({"any": [SPONSORED, {"all": [KIND, SPONSORED]}]}, True),
        ({"not": {"any": [UNSPONSORED, KIND]}}, True),
        ({"not": {"all": [UNSPONSORED, KIND]}}, False),
    ],
)
def test_sponsored_opt_in_requires_every_branch(rule: dict[str, Any], expected: bool) -> None:
    assert _requires_sponsored(rule) is expected


@pytest.mark.django_db(transaction=True)
def test_reverse_side_edits_invalidate_cache_and_audit_the_right_target() -> None:
    w = _world()
    role = _role(w["a"], "r", SECRET, tenant_wide=True)
    _assign(w["a"], role, membership=w["low"])
    with context(w["a"], w["low"]) as ctx:
        assert check(ctx, SECRET).allowed
    with context(w["a"]):
        Permission.objects.get(code=SECRET).roles.clear()
    with context(w["a"], w["low"]) as ctx:
        assert not check(ctx, SECRET).allowed
    removed = ChangeLog.objects.filter(event_type="role.permissions_changed").order_by("-pk")[0]
    assert removed.target_id == str(role.pk)
    assert removed.payload["action"] == "clear"

    with context(w["a"]):
        group = Group.objects.create(name="g")
        w["low"].authz_groups.add(group)
    added = ChangeLog.objects.get(event_type="group.membership_changed")
    assert added.target_id == str(group.pk)
    assert added.payload["membership_ids"] == [str(w["low"].pk)]


@pytest.mark.django_db
def test_group_rejects_another_tenants_membership() -> None:
    w = _world()
    with context(w["a"]):
        group: Any = Group.objects.create(name="g")
        with pytest.raises(TenantMismatchError), transaction.atomic():
            group.memberships.add(w["other"])
        with pytest.raises(TenantMismatchError), transaction.atomic():
            w["other"].authz_groups.add(group)
        # The database refuses it too, for writes that skip the signal.
        with pytest.raises(IntegrityError), transaction.atomic():
            Group.memberships.through.objects.create(group=group, membership=w["other"])


@pytest.mark.django_db(transaction=True)
def test_group_membership_table_is_hidden_from_other_tenants(app_role: Any) -> None:
    w = _world()
    with context(w["a"]):
        group: Any = Group.objects.create(name="g")
        group.memberships.add(w["low"])
    query = "SELECT count(*) FROM tenant_plane_authz_group_memberships"
    with app_role.connect() as conn:
        for tenant, visible in ((w["a"], 1), (w["b"], 0)):
            with conn.transaction():
                conn.execute(
                    "SELECT set_config('tenant_plane.tenant_id', %s, true)", [str(tenant.pk)]
                )
                assert conn.execute(query).fetchone() == (visible,)


@pytest.mark.django_db
def test_prune_flag_does_not_let_a_non_owner_delete_audit_rows() -> None:
    ChangeLog.objects.create(event_type="secfollow.fresh")
    delete = "DELETE FROM tenant_plane_audit_changelog"
    with transaction.atomic():
        with connection.cursor() as cursor:
            cursor.execute("CREATE ROLE secfollow_app NOSUPERUSER NOBYPASSRLS")
            cursor.execute("GRANT USAGE ON SCHEMA public TO secfollow_app")
            cursor.execute("GRANT SELECT, DELETE ON tenant_plane_audit_changelog TO secfollow_app")
            cursor.execute("SET LOCAL ROLE secfollow_app")
            cursor.execute("SELECT set_config('tenant_plane.audit_allow_prune', 'on', true)")
            with pytest.raises(DatabaseError), transaction.atomic():
                cursor.execute(delete)
        transaction.set_rollback(True)  # also removes the temporary role


@pytest.mark.django_db(transaction=True)
def test_denial_survives_a_rollback() -> None:
    w = _world()
    flush_audit_buffers()
    with pytest.raises(PermissionError), context(w["a"], w["low"]) as ctx, transaction.atomic():
        assert not check(ctx, "secfollow.rolled.back").allowed
        raise PermissionError
    flush_audit_buffers()
    flush_audit_buffers()
    assert DecisionLog.objects.filter(permission="secfollow.rolled.back").count() == 1


@pytest.mark.django_db
def test_nested_route_with_parent_pk_is_checked() -> None:
    class Nested(ListCreateAPIView):  # type: ignore[type-arg, misc, unused-ignore]
        permission_classes = [TenantPlanePermission]  # noqa: RUF012
        required_permission = SECRET

        def get_queryset(self) -> Any:
            return []

        def post(self, request: Any, *args: Any, **kwargs: Any) -> Response:
            return Response("created")

    w = _world()
    request = APIRequestFactory().post("/parents/1/children/")
    force_authenticate(request, user=w["low"].user)
    with context(w["a"], w["low"]):
        assert Nested.as_view()(request, pk=1).status_code == 403


class _Token:
    def get_scopes(self) -> list[str]:
        return ["openid"]


class _StubTokenAuth:
    def authenticate(self, request: Any) -> Any:
        return (get_user_model().objects.get(username="low"), _Token())


class _SessionOnly(APIView):  # type: ignore[misc, unused-ignore]
    def get(self, request: Any) -> Response:
        return Response({"authenticated": request.user.is_authenticated})


@pytest.mark.django_db
def test_bearer_user_is_not_a_session_user(settings: Any, rf: Any) -> None:
    _world()
    settings.TENANT_PLANE = {"BEARER_AUTHENTICATORS": [_StubTokenAuth]}
    request = rf.get("/x/", HTTP_AUTHORIZATION="Bearer t")
    request.user = AnonymousUser()
    response = BearerAuthenticationMiddleware(_SessionOnly.as_view())(request)
    # DRF's default SessionAuthentication must not pick the token's user up.
    assert response.data == {"authenticated": False}


@pytest.mark.django_db
@pytest.mark.parametrize(("required", "identified"), [(["openid"], True), (["tenant"], False)])
def test_bearer_required_scopes(
    settings: Any, rf: Any, required: list[str], identified: bool
) -> None:
    _world()
    settings.TENANT_PLANE = {
        "BEARER_AUTHENTICATORS": [_StubTokenAuth],
        "BEARER_REQUIRED_SCOPES": required,
    }
    request = rf.get("/x/", HTTP_AUTHORIZATION="Bearer t")
    request.user = AnonymousUser()
    BearerAuthenticationMiddleware(lambda r: Response())(request)
    assert hasattr(request, "_tenant_plane_bearer_user") is identified


@pytest.mark.django_db(transaction=True)
def test_backfill_migrations_reverse_and_reapply() -> None:
    def unit_constraints() -> set[str]:
        with connection.cursor() as cursor:
            cursor.execute("SELECT conname FROM pg_constraint WHERE conname LIKE 'tp_unit_fk_%%'")
            return {row[0] for row in cursor.fetchall()}

    before = unit_constraints()
    targets = [
        ("tenant_plane_delegation", "0003", "0004"),
        ("tenant_plane_authz", "0005", "0006"),
        ("tenant_plane_org", "0003", "0004"),
    ]
    try:
        for app, previous, _ in targets:
            call_command("migrate", app, previous, verbosity=0)
    finally:
        call_command("migrate", verbosity=0)
    assert unit_constraints() == before
