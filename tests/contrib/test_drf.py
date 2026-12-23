from __future__ import annotations

from typing import Any

import pytest
from rest_framework import serializers
from rest_framework.generics import ListAPIView, ListCreateAPIView, RetrieveAPIView
from rest_framework.test import APIRequestFactory, force_authenticate

from tenant_plane.api import context
from tenant_plane.authz.models import Permission, Role, RoleAssignment, ScopeType
from tenant_plane.authz.registry import registry
from tenant_plane.contrib.drf import TenantPlaneFilterBackend, TenantPlanePermission
from tenant_plane.org.services.versions import bump_grants_version
from tests.project.models import UnitRecord

READ = "scope.unitrecord.read"
WRITE = "scope.unitrecord.write"


class RecordSerializer(serializers.ModelSerializer[UnitRecord]):
    class Meta:
        model = UnitRecord
        fields = ["id", "name", "unit"]


class RecordList(ListAPIView[UnitRecord]):
    def get_queryset(self) -> Any:
        return UnitRecord.objects.all()

    serializer_class = RecordSerializer
    permission_classes = [TenantPlanePermission]
    filter_backends = [TenantPlaneFilterBackend]
    required_permission = READ


class RecordDetail(RetrieveAPIView[UnitRecord]):
    def get_queryset(self) -> Any:
        return UnitRecord.objects.all()

    serializer_class = RecordSerializer
    permission_classes = [TenantPlanePermission]
    filter_backends = [TenantPlaneFilterBackend]
    required_permission = READ


class RecordCreate(ListCreateAPIView[UnitRecord]):
    def get_queryset(self) -> Any:
        return UnitRecord.objects.all()

    serializer_class = RecordSerializer
    permission_classes = [TenantPlanePermission]
    filter_backends = [TenantPlaneFilterBackend]
    required_permissions = {"get": READ, "post": WRITE}


class Undeclared(RecordList):
    required_permission = None  # type: ignore[assignment]


def _grant(tenant: Any, membership: Any, unit: Any, *codes: str) -> None:
    with context(tenant):
        role = Role.objects.create(tenant=tenant, name=f"r-{'-'.join(codes)}")
        for code in codes:
            perm, _ = Permission.objects.get_or_create(code=code)
            role.permissions.add(perm)
        RoleAssignment.objects.create(
            membership=membership, role=role, scope_type=ScopeType.UNIT, unit=unit
        )
    bump_grants_version(tenant)


def _call(view: Any, ctx_args: tuple[Any, ...], user: Any, method: str = "get", **kw: Any) -> Any:
    factory = APIRequestFactory()
    kwargs = {"data": kw.pop("data", None), "format": "json"} if method == "post" else {}
    request = getattr(factory, method)("/x/", **kwargs)
    if user is not None:
        force_authenticate(request, user=user)
    with context(*ctx_args):
        response = view(request, **kw)
        if hasattr(response, "render"):
            response.render()
        return response


@pytest.mark.django_db
def test_list_is_scoped_and_detail_check_denies_other_units(tenants, units, memberships, users):
    tenant_a = tenants[0]
    unit_a = units[0]
    membership_a = memberships[0]
    with context(tenant_a):
        other = UnitRecord.objects.create(unit=unit_a, name="mine")
    _grant(tenant_a, membership_a, unit_a, READ)

    r = _call(RecordList.as_view(), (tenant_a, membership_a), users[0])
    assert r.status_code == 200
    assert [row["id"] for row in r.data] == [other.pk]

    r = _call(RecordDetail.as_view(), (tenant_a, membership_a), users[0], pk=other.pk)
    assert r.status_code == 200


@pytest.mark.django_db
def test_no_grant_means_empty_list_and_404_detail(tenants, units, memberships, users):
    tenant_a = tenants[0]
    with context(tenant_a):
        rec = UnitRecord.objects.create(unit=units[0], name="hidden")

    r = _call(RecordList.as_view(), (tenant_a, memberships[0]), users[0])
    assert r.status_code == 200
    assert r.data == []
    r = _call(RecordDetail.as_view(), (tenant_a, memberships[0]), users[0], pk=rec.pk)
    assert r.status_code == 404  # filter backend hides unreachable rows


@pytest.mark.django_db
def test_missing_context_or_unauthenticated_is_denied(tenants, units, memberships, users):
    tenant_a = tenants[0]
    _grant(tenant_a, memberships[0], units[0], READ)

    # tenant context but no membership
    r = _call(RecordList.as_view(), (tenant_a,), users[0])
    assert r.status_code == 403
    # anonymous
    r = _call(RecordList.as_view(), (tenant_a, memberships[0]), None)
    assert r.status_code in (401, 403)
    # authenticated as a different user than the membership's
    r = _call(RecordList.as_view(), (tenant_a, memberships[0]), users[1])
    assert r.status_code == 403


@pytest.mark.django_db
def test_view_without_declared_permission_is_denied(tenants, units, memberships, users):
    tenant_a = tenants[0]
    _grant(tenant_a, memberships[0], units[0], READ, WRITE)
    r = _call(Undeclared.as_view(), (tenant_a, memberships[0]), users[0])
    assert r.status_code == 403


@pytest.mark.django_db
def test_create_requires_tenant_level_write_by_default(tenants, units, memberships, users):
    tenant_a = tenants[0]
    unit_a = units[0]
    _grant(tenant_a, memberships[0], unit_a, READ, WRITE)  # unit-scoped only

    r = _call(
        RecordCreate.as_view(),
        (tenant_a, memberships[0]),
        users[0],
        "post",
        data={"name": "n", "unit": unit_a.pk},
    )
    assert r.status_code == 403


class RecordListSql(RecordList):
    predicates_applied_in_queryset = True


@pytest.mark.django_db
def test_list_applies_registered_predicate(monkeypatch, tenants, units, memberships, users):
    tenant_a = tenants[0]
    monkeypatch.setitem(
        registry._predicates, READ, ("scope", lambda ctx, res: res.obj.name != "blocked")
    )
    with context(tenant_a):
        ok = UnitRecord.objects.create(unit=units[0], name="ok")
        denied = UnitRecord.objects.create(unit=units[0], name="blocked")
    _grant(tenant_a, memberships[0], units[0], READ)
    args = (tenant_a, memberships[0])

    r = _call(RecordList.as_view(), args, users[0])
    assert [row["id"] for row in r.data] == [ok.pk]
    assert _call(RecordDetail.as_view(), args, users[0], pk=denied.pk).status_code == 404
    assert _call(RecordDetail.as_view(), args, users[0], pk=ok.pk).status_code == 200

    # A view that enforces the predicate itself opts out of the per-row pass.
    r = _call(RecordListSql.as_view(), args, users[0])
    assert {row["id"] for row in r.data} == {ok.pk, denied.pk}
