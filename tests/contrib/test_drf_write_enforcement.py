"""Write enforcement through DRF views and serializers (numbers refer to the PR #5 findings)."""

from __future__ import annotations

from typing import Any

import pytest
from rest_framework import serializers
from rest_framework.generics import CreateAPIView, UpdateAPIView
from rest_framework.response import Response
from rest_framework.test import APIRequestFactory, force_authenticate
from rest_framework.views import APIView

from tenant_plane.api import (
    Permission,
    PolicyBuilder,
    Role,
    RoleAssignment,
    ScopeType,
    context,
)
from tenant_plane.contrib.drf import TenantPlanePermission, TenantPlaneSerializerMixin
from tenant_plane.org.models import OrgUnit
from tenant_plane.org.services.versions import bump_grants_version
from tests.project.models import AbacRecord, UnitRecord

pytestmark = pytest.mark.django_db

WRITE = "drfreview.record.write"


class RecordSerializer(TenantPlaneSerializerMixin, serializers.ModelSerializer[UnitRecord]):
    class Meta:
        model = UnitRecord
        fields = ["id", "name", "unit"]
        extra_kwargs = {"unit": {"required": False}}


class MeasureSerializer(TenantPlaneSerializerMixin, serializers.ModelSerializer[AbacRecord]):
    class Meta:
        model = AbacRecord
        fields = ["id", "region", "unit"]


class RecordUpdate(UpdateAPIView[UnitRecord]):
    serializer_class = RecordSerializer
    permission_classes = [TenantPlanePermission]
    required_permissions = {"patch": WRITE}

    def get_queryset(self) -> Any:
        return UnitRecord.objects.all()


@pytest.fixture
def allow(tenants: list[Any], memberships: list[Any]) -> Any:
    """Give the first membership ``WRITE`` under the given rules."""

    def _allow(rules: PolicyBuilder | None = None, **scope: Any) -> None:
        tenant = tenants[0]
        permission, _ = Permission.objects.get_or_create(code=WRITE)
        role = Role.objects.create(
            tenant=tenant,
            name="writer",
            tenant_wide=True,
            policy_rules=[r.to_dict() for r in rules.rules] if rules is not None else [],
        )
        role.permissions.add(permission)
        with context(tenant):
            RoleAssignment.objects.create(
                membership=memberships[0], role=role, **(scope or {"scope_type": ScopeType.TENANT})
            )
            bump_grants_version(tenant)

    return _allow


@pytest.fixture
def send(tenants: list[Any], memberships: list[Any], users: list[Any]) -> Any:
    def _send(view: Any, method: str, data: dict[str, Any], **kwargs: Any) -> Any:
        request = getattr(APIRequestFactory(), method)("/x/", data, format="json")
        force_authenticate(request, user=users[0])
        with context(tenants[0], memberships[0]):
            return view.as_view()(request, **kwargs)

    return _send


def test_create_cannot_overwrite_a_row_through_a_writable_id(tenants, units, allow, send):
    """1: a client-supplied primary key must never turn a create into an update."""
    unit = units[0]
    with context(tenants[0]):
        other = OrgUnit.objects.create(tenant=tenants[0], name="Other")
        victim: Any = UnitRecord.objects.create(unit=other, name="victim")
    allow(scope_type=ScopeType.UNIT, unit=unit)

    class WritableIdSerializer(RecordSerializer):
        id = serializers.IntegerField(required=False)

    class View(CreateAPIView[UnitRecord]):
        serializer_class = WritableIdSerializer
        permission_classes = [TenantPlanePermission]
        required_permissions = {"post": WRITE}

    response = send(View, "post", {"id": victim.pk, "name": "attacker", "unit": unit.pk})

    assert response.status_code == 201
    with context(tenants[0]):
        victim.refresh_from_db()
        assert (victim.name, victim.unit_id) == ("victim", other.pk)
        assert UnitRecord.objects.count() == 2


@pytest.mark.parametrize("name", ["unit", "unit_id"])
@pytest.mark.parametrize("effect", ["allow", "deny"])
def test_patch_treats_unit_and_unit_id_rules_alike(tenants, units, allow, send, effect, name):
    """5 and 17: the rule applies whichever name of the foreign key it uses."""
    rules = PolicyBuilder()
    if effect == "allow":
        rules.allow(WRITE, fields=("name", name))
    else:
        rules.allow(WRITE).deny(WRITE, fields=(name,))
    allow(rules)
    with context(tenants[0]):
        destination = OrgUnit.objects.create(tenant=tenants[0], name="Destination")
        record: Any = UnitRecord.objects.create(unit=units[0], name="old")

    response = send(RecordUpdate, "patch", {"name": "new", "unit": destination.pk}, pk=record.pk)

    assert response.status_code == 200
    with context(tenants[0]):
        record.refresh_from_db()
    assert record.name == "new"
    assert record.unit_id == (destination.pk if effect == "allow" else units[0].pk)


def test_non_create_api_view_post_needs_a_covering_grant(units, allow, send):
    """6: a unit grant must not open an arbitrary POST handler that uses the serializer mixin."""
    allow(scope_type=ScopeType.UNIT, unit=units[0])

    class BulkView(APIView):
        serializer_class = RecordSerializer
        permission_classes = [TenantPlanePermission]
        required_permissions = {"post": WRITE}

        def post(self, request: Any) -> Response:
            return Response({"done": True})

    assert send(BulkView, "post", {}).status_code == 403


def test_server_value_wins_over_a_forbidden_client_value(tenants, units, allow, send):
    """15: a ``save()`` kwarg is trusted even when the client also sent that field."""
    allow(PolicyBuilder().allow(WRITE, fields=("unit",)))

    class View(CreateAPIView[UnitRecord]):
        serializer_class = RecordSerializer
        permission_classes = [TenantPlanePermission]
        required_permissions = {"post": WRITE}

        def perform_create(self, serializer: Any) -> None:
            serializer.save(unit=units[0], name="server")

    response = send(View, "post", {"name": "client"})

    assert response.status_code == 201
    with context(tenants[0]):
        created: Any = UnitRecord.objects.get()
    assert created.name == "server"


def test_serializer_accepts_a_unit_column_that_is_not_an_org_unit(tenants, allow, send):
    """18: ``unit`` is only special when it points at ``OrgUnit``."""
    allow()

    class Create(CreateAPIView[AbacRecord]):
        serializer_class = MeasureSerializer
        permission_classes = [TenantPlanePermission]
        required_permissions = {"post": WRITE}

    class Update(UpdateAPIView[AbacRecord]):
        serializer_class = MeasureSerializer
        permission_classes = [TenantPlanePermission]
        required_permissions = {"patch": WRITE}

        def get_queryset(self) -> Any:
            return AbacRecord.objects.all()

    assert send(Create, "post", {"unit": "g", "region": "eu"}).status_code == 201
    with context(tenants[0]):
        record: Any = AbacRecord.objects.get()
    assert record.unit == "g"

    assert send(Update, "patch", {"unit": "lb"}, pk=record.pk).status_code == 200
    with context(tenants[0]):
        record.refresh_from_db()
    assert record.unit == "lb"
