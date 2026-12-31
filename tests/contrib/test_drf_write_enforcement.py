"""Write enforcement through DRF views and serializers (numbers refer to the PR #5 findings)."""

from __future__ import annotations

from typing import Any

import pytest
from django.http import QueryDict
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
from tenant_plane.org.models import Membership, OrgUnit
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
    def _send(view: Any, method: str, data: Any, **kwargs: Any) -> Any:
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


# ==== Second review ============================================================================


def _view(serializer: Any, base: Any = CreateAPIView, **attrs: Any) -> Any:
    """A minimal create or update view around ``serializer``."""
    return type(
        "View",
        (base,),
        {
            "serializer_class": serializer,
            "permission_classes": [TenantPlanePermission],
            "required_permissions": {"post": WRITE, "patch": WRITE, "put": WRITE},
            "get_queryset": lambda self: serializer.Meta.model.objects.all(),
            **attrs,
        },
    )


def test_bulk_create_drops_forbidden_fields_of_every_item(tenants, units, allow, send):
    allow(PolicyBuilder().allow(WRITE, fields=("unit",)))

    class OptionalName(RecordSerializer):
        name = serializers.CharField(required=False)

    def get_serializer(self: Any, *args: Any, **kwargs: Any) -> Any:
        return CreateAPIView.get_serializer(self, *args, many=True, **kwargs)

    for payload in ([{"name": "HACK"}, {}], [{}, {"name": "HACK"}]):
        view = _view(
            OptionalName,
            get_serializer=get_serializer,
            perform_create=lambda self, serializer: serializer.save(unit=units[0]),
        )
        assert send(view, "post", payload).status_code == 201
    view = _view(
        OptionalName,
        get_serializer=get_serializer,
        perform_create=lambda self, serializer: serializer.save(unit=units[0], name="server"),
    )
    assert send(view, "post", [{"name": "HACK"}, {}]).status_code == 201

    with context(tenants[0]):
        names = list(UnitRecord.objects.order_by("pk").values_list("name", flat=True))
    assert names == ["", "", "", "", "server", "server"]


@pytest.mark.parametrize("strict", [False, True])
def test_update_enforces_fields_when_validate_skips_super(tenants, units, allow, send, strict):
    allow(PolicyBuilder().allow(WRITE, fields=("unit",)))
    with context(tenants[0]):
        record: Any = UnitRecord.objects.create(unit=units[0], name="old")

    class NoSuper(RecordSerializer):
        strict_field_permissions = strict

        def validate(self, attrs: Any) -> Any:
            return attrs

    response = send(_view(NoSuper, UpdateAPIView), "patch", {"name": "HACK"}, pk=record.pk)

    assert response.status_code == (400 if strict else 200)
    with context(tenants[0]):
        record.refresh_from_db()
    assert record.name == "old"


@pytest.mark.parametrize("how", ["objects-create", "no-context"])
def test_view_that_bypasses_the_mixin_cannot_create_elsewhere(tenants, units, allow, send, how):
    with context(tenants[0]):
        other = OrgUnit.objects.create(tenant=tenants[0], name="Other")
    allow(scope_type=ScopeType.UNIT, unit=units[0])

    def perform_create(self: Any, serializer: Any) -> None:
        if how == "objects-create":
            serializer.instance = UnitRecord.objects.create(unit=other, name="x")
            return
        bare = self.serializer_class(data=self.request.data)
        bare.is_valid(raise_exception=True)
        serializer.instance = bare.save()

    for extra in ({}, {"defer_create_check_to_serializer": True}):
        if extra and how == "objects-create":
            continue  # The flag is the author's promise to save through the mixin.
        view = _view(RecordSerializer, perform_create=perform_create, **extra)
        response = send(view, "post", {"name": "x", "unit": other.pk})
        assert response.status_code == 403
    with context(tenants[0]):
        assert not UnitRecord.objects.filter(unit=other).exists()


def test_view_that_overrides_perform_create_can_opt_in(tenants, units, allow, send):
    allow(scope_type=ScopeType.UNIT, unit=units[0])
    view = _view(
        RecordSerializer,
        defer_create_check_to_serializer=True,
        perform_create=lambda self, serializer: serializer.save(unit=units[0]),
    )
    assert send(view, "post", {"name": "x"}).status_code == 201


def test_forbidden_value_cannot_unlock_another_field(tenants, units, users, allow, send):
    allow(
        PolicyBuilder()
        .allow(WRITE, condition={"kind": "guest"}, fields=("external_ref",))
        .allow(WRITE, fields=("status",))
    )

    class MemberSerializer(TenantPlaneSerializerMixin, serializers.ModelSerializer[Any]):
        class Meta:
            model = Membership
            fields = ["id", "kind", "external_ref", "status"]

    view = _view(
        MemberSerializer,
        perform_create=lambda self, serializer: serializer.save(unit=units[0], user=users[1]),
    )
    data = {"kind": "guest", "external_ref": "HACK", "status": "active"}
    assert send(view, "post", data).status_code == 201

    with context(tenants[0]):
        created: Any = Membership.objects.get(user=users[1], tenant=tenants[0])
    assert (created.kind, created.external_ref, created.status) == ("member", "", "active")


def test_create_rule_on_a_submitted_value_allows_the_create(tenants, allow, send):
    allow(PolicyBuilder().allow(WRITE, condition={"region": "eu"}))
    view = _view(MeasureSerializer)
    assert send(view, "post", {"region": "eu", "unit": "lb"}).status_code == 201
    assert send(view, "post", {"region": "us"}).status_code == 403
    with context(tenants[0]):
        record: Any = AbacRecord.objects.get()
    assert record.unit == "lb"


def test_create_rule_on_a_server_value_keeps_the_client_fields(tenants, units, allow, send):
    allow(PolicyBuilder().allow(WRITE, condition={"region": "server"}))
    view = _view(
        MeasureSerializer,
        defer_create_check_to_serializer=True,
        perform_create=lambda self, serializer: serializer.save(region="server"),
    )
    assert send(view, "post", {"unit": "lb"}).status_code == 201
    with context(tenants[0]):
        record: Any = AbacRecord.objects.get()
    assert record.unit == "lb"


@pytest.mark.parametrize("strict", [False, True])
@pytest.mark.parametrize("kind", ["hidden", "default"])
def test_serializer_defaults_are_server_values(tenants, units, allow, send, kind, strict):
    allow(PolicyBuilder().allow(WRITE, fields=("unit",)))
    field: Any = (
        serializers.HiddenField(default="server")
        if kind == "hidden"
        else serializers.CharField(default="server")
    )

    class WithDefault(RecordSerializer):
        name = field
        strict_field_permissions = strict

    assert send(_view(WithDefault), "post", {"unit": units[0].pk}).status_code == 201
    with context(tenants[0]):
        record: Any = UnitRecord.objects.get()
    assert record.name == "server"

    # An omitted field must not reset a value the member may not write.
    if kind == "default":
        with context(tenants[0]):
            UnitRecord.objects.update(name="kept")
        view = _view(WithDefault, UpdateAPIView)
        assert send(view, "put", {"unit": units[0].pk}, pk=record.pk).status_code == 200
        with context(tenants[0]):
            record.refresh_from_db()
        assert record.name == "kept"


def test_unticked_form_checkbox_is_client_input(tenants, units, users, memberships, allow):
    """An HTML form sends nothing for an unticked box, which DRF reads as ``False``."""
    allow(PolicyBuilder().allow(WRITE, fields=("resource_type",)))

    class AssignmentSerializer(TenantPlaneSerializerMixin, serializers.ModelSerializer[Any]):
        class Meta:
            model = RoleAssignment
            fields = ["resource_type", "include_descendants"]

    with context(tenants[0], memberships[0]):
        assignment: Any = RoleAssignment.objects.get()
        RoleAssignment.objects.update(
            scope_type=ScopeType.UNIT, unit=units[0], include_descendants=True
        )
        assignment.refresh_from_db()
        request = APIRequestFactory().put("/x/")
        force_authenticate(request, user=users[0])
        request.user = users[0]
        serializer = AssignmentSerializer(
            assignment,
            data=QueryDict("resource_type="),
            context={"request": request, "view": _view(AssignmentSerializer)()},
        )
        assert serializer.is_valid()
        assert "include_descendants" not in serializer.validated_data


@pytest.mark.parametrize("bulk", [False, True])
def test_serializer_create_without_super_is_rolled_back(tenants, units, allow, send, bulk):
    allow(scope_type=ScopeType.UNIT, unit=units[0])
    with context(tenants[0]):
        other = OrgUnit.objects.create(tenant=tenants[0], name="Other")

    class NoSuperCreate(RecordSerializer):
        def create(self, validated_data: Any) -> Any:
            return UnitRecord.objects.create(tenant=tenants[0], **validated_data)

    def get_serializer(self: Any, *args: Any, **kwargs: Any) -> Any:
        return CreateAPIView.get_serializer(self, *args, many=bulk, **kwargs)

    view = _view(NoSuperCreate, get_serializer=get_serializer)
    item = {"name": "x", "unit": other.pk}
    assert send(view, "post", [item] if bulk else item).status_code == 403
    with context(tenants[0]):
        assert not UnitRecord.objects.exists()
