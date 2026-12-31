from __future__ import annotations

from typing import Any

import pytest
from rest_framework import serializers
from rest_framework.generics import ListCreateAPIView, RetrieveUpdateAPIView
from rest_framework.test import APIRequestFactory, force_authenticate

from tenant_plane.api import (
    Permission,
    PermissionSpec,
    PolicyBuilder,
    ResourceSpec,
    Role,
    RoleAssignment,
    ScopeType,
    context,
    decision_made,
    registry,
)
from tenant_plane.contrib.drf import (
    TenantPlaneFilterBackend,
    TenantPlanePermission,
    TenantPlaneSerializerMixin,
)
from tenant_plane.org.models import OrgUnit
from tenant_plane.org.services.versions import bump_grants_version
from tests.project.models import UnitRecord

READ = "drfabac.unitrecord.read"
WRITE = "drfabac.unitrecord.write"


class FieldAwareRecordSerializer(
    TenantPlaneSerializerMixin, serializers.ModelSerializer[UnitRecord]
):
    class Meta:
        model = UnitRecord
        fields = ["id", "name", "unit"]


class StrictFieldRecordSerializer(
    TenantPlaneSerializerMixin, serializers.ModelSerializer[UnitRecord]
):
    strict_field_permissions = True

    class Meta:
        model = UnitRecord
        fields = ["id", "name", "unit"]


class PlainRecordSerializer(serializers.ModelSerializer[UnitRecord]):
    class Meta:
        model = UnitRecord
        fields = ["id", "name", "unit"]


class AbacRecordListCreate(ListCreateAPIView[UnitRecord]):
    def get_queryset(self) -> Any:
        return UnitRecord.objects.select_related("unit").all()

    serializer_class = FieldAwareRecordSerializer
    permission_classes = [TenantPlanePermission]
    filter_backends = [TenantPlaneFilterBackend]
    required_permissions = {"get": READ, "post": WRITE}


class AbacRecordDetailUpdate(RetrieveUpdateAPIView[UnitRecord]):
    def get_queryset(self) -> Any:
        return UnitRecord.objects.select_related("unit").all()

    serializer_class = FieldAwareRecordSerializer
    permission_classes = [TenantPlanePermission]
    filter_backends = [TenantPlaneFilterBackend]
    required_permissions = {"get": READ, "patch": WRITE, "put": WRITE}


class StrictRecordDetailUpdate(AbacRecordDetailUpdate):
    serializer_class = StrictFieldRecordSerializer


class OptInUnitCreateView(ListCreateAPIView[UnitRecord]):
    def get_queryset(self) -> Any:
        return UnitRecord.objects.all()

    serializer_class = PlainRecordSerializer
    permission_classes = [TenantPlanePermission]
    filter_backends = [TenantPlaneFilterBackend]
    required_permissions = {"get": READ, "post": WRITE}
    permission_unit_field = "unit"


def _call(view: Any, ctx_args: tuple[Any, ...], user: Any, method: str = "get", **kw: Any) -> Any:
    factory = APIRequestFactory()
    data = kw.pop("data", None)
    kwargs = {"data": data, "format": "json"} if method in {"post", "patch", "put"} else {}
    request = getattr(factory, method)("/x/", **kwargs)
    if user is not None:
        force_authenticate(request, user=user)
    with context(*ctx_args):
        response = view(request, **kw)
        if hasattr(response, "render"):
            response.render()
        return response


@pytest.mark.django_db
def test_drf_abac_sql_filter_field_redaction_and_unit_create_update(tenants, memberships, users):
    tenant_a, _ = tenants
    membership_a, _ = memberships

    registry.register(
        namespace="drfabac",
        permissions=[PermissionSpec(READ), PermissionSpec(WRITE)],
        resources=[
            ResourceSpec(
                resource_type="unitrecord",
                condition_fields=("name",),
                data_fields=("id", "name", "unit"),
            )
        ],
        conditions={READ: {"name": {"$ne": "hidden"}}},
    )
    try:
        p_read, _ = Permission.objects.get_or_create(code=READ)
        p_write, _ = Permission.objects.get_or_create(code=WRITE)

        with context(tenant_a):
            unit_a = OrgUnit.objects.create(kind="team", name="Team A")
            unit_b = OrgUnit.objects.create(kind="team", name="Team B")
            rec_ok = UnitRecord.objects.create(unit=unit_a, name="visible")
            UnitRecord.objects.create(unit=unit_a, name="hidden")

            builder = (
                PolicyBuilder()
                # Read redacts 'unit' field!
                .allow(READ, fields=("id", "name"))
                # Write allows creating/updating 'name' and 'unit'
                .allow(WRITE, fields=("name", "unit"))
            )
            role = Role.objects.create(
                tenant=tenant_a,
                name="DrfAbacRole",
                policy_rules=[r.to_dict() for r in builder.rules],
            )
            role.permissions.add(p_read, p_write)
            RoleAssignment.objects.create(
                membership=membership_a,
                role=role,
                scope_type=ScopeType.UNIT,
                unit=unit_a,
            )
            bump_grants_version(tenant_a)

        emitted: list[Any] = []
        receiver = lambda sender, decision, **kw: emitted.append(decision)
        decision_made.connect(receiver)
        try:
            # 1. GET list: SQL filters out "hidden", to_representation redacts "unit", 0 decision spam!
            r = _call(AbacRecordListCreate.as_view(), (tenant_a, membership_a), users[0], "get")
            assert r.status_code == 200
            assert r.data == [{"id": rec_ok.pk, "name": "visible"}]
            assert emitted == []
        finally:
            decision_made.disconnect(receiver)

        # 2. POST create on authorized unit_a succeeds
        r_create = _call(
            AbacRecordListCreate.as_view(),
            (tenant_a, membership_a),
            users[0],
            "post",
            data={"name": "created", "unit": unit_a.pk},
        )
        assert r_create.status_code == 201
        assert r_create.data["name"] == "created"
        assert "unit" not in r_create.data  # redacted on read representation

        # 3. POST create on unauthorized sibling unit_b returns 403
        r_bad_create = _call(
            AbacRecordListCreate.as_view(),
            (tenant_a, membership_a),
            users[0],
            "post",
            data={"name": "sneaky", "unit": unit_b.pk},
        )
        assert r_bad_create.status_code == 403

        # 4. PATCH moving rec_ok from unit_a -> unauthorized unit_b returns 403!
        r_move = _call(
            AbacRecordDetailUpdate.as_view(),
            (tenant_a, membership_a),
            users[0],
            "patch",
            pk=rec_ok.pk,
            data={"unit": unit_b.pk},
        )
        assert r_move.status_code == 403

        # 5. Opt-in permission_unit_field="unit" works on plain ModelSerializer views
        r_opt_in = _call(
            OptInUnitCreateView.as_view(),
            (tenant_a, membership_a),
            users[0],
            "post",
            data={"name": "plain-ok", "unit": unit_a.pk},
        )
        assert r_opt_in.status_code == 201
        r_opt_in_bad = _call(
            OptInUnitCreateView.as_view(),
            (tenant_a, membership_a),
            users[0],
            "post",
            data={"name": "plain-bad", "unit": unit_b.pk},
        )
        assert r_opt_in_bad.status_code == 403
    finally:
        registry.unregister("drfabac")


@pytest.mark.django_db
def test_drf_serializer_write_field_stripping_and_strict_mode(tenants, units, memberships, users):
    tenant_a, _ = tenants
    unit_a, _ = units
    membership_a, _ = memberships
    p_read, _ = Permission.objects.get_or_create(code=READ)
    p_write, _ = Permission.objects.get_or_create(code=WRITE)

    with context(tenant_a):
        rec = UnitRecord.objects.create(unit=unit_a, name="orig")
        builder = PolicyBuilder().allow(READ).allow(WRITE, fields=("name",))
        role = Role.objects.create(
            tenant=tenant_a,
            name="NameOnlyWriter",
            policy_rules=[r.to_dict() for r in builder.rules],
        )
        role.permissions.add(p_read, p_write)
        RoleAssignment.objects.create(
            membership=membership_a, role=role, scope_type=ScopeType.UNIT, unit=unit_a
        )
        bump_grants_version(tenant_a)

    # Default mode strips unpermitted 'unit' and applies permitted 'name'
    r = _call(
        AbacRecordDetailUpdate.as_view(),
        (tenant_a, membership_a),
        users[0],
        "patch",
        pk=rec.pk,
        data={"name": "updated", "unit": unit_a.pk},
    )
    assert r.status_code == 200
    assert r.data["name"] == "updated"

    # Strict mode rejects unpermitted 'unit' with 400 ValidationError
    r_strict = _call(
        StrictRecordDetailUpdate.as_view(),
        (tenant_a, membership_a),
        users[0],
        "patch",
        pk=rec.pk,
        data={"name": "updated2", "unit": unit_a.pk},
    )
    assert r_strict.status_code == 400
    assert "unit" in r_strict.data


@pytest.mark.django_db
def test_drf_serializer_write_only_view_and_no_context_fail_closed(
    tenants, units, memberships, users
):
    from rest_framework.generics import CreateAPIView

    from tenant_plane.api import AuthorizationError

    tenant_a, _ = tenants
    unit_a, _ = units
    membership_a, _ = memberships
    p_write, _ = Permission.objects.get_or_create(code=WRITE)

    class WriteOnlyCreateView(CreateAPIView[UnitRecord]):
        serializer_class = FieldAwareRecordSerializer
        permission_classes = [TenantPlanePermission]
        required_permissions = {"post": WRITE}

    with context(tenant_a):
        builder = PolicyBuilder().allow(WRITE, fields=("name",))
        role = Role.objects.create(
            tenant=tenant_a,
            name="WriteOnlyNameRole",
            policy_rules=[r.to_dict() for r in builder.rules],
        )
        role.permissions.add(p_write)
        RoleAssignment.objects.create(
            membership=membership_a, role=role, scope_type=ScopeType.UNIT, unit=unit_a
        )
        bump_grants_version(tenant_a)

    # POST on write-only view preserves unit container for create AND does not redact response
    # with the write-only allowlist (so id and unit remain in response)
    r = _call(
        WriteOnlyCreateView.as_view(),
        (tenant_a, membership_a),
        users[0],
        "post",
        data={"name": "created-only", "unit": unit_a.pk},
    )
    assert r.status_code == 201
    assert r.data["name"] == "created-only"
    assert "id" in r.data

    # to_representation with request present and no active context fails closed
    factory = APIRequestFactory()
    req = factory.get("/x/")
    force_authenticate(req, user=users[0])
    with context(tenant_a):
        rec = UnitRecord.objects.create(unit=unit_a, name="ctx-check")
    ser = FieldAwareRecordSerializer(rec, context={"request": req})
    with pytest.raises(AuthorizationError):
        _ = ser.data
