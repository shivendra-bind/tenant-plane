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


@pytest.mark.django_db
def test_drf_strict_create_omitting_unit_enforces_fields_and_allows_unit_container(
    tenants, memberships, users
):
    from rest_framework.generics import CreateAPIView

    tenant_a, _ = tenants
    membership_a, _ = memberships
    p_write, _ = Permission.objects.get_or_create(code=WRITE)
    if not registry.has_permission(WRITE):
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
        )

    with context(tenant_a):
        unit_a = OrgUnit.objects.create(tenant=tenant_a, name="Unit S")
        rules = PolicyBuilder().allow(WRITE, fields=("name",)).rules
        role = Role.objects.create(
            tenant=tenant_a,
            name="StrictNameOnly",
            policy_rules=[r.to_dict() for r in rules],
        )
        role.permissions.add(p_write)
        RoleAssignment.objects.create(
            membership=membership_a, role=role, scope_type=ScopeType.UNIT, unit=unit_a
        )
        bump_grants_version(tenant_a)

    # Item 16: strict create with unit in payload succeeds when allowlist has only content fields
    class StrictCreateView(CreateAPIView[UnitRecord]):
        serializer_class = StrictFieldRecordSerializer
        permission_classes = [TenantPlanePermission]
        required_permissions = {"post": WRITE}

    r_ok = _call(
        StrictCreateView.as_view(),
        (tenant_a, membership_a),
        users[0],
        "post",
        data={"name": "ok-strict", "unit": unit_a.pk},
    )
    assert r_ok.status_code == 201
    assert r_ok.data["name"] == "ok-strict"

    # Item 2: strict create omitting unit (injected in perform_create) still rejects disallowed fields
    class StrictPerformCreateSerializer(
        TenantPlaneSerializerMixin, serializers.ModelSerializer[UnitRecord]
    ):
        strict_field_permissions = True

        class Meta:
            model = UnitRecord
            fields = ["id", "name", "unit"]
            extra_kwargs = {"unit": {"required": False}}

    rules_deny_name = PolicyBuilder().allow(WRITE).deny(WRITE, fields=("name",)).rules
    with context(tenant_a):
        Role.objects.filter(tenant=tenant_a, name="StrictNameOnly").update(
            policy_rules=[r.to_dict() for r in rules_deny_name]
        )
        bump_grants_version(tenant_a)

    factory = APIRequestFactory()
    req = factory.post("/x/", {"name": "forbidden"}, format="json")
    req.user = users[0]

    class _DummyView:
        required_permissions = {"post": WRITE}

    with context(tenant_a, membership_a):
        ser = StrictPerformCreateSerializer(
            data={"name": "forbidden"},
            context={"request": req, "view": _DummyView()},
        )
        assert ser.is_valid(raise_exception=True)
        with pytest.raises(serializers.ValidationError):
            ser.save(unit=unit_a)


@pytest.mark.django_db
def test_drf_source_alias_redacted_and_server_save_kwargs_preserved(tenants, memberships, users):
    tenant_a, _ = tenants
    membership_a, _ = memberships
    p_read, _ = Permission.objects.get_or_create(code=READ)
    p_write, _ = Permission.objects.get_or_create(code=WRITE)
    if not registry.has_permission(WRITE):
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
        )

    class AliasedRecordSerializer(
        TenantPlaneSerializerMixin, serializers.ModelSerializer[UnitRecord]
    ):
        title = serializers.CharField(source="name")

        class Meta:
            model = UnitRecord
            fields = ["id", "title", "unit"]

    with context(tenant_a):
        unit_a = OrgUnit.objects.create(tenant=tenant_a, name="Unit A2")
        rules = (
            PolicyBuilder()
            .allow(READ)
            .deny(READ, fields=("name",))
            .allow(WRITE, fields=("unit",))
            .rules
        )
        role = Role.objects.create(
            tenant=tenant_a,
            name="AliasAndServerKwargs",
            policy_rules=[r.to_dict() for r in rules],
        )
        role.permissions.add(p_read, p_write)
        RoleAssignment.objects.create(
            membership=membership_a, role=role, scope_type=ScopeType.UNIT, unit=unit_a
        )
        bump_grants_version(tenant_a)
        rec = UnitRecord.objects.create(unit=unit_a, name="hidden-name")

    # Item 5: deny(fields=("name",)) redacts `title = CharField(source="name")`
    factory = APIRequestFactory()
    get_req = factory.get("/x/")
    get_req.user = users[0]

    class _ReadView:
        required_permissions = {"get": READ}

    with context(tenant_a, membership_a):
        ser = AliasedRecordSerializer(rec, context={"request": get_req, "view": _ReadView()})
        assert "title" not in ser.data

    # Item 15: serializer.save(name="server-set") preserves server kwarg even though write allowlist
    # only allows "unit"
    class ServerKwargSerializer(
        TenantPlaneSerializerMixin, serializers.ModelSerializer[UnitRecord]
    ):
        class Meta:
            model = UnitRecord
            fields = ["id", "name", "unit"]
            read_only_fields = ["name"]

    post_req = factory.post("/x/", {"unit": unit_a.pk}, format="json")
    post_req.user = users[0]

    class _WriteView:
        required_permissions = {"post": WRITE}

    with context(tenant_a, membership_a):
        wser = ServerKwargSerializer(
            data={"unit": unit_a.pk},
            context={"request": post_req, "view": _WriteView()},
        )
        assert wser.is_valid(raise_exception=True)
        created = wser.save(name="server-set")
        assert created.name == "server-set"


@pytest.mark.django_db
def test_drf_custom_non_detail_post_action_does_not_defer_to_has_any_grant(
    tenants, memberships, users
):
    from rest_framework import viewsets
    from rest_framework.decorators import action
    from rest_framework.response import Response

    tenant_a, _ = tenants
    membership_a, _ = memberships
    p_write, _ = Permission.objects.get_or_create(code=WRITE)
    if not registry.has_permission(WRITE):
        registry.register(
            namespace="drfabac",
            permissions=[PermissionSpec(READ), PermissionSpec(WRITE)],
        )

    with context(tenant_a):
        unit_a = OrgUnit.objects.create(tenant=tenant_a, name="Unit C")
        role = Role.objects.create(tenant=tenant_a, name="UnitWriteOnly")
        role.permissions.add(p_write)
        RoleAssignment.objects.create(
            membership=membership_a, role=role, scope_type=ScopeType.UNIT, unit=unit_a
        )
        bump_grants_version(tenant_a)

    class CustomActionViewSet(viewsets.ModelViewSet[UnitRecord]):
        serializer_class = FieldAwareRecordSerializer
        permission_classes = [TenantPlanePermission]
        required_permissions = {"create": WRITE, "bulk_wipe": WRITE}

        def get_queryset(self) -> Any:
            return UnitRecord.objects.all()

        @action(detail=False, methods=["post"])  # type: ignore[untyped-decorator]
        def bulk_wipe(self, request: Any) -> Any:
            return Response({"wiped": True})

    view = CustomActionViewSet.as_view({"post": "bulk_wipe"})
    r = _call(view, (tenant_a, membership_a), users[0], "post", data={})
    assert r.status_code == 403


@pytest.mark.django_db
def test_drf_update_unit_move_filters_and_strict_rejects_fields(tenants, memberships, users):
    tenant_a, _ = tenants
    membership_a, _ = memberships
    p_read, _ = Permission.objects.get_or_create(code=READ)
    p_write, _ = Permission.objects.get_or_create(code=WRITE)
    if not registry.has_permission(WRITE):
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
        )

    with context(tenant_a):
        unit_src = OrgUnit.objects.create(tenant=tenant_a, name="Unit Src")
        unit_dst = OrgUnit.objects.create(tenant=tenant_a, name="Unit Dst")
        src_role = Role.objects.create(tenant=tenant_a, name="MoveSrcFull")
        src_role.permissions.add(p_read, p_write)
        RoleAssignment.objects.create(
            membership=membership_a, role=src_role, scope_type=ScopeType.UNIT, unit=unit_src
        )
        dst_rules = (
            PolicyBuilder().allow(WRITE, fields=("unit",)).build_role_template(name="dst").rules
        )
        dst_role = Role.objects.create(
            tenant=tenant_a,
            name="MoveDstUnitOnly",
            policy_rules=[r.to_dict() for r in dst_rules],
        )
        dst_role.permissions.add(p_read, p_write)
        RoleAssignment.objects.create(
            membership=membership_a, role=dst_role, scope_type=ScopeType.UNIT, unit=unit_dst
        )
        bump_grants_version(tenant_a)
        rec: Any = UnitRecord.objects.create(unit=unit_src, name="before-move")

    # Non-strict unit move drops `name` (not permitted in unit_dst) while moving `unit`
    r_nonstrict = _call(
        AbacRecordDetailUpdate.as_view(),
        (tenant_a, membership_a),
        users[0],
        "patch",
        pk=rec.pk,
        data={"unit": unit_dst.pk, "name": "should-be-dropped"},
    )
    assert r_nonstrict.status_code == 200
    with context(tenant_a):
        rec.refresh_from_db()
        assert rec.unit_id == unit_dst.pk
        assert rec.name == "before-move"
        # Move back to unit_src for strict test
        rec.unit = unit_src
        rec.save(update_fields=["unit"])

    # Strict unit move rejects `name` (not permitted in unit_dst) with 400
    r_strict = _call(
        StrictRecordDetailUpdate.as_view(),
        (tenant_a, membership_a),
        users[0],
        "patch",
        pk=rec.pk,
        data={"unit": unit_dst.pk, "name": "should-fail-400"},
    )
    assert r_strict.status_code == 400
    assert "name" in r_strict.data

    # Explicit read_permission/write_permission + no-request context pass-through
    class ExplicitPermSerializer(
        TenantPlaneSerializerMixin, serializers.ModelSerializer[UnitRecord]
    ):
        read_permission = READ
        write_permission = WRITE

        class Meta:
            model = UnitRecord
            fields = ["id", "name", "unit"]

    no_req_ser = ExplicitPermSerializer(rec)
    assert no_req_ser.data["name"] == "before-move"
    with context(tenant_a):
        no_req_val = ExplicitPermSerializer(data={"name": "plain", "unit": unit_src.pk})
        assert no_req_val.is_valid(raise_exception=True)
    assert no_req_ser._resolve_read_permission(None, None) == READ
    assert no_req_ser._resolve_write_permission(None, None) == WRITE
    assert FieldAwareRecordSerializer()._resolve_write_permission(None, None) is None
    assert (
        FieldAwareRecordSerializer()._resolve_read_permission(
            type("V", (), {"required_permission": READ})(), None
        )
        == READ
    )
    assert (
        FieldAwareRecordSerializer()._resolve_read_permission(
            type("V", (), {"required_permissions": {"post": WRITE}})(), None
        )
        is None
    )
