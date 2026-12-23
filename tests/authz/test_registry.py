from __future__ import annotations

import pytest
from django.core.management import call_command

from tenant_plane.authz.models import Permission, Role
from tenant_plane.authz.registry import PermissionRegistry, PermissionSpec, RoleTemplateSpec


def test_register_namespace_permissions_templates_and_predicates():
    reg = PermissionRegistry()
    pred = lambda ctx, resource: True

    reg.register(
        namespace="academics",
        permissions=[
            PermissionSpec("academics.offering.read"),
            PermissionSpec("academics.grade.write", delegable=False, sensitive=True),
        ],
        role_templates={
            "academics.instructor": RoleTemplateSpec(
                name="academics.instructor",
                permissions=("academics.offering.read", "academics.grade.write"),
                max_delegable=("academics.offering.read",),
            ),
        },
        predicates={"academics.offering.read": pred},
    )

    assert reg.get_permission("academics.offering.read").delegable is True
    assert reg.get_permission("academics.grade.write").sensitive is True
    assert reg.get_predicate("academics.offering.read") is pred
    assert "academics.instructor" in reg.get_role_templates()


def test_register_rejects_duplicate_namespace():
    reg = PermissionRegistry()
    reg.register(namespace="academics", permissions=[PermissionSpec("academics.offering.read")])

    with pytest.raises(ValueError, match="already registered"):
        reg.register(namespace="academics", permissions=[PermissionSpec("academics.roster.read")])


def test_register_rejects_duplicate_permission_code():
    reg = PermissionRegistry()
    with pytest.raises(ValueError, match="Duplicate permission"):
        reg.register(
            namespace="academics",
            permissions=[
                PermissionSpec("academics.offering.read"),
                PermissionSpec("academics.offering.read"),
            ],
        )


def test_register_rejects_invalid_permission_code_format():
    reg = PermissionRegistry()
    with pytest.raises(ValueError, match="namespace"):
        reg.register(namespace="academics", permissions=[PermissionSpec("other.offering.read")])

    with pytest.raises(ValueError, match="format"):
        reg.register(namespace="academics", permissions=[PermissionSpec("academics.onlytwo")])


@pytest.mark.django_db
def test_sync_permissions_command_syncs_permissions_and_system_role_templates():
    from tenant_plane.authz.registry import registry

    namespace = "sync_test_ns"
    try:
        registry.register(
            namespace=namespace,
            permissions=[
                PermissionSpec(f"{namespace}.item.read", delegable=True, sensitive=False),
                PermissionSpec(f"{namespace}.item.delete", delegable=False, sensitive=True),
            ],
            role_templates={
                f"{namespace}.editor": RoleTemplateSpec(
                    name=f"{namespace}.editor",
                    permissions=(f"{namespace}.item.read", f"{namespace}.item.delete"),
                    max_delegable=(f"{namespace}.item.read",),
                    tenant_wide=False,
                ),
            },
        )

        call_command("sync_permissions")

        read_perm = Permission.objects.get(code=f"{namespace}.item.read")
        delete_perm = Permission.objects.get(code=f"{namespace}.item.delete")
        assert read_perm.delegable is True
        assert delete_perm.delegable is False
        assert delete_perm.sensitive is True

        role = Role.objects.get(tenant=None, name=f"{namespace}.editor")
        assert set(role.permissions.values_list("code", flat=True)) == {
            f"{namespace}.item.read",
            f"{namespace}.item.delete",
        }
        assert set(role.max_delegable.values_list("code", flat=True)) == {
            f"{namespace}.item.read",
        }
    finally:
        registry.unregister(namespace)
