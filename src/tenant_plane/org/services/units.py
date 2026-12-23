from __future__ import annotations

from typing import Any, cast

from django.db import transaction

from tenant_plane.org.signals import unit_moved
from tenant_plane.tenancy.context import context
from tenant_plane.tenancy.models import TenantMismatchError


@transaction.atomic
def create_unit(
    *, tenant: Any, kind: str, name: str, parent: Any | None = None, **kwargs: Any
) -> Any:
    if "path" in kwargs:
        raise ValueError("OrgUnit.path is derived and cannot be supplied")
    if parent is not None and parent.tenant_id != tenant.pk:
        raise ValueError("A unit parent must belong to the same tenant")
    model = type(parent) if parent is not None else None
    if model is None:
        from tenant_plane.org.models import OrgUnit

        model = OrgUnit
    with context(tenant):
        unit = cast(Any, model.objects).create(
            tenant=tenant,
            parent=parent,
            kind=kind,
            name=name,
            status=kwargs.pop("status", "active"),
            attrs=kwargs.pop("attrs", {}),
            valid=kwargs.pop("valid", None),
            **kwargs,
        )
    return unit


@transaction.atomic
def move_unit(unit: Any, *, new_parent: Any | None = None, ctx: Any = None) -> Any:
    """Move ``unit`` under ``new_parent``. ``ctx`` (optional) identifies the actor for audit."""
    if ctx is not None:
        if ctx.tenant.pk != unit.tenant_id:
            raise TenantMismatchError("Context tenant does not match unit tenant")
        if ctx.membership is not None and ctx.membership.tenant_id != unit.tenant_id:
            raise TenantMismatchError("Context membership does not belong to unit tenant")
    tenant_id = unit.tenant_id
    tenant_model = type(unit)._meta.get_field("tenant").remote_field.model
    tenant = tenant_model._base_manager.select_for_update().get(pk=tenant_id)
    with context(tenant):
        return _move_unit_in_context(unit, tenant, new_parent, ctx)


def _move_unit_in_context(unit: Any, tenant: Any, new_parent: Any | None, ctx: Any = None) -> Any:
    tenant_id = tenant.pk
    model = type(unit)
    unit = model.objects.unscoped().select_for_update().get(pk=unit.pk)
    if new_parent is not None:
        new_parent = model.objects.unscoped().select_for_update().get(pk=new_parent.pk)
        if new_parent.tenant_id != tenant_id:
            raise ValueError("A unit parent must belong to the same tenant")

    if new_parent is not None and new_parent.pk == unit.pk:
        raise ValueError("A unit cannot be its own parent")

    old_path = str(unit.path)
    if new_parent is not None and (
        str(new_parent.path) == old_path or str(new_parent.path).startswith(f"{old_path}.")
    ):
        raise ValueError("A unit cannot be moved inside its own subtree")

    old_parent_id = unit.parent_id
    new_parent_id = new_parent.pk if new_parent is not None else None
    if old_parent_id == new_parent_id:
        return unit

    unit.parent = new_parent
    unit.save(update_fields=["parent"])
    label = f"u{unit.pk}"
    new_base = "" if new_parent is None else str(new_parent.path)
    new_root = label if not new_base else f"{new_base}.{label}"

    model.objects.unscoped().filter(pk=unit.pk).update(path=new_root)
    from django.db import connection

    table_name = connection.ops.quote_name(model._meta.db_table)
    suffix_sql = "subpath(path, nlevel(%s::ltree))"
    descendant_prefix = new_root
    with connection.cursor() as cursor:
        cursor.execute(
            f"""
            UPDATE {table_name}
               SET path = %s::ltree || {suffix_sql}
             WHERE tenant_id = %s
               AND path <@ %s::ltree
               AND id <> %s
            """,
            [descendant_prefix, old_path, tenant_id, old_path, unit.pk],
        )

    unit.path = new_root
    unit.refresh_from_db(fields=["parent", "path"])

    from tenant_plane.org.services.versions import bump_grants_version

    bump_grants_version(tenant)
    unit_moved.send(
        sender=model,
        ctx=ctx,
        unit=unit,
        old_parent_id=old_parent_id,
        new_parent_id=new_parent.pk if new_parent else None,
    )
    return unit
