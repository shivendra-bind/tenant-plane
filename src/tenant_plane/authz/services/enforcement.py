"""Service-layer authorization helpers (WDS 4-layer Service Pattern for Django).

Enforces field stripping -> candidate construction -> authorization (including unit
container, destination-unit reassignment, and cross-unit field intersection checks) in
one reusable boundary.
"""

from __future__ import annotations

import copy
from collections.abc import Mapping
from typing import Any, TypeVar

from django.db.models import ForeignKey, Model

from tenant_plane.authz.ability import AuthorizationError, permissions_for
from tenant_plane.authz.types import Decision, PolicyBackend, ResourceRef
from tenant_plane.org.models import OrgUnit
from tenant_plane.tenancy.context import Context

M = TypeVar("M", bound=Model)

_PROTECTED_FIELDS = frozenset({"tenant", "tenant_id"})


def _has_org_unit_fk(model_cls: type[Model]) -> bool:
    """Return True only if ``model_cls`` has a concrete ForeignKey ``unit`` pointing to ``OrgUnit``."""
    for f in model_cls._meta.concrete_fields:
        if f.name == "unit":
            return isinstance(f, ForeignKey) and getattr(f, "related_model", None) is OrgUnit
    return False


def _protected_fields_for_model(model_cls: type[Model]) -> frozenset[str]:
    """Return fields that untrusted client payloads may never supply on create or update."""
    protected = set(_PROTECTED_FIELDS) | {"id", "pk"}
    pk_field = model_cls._meta.pk
    if pk_field is not None:
        protected.add(pk_field.name)
        attname = getattr(pk_field, "attname", None)
        if attname:
            protected.add(attname)
    return frozenset(protected)


def _resolve_tenant_unit(tenant_id: Any, unit_or_id: Any) -> OrgUnit:
    if isinstance(unit_or_id, OrgUnit):
        if unit_or_id.tenant_id != tenant_id:
            raise AuthorizationError("Target unit does not belong to the active tenant")
        return unit_or_id
    if unit_or_id is None or isinstance(unit_or_id, bool):
        raise AuthorizationError("Invalid target unit")
    try:
        unit = OrgUnit._base_manager.filter(pk=unit_or_id, tenant_id=tenant_id).first()
    except (ValueError, TypeError) as exc:
        raise AuthorizationError("Invalid target unit") from exc
    if unit is None:
        raise AuthorizationError("Target unit does not belong to the active tenant")
    return unit


def _clone_model_instance(instance: M) -> M:
    """Shallow-copy a Django model with an isolated ``_state`` and ``fields_cache``."""
    cloned = copy.copy(instance)
    state = getattr(instance, "_state", None)
    if state is not None:
        cloned_state = copy.copy(state)
        fields_cache = getattr(state, "fields_cache", None)
        if isinstance(fields_cache, dict):
            cloned_state.fields_cache = dict(fields_cache)
        cloned._state = cloned_state
    return cloned


def _clone_with_unit(instance: M, new_unit: OrgUnit | None) -> M:
    cloned = _clone_model_instance(instance)
    cloned.unit = new_unit  # type: ignore[attr-defined]
    cloned.unit_id = new_unit.pk if new_unit is not None else None  # type: ignore[attr-defined]
    return cloned


def _extract_normalized_unit(
    tenant_id: Any,
    payload: dict[str, Any],
) -> tuple[bool, OrgUnit | None]:
    """Normalize ``unit`` and ``unit_id`` together, rejecting conflicting or foreign units."""
    has_unit = "unit" in payload
    has_unit_id = "unit_id" in payload
    if not has_unit and not has_unit_id:
        return (False, None)

    resolved_from_unit: OrgUnit | None = None
    if has_unit and payload["unit"] is not None:
        resolved_from_unit = _resolve_tenant_unit(tenant_id, payload["unit"])

    resolved_from_id: OrgUnit | None = None
    if has_unit_id and payload["unit_id"] is not None:
        resolved_from_id = _resolve_tenant_unit(tenant_id, payload["unit_id"])

    if has_unit and has_unit_id:
        pk_a = resolved_from_unit.pk if resolved_from_unit is not None else None
        pk_b = resolved_from_id.pk if resolved_from_id is not None else None
        if pk_a != pk_b:
            raise AuthorizationError("Conflicting unit and unit_id values")

    resolved = resolved_from_unit if has_unit else resolved_from_id
    payload.pop("unit_id", None)
    payload["unit"] = resolved
    return (True, resolved)


def authorize(
    ctx: Context | None,
    permission: str,
    resource: ResourceRef | Any = None,
    *,
    field: str | None = None,
    backend: PolicyBackend | None = None,
) -> Decision:
    """Check ``permission`` (emitting audit signals) and raise ``AuthorizationError`` on deny."""
    return permissions_for(ctx, backend=backend).authorize(
        permission, resource=resource, field=field
    )


def prepare_create(
    ctx: Context | None,
    permission: str,
    model_cls: type[M],
    data: Mapping[str, Any],
    *,
    defaults: Mapping[str, Any] | None = None,
    backend: PolicyBackend | None = None,
) -> M:
    """Strip unpermitted input fields, build an unsaved candidate instance, and authorize it.

    ``defaults`` provides server-controlled fields and fallbacks (e.g. ``unit``, ``creator``,
    default ``status``). User-supplied fields in ``data`` are filtered through
    ``pick_permitted_fields()`` in the target unit's scope (and re-filtered if ``unit`` changes),
    applied over ``defaults``, and the complete candidate entity is verified with ``authorize()``.
    """
    if ctx is None or ctx.membership is None:
        raise AuthorizationError("An active context with a membership is required")

    perms = permissions_for(ctx, backend=backend)
    model_field_names = {f.name for f in model_cls._meta.concrete_fields} | {
        getattr(f, "attname", "") for f in model_cls._meta.concrete_fields
    }
    has_unit_fk = _has_org_unit_fk(model_cls)
    protected = _protected_fields_for_model(model_cls)

    seed_kwargs: dict[str, Any] = {}
    if "tenant" in model_field_names:
        seed_kwargs["tenant"] = ctx.tenant

    for key, val in (defaults or {}).items():
        if key not in _PROTECTED_FIELDS:
            seed_kwargs[key] = val

    if has_unit_fk:
        has_default_unit, default_unit = _extract_normalized_unit(ctx.tenant.pk, seed_kwargs)
        if not has_default_unit:
            data_unit_probe = {k: v for k, v in data.items() if k in {"unit", "unit_id"}}
            has_data_unit, data_unit = _extract_normalized_unit(ctx.tenant.pk, data_unit_probe)
            if has_data_unit and data_unit is not None:
                seed_kwargs["unit"] = data_unit
        elif default_unit is None:
            seed_kwargs.pop("unit", None)

    seed = model_cls(**seed_kwargs)
    seed_unit_id = getattr(seed, "unit_id", None) if has_unit_fk else None
    restricted = {
        k: v
        for k, v in perms.pick_permitted_fields(permission, data, resource=seed).items()
        if k not in protected and k in model_field_names
    }

    if has_unit_fk:
        has_new_unit, new_unit = _extract_normalized_unit(ctx.tenant.pk, restricted)
        new_unit_id = new_unit.pk if new_unit is not None else None
        if has_new_unit and new_unit_id != seed_unit_id:
            dest_seed = _clone_with_unit(seed, new_unit)
            restricted = {
                k: v
                for k, v in perms.pick_permitted_fields(
                    permission, restricted, resource=dest_seed
                ).items()
                if k not in protected and k in model_field_names
            }

    final_kwargs = dict(seed_kwargs)
    final_kwargs.update(restricted)
    candidate = model_cls(**final_kwargs)
    perms.authorize(permission, candidate)
    return candidate


def prepare_update(
    ctx: Context | None,
    permission: str,
    instance: M,
    data: Mapping[str, Any],
    *,
    verify_final_state: bool = False,
    backend: PolicyBackend | None = None,
) -> dict[str, Any]:
    """Authorize updating ``instance``, strip unpermitted fields, and guard cross-unit moves.

    Returns the dict of permitted field updates to apply to ``instance``. If ``unit`` or
    ``unit_id`` changes (including transitions to ``None``), authorization and field permissions
    are also verified on the destination unit without mutating ``instance`` in place.
    """
    if ctx is None or ctx.membership is None:
        raise AuthorizationError("An active context with a membership is required")

    perms = permissions_for(ctx, backend=backend)
    perms.authorize(permission, instance)

    model_cls = type(instance)
    has_unit_fk = _has_org_unit_fk(model_cls)
    protected = _protected_fields_for_model(model_cls)

    restricted = {
        k: v
        for k, v in perms.pick_permitted_fields(permission, data, resource=instance).items()
        if k not in protected
    }
    if not restricted:
        return {}

    has_unit_change = False
    resolved_unit: OrgUnit | None = None
    if has_unit_fk:
        current_unit_id = getattr(instance, "unit_id", None)
        has_unit_key, resolved_unit = _extract_normalized_unit(ctx.tenant.pk, restricted)
        if has_unit_key:
            new_unit_id = resolved_unit.pk if resolved_unit is not None else None
            if new_unit_id != current_unit_id:
                has_unit_change = True

    if has_unit_change:
        moved = _clone_with_unit(instance, resolved_unit)
        perms.authorize(permission, moved)
        restricted = {
            k: v
            for k, v in perms.pick_permitted_fields(permission, restricted, resource=moved).items()
            if k not in protected
        }

    if verify_final_state:
        candidate = (
            _clone_with_unit(instance, resolved_unit)
            if has_unit_change
            else _clone_model_instance(instance)
        )
        for key, val in restricted.items():
            setattr(candidate, key, val)
        perms.authorize(permission, candidate)

    return restricted
