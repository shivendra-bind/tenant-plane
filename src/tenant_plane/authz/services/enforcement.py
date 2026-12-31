"""Service-layer authorization helpers (WDS 4-layer Service Pattern for Django).

Enforces field stripping -> candidate construction -> authorization (including unit
container, destination-unit reassignment, and cross-unit field intersection checks) in
one reusable boundary.
"""

from __future__ import annotations

import copy
from collections.abc import Callable, Mapping
from decimal import ROUND_HALF_UP, Decimal
from typing import Any, TypeVar

from django.core.exceptions import ValidationError as DjangoValidationError
from django.db.models import AutoField, DecimalField, ForeignKey, Model, OneToOneField, QuerySet
from django.db.models.fields import NOT_PROVIDED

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


def _has_generated_pk(model_cls: type[Model]) -> bool:
    """Return True if the server, not the caller, supplies this model's primary key."""
    pk_field: Any = model_cls._meta.pk
    if isinstance(pk_field, OneToOneField):
        return bool(pk_field.remote_field.parent_link)
    return (
        isinstance(pk_field, AutoField)
        or bool(pk_field.has_default())
        or getattr(pk_field, "db_default", NOT_PROVIDED) is not NOT_PROVIDED
    )


def _protected_fields_for_model(
    model_cls: type[Model], *, creating: bool = False
) -> frozenset[str]:
    """Return fields that untrusted client payloads may never supply.

    A primary key that callers choose themselves (a natural key) is accepted on create only.
    """
    protected = set(_PROTECTED_FIELDS) | {"pk"}
    pk_field: Any = model_cls._meta.pk
    if not creating or _has_generated_pk(model_cls):
        protected |= {"id", pk_field.name, pk_field.attname}
    return frozenset(protected)


def _concrete_fields(model_cls: type[Model]) -> dict[str, Any]:
    """Map every concrete field's ``name`` and ``attname`` to the field."""
    fields: dict[str, Any] = {}
    for f in model_cls._meta.concrete_fields:
        fields[f.name] = f
        fields[f.attname] = f
    return fields


def _aliases_of(fields: Mapping[str, Any], key: str) -> frozenset[str]:
    """Return both names of the field behind ``key`` (``creator`` and ``creator_id``)."""
    field = fields.get(key)
    return frozenset({key}) if field is None else frozenset({field.name, field.attname})


def _assert_related_in_tenant(tenant_id: Any, field: Any, value: Any) -> Any:
    """Return the row ``value`` refers to, refusing one that belongs to another tenant.

    ``value`` is an instance or the key a foreign key ``field`` stores. Rows of models without a
    ``tenant`` are not checked, and a shared row (nullable ``tenant`` left empty) is accepted.
    """
    related = field.related_model
    tenant_field = next((f for f in related._meta.concrete_fields if f.name == "tenant"), None)
    if isinstance(value, Model):
        row: Any = value
    else:
        target = "pk" if field.many_to_many else field.target_field.attname
        try:
            row = related._base_manager.filter(**{target: value}).first()
        except (DjangoValidationError, ValueError, TypeError) as exc:
            raise AuthorizationError(f"Invalid value for {field.name!r}") from exc
    if tenant_field is None:
        return row
    owner = getattr(row, "tenant_id", None)
    if row is None or (owner != tenant_id and not (owner is None and tenant_field.null)):
        raise AuthorizationError(f"{field.name!r} does not belong to the active tenant")
    return row


def _check_related_values(tenant_id: Any, model_cls: type[Model], data: Mapping[str, Any]) -> None:
    """Refuse foreign keys and many-to-many values in ``data`` that point at another tenant."""
    fields = _concrete_fields(model_cls)
    many = {f.name: f for f in model_cls._meta.many_to_many}
    for key, value in data.items():
        if value is None:
            continue
        if isinstance(fields.get(key), ForeignKey):
            _assert_related_in_tenant(tenant_id, fields[key], value)
        elif key in many and isinstance(value, (list, tuple, set, QuerySet)):
            for item in value:
                _assert_related_in_tenant(tenant_id, many[key], item)


def _clean_payload(
    tenant_id: Any,
    model_cls: type[Model],
    data: Mapping[str, Any],
    *,
    creating: bool,
) -> dict[str, Any]:
    """Reduce untrusted ``data`` to writable model fields holding the values the row would store.

    Rules must see the stored form: a UUID without dashes or a date like ``2026-9-30`` would
    otherwise differ from the rule's value and still end up in the database as that value.
    ``unit`` is left to :func:`_extract_normalized_unit`.
    """
    fields = _concrete_fields(model_cls)
    protected = _protected_fields_for_model(model_cls, creating=creating)
    unit_keys = {"unit", "unit_id"} if _has_org_unit_fk(model_cls) else set()
    cleaned: dict[str, Any] = {}
    errors: dict[str, Any] = {}
    for key, value in data.items():
        field = fields.get(key)
        if field is None or key in protected:
            continue
        if value is None or key in unit_keys or hasattr(value, "resolve_expression"):
            cleaned[key] = value
        elif isinstance(field, ForeignKey):
            row = _assert_related_in_tenant(tenant_id, field, value)
            if key == field.name:
                if row is None:
                    raise AuthorizationError(f"{key!r} does not refer to an existing row")
                cleaned[key] = row
            else:
                cleaned[key] = (
                    getattr(value, field.target_field.attname)
                    if isinstance(value, Model)
                    else field.target_field.to_python(value)
                )
        else:
            try:
                converted = field.to_python(value)
                if isinstance(field, DecimalField) and converted is not None:
                    step = Decimal(1).scaleb(-(field.decimal_places or 0))
                    converted = converted.quantize(step, rounding=ROUND_HALF_UP)
                cleaned[key] = converted
            except DjangoValidationError as exc:
                errors[key] = exc.messages
            except (ValueError, TypeError, ArithmeticError):
                errors[key] = [f"Invalid value for {key!r}"]
    if errors:
        raise DjangoValidationError(errors)

    for key in list(cleaned):
        field = fields[key]
        if key != field.attname or field.name == field.attname or key in unit_keys:
            continue
        if field.name in cleaned:
            instance = cleaned[field.name]
            stored = None if instance is None else getattr(instance, field.target_field.attname)
            if stored != cleaned[key]:
                raise AuthorizationError(f"Conflicting {field.name} and {key} values")
            del cleaned[key]
    return cleaned


def _build_candidate(
    model_cls: type[M], server: Mapping[str, Any], submitted: Mapping[str, Any]
) -> M:
    """Build an unsaved instance from server values with the submitted values over them."""
    fields = _concrete_fields(model_cls)
    replaced = {alias for key in submitted for alias in _aliases_of(fields, key)}
    kwargs = {k: v for k, v in server.items() if k in fields and k not in replaced}
    kwargs.update({k: v for k, v in submitted.items() if k in fields})
    return model_cls(**kwargs)


def _settle_submitted_fields(
    submitted: Mapping[str, Any],
    *,
    build: Callable[[Mapping[str, Any]], Any],
    allowed_for: Callable[[Any, Mapping[str, Any]], frozenset[str] | None],
    row_allowed: Callable[[Any], bool],
) -> dict[str, Any]:
    """Return the ``submitted`` fields that may be written to a new row.

    Rules are evaluated on the row as it would be saved. Dropping a field changes that row, which
    can take away the permission for another field, so this repeats until nothing more is dropped.

    If the row itself is refused, only fields that would be forbidden on the server's own version
    of it are dropped. Otherwise the fields are kept, for the final check to refuse the create
    instead of saving a row emptied of what the caller sent.
    """
    kept = dict(submitted)
    while kept:
        candidate = build(kept)
        allowed = allowed_for(candidate, kept)
        if not allowed and allowed is not None and not row_allowed(candidate):
            base = build({})
            if not row_allowed(base):
                break
            allowed = allowed_for(base, kept)
        if allowed is None:
            break
        remaining = {k: v for k, v in kept.items() if k in allowed}
        if len(remaining) == len(kept):
            break
        kept = remaining
    return kept


def _resolve_tenant_unit(tenant_id: Any, unit_or_id: Any) -> OrgUnit:
    if isinstance(unit_or_id, OrgUnit):
        if unit_or_id.tenant_id != tenant_id:
            raise AuthorizationError("Target unit does not belong to the active tenant")
        return unit_or_id
    if unit_or_id is None or isinstance(unit_or_id, bool):
        raise AuthorizationError("Invalid target unit")
    try:
        unit = OrgUnit._base_manager.filter(pk=unit_or_id, tenant_id=tenant_id).first()
    except (DjangoValidationError, ValueError, TypeError) as exc:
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
    default ``status``). Fields in ``data`` are converted to what the columns store, checked to
    refer to rows of the active tenant, applied over ``defaults`` and filtered by the field rules
    that hold for the resulting row, which is then verified with ``authorize()``.

    Raises ``AuthorizationError`` if the create is refused and Django's ``ValidationError`` if a
    value does not fit its field.
    """
    if ctx is None or ctx.membership is None:
        raise AuthorizationError("An active context with a membership is required")

    perms = permissions_for(ctx, backend=backend)
    fields = _concrete_fields(model_cls)
    has_unit_fk = _has_org_unit_fk(model_cls)

    server: dict[str, Any] = {
        k: v for k, v in (defaults or {}).items() if k not in _PROTECTED_FIELDS
    }
    if "tenant" in fields:
        server["tenant"] = ctx.tenant
    submitted = _clean_payload(ctx.tenant.pk, model_cls, data, creating=True)

    if has_unit_fk:
        has_default_unit, default_unit = _extract_normalized_unit(ctx.tenant.pk, server)
        has_data_unit, data_unit = _extract_normalized_unit(ctx.tenant.pk, submitted)
        if has_default_unit and default_unit is None:
            del server["unit"]
        if not has_default_unit and has_data_unit:
            # Without a default, the submitted unit is the container the create is authorized in.
            del submitted["unit"]
            if data_unit is not None:
                server["unit"] = data_unit

    kept = _settle_submitted_fields(
        submitted,
        build=lambda values: _build_candidate(model_cls, server, values),
        allowed_for=lambda row, values: perms.permitted_fields(
            permission, row, all_fields=tuple(values)
        ),
        row_allowed=lambda row: perms.can(permission, row),
    )
    candidate = _build_candidate(model_cls, server, kept)
    perms.authorize(permission, candidate)

    if not _has_generated_pk(model_cls):
        # save() would silently overwrite an existing row that has the same key.
        if candidate.pk in (None, ""):
            raise AuthorizationError("A primary key value is required")
        if model_cls._base_manager.filter(pk=candidate.pk).exists():
            raise AuthorizationError("A row with this primary key already exists")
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

    Keys that are not fields of the model are dropped. Values are converted to what the columns
    store and must refer to rows of the active tenant (see :func:`prepare_create`).
    """
    if ctx is None or ctx.membership is None:
        raise AuthorizationError("An active context with a membership is required")

    perms = permissions_for(ctx, backend=backend)
    perms.authorize(permission, instance)

    model_cls = type(instance)
    has_unit_fk = _has_org_unit_fk(model_cls)
    submitted = _clean_payload(ctx.tenant.pk, model_cls, data, creating=False)
    restricted = perms.pick_permitted_fields(permission, submitted, resource=instance)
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
        restricted = perms.pick_permitted_fields(permission, restricted, resource=moved)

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
