"""DRF serializer mixin for field-level read/write permissions and unit-scoped mutations."""

from __future__ import annotations

from collections.abc import Iterable, Iterator, Mapping
from contextlib import contextmanager
from typing import Any

from django.db import transaction
from rest_framework import serializers
from rest_framework.fields import empty

from tenant_plane.api import (
    AuthorizationError,
    Context,
    TenantScopedModel,
    authorize,
    current_context,
    permissions_for,
    permitted_fields,
)
from tenant_plane.authz.services.enforcement import (
    _PROTECTED_FIELDS,
    _aliases_of,
    _build_candidate,
    _check_related_values,
    _clone_with_unit,
    _concrete_fields,
    _extract_normalized_unit,
    _has_org_unit_fk,
    _protected_fields_for_model,
    _settle_submitted_fields,
)
from tenant_plane.contrib.drf.permissions import active_context, required_permission


def _serializer_field_aliases(serializer: Any) -> dict[str, frozenset[str]]:
    """Map external DRF field names to simple ``source=`` model field names and vice versa."""
    aliases: dict[str, set[str]] = {}
    fields = getattr(serializer, "fields", None)
    if not isinstance(fields, Mapping):
        return {}
    for ext_name, field_obj in fields.items():
        source = getattr(field_obj, "source", None)
        if (
            isinstance(source, str)
            and source
            and source != "*"
            and "." not in source
            and source != ext_name
        ):
            group = {ext_name, source}
            aliases.setdefault(ext_name, set()).update(group)
            aliases.setdefault(source, set()).update(group)
    return {k: frozenset(v) for k, v in aliases.items()}


class TenantPlaneSerializerMixin:
    """Enforces field-level permissions and candidate/unit authorization on DRF ModelSerializers.

    - **What counts as client input**: a value whose field is present in the request. Values from
      ``save(**kwargs)``, ``HiddenField``, or a ``default=`` for an omitted field come from the
      server and are not subject to field permissions (an omitted field's default is still not
      written over a value the member may not change).
    - **Field protection** (``validate``, repeated in ``create``/``update``): strips unpermitted
      fields (or raises ``ValidationError`` when ``strict_field_permissions = True``), always
      strips ``tenant``/``tenant_id``, and refuses related rows of another tenant.
    - **Create authorization** (``create``): evaluates the rules on the row as it would be saved,
      including ``save()`` kwargs, and runs ``authorize()`` on it before inserting.
    - **Update & unit-reassignment authorization** (``update``): verifies ``authorize()`` on
      the existing instance AND on the destination unit (plus destination field intersection)
      whenever ``unit`` changes (including transitions to ``None``).
    - **Saving without a request**: uses ``current_context()`` and ``write_permission``, and is
      refused if either is missing. In a view, always pass ``context`` (or use
      ``self.get_serializer()``).
    - **Read-side field redaction** (``to_representation``): removes fields not permitted by
      ``permitted_fields()`` without emitting ``DecisionLog`` audit noise, failing closed if a
      request has no active context.
    """

    read_permission: str | None = None
    write_permission: str | None = None
    strict_field_permissions: bool = False

    def _resolve_write_permission(self, view: Any, request: Any) -> str | None:
        if self.write_permission:
            return self.write_permission
        if view is not None and request is not None:
            return required_permission(view, request)
        return None

    def _resolve_read_permission(self, view: Any, request: Any) -> str | None:
        if self.read_permission:
            return self.read_permission
        if view is not None:
            mapping = getattr(view, "required_permissions", None)
            if isinstance(mapping, dict):
                for key in ("retrieve", "list", "get"):
                    if key in mapping:
                        return str(mapping[key])
                return None
            code = getattr(view, "required_permission", None)
            if code:
                return str(code)
        return None

    @classmethod
    def many_init(cls, *args: Any, **kwargs: Any) -> Any:
        """Tell the child which values ``ListSerializer.save(**kwargs)`` supplied."""
        list_serializer: Any = super().many_init(*args, **kwargs)  # type: ignore[misc]
        list_save = list_serializer.save

        def save(**save_kwargs: Any) -> Any:
            with list_serializer.child._tp_saving(save_kwargs):
                return list_save(**save_kwargs)

        list_serializer.save = save
        return list_serializer

    @contextmanager
    def _tp_saving(self, save_kwargs: Mapping[str, Any]) -> Iterator[None]:
        previous: frozenset[str] = getattr(self, "_tp_server_fields", frozenset())
        self._tp_server_fields = frozenset(save_kwargs)
        self._tp_create_checked = False
        request = (getattr(self, "context", {}) or {}).get("request")
        creating = getattr(self, "instance", None) is None
        try:
            with transaction.atomic():
                yield
                # TenantPlanePermission let this request through on the promise of a check here.
                deferred = getattr(request, "_tp_create_deferred", False)
                if creating and deferred and not self._tp_create_checked:
                    raise AuthorizationError(
                        f"{type(self).__name__} saved a new row without authorizing it; "
                        "an overridden create() must call super().create()"
                    )
        finally:
            self._tp_server_fields = previous

    def _tp_authority(self) -> tuple[Context, str]:
        """Return the context and write permission, refusing when either is unknown."""
        context_dict: dict[str, Any] = getattr(self, "context", {}) or {}
        request = context_dict.get("request")
        if request is None:
            ctx = current_context()
            code = self.write_permission
        else:
            ctx = active_context(request)
            code = self._resolve_write_permission(context_dict.get("view"), request)
        if ctx is None or ctx.membership is None or code is None:
            raise AuthorizationError("Active context and declared permission are required")
        return ctx, code

    def _tp_model(self) -> Any:
        return getattr(getattr(self, "Meta", None), "model", None)

    def to_internal_value(self, data: Any) -> Any:
        """Record which fields the request really contains, before defaults are filled in."""
        value = super().to_internal_value(data)  # type: ignore[misc]
        provided: set[str] = set()
        hidden: set[str] = set()
        omitted: set[str] = set()
        for field in self._writable_fields:  # type: ignore[attr-defined]
            if not field.source_attrs:
                continue
            key = field.source_attrs[0]
            if isinstance(field, serializers.HiddenField):
                hidden.add(key)
            elif field.get_value(data) is empty:
                omitted.add(key)
            else:
                provided.add(key)
        # One child validates every item of a list. A key sent for any item counts as client input
        # for all of them, so an item can never borrow another item's trust.
        in_list = isinstance(getattr(self, "parent", None), serializers.ListSerializer)
        if in_list:
            provided |= getattr(self, "_tp_provided", frozenset())
        else:
            self._tp_client_fields: frozenset[str] | None = None
        self._tp_provided = frozenset(provided)
        self._tp_hidden = frozenset(hidden - provided)
        self._tp_omitted = frozenset(omitted - provided)
        return value

    def _tp_split(self, validated_data: Mapping[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
        """Split ``validated_data`` into what the client sent and what the server set."""
        server_keys: frozenset[str] = getattr(self, "_tp_server_fields", frozenset())
        defaults: frozenset[str] = getattr(self, "_tp_hidden", frozenset()) | getattr(
            self, "_tp_omitted", frozenset()
        )
        # Keys added by a subclass after our validate() ran are the server's.
        seen: frozenset[str] | None = getattr(self, "_tp_client_fields", None)
        client: dict[str, Any] = {}
        server: dict[str, Any] = {}
        for key, value in validated_data.items():
            from_server = (
                key in server_keys or key in defaults or (seen is not None and key not in seen)
            )
            (server if from_server else client)[key] = value
        model = self._tp_model()
        if model is not None:
            fields = _concrete_fields(model)
            taken = {alias for key in server_keys for alias in _aliases_of(fields, key)}
            client = {k: v for k, v in client.items() if k not in taken}
        return client, server

    def _tp_allowed(
        self, ctx: Context, code: str, resource: Any, keys: Iterable[str]
    ) -> frozenset[str] | None:
        return permitted_fields(
            ctx,
            code,
            resource,
            all_fields=tuple(keys),
            field_aliases=_serializer_field_aliases(self),
        )

    def _tp_reject_if_strict(self, dropped: Iterable[str]) -> None:
        names = sorted(dropped)
        if self.strict_field_permissions and names:
            raise serializers.ValidationError(
                {k: "You do not have permission to modify this field." for k in names}
            )

    def _tp_settle_create(
        self,
        ctx: Context,
        code: str,
        model: Any,
        client: dict[str, Any],
        server: dict[str, Any],
        *,
        final: bool,
    ) -> dict[str, Any]:
        """Return the client fields that may be written to the new row.

        With ``final=False`` (validation, before ``save()`` kwargs are known) a refused row keeps
        its fields, because the missing kwargs may be what makes it acceptable.
        """
        perms = permissions_for(ctx)
        if not final and not perms.can(code, _build_candidate(model, server, client)):
            return client
        kept = _settle_submitted_fields(
            client,
            build=lambda values: _build_candidate(model, server, values),
            allowed_for=lambda row, values: self._tp_allowed(ctx, code, row, values),
            row_allowed=lambda row: perms.can(code, row),
        )
        self._tp_reject_if_strict(set(client) - set(kept))
        return kept

    def _tp_filter_update(
        self,
        ctx: Context,
        code: str,
        resource: Any,
        client: dict[str, Any],
        server: dict[str, Any],
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        """Drop fields that may not be changed on ``resource``."""
        omitted: frozenset[str] = getattr(self, "_tp_omitted", frozenset())
        save_kwargs: frozenset[str] = getattr(self, "_tp_server_fields", frozenset())
        fallback = {k for k in server if k in omitted and k not in save_kwargs}
        allowed = self._tp_allowed(ctx, code, resource, [*client, *fallback])
        if allowed is None:
            return client, server
        self._tp_reject_if_strict(set(client) - allowed)
        return (
            {k: v for k, v in client.items() if k in allowed},
            {k: v for k, v in server.items() if k not in fallback or k in allowed},
        )

    def validate(self, attrs: dict[str, Any]) -> dict[str, Any]:
        validated: dict[str, Any] = super().validate(attrs)  # type: ignore[misc]
        context_dict: dict[str, Any] = getattr(self, "context", {}) or {}
        if context_dict.get("request") is None:
            return validated  # create() and update() decide

        ctx, code = self._tp_authority()
        instance = getattr(self, "instance", None)
        model = self._tp_model()
        in_list = isinstance(getattr(self, "parent", None), serializers.ListSerializer)
        seen: frozenset[str] = (
            (getattr(self, "_tp_client_fields", None) or frozenset()) if in_list else frozenset()
        )
        self._tp_client_fields = None
        client, server = self._tp_split(validated)
        protected = (
            _protected_fields_for_model(model, creating=instance is None)
            if model is not None
            else _PROTECTED_FIELDS
        )
        client = {k: v for k, v in client.items() if k not in protected}
        if model is not None:
            _check_related_values(ctx.tenant.pk, model, client)
            has_unit_field = _has_org_unit_fk(model)
            has_unit, unit = (
                _extract_normalized_unit(ctx.tenant.pk, client) if has_unit_field else (False, None)
            )
            if instance is not None:
                client, server = self._tp_filter_update(ctx, code, instance, client, server)
            elif has_unit or "unit" in server or not has_unit_field:
                known = dict(server)
                if has_unit:
                    # The unit is the container the create is authorized in, not a content field.
                    del client["unit"]
                    known["unit"] = unit
                if issubclass(model, TenantScopedModel):
                    known["tenant"] = ctx.tenant
                client = self._tp_settle_create(ctx, code, model, client, known, final=False)
                if has_unit:
                    client["unit"] = unit
        self._tp_client_fields = seen | frozenset(client)
        return {**server, **client}

    def save(self, **kwargs: Any) -> Any:
        with self._tp_saving(kwargs):
            return super().save(**kwargs)  # type: ignore[misc]

    def create(self, validated_data: dict[str, Any]) -> Any:
        ctx, code = self._tp_authority()
        model = self._tp_model()
        if model is None:
            authorize(ctx, code, None)
            self._tp_create_checked = True
            return super().create(validated_data)  # type: ignore[misc]

        client, server = self._tp_split(validated_data)
        protected = _protected_fields_for_model(model, creating=True)
        client = {k: v for k, v in client.items() if k not in protected}
        _check_related_values(ctx.tenant.pk, model, client)
        if _has_org_unit_fk(model):
            _extract_normalized_unit(ctx.tenant.pk, server)
            has_unit, unit = _extract_normalized_unit(ctx.tenant.pk, client)
            if has_unit:
                # The unit is the container the create is authorized in, not a content field.
                del client["unit"]
                server["unit"] = unit
        if issubclass(model, TenantScopedModel):
            server["tenant"] = ctx.tenant
        client = self._tp_settle_create(ctx, code, model, client, server, final=True)
        authorize(ctx, code, _build_candidate(model, server, client))
        self._tp_create_checked = True
        return super().create({**server, **client})  # type: ignore[misc]

    def update(self, instance: Any, validated_data: dict[str, Any]) -> Any:
        ctx, code = self._tp_authority()
        model = self._tp_model() or type(instance)
        client, server = self._tp_split(validated_data)
        protected = _protected_fields_for_model(model)
        client = {k: v for k, v in client.items() if k not in protected}
        _check_related_values(ctx.tenant.pk, model, client)

        authorize(ctx, code, instance)
        if _has_org_unit_fk(model):
            _extract_normalized_unit(ctx.tenant.pk, server)
            _extract_normalized_unit(ctx.tenant.pk, client)
        client, server = self._tp_filter_update(ctx, code, instance, client, server)
        merged = {**server, **client}
        if _has_org_unit_fk(model) and "unit" in merged:
            unit = merged["unit"]
            if (unit.pk if unit is not None else None) != getattr(instance, "unit_id", None):
                moved = _clone_with_unit(instance, unit)
                authorize(ctx, code, moved)
                client, server = self._tp_filter_update(ctx, code, moved, client, server)
                merged = {**server, **client}
        return super().update(instance, merged)  # type: ignore[misc]

    def to_representation(self, instance: Any) -> dict[str, Any]:
        rep: dict[str, Any] = super().to_representation(instance)  # type: ignore[misc]
        context_dict: dict[str, Any] = getattr(self, "context", {}) or {}
        request = context_dict.get("request")
        view = context_dict.get("view")
        if request is None:
            return rep

        ctx = active_context(request)
        if ctx is None:
            raise AuthorizationError("Active context is required")

        read_code = self._resolve_read_permission(view, request)
        if read_code is None:
            return rep

        aliases = _serializer_field_aliases(self)
        allowed = permitted_fields(
            ctx,
            read_code,
            instance,
            all_fields=tuple(rep.keys()),
            field_aliases=aliases,
        )
        if allowed is None:
            return rep
        return {k: v for k, v in rep.items() if k in allowed}
