"""DRF serializer mixin for field-level read/write permissions and unit-scoped mutations."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from rest_framework import serializers

from tenant_plane.api import (
    AuthorizationError,
    TenantScopedModel,
    authorize,
    permitted_fields,
)
from tenant_plane.authz.services.enforcement import (
    _PROTECTED_FIELDS,
    _clone_with_unit,
    _extract_normalized_unit,
    _has_org_unit_fk,
    _protected_fields_for_model,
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

    - **Write-side field protection** (``validate``): strips unpermitted fields from incoming
      payloads via ``pick_permitted_fields`` (or raises ``ValidationError`` when
      ``strict_field_permissions = True``), while always stripping ``tenant``/``tenant_id`` and
      validating that any ``unit`` belongs to the active tenant.
    - **Create authorization** (``create``): injects ``tenant`` on ``TenantScopedModel``,
      re-checks field permissions after ``perform_create`` kwargs are merged, builds an unsaved
      candidate instance, and runs ``authorize()`` before inserting.
    - **Update & unit-reassignment authorization** (``update``): verifies ``authorize()`` on
      the existing instance AND on the destination unit (plus destination field intersection)
      whenever ``unit`` changes (including transitions to ``None``).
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

    def validate(self, attrs: dict[str, Any]) -> dict[str, Any]:
        validated: dict[str, Any] = super().validate(attrs)  # type: ignore[misc]
        context_dict: dict[str, Any] = getattr(self, "context", {}) or {}
        request = context_dict.get("request")
        view = context_dict.get("view")
        if request is None:
            return validated

        ctx = active_context(request)
        code = self._resolve_write_permission(view, request)
        if ctx is None or code is None:
            raise AuthorizationError("Active context and declared permission are required")

        instance = getattr(self, "instance", None)
        meta = getattr(self, "Meta", None)
        model = getattr(meta, "model", None)
        protected = _protected_fields_for_model(model) if model is not None else _PROTECTED_FIELDS
        for key in protected:
            validated.pop(key, None)

        has_unit_field = model is not None and _has_org_unit_fk(model)
        unit_preserved: tuple[bool, Any] = (False, None)
        if has_unit_field:
            unit_preserved = _extract_normalized_unit(ctx.tenant.pk, validated)

        target: Any = instance
        if target is None and model is not None:
            seed_kwargs: dict[str, Any] = {}
            field_names = {f.name for f in model._meta.concrete_fields}
            if "tenant" in field_names:
                seed_kwargs["tenant"] = ctx.tenant
            if has_unit_field and unit_preserved[0] and unit_preserved[1] is not None:
                seed_kwargs["unit"] = unit_preserved[1]
            target = model(**seed_kwargs)

        # Defer create field checks to create() if unit was not supplied yet (e.g. perform_create)
        if instance is None and has_unit_field and not unit_preserved[0]:
            self._tp_client_fields: frozenset[str] = frozenset(validated.keys())
            return validated

        aliases = _serializer_field_aliases(self)
        allowed = permitted_fields(
            ctx,
            code,
            target,
            all_fields=tuple(validated.keys()),
            field_aliases=aliases,
        )
        if self.strict_field_permissions:
            if allowed is not None:
                # On create, allow the scoping container `unit` even when allowlists list content fields.
                disallowed = [
                    k
                    for k in validated
                    if k not in allowed
                    and not (instance is None and has_unit_field and k == "unit")
                ]
                if disallowed:
                    raise serializers.ValidationError(
                        {k: "You do not have permission to modify this field." for k in disallowed}
                    )
            self._tp_client_fields = frozenset(validated.keys())
            return validated

        filtered = (
            dict(validated)
            if allowed is None
            else ({k: v for k, v in validated.items() if k in allowed} if allowed else {})
        )
        # Preserve the scoping container `unit` across validate() on create so create() can build
        # and authorize the candidate in that unit even when field rules list only content fields.
        if instance is None and has_unit_field and unit_preserved[0] and "unit" not in filtered:
            filtered["unit"] = unit_preserved[1]
        self._tp_client_fields = frozenset(filtered.keys())
        return filtered

    def save(self, **kwargs: Any) -> Any:
        prev: frozenset[str] = getattr(self, "_tp_server_fields", frozenset())
        self._tp_server_fields = frozenset(kwargs.keys())
        try:
            return super().save(**kwargs)  # type: ignore[misc]
        finally:
            self._tp_server_fields = prev

    def create(self, validated_data: dict[str, Any]) -> Any:
        context_dict: dict[str, Any] = getattr(self, "context", {}) or {}
        request = context_dict.get("request")
        view = context_dict.get("view")
        if request is not None:
            ctx = active_context(request)
            code = self._resolve_write_permission(view, request)
            if ctx is None or code is None:
                raise AuthorizationError("Active context and declared permission are required")

            meta = getattr(self, "Meta", None)
            model = getattr(meta, "model", None)
            protected = (
                _protected_fields_for_model(model) if model is not None else _PROTECTED_FIELDS
            )
            client_keys: frozenset[str] | None = getattr(self, "_tp_client_fields", None)
            server_keys: frozenset[str] = getattr(self, "_tp_server_fields", frozenset())
            if client_keys is None:
                for key in protected:
                    if key not in server_keys:
                        validated_data.pop(key, None)
                client_data = {k: v for k, v in validated_data.items() if k not in server_keys}
                server_data: dict[str, Any] = {
                    k: v for k, v in validated_data.items() if k in server_keys
                }
            else:
                client_data = {
                    k: v
                    for k, v in validated_data.items()
                    if k in client_keys and k not in server_keys and k not in protected
                }
                server_data = {
                    k: v
                    for k, v in validated_data.items()
                    if k in server_keys or k not in client_keys
                }

            if model is not None:
                has_unit_field = _has_org_unit_fk(model)
                has_unit, resolved_unit = (
                    _extract_normalized_unit(ctx.tenant.pk, validated_data)
                    if has_unit_field
                    else (False, None)
                )
                if has_unit_field and has_unit:
                    client_data.pop("unit_id", None)
                    server_data.pop("unit_id", None)
                    if "unit" in client_data:
                        client_data["unit"] = resolved_unit
                    elif "unit" in server_data:
                        server_data["unit"] = resolved_unit
                if issubclass(model, TenantScopedModel):
                    validated_data["tenant"] = ctx.tenant
                m2m_names = {f.name for f in model._meta.many_to_many}
                candidate_kwargs = {k: v for k, v in validated_data.items() if k not in m2m_names}
                candidate = model(**candidate_kwargs)
                aliases = _serializer_field_aliases(self)
                allowed = permitted_fields(
                    ctx,
                    code,
                    candidate,
                    all_fields=tuple(client_data.keys()),
                    field_aliases=aliases,
                )
                # Ensure field permissions hold on client-supplied fields in the final candidate.
                if self.strict_field_permissions:
                    if allowed is not None:
                        disallowed = [
                            k
                            for k in client_data
                            if k not in allowed and not (has_unit_field and k == "unit")
                        ]
                        if disallowed:
                            raise serializers.ValidationError(
                                {
                                    k: "You do not have permission to modify this field."
                                    for k in disallowed
                                }
                            )
                else:
                    filtered_client = (
                        dict(client_data)
                        if allowed is None
                        else (
                            {k: v for k, v in client_data.items() if k in allowed}
                            if allowed
                            else {}
                        )
                    )
                    if (
                        has_unit_field
                        and has_unit
                        and "unit" not in filtered_client
                        and "unit" not in server_data
                    ):
                        filtered_client["unit"] = resolved_unit
                    merged = dict(server_data)
                    merged.update(filtered_client)
                    if issubclass(model, TenantScopedModel):
                        merged["tenant"] = ctx.tenant
                    validated_data = merged
                    candidate_kwargs = {
                        k: v for k, v in validated_data.items() if k not in m2m_names
                    }
                    candidate = model(**candidate_kwargs)
                authorize(ctx, code, candidate)
            else:
                authorize(ctx, code, None)
        return super().create(validated_data)  # type: ignore[misc]

    def update(self, instance: Any, validated_data: dict[str, Any]) -> Any:
        context_dict: dict[str, Any] = getattr(self, "context", {}) or {}
        request = context_dict.get("request")
        view = context_dict.get("view")
        if request is not None:
            ctx = active_context(request)
            code = self._resolve_write_permission(view, request)
            if ctx is None or code is None:
                raise AuthorizationError("Active context and declared permission are required")

            meta = getattr(self, "Meta", None)
            model = getattr(meta, "model", None) or type(instance)
            protected = _protected_fields_for_model(model)
            client_keys: frozenset[str] | None = getattr(self, "_tp_client_fields", None)
            server_keys: frozenset[str] = getattr(self, "_tp_server_fields", frozenset())
            for key in protected:
                if key not in server_keys and (client_keys is None or key in client_keys):
                    validated_data.pop(key, None)

            authorize(ctx, code, instance)
            has_unit_field = _has_org_unit_fk(model)
            has_unit, new_unit = (
                _extract_normalized_unit(ctx.tenant.pk, validated_data)
                if has_unit_field
                else (False, None)
            )
            if has_unit:
                new_unit_id = new_unit.pk if new_unit is not None else None
                if new_unit_id != getattr(instance, "unit_id", None):
                    moved = _clone_with_unit(instance, new_unit)
                    authorize(ctx, code, moved)
                    if client_keys is None:
                        client_data = {
                            k: v for k, v in validated_data.items() if k not in server_keys
                        }
                        server_data: dict[str, Any] = {
                            k: v for k, v in validated_data.items() if k in server_keys
                        }
                    else:
                        client_data = {
                            k: v
                            for k, v in validated_data.items()
                            if k in client_keys and k not in server_keys
                        }
                        server_data = {
                            k: v
                            for k, v in validated_data.items()
                            if k in server_keys or k not in client_keys
                        }
                    aliases = _serializer_field_aliases(self)
                    allowed = permitted_fields(
                        ctx,
                        code,
                        moved,
                        all_fields=tuple(client_data.keys()),
                        field_aliases=aliases,
                    )
                    if not self.strict_field_permissions:
                        filtered_client = (
                            dict(client_data)
                            if allowed is None
                            else (
                                {k: v for k, v in client_data.items() if k in allowed}
                                if allowed
                                else {}
                            )
                        )
                        merged = dict(server_data)
                        merged.update(filtered_client)
                        validated_data = merged
                    elif allowed is not None:
                        disallowed = [k for k in client_data if k not in allowed]
                        if disallowed:
                            raise serializers.ValidationError(
                                {
                                    k: "You do not have permission to modify this field."
                                    for k in disallowed
                                }
                            )
        return super().update(instance, validated_data)  # type: ignore[misc]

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
