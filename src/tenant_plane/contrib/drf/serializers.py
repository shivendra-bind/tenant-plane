"""DRF serializer mixin for field-level read/write permissions and unit-scoped mutations."""

from __future__ import annotations

from typing import Any

from rest_framework import serializers

from tenant_plane.api import (
    AuthorizationError,
    TenantScopedModel,
    authorize,
    permitted_fields,
    pick_permitted_fields,
)
from tenant_plane.authz.services.enforcement import (
    _PROTECTED_FIELDS,
    _clone_with_unit,
    _extract_normalized_unit,
)
from tenant_plane.contrib.drf.permissions import active_context, required_permission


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

        for protected in _PROTECTED_FIELDS:
            validated.pop(protected, None)

        instance = getattr(self, "instance", None)
        meta = getattr(self, "Meta", None)
        model = getattr(meta, "model", None)
        has_unit_field = model is not None and any(
            f.name == "unit" for f in model._meta.concrete_fields
        )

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

        # Defer create field-stripping to create() if unit was not supplied yet (e.g. perform_create)
        if instance is None and has_unit_field and not unit_preserved[0]:
            return validated

        if self.strict_field_permissions:
            allowed = permitted_fields(ctx, code, target, all_fields=tuple(validated.keys()))
            if allowed is not None:
                disallowed = [k for k in validated if k not in allowed]
                if disallowed:
                    raise serializers.ValidationError(
                        {k: "You do not have permission to modify this field." for k in disallowed}
                    )
            return validated

        filtered = pick_permitted_fields(ctx, code, validated, resource=target)
        # Preserve the scoping container `unit` across validate() on create so create() can build
        # and authorize the candidate in that unit even when field rules list only content fields.
        if instance is None and has_unit_field and unit_preserved[0] and "unit" not in filtered:
            filtered["unit"] = unit_preserved[1]
        return filtered

    def create(self, validated_data: dict[str, Any]) -> Any:
        context_dict: dict[str, Any] = getattr(self, "context", {}) or {}
        request = context_dict.get("request")
        view = context_dict.get("view")
        if request is not None:
            ctx = active_context(request)
            code = self._resolve_write_permission(view, request)
            if ctx is None or code is None:
                raise AuthorizationError("Active context and declared permission are required")

            for protected in _PROTECTED_FIELDS:
                validated_data.pop(protected, None)

            meta = getattr(self, "Meta", None)
            model = getattr(meta, "model", None)
            if model is not None:
                has_unit_field = any(f.name == "unit" for f in model._meta.concrete_fields)
                has_unit, resolved_unit = (
                    _extract_normalized_unit(ctx.tenant.pk, validated_data)
                    if has_unit_field
                    else (False, None)
                )
                if issubclass(model, TenantScopedModel):
                    validated_data["tenant"] = ctx.tenant
                m2m_names = {f.name for f in model._meta.many_to_many}
                candidate_kwargs = {k: v for k, v in validated_data.items() if k not in m2m_names}
                candidate = model(**candidate_kwargs)
                # Ensure field permissions hold in the final candidate's unit/context
                if not self.strict_field_permissions:
                    filtered = pick_permitted_fields(ctx, code, validated_data, resource=candidate)
                    if issubclass(model, TenantScopedModel):
                        filtered["tenant"] = ctx.tenant
                    if has_unit and "unit" not in filtered:
                        filtered["unit"] = resolved_unit
                    validated_data = filtered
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

            for protected in _PROTECTED_FIELDS:
                validated_data.pop(protected, None)

            authorize(ctx, code, instance)
            has_unit, new_unit = _extract_normalized_unit(ctx.tenant.pk, validated_data)
            if has_unit:
                new_unit_id = new_unit.pk if new_unit is not None else None
                if new_unit_id != getattr(instance, "unit_id", None):
                    moved = _clone_with_unit(instance, new_unit)
                    authorize(ctx, code, moved)
                    if not self.strict_field_permissions:
                        validated_data = pick_permitted_fields(
                            ctx, code, validated_data, resource=moved
                        )
                    else:
                        allowed = permitted_fields(
                            ctx, code, moved, all_fields=tuple(validated_data.keys())
                        )
                        if allowed is not None:
                            disallowed = [k for k in validated_data if k not in allowed]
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

        allowed = permitted_fields(ctx, read_code, instance, all_fields=tuple(rep.keys()))
        if allowed is None:
            return rep
        return {k: v for k, v in rep.items() if k in allowed}
