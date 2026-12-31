"""Declarative ABAC condition AST, in-memory evaluator, and Django ORM ``Q`` compiler.

Supports two input syntaxes that normalize to a single canonical AST:

1. **Concise shorthand** (inspired by WDS / CASL):
   ``{"status": "draft", "is_locked": False, "creator_id": {"$ref": "subject.membership_id"}}``
   ``{"status": {"$in": ["published", "archived"]}, "department": None}``
2. **Explicit combinator AST** (consistent with ``tenant_plane.authz.rules``):
   ``{"all": [{"field": "status", "op": "eq", "value": "draft"}, ...]}``
   ``{"any": [...]}``, ``{"not": {...}}``

Safety invariants:
- Resource field names never allow ``__`` (no ORM relational join traversal).
- Depth and total clause counts are bounded (``MAX_CONDITION_DEPTH``, ``MAX_CONDITION_CLAUSES``).
- ``env.*`` and ``subject.*`` predicates are partially evaluated (constant-folded) at
  ``(ctx, now)`` time so SQL compilation never touches non-column attributes.
- Negation is pushed to leaves via De Morgan's laws with explicit PostgreSQL ``NULL`` handling
  so ``scope_queryset()`` matches per-row ``check()`` identically on nullable columns.
"""

from __future__ import annotations

import re
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from datetime import date, datetime
from typing import Any, Literal
from uuid import UUID

from django.contrib.postgres.fields import ArrayField
from django.db.models import BooleanField, JSONField, Model, Q
from django.utils import timezone
from django.utils.dateparse import parse_date, parse_datetime
from django.utils.module_loading import import_string

from tenant_plane import conf
from tenant_plane.authz.types import ResourceRef
from tenant_plane.tenancy.context import Context

MAX_CONDITION_DEPTH = 6
MAX_CONDITION_CLAUSES = 48

_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_RESOURCE_IDENT_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")
_ATTR_KEY_RE = re.compile(r"^[A-Za-z0-9_]+$")

_COMBINATORS = frozenset({"all", "any", "not"})
_VALID_OPS = frozenset({"eq", "ne", "in", "nin", "lt", "lte", "gt", "gte", "contains", "isnull"})
_ORDER_OPS = frozenset({"lt", "lte", "gt", "gte"})
_SHORTHAND_OP_MAP: dict[str, str] = {f"${op}": op for op in _VALID_OPS}
_OPPOSITE_ORDER_OP: dict[str, str] = {
    "lt": "gte",
    "lte": "gt",
    "gt": "lte",
    "gte": "lt",
}
_BUILTIN_SUBJECT_KEYS = frozenset(
    {
        "membership_id",
        "user_id",
        "tenant_id",
        "kind",
        "status",
        "unit_id",
        "unit_kind",
        "is_sponsored",
    }
)
_SCALAR_TYPES = (str, int, float, bool)

TargetNamespace = Literal["resource", "subject", "env"]


class ConditionError(ValueError):
    """Raised when a declarative ABAC condition is malformed or references disallowed fields."""


class _IncomparableError(TypeError):
    """Internal signal that an ordering operator compared incompatible types."""


@dataclass(frozen=True, slots=True)
class ConstBool:
    value: bool


@dataclass(frozen=True, slots=True)
class RefValue:
    namespace: Literal["subject", "env"]
    key: str


@dataclass(frozen=True, slots=True)
class PredNode:
    target_ns: TargetNamespace
    field: str
    op: str
    value: Any
    negated: bool = False


@dataclass(frozen=True, slots=True)
class AllNode:
    children: tuple[ConditionNode, ...]


@dataclass(frozen=True, slots=True)
class AnyNode:
    children: tuple[ConditionNode, ...]


@dataclass(frozen=True, slots=True)
class NotNode:
    child: ConditionNode


ConditionNode = ConstBool | PredNode | AllNode | AnyNode | NotNode


def _custom_subject_attrs() -> Mapping[str, Any]:
    raw = conf.get("ABAC_SUBJECT_ATTRS")
    if raw is None:
        return {}
    if not isinstance(raw, Mapping):
        raise ConditionError("ABAC_SUBJECT_ATTRS must be a mapping")
    return raw


def _validate_subject_key(key: str) -> None:
    if key in _BUILTIN_SUBJECT_KEYS:
        return
    if key.startswith("unit_attr."):
        subkey = key.removeprefix("unit_attr.")
        if not subkey or "__" in subkey or not _ATTR_KEY_RE.match(subkey):
            raise ConditionError(f"Invalid subject.unit_attr key: {key!r}")
        return
    custom = _custom_subject_attrs()
    if key in custom and _IDENT_RE.match(key) and "__" not in key:
        return
    raise ConditionError(f"Unknown or disallowed subject attribute: {key!r}")


def _validate_env_key(key: str) -> None:
    if not key or "__" in key or not _IDENT_RE.match(key):
        raise ConditionError(f"Invalid env attribute key: {key!r}")


def _parse_target(
    raw_field: Any,
    *,
    allowed_resource_fields: Collection[str] | None,
) -> tuple[TargetNamespace, str]:
    if not isinstance(raw_field, str) or not raw_field:
        raise ConditionError(f"Invalid condition field: {raw_field!r}")
    if raw_field.startswith("env."):
        key = raw_field.removeprefix("env.")
        _validate_env_key(key)
        return ("env", key)
    if raw_field.startswith("subject."):
        key = raw_field.removeprefix("subject.")
        _validate_subject_key(key)
        return ("subject", key)
    if raw_field.startswith("resource."):
        field_name = raw_field.removeprefix("resource.")
    else:
        field_name = raw_field
    if "__" in field_name or not _RESOURCE_IDENT_RE.match(field_name):
        raise ConditionError(f"Invalid resource field name: {raw_field!r}")
    if allowed_resource_fields is not None and field_name not in allowed_resource_fields:
        raise ConditionError(
            f"Resource field {field_name!r} is not in allowed condition fields "
            f"{sorted(allowed_resource_fields)}"
        )
    return ("resource", field_name)


def _parse_ref_dict(raw: Mapping[str, Any]) -> RefValue:
    ref_path = raw.get("$ref")
    if not isinstance(ref_path, str) or not ref_path:
        raise ConditionError(f"Invalid $ref value: {ref_path!r}")
    if ref_path.startswith("subject."):
        key = ref_path.removeprefix("subject.")
        _validate_subject_key(key)
        return RefValue("subject", key)
    if ref_path.startswith("env."):
        key = ref_path.removeprefix("env.")
        _validate_env_key(key)
        return RefValue("env", key)
    raise ConditionError(f"$ref must start with 'subject.' or 'env.', got {ref_path!r}")


def _is_ref_mapping(val: Any) -> bool:
    return isinstance(val, Mapping) and set(val.keys()) == {"$ref"}


def _parse_scalar_or_ref(val: Any, *, field: str, op: str) -> Any:
    if _is_ref_mapping(val):
        return _parse_ref_dict(val)
    if val is None or isinstance(val, _SCALAR_TYPES):
        return val
    raise ConditionError(f"Unsupported operand {val!r} for field {field!r} with op {op!r}")


def _parse_operand(op: str, value: Any, *, field: str) -> Any:
    if op not in _VALID_OPS:
        raise ConditionError(f"Unsupported condition operator: {op!r}")
    if op == "isnull":
        if _is_ref_mapping(value):
            return _parse_ref_dict(value)
        if not isinstance(value, bool):
            raise ConditionError(f"Operator 'isnull' on {field!r} requires a bool value")
        return value
    if op in {"in", "nin"}:
        if not isinstance(value, (list, tuple)):
            raise ConditionError(f"Operator {op!r} on {field!r} requires a list of values")
        return tuple(_parse_scalar_or_ref(item, field=field, op=op) for item in value)
    if op in _ORDER_OPS:
        if _is_ref_mapping(value):
            return _parse_ref_dict(value)
        if isinstance(value, bool) or not isinstance(value, (int, float, str)):
            raise ConditionError(
                f"Operator {op!r} on {field!r} requires a non-bool number, string, or $ref"
            )
        return value
    if op == "contains":
        parsed = _parse_scalar_or_ref(value, field=field, op=op)
        if parsed is None:
            raise ConditionError(f"Operator 'contains' on {field!r} does not accept None")
        return parsed
    return _parse_scalar_or_ref(value, field=field, op=op)


def _check_depth_and_clauses(depth: int, counter: list[int]) -> None:
    if depth > MAX_CONDITION_DEPTH:
        raise ConditionError(f"Condition nesting exceeds maximum depth of {MAX_CONDITION_DEPTH}")
    counter[0] += 1
    if counter[0] > MAX_CONDITION_CLAUSES:
        raise ConditionError(f"Condition exceeds maximum clause count of {MAX_CONDITION_CLAUSES}")


def _parse_node(
    raw: Any,
    *,
    depth: int,
    counter: list[int],
    allowed_resource_fields: Collection[str] | None,
) -> ConditionNode:
    if not isinstance(raw, Mapping) or not raw:
        raise ConditionError("Each condition node must be a non-empty dict")

    _check_depth_and_clauses(depth, counter)

    combinator_keys = _COMBINATORS.intersection(raw)
    if combinator_keys:
        if len(raw) != 1:
            raise ConditionError("Combinator nodes ('all', 'any', 'not') cannot have extra keys")
        comb = next(iter(combinator_keys))
        operand = raw[comb]
        if comb == "not":
            return NotNode(
                _parse_node(
                    operand,
                    depth=depth + 1,
                    counter=counter,
                    allowed_resource_fields=allowed_resource_fields,
                )
            )
        if not isinstance(operand, (list, tuple)) or not operand:
            raise ConditionError(f"Combinator {comb!r} requires a non-empty list of nodes")
        children = tuple(
            _parse_node(
                child,
                depth=depth + 1,
                counter=counter,
                allowed_resource_fields=allowed_resource_fields,
            )
            for child in operand
        )
        return AllNode(children) if comb == "all" else AnyNode(children)

    # Explicit leaf predicate: {"field": ..., "op": ..., "value": ...}
    if set(raw.keys()) == {"field", "op", "value"} and isinstance(raw.get("op"), str):
        ns, field_name = _parse_target(
            raw["field"], allowed_resource_fields=allowed_resource_fields
        )
        op = raw["op"]
        val = _parse_operand(op, raw["value"], field=str(raw["field"]))
        return PredNode(target_ns=ns, field=field_name, op=op, value=val)

    # Shorthand mapping: {"status": "draft", "amount": {"$lte": 100}}
    specs: list[tuple[TargetNamespace, str, str, Any, str]] = []
    for raw_key in sorted(raw.keys(), key=str):
        if not isinstance(raw_key, str):
            raise ConditionError(f"Condition keys must be strings, got {raw_key!r}")
        if raw_key.startswith("$"):
            raise ConditionError(f"Unexpected operator key {raw_key!r} at top level of condition")
        ns, field_name = _parse_target(raw_key, allowed_resource_fields=allowed_resource_fields)
        raw_val = raw[raw_key]
        if isinstance(raw_val, Mapping) and not _is_ref_mapping(raw_val):
            if not raw_val:
                raise ConditionError(f"Empty operator mapping for field {raw_key!r}")
            for op_key in sorted(raw_val.keys(), key=str):
                if not isinstance(op_key, str) or op_key not in _SHORTHAND_OP_MAP:
                    raise ConditionError(
                        f"Unknown shorthand operator {op_key!r} for field {raw_key!r}"
                    )
                specs.append((ns, field_name, _SHORTHAND_OP_MAP[op_key], raw_val[op_key], raw_key))
        else:
            specs.append((ns, field_name, "eq", raw_val, raw_key))

    if len(specs) == 1:
        ns, field_name, op, raw_op_val, raw_key = specs[0]
        parsed_val = _parse_operand(op, raw_op_val, field=raw_key)
        return PredNode(target_ns=ns, field=field_name, op=op, value=parsed_val)

    # Multi-leaf shorthand serializes as {"all": [...]}, so account for the wrapper depth/clause.
    leaves: list[PredNode] = []
    for ns, field_name, op, raw_op_val, raw_key in specs:
        _check_depth_and_clauses(depth + 1, counter)
        parsed_val = _parse_operand(op, raw_op_val, field=raw_key)
        leaves.append(PredNode(target_ns=ns, field=field_name, op=op, value=parsed_val))
    return AllNode(tuple(leaves))


def _validate_ast_resource_fields(
    node: ConditionNode,
    allowed_resource_fields: Collection[str],
) -> None:
    if isinstance(node, ConstBool):
        return
    if isinstance(node, NotNode):
        _validate_ast_resource_fields(node.child, allowed_resource_fields)
        return
    if isinstance(node, (AllNode, AnyNode)):
        for child in node.children:
            _validate_ast_resource_fields(child, allowed_resource_fields)
        return
    if node.target_ns == "resource" and node.field not in allowed_resource_fields:
        raise ConditionError(
            f"Resource field {node.field!r} is not in allowed condition fields "
            f"{sorted(allowed_resource_fields)}"
        )


def parse_condition(
    raw: Any,
    *,
    allowed_resource_fields: Collection[str] | None = None,
) -> ConditionNode:
    """Parse and validate a declarative ABAC condition dict (or pre-parsed AST)."""
    if raw is None or (isinstance(raw, Mapping) and len(raw) == 0):
        return ConstBool(True)
    if isinstance(raw, (ConstBool, PredNode, AllNode, AnyNode, NotNode)):
        if allowed_resource_fields is not None:
            _validate_ast_resource_fields(raw, allowed_resource_fields)
        return raw
    return _parse_node(
        raw,
        depth=1,
        counter=[0],
        allowed_resource_fields=allowed_resource_fields,
    )


def validate_condition(
    raw: Any,
    *,
    allowed_resource_fields: Collection[str] | None = None,
) -> None:
    """Validate a declarative ABAC condition, raising ``ConditionError`` if invalid."""
    parse_condition(raw, allowed_resource_fields=allowed_resource_fields)


def _serialize_operand(val: Any) -> Any:
    if isinstance(val, RefValue):
        return {"$ref": f"{val.namespace}.{val.key}"}
    if isinstance(val, tuple):
        return [_serialize_operand(item) for item in val]
    return val


def _serialize_node(node: ConditionNode) -> dict[str, Any]:
    if isinstance(node, ConstBool):
        if not node.value:
            raise ConditionError("Cannot serialize a constant-False condition")
        return {}
    if isinstance(node, NotNode):
        return {"not": _serialize_node(node.child)}
    if isinstance(node, AllNode):
        return {"all": [_serialize_node(c) for c in node.children]}
    if isinstance(node, AnyNode):
        return {"any": [_serialize_node(c) for c in node.children]}
    target = node.field if node.target_ns == "resource" else f"{node.target_ns}.{node.field}"
    leaf: dict[str, Any] = {
        "field": target,
        "op": node.op,
        "value": _serialize_operand(node.value),
    }
    return {"not": leaf} if node.negated else leaf


def canonicalize_condition(
    raw: Any,
    *,
    allowed_resource_fields: Collection[str] | None = None,
) -> dict[str, Any]:
    """Return a deterministic canonical JSON-compatible dict for ``raw`` (``{}`` if unconditional)."""
    node = parse_condition(raw, allowed_resource_fields=allowed_resource_fields)
    return _serialize_node(node)


def _push_negations(node: ConditionNode, *, negated: bool = False) -> ConditionNode:
    """Push all ``NotNode``s to leaves via De Morgan's laws."""
    if isinstance(node, ConstBool):
        return ConstBool(not node.value if negated else node.value)
    if isinstance(node, NotNode):
        return _push_negations(node.child, negated=not negated)
    if isinstance(node, AllNode):
        children = tuple(_push_negations(c, negated=negated) for c in node.children)
        return AnyNode(children) if negated else AllNode(children)
    if isinstance(node, AnyNode):
        children = tuple(_push_negations(c, negated=negated) for c in node.children)
        return AllNode(children) if negated else AnyNode(children)
    return PredNode(
        target_ns=node.target_ns,
        field=node.field,
        op=node.op,
        value=node.value,
        negated=node.negated ^ negated,
    )


def resolve_subject_attr(ctx: Context, key: str) -> Any:
    """Resolve a ``subject.<key>`` attribute from the active context."""
    membership = ctx.membership
    if key == "tenant_id":
        return getattr(ctx.tenant, "pk", None)
    if membership is None:
        return None
    if key == "membership_id":
        return getattr(membership, "pk", None)
    if key == "user_id":
        return getattr(membership, "user_id", None)
    if key == "kind":
        return getattr(membership, "kind", None)
    if key == "status":
        return getattr(membership, "status", None)
    if key == "unit_id":
        return getattr(membership, "unit_id", None)
    if key == "is_sponsored":
        return getattr(membership, "sponsor_id", None) is not None
    if key == "unit_kind":
        unit = getattr(membership, "unit", None)
        return getattr(unit, "kind", None) if unit is not None else None
    if key.startswith("unit_attr."):
        subkey = key.removeprefix("unit_attr.")
        unit = getattr(membership, "unit", None)
        attrs = getattr(unit, "attrs", None) if unit is not None else None
        return attrs.get(subkey) if isinstance(attrs, Mapping) else None
    custom = _custom_subject_attrs()
    if key in custom:
        spec = custom[key]
        if callable(spec):
            return spec(ctx)
        if isinstance(spec, str) and "__" not in spec and _IDENT_RE.match(spec):
            return getattr(membership, spec, None)
    return None


def _load_env_extra(ctx: Context) -> Mapping[str, Any]:
    provider = conf.get("ABAC_ENV_PROVIDER")
    if provider is None:
        return {}
    fn = import_string(provider) if isinstance(provider, str) else provider
    extra = fn(ctx)
    return extra if isinstance(extra, Mapping) else {}


def resolve_env_attr(
    ctx: Context,
    now: datetime,
    key: str,
    *,
    env_extra: Mapping[str, Any] | None = None,
) -> Any:
    """Resolve an ``env.<key>`` attribute from ``now`` and optional ``ABAC_ENV_PROVIDER``."""
    extra = _load_env_extra(ctx) if env_extra is None else env_extra
    if key in extra:
        return extra[key]
    local_now = timezone.localtime(now) if timezone.is_aware(now) else now
    if key == "is_weekend":
        return local_now.weekday() >= 5
    if key == "weekday":
        return local_now.weekday()
    if key == "hour":
        return local_now.hour
    if key == "date_iso":
        return local_now.date().isoformat()
    return None


def _resolve_operand_with_missing_refs(
    value: Any,
    *,
    ctx: Context,
    now: datetime,
    env_extra: Mapping[str, Any] | None = None,
) -> tuple[Any, bool]:
    """Resolve ``$ref`` operands and flag missing scalar refs so they never match NULL."""
    if isinstance(value, RefValue):
        resolved = (
            resolve_subject_attr(ctx, value.key)
            if value.namespace == "subject"
            else resolve_env_attr(ctx, now, value.key, env_extra=env_extra)
        )
        return (resolved, resolved is None)
    if isinstance(value, tuple):
        kept: list[Any] = []
        for item in value:
            if isinstance(item, RefValue):
                resolved = (
                    resolve_subject_attr(ctx, item.key)
                    if item.namespace == "subject"
                    else resolve_env_attr(ctx, now, item.key, env_extra=env_extra)
                )
                if resolved is not None:
                    kept.append(resolved)
            else:
                kept.append(item)
        return (tuple(kept), False)
    return (value, False)


def resolve_resource_attr(
    resource: ResourceRef | None,
    field: str,
    *,
    field_map: Mapping[str, str] | None = None,
) -> tuple[bool, Any]:
    """Return ``(found, value)`` for ``resource.<field>`` without traversing joins."""
    if resource is None:
        return (False, None)
    attr = field_map.get(field, field) if field_map else field
    obj = resource.obj
    if obj is not None:
        if isinstance(obj, Mapping):
            if attr in obj:
                return (True, obj[attr])
            return (False, None)
        if hasattr(obj, attr):
            return (True, getattr(obj, attr))
        return (False, None)
    # Fallback to ResourceRef metadata when obj is None (only for known ref fields)
    if attr in {"id", "pk"} and resource.id is not None:
        return (True, resource.id)
    if attr == "tenant_id" and resource.tenant_id is not None:
        return (True, resource.tenant_id)
    if attr == "unit_id" and resource.unit_id is not None:
        return (True, resource.unit_id)
    return (False, None)


def _coerce_comparable_pair(lhs: Any, rhs: Any) -> tuple[Any, Any]:
    """Parse ISO date/datetime and UUID strings when compared against typed values."""
    if isinstance(lhs, UUID) and isinstance(rhs, str):
        try:
            return (lhs, UUID(rhs))
        except ValueError:
            return (lhs, rhs)
    if isinstance(rhs, UUID) and isinstance(lhs, str):
        try:
            return (UUID(lhs), rhs)
        except ValueError:
            return (lhs, rhs)
    if isinstance(lhs, datetime) and isinstance(rhs, str):
        parsed_dt = parse_datetime(rhs)
        if parsed_dt is not None:
            if timezone.is_aware(lhs) and timezone.is_naive(parsed_dt):
                parsed_dt = timezone.make_aware(parsed_dt, timezone.get_current_timezone())
            elif timezone.is_naive(lhs) and timezone.is_aware(parsed_dt):
                lhs = timezone.make_aware(lhs, timezone.get_current_timezone())
            return (lhs, parsed_dt)
        return (lhs, rhs)
    if isinstance(rhs, datetime) and isinstance(lhs, str):
        parsed_dt = parse_datetime(lhs)
        if parsed_dt is not None:
            if timezone.is_aware(rhs) and timezone.is_naive(parsed_dt):
                parsed_dt = timezone.make_aware(parsed_dt, timezone.get_current_timezone())
            elif timezone.is_naive(rhs) and timezone.is_aware(parsed_dt):
                rhs = timezone.make_aware(rhs, timezone.get_current_timezone())
            return (parsed_dt, rhs)
        return (lhs, rhs)
    if isinstance(lhs, date) and isinstance(rhs, str):
        parsed_d = parse_date(rhs)
        if parsed_d is not None:
            return (lhs, parsed_d)
        return (lhs, rhs)
    if isinstance(rhs, date) and isinstance(lhs, str):
        parsed_d = parse_date(lhs)
        if parsed_d is not None:
            return (parsed_d, rhs)
        return (lhs, rhs)
    return (lhs, rhs)


def _scalar_eq(lhs: Any, rhs: Any) -> bool:
    if lhs is None or rhs is None:
        return lhs is None and rhs is None
    if isinstance(lhs, bool) != isinstance(rhs, bool):
        return False
    lhs, rhs = _coerce_comparable_pair(lhs, rhs)
    return bool(lhs == rhs)


def _eval_op(op: str, lhs: Any, rhs: Any) -> bool:
    if op == "eq":
        return _scalar_eq(lhs, rhs)
    if op == "ne":
        return not _scalar_eq(lhs, rhs)
    if op == "isnull":
        if not isinstance(rhs, bool):
            return False
        return (lhs is None) is rhs
    if op == "in":
        if not isinstance(rhs, (tuple, list, set, frozenset)):
            return False
        return any(_scalar_eq(lhs, item) for item in rhs)
    if op == "nin":
        if not isinstance(rhs, (tuple, list, set, frozenset)):
            return False
        return not any(_scalar_eq(lhs, item) for item in rhs)
    if op in _ORDER_OPS:
        if lhs is None or rhs is None or isinstance(lhs, bool) or isinstance(rhs, bool):
            return False
        lhs, rhs = _coerce_comparable_pair(lhs, rhs)
        try:
            if op == "lt":
                return bool(lhs < rhs)
            if op == "lte":
                return bool(lhs <= rhs)
            if op == "gt":
                return bool(lhs > rhs)
            return bool(lhs >= rhs)
        except TypeError as exc:
            raise _IncomparableError(str(exc)) from exc
    if op == "contains":
        if rhs is None or not isinstance(lhs, (list, tuple, set, frozenset)):
            return False
        return any(_scalar_eq(item, rhs) for item in lhs)
    return False


def _eval_pushed(
    node: ConditionNode,
    *,
    ctx: Context,
    resource: ResourceRef | None,
    now: datetime,
    field_map: Mapping[str, str] | None,
    ignore_unresolved_resource: bool,
    env_extra: Mapping[str, Any],
) -> bool:
    if isinstance(node, ConstBool):
        return node.value
    if isinstance(node, AllNode):
        return all(
            _eval_pushed(
                c,
                ctx=ctx,
                resource=resource,
                now=now,
                field_map=field_map,
                ignore_unresolved_resource=ignore_unresolved_resource,
                env_extra=env_extra,
            )
            for c in node.children
        )
    if isinstance(node, AnyNode):
        return any(
            _eval_pushed(
                c,
                ctx=ctx,
                resource=resource,
                now=now,
                field_map=field_map,
                ignore_unresolved_resource=ignore_unresolved_resource,
                env_extra=env_extra,
            )
            for c in node.children
        )
    assert isinstance(node, PredNode)
    rhs, ref_missing = _resolve_operand_with_missing_refs(
        node.value, ctx=ctx, now=now, env_extra=env_extra
    )
    if ref_missing and node.op in {"eq", "ne"}:
        return node.negated
    try:
        if node.target_ns == "env":
            lhs = resolve_env_attr(ctx, now, node.field, env_extra=env_extra)
            matched = _eval_op(node.op, lhs, rhs)
            return not matched if node.negated else matched
        if node.target_ns == "subject":
            lhs = resolve_subject_attr(ctx, node.field)
            matched = _eval_op(node.op, lhs, rhs)
            return not matched if node.negated else matched
        # Resource attribute leaf
        found, lhs = resolve_resource_attr(resource, node.field, field_map=field_map)
        if not found:
            # Fail closed even under negation when resource or attribute is missing!
            return ignore_unresolved_resource
        matched = _eval_op(node.op, lhs, rhs)
        return not matched if node.negated else matched
    except _IncomparableError:
        return ignore_unresolved_resource


def evaluate_condition(
    raw_or_node: Any,
    *,
    ctx: Context,
    resource: ResourceRef | None,
    now: datetime,
    field_map: Mapping[str, str] | None = None,
    ignore_unresolved_resource: bool = False,
) -> bool:
    """Evaluate a declarative ABAC condition in memory against ``(ctx, resource, now)``."""
    node = parse_condition(raw_or_node)
    pushed = _push_negations(node)
    env_extra = _load_env_extra(ctx)
    return _eval_pushed(
        pushed,
        ctx=ctx,
        resource=resource,
        now=now,
        field_map=field_map,
        ignore_unresolved_resource=ignore_unresolved_resource,
        env_extra=env_extra,
    )


def _find_concrete_field(model: type[Model], orm_col: str) -> Any | None:
    if orm_col == "pk":
        return model._meta.pk
    for f in model._meta.concrete_fields:
        if f.name == orm_col or getattr(f, "attname", None) == orm_col:
            return f
    return None


def _is_bool_compatible(django_field: Any, value: Any) -> bool:
    """Reject bool-vs-non-bool mismatches that Django would otherwise coerce (e.g. True -> 1)."""
    if value is None or isinstance(django_field, JSONField):
        return True
    return isinstance(value, bool) == isinstance(django_field, BooleanField)


def _compile_resource_leaf_to_q(
    node: PredNode,
    *,
    rhs: Any,
    model: type[Model],
    field_map: Mapping[str, str] | None,
) -> ConstBool | Q:
    orm_col = field_map.get(node.field, node.field) if field_map else node.field
    if "__" in orm_col:
        return ConstBool(False)
    django_field = _find_concrete_field(model, orm_col)
    if django_field is None:
        return ConstBool(False)
    is_nullable = bool(getattr(django_field, "null", False))

    op = node.op
    negated = node.negated

    # Fold negation into equivalent operator for eq/ne/in/nin/isnull
    if negated:
        if op == "eq":
            op, negated = "ne", False
        elif op == "ne":
            op, negated = "eq", False
        elif op == "in":
            op, negated = "nin", False
        elif op == "nin":
            op, negated = "in", False
        elif op == "isnull":
            if not isinstance(rhs, bool):
                return ConstBool(True)
            op, rhs, negated = "isnull", not rhs, False

    if op == "eq":
        if rhs is None:
            return Q(**{f"{orm_col}__isnull": True})
        if not _is_bool_compatible(django_field, rhs):
            return ConstBool(False)
        return Q(**{orm_col: rhs})

    if op == "ne":
        if rhs is None:
            return Q(**{f"{orm_col}__isnull": False})
        if not _is_bool_compatible(django_field, rhs):
            return ConstBool(True)
        base = ~Q(**{orm_col: rhs})
        return (base | Q(**{f"{orm_col}__isnull": True})) if is_nullable else base

    if op == "isnull":
        if not isinstance(rhs, bool):
            return ConstBool(False)
        return Q(**{f"{orm_col}__isnull": rhs})

    if op == "in":
        if not isinstance(rhs, (tuple, list, set, frozenset)) or not rhs:
            return ConstBool(False)
        has_none = any(item is None for item in rhs)
        non_null = [
            item for item in rhs if item is not None and _is_bool_compatible(django_field, item)
        ]
        if non_null and has_none:
            return Q(**{f"{orm_col}__in": non_null}) | Q(**{f"{orm_col}__isnull": True})
        if has_none:
            return Q(**{f"{orm_col}__isnull": True})
        if not non_null:
            return ConstBool(False)
        return Q(**{f"{orm_col}__in": non_null})

    if op == "nin":
        if not isinstance(rhs, (tuple, list, set, frozenset)) or not rhs:
            return ConstBool(True)
        has_none = any(item is None for item in rhs)
        non_null = [
            item for item in rhs if item is not None and _is_bool_compatible(django_field, item)
        ]
        if has_none:
            not_null = Q(**{f"{orm_col}__isnull": False})
            return (not_null & ~Q(**{f"{orm_col}__in": non_null})) if non_null else not_null
        if not non_null:
            return ConstBool(True)
        base = ~Q(**{orm_col + "__in": non_null})
        return (base | Q(**{f"{orm_col}__isnull": True})) if is_nullable else base

    if op in _ORDER_OPS:
        if rhs is None or isinstance(rhs, bool) or isinstance(django_field, BooleanField):
            return ConstBool(negated)
        if negated:
            opp = _OPPOSITE_ORDER_OP[op]
            base = Q(**{f"{orm_col}__{opp}": rhs})
            return (base | Q(**{f"{orm_col}__isnull": True})) if is_nullable else base
        return Q(**{f"{orm_col}__{op}": rhs})

    if op == "contains":
        if rhs is None or not isinstance(django_field, (JSONField, ArrayField)):
            return ConstBool(negated)
        if negated:
            base = ~Q(**{f"{orm_col}__contains": [rhs]})
            return (base | Q(**{f"{orm_col}__isnull": True})) if is_nullable else base
        return Q(**{f"{orm_col}__contains": [rhs]})

    return ConstBool(False)


def and_q(*parts: ConstBool | Q) -> ConstBool | Q:
    """Combine compiled ``ConstBool | Q`` clauses with logical AND and constant folding."""
    q_parts: list[Q] = []
    for part in parts:
        if isinstance(part, ConstBool):
            if not part.value:
                return ConstBool(False)
        else:
            q_parts.append(part)
    if not q_parts:
        return ConstBool(True)
    result = q_parts[0]
    for item in q_parts[1:]:
        result = result & item
    return result


def or_q(*parts: ConstBool | Q) -> ConstBool | Q:
    """Combine compiled ``ConstBool | Q`` clauses with logical OR and constant folding."""
    q_parts: list[Q] = []
    for part in parts:
        if isinstance(part, ConstBool):
            if part.value:
                return ConstBool(True)
        else:
            q_parts.append(part)
    if not q_parts:
        return ConstBool(False)
    result = q_parts[0]
    for item in q_parts[1:]:
        result = result | item
    return result


def _compile_pushed(
    node: ConditionNode,
    *,
    ctx: Context,
    now: datetime,
    model: type[Model],
    field_map: Mapping[str, str] | None,
    env_extra: Mapping[str, Any],
) -> ConstBool | Q:
    if isinstance(node, ConstBool):
        return node
    if isinstance(node, AllNode):
        return and_q(
            *(
                _compile_pushed(
                    c, ctx=ctx, now=now, model=model, field_map=field_map, env_extra=env_extra
                )
                for c in node.children
            )
        )
    if isinstance(node, AnyNode):
        return or_q(
            *(
                _compile_pushed(
                    c, ctx=ctx, now=now, model=model, field_map=field_map, env_extra=env_extra
                )
                for c in node.children
            )
        )
    assert isinstance(node, PredNode)
    rhs, ref_missing = _resolve_operand_with_missing_refs(
        node.value, ctx=ctx, now=now, env_extra=env_extra
    )
    if ref_missing and node.op in {"eq", "ne"}:
        return ConstBool(node.negated)
    try:
        if node.target_ns == "env":
            lhs = resolve_env_attr(ctx, now, node.field, env_extra=env_extra)
            matched = _eval_op(node.op, lhs, rhs)
            return ConstBool(not matched if node.negated else matched)
        if node.target_ns == "subject":
            lhs = resolve_subject_attr(ctx, node.field)
            matched = _eval_op(node.op, lhs, rhs)
            return ConstBool(not matched if node.negated else matched)
    except _IncomparableError:
        return ConstBool(False)
    return _compile_resource_leaf_to_q(node, rhs=rhs, model=model, field_map=field_map)


def compile_condition_to_q(
    raw_or_node: Any,
    *,
    ctx: Context,
    now: datetime,
    model: type[Model],
    field_map: Mapping[str, str] | None = None,
) -> ConstBool | Q:
    """Partially evaluate and compile a declarative ABAC condition to ``ConstBool | Q``."""
    node = parse_condition(raw_or_node)
    pushed = _push_negations(node)
    env_extra = _load_env_extra(ctx)
    return _compile_pushed(
        pushed, ctx=ctx, now=now, model=model, field_map=field_map, env_extra=env_extra
    )


def negate_condition_q(
    raw_or_node: Any,
    *,
    ctx: Context,
    now: datetime,
    model: type[Model],
    field_map: Mapping[str, str] | None = None,
) -> ConstBool | Q:
    """Compile the logical negation of a condition with exact De Morgan + NULL parity."""
    node = parse_condition(raw_or_node)
    pushed = _push_negations(NotNode(node))
    env_extra = _load_env_extra(ctx)
    return _compile_pushed(
        pushed, ctx=ctx, now=now, model=model, field_map=field_map, env_extra=env_extra
    )


def _node_uses_subject_ref(node: ConditionNode) -> bool:
    if isinstance(node, ConstBool):
        return False
    if isinstance(node, NotNode):
        return _node_uses_subject_ref(node.child)
    if isinstance(node, (AllNode, AnyNode)):
        return any(_node_uses_subject_ref(c) for c in node.children)
    if node.target_ns == "subject":
        return True
    if isinstance(node.value, RefValue):
        return node.value.namespace == "subject"
    if isinstance(node.value, tuple):
        return any(
            isinstance(item, RefValue) and item.namespace == "subject" for item in node.value
        )
    return False


def condition_uses_subject_ref(raw_or_node: Any) -> bool:
    """Return True if ``raw_or_node`` references any ``subject.*`` attribute."""
    return _node_uses_subject_ref(parse_condition(raw_or_node))
