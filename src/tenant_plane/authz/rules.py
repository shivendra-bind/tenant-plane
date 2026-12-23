from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from django.db.models import Q

from tenant_plane import conf
from tenant_plane.org.models import OrgUnit

MAX_RULE_DEPTH = 5
MAX_RULE_CLAUSES = 32

_ATTR_KEY_RE = re.compile(r"^[A-Za-z0-9_]+$")
_FIELD_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_COMBINATORS = frozenset({"all", "any", "not"})
_STRING_FIELDS = frozenset({"kind", "status", "unit_kind"})
_UNIT_FIELDS = frozenset({"unit_id", "unit_subtree"})
_SCALAR_TYPES = (str, int, float, bool)


class GroupRuleError(ValueError):
    """Raised when a declarative group rule is malformed, disallowed, or cross-tenant."""


def _normalized_extra_fields(extra_fields: Mapping[str, str] | None) -> dict[str, str]:
    raw = conf.get("RULE_GROUP_EXTRA_FIELDS") if extra_fields is None else extra_fields
    if not isinstance(raw, Mapping):
        raise GroupRuleError("RULE_GROUP_EXTRA_FIELDS must be a mapping")
    result: dict[str, str] = {}
    for key, orm_field in raw.items():
        if not isinstance(key, str) or not _FIELD_NAME_RE.match(key):
            raise GroupRuleError(f"Invalid extra rule field name: {key!r}")
        if not isinstance(orm_field, str) or not _FIELD_NAME_RE.match(orm_field):
            raise GroupRuleError(
                f"Extra rule field {key!r} must map to a plain field name, got {orm_field!r}"
            )
        result[key] = orm_field
    return result


def _validate_string_operand(op: str, value: Any, field: str) -> None:
    if op == "eq":
        if not isinstance(value, str):
            raise GroupRuleError(f"Field {field!r} with op='eq' requires a string value")
    elif op == "in":
        if not isinstance(value, list) or not value or not all(isinstance(v, str) for v in value):
            raise GroupRuleError(
                f"Field {field!r} with op='in' requires a non-empty list of strings"
            )
    else:
        raise GroupRuleError(f"Unsupported op {op!r} for field {field!r}")


def _validate_scalar_operand(op: str, value: Any, field: str) -> None:
    if op == "eq":
        if value is not None and not isinstance(value, _SCALAR_TYPES):
            raise GroupRuleError(f"Field {field!r} with op='eq' requires a scalar value")
    elif op == "in":
        if (
            not isinstance(value, list)
            or not value
            or not all(v is None or isinstance(v, _SCALAR_TYPES) for v in value)
        ):
            raise GroupRuleError(
                f"Field {field!r} with op='in' requires a non-empty list of scalar values"
            )
    else:
        raise GroupRuleError(f"Unsupported op {op!r} for field {field!r}")


def _extract_unit_ids(op: str, value: Any, field: str) -> list[int | str]:
    if op == "eq":
        if isinstance(value, bool) or not isinstance(value, (int, str)) or value == "":
            raise GroupRuleError(f"Field {field!r} with op='eq' requires a unit id")
        return [value]
    if op == "in":
        if (
            not isinstance(value, list)
            or not value
            or any(isinstance(v, bool) or not isinstance(v, (int, str)) or v == "" for v in value)
        ):
            raise GroupRuleError(
                f"Field {field!r} with op='in' requires a non-empty list of unit ids"
            )
        return list(value)
    raise GroupRuleError(f"Unsupported op {op!r} for field {field!r}")


def _resolve_tenant_units(tenant_id: Any, unit_ids: set[int | str]) -> dict[str, str]:
    """Return ``{str(unit.pk): str(unit.path)}`` for ``unit_ids`` owned by ``tenant_id``."""
    if not unit_ids:
        return {}
    try:
        rows = list(
            OrgUnit._base_manager.filter(pk__in=unit_ids).values_list("pk", "tenant_id", "path")
        )
    except (ValueError, TypeError) as exc:
        raise GroupRuleError(f"Invalid unit id in group rule: {exc}") from exc

    found: dict[str, str] = {}
    for pk, unit_tenant_id, path in rows:
        if unit_tenant_id != tenant_id:
            raise GroupRuleError(f"Unit {pk!r} does not belong to the group's tenant")
        found[str(pk)] = str(path)

    missing = [uid for uid in unit_ids if str(uid) not in found]
    if missing:
        raise GroupRuleError(f"Unknown unit id(s) in group rule: {missing!r}")
    return found


def _walk_and_validate(
    node: Any,
    *,
    depth: int,
    counter: list[int],
    extra: dict[str, str],
    referenced_unit_ids: set[int | str],
) -> None:
    if depth > MAX_RULE_DEPTH:
        raise GroupRuleError(f"Group rule nesting exceeds maximum depth of {MAX_RULE_DEPTH}")
    if not isinstance(node, dict) or not node:
        raise GroupRuleError("Each group rule node must be a non-empty dict")

    counter[0] += 1
    if counter[0] > MAX_RULE_CLAUSES:
        raise GroupRuleError(f"Group rule exceeds maximum clause count of {MAX_RULE_CLAUSES}")

    combinator_keys = _COMBINATORS.intersection(node)
    if combinator_keys:
        if len(node) != 1:
            raise GroupRuleError("Combinator nodes ('all', 'any', 'not') cannot have extra keys")
        key = next(iter(combinator_keys))
        operand = node[key]
        if key == "not":
            _walk_and_validate(
                operand,
                depth=depth + 1,
                counter=counter,
                extra=extra,
                referenced_unit_ids=referenced_unit_ids,
            )
            return
        if not isinstance(operand, list) or not operand:
            raise GroupRuleError(f"Combinator {key!r} requires a non-empty list of rule nodes")
        for child in operand:
            _walk_and_validate(
                child,
                depth=depth + 1,
                counter=counter,
                extra=extra,
                referenced_unit_ids=referenced_unit_ids,
            )
        return

    field = node.get("field")
    if not isinstance(field, str) or "__" in field:
        raise GroupRuleError(f"Invalid rule field: {field!r}")
    op = node.get("op")
    if not isinstance(op, str):
        raise GroupRuleError(f"Rule predicate for {field!r} requires string 'op'")

    if field == "unit_attr":
        expected_keys = {"field", "key", "op", "value"}
        if set(node) != expected_keys:
            raise GroupRuleError(f"unit_attr predicate requires exact keys {sorted(expected_keys)}")
        attr_key = node["key"]
        if not isinstance(attr_key, str) or "__" in attr_key or not _ATTR_KEY_RE.match(attr_key):
            raise GroupRuleError(f"Invalid unit_attr key: {attr_key!r}")
        _validate_scalar_operand(op, node["value"], field)
        return

    expected_keys = {"field", "op", "value"}
    if set(node) != expected_keys:
        raise GroupRuleError(
            f"Rule predicate for {field!r} requires exact keys {sorted(expected_keys)}"
        )

    value = node["value"]
    if field in _STRING_FIELDS:
        _validate_string_operand(op, value, field)
    elif field in _UNIT_FIELDS:
        for uid in _extract_unit_ids(op, value, field):
            referenced_unit_ids.add(uid)
    elif field == "is_sponsored":
        if op != "eq" or not isinstance(value, bool):
            raise GroupRuleError("Field 'is_sponsored' requires op='eq' and a bool value")
    elif field in extra:
        _validate_scalar_operand(op, value, field)
    else:
        raise GroupRuleError(f"Unknown or disallowed rule field: {field!r}")


def validate_group_rule(
    tenant_id: Any,
    rule: Any,
    *,
    extra_fields: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Validate a group rule DSL tree and verify referenced units belong to ``tenant_id``."""
    extra = _normalized_extra_fields(extra_fields)
    referenced_unit_ids: set[int | str] = set()
    _walk_and_validate(
        rule,
        depth=1,
        counter=[0],
        extra=extra,
        referenced_unit_ids=referenced_unit_ids,
    )
    return _resolve_tenant_units(tenant_id, referenced_unit_ids)


def rule_uses_unit_subtree(rule: Any) -> bool:
    """Return True if ``rule`` contains any ``unit_subtree`` predicate."""
    if not isinstance(rule, dict):
        return False
    if "not" in rule:
        return rule_uses_unit_subtree(rule["not"])
    for key in ("all", "any"):
        if key in rule and isinstance(rule[key], list):
            return any(rule_uses_unit_subtree(child) for child in rule[key])
    return rule.get("field") == "unit_subtree"


def _compile_node(
    node: dict[str, Any],
    *,
    unit_paths: dict[str, str],
    extra: dict[str, str],
) -> Q:
    if "all" in node:
        result = Q()
        for child in node["all"]:
            result &= _compile_node(child, unit_paths=unit_paths, extra=extra)
        return result
    if "any" in node:
        result = Q()
        for idx, child in enumerate(node["any"]):
            compiled = _compile_node(child, unit_paths=unit_paths, extra=extra)
            result = compiled if idx == 0 else (result | compiled)
        return result
    if "not" in node:
        return ~_compile_node(node["not"], unit_paths=unit_paths, extra=extra)

    field = node["field"]
    op = node["op"]
    value = node["value"]

    if field == "kind":
        return Q(kind=value) if op == "eq" else Q(kind__in=value)
    if field == "status":
        return Q(status=value) if op == "eq" else Q(status__in=value)
    if field == "unit_kind":
        return Q(unit__kind=value) if op == "eq" else Q(unit__kind__in=value)
    if field == "unit_id":
        return Q(unit_id=value) if op == "eq" else Q(unit_id__in=value)
    if field == "unit_subtree":
        ids = [value] if op == "eq" else list(value)
        q = Q()
        for idx, uid in enumerate(ids):
            clause = Q(unit__path__descendant_of=unit_paths[str(uid)])
            q = clause if idx == 0 else (q | clause)
        return q
    if field == "unit_attr":
        lookup = f"unit__attrs__{node['key']}"
        return Q(**{lookup: value}) if op == "eq" else Q(**{f"{lookup}__in": value})
    if field == "is_sponsored":
        return Q(sponsor__isnull=not value)
    if field in extra:
        orm_field = extra[field]
        return Q(**{orm_field: value}) if op == "eq" else Q(**{f"{orm_field}__in": value})
    raise GroupRuleError(f"Unknown or disallowed rule field: {field!r}")


def _requires_sponsored(node: dict[str, Any], *, negated: bool = False) -> bool:
    """Return True if only sponsored memberships can satisfy ``node``."""
    if "not" in node:
        return _requires_sponsored(node["not"], negated=not negated)
    for key in ("all", "any"):
        if key in node:
            results = [_requires_sponsored(child, negated=negated) for child in node[key]]
            # "all" is a conjunction, and so is a negated "any".
            return any(results) if (key == "all") != negated else all(results)
    return node["field"] == "is_sponsored" and node["value"] is not negated


def compile_group_rule(
    tenant_id: Any,
    rule: Any,
    *,
    extra_fields: Mapping[str, str] | None = None,
) -> Q:
    """Validate and compile a rule DSL dict into a tenant-scoped Django ``Q`` object."""
    extra = _normalized_extra_fields(extra_fields)
    unit_paths = validate_group_rule(tenant_id, rule, extra_fields=extra)
    query = Q(tenant_id=tenant_id) & _compile_node(rule, unit_paths=unit_paths, extra=extra)
    # A sponsored (guest) membership joins only a rule that asks for sponsored memberships on every
    # branch. Otherwise a broad rule would widen a guest beyond what the sponsor delegated.
    if not _requires_sponsored(rule):
        query &= Q(sponsor__isnull=True)
    return query
