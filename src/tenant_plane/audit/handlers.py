from __future__ import annotations

import random
from collections.abc import Callable
from typing import Any

from django.db import transaction

from tenant_plane import conf
from tenant_plane.audit.writers import get_audit_writer, track_denial
from tenant_plane.request_id import current_request_id
from tenant_plane.signals import (
    assignment_granted,
    assignment_revoked,
    decision_made,
    group_membership_changed,
    group_rule_updated,
    group_synced,
    invitation_accepted,
    invitation_created,
    invitation_declined,
    invitation_expired,
    invitation_home_approved,
    invitation_revoked,
    membership_status_changed,
    role_permissions_changed,
    sod_rule_created,
    sod_rule_deleted,
    unit_moved,
)


def should_log_decision(
    *,
    allowed: bool,
    sensitive: bool,
    sample_rate: float | None = None,
    rng: Callable[[], float] | None = None,
) -> bool:
    """Return True if a decision should be written to ``DecisionLog``.

    Denials and sensitive permissions are always logged. Routine allows are
    sampled according to ``AUDIT_ALLOW_SAMPLE_RATE``.
    """
    if not allowed or sensitive:
        return True
    rate = float(conf.get("AUDIT_ALLOW_SAMPLE_RATE") if sample_rate is None else sample_rate)
    if rate <= 0.0:
        return False
    if rate >= 1.0:
        return True
    draw = (rng or random.random)()
    return draw < rate


def _str_id(value: Any) -> str:
    return "" if value is None else str(value)


def handle_decision_made(
    sender: Any,
    *,
    ctx: Any = None,
    decision: Any,
    resource: Any = None,
    sensitive: bool = False,
    request_id: str = "",
    **kwargs: Any,
) -> None:
    if not conf.get("AUDIT_ENABLED"):
        return
    allowed = bool(decision.allowed)
    is_sensitive = bool(sensitive)
    if not should_log_decision(allowed=allowed, sensitive=is_sensitive):
        return

    tenant = getattr(ctx, "tenant", None) if ctx is not None else None
    membership = getattr(ctx, "membership", None) if ctx is not None else None

    record: dict[str, Any] = {
        "request_id": str(request_id or current_request_id())[:64],
        "tenant_id": _str_id(getattr(tenant, "pk", None)),
        "membership_id": _str_id(getattr(membership, "pk", None)),
        "permission": str(decision.permission),
        "resource_type": str(resource.type) if resource is not None else "",
        "resource_id": _str_id(getattr(resource, "id", None)) if resource is not None else "",
        "allowed": allowed,
        "sensitive": is_sensitive,
        "reason": str(decision.reason),
        "matched_assignment_id": _str_id(getattr(decision, "matched_assignment_id", None)),
    }
    # Savepoint: a failed insert must not poison the caller's transaction.
    writer = get_audit_writer()
    with transaction.atomic():
        writer.write_decision(record)
    if not allowed:
        track_denial(writer, record)


def handle_assignment_granted(
    sender: Any,
    *,
    ctx: Any = None,
    assignment: Any,
    **kwargs: Any,
) -> None:
    if not conf.get("AUDIT_ENABLED"):
        return
    membership = getattr(ctx, "membership", None) if ctx is not None else None
    raw_allowed_fields = getattr(assignment, "allowed_fields", None)
    record: dict[str, Any] = {
        "event_type": "assignment.granted",
        "tenant_id": _str_id(getattr(assignment, "tenant_id", None)),
        "actor_membership_id": _str_id(getattr(membership, "pk", None)),
        "target_type": "role_assignment",
        "target_id": _str_id(getattr(assignment, "pk", None)),
        "payload": {
            "role_id": _str_id(getattr(assignment, "role_id", None)),
            "scope_type": str(getattr(assignment, "scope_type", "")),
            "membership_id": _str_id(getattr(assignment, "membership_id", None)) or None,
            "group_id": _str_id(getattr(assignment, "group_id", None)) or None,
            "unit_id": _str_id(getattr(assignment, "unit_id", None)) or None,
            "include_descendants": bool(getattr(assignment, "include_descendants", False)),
            "resource_type": str(getattr(assignment, "resource_type", "")),
            "resource_id": str(getattr(assignment, "resource_id", "")),
            "source": str(getattr(assignment, "source", "")),
            "conditions": dict(getattr(assignment, "conditions", None) or {}),
            "allowed_fields": (
                list(raw_allowed_fields) if raw_allowed_fields is not None else None
            ),
        },
    }
    get_audit_writer().write_change(record)


def handle_assignment_revoked(
    sender: Any,
    *,
    ctx: Any = None,
    assignment: Any,
    **kwargs: Any,
) -> None:
    if not conf.get("AUDIT_ENABLED"):
        return
    membership = getattr(ctx, "membership", None) if ctx is not None else None
    revoked_at = getattr(assignment, "revoked_at", None)
    record: dict[str, Any] = {
        "event_type": "assignment.revoked",
        "tenant_id": _str_id(getattr(assignment, "tenant_id", None)),
        "actor_membership_id": _str_id(getattr(membership, "pk", None)),
        "target_type": "role_assignment",
        "target_id": _str_id(getattr(assignment, "pk", None)),
        "payload": {
            "role_id": _str_id(getattr(assignment, "role_id", None)),
            "revoked_at": revoked_at.isoformat() if revoked_at is not None else None,
        },
    }
    get_audit_writer().write_change(record)


def handle_unit_moved(
    sender: Any,
    *,
    unit: Any,
    old_parent_id: Any = None,
    new_parent_id: Any = None,
    ctx: Any = None,
    **kwargs: Any,
) -> None:
    if not conf.get("AUDIT_ENABLED"):
        return
    membership = getattr(ctx, "membership", None) if ctx is not None else None
    record: dict[str, Any] = {
        "event_type": "unit.moved",
        "tenant_id": _str_id(getattr(unit, "tenant_id", None)),
        "actor_membership_id": _str_id(getattr(membership, "pk", None)),
        "target_type": "org_unit",
        "target_id": _str_id(getattr(unit, "pk", None)),
        "payload": {
            "old_parent_id": _str_id(old_parent_id) or None,
            "new_parent_id": _str_id(new_parent_id) or None,
            "path": str(getattr(unit, "path", "")),
        },
    }
    get_audit_writer().write_change(record)


def _write_invitation_change(
    *,
    event_type: str,
    ctx: Any,
    invitation: Any,
    extra_payload: dict[str, Any] | None = None,
) -> None:
    if not conf.get("AUDIT_ENABLED"):
        return
    membership = getattr(ctx, "membership", None) if ctx is not None else None
    payload: dict[str, Any] = {
        "state": str(getattr(invitation, "state", "")),
        "home_membership_id": _str_id(getattr(invitation, "home_membership_id", None)) or None,
        "host_unit_id": _str_id(getattr(invitation, "host_unit_id", None)) or None,
        "role_id": _str_id(getattr(invitation, "role_id", None)) or None,
        "scope_type": str(getattr(invitation, "scope_type", "")),
    }
    if extra_payload:
        payload.update(extra_payload)
    record: dict[str, Any] = {
        "event_type": event_type,
        "tenant_id": _str_id(getattr(invitation, "tenant_id", None)),
        "actor_membership_id": _str_id(getattr(membership, "pk", None)),
        "target_type": "invitation",
        "target_id": _str_id(getattr(invitation, "pk", None)),
        "payload": payload,
    }
    get_audit_writer().write_change(record)


def handle_invitation_created(
    sender: Any,
    *,
    ctx: Any = None,
    invitation: Any,
    **kwargs: Any,
) -> None:
    _write_invitation_change(
        event_type="invitation.created",
        ctx=ctx,
        invitation=invitation,
        extra_payload={
            "include_descendants": bool(getattr(invitation, "include_descendants", False)),
            "resource_type": str(getattr(invitation, "resource_type", "")),
            "resource_id": str(getattr(invitation, "resource_id", "")),
            "membership_kind": str(getattr(invitation, "membership_kind", "")),
        },
    )


def handle_invitation_home_approved(
    sender: Any,
    *,
    ctx: Any = None,
    invitation: Any,
    **kwargs: Any,
) -> None:
    approved_at = getattr(invitation, "home_approved_at", None)
    _write_invitation_change(
        event_type="invitation.home_approved",
        ctx=ctx,
        invitation=invitation,
        extra_payload={
            "home_approved_by_id": _str_id(getattr(invitation, "home_approved_by_id", None))
            or None,
            "home_approved_at": approved_at.isoformat() if approved_at is not None else None,
        },
    )


def handle_invitation_accepted(
    sender: Any,
    *,
    ctx: Any = None,
    invitation: Any,
    **kwargs: Any,
) -> None:
    accepted_at = getattr(invitation, "accepted_at", None)
    _write_invitation_change(
        event_type="invitation.accepted",
        ctx=ctx,
        invitation=invitation,
        extra_payload={
            "accepted_at": accepted_at.isoformat() if accepted_at is not None else None,
            "sponsored_membership_id": _str_id(getattr(invitation, "sponsored_membership_id", None))
            or None,
            "role_assignment_id": _str_id(getattr(invitation, "role_assignment_id", None)) or None,
        },
    )


def handle_invitation_declined(
    sender: Any,
    *,
    ctx: Any = None,
    invitation: Any,
    **kwargs: Any,
) -> None:
    _write_invitation_change(
        event_type="invitation.declined",
        ctx=ctx,
        invitation=invitation,
    )


def handle_invitation_expired(
    sender: Any,
    *,
    ctx: Any = None,
    invitation: Any,
    **kwargs: Any,
) -> None:
    _write_invitation_change(
        event_type="invitation.expired",
        ctx=ctx,
        invitation=invitation,
    )


def handle_invitation_revoked(
    sender: Any,
    *,
    ctx: Any = None,
    invitation: Any,
    **kwargs: Any,
) -> None:
    revoked_at = getattr(invitation, "revoked_at", None)
    _write_invitation_change(
        event_type="invitation.revoked",
        ctx=ctx,
        invitation=invitation,
        extra_payload={
            "revoked_by_id": _str_id(getattr(invitation, "revoked_by_id", None)) or None,
            "revoked_at": revoked_at.isoformat() if revoked_at is not None else None,
        },
    )


def _write_sod_rule_change(
    *,
    event_type: str,
    ctx: Any,
    rule: Any,
) -> None:
    if not conf.get("AUDIT_ENABLED"):
        return
    membership = getattr(ctx, "membership", None) if ctx is not None else None
    perm_a = getattr(rule, "permission_a", None)
    perm_b = getattr(rule, "permission_b", None)
    record: dict[str, Any] = {
        "event_type": event_type,
        "tenant_id": _str_id(getattr(rule, "tenant_id", None)),
        "actor_membership_id": _str_id(getattr(membership, "pk", None)),
        "target_type": "permission_conflict",
        "target_id": _str_id(getattr(rule, "pk", None)),
        "payload": {
            "permission_a": str(getattr(perm_a, "code", "") or ""),
            "permission_b": str(getattr(perm_b, "code", "") or ""),
            "scope_mode": str(getattr(rule, "scope_mode", "")),
            "reason": str(getattr(rule, "reason", "")),
        },
    }
    get_audit_writer().write_change(record)


def handle_sod_rule_created(
    sender: Any,
    *,
    ctx: Any = None,
    rule: Any,
    **kwargs: Any,
) -> None:
    _write_sod_rule_change(event_type="sod.rule_created", ctx=ctx, rule=rule)


def handle_sod_rule_deleted(
    sender: Any,
    *,
    ctx: Any = None,
    rule: Any,
    **kwargs: Any,
) -> None:
    _write_sod_rule_change(event_type="sod.rule_deleted", ctx=ctx, rule=rule)


def handle_group_rule_updated(
    sender: Any,
    *,
    ctx: Any = None,
    group: Any,
    **kwargs: Any,
) -> None:
    if not conf.get("AUDIT_ENABLED"):
        return
    membership = getattr(ctx, "membership", None) if ctx is not None else None
    record: dict[str, Any] = {
        "event_type": "group.rule_updated",
        "tenant_id": _str_id(getattr(group, "tenant_id", None)),
        "actor_membership_id": _str_id(getattr(membership, "pk", None)),
        "target_type": "group",
        "target_id": _str_id(getattr(group, "pk", None)),
        "payload": {
            "name": str(getattr(group, "name", "")),
            "mode": str(getattr(group, "mode", "")),
        },
    }
    get_audit_writer().write_change(record)


def handle_group_synced(
    sender: Any,
    *,
    ctx: Any = None,
    group: Any,
    result: Any,
    **kwargs: Any,
) -> None:
    if not conf.get("AUDIT_ENABLED"):
        return
    membership = getattr(ctx, "membership", None) if ctx is not None else None
    added = tuple(getattr(result, "added", ()))
    removed = tuple(getattr(result, "removed", ()))
    sod_skipped = tuple(getattr(result, "sod_skipped", ()))
    record: dict[str, Any] = {
        "event_type": "group.synced",
        "tenant_id": _str_id(getattr(group, "tenant_id", None)),
        "actor_membership_id": _str_id(getattr(membership, "pk", None)),
        "target_type": "group",
        "target_id": _str_id(getattr(group, "pk", None)),
        "payload": {
            "added_count": len(added),
            "removed_count": len(removed),
            "sod_skipped_ids": [str(mid) for mid in sod_skipped],
        },
    }
    get_audit_writer().write_change(record)


def handle_role_permissions_changed(
    sender: Any,
    *,
    ctx: Any = None,
    role: Any,
    field: str,
    action: str,
    permission_codes: list[str] | tuple[str, ...] = (),
    old_policy_rules: list[Any] | None = None,
    new_policy_rules: list[Any] | None = None,
    **kwargs: Any,
) -> None:
    if not conf.get("AUDIT_ENABLED"):
        return
    membership = getattr(ctx, "membership", None) if ctx is not None else None
    record: dict[str, Any] = {
        "event_type": "role.permissions_changed",
        "tenant_id": _str_id(getattr(role, "tenant_id", None)),
        "actor_membership_id": _str_id(getattr(membership, "pk", None)),
        "target_type": "role",
        "target_id": _str_id(getattr(role, "pk", None)),
        "payload": {
            "role_name": str(getattr(role, "name", "")),
            "field": str(field),
            "action": str(action),
            "permission_codes": [str(code) for code in permission_codes],
        },
    }
    if field == "policy_rules":
        record["payload"]["old_policy_rules"] = old_policy_rules
        record["payload"]["new_policy_rules"] = new_policy_rules
    get_audit_writer().write_change(record)


def handle_group_membership_changed(
    sender: Any,
    *,
    ctx: Any = None,
    group: Any,
    action: str,
    membership_ids: list[Any] | tuple[Any, ...] = (),
    **kwargs: Any,
) -> None:
    if not conf.get("AUDIT_ENABLED"):
        return
    membership = getattr(ctx, "membership", None) if ctx is not None else None
    record: dict[str, Any] = {
        "event_type": "group.membership_changed",
        "tenant_id": _str_id(getattr(group, "tenant_id", None)),
        "actor_membership_id": _str_id(getattr(membership, "pk", None)),
        "target_type": "group",
        "target_id": _str_id(getattr(group, "pk", None)),
        "payload": {
            "group_name": str(getattr(group, "name", "")),
            "action": str(action),
            "membership_ids": [str(mid) for mid in membership_ids],
        },
    }
    get_audit_writer().write_change(record)


def handle_membership_status_changed(
    sender: Any,
    *,
    ctx: Any = None,
    membership: Any,
    old_status: str,
    new_status: str,
    **kwargs: Any,
) -> None:
    if not conf.get("AUDIT_ENABLED"):
        return
    actor_membership = getattr(ctx, "membership", None) if ctx is not None else None
    record: dict[str, Any] = {
        "event_type": "membership.status_changed",
        "tenant_id": _str_id(getattr(membership, "tenant_id", None)),
        "actor_membership_id": _str_id(getattr(actor_membership, "pk", None)),
        "target_type": "membership",
        "target_id": _str_id(getattr(membership, "pk", None)),
        "payload": {
            "old_status": str(old_status),
            "new_status": str(new_status),
        },
    }
    get_audit_writer().write_change(record)


def connect_audit_signals() -> None:
    decision_made.connect(
        handle_decision_made,
        dispatch_uid="tenant_plane.audit.decision_made",
    )
    assignment_granted.connect(
        handle_assignment_granted,
        dispatch_uid="tenant_plane.audit.assignment_granted",
    )
    assignment_revoked.connect(
        handle_assignment_revoked,
        dispatch_uid="tenant_plane.audit.assignment_revoked",
    )
    unit_moved.connect(
        handle_unit_moved,
        dispatch_uid="tenant_plane.audit.unit_moved",
    )
    invitation_created.connect(
        handle_invitation_created,
        dispatch_uid="tenant_plane.audit.invitation_created",
    )
    invitation_home_approved.connect(
        handle_invitation_home_approved,
        dispatch_uid="tenant_plane.audit.invitation_home_approved",
    )
    invitation_accepted.connect(
        handle_invitation_accepted,
        dispatch_uid="tenant_plane.audit.invitation_accepted",
    )
    invitation_declined.connect(
        handle_invitation_declined,
        dispatch_uid="tenant_plane.audit.invitation_declined",
    )
    invitation_expired.connect(
        handle_invitation_expired,
        dispatch_uid="tenant_plane.audit.invitation_expired",
    )
    invitation_revoked.connect(
        handle_invitation_revoked,
        dispatch_uid="tenant_plane.audit.invitation_revoked",
    )
    sod_rule_created.connect(
        handle_sod_rule_created,
        dispatch_uid="tenant_plane.audit.sod_rule_created",
    )
    sod_rule_deleted.connect(
        handle_sod_rule_deleted,
        dispatch_uid="tenant_plane.audit.sod_rule_deleted",
    )
    group_rule_updated.connect(
        handle_group_rule_updated,
        dispatch_uid="tenant_plane.audit.group_rule_updated",
    )
    group_synced.connect(
        handle_group_synced,
        dispatch_uid="tenant_plane.audit.group_synced",
    )
    role_permissions_changed.connect(
        handle_role_permissions_changed,
        dispatch_uid="tenant_plane.audit.role_permissions_changed",
    )
    group_membership_changed.connect(
        handle_group_membership_changed,
        dispatch_uid="tenant_plane.audit.group_membership_changed",
    )
    membership_status_changed.connect(
        handle_membership_status_changed,
        dispatch_uid="tenant_plane.audit.membership_status_changed",
    )


def disconnect_audit_signals() -> None:
    decision_made.disconnect(dispatch_uid="tenant_plane.audit.decision_made")
    assignment_granted.disconnect(dispatch_uid="tenant_plane.audit.assignment_granted")
    assignment_revoked.disconnect(dispatch_uid="tenant_plane.audit.assignment_revoked")
    unit_moved.disconnect(dispatch_uid="tenant_plane.audit.unit_moved")
    invitation_created.disconnect(dispatch_uid="tenant_plane.audit.invitation_created")
    invitation_home_approved.disconnect(dispatch_uid="tenant_plane.audit.invitation_home_approved")
    invitation_accepted.disconnect(dispatch_uid="tenant_plane.audit.invitation_accepted")
    invitation_declined.disconnect(dispatch_uid="tenant_plane.audit.invitation_declined")
    invitation_expired.disconnect(dispatch_uid="tenant_plane.audit.invitation_expired")
    invitation_revoked.disconnect(dispatch_uid="tenant_plane.audit.invitation_revoked")
    sod_rule_created.disconnect(dispatch_uid="tenant_plane.audit.sod_rule_created")
    sod_rule_deleted.disconnect(dispatch_uid="tenant_plane.audit.sod_rule_deleted")
    group_rule_updated.disconnect(dispatch_uid="tenant_plane.audit.group_rule_updated")
    group_synced.disconnect(dispatch_uid="tenant_plane.audit.group_synced")
    role_permissions_changed.disconnect(dispatch_uid="tenant_plane.audit.role_permissions_changed")
    group_membership_changed.disconnect(dispatch_uid="tenant_plane.audit.group_membership_changed")
    membership_status_changed.disconnect(
        dispatch_uid="tenant_plane.audit.membership_status_changed"
    )
