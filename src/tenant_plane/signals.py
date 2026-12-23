"""Decoupled domain signals shared across tenant-plane apps.

``audit`` subscribes to these signals without importing ``tenancy``, ``org``,
``authz``, or ``delegation``.
"""

from django.dispatch import Signal

decision_made = Signal()
assignment_granted = Signal()
assignment_revoked = Signal()
unit_moved = Signal()
invitation_created = Signal()
invitation_home_approved = Signal()
invitation_accepted = Signal()
invitation_declined = Signal()
invitation_expired = Signal()
invitation_revoked = Signal()
membership_status_changed = Signal()
role_permissions_changed = Signal()
sod_rule_created = Signal()
sod_rule_deleted = Signal()
group_membership_changed = Signal()
group_rule_updated = Signal()
group_synced = Signal()

__all__ = [
    "assignment_granted",
    "assignment_revoked",
    "decision_made",
    "group_membership_changed",
    "group_rule_updated",
    "group_synced",
    "invitation_accepted",
    "invitation_created",
    "invitation_declined",
    "invitation_expired",
    "invitation_home_approved",
    "invitation_revoked",
    "membership_status_changed",
    "role_permissions_changed",
    "sod_rule_created",
    "sod_rule_deleted",
    "unit_moved",
]
