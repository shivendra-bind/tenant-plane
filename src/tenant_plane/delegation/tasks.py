from __future__ import annotations

from datetime import datetime

from django.db import transaction
from django.utils import timezone

from tenant_plane.delegation.models import Invitation, InvitationState
from tenant_plane.delegation.signals import invitation_expired
from tenant_plane.tenancy.context import context
from tenant_plane.tenancy.models import get_tenant_model


def expire_invitations(*, now: datetime | None = None) -> int:
    """Mark overdue pending/awaiting-approval invitations as expired across all tenants.

    This task only updates invitation state; authorization enforcement never depends on it
    because validity windows are rechecked on every decision.
    """
    cutoff = timezone.now() if now is None else now
    total = 0
    tenant_model = get_tenant_model()
    # Invitation is protected by FORCE RLS: process each tenant inside its own context and
    # transaction, isolating failures and keeping row locks per-tenant.
    for tenant in tenant_model._base_manager.all().iterator():
        with transaction.atomic(), context(tenant):
            expired = list(
                Invitation._base_manager.select_for_update().filter(
                    tenant_id=tenant.pk,
                    state__in=(
                        InvitationState.PENDING,
                        InvitationState.AWAITING_HOME_APPROVAL,
                    ),
                    valid__endswith__lte=cutoff,
                )
            )
            if not expired:
                continue
            Invitation._base_manager.filter(pk__in=[inv.pk for inv in expired]).update(
                state=InvitationState.EXPIRED
            )
            for inv in expired:
                inv.state = InvitationState.EXPIRED
                # No actor: expiry is system-driven, so ctx carries no membership.
                invitation_expired.send(sender=Invitation, ctx=None, invitation=inv)
            total += len(expired)
    return total


__all__ = ["expire_invitations"]
