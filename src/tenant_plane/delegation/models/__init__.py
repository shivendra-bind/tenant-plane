from __future__ import annotations

from typing import Any

from django.conf import settings
from django.contrib.postgres.fields import DateTimeRangeField
from django.core.exceptions import ValidationError
from django.db import models
from django.db.models import Q

from tenant_plane.authz.models import Role, RoleAssignment, ScopeType, check_constraint
from tenant_plane.org.models import OrgUnit, get_membership_model
from tenant_plane.tenancy.context import current_context
from tenant_plane.tenancy.models import TenantMismatchError, TenantScopedModel

MEMBERSHIP_MODEL = getattr(
    settings,
    "TENANT_PLANE_MEMBERSHIP_MODEL",
    "tenant_plane_org.Membership",
)

INVITATION_SCOPE_CHOICES = (
    (ScopeType.UNIT, "Unit"),
    (ScopeType.RESOURCE, "Resource"),
)


class InvitationState(models.TextChoices):
    PENDING = "pending", "Pending"
    AWAITING_HOME_APPROVAL = "awaiting_home_approval", "Awaiting home approval"
    ACCEPTED = "accepted", "Accepted"
    DECLINED = "declined", "Declined"
    EXPIRED = "expired", "Expired"
    REVOKED = "revoked", "Revoked"


class Invitation(TenantScopedModel):
    home_membership = models.ForeignKey(
        MEMBERSHIP_MODEL,
        on_delete=models.PROTECT,
        related_name="received_invitations",
    )
    host_unit = models.ForeignKey(
        OrgUnit,
        on_delete=models.PROTECT,
        related_name="host_invitations",
    )
    resource_unit = models.ForeignKey(
        OrgUnit,
        null=True,
        blank=True,
        on_delete=models.PROTECT,
        related_name="resource_invitations",
    )
    role = models.ForeignKey(
        Role,
        on_delete=models.PROTECT,
        related_name="invitations",
    )
    scope_type = models.CharField(
        max_length=16,
        choices=INVITATION_SCOPE_CHOICES,
    )
    include_descendants = models.BooleanField(default=False)
    resource_type = models.CharField(max_length=128, blank=True, default="")
    resource_id = models.CharField(max_length=255, blank=True, default="")
    valid = DateTimeRangeField()
    state = models.CharField(
        max_length=32,
        choices=InvitationState.choices,
        default=InvitationState.PENDING,
    )
    membership_kind = models.CharField(max_length=64, default="guest")
    invited_by = models.ForeignKey(
        MEMBERSHIP_MODEL,
        on_delete=models.PROTECT,
        related_name="sent_invitations",
    )
    home_approved_by = models.ForeignKey(
        MEMBERSHIP_MODEL,
        null=True,
        blank=True,
        on_delete=models.PROTECT,
        related_name="approved_invitations",
    )
    home_approved_at = models.DateTimeField(null=True, blank=True)
    accepted_at = models.DateTimeField(null=True, blank=True)
    revoked_by = models.ForeignKey(
        MEMBERSHIP_MODEL,
        null=True,
        blank=True,
        on_delete=models.PROTECT,
        related_name="revoked_invitations",
    )
    revoked_at = models.DateTimeField(null=True, blank=True)
    sponsored_membership = models.OneToOneField(
        MEMBERSHIP_MODEL,
        null=True,
        blank=True,
        on_delete=models.PROTECT,
        related_name="source_invitation",
    )
    role_assignment = models.OneToOneField(
        RoleAssignment,
        null=True,
        blank=True,
        on_delete=models.PROTECT,
        related_name="source_invitation",
    )
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = "tenant_plane_delegation_invitation"
        indexes = [  # noqa: RUF012
            models.Index(fields=("tenant", "state"), name="tp_deleg_inv_tenant_state_idx"),
            models.Index(
                fields=("tenant", "home_membership", "state"),
                name="tp_deleg_inv_home_state_idx",
            ),
            models.Index(
                fields=("tenant", "host_unit", "state"),
                name="tp_deleg_inv_host_state_idx",
            ),
        ]
        constraints = [  # noqa: RUF012
            check_constraint(
                condition=(
                    (
                        Q(scope_type=ScopeType.UNIT)
                        & Q(resource_type="")
                        & Q(resource_id="")
                        & Q(resource_unit__isnull=True)
                    )
                    | (
                        Q(scope_type=ScopeType.RESOURCE)
                        & ~Q(resource_type="")
                        & ~Q(resource_id="")
                        & Q(include_descendants=False)
                    )
                ),
                name="tenant_plane_delegation_invitation_valid_scope",
            ),
        ]

    def clean(self) -> None:
        super().clean()
        if self.valid is None or self.valid.isempty:
            raise ValidationError({"valid": "Invitation.valid must be a non-empty range."})

    def save(self, *args: Any, **kwargs: Any) -> None:
        if self.valid is None or self.valid.isempty:
            raise ValueError("Invitation.valid cannot be empty")

        tenant_id = self.tenant_id or getattr(getattr(self, "tenant", None), "pk", None)
        if tenant_id is None:
            ctx = current_context()
            if ctx is not None:
                tenant_id = ctx.tenant.pk

        if tenant_id is not None:
            if self.host_unit_id is not None:
                unit_tenant_id = (
                    OrgUnit._base_manager.filter(pk=self.host_unit_id)
                    .values_list("tenant_id", flat=True)
                    .first()
                )
                if unit_tenant_id != tenant_id:
                    raise TenantMismatchError(
                        "Invitation host_unit must belong to the invitation tenant"
                    )

            if self.resource_unit_id is not None:
                resource_unit_tenant_id = (
                    OrgUnit._base_manager.filter(pk=self.resource_unit_id)
                    .values_list("tenant_id", flat=True)
                    .first()
                )
                if resource_unit_tenant_id != tenant_id:
                    raise TenantMismatchError(
                        "Invitation resource_unit must belong to the invitation tenant"
                    )

            membership_model = get_membership_model()
            for field_name in (
                "home_membership_id",
                "invited_by_id",
                "home_approved_by_id",
                "revoked_by_id",
                "sponsored_membership_id",
            ):
                mem_id = getattr(self, field_name, None)
                if mem_id is not None:
                    mem_tenant_id = (
                        membership_model._base_manager.filter(pk=mem_id)
                        .values_list("tenant_id", flat=True)
                        .first()
                    )
                    if mem_tenant_id != tenant_id:
                        raise TenantMismatchError(
                            f"Invitation {field_name} must belong to the invitation tenant"
                        )

            if self.role_id is not None:
                role_row = (
                    Role._base_manager.filter(pk=self.role_id).values_list("tenant_id").first()
                )
                if role_row is None or (role_row[0] is not None and role_row[0] != tenant_id):
                    raise TenantMismatchError(
                        "Invitation role must be a system role or belong to the invitation tenant"
                    )

            if self.role_assignment_id is not None:
                ra_tenant_id = (
                    RoleAssignment._base_manager.filter(pk=self.role_assignment_id)
                    .values_list("tenant_id", flat=True)
                    .first()
                )
                if ra_tenant_id != tenant_id:
                    raise TenantMismatchError(
                        "Invitation role_assignment must belong to the invitation tenant"
                    )

        super().save(*args, **kwargs)


__all__ = [
    "Invitation",
    "InvitationState",
]
