from __future__ import annotations

from typing import Any

import django
from django.conf import settings
from django.contrib.postgres.fields import DateTimeRangeField
from django.core.exceptions import ValidationError
from django.db import models
from django.db.models import Q

from tenant_plane.org.models import OrgUnit, always_valid, get_membership_model
from tenant_plane.tenancy.context import current_context
from tenant_plane.tenancy.models import TenantMismatchError, TenantScopedModel

TENANT_MODEL = getattr(settings, "TENANT_PLANE_TENANT_MODEL", "tenant_plane_tenancy.Tenant")
MEMBERSHIP_MODEL = getattr(
    settings,
    "TENANT_PLANE_MEMBERSHIP_MODEL",
    "tenant_plane_org.Membership",
)


def check_constraint(condition: Q, name: str) -> models.CheckConstraint:
    """Build a CheckConstraint across Django versions (``check=`` became ``condition=`` in 5.1)."""
    if django.VERSION >= (5, 1):
        return models.CheckConstraint(condition=condition, name=name)
    return models.CheckConstraint(check=condition, name=name)  # type: ignore[call-arg]


class ScopeType(models.TextChoices):
    UNIT = "unit", "Unit"
    RESOURCE = "resource", "Resource"
    TENANT = "tenant", "Tenant"


class AssignmentSource(models.TextChoices):
    DIRECT = "direct", "Direct"
    GROUP = "group", "Group"
    SPONSORED = "sponsored", "Sponsored"
    DELEGATED = "delegated", "Delegated"


class SoDScopeMode(models.TextChoices):
    OVERLAPPING_SCOPE = "overlapping_scope", "Overlapping scope"
    MEMBERSHIP = "membership", "Membership"
    TENANT_USER = "tenant_user", "Tenant user"


class GroupMode(models.TextChoices):
    MANUAL = "manual", "Manual"
    RULE = "rule", "Rule-based"


class Permission(models.Model):
    code = models.CharField(max_length=191, unique=True)
    delegable = models.BooleanField(default=True)
    sensitive = models.BooleanField(default=False)
    description = models.TextField(blank=True, default="")

    class Meta:
        db_table = "tenant_plane_authz_permission"
        ordering = ("code",)

    def __str__(self) -> str:
        return self.code


class Role(models.Model):
    tenant = models.ForeignKey(
        TENANT_MODEL,
        null=True,
        blank=True,
        on_delete=models.CASCADE,
        related_name="+",
    )
    name = models.CharField(max_length=255)
    permissions = models.ManyToManyField(
        Permission,
        blank=True,
        related_name="roles",
    )
    max_delegable = models.ManyToManyField(
        Permission,
        blank=True,
        related_name="delegable_in_roles",
    )
    tenant_wide = models.BooleanField(default=False)
    policy_rules = models.JSONField(default=list, blank=True)

    class Meta:
        db_table = "tenant_plane_authz_role"
        constraints = [  # noqa: RUF012
            models.UniqueConstraint(
                fields=("tenant", "name"),
                condition=Q(tenant__isnull=False),
                name="tenant_plane_authz_role_tenant_name_uniq",
            ),
            models.UniqueConstraint(
                fields=("name",),
                condition=Q(tenant__isnull=True),
                name="tenant_plane_authz_role_system_name_uniq",
            ),
        ]

    def _validate_policy_rules(self) -> None:
        """Canonicalize ``policy_rules`` and reject codes that name no permission.

        A mistyped code would otherwise leave the intended permission without any restriction.
        """
        from tenant_plane.authz.conditions import ConditionError
        from tenant_plane.authz.policy import validate_policy_rules_json
        from tenant_plane.authz.registry import registry

        self.policy_rules = validate_policy_rules_json(self.policy_rules)
        codes = {rule["permission"] for rule in self.policy_rules}
        unknown = {code for code in codes if not registry.has_permission(code)}
        if unknown:
            unknown -= set(
                Permission.objects.filter(code__in=unknown).values_list("code", flat=True)
            )
        if unknown:
            raise ConditionError(f"policy_rules name unknown permission(s): {sorted(unknown)}")

    def clean(self) -> None:
        super().clean()
        if self.policy_rules:
            from tenant_plane.authz.conditions import ConditionError

            try:
                self._validate_policy_rules()
            except ConditionError as exc:
                raise ValidationError({"policy_rules": str(exc)}) from exc

    def save(self, *args: Any, **kwargs: Any) -> None:
        if self.policy_rules is None:
            self.policy_rules = []
        if self.policy_rules:
            self._validate_policy_rules()
        super().save(*args, **kwargs)

    def __str__(self) -> str:
        return self.name


class PermissionConflict(models.Model):
    tenant = models.ForeignKey(
        TENANT_MODEL,
        null=True,
        blank=True,
        on_delete=models.CASCADE,
        related_name="+",
    )
    permission_a = models.ForeignKey(
        Permission,
        on_delete=models.CASCADE,
        related_name="+",
    )
    permission_b = models.ForeignKey(
        Permission,
        on_delete=models.CASCADE,
        related_name="+",
    )
    scope_mode = models.CharField(
        max_length=24,
        choices=SoDScopeMode.choices,
        default=SoDScopeMode.OVERLAPPING_SCOPE,
    )
    reason = models.TextField(blank=True, default="")

    class Meta:
        db_table = "tenant_plane_authz_permissionconflict"
        constraints = [  # noqa: RUF012
            check_constraint(
                condition=Q(permission_a__lt=models.F("permission_b")),
                name="tenant_plane_authz_sod_canonical_order",
            ),
            models.UniqueConstraint(
                fields=("tenant", "permission_a", "permission_b"),
                condition=Q(tenant__isnull=False),
                name="tenant_plane_authz_sod_tenant_pair_uniq",
            ),
            models.UniqueConstraint(
                fields=("permission_a", "permission_b"),
                condition=Q(tenant__isnull=True),
                name="tenant_plane_authz_sod_system_pair_uniq",
            ),
        ]

    def clean(self) -> None:
        super().clean()
        if (
            self.permission_a_id is not None
            and self.permission_b_id is not None
            and self.permission_a_id == self.permission_b_id
        ):
            raise ValidationError("A permission cannot conflict with itself.")

    def save(self, *args: Any, **kwargs: Any) -> None:
        perm_a_id = self.permission_a_id
        perm_b_id = self.permission_b_id
        if perm_a_id is not None and perm_b_id is not None:
            if perm_a_id == perm_b_id:
                raise ValidationError("A permission cannot conflict with itself.")
            if perm_a_id > perm_b_id:
                self.permission_a_id, self.permission_b_id = perm_b_id, perm_a_id
        super().save(*args, **kwargs)

    def __str__(self) -> str:
        return f"{self.permission_a_id} <> {self.permission_b_id} ({self.scope_mode})"


class Group(TenantScopedModel):
    name = models.CharField(max_length=255)
    mode = models.CharField(
        max_length=16,
        choices=GroupMode.choices,
        default=GroupMode.MANUAL,
    )
    rule = models.JSONField(null=True, blank=True, default=None)
    memberships = models.ManyToManyField(
        MEMBERSHIP_MODEL,
        blank=True,
        related_name="authz_groups",
    )

    class Meta:
        db_table = "tenant_plane_authz_group"
        constraints = [  # noqa: RUF012
            models.UniqueConstraint(
                fields=("tenant", "name"),
                name="tenant_plane_authz_group_tenant_name_uniq",
            ),
            check_constraint(
                condition=(
                    (Q(mode=GroupMode.MANUAL) & Q(rule__isnull=True))
                    | (Q(mode=GroupMode.RULE) & Q(rule__isnull=False))
                ),
                name="tenant_plane_authz_group_mode_rule_consistent",
            ),
        ]

    def _resolve_effective_tenant_id(self) -> Any:
        tenant_id = self.tenant_id or getattr(getattr(self, "tenant", None), "pk", None)
        if tenant_id is None:
            ctx = current_context()
            if ctx is not None:
                tenant_id = ctx.tenant.pk
        return tenant_id

    def clean(self) -> None:
        super().clean()
        if self.mode == GroupMode.MANUAL and self.rule is not None:
            raise ValidationError({"rule": "Manual groups cannot have a rule."})
        if self.mode == GroupMode.RULE:
            if self.rule is None:
                raise ValidationError({"rule": "Rule-based groups require a rule."})
            tenant_id = self._resolve_effective_tenant_id()
            if tenant_id is not None:
                from tenant_plane.authz.rules import GroupRuleError, validate_group_rule

                try:
                    validate_group_rule(tenant_id, self.rule)
                except GroupRuleError as exc:
                    raise ValidationError({"rule": str(exc)}) from exc

    def save(self, *args: Any, **kwargs: Any) -> None:
        if self.mode == GroupMode.MANUAL and self.rule is not None:
            raise ValidationError("Manual groups cannot have a rule.")
        if self.mode == GroupMode.RULE:
            if self.rule is None:
                raise ValidationError("Rule-based groups require a rule.")
            tenant_id = self._resolve_effective_tenant_id()
            if tenant_id is not None:
                from tenant_plane.authz.rules import validate_group_rule

                validate_group_rule(tenant_id, self.rule)
        super().save(*args, **kwargs)

    def __str__(self) -> str:
        return self.name


class RoleAssignment(TenantScopedModel):
    membership = models.ForeignKey(
        MEMBERSHIP_MODEL,
        null=True,
        blank=True,
        on_delete=models.CASCADE,
        related_name="role_assignments",
    )
    group = models.ForeignKey(
        Group,
        null=True,
        blank=True,
        on_delete=models.CASCADE,
        related_name="role_assignments",
    )
    role = models.ForeignKey(
        Role,
        on_delete=models.PROTECT,
        related_name="assignments",
    )
    scope_type = models.CharField(max_length=16, choices=ScopeType.choices)
    unit = models.ForeignKey(
        OrgUnit,
        null=True,
        blank=True,
        on_delete=models.CASCADE,
        related_name="role_assignments",
    )
    include_descendants = models.BooleanField(default=False)
    resource_type = models.CharField(max_length=128, blank=True, default="")
    resource_id = models.CharField(max_length=255, blank=True, default="")
    valid = DateTimeRangeField(default=always_valid)
    source = models.CharField(
        max_length=16,
        choices=AssignmentSource.choices,
        default=AssignmentSource.DIRECT,
    )
    granted_by = models.ForeignKey(
        MEMBERSHIP_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="granted_assignments",
    )
    revoked_at = models.DateTimeField(null=True, blank=True)
    conditions = models.JSONField(default=dict, blank=True)
    allowed_fields = models.JSONField(null=True, blank=True, default=None)

    def clean(self) -> None:
        super().clean()
        if self.valid is None or self.valid.isempty:
            raise ValidationError({"valid": "valid must be a non-empty range."})
        from tenant_plane.authz.conditions import ConditionError, canonicalize_condition
        from tenant_plane.authz.policy import normalize_field_list

        if self.conditions:
            try:
                self.conditions = canonicalize_condition(self.conditions)
            except ConditionError as exc:
                raise ValidationError({"conditions": str(exc)}) from exc
        if self.allowed_fields is not None:
            try:
                norm = normalize_field_list(self.allowed_fields, context_label="allowed_fields")
                self.allowed_fields = list(norm) if norm is not None else None
            except ConditionError as exc:
                raise ValidationError({"allowed_fields": str(exc)}) from exc

    def save(self, *args: Any, **kwargs: Any) -> None:
        from tenant_plane.authz.conditions import canonicalize_condition
        from tenant_plane.authz.policy import normalize_field_list

        update_fields = kwargs.get("update_fields")
        if update_fields is None or "conditions" in update_fields:
            if self.conditions is None:
                self.conditions = {}
            elif self.conditions:
                self.conditions = canonicalize_condition(self.conditions)
        if (update_fields is None or "allowed_fields" in update_fields) and (
            self.allowed_fields is not None
        ):
            norm = normalize_field_list(self.allowed_fields, context_label="allowed_fields")
            self.allowed_fields = list(norm) if norm is not None else None
        tenant_id = self.tenant_id or getattr(getattr(self, "tenant", None), "pk", None)
        if tenant_id is None:
            ctx = current_context()
            if ctx is not None:
                tenant_id = ctx.tenant.pk

        if tenant_id is not None:
            membership_model = get_membership_model()
            for field_name in ("membership_id", "granted_by_id"):
                mem_id = getattr(self, field_name, None)
                if mem_id is not None:
                    mem_tenant_id = (
                        membership_model._base_manager.filter(pk=mem_id)
                        .values_list("tenant_id", flat=True)
                        .first()
                    )
                    if mem_tenant_id != tenant_id:
                        raise TenantMismatchError(
                            f"RoleAssignment {field_name} must belong to the assignment tenant"
                        )

            if self.group_id is not None:
                group_tenant_id = (
                    Group._base_manager.filter(pk=self.group_id)
                    .values_list("tenant_id", flat=True)
                    .first()
                )
                if group_tenant_id != tenant_id:
                    raise TenantMismatchError(
                        "RoleAssignment group must belong to the assignment tenant"
                    )

            if self.unit_id is not None:
                unit_tenant_id = (
                    OrgUnit._base_manager.filter(pk=self.unit_id)
                    .values_list("tenant_id", flat=True)
                    .first()
                )
                if unit_tenant_id != tenant_id:
                    raise TenantMismatchError(
                        "RoleAssignment unit must belong to the assignment tenant"
                    )

            if self.role_id is not None:
                role_row = (
                    Role._base_manager.filter(pk=self.role_id).values_list("tenant_id").first()
                )
                if role_row is None or (role_row[0] is not None and role_row[0] != tenant_id):
                    raise TenantMismatchError(
                        "RoleAssignment role must be a system role or belong to the assignment tenant"
                    )

        super().save(*args, **kwargs)

    class Meta:
        db_table = "tenant_plane_authz_roleassignment"
        constraints = [  # noqa: RUF012
            check_constraint(
                condition=(
                    (Q(membership__isnull=False) & Q(group__isnull=True))
                    | (Q(membership__isnull=True) & Q(group__isnull=False))
                ),
                name="tenant_plane_authz_assignment_single_subject",
            ),
            check_constraint(
                condition=(
                    (
                        Q(scope_type=ScopeType.UNIT)
                        & Q(unit__isnull=False)
                        & Q(resource_type="")
                        & Q(resource_id="")
                    )
                    | (
                        Q(scope_type=ScopeType.RESOURCE)
                        & Q(unit__isnull=True)
                        & ~Q(resource_type="")
                        & ~Q(resource_id="")
                        & Q(include_descendants=False)
                    )
                    | (
                        Q(scope_type=ScopeType.TENANT)
                        & Q(unit__isnull=True)
                        & Q(resource_type="")
                        & Q(resource_id="")
                        & Q(include_descendants=False)
                    )
                ),
                name="tenant_plane_authz_assignment_valid_scope",
            ),
        ]
