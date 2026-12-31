import pytest
from django.apps import apps
from django.conf import settings
from django.contrib.auth import get_user_model
from django.db import connection

EXPECTED_LABELS = {
    "tenant_plane_tenancy",
    "tenant_plane_org",
    "tenant_plane_authz",
    "tenant_plane_delegation",
    "tenant_plane_audit",
}


def test_apps_have_explicit_labels():
    labels = {c.label for c in apps.get_app_configs() if c.name.startswith("tenant_plane.")}
    assert labels == EXPECTED_LABELS


def test_public_api_importable():
    from tenant_plane import api

    assert set(api.__all__) == {
        "AbstractMembership",
        "AbstractTenant",
        "AddTenantUnitConstraints",
        "AssignmentSource",
        "AuthorizationError",
        "ChangeLog",
        "ConditionError",
        "Context",
        "Decision",
        "DecisionLog",
        "DelegationConflictError",
        "DelegationGovernanceError",
        "DelegationStateError",
        "EnableTenantRLS",
        "GrantGovernanceError",
        "Group",
        "GroupMode",
        "GroupRuleError",
        "GroupSyncResult",
        "Invitation",
        "InvitationState",
        "NoContextError",
        "OrgUnit",
        "Permission",
        "PermissionConflict",
        "PermissionConflictSpec",
        "PermissionSet",
        "PermissionSpec",
        "PolicyBackend",
        "PolicyBuilder",
        "PolicyRuleSpec",
        "ResourceRef",
        "ResourceSpec",
        "Role",
        "RoleAssignment",
        "RoleTemplateSpec",
        "ScopeType",
        "SeparationOfDutiesError",
        "SoDScopeMode",
        "Tenant",
        "TenantMismatchError",
        "TenantScopedModel",
        "UnitScopedModel",
        "accept",
        "add_group_member",
        "approve_home",
        "assignment_granted",
        "assignment_revoked",
        "authorize",
        "canonicalize_condition",
        "check",
        "context",
        "create_group",
        "create_sod_rule",
        "create_unit",
        "current_context",
        "current_request_id",
        "request_id_scope",
        "decision_made",
        "decline",
        "delete_sod_rule",
        "expire_invitations",
        "flush_audit_buffers",
        "get_membership_model",
        "get_tenant_model",
        "grant_role",
        "group_membership_changed",
        "group_rule_updated",
        "group_synced",
        "has_any_grant",
        "invitation_accepted",
        "invitation_created",
        "invitation_declined",
        "invitation_expired",
        "invitation_home_approved",
        "invitation_revoked",
        "invite",
        "membership_status_changed",
        "move_unit",
        "permissions_for",
        "permitted_fields",
        "pick_permitted_fields",
        "prepare_create",
        "prepare_update",
        "registry",
        "remove_group_member",
        "requires_home_approval",
        "revoke",
        "revoke_assignment",
        "role_permissions_changed",
        "scope_queryset",
        "set_membership",
        "sod_rule_created",
        "sod_rule_deleted",
        "sync_group",
        "sync_permissions",
        "sync_tenant_groups",
        "unit_moved",
        "update_group_rule",
        "validate_condition",
    }


def test_project_uses_custom_user_model():
    assert settings.AUTH_USER_MODEL == "tests_project_users.User"
    assert get_user_model()._meta.label == "tests_project_users.User"


@pytest.mark.django_db
def test_postgresql_extensions_are_available():
    with connection.cursor() as cursor:
        cursor.execute("SELECT extname FROM pg_extension WHERE extname IN ('btree_gist', 'ltree')")
        extensions = {row[0] for row in cursor.fetchall()}

    assert extensions == {"btree_gist", "ltree"}
