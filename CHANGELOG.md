# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0b1] - 2026-12-31

Initial open-source beta release under the MIT license.

### Added

- **`tenant_plane.tenancy`**: `Tenant` model, `context(tenant)` transaction-scoped context manager, `TenantMiddleware` (subdomain-based resolution), `EnableTenantRLS` migration operation, `tenant_plane_check_rls` management command, and RLS-enforced tenant managers.
- **`tenant_plane.org`**: Hierarchical `OrgUnit` tree backed by PostgreSQL `ltree`, `Membership` model, `UnitScopedModel`, `move_unit()`, and `MembershipMiddleware` with per-request session validation.
- **`tenant_plane.authz`**: Permission registry (`PermissionSpec`, `RoleTemplateSpec`), `sync_permissions`, roles and scoped `RoleAssignment`s, default-deny `check()`, `scope_queryset()`, authority-clamped `grant_role()`, separation of duties (`PermissionConflict`, `tenant_plane.authz.services.sod`), and rule-based groups (`Group.mode`/`rule`, `sync_groups`, auto-sync signals).
- **`tenant_plane.delegation`**: Sponsored guest access lifecycle (invitations, optional home-unit approval, acceptance, expiry via `expire_grants` / `expire_invitations`, and two-sided revocation).
- **`tenant_plane.audit`**: Append-only `DecisionLog` and change log subscribing via signals (isolated from other apps), request-ID propagation (`request_id_scope` / `REQUEST_ID_HEADER`), `audit_partitions`, and `audit_prune`.
- **`tenant_plane.api`**: Consolidated public API entry point.
- **`tenant_plane.contrib.drf`**: `TenantPlanePermission`, `TenantPlaneFilterBackend`, and `BearerAuthenticationMiddleware` / `bearer_membership_resolver`.
- **Declarative ABAC and field permissions**: `PolicyBuilder` / `Role.policy_rules`, `RoleAssignment.conditions` and `allowed_fields`, permission-level `conditions`, compiled to SQL by `scope_queryset()`. A predicate that cannot be decided (missing `$ref`, value of the wrong type) counts as "no" in an allow rule and "yes" in a deny rule. Rules must name existing permissions, and changes to them are written to the change log.
- **Write helpers**: `prepare_create()` / `prepare_update()` and `TenantPlaneSerializerMixin` evaluate rules on the values that will be stored, drop fields the member may not write, and refuse related rows of another tenant. A DRF view that overrides `create` or `perform_create` sets `defer_create_check_to_serializer = True` to leave the create check to the serializer.
- **`tenant_plane.contrib.allauth`**: `TenantPlaneAccountAdapter`, `select_membership()`, and invitation acceptance helper for `django-allauth`.
- **`tenant_plane.testing`**: Pytest plugin (`tp_world`, `tp_app_role`) and `IsolationConformance` suite for host applications.
- **Examples**: Runnable `examples/ums` and `examples/saas` (with `django-allauth`, membership chooser, and non-owner RLS role) consumer projects.
- **Database roles**: Documented and tested split into superuser, migrator (restricted table owner) and application role, used by the development database and the SaaS example.
- **Unit foreign keys** added by `EnableTenantRLS` and `AddTenantUnitConstraints` are checked against existing rows also when the migrating role is not a superuser. Databases migrated that way with an earlier build may hold rows that were never checked.
- **Documentation**: Architecture guide, threat model, and OIDC integration guide.
