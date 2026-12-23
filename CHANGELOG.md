# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0b1] - Unreleased

Initial open-source beta release under the MIT license.

### Added

- **`tenant_plane.tenancy`**: `Tenant` model, `context(tenant)` transaction-scoped context manager, `TenantMiddleware` (subdomain-based resolution), `EnableTenantRLS` migration operation, `tenant_plane_check_rls` management command, and RLS-enforced tenant managers.
- **`tenant_plane.org`**: Hierarchical `OrgUnit` tree backed by PostgreSQL `ltree`, `Membership` model, `UnitScopedModel`, `move_unit()`, and `MembershipMiddleware` with per-request session validation.
- **`tenant_plane.authz`**: Permission registry (`PermissionSpec`, `RoleTemplateSpec`), `sync_permissions`, roles and scoped `RoleAssignment`s, default-deny `check()`, `scope_queryset()`, authority-clamped `grant_role()`, separation of duties (`PermissionConflict`, `tenant_plane.authz.services.sod`), and rule-based groups (`Group.mode`/`rule`, `sync_groups`, auto-sync signals).
- **`tenant_plane.delegation`**: Sponsored guest access lifecycle (invitations, optional home-unit approval, acceptance, expiry via `expire_grants` / `expire_invitations`, and two-sided revocation).
- **`tenant_plane.audit`**: Append-only `DecisionLog` and change log subscribing via signals (isolated from other apps), request-ID propagation (`request_id_scope` / `REQUEST_ID_HEADER`), `audit_partitions`, and `audit_prune`.
- **`tenant_plane.api`**: Consolidated public API entry point.
- **`tenant_plane.contrib.drf`**: `TenantPlanePermission`, `TenantPlaneFilterBackend`, and `BearerAuthenticationMiddleware` / `bearer_membership_resolver`.
- **`tenant_plane.contrib.allauth`**: `TenantPlaneAccountAdapter`, `select_membership()`, and invitation acceptance helper for `django-allauth`.
- **`tenant_plane.testing`**: Pytest plugin (`tp_world`, `tp_app_role`) and `IsolationConformance` suite for host applications.
- **Examples**: Runnable `examples/ums` and `examples/saas` (with `django-allauth`, membership chooser, and non-owner RLS role) consumer projects.
- **Documentation**: Architecture guide, threat model, and OIDC integration guide.
