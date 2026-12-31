# tenant-plane: threat model

What the package guarantees, how each guarantee is enforced, what proves it, and what it does not
protect against. Read it with [architecture.md](architecture.md) (§3, §7, §11). This is a
design-level review of the code on `master`, not an external audit.

## 1. Assets and trust boundaries

**Assets**

- Tenant rows: every row of a model that inherits `TenantScopedModel` or `UnitScopedModel`.
- Authorization state: memberships, role assignments, groups, roles, invitations.
- The audit trail (decision and change logs).

**Actors**

- *Tenant member*: authenticated, holds one or more memberships. The main adversary for
  isolation: a legitimate user of tenant A who tries to reach tenant B, another unit, or more
  rights than they were given.
- *Guest (sponsored member)*: a member whose access depends on a sponsor.
- *Outsider*: unauthenticated, or authenticated with no membership in the target tenant.
- *Host-app developer*: trusted, but can make mistakes (a missing check, a raw query).
- *Database operator and the application's DB role*: trusted. See §4.

**Trust boundaries**

1. HTTP request to tenant resolution (host, custom domain, optional header).
2. Authenticated user to membership selection (session, bearer token plus header).
3. Membership to decision (`check`, `scope_queryset`).
4. Application code to PostgreSQL (ORM and raw SQL, under the application role).

## 2. Guarantees, enforcement and evidence

| # | Guarantee | Enforced by | Evidence |
|---|---|---|---|
| G1 | No tenant A data is readable or writable under tenant B's context | `TenantManager` filter, Postgres RLS on every scoped table (`EnableTenantRLS`), `tenant_plane_check_rls`, system check for unscoped tenant FKs | `tests/tenancy`, `tests/security`, isolation conformance suite (`tenant_plane.testing`), including raw SQL as a non-owner role |
| G2 | Tenant-scoped managers fail closed without a context | `NoContextError` outside `context(tenant)` | `tests/tenancy` |
| G3 | Same tenant does not imply access across units; a role at one unit never applies to a sibling or parent | Evaluation order, scope matching on `ltree` paths | `tests/authz/test_evaluator.py`, `test_scope_queryset.py`, UMS and SaaS scenario tests |
| G4 | A membership's grants never apply when another membership is active | The context carries one membership; grants are resolved per membership | `tests/authz`, `tests/org` |
| G5 | Expired, revoked or not-yet-valid assignments, memberships and sponsors deny immediately | Validity windows (including bound inclusivity) rechecked at decision time; cache never extends access | `tests/authz/test_assignment_cache.py`, `tests/security` |
| G6 | A guest's access ends when any sponsor in the chain ends | Full sponsor-chain walk with cycle protection and `MAX_SPONSOR_DEPTH`; `invite()` refuses chains deeper than the cap | `tests/security`, `tests/delegation` |
| G7 | A suspended or inactive tenant grants nothing | `check_tenant` and `scope_queryset` deny when status is not `active`; invitation acceptance checks it too | `tests/security` |
| G8 | Granters cannot exceed their own authority | `grant_role` and `invite()` require every permission to be held, delegable, within the target role's `max_delegable`, and within a covering granter role's `max_delegable`; grant windows are clamped to the granter's own validity; adding a group member or editing a group rule requires the same authority over every role the group holds; removing a member requires revoke authority over them; guests join a rule group only if the rule requires sponsored memberships | `tests/authz/test_governance.py`, `test_grant_validity_clamp.py`, `tests/delegation` |
| G9 | Cross-tenant references cannot be written | Python checks in `save()` (unit, membership, role assignment FKs, context-derived tenant) plus a DB trigger on role assignments; DB constraints in `org` | `tests/org/test_org_db_invariants.py`, `tests/security` (including a raw-SQL case) |
| G10 | The DRF layer denies by default | `TenantPlanePermission` fails closed on no context, no declared permission, plain `APIView` without a filter backend, and mismatched users | `tests/contrib/test_drf.py`, `tests/security` |
| G11 | The audit trail cannot be rewritten through the ORM, or through SQL by a role that does not own the tables | Immutability guards in the model and the database; retention deletes need the table owner | `tests/audit/test_audit_hardening.py` |
| G12 | Predicates can only narrow an allow, never create one | Evaluation order step 5 | `tests/authz/test_evaluator.py` |
| G13 | Conflicting permissions cannot be granted via services (static SoD) | `PermissionConflict` rules checked under membership row locks in `grant_role()`, `add_group_member()`, `sync_group()`, `invite()`, and `accept()`; `overlapping_scope` fails closed on `UNIT` vs `RESOURCE`, and sponsored memberships include their sponsor chain | `tests/authz/test_sod.py`, `tests/authz/test_rule_groups.py` |
| G14 | Rule-based group DSL cannot traverse arbitrary ORM relations or reference cross-tenant units | Strict allowlist DSL in `authz/rules.py` (no `__` lookups, depth/clause caps, `unit_id`/`unit_subtree` tenant ownership checks, `tenant_id` always ANDed) | `tests/authz/test_rule_groups.py` |

## 3. Threats considered

| Threat | Mitigation | Residual risk |
|---|---|---|
| Tenant spoofing through the `Host` or a header | Resolvers only match configured domains; the `X-Tenant` header is off until the host sets `HEADER_TENANT_VALIDATOR`; a membership is accepted only if it belongs to the request user in the resolved, active tenant | A host that sets a permissive validator, or an unrestricted `ALLOWED_HOSTS`, removes this layer. Configure both. |
| Membership spoofing (session or bearer) | `MembershipMiddleware` ignores a membership id that is not the user's, not in the tenant, inactive or outside its window. The bearer resolver only reads `X-Membership-Id` for the authenticated user | Bearer tokens must be validated by the host's authenticator. See [oidc-guide.md](oidc-guide.md). |
| Cross-tenant write through a crafted foreign key | G9 (Python, trigger, constraints) | `bulk_create`, `QuerySet.update` with raw expressions and raw SQL skip `save()`. RLS `WITH CHECK` still stops them when the app role is non-owner; triggers cover role assignments and group members. Host tables need `EnableTenantRLS`, which also adds the unit foreign key. |
| Privilege escalation through delegation | G8, G6, `max_delegable` on both `grant_role` and `invite()` | A role template with a wide `max_delegable` is a policy choice the package cannot judge. |
| Stale authority after revocation | G5, G6; grants cached under a version key that bumps on change | Membership and sponsor state are checked at decision time, so the only lag is the cache, which never extends a validity window. |
| Replay or reuse of invitations | State machine with row locks, tenant re-check after the lock, wrong-user rejection | Invitation delivery (email) and token secrecy belong to the host. |
| Missing check in host code | System check for unscoped tenant FKs, `scope_queryset` for lists, DRF fail-closed default, `tenant_plane_check_rls` in CI | A view that never calls `check`, `scope_queryset` or the DRF permission is unprotected inside its tenant (cross-tenant isolation still holds through the manager and RLS). |
| Denial of service through deep structures | `MAX_SPONSOR_DEPTH`, cache for grants, single-`Q` list filtering | Very large org trees and many assignments per membership are not benchmarked. |

## 4. Not protected, by design

- **Superuser and owner database roles bypass RLS.** The application must connect as a role that
  does not own the tables and lacks `BYPASSRLS`. `tenant_plane_check_rls` fails when it does.
  Migrations should run as a third role that owns the tables but is not a superuser; see the
  README. pytest connects as a superuser here, so RLS behaviour is tested with a dedicated
  non-owner role (`tp_app_role`), and the migrations with a restricted owner
  (`tests/security/test_migrator_role.py`).
- **A compromised application or database credential** defeats every layer. The package limits
  mistakes, not a hostile operator.
- **Authentication.** Login, MFA, session fixation, password policy and token issuance are the
  host's (or allauth's) job. Authentication never grants access by itself.
- **Identity claims.** Tokens carry identity and context hints, never permissions (decision D9).
  Do not key identity on email.
- **Side channels**: timing differences, response sizes, and 403 versus 404 choices in host views.
  Existence of other tenants' ids is hidden by the manager, but the host chooses what to return
  inside a tenant.
- **Data outside the tenant plane**: files, caches, search indexes, queues and logs that the host
  does not key by tenant. Keys, paths and index names need the tenant id.
- **Business-logic authorization.** The package decides on permission codes, scopes and
  predicates. What a permission *means* is the host's.
- **Cross-tenant sharing.** Out of scope for v1; every check requires `resource.tenant ==
  ctx.tenant` with no bypass path.
- **App-layer-only isolation for nullable-tenant models.** `Role` and `PermissionConflict` are exempt from RLS (`BUILTIN_EXEMPT_MODELS`) because `NULL` tenant marks system rows; tenant isolation for those tables is enforced in the application layer only.
- **SoD rules are not retroactive and raw ORM writes bypass service-level SoD and group governance.** Newly created `PermissionConflict` rules govern future grants, group additions, and invitations only; existing violating assignments are not revoked automatically. `RoleAssignment.objects.create()`, `role.permissions.add()`, and direct `group.memberships.add()` bypass `grant_role()`, `add_group_member()`, and `delegation` SoD checks. Hosts must route mutations through `tenant_plane.api` services.
- **Reading the audit trail across tenants.** `DecisionLog` and `ChangeLog` have no row-level
  security, because records are written outside tenant contexts. Any code using the application
  role can read and insert rows for every tenant. Filter by `tenant_id` before showing them.
- **Token scopes.** A bearer token selects a membership whatever its scopes unless
  `BEARER_REQUIRED_SCOPES` is set. A plain Django view that calls `check` sees that membership.
- **Denials outside a request.** A denial whose transaction rolls back is written at the next
  `flush_audit_buffers()` (the end of a request, or process exit). A killed process loses it.
  Custom audit writers handle their own durability.
- **Availability and rate limiting** of login, invitation and decision endpoints.

## 5. Host-app checklist

1. Connect as a non-owner, non-`BYPASSRLS` role; run `tenant_plane_check_rls` in CI. Migrate as
   the owner, which is not a superuser, and never make the application role a member of it.
2. Add `EnableTenantRLS("app.Model")` for every scoped model.
3. `EnableTenantRLS` adds the tenant-matched unit foreign key. For tables that ran it before it did,
   add `AddTenantUnitConstraints("app.Model")` in a new migration.
4. Use `scope_queryset` for every list endpoint and `check` for detail and write paths. Never
   inspect role names or `is_staff`.
5. Leave `X-Tenant` disabled, or validate it against the user's memberships. Restrict
   `ALLOWED_HOSTS`.
6. Keep `max_delegable` narrow, and empty for guest roles.
7. Run the shipped `IsolationConformance` suite against your models, with `scope_model` set.
8. If you accept bearer tokens, validate them in an authenticator and keep tokens free of
   permission claims.
9. Key files, caches and search indexes by tenant.

## 6. Known gaps and follow-ups

- `bulk_create`, queryset `update` with expressions and raw SQL bypass Python checks (§3). The
  database backstops them with triggers and constraints on the package's own tables.
- Org-unit moves are not authorized by the package: `move_unit` validates that the context
  matches the unit's tenant, but the caller must check a permission first.
- DRF detail views rely on `get_object()` or `check_object_permissions()` running. A custom
  action that skips both is unprotected.
- allauth's IdP refresh tokens never expire by default (see [oidc-guide.md](oidc-guide.md)). A revoked membership is denied at decision time, but the token itself stays valid until the host expires it.
- No external security review has been done. Do this before 1.0.
