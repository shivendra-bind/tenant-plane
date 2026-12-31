# tenant-plane: architecture

A reusable Django package that provides the **tenant plane** for multi-organization products: tenants, an organization-unit tree, scoped memberships, and scoped, time-bound authorization. It is domain-neutral. A university management system (UMS) is the first consumer and is described as an example in the last section.

## 1. Goals and non-goals

**Goals**

- One global user identity, many scoped memberships.
- A tenant is the customer and the default data-isolation boundary.
- A tree of organization units inside each tenant.
- Authorization is explicit, scoped to tenant, unit and resource, time-bound, and denied by default.
- Host apps define their own resources and permissions. They share the tenant plane's user, unit, membership, role and permission concepts.
- Sponsored, temporary, narrowly scoped access (the "guest" case) is a first-class pattern.

**Non-goals**

- Login, MFA, social auth. The package depends only on `AUTH_USER_MODEL`. allauth support is an optional adapter.
- An OIDC identity provider. It is a separate concern with a separate release cadence (separate package or extra).
- Domain models (courses, invoices, rooms...). Those belong to host apps.
- Cross-tenant sharing. It is out of scope, but the design must not block it (section 10).
- Schema-per-tenant isolation (section 3).
- Full ReBAC or policy-language engines. The policy backend is pluggable if one is needed later (section 7).

## 2. Decisions

| # | Decision | Rationale |
|---|---|---|
| D1 | Package name `tenant-plane`, import `tenant_plane` | Avoids collision with `django-tenants` and `tenant-schemas`. |
| D2 | PostgreSQL only | Enables RLS, `ltree`, exclusion constraints, and range types without portability compromises. |
| D3 | Shared schema, `tenant_id` on every tenant-owned row, enforced by the ORM and Postgres RLS | Global identity, cross-unit operations within a tenant, and cheap migrations across many host apps. |
| D4 | Swappable `Tenant` and `Membership`, via abstract bases and settings | Host projects need extra fields. Must be fixed before the first migration. |
| D5 | Role assignments attach to a **membership**, never to a user | A role at one unit must not leak to another context. |
| D6 | Default deny. Access only through explicit assignments | No implicit access from tenant, tree position, or relationships. |
| D7 | One active membership per request. Permissions never merge across memberships | Structural guarantee for scope isolation. |
| D8 | Policy is a pluggable protocol, with scoped RBAC plus predicates as the default | Keeps the door open for OpenFGA, Cedar, etc. |
| D9 | Tokens carry identity and context, never permissions | Permissions change faster than tokens expire. |
| D10 | Packaged as one distribution with small apps and optional extras | `tenancy` alone is usable. Optional integrations don't force dependencies. |
| D11 | No `core` app. Tenant isolation lives in `tenancy`. The unit tree and memberships live in `org`. | Each app has one concern and a self-describing name. `tenancy` is usable on its own (plain row isolation, no tree). `core` would be a catch-all and a likely label collision. |

## 3. Tenant isolation

Rows are isolated by `tenant_id`, enforced in three layers:

1. **ORM:** `TenantScopedModel` (and `UnitScopedModel`, which extends it) has a `TenantManager` that filters by the current tenant from the context. Unscoped access requires an explicit, greppable `.unscoped()` call. Its reads span all tenants and need no context. Its writes (`update`, `delete`, bulk writes, `save()` by pk) still require an active context and act only on that tenant's rows, so a cross-tenant write is never possible through the ORM. `Tenant.objects` remains unscoped for admin and ModelForm use.
2. **Database:** Postgres RLS policies on every scoped table, keyed on `current_setting('tenant_plane.tenant_id')`. `context(tenant)` sets and restores the local setting inside a transaction; middleware also wraps the view in a transaction and rolls back 5xx responses. The application role must not own the tables or bypass RLS.
3. **Static:** a Django system check fails if a model has a tenant FK but does not inherit `TenantScopedModel`.

Django does not create RLS policies for a scoped model automatically. `tenancy/rls/` provides a migration operation (`EnableTenantRLS("app.Model")`) that host apps add to their migrations, and a `tenant_plane_check_rls` command that fails CI if any scoped table lacks the expected policy or the connected role bypasses RLS. Configure tenant resolution with the namespaced `TENANT_PLANE` settings (`BASE_DOMAIN`, `CUSTOM_DOMAINS`, and `TENANT_RESOLVER`); the resolver list is tried in order. The swappable model setting is `TENANT_PLANE_TENANT_MODEL`. Applied migrations are never re-run, so changing an `EnableTenantRLS` policy in place does not update existing databases: add a new `EnableTenantRLS` migration for the model (it is idempotent) and run `tenant_plane_check_rls`.

**Why not schema-per-tenant:** the user table is global, units within one tenant often need cross-unit queries, and migrations multiply by tenant count and host-app count. If a very large tenant needs physical separation later, a DB router per tenant is the escape hatch. Schemas are not.

Tenant resolution (pluggable): host/subdomain and custom domain by default. The explicit `X-Tenant` header for API clients is opt-in and fails closed: it resolves nothing until the host sets `TENANT_PLANE["HEADER_TENANT_VALIDATOR"]`. A header value must always be validated against the user's memberships; that check belongs to `org` (Phase 1b).

## 4. Components

```mermaid
flowchart TD
    U[User - AUTH_USER_MODEL] --> M[Membership]
    T[Tenant] --> M
    T --> O[OrgUnit tree]
    O --> M
    M --> RA[RoleAssignment]
    R[Role] --> RA
    P[Permission registry] --> R
    RA --> POL[PolicyBackend]
    CTX[Context: tenant + membership] --> POL
    HOST[Host app resources] --> POL
    POL --> AUD[Audit log]
```

### 4.1 Package layout

```text
src/tenant_plane/
  api.py                   # the ONLY public import surface (section 12)
  conf.py                  # TENANT_PLANE = {...} settings: defaults + validation
  tenancy/                 # app label: tenant_plane_tenancy   (isolation boundary)
    models/                #   abstract.py (AbstractTenant), tenant.py, scoped.py (TenantScopedModel)
    context.py             #   Context contextvar: tenant (+ optional membership)
    middleware.py          #   tenant resolution, sets RLS setting
    managers.py  checks.py  signals.py  admin.py
    rls/                   #   EnableTenantRLS migration operation,
                           #   tenant_plane_check_rls command
  org/                     # app label: tenant_plane_org       (structure + people-in-structure)
    models/                #   abstract.py (AbstractMembership), unit.py, membership.py,
                           #   scoped.py (UnitScopedModel)
    services/              #   membership lifecycle, unit moves (functions, not model methods)
    middleware.py          #   resolves + validates the active membership into the Context
    checks.py  signals.py  admin.py
    migrations/            #   includes the ltree extension migration
  authz/                   # app label: tenant_plane_authz
    models/                #   Permission, Role, Group, RoleAssignment
    services/              #   grant/revoke with governance checks
    registry.py  policy.py (PolicyBackend + default scoped RBAC)
    queryset.py  cache.py  checks.py  admin.py
    management/commands/   #   sync_permissions, expire_grants
  delegation/              # app label: tenant_plane_delegation
    models/                #   Invitation
    services/              #   invite, accept, release, expire, revoke
    tasks.py
  audit/                   # app label: tenant_plane_audit
    models/                #   DecisionLog, ChangeLog (partitioned)
    handlers.py            #   subscribes to signals; never imported by other apps
  contrib/
    allauth/               # post-login tenant/membership selection, invite acceptance
    drf/                   # permission class, queryset filter backend
  testing/                 # pytest plugin: fixtures + isolation conformance suite
tests/project/             # minimal project used by the package's own tests
examples/                  # full demo consumers: ums/, saas/
```

All apps set explicit `AppConfig.label` values (`tenant_plane_*`) and a table prefix, so they can't collide with a host project's own `core`, `org` or `audit` apps. Labels are part of the migration contract and cannot change after release.

### 4.2 Dependency rules

```text
tenancy  <-  org  <-  authz  <-  delegation     contrib/* may depend on any of the above
   ^          ^         ^            ^
   └──────────┴─────────┴────────────┴── emit signals ──>  audit (subscribes only)
```

- `tenancy` works alone (row isolation without a unit tree). `org` depends on `tenancy`. `authz` depends on `org`. `delegation` depends on `org` and `authz`.
- `ScopedModel` is split to keep that direction: `TenantScopedModel` (tenant FK, in `tenancy`) and `UnitScopedModel` (tenant FK + unit FK, in `org`). `tenancy` never imports `OrgUnit`.
- `Context` is defined in `tenancy` and holds the tenant plus an optional membership reference. `org`'s middleware validates and sets the membership. `tenancy` never inspects it.
- `authz` references the swappable models only through settings lookups (`get_tenant_model()`, `get_membership_model()`).
- `audit` imports nothing from the other apps. They emit signals and `audit` subscribes, so audit stays optional and one-way.
- `DecisionLog` is the highest-volume table: time-partitioned, with retention settings and a sampled or asynchronous write path for routine allows.
- Dependency direction is enforced in CI with `import-linter`.
- Lifecycle logic lives in `services/` and is shared by admin, DRF and delegation. Models stay thin.
- Extras: `tenant-plane[allauth,drf]`.

## 5. Data model

### 5.1 Tenancy and organization

| Model | Key fields / notes |
|---|---|
| `User` | The host's `AUTH_USER_MODEL`. Global. No tenant FK. Never keyed by email. |
| `Tenant` (`tenancy`; swappable, `AbstractTenant`) | `slug`, `name`, `status`, `settings` (JSON), domains |
| `OrgUnit` (`org`) | `tenant`, `parent`, `kind` (free string, tenant-defined), `name`, `path` (`ltree`), `status`, `attrs` (JSON), optional validity range |
| `OrgUnitKind` | Per-tenant allowed kinds and allowed parent kinds. Optional strictness. |
| `Membership` (`org`; swappable, `AbstractMembership`) | `user`, `tenant`, `unit` (home unit), `kind` (free string), `status`, `valid_from`, `valid_to`, `external_ref`, `sponsor` (nullable FK to membership), `created_by` |

Invariants (database constraints where possible):

- `Membership.unit.tenant == Membership.tenant`.
- `OrgUnit.parent.tenant == OrgUnit.tenant`. The tree is acyclic, and moves go through a service that rewrites `path`.
- An exclusion constraint on a `valid` range keeps one user from holding overlapping duplicate memberships of the same kind at the same unit.
- A sponsored membership's sponsor is in the same tenant (D6: no cross-tenant sponsorship in v1).

### 5.2 Authorization

| Model | Key fields / notes |
|---|---|
| `Permission` | `code` = `<namespace>.<resource>.<action>`, flags `delegable`, `sensitive`. Registered in code, synced to DB. Tenants cannot create permissions, only compose roles from them. |
| `Role` | `tenant` (null means system template), `name`, `permissions` M2M, `max_delegable` (permission set an inviter may hand out through this role) |
| `Group` | `tenant`, `name`, membership list. Groups contain **memberships**, not users. |
| `RoleAssignment` | `tenant`, **subject** (membership or group), `role`, **scope**, `valid` (tstzrange), `source` (`direct`, `group`, `sponsored`, `delegated`), `granted_by`, `revoked_at`, `conditions` (JSON, optional) |
| `DecisionLog` | request id, membership, permission, resource ref, outcome, reason, matched assignment |

**Scope** is one of:

| Scope | Meaning |
|---|---|
| `unit` + `include_descendants` | The unit, and optionally its subtree. Never upward, never sideways. |
| `resource` (`type`, `id`) | A single host-defined resource, for example one course. |
| `tenant` | Whole tenant. Restricted to roles flagged as tenant-wide. |

### 5.3 Host-app integration

```python
class MyThing(UnitScopedModel):  # tenant FK + unit FK + TenantManager (org)
    ...


class MyTenantWideThing(TenantScopedModel):  # tenant FK only (tenancy)
    ...


ResourceRef(type="course", id=42, unit_id=7)  # string type; no ContentTypes
```

Every unit-scoped resource carries its owning `tenant` and `unit`. Tenant-wide resources (for example tenant settings) use `TenantScopedModel`, and authz treats them as having no unit, so only tenant-scope assignments reach them. A resource that is not itself a unit (for example a course) still has an owning unit, and the tree is how scope reaches it.

## 6. Request context

The **active context** is `(user, tenant, membership)`.

- Held in a `contextvar`, so it works in sync and async views, Celery tasks, and management commands. Explicit use: `with tenant_plane.context(tenant, membership): ...`.
- Two middlewares build it, in order. `tenancy` resolves the tenant and sets the context and the RLS setting. `org` then loads the active membership (from the session or token claim), verifies it belongs to the user and tenant and is active (status and validity window), and adds it to the context. A project using only `tenancy` installs only the first.
- A user switches membership explicitly. Permissions of other memberships are never visible in the active context (D7).
- No context means no access. Scoped managers raise rather than returning everything.

## 7. Authorization

### 7.1 API

```python
tenant_plane.check(ctx, "ns.resource.action", resource=ResourceRef(...), field=None) -> Decision
tenant_plane.scope_queryset(ctx, "ns.resource.read", queryset)  # list views (compiles ABAC to SQL)
tenant_plane.permitted_fields(ctx, "ns.resource.read", resource=...)  # None | frozenset[str]
tenant_plane.pick_permitted_fields(ctx, "ns.resource.update", data, resource=...)
tenant_plane.permissions_for(ctx)  # bound PermissionSet (.can, .can_any, .authorize, ...)
tenant_plane.prepare_create(ctx, "ns.resource.create", Model, data, defaults=...)
tenant_plane.prepare_update(ctx, "ns.resource.update", instance, data)
tenant_plane.registry.register(
    namespace=...,
    permissions=[...],
    resources=[ResourceSpec(...)],
    role_templates={...},
    conditions={...},
    predicates={...},
)
```

Host apps only call these functions with permission codes. They never inspect role names or `is_staff`.

### 7.2 Evaluation order

Any failing step denies:

1. **Tenant:** `resource.tenant == ctx.tenant`. There is no bypass path.
2. **Membership:** active, not revoked, `now` within `[valid_from, valid_to)`. For a sponsored membership, the sponsor must also be active.
3. **Namespace enabled** (optional hook): a host-supplied callable decides whether a feature or namespace is enabled for the tenant or unit.
4. **Assignment + ABAC + field match (with backtracking across grants):** among the membership's valid assignments (direct and via groups), find one where `now` is inside `valid`, the role includes the permission, the scope covers the resource (unit/subtree, resource, or tenant-wide), `RoleAssignment.conditions` match, `RoleAssignment.allowed_fields` permits `field` (if requested), and any `Role.policy_rules` (`allow` / `deny` rules with declarative conditions and field masks) permit `(resource, field)`.
5. **Global declarative condition & optional Python predicate:** a host-registered declarative `conditions` AST (which also compiles into `scope_queryset()` SQL) and/or Python `predicates` callable. Both can only narrow an allow into a deny; neither can turn a deny into an allow.
6. **Audit** the decision. Sensitive permissions and denials are always logged. Routine allows can be sampled.

`PolicyBackend` is the protocol behind `check()` and `scope_queryset()`. The default implementation follows the steps above. Replacing it (for example with OpenFGA) does not change host-app code. In 0.x, `POLICY_BACKEND` governs `check()` and `scope_queryset()` only; grant governance (`authz.services`) and delegation (`delegation.services`) use the built-in RBAC engine (`DefaultPolicyBackend` and `RoleAssignment`).

### 7.3 List filtering

A condition predicate that cannot be decided (a `$ref` that resolves to nothing, or a value that does not fit the column) counts as "no" in a rule that gives access and "yes" in a rule that denies it, with or without `not`. Operands are converted to the column's type first, so `check` and `scope_queryset` compare the same values. `$lt`/`$gt` on text order by character code, not by the database locale; an index serves them only if it uses `COLLATE "C"`. Foreign keys may be named either way (`unit` or `unit_id`).

`prepare_create`, `prepare_update` and the DRF `TenantPlaneSerializerMixin` evaluate rules on the values that would be stored. They drop fields the member may not write, refuse related rows of another tenant with `AuthorizationError`, and the two service helpers raise Django's `ValidationError` for a value that does not fit its field. In DRF, creates are checked by the serializer automatically only while the view keeps DRF's own `create` and `perform_create`; a view that overrides either sets `defer_create_check_to_serializer = True`, or needs a grant that covers the whole tenant.

`scope_queryset` compiles matching assignments' scope bounds (unit-path prefixes, exact unit ids, explicit resource ids) AND declarative ABAC conditions (`RoleAssignment.conditions`, `Role.policy_rules` allow and row-level deny rules, and permission-level `conditions`) into a single Django `Q` with partial evaluation of `env.*`/`subject.*` attributes and exact PostgreSQL `NULL` parity. List endpoints must use it. Per-row checks are for detail and write paths only.

### 7.4 Caching

Resolved grants are cached per membership under a version key (`grants_version`). Assignment, membership, group and tree changes bump the relevant versions. Validity windows are always rechecked at decision time, so a stale cache cannot extend access. The clock and cache backend are injectable (for testing).

### 7.5 Grant governance

- To grant a role you need an assign permission (for example `tenant_plane.assignment.create`) scoped to cover the target scope.
- You may grant only permissions you hold, and only up to the role's `max_delegable`. No privilege escalation.
- Delegated grants are bounded at grant time by the granter's authority window and are **non-cascading** in 0.x: revoking the granter's assignment or authority later does not cascade-revoke existing downstream grants.
- Governance and delegation always evaluate against the built-in RBAC engine in 0.x (`POLICY_BACKEND` applies to `check()` and `scope_queryset()` only).
- Optional conflicting-permission pairs (separation of duties) can be enforced at assignment time. Deferred past v1.
- Every assignment, revocation, role-permission edit, group membership change, membership status change and tree move is audited.

## 8. Sponsored (guest) access pattern

Generic form of the guest-faculty use case:

1. Implemented in the `delegation` app. An actor with an invite permission at the **host** unit creates an invitation: the guest's home membership, the host unit, the scope (unit or resource), a role template, and a validity window.
2. A per-tenant policy flag decides whether the home unit must also approve. If so, an actor with the release permission at the home unit approves.
3. On acceptance the package creates a `Membership` at the host unit with `sponsor` set to the home membership, and a `RoleAssignment` (`source=sponsored`) with the narrow scope and `valid` window. Both are bounded by the invitation window.
4. The guest acts in the host context only through the sponsored membership. In their home membership they see home data only. Nothing is merged.
5. Expiry and revocation take effect at decision time (windows are checked on every request). A periodic task only marks state. Either side can revoke.
6. Any profile data shown to the host is limited by the tenant's attribute-release configuration.

## 9. Identity integration

- The package is neutral: it needs `AUTH_USER_MODEL` and nothing else.
- **allauth adapter (`contrib/allauth`):** after login, select the tenant and membership. Handle invitation acceptance for new and existing users. Wire post-signup hooks. Authentication never grants access by itself.
- **IdP:** if the host product acts as an IdP, tokens carry `sub`, tenant and membership as context hints. Authorization for external apps goes through a `check` API call or short-lived, narrowly scoped tokens, not long-lived permission claims (D9). allauth documents its OIDC provider here: [Identity Provider](https://docs.allauth.org/en/latest/idp/index.html). Pin and verify the minimum allauth version and its supported claims, scopes and token lifetimes before depending on them.
- Never key identity on email. Use a stable subject.

## 10. Cross-tenant extension point

Out of scope for v1, and not blocked:

- Every check requires `resource.tenant == ctx.tenant`, with no skip path.
- The user is already global.
- A future `SharingAgreement(tenant_a, tenant_b, scope, permissions, valid)` would produce a sponsored membership in the host tenant under the same checks, plus an agreement-validity check. The `sponsor` mechanism is designed to extend this way.

## 11. Security properties and tests

Properties the package must guarantee:

- No data from tenant A is readable under tenant B's context (ORM and RLS both).
- Same tenant does not imply access across units.
- A role at one unit never applies to a sibling or parent.
- A membership's grants never apply when another membership is active.
- Expired or revoked assignments, memberships and sponsors deny immediately.
- Granters cannot exceed their own permissions.

`tenant_plane.testing` ships an isolation conformance suite and fixtures for host apps. The package's own tests cover each property above, plus property-based tests of the evaluator. The threat model is in [threat-model.md](threat-model.md).

## 12. Packaging and compatibility

- `src/` layout. A test project and the example apps live under `tests/` and `examples/` (replacing the current `config/` scaffold).
- PostgreSQL only. CI runs against supported Postgres versions.
- Python and Django: support current LTS and latest (target Python 3.11+, Django 4.2, 5.2, 6.x), checked by a tox or nox matrix. The repo's current `requires-python >= 3.14` is only a scaffold default and must be loosened.
- SemVer. The public API is whatever `tenant_plane.api` exports: `context`, `check`, `scope_queryset`, `registry`, `TenantScopedModel`, `UnitScopedModel`, the abstract models, and the `get_*_model()` helpers. Everything else is private. App labels, table names and migrations are a compatibility contract.
- Swappable models follow the `AUTH_USER_MODEL` pattern: abstract bases in each app's `models/abstract.py` (`tenancy` for Tenant, `org` for Membership), concrete defaults with `Meta.swappable` in the same app.
- Two example consumers are required before 1.0: one UMS-style and one non-education (for example a multi-brand SaaS or hospital group), to keep the abstraction honest.

## 13. Delivery sequence

0. **Foundations (before any migration):** repo layout, app labels and table prefix, `conf.py`, `AUTH_USER_MODEL`, swappable `Tenant` and `Membership`, Postgres, CI with `import-linter`.
1a. `tenancy`: Tenant, Context, tenant-resolution middleware, `TenantScopedModel`, `rls/` (operation and check command), system check.
1b. `org`: OrgUnit (`ltree`), Membership, `UnitScopedModel`, membership middleware, lifecycle services.
2. `authz`: registry, Role, RoleAssignment, `check`, `scope_queryset`, services with governance checks, with negative tests for every property in section 11.
3. `audit`: signal subscribers, `DecisionLog` and `ChangeLog` with partitioning and retention.
4. Example consumer 1: a minimal resource app proving unit and resource scoping.
5. `delegation`: invitation, acceptance, expiry and revocation (sponsored access, section 8).
6. `contrib/allauth`, `contrib/drf`.
7. Example consumer 2 (non-education), then documentation and 0.x release.
8. Optional: separation of duties, rule-based groups, and the OIDC integration guide.

## 14. Example consumer: university management system

| Generic concept | UMS usage |
|---|---|
| Tenant | University group or consortium |
| OrgUnit kinds | institution, campus, faculty, department |
| Membership kinds | student, faculty, staff, guest, alumni |
| Namespaces | `sis`, `enrollment`, `exams`, `academics`, `hr`, `finance`, `hostel`, `library`, `forums`, `scholarships`, `alumni` |
| Resource | course offering, exam paper, hostel room, ... (each with an owning department) |
| Sponsored access | Guest faculty: home-institution faculty member gets a host-department membership and a role such as `academics.guest_instructor` scoped to one course offering, for one term |

A guest instructor's role template contains only teaching permissions (view roster, record attendance, enter grades for that offering, manage course material). It excludes HR, finance and unrelated student records, and it grants nothing at the home institution. Other university groups are separate tenants.

## 15. Open questions

1. License and visibility (internal or open source).
2. Should memberships be allowed to be held by non-user principals (service accounts)? v1 assumption: no.
3. Do we need explicit deny assignments? v1 assumption: no, deny is the default only.
4. Should `OrgUnit` validity ranges (for restructures) be enforced in v1 or deferred?
5. Event or webhook emission for lifecycle changes, so host apps can react.

## 16. Prior art

Existing packages were assessed against the decisions above. Their maintenance status and APIs have not been verified and must be checked before any dependency is added.

| Package | Decision | Rationale |
|---|---|---|
| [django-allauth](https://github.com/pennersr/django-allauth) | Adopt as optional extra (`contrib/allauth`) | Authentication stays outside the core package (section 1, section 9). |
| [django-organizations](https://github.com/bennylope/django-organizations) | Reference only | Useful prior art for invitations and owner/admin roles. It lacks a unit tree, validity windows, and default-deny scoped authorization. |
| [django-org-authz](https://github.com/muasya-victor/django-org-authz) | Reference only | Overlaps `authz`. Compare its RBAC and queryset filtering against section 7. It lacks unit-path scope, time-bound assignments, and the evaluation order in section 7.2. |
| [django-tenants](https://github.com/django-tenants/django-tenants) | Not adopted | Schema-per-tenant isolation, rejected in D3 and section 3. |
| [django-tenant-users](https://github.com/Corvia/django-tenant-users) | Not adopted | Built on the schema-per-tenant model from django-tenants, so it conflicts with D3. |
