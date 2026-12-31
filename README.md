# tenant-plane

> [!WARNING]
> **Not production-ready — use at your own risk.**
>
> This package has **not** been battle-tested in production and has **not**
> undergone any external security validation, penetration testing, or audit.
> LLMs / AI coding tools were used in writing this codebase. The API, database
> schema, and migrations may change before `1.0`.
>
> If you adopt it, you are responsible for performing your own thorough code
> review, testing, PostgreSQL Row-Level Security (RLS) verification (including
> with your production database roles and connection pooler), and independent
> security review before deploying to production.

A reusable Django package for tenant-aware organization and authorization
boundaries: tenants, a unit tree with memberships, scoped roles with default-deny
checks, sponsored (guest) access and an append-only audit trail, backed by
PostgreSQL row-level security.

See [the architecture](docs/architecture.md) for the design,
[the threat model](docs/threat-model.md) for what is and is not protected, and
[the OIDC guide](docs/oidc-guide.md) for token-authenticated APIs.

## Status

Beta (`0.1.0b1`), licensed under the [MIT License](LICENSE). See
[CHANGELOG.md](CHANGELOG.md) for release notes and [SECURITY.md](SECURITY.md)
for vulnerability reporting. The API may still change before `1.0`, and no
external security review has been done yet.

## Requirements

- Python 3.11 or later and Django 4.2, 5.2 or 6.1
- PostgreSQL 16 or later
- Optional extras: `drf` (Django REST framework) and `allauth` (django-allauth)

## Quickstart

Install from a checkout, for example `pip install "/path/to/tenant-plane[drf]"`.

Add the apps and middleware. A project that only needs tenant isolation can
install `tenant_plane.tenancy` alone, with only `TenantMiddleware`.

```python
INSTALLED_APPS = [
    # ... Django apps, including "django.contrib.postgres"
    "tenant_plane.tenancy",
    "tenant_plane.org",
    "tenant_plane.authz",
    "tenant_plane.delegation",
    "tenant_plane.audit",
    "projects",  # your app
]

MIDDLEWARE = [
    # ... after AuthenticationMiddleware
    "tenant_plane.tenancy.middleware.TenantMiddleware",
    "tenant_plane.org.middleware.MembershipMiddleware",
]

TENANT_PLANE_TENANT_MODEL = "tenant_plane_tenancy.Tenant"
TENANT_PLANE_MEMBERSHIP_MODEL = "tenant_plane_org.Membership"
TENANT_PLANE = {"BASE_DOMAIN": "example.com"}  # acme.example.com is tenant "acme"
```

Scope your models to a tenant and unit, and register their permissions:

```python
# projects/models.py
from django.db import models
from tenant_plane.api import UnitScopedModel


class Project(UnitScopedModel):
    resource_type = "project"
    name = models.CharField(max_length=200)


# projects/apps.py
from django.apps import AppConfig


class ProjectsConfig(AppConfig):
    name = "projects"

    def ready(self):
        # tenant_plane.api imports models, so import it here, not at the top of the file.
        from tenant_plane.api import PermissionSpec, RoleTemplateSpec, registry

        registry.register(
            namespace="projects",
            permissions=[PermissionSpec(code="projects.project.read")],
            role_templates={
                "projects.viewer": RoleTemplateSpec(
                    name="projects.viewer", permissions=["projects.project.read"]
                )
            },
        )
```

Add row-level security in a migration that follows the one creating the table:

```python
from tenant_plane.api import EnableTenantRLS

operations = [EnableTenantRLS("projects.Project")]
```

Then migrate and load the registered permissions and roles:

```sh
python manage.py migrate
python manage.py sync_permissions
```

Check every detail and write path, and narrow every list:

```python
from django.core.exceptions import PermissionDenied
from tenant_plane.api import (
    PolicyBuilder,
    ResourceSpec,
    check,
    current_context,
    permissions_for,
    prepare_create,
    prepare_update,
    scope_queryset,
)


def project_list(request):
    projects = scope_queryset(current_context(), "projects.project.read", Project.objects.all())
    ...


def project_detail(request, pk):
    project = Project.objects.get(pk=pk)
    if not check(current_context(), "projects.project.read", resource=project).allowed:
        raise PermissionDenied
    ...
```

Declarative ABAC conditions (`conditions={...}`, `RoleAssignment.conditions`, and
`PolicyBuilder` rules with `allow`/`deny`, `fields`, `subject.*`, and `env.*` attributes)
compile to both in-memory `check()` / `permitted_fields()` / `pick_permitted_fields()` and
SQL `scope_queryset()`. Use `permissions_for()` for silent UI/field capability probes,
`prepare_create()` / `prepare_update()` for service-layer enforcement, and
`TenantPlaneSerializerMixin` in `tenant_plane.contrib.drf` for DRF field stripping/redaction
and unit-scoped mutations.

Nothing is allowed until a membership holds a role. For the first one, in a
setup script or data migration:

```python
from tenant_plane.api import (
    Role,
    RoleAssignment,
    ScopeType,
    Tenant,
    context,
    create_unit,
    get_membership_model,
)

tenant = Tenant.objects.create(slug="acme", name="Acme", status="active")
root = create_unit(tenant=tenant, kind="account", name="Acme")

with context(tenant):
    membership = get_membership_model().objects.create(user=user, unit=root, kind="employee")
    RoleAssignment.objects.create(
        membership=membership,
        role=Role.objects.get(tenant=None, name="projects.viewer"),
        scope_type=ScopeType.UNIT,
        unit=root,
        include_descendants=True,
    )
```

After that, use `grant_role()`, which checks that the person granting holds the
authority. Direct `RoleAssignment` writes skip that check and the separation of
duties rules.

`MembershipMiddleware` reads the selected membership's id from the session key
`tenant_plane_membership_id`. Your login flow sets it; `contrib/allauth` does so
when the user has exactly one membership in the tenant.

[`examples/saas`](examples/saas) and [`examples/ums`](examples/ums) are complete
projects. `make run-saas` seeds and serves the SaaS one.

## Deployment

- **Database roles.** Run migrations as the owner of the tables and the
  application as a different role that is not a superuser and lacks `BYPASSRLS`.
  Superusers and roles with `BYPASSRLS` ignore row-level security. Verify with
  `python manage.py tenant_plane_check_rls`.
- **Behaviour under RLS.** Outside `context(tenant)` the application role sees no
  tenant rows, so wrap task and script code in it. `.unscoped()` cannot read
  other tenants, and a write that targets another tenant's row may fail with a
  database error instead of `TenantMismatchError`.
- **Scheduled commands.** `expire_grants`, `expire_invitations`, `sync_groups`.
  `audit_partitions` and `audit_prune` change audit tables, so run them as the
  owner role.
- **Request ids.** Every request gets one, recorded on `DecisionLog` rows. To keep
  your proxy's id, set `TENANT_PLANE["REQUEST_ID_HEADER"] = "X-Request-ID"`, only
  if the proxy overwrites that header. In a task, use
  `with request_id_scope(task_id):`.

See the [host-app checklist](docs/threat-model.md#5-host-app-checklist) before
going to production.

## PostgreSQL prerequisites

The `org` app's initial migration creates the `btree_gist` and `ltree`
extensions if they are not already installed. The database role running
migrations must have permission to create extensions. A database administrator
can install them before migrations when the application migration role does not
have that permission.

```sql
CREATE EXTENSION IF NOT EXISTS btree_gist;
CREATE EXTENSION IF NOT EXISTS ltree;
```

## Local development

The development database is PostgreSQL 18. Copy the example environment file,
then start the database:

```sh
cp .env.example .env
make db-up    # stop later with: make db-down
uv sync
uv run --env-file .env python manage.py migrate
uv run --env-file .env python manage.py runserver
```

Load database environment variables with `uv run --env-file .env <cmd>` (or
`export UV_ENV_FILE=.env` once per shell) for `pytest` and `manage.py`.

The database has a migration/owner role (`POSTGRES_USER`) and a separate
non-owner application role (`POSTGRES_APP_USER`). The latter has ordinary
table and sequence access but cannot bypass row-level security, making it
suitable for checking RLS behavior. `make db-up` initializes or updates this
role even when the database volume already exists. Migrations should continue
to run as the owner role.

The credentials in `.env.example` are for local development only. Do not use
them outside a development environment.

## Layout

- `src/tenant_plane/`: the package (`tenancy`, `org`, `authz`, `delegation`,
  `audit`, `contrib/*`, `testing`). Dependency direction is enforced by
  `import-linter`.
- `tests/`: the package's tests; `tests/project/` is the minimal Django project
  they run against.
- `examples/`: two demo consumers, `ums` and `saas`.
- `docs/`: architecture and design.

## Checks

`make help` lists the targets. Variables in `.env` are loaded automatically by the
Makefile.

```sh
make check                                                # everything below, plus format, lint, mypy, imports and migrations
make test                                                 # pytest, with a 70% total coverage floor
uv run --env-file .env pytest tests/contrib --no-cov -q   # a subset, without the coverage gate
uv run --env-file .env mypy                               # run plain mypy (mypy . gives different results)
make audit                                                # dependency vulnerability scan
```

| Target | What it checks |
| --- | --- |
| `coverage-floors` | A minimum per module, using the last `make test` run |
| `test-app-role` | The `tenancy`, `org`, `authz`, `delegation` and `contrib` tests as a role subject to RLS |
| `tenancy-only-check` | The built wheel, installed alone, with only the `tenancy` app |
| `examples-check` | Both example projects |

The development database user is a superuser, which bypasses RLS, so
`test-app-role` switches each connection to a non-owner role. Mark a test
`owner_only` only when it needs ownership (migration DDL) or asserts behaviour
that exists only without RLS. Audit and security tests run in the normal pass
only, with their own non-owner fixtures.

Install the git hooks once after cloning. They run formatting, lint, mypy and
import checks on each commit:

```sh
uv run pre-commit install
```

Gotchas when working on the codebase:

- **Tenant context required:** Tenant-scoped managers raise `NoContextError`
  outside `context(tenant)`, including in class bodies and test setup. Use
  `get_queryset()` in views.
- **Layering:** `delegation` > `authz` > `org` > `tenancy`; `audit` subscribes
  to signals and imports no other `tenant_plane` app. Enforced by
  `import-linter`.

CI (`.github/workflows/ci.yml`) runs these across the supported Python, Django and
PostgreSQL versions, with a separate dependency-vulnerability audit.

## Roadmap

- [ ] First PyPI beta release (`0.1.0b1`)
- [ ] Public API reference (`tenant_plane.api`) and migration/upgrade guide
- [ ] Review of [docs/threat-model.md](docs/threat-model.md) and external security review before `1.0`
- [ ] Final pre-`1.0` review of app labels, table names, and initial migrations
- [ ] End-to-end test of `django-allauth` OIDC/IdP bearer token flow (currently tested with a stand-in authenticator)
- [ ] Transaction-mode connection pooler (e.g., PgBouncer) verification test
- [ ] Policy/follow-up for granter authority lapse cascading (validity windows are currently clamped at grant time)

## License

Released under the [MIT License](LICENSE).
