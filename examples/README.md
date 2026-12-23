# Examples

Full demo consumers that prove the package is domain-neutral (see
[the architecture](../docs/architecture.md), section 12):

- `ums/`: university management system (`academics` app proving unit subtree, resource, and student self-record scoping; run via `make examples-check`)
- `saas/`: multi-brand SaaS (`workspaces` app: brand/team unit scoping, an account-level invoice resource, a write predicate, a contractor resource grant; same package, different kinds and permissions; run via `make examples-check`)

The minimal project used by the package's own tests lives in `tests/project/`.

## Running the SaaS example

```bash
make db-up && make db-init   # once; creates tenant_plane_saas and grants the app role access
make run-saas                # migrates/seeds as owner, serves as non-owner (RLS enforced)
```

`make run-saas` runs migrations and `seed_demo` as the owner role (`POSTGRES_USER`), then starts
`runserver` as the non-owner role (`POSTGRES_APP_USER`) so PostgreSQL Row-Level Security is
enforced live on every request. If you initialized the database before this change, re-run
`make db-init` once to grant `POSTGRES_APP_USER` access to `tenant_plane_saas`.

Open <http://acme.saas.localhost:8000/> (browsers resolve `*.localhost` to your machine), or log in
directly with `django-allauth` at <http://acme.saas.localhost:8000/accounts/login/>. All seeded
users have password `demo`:

| User | Role | Sees |
|---|---|---|
| `manager_a` | brand manager on Brand A and below | Brand A and Web projects; no invoices; cannot edit the archived project |
| `contractor` | resource grant on the App project | only App |
| `billing` | tenant-wide billing admin | invoices, no projects |
| `dual` | two memberships in Acme (`employee` on Brand A, `billing` on Acme) | none auto-selected on login; pick one at `/memberships/` |

Logging in as a single-membership user auto-selects their membership via
`TenantPlaneAccountAdapter`. Logging in as `dual` (or signing up at `/accounts/signup/`) leaves no
membership selected until you pick one at <http://acme.saas.localhost:8000/memberships/>.

Visit <http://globex.saas.localhost:8000/> in the same browser to test cross-tenant isolation:
Acme's session membership is ignored there and none of Globex's rows can be reached. The landing
page and `/dev/login/<user>/` shortcut only work while `DEBUG` is on.
