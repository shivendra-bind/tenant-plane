# Security Policy

## Supported Versions

`tenant-plane` is currently in beta (`0.1.x`). Security fixes are applied to the
latest beta release on `master`.

| Version | Supported |
| ------- | --------- |
| `0.1.x` | Yes       |

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues.

Instead, report them privately using
[GitHub Private Vulnerability Reporting](https://github.com/shivendra-bind/tenant-plane/security/advisories/new).

Include as much detail as possible to help reproduce the issue (Django version,
PostgreSQL version, database role configuration, minimal reproduction steps, and
impact).

You should receive an initial response acknowledging receipt as soon as
possible, and we will coordinate disclosure once a fix is ready.

## Scope & Audit Status

See [docs/threat-model.md](docs/threat-model.md) for the security guarantees
this package provides, the assumptions it relies on (for example, running the
application under a non-superuser role without `BYPASSRLS`), and what is out of
scope.

> **Note:** No external security audit has been completed yet. Review the
> [host-app checklist](docs/threat-model.md#5-host-app-checklist) before
> deploying to production.
