"""Settings access for tenant-plane.

Host projects configure the package through a single ``TENANT_PLANE`` dict in
their Django settings. Unknown keys are rejected so typos fail loudly.
"""

from __future__ import annotations

from typing import Any

from django.conf import settings
from django.core.exceptions import ImproperlyConfigured

DEFAULTS: dict[str, Any] = {
    # Optional callable or dotted path: ``(ctx) -> Mapping[str, Any]`` supplying custom ``env.*``
    # attributes for declarative ABAC conditions.
    "ABAC_ENV_PROVIDER": None,
    # Allowlist mapping custom ``subject.<name>`` ABAC keys to plain Membership field names or
    # ``(ctx) -> Any`` callables.
    "ABAC_SUBJECT_ATTRS": {},
    "AUDIT_ALLOW_SAMPLE_RATE": 1.0,
    "AUDIT_BATCH_SIZE": 100,
    "AUDIT_CHANGELOG_RETENTION_DAYS": 365,
    "AUDIT_ENABLED": True,
    "AUDIT_RETENTION_DAYS": 90,
    "AUDIT_WRITER": "sync",
    "AUTO_SYNC_RULE_GROUPS": True,
    "BASE_DOMAIN": None,
    # Dotted paths of DRF authentication classes that ``BearerAuthenticationMiddleware`` runs to
    # set ``request.user`` for bearer-token requests. Empty keeps the middleware a no-op.
    "BEARER_AUTHENTICATORS": (),
    # Scopes a bearer token needs before a membership is selected for it. Empty requires none.
    "BEARER_REQUIRED_SCOPES": (),
    "CUSTOM_DOMAINS": {},
    "EXEMPT_TENANT_MODELS": (),
    # Membership kinds an invitation may create; ``invite()`` rejects anything else.
    "GUEST_MEMBERSHIP_KINDS": ("guest",),
    # Callable or dotted path: ``(request, tenant) -> bool``. ``None`` keeps the header resolver
    # disabled, so a client can never select a tenant by header until a validator is supplied.
    "HEADER_TENANT_VALIDATOR": None,
    "MEMBERSHIP_RESOLVER": None,
    "MEMBERSHIP_SESSION_KEY": "tenant_plane_membership_id",
    "NAMESPACE_ENABLED_CHECK": None,
    # In 0.x, POLICY_BACKEND governs check() and scope_queryset() only. Grant governance
    # (authz.services) and delegation (delegation.services) use the built-in RBAC engine
    # (DefaultPolicyBackend + RoleAssignment).
    "POLICY_BACKEND": "tenant_plane.authz.backend.DefaultPolicyBackend",
    # Request header (for example "X-Request-ID") whose value is recorded as the request id.
    # Set it only when a proxy you trust overwrites the header. ``None`` generates an id.
    "REQUEST_ID_HEADER": None,
    # Allowlist mapping rule DSL field names to plain (non-relational) Membership model field names.
    "RULE_GROUP_EXTRA_FIELDS": {},
    # Sequence of path prefixes (str) or compiled regex patterns exempt from tenant resolution.
    "TENANT_EXEMPT_PATHS": (),
    # When False, unresolved requests proceed with request.tenant = None and no tenant transaction.
    "TENANT_REQUIRED": True,
    "TENANT_RESOLVER": (
        "tenant_plane.tenancy.middleware.host_resolver",
        "tenant_plane.tenancy.middleware.custom_domain_resolver",
    ),
}


def get(name: str) -> Any:
    """Return a tenant-plane setting, falling back to its default."""
    user = getattr(settings, "TENANT_PLANE", {})
    unknown = set(user) - set(DEFAULTS)
    if unknown:
        raise ImproperlyConfigured(f"Unknown TENANT_PLANE setting(s): {', '.join(sorted(unknown))}")
    return user.get(name, DEFAULTS[name])
