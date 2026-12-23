from typing import Any

from django.apps import apps
from django.core.checks import CheckMessage, Error, Tags, register

from tenant_plane import conf
from tenant_plane.tenancy.models import TenantScopedModel, get_tenant_model

# Role and PermissionConflict have a nullable tenant (NULL = system row), so they are not
# RLS-protected: isolation of tenant-owned rows is enforced by the application layer only.
BUILTIN_EXEMPT_MODELS: frozenset[str] = frozenset(
    {
        "tenant_plane_authz.PermissionConflict",
        "tenant_plane_authz.Role",
    }
)


@register(Tags.models)
def tenant_scoped_model_checks(
    app_configs: Any = None,
    **kwargs: Any,
) -> list[CheckMessage]:
    errors: list[CheckMessage] = []
    model_configs = (
        apps.get_models()
        if app_configs is None
        else (model for config in app_configs for model in config.get_models())
    )
    tenant_model = get_tenant_model()
    exempt_models = BUILTIN_EXEMPT_MODELS | set(conf.get("EXEMPT_TENANT_MODELS"))
    for model in model_configs:
        has_tenant_foreign_key = any(
            field.is_relation and field.related_model == tenant_model
            for field in model._meta.fields
        )
        if (
            has_tenant_foreign_key
            and model._meta.label not in exempt_models
            and not issubclass(model, TenantScopedModel)
        ):
            errors.append(
                Error(
                    f"{model._meta.label} has a relation to the tenant model but does not inherit "
                    "TenantScopedModel.",
                    obj=model,
                    id="tenant_plane.E001",
                )
            )
    return errors
