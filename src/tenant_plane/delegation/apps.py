from django.apps import AppConfig


class DelegationConfig(AppConfig):
    # The explicit label is part of the migration and table-name contract
    # (tables are named `tenant_plane_delegation_<model>`). It must never change after release.
    name = "tenant_plane.delegation"
    label = "tenant_plane_delegation"
    verbose_name = "Tenant Plane: Delegation"
    default_auto_field = "django.db.models.BigAutoField"
